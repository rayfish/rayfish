//! A gateway forwards only for a peer the owner allowed, and only to public
//! addresses.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use iroh::EndpointId;
use smol_str::SmolStr;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use super::host_interfaces::host_interfaces;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use super::host_interfaces::{has_v4_uplink, has_v6_uplink};
use super::ipv4;
#[cfg(target_os = "linux")]
use super::linux::{disable, *};
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use super::pf::{disable, *};

/// Per-network allow policy for peers using this node as an exit node, consulted
/// on the gateway's inbound data path (`forward::evaluate_inbound`). Cheap to clone
/// (Arc-backed) and swapped wholesale whenever the allow-lists change. Empty until
/// the data plane activates and populates it from config, so a node that offers no
/// exit (or is on standby) transits nothing.
#[derive(Clone, Default)]
pub struct ExitServer {
    pub ipv4: ipv4::Nat,
    v4_uplink: Arc<AtomicBool>,
    /// Whether `enable` routed the IPv4 lease pool to the TUN. A host route
    /// overlapping the pool turns off IPv4 transit only, not the gateway.
    v4_pool: Arc<AtomicBool>,
    nets: Arc<ArcSwap<HashMap<SmolStr, Allow>>>,
    /// The gateway's own addresses, refused as transit destinations: a packet to
    /// one of them would be local-delivered by the kernel, reaching this host's
    /// services without ever passing its rayfish inbound firewall.
    self_addrs: Arc<ArcSwap<HashSet<IpAddr>>>,
    /// Whether this host can actually egress IPv6. Sampled by `apply_os`
    /// alongside `self_addrs`, and re-probed on the reconverge that publishes it
    /// ([`refresh_uplinks`](Self::refresh_uplinks)), since on a gateway
    /// `apply_os` only runs on `ray up` and on a local `ray exit-node` command.
    /// Advertised as `Member.exit_families` so an IPv6-only client can tell a
    /// gateway it can use from one that would take its traffic and have nowhere
    /// to send it.
    v6_uplink: Arc<AtomicBool>,
    /// The prefixes this host is directly attached to, refused as transit
    /// destinations for the same reason `self_addrs` is: they are reachable from
    /// the gateway but are not "the internet", so forwarding into them turns an
    /// exit offer into a way onto the gateway's LAN.
    ///
    /// The IPv4 side of this was free: `is_transitable` refuses `is_private()`,
    /// which is where a v4 LAN lives by definition. IPv6 has no such rule -- a
    /// home or office LAN is normally a *global* /64 delegated by the ISP, which
    /// `is_transitable` cannot tell from any other global address. So the answer
    /// has to be read from the host rather than derived, which is what this is.
    /// IPv4 networks are listed too, for a LAN on public addresses.
    on_link: Arc<ArcSwap<Vec<Prefix>>>,
}

/// A network the gateway is directly attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    pub(super) addr: IpAddr,
    pub(super) len: u8,
}

/// Whether `outer/outer_len` contains `inner/inner_len`. Different families
/// never contain each other.
pub(super) fn prefix_contains(outer: IpAddr, outer_len: u8, inner: IpAddr, inner_len: u8) -> bool {
    // Left-align both families in a u128, so one mask works for either.
    let bits = |addr: IpAddr| match addr {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)) << 96, 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    let ((outer, width), (inner, inner_width)) = (bits(outer), bits(inner));
    if width != inner_width || outer_len > inner_len || outer_len > width {
        return false;
    }
    let mask = u128::MAX
        .checked_shl(128 - u32::from(outer_len))
        .unwrap_or(0);
    outer & mask == inner & mask
}

/// Who may route out through us on one network.
#[derive(Clone, Default)]
struct Allow {
    /// `ray exit-node allow <net> '*'`: any member of the network.
    any: bool,
    /// Specific permitted user identities.
    users: HashSet<EndpointId>,
}

impl ExitServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `user` may route non-mesh traffic out through us on `network`.
    /// False unless the data plane is up and the network lists the user (or `*`).
    pub fn allows(&self, network: &str, user: &EndpointId) -> bool {
        self.nets
            .load()
            .get(network)
            .is_some_and(|a| a.any || a.users.contains(user))
    }

    /// Whether `dst` is one of the gateway's own addresses (so transit to it must
    /// be refused; see `self_addrs`).
    pub fn is_self_addr(&self, dst: IpAddr) -> bool {
        self.self_addrs.load().contains(&dst)
    }

    /// Replace the set of the gateway's own addresses. Refreshed on every
    /// reconcile ([`apply_os`](Self::apply_os)) from the host's interfaces.
    pub fn set_self_addrs(&self, addrs: HashSet<IpAddr>) {
        self.self_addrs.store(Arc::new(addrs));
    }

    /// Whether `dst` is on a network this gateway is directly attached to (so
    /// transit to it must be refused; see `on_link`).
    pub fn is_on_link(&self, dst: IpAddr) -> bool {
        let host_len = if dst.is_ipv4() { 32 } else { 128 };
        self.on_link
            .load()
            .iter()
            .any(|prefix| prefix_contains(prefix.addr, prefix.len, dst, host_len))
    }

    /// Replace the set of directly-attached prefixes. Refreshed alongside
    /// [`set_self_addrs`](Self::set_self_addrs).
    pub fn set_on_link(&self, prefixes: Vec<Prefix>) {
        self.on_link.store(Arc::new(prefixes));
    }

    /// Whether we currently offer an exit node on any network (drives whether the
    /// kernel forwarding/NAT should be installed).
    pub fn is_active(&self) -> bool {
        !self.nets.load().is_empty()
    }

    /// Whether we currently offer an exit node on `network`. This is the loaded
    /// runtime policy, not the config: false on standby or after a failed enable,
    /// which is exactly what the roster advertisement has to reflect.
    pub fn is_offering(&self, network: &str) -> bool {
        self.nets.load().contains_key(network)
    }

    /// Whether an exit node we offer can carry IPv4: an IPv4 uplink and a
    /// translation pool the kernel accepted.
    pub fn offers_v4(&self) -> bool {
        self.v4_uplink.load(Ordering::Relaxed) && self.v4_pool.load(Ordering::Relaxed)
    }

    /// Whether an exit node we offer can carry IPv6. Read at the same moment as
    /// [`is_offering`](Self::is_offering) when publishing the roster claim, so the
    /// two never disagree about what this host does.
    pub fn offers_v6(&self) -> bool {
        self.v6_uplink.load(Ordering::Relaxed)
    }

    /// Re-probe the IPv6 uplink, for the reconverge that publishes the claim.
    ///
    /// `apply_os` samples it too, but on a gateway that path only runs on `ray up`
    /// and on a local `ray exit-node` command, so a box that gains IPv6 an hour
    /// later would keep advertising IPv4-only until the next `ray up`. This runs
    /// on the roster's own cadence instead. Spawns a process, so callers put it on
    /// the blocking pool; a no-op unless we actually offer an exit node.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    pub fn refresh_uplinks(&self) {
        if self.is_active() {
            self.v6_uplink.store(has_v6_uplink(), Ordering::Relaxed);
            self.v4_uplink.store(has_v4_uplink(), Ordering::Relaxed);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    pub fn refresh_uplinks(&self) {}

    /// Rebuild the policy from `(network name, allow-list)` pairs. An allow entry
    /// is `"*"` (any member) or a user-identity hex; unparseable entries are
    /// skipped. Networks with an empty list are omitted, so `is_active` reflects
    /// real offers.
    pub fn reload<'a>(&self, entries: impl IntoIterator<Item = (&'a str, &'a [String])>) {
        let mut nets: HashMap<SmolStr, Allow> = HashMap::new();
        for (name, allow_list) in entries {
            if allow_list.is_empty() {
                continue;
            }
            let mut allow = Allow::default();
            for entry in allow_list {
                if entry == "*" {
                    allow.any = true;
                } else if let Ok(id) = entry.parse::<EndpointId>() {
                    allow.users.insert(id);
                }
            }
            nets.insert(SmolStr::new(name), allow);
        }
        self.nets.store(Arc::new(nets));
    }

    /// Follow a network renamed on this node: its allow-list is now consulted
    /// under `to`. Leaves the policy alone when the network offers no exit,
    /// including on standby, when nothing is loaded.
    pub fn rename_network(&self, from: &str, to: &str) {
        self.nets.rcu(|nets| {
            let mut nets = HashMap::clone(nets);
            if let Some(allow) = nets.remove(from) {
                nets.insert(SmolStr::new(to), allow);
            }
            nets
        });
    }

    /// Drop all exit offers (data plane going to standby). Pair with
    /// [`apply_os`](Self::apply_os) to take the kernel state down with them.
    pub fn clear(&self) {
        self.nets.store(Arc::default());
    }

    /// Re-read the host's addresses and on-link prefixes that transit is refused
    /// to. Runs on every reconcile and on the daemon's periodic kernel check, so a
    /// new lease or interface is covered within one tick instead of at the next
    /// `ray up`. Spawns a process; callers keep it off the async runtime.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    pub fn refresh_host_interfaces(&self) {
        let Some(host) = host_interfaces() else {
            return;
        };
        if **self.self_addrs.load() != host.addrs {
            self.set_self_addrs(host.addrs);
        }
        if **self.on_link.load() != host.on_link {
            self.set_on_link(host.on_link);
        }
    }

    /// Reconcile the kernel forwarding/NAT with the current offer state: install it
    /// when we offer an exit on some network, remove it when we don't. Both
    /// directions are idempotent, so this is safe to call on every change.
    ///
    /// [`enable`] is not atomic (forwarding is on before the NAT rules load), so a
    /// failure rolls the whole thing back *and* drops the offers: a gateway that
    /// forwards but cannot masquerade would push overlay-sourced packets out its
    /// uplink un-NAT'd, which never gets a reply and looks like source spoofing to
    /// everyone upstream. Returns a user-facing message when that happens.
    #[must_use]
    pub fn apply_os(&self, tun_name: &str) -> Option<String> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        if self.is_active() {
            self.refresh_host_interfaces();
            // Re-read rather than cache: an uplink gains or loses IPv6 with a
            // lease or a link change, and the claim we publish has to follow.
            self.v6_uplink.store(has_v6_uplink(), Ordering::Relaxed);
            self.v4_uplink.store(has_v4_uplink(), Ordering::Relaxed);
            let enabled = crate::config::config_dir().and_then(|dir| {
                // A lease file we cannot read costs IPv4 transit, not the
                // gateway: IPv6 needs no leases.
                let leases = self.ipv4.initialize(dir.join("exit-ipv4-leases.json"));
                if let Err(error) = &leases {
                    tracing::warn!(%error, "IPv4 exit leases unavailable; IPv4 transit is off");
                }
                enable(
                    tun_name,
                    leases.is_ok() && self.v4_uplink.load(Ordering::Relaxed),
                )
            });
            match enabled {
                Ok(v4_pool) => self.v4_pool.store(v4_pool, Ordering::Relaxed),
                Err(e) => {
                    disable();
                    self.clear();
                    self.v4_pool.store(false, Ordering::Relaxed);
                    tracing::warn!(error = %e, "failed to enable exit-node forwarding/NAT");
                    return Some(format!("failed to enable exit node: {e}"));
                }
            }
        } else {
            disable();
            self.v6_uplink.store(false, Ordering::Relaxed);
            self.v4_uplink.store(false, Ordering::Relaxed);
            self.v4_pool.store(false, Ordering::Relaxed);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        let _ = tun_name;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_node::testing::strs;

    #[test]
    fn wildcard_allows_any_user() {
        let s = ExitServer::new();
        s.reload([("n", strs(&["*"]).as_slice())]);
        assert!(s.allows("n", &iroh::SecretKey::generate().public()));
        assert!(s.is_active());
    }

    #[test]
    fn specific_user_gated() {
        let allowed = iroh::SecretKey::generate().public();
        let other = iroh::SecretKey::generate().public();
        let s = ExitServer::new();
        s.reload([("n", strs(&[&allowed.to_string()]).as_slice())]);
        assert!(s.allows("n", &allowed));
        assert!(!s.allows("n", &other));
        // Unknown network is never an exit.
        assert!(!s.allows("other", &allowed));
    }

    #[test]
    fn empty_allow_is_not_active() {
        let s = ExitServer::new();
        s.reload([("n", [].as_slice())]);
        assert!(!s.is_active());
        assert!(!s.allows("n", &iroh::SecretKey::generate().public()));
    }

    #[test]
    fn clear_drops_all_offers() {
        let s = ExitServer::new();
        s.reload([("n", strs(&["*"]).as_slice())]);
        s.clear();
        assert!(!s.is_active());
    }
}
