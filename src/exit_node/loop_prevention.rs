//! While a full tunnel is up, iroh's own sockets leave by the physical link,
//! never through the tunnel they carry.

#[cfg(target_os = "macos")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "macos")]
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::num::NonZeroU32;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::{ConfigureSocket, SocketTarget};
use socket2::{Domain, SockRef};

#[cfg(target_os = "macos")]
use super::host_interfaces::is_tunnel_iface;
#[cfg(target_os = "macos")]
use super::pf::*;
#[cfg(target_os = "macos")]
use super::{pf, pf_client};

/// Linux fwmark set on iroh's own sockets (via the forked
/// `Endpoint::builder().configure_socket`) and on the replies of any connection that
/// arrived from outside the tunnel. A matching `ip rule` sends marked packets to
/// the main routing table, so both bypass the client's full-tunnel default route
/// (the standard WireGuard/Tailscale loop prevention). Arbitrary non-zero value.
pub const SOCKET_MARK: u32 = 0x7261;

// "ra"

/// Whether this host's default route currently points into the TUN, i.e. we are
/// using an exit node.
///
/// Read by the socket hook below on every (re)bind of an iroh socket. Linux does not
/// need it (the fwmark is set unconditionally and simply has no matching `ip rule`
/// when no exit is in use), but macOS does: there the hook pins the socket to the
/// default-route interface, which would otherwise make peers reachable only over a
/// *non-default* interface (a second NIC) unreachable. So we pin only while a full
/// tunnel is actually up, and force a rebind when this flips.
static FULL_TUNNEL: AtomicBool = AtomicBool::new(false);

/// Update the full-tunnel state. Both families are captured while selected.
/// The caller rebinds transport sockets when this returns true.
pub fn set_full_tunnel(on: bool) -> bool {
    FULL_TUNNEL.swap(on, Ordering::AcqRel) != on
}

/// Whether system DNS should route every name through the exit tunnel.
pub fn full_tunnel_active() -> bool {
    FULL_TUNNEL.load(Ordering::Acquire)
}

/// The configurator iroh runs on every socket it opens (both underlay UDP sockets
/// and the relay's TCP connection), before bind/connect and again on every rebind.
///
/// It keeps iroh's own traffic off the full-tunnel default route. Without it the
/// transport is routed into the tunnel it is carrying, and the mesh connection that
/// the exit node is reached over dies the moment the exit node is selected.
///
/// The two platforms get there differently. Linux marks the socket and policy-routes
/// the mark around the tunnel. macOS has no fwmark, so we pin the socket to the
/// default-route interface instead (`IP_BOUND_IF`), which makes it ignore the routing
/// table altogether. That is what Tailscale does on darwin, and it is also why the
/// configurator must re-run on rebind: the right interface changes when the default
/// route does (wifi to ethernet), and a stale pin would strand the transport on a
/// dead interface.
pub struct LoopPrevention;

impl LoopPrevention {
    /// The hook for `Endpoint::builder().configure_socket`.
    pub(crate) fn hook() -> ConfigureSocket {
        Arc::new(|socket, target| {
            let (SocketTarget::UdpBind(addr) | SocketTarget::RelayConnect(addr)) = target;
            LoopPrevention.configure(SockRef::from(&socket), Domain::for_address(addr))
        })
    }

    pub(crate) fn configure(&self, sock: SockRef<'_>, domain: Domain) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let _ = domain;
            // SO_MARK needs CAP_NET_ADMIN, which an unprivileged process (tests,
            // embedders) does not have. That is fine to skip rather than fail the
            // bind: such a process cannot install the policy routing that consumes
            // the mark either, so there is no tunnel its transport could leak into.
            if let Err(e) = sock.set_mark(SOCKET_MARK)
                && e.raw_os_error() != Some(libc::EPERM)
            {
                return Err(e);
            }
        }
        #[cfg(target_os = "macos")]
        bind_outside_tunnel(&sock, domain)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (&sock, domain);
        Ok(())
    }
}

/// The physical default-route interface per family, snapshotted by
/// [`capture_physical_defaults`] before the tunnel routes go in.
#[cfg(target_os = "macos")]
static PHYSICAL_DEFAULTS: Mutex<Option<(Option<String>, Option<String>)>> = Mutex::new(None);

/// Record which interface each family's default route leaves by, to pin iroh's
/// sockets to for as long as the full tunnel is up.
///
/// Must run **before** the tunnel's split defaults are installed, because once they
/// are, the answer is the tunnel: a host with no IPv6 default route (common) has
/// `route get -inet6 default` resolve to the TUN as soon as `::/1` points there, and
/// pinning iroh to that puts its transport inside the tunnel it is carrying. A
/// family with no physical default of its own falls back to the other family's
/// interface, which is the physical NIC either way; that leaves such a socket
/// exactly as (un)usable as it was before the tunnel, instead of looping.
#[cfg(target_os = "macos")]
pub fn capture_physical_defaults() {
    let v4 = default_interface("-inet").and_then(usable_pin_iface);
    let v6 = default_interface("-inet6").and_then(usable_pin_iface);
    let (v4, v6) = (v4.clone().or_else(|| v6.clone()), v6.or(v4));
    tracing::debug!(
        ?v4,
        ?v6,
        "captured physical default interfaces for the socket pin"
    );
    *PHYSICAL_DEFAULTS.lock().unwrap() = Some((v4, v6));
}

/// Drop the snapshot when the full tunnel comes down.
#[cfg(target_os = "macos")]
pub fn clear_physical_defaults() {
    *PHYSICAL_DEFAULTS.lock().unwrap() = None;
}

/// Rejects a tunnel interface as a pin target: pinning iroh's socket to the TUN
/// routes its transport into the tunnel it is carrying, which blackholes the very
/// connection the exit node is reached over. Unpinned is strictly better.
#[cfg(target_os = "macos")]
fn usable_pin_iface(name: String) -> Option<String> {
    (!is_tunnel_iface(&name)).then_some(name)
}

/// Pins a socket to the physical default-route interface, so its egress ignores the
/// routing table (and therefore the tunnel's default route).
///
/// Only while a full tunnel is up: see [`FULL_TUNNEL`]. Uses the snapshot taken
/// before the tunnel routes went in, never a live lookup, which by then resolves to
/// the tunnel. A family with no interface to pin to is left unpinned.
#[cfg(target_os = "macos")]
fn bind_outside_tunnel(sock: &SockRef<'_>, domain: Domain) -> std::io::Result<()> {
    if !FULL_TUNNEL.load(Ordering::Acquire) {
        return Ok(());
    }
    let v6 = domain == Domain::IPV6;

    let snapshot = PHYSICAL_DEFAULTS.lock().unwrap().clone();
    let name = match snapshot {
        Some((v4_if, v6_if)) => {
            if v6 {
                v6_if
            } else {
                v4_if
            }
        }
        // No snapshot (the tunnel flag flipped without one): fall back to a live
        // lookup, still refusing to pin to a tunnel.
        None => default_interface(if v6 { "-inet6" } else { "-inet" }).and_then(usable_pin_iface),
    };
    let Some(index) = name.and_then(|name| if_index(&name)) else {
        return Ok(());
    };
    if v6 {
        sock.bind_device_by_index_v6(Some(index))
    } else {
        sock.bind_device_by_index_v4(Some(index))
    }
}

/// Resolves an interface name to its kernel index.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn if_index(name: &str) -> Option<NonZeroU32> {
    let cname = std::ffi::CString::new(name).ok()?;
    // SAFETY: `cname` is a valid NUL-terminated C string for the duration of the call.
    NonZeroU32::new(unsafe { libc::if_nametoindex(cname.as_ptr()) })
}

/// The physical default-route gateway for one family, for host routes that must
/// bypass the full tunnel. `None` when that family has no default route, which is
/// the ordinary state of a Mac with no native IPv6.
#[cfg(target_os = "macos")]
fn default_gateway(family: &str) -> Option<String> {
    pf::physical_default_route(family).map(|route| route.gateway)
}

/// Host routes installed to keep iroh's own underlay traffic off the full tunnel,
/// tracked so teardown can remove exactly what it added.
#[cfg(target_os = "macos")]
pub(super) static EXCLUDED_IPS: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());

/// Route each underlay IP straight out the physical gateway so iroh's own traffic
/// is not swallowed by the full tunnel it is carrying. A `/32` or `/128` host route
/// beats the `0/1`+`128/1` (or `::/1`+`8000::/1`) split default, so it bypasses the
/// TUN. Idempotent.
///
/// This, not the socket pin, is what actually keeps the transport alive. The pin
/// only takes effect when iroh rebinds its sockets, and `Endpoint::network_change`
/// merely asks the network monitor to re-evaluate: it rebinds only if the monitor
/// decides the change was *major*, which a route-only change is not. So a live
/// socket keeps using the routing table, and anything without a host route here
/// goes into the tunnel and disappears.
///
/// Applies to the relay servers (resolved while DNS is still split) and to the exit
/// peer's own direct addresses. Both families: an IPv6-only node's tunnel is IPv6,
/// so IPv6 underlay paths are exactly the ones it would otherwise swallow, and the
/// address a peer is reachable at is not something we get to choose.
///
/// Per family, and best-effort per address: a host with no default route in one
/// family simply has nothing to route around, and the addresses in the other
/// family still get their exclusion.
#[cfg(target_os = "macos")]
pub fn exclude_from_tunnel(ips: &[IpAddr]) {
    let mut excluded = EXCLUDED_IPS.lock().unwrap();
    let mut added = 0;
    let mut gateways: HashMap<&str, Option<String>> = HashMap::new();
    let mut ungatewayed: HashSet<&str> = HashSet::new();
    for ip in ips {
        if excluded.contains(ip) {
            continue;
        }
        let family = if ip.is_ipv6() { "-inet6" } else { "-inet" };
        let gw = gateways
            .entry(family)
            .or_insert_with(|| default_gateway(family));
        let Some(gw) = gw.as_deref() else {
            // Worth saying: an address in a family with no default route is one
            // this host cannot reach at all, so it is not merely un-excluded.
            ungatewayed.insert(family);
            continue;
        };
        let s = ip.to_string();
        let _ = Command::new("route")
            .args(["-n", "delete", family, "-host", &s])
            .status();
        let ok = Command::new("route")
            .args(["-n", "add", family, "-host", &s, gw])
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if ok {
            excluded.push(*ip);
            added += 1;
        }
    }
    for family in ungatewayed {
        tracing::warn!(
            family,
            "no default gateway for this family; cannot keep iroh's traffic there \
             off the exit tunnel"
        );
    }
    if added > 0 {
        tracing::debug!(
            added,
            total = excluded.len(),
            "excluded IPs from the exit tunnel"
        );
    }
    drop(excluded);
    if added > 0
        && let Err(error) = pf_client::refresh_client_filter()
    {
        tracing::warn!(%error, "could not refresh transport exclusions");
    }
}

/// Remove the host routes installed by [`exclude_from_tunnel`].
#[cfg(target_os = "macos")]
pub fn remove_tunnel_exclusions() {
    let mut excluded = EXCLUDED_IPS.lock().unwrap();
    for ip in excluded.drain(..) {
        let family = if ip.is_ipv6() { "-inet6" } else { "-inet" };
        let _ = Command::new("route")
            .args(["-n", "delete", family, "-host", &ip.to_string()])
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "freebsd")]
    use anyhow::Context as _;

    /// A tunnel pins only the families it carries, and says so whenever that
    /// changes.
    ///
    /// The pin is what keeps iroh's underlay out of the tunnel, so it is only
    /// wanted for a family the tunnel actually claimed. Pinning IPv4 in IPv6-only
    /// mode binds the whole IPv4 underlay to the physical interface and carves it
    /// out of the co-resident VPN that owns IPv4 on that host, which is the setup
    /// the mode exists to share with.
    ///
    /// The second half is the part that changed. `claims_v4` used to restate this
    /// node's mode, fixed for the daemon's lifetime, so reporting only the on/off
    /// flip was enough. It now follows the gateway's claim and moves under a live
    /// tunnel: a gateway that gains or loses an IPv6 uplink republishes and the
    /// re-apply arrives with a different value. Answering "nothing changed" there
    /// skips the rebind that applies `IP_BOUND_IF`, leaving IPv4 sockets unpinned
    /// for a tunnel that now carries IPv4 (iroh's own underlay then routes into
    /// the tunnel it is carrying), or pinned for one that no longer does.
    ///
    /// Sole owner of these process-wide statics, deliberately: a second test
    /// touching them races this one under cargo's thread pool, so new cases go
    /// here rather than in a test of their own.
    #[test]
    fn full_tunnel_state_reports_transitions() {
        set_full_tunnel(false);
        assert!(set_full_tunnel(true));
        assert!(full_tunnel_active());
        assert!(!set_full_tunnel(true));
        assert!(set_full_tunnel(false));
        assert!(!full_tunnel_active());
        assert!(!set_full_tunnel(false));
    }

    /// Pinning iroh to a tunnel interface puts its transport inside the tunnel it
    /// is carrying, which is worse than not pinning at all.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tunnel_is_never_a_pin_target() {
        assert_eq!(usable_pin_iface("en0".into()), Some("en0".into()));
        assert_eq!(usable_pin_iface("en12".into()), Some("en12".into()));
        assert_eq!(usable_pin_iface("utun7".into()), None);
        assert_eq!(usable_pin_iface("utun0".into()), None);
    }
}
