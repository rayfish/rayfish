//! iroh only ever sees addresses of the physical network, never one from this
//! mesh or another overlay.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result};
use iroh::endpoint::{DefaultNetworkMonitor, NetworkChange, NetworkMonitor, NetworkState};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::exit_node::{LoopPrevention, is_transitable};

/// Tailscale's IPv6 ULA range. Its IPv4 half is inside `100.64.0.0/10`, which
/// [`crate::membership::is_overlay_ip`] already covers, but the v6 half looks
/// like an ordinary private address to iroh. Named here rather than in
/// `membership` because it is not *our* overlay: this is only about what we
/// publish, not about what counts as a mesh address.
const TAILSCALE_ULA: (u16, u16, u16) = (0xfd7a, 0x115c, 0xa1e0);

/// True for an address belonging to another VPN's overlay, which we must not
/// advertise as a way to reach this node.
pub(super) fn is_foreign_overlay_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0], s[1], s[2]) == TAILSCALE_ULA
        }
        std::net::IpAddr::V4(_) => false,
    }
}

/// A [`NetworkMonitor`] that hides rayfish overlay addresses (`200::/7`) and
/// `100.64.0.0/10` from iroh. The mesh IP is bound on the TUN device; without this
/// iroh would discover it, advertise it (pkarr/DNS and in-band NAT-traversal), and
/// peers would dial it, looping the underlay back through the tunnel we carry.
///
/// Another VPN's overlay is hidden too. A host running rayfish alongside
/// Tailscale would otherwise publish its tailnet address in a public pkarr
/// record: it names a network no rayfish peer can route to, and it leaks the
/// fact (and address) of that tailnet to anyone who reads the record.
///
/// A *global* address whose family this host cannot currently route goes too. A
/// co-resident VPN that takes one family down (Mullvad with IPv6 disabled removes
/// the v6 default, and every v6 send then fails with `EHOSTUNREACH`) leaves the
/// addresses of that family bound and discoverable, so without this we keep
/// publishing them and peers keep dialling them: each dial opens a path we cannot
/// answer on, it closes, and the pair churns for as long as the VPN is up.
///
/// The monitor is iroh's only view of local addresses, so a hidden address is
/// also out of path recovery after a network change. It does not see addresses
/// iroh learns elsewhere: QAD reflexive addresses, port mappings, and configured
/// external addresses.
///
/// The default monitor only reports a change when the interface state differs,
/// and losing only the v6 default route (the Mullvad case) is not one. So the
/// routability probe also runs every [`EGRESS_RECHECK`] and on
/// [`Endpoint::network_change`], which rayfish calls when it changes routing
/// itself, and a change is emitted when the filtered state differs.
#[derive(Debug)]
pub(super) struct UnderlayMonitor {
    inner: DefaultNetworkMonitor,
    recheck: tokio::sync::watch::Sender<()>,
}

/// How often the routability probe runs without a network change. iroh re-ran
/// the old direct address filter on its periodic re-stun, every 20 to 26 seconds.
const EGRESS_RECHECK: std::time::Duration = std::time::Duration::from_secs(20);

impl UnderlayMonitor {
    pub(super) async fn new() -> Result<Self> {
        let inner = DefaultNetworkMonitor::new()
            .await
            .context("failed to watch the local network")?;
        Ok(Self {
            inner,
            recheck: tokio::sync::watch::channel(()).0,
        })
    }
}

impl NetworkMonitor for UnderlayMonitor {
    fn state(&self) -> NetworkState {
        underlay_state(self.inner.state(), family_can_egress)
    }

    fn changes(&self) -> futures::stream::BoxStream<'static, NetworkChange> {
        use futures::StreamExt;
        use tokio::time::{Instant, MissedTickBehavior, interval_at};

        struct Changes {
            inner: DefaultNetworkMonitor,
            changes: futures::stream::BoxStream<'static, NetworkChange>,
            recheck: tokio::sync::watch::Receiver<()>,
            ticks: tokio::time::Interval,
            last: NetworkState,
        }

        let mut ticks = interval_at(Instant::now() + EGRESS_RECHECK, EGRESS_RECHECK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let changes = Changes {
            changes: self.inner.changes(),
            last: self.state(),
            inner: self.inner.clone(),
            recheck: self.recheck.subscribe(),
            ticks,
        };
        futures::stream::unfold(changes, |mut c| async move {
            loop {
                let (mut change, from_inner) = tokio::select! {
                    change = c.changes.next() => (change?, true),
                    _ = c.ticks.tick() => (NetworkChange::new(c.inner.state(), false), false),
                    Ok(()) = c.recheck.changed() => {
                        (NetworkChange::new(c.inner.state(), false), false)
                    }
                };
                change.state = underlay_state(change.state, family_can_egress);
                // A change from the default monitor is always passed on, a recheck
                // only when it found something different.
                if from_inner || change.state != c.last {
                    c.last = change.state.clone();
                    return Some((change, c));
                }
            }
        })
        .boxed()
    }

    fn network_change(&self) -> futures::future::BoxFuture<'static, ()> {
        let inner = self.inner.network_change();
        let recheck = self.recheck.clone();
        Box::pin(async move {
            inner.await;
            recheck.send_replace(());
        })
    }
}

/// `state` with the addresses [`keeps_addr`] rejects removed.
///
/// A family whose global addresses were dropped as unroutable is also marked
/// absent, so iroh stops probing it with QAD. Nothing else lowers the flags: a
/// host whose only v4 address is a carrier `100.64.0.0/10` one still reaches the
/// internet over v4, and QAD is what finds its public address.
fn underlay_state(mut state: NetworkState, can_egress: impl Fn(IpAddr) -> bool) -> NetworkState {
    let mut v4 = None;
    let mut v6 = None;
    state.addrs.retain(|addr| {
        keeps_addr(addr.ip, |ip| {
            let verdict = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
            *verdict.get_or_insert_with(|| can_egress(ip))
        })
    });
    state.have_v4 &= v4 != Some(false);
    state.have_v6 &= v6 != Some(false);
    state
}

/// Whether an address stays visible to iroh, with the routability probe passed in so it can be tested
/// without depending on the host's routing table, and so it runs only when the
/// answer can matter.
fn keeps_addr(ip: IpAddr, can_egress: impl FnOnce(IpAddr) -> bool) -> bool {
    if crate::membership::is_overlay_ip(ip)
        || matches!(ip, IpAddr::V4(v4) if crate::membership::is_cgnat_range(v4))
        || is_foreign_overlay_ip(ip)
    {
        return false;
    }
    // Only a globally routable candidate is probed. A LAN-scope one (ULA,
    // link-local, private v4) is a path to an on-link peer, and whether this host
    // has a *global* route for the family says nothing about whether that path
    // works. Probing anyway would drop a working LAN address on the common home
    // network that has ULA addressing and no IPv6 from its ISP, trading the churn
    // this fixes for a direct path lost. `is_transitable` is the same
    // "public, globally routable unicast" question the exit node asks of a transit
    // destination, asked here of our own candidate.
    !is_transitable(ip) || can_egress(ip)
}

/// Destinations the probe below looks up. Both are documentation ranges (RFC 3849,
/// RFC 5737): `connect` on a UDP socket only consults the routing table and sends
/// nothing, and a range reserved for documentation could not reach a real host even
/// if that ever stopped being true.
const PROBE_DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

const PROBE_DST_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Whether this host can currently route `ip`'s family off-link.
///
/// The question is asked per family rather than per address, so one probe
/// answers for every global address of that family.
///
/// The probe carries [`LoopPrevention`] because iroh's own sockets do. Without it
/// the lookup consults a different routing table than the transport actually uses
/// (on Linux the fwmark rule sends marked traffic to `main`), and the answer would
/// describe a path no real socket takes.
///
/// Fails open: only an explicit "no route" verdict drops an address. Every other
/// error keeps it, because a probe that cannot run is not evidence that the family
/// is dead, and the cost of being wrong here is a node that publishes no addresses
/// at all. `EADDRNOTAVAIL` is deliberately on the keep side: it means the kernel
/// found no *source* address for the family, which is a host with no such address
/// at all rather than one whose route was taken away, and that host has no global
/// candidate of that family to filter in the first place.
fn family_can_egress(ip: IpAddr) -> bool {
    let (domain, dst) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, SocketAddr::from((PROBE_DST_V4, 9))),
        IpAddr::V6(_) => (Domain::IPV6, SocketAddr::from((PROBE_DST_V6, 9))),
    };
    let Ok(sock) = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) else {
        return true;
    };
    let _ = LoopPrevention.configure(SockRef::from(&sock), domain);
    match sock.connect(&dst.into()) {
        Ok(()) => true,
        Err(e) => !is_unroutable(&e),
    }
}

/// Whether a `connect` error means the kernel has no route for the family, as
/// opposed to anything else that can go wrong while probing.
fn is_unroutable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::NetworkState;
    use std::io::{self, ErrorKind};
    use std::net::IpAddr;

    /// A family this host cannot route is dropped whole, however ordinary the
    /// address looks. This is the co-resident-VPN case: Mullvad with IPv6 off
    /// leaves the v6 addresses bound and discoverable while every v6 send returns
    /// `EHOSTUNREACH`, and publishing them makes peers dial a path we cannot
    /// answer on.
    #[test]
    fn an_unroutable_family_drops_its_global_addresses() {
        let v6: IpAddr = "2a02:6ea0:c318:2::e023".parse().unwrap();
        let v4: IpAddr = "51.15.139.151".parse().unwrap();
        assert!(keeps_addr(v6, |_| true));
        assert!(!keeps_addr(v6, |_| false));
        assert!(keeps_addr(v4, |_| true));
        assert!(!keeps_addr(v4, |_| false));

        // And a routable family does not rescue an overlay address: the two
        // reasons to drop one are independent.
        let overlay: IpAddr = "200::1".parse().unwrap();
        assert!(!keeps_addr(overlay, |_| true));
    }

    fn state_with(addrs: &[&str]) -> NetworkState {
        let mut state = NetworkState::default();
        state.addrs = addrs
            .iter()
            .map(|a| iroh::endpoint::LocalAddr::new(a.parse().unwrap()))
            .collect();
        state.has_default_route = true;
        state.have_v4 = true;
        state.have_v6 = true;
        state
    }

    fn ips(state: &NetworkState) -> Vec<String> {
        state.addrs.iter().map(|a| a.ip.to_string()).collect()
    }

    /// iroh sees the filtered addresses, and a family the probe calls
    /// unroutable is reported absent, probed once however many addresses it has.
    #[test]
    fn underlay_state_hides_addresses_and_unroutable_families() {
        let probes = std::cell::Cell::new(0);
        let state = underlay_state(
            state_with(&[
                "51.15.139.151",
                "192.168.1.104",
                "2a02:6ea0:c318:2::e023",
                "2a02:6ea0:c318:2::1",
                "fd00:1234:5678::1",
                "200::1",
            ]),
            |ip| {
                probes.set(probes.get() + 1);
                ip.is_ipv4()
            },
        );
        assert_eq!(
            ips(&state),
            ["51.15.139.151", "192.168.1.104", "fd00:1234:5678::1"]
        );
        assert!(state.have_v4);
        assert!(!state.have_v6);
        assert_eq!(probes.get(), 2);
    }

    /// Hiding a carrier `100.64.0.0/10` address must not mark v4 absent: the
    /// host still reaches the internet over it, and v4 QAD finds its public
    /// address.
    #[test]
    fn underlay_state_keeps_the_family_of_a_hidden_cgnat_address() {
        let state = underlay_state(state_with(&["100.124.253.88"]), |_| true);
        assert!(state.addrs.is_empty());
        assert!(state.have_v4);
        assert!(state.have_v6);
    }

    /// The probe answers a question about reaching the internet, so it must not
    /// be allowed to drop a LAN path. A home network with ULA addressing and no
    /// IPv6 from its ISP is exactly this case, and dropping the ULA there would
    /// cost a working direct path to an on-link peer.
    #[test]
    fn a_lan_scope_address_survives_an_unroutable_family() {
        for lan in ["fd00:1234:5678::1", "192.168.1.104", "169.254.3.4"] {
            let ip: IpAddr = lan.parse().unwrap();
            assert!(
                keeps_addr(ip, |_| false),
                "{lan} is on-link, the global route says nothing about it"
            );
        }
        // And the probe is not even consulted for those, so no syscall is made
        // for a LAN candidate.
        let ula: IpAddr = "fd00:1234:5678::1".parse().unwrap();
        assert!(keeps_addr(ula, |_| panic!("probed a LAN-scope candidate")));
    }

    /// The probe fails open, so only an explicit "no route" verdict may drop an
    /// address. A probe that cannot run says nothing about the family, and
    /// treating it as a failure would publish no addresses at all.
    #[test]
    fn only_a_routing_failure_counts_as_unroutable() {
        assert!(is_unroutable(&io::Error::from(
            ErrorKind::NetworkUnreachable
        )));
        assert!(is_unroutable(&io::Error::from(ErrorKind::HostUnreachable)));
        // Anything else is the probe failing, not the family being down.
        assert!(!is_unroutable(&io::Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(!is_unroutable(&io::Error::from(ErrorKind::AddrInUse)));
        assert!(!is_unroutable(&io::Error::from(ErrorKind::Other)));
    }

    #[test]
    fn overlay_addr_filter_keeps_only_non_overlay() {
        use std::net::IpAddr;
        // The routability half is covered above; this pins the overlay half, so
        // the probe's answer is held at "routable" throughout.
        let keeps = |s: &str| keeps_addr(s.parse::<IpAddr>().unwrap(), |_| true);
        // Real underlay / LAN addresses are kept.
        assert!(keeps("51.15.139.151"));
        assert!(keeps("192.168.1.104"));
        // An ordinary ULA is a real (if private) underlay path, so it stays.
        assert!(keeps("fd00:1234:5678::1"));
        // Overlay v4 (100.64.0.0/10) and v6 (200::/7) are dropped.
        assert!(!keeps("100.124.253.88"));
        assert!(!keeps("200::1"));
        // So is another VPN's overlay: a tailnet address names a network no
        // rayfish peer can route to, and publishing it leaks the tailnet.
        assert!(!keeps("fd7a:115c:a1e0::1"));
        assert!(!keeps("fd7a:115c:a1e0:ab12:4843:cd96:1234:5678"));
    }
}
