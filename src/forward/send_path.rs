//! No packet leaves for a peer unless the outbound firewall admitted it.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use tokio::sync::mpsc;

use super::datagram_tag::{TAG_LEN, tag_datagram};
use super::fragment_verdicts::FragmentVerdicts;
use super::mesh_forwarder::resolve_send_route;
use super::ssh_nat::rewrite_ssh_port;
use super::{fq_codel, fragment, send_limit};
use crate::exit_node::{ExitClient, ipv4};
use crate::firewall::{self, Direction, SharedFirewall};
use crate::peers::{PeerRoute, PeerTable, SendQueue};
use crate::stats::{DropReason, ForwardMetrics};

/// Maximum datagram size accepted from a peer, including the [`TAG_LEN`]-byte
/// network handle prefix. Anything larger is dropped before being parsed or
/// written to the TUN device, bounding memory use under a flood of oversized
/// datagrams from a malicious or buggy peer.
pub(super) const MAX_PEER_DATAGRAM: usize = fragment::MAX_PACKET + TAG_LEN;

/// Sends one outbound IPv6 fragment. The first is judged like a whole packet
/// and decides for the rest of its packet (see [`fragment_verdicts`]). Fragments
/// need a live route: they are not buffered behind an on-demand dial, since
/// the first packets of a flow are not fragments in practice.
pub(super) async fn send_fragment(
    ctx: &SendCtx<'_>,
    exit: &ExitClient,
    verdicts: &mut FragmentVerdicts,
    fragment: firewall::Ipv6Fragment,
    pkt: Bytes,
) {
    let Some(route) = resolve_send_route(ctx.peers, exit, fragment.info.dst_ip) else {
        ctx.stats.record_drop(DropReason::NoPeer);
        return;
    };
    let now = tokio::time::Instant::now();
    if fragment.first {
        if send_routed(ctx, &route, &fragment.info, pkt, Admission::FirstFragment).await {
            verdicts.allow(fragment.key, now);
        }
    } else if verdicts.admits(&fragment.key, now) {
        send_routed(ctx, &route, &fragment.info, pkt, Admission::Admitted).await;
    } else {
        ctx.stats.record_drop(DropReason::Firewall);
    }
}

/// Whether an outbound packet still has to pass the firewall.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Admission {
    Firewall,
    /// A first IPv6 fragment, still subject to firewall admission.
    FirstFragment,
    /// A later IPv6 fragment whose first fragment already passed.
    Admitted,
}

impl Admission {
    pub(super) fn scheduler_info(self, info: &firewall::PacketInfo) -> firewall::PacketInfo {
        match self {
            Self::Firewall => *info,
            // Later IP fragments have no transport header. Hash every fragment
            // by its endpoints so FQ-CoDel cannot send a tail before its head.
            Self::FirstFragment | Self::Admitted => firewall::PacketInfo {
                protocol: firewall::IPV6_FRAGMENT,
                src_port: 0,
                dst_port: 0,
                ..*info
            },
        }
    }
}

/// Forwarding state for outbound admission, membership checks, counters, and
/// injecting reject or PMTU replies into the TUN.
pub(crate) struct SendCtx<'a> {
    pub active: &'a Arc<AtomicBool>,
    pub firewall: &'a SharedFirewall,
    pub peers: &'a PeerTable,
    pub stats: &'a Arc<ForwardMetrics>,
    pub tun_tx: &'a mpsc::Sender<Bytes>,
}

/// Firewall-check an outbound packet routed to `route` and turn it into tagged
/// datagrams to put on the wire, or `None` if it must not be sent (the reason is
/// counted, and any reject or PMTU reply already injected). Applies reject
/// injection and SSH source-port NAT.
pub(super) async fn prepare_datagrams(
    ctx: &SendCtx<'_>,
    route: &PeerRoute,
    info: &firewall::PacketInfo,
    pkt: Bytes,
    admission: Admission,
) -> Option<fragment::Encoded> {
    if !ctx.active.load(Ordering::Acquire) {
        return None;
    }
    let n = pkt.len();
    if info.dst_ip.is_ipv4() && route.refuses_exit_ipv4() {
        ctx.stats.record_drop(DropReason::NoPeer);
        return None;
    }
    // Reachability is "we share a network", enforced by connection existence. The
    // per-host firewall is the fine-grained gate.
    if admission != Admission::Admitted
        && ctx
            .firewall
            .evaluate_packet(Direction::Out, info, &route.endpoint_id, |network| {
                ctx.peers.shares_network_v6(&route.ipv6, network)
            })
            .is_deny()
    {
        tracing::debug!(dst = %info.dst_ip, port = info.dst_port, "firewall denied outbound");
        ctx.stats.record_drop(DropReason::Firewall);
        // Denied SSH always fails fast; other traffic follows REJECT mode.
        // Inject a RST / ICMP-unreachable back into our own TUN
        // so the local app's socket fails immediately instead of hanging.
        if ctx.firewall.rejects_denied(info)
            && let Some(reply) = crate::reject::build_reject(&pkt, info)
        {
            ctx.stats.record_reject();
            let _ = ctx.tun_tx.send(reply).await;
        }
        return None;
    }
    // The IP-facing limit stays valid for IPv6. A smaller QUIC path is
    // handled below IP by mesh fragmentation, never by a sub-1280 ICMP PTB
    // (IPv6 hosts must ignore those, leaving full-sized packets blackholed).
    let receive_mtu = route.receive_mtu();
    if n > usize::from(receive_mtu) {
        if let Some(reply) = crate::reject::build_packet_too_big(&pkt, info, receive_mtu) {
            let _ = ctx.tun_tx.send(reply).await;
        }
        ctx.stats.record_drop(DropReason::PacketTooBig);
        return None;
    }
    let Some(max) = route.conn.max_datagram_size() else {
        ctx.stats.record_drop(DropReason::SendFailure);
        return None;
    };
    let legacy = route.conn.alpn() == crate::transport::MESH_V5_ALPN;
    if legacy && n + TAG_LEN > max {
        let inner_mtu = max.saturating_sub(TAG_LEN) as u16;
        if let Some(reply) = crate::reject::build_packet_too_big(&pkt, info, inner_mtu) {
            let _ = ctx.tun_tx.send(reply).await;
        }
        ctx.stats.record_drop(DropReason::PacketTooBig);
        return None;
    }
    if fragment::wire_size(n, max).is_none() {
        ctx.stats.record_drop(DropReason::PacketTooBig);
        return None;
    }
    // SSH NAT: rewrite our reply's source port to the configured mesh port.
    let Some(pkt) = rewrite_ssh_port(pkt, info, false) else {
        ctx.stats.record_drop(DropReason::Malformed);
        return None;
    };
    // An IPv4 exit packet leaves with the wire client address every gateway
    // expects. Done last, so the firewall, its conntrack and any reject or PMTU
    // reply above all saw the address our TUN holds.
    let pkt = if info.src_ip == IpAddr::V4(ipv4::LOCAL_CLIENT_ADDR) {
        match ipv4::client_to_wire(pkt) {
            Ok(pkt) => pkt,
            // A fragment or a truncated header: no gateway would take it either.
            Err(_) => {
                ctx.stats.record_drop(DropReason::Malformed);
                return None;
            }
        }
    } else {
        pkt
    };
    // Prefix the network handle so the receiver, which shares one connection for all
    // our networks, can recover which network this datagram belongs to for
    // reachability and exit routing. `handle == 0` means we have no handle for the routed
    // network yet (the peer hasn't been announced) — drop rather than send an
    // undecodable datagram.
    if route.handle == 0 {
        ctx.stats.record_drop(DropReason::NoPeer);
        return None;
    }
    if legacy {
        Some(fragment::Encoded::Whole(tag_datagram(route.handle, &pkt)))
    } else {
        fragment::encode(route.handle, &pkt, max)
    }
}

/// Admit an outbound packet already routed to `route`, then send it as a whole
/// packet or fragments. True when the packet was handed on (sent or queued),
/// false when it was refused or did not fit.
pub(super) async fn send_routed(
    ctx: &SendCtx<'_>,
    route: &PeerRoute,
    info: &firewall::PacketInfo,
    pkt: Bytes,
    admission: Admission,
) -> bool {
    let n = pkt.len();
    let Some(encoded) = prepare_datagrams(ctx, route, info, pkt, admission).await else {
        return false;
    };
    match &route.send_queue {
        SendQueue::FqCodel(slot) => {
            let sender = slot.get_or_init(|| {
                fq_codel::Sender::spawn(route, Arc::clone(ctx.active), Arc::clone(ctx.stats))
            });
            let flow_info = admission.scheduler_info(info);
            sender.enqueue(&flow_info, route.handle, encoded, n);
        }
        SendQueue::Standalone(limit) => {
            let datagrams = encoded.datagrams();
            let bytes = datagrams.iter().map(Bytes::len).sum();
            let space = route.conn.datagram_send_buffer_space();
            let path = || {
                let paths = route.conn.paths();
                paths.iter().find(|p| p.is_selected()).map(|p| {
                    let stats = p.stats();
                    send_limit::PathSample {
                        id: p.id(),
                        rtt: stats.rtt,
                        cwnd: stats.cwnd,
                    }
                })
            };
            if !limit.admit(space, bytes, std::time::Instant::now(), path) {
                ctx.stats.record_drop(DropReason::QueueFull);
                return true;
            }
            send_batch(ctx, route, datagrams, &[(datagrams.len(), n)]);
        }
    }
    true
}

/// Hands an ordered run of datagrams to noq. `packets` records the end index and
/// original IP length of each packet, so fragmentation does not inflate traffic
/// counters. noQ may discard older queued datagrams when its bounded send buffer
/// is full; QUIC datagrams are intentionally unreliable and the forwarding path
/// never waits for capacity.
fn send_batch(ctx: &SendCtx<'_>, route: &PeerRoute, batch: &[Bytes], packets: &[(usize, usize)]) {
    if batch.is_empty() || !ctx.active.load(Ordering::Acquire) {
        return;
    }
    match route.conn.send_many_datagrams(batch) {
        Ok(queued) => {
            for &(end, len) in packets {
                if end <= queued {
                    ctx.stats.record_tx(len);
                } else {
                    ctx.stats.record_drop(DropReason::SendFailure);
                }
            }
            if queued > 0 {
                route.link.touch();
            }
        }
        Err(error) => {
            tracing::debug!(
                peer = %route.endpoint_id.fmt_short(),
                %error,
                "datagram send failed"
            );
            for _ in packets {
                ctx.stats.record_drop(DropReason::SendFailure);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{self, Action, SharedFirewall};
    use crate::forward::datagram_tag::{TAG_LEN, tag_datagram};
    use crate::forward::inbound::InboundDecision;
    use crate::forward::testing::{
        assert_decision, fresh_peer, inbound, inbound_fw, make_tcp_packet_between, no_exit,
    };
    use crate::peers::PeerTable;
    use crate::stats::ForwardMetrics;
    use std::sync::atomic::AtomicBool;

    #[tokio::test]
    async fn v5_connection_sends_only_whole_packets() {
        use iroh::endpoint::{QuicTransportConfig, presets};
        use iroh::{Endpoint, RelayMode};
        use std::time::Duration;
        use tokio::time::timeout;

        async fn endpoint() -> Endpoint {
            Endpoint::builder(presets::N0)
                .alpns(vec![crate::transport::MESH_V5_ALPN.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .transport_config(
                    QuicTransportConfig::builder()
                        .initial_mtu(1200)
                        .mtu_discovery_config(None)
                        .build(),
                )
                .bind()
                .await
                .unwrap()
        }
        let a = endpoint().await;
        let b = endpoint().await;
        let (send, recv) = timeout(Duration::from_secs(5), async {
            tokio::join!(a.connect(b.addr(), crate::transport::MESH_V5_ALPN), async {
                b.accept().await.unwrap().await.unwrap()
            })
        })
        .await
        .unwrap();
        let send = send.unwrap();
        assert!(send.max_datagram_size().unwrap() < 1282);
        let a_ip = crate::membership::derive_ipv6(&a.id());
        let b_ip = crate::membership::derive_ipv6(&b.id());
        let peers = PeerTable::new();
        peers.add(b_ip, send.clone(), b.id(), "test");
        peers.note_receive_mtu(&b.id(), &send, crate::tun::TUN_MTU);
        let route = peers.lookup_v6(&b_ip).unwrap();
        let (feedback_tx, mut feedback_rx) = mpsc::channel(4);
        let fw = inbound_fw(Action::Allow, vec![]);
        let stats = Arc::new(ForwardMetrics::default());
        let ctx = SendCtx {
            active: &Arc::new(AtomicBool::new(true)),
            firewall: &fw,
            peers: &peers,
            stats: &stats,
            tun_tx: &feedback_tx,
        };
        let small = Bytes::from(make_tcp_packet_between(a_ip, b_ip, 22));
        let info = firewall::parse_packet_info(&small).unwrap();
        send_routed(&ctx, &route, &info, small.clone(), Admission::Firewall).await;
        let wire = timeout(Duration::from_secs(5), recv.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wire, tag_datagram(1, &small));

        let mut large = small.to_vec();
        large.resize(1280, 0);
        large[4..6].copy_from_slice(&1240u16.to_be_bytes());
        let info = firewall::parse_packet_info(&large).unwrap();
        send_routed(&ctx, &route, &info, Bytes::from(large), Admission::Firewall).await;
        let reply = feedback_rx.try_recv().expect("v5 sends a local PTB");
        assert_eq!(reply[40], 2);
        assert_eq!(
            &reply[44..48],
            &((send.max_datagram_size().unwrap() - TAG_LEN) as u32).to_be_bytes()
        );
        a.close().await;
        b.close().await;
    }

    #[test]
    fn inbound_oversized_datagram_dropped_as_malformed() {
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let peer = fresh_peer();
        let huge = vec![0u8; MAX_PEER_DATAGRAM + 1];
        assert_decision!(inbound(&huge, &fw, &no_exit(), &peer), DropMalformed);
    }
}
