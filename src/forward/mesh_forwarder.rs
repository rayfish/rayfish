//! Packets to one peer keep their order, and a packet the mesh cannot carry is
//! dropped here, never passed to the host.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use iroh::EndpointId;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use super::fragment_verdicts::FragmentVerdicts;
use super::lazy_dial::{LazyDialBuffers, MAX_IN_FLIGHT as LAZY_DIAL_MAX_IN_FLIGHT};
use super::send_path::{Admission, SendCtx, send_fragment, send_routed};
use crate::daemon::NetworkRegistry;
use crate::dns;
use crate::exit_node::{ExitClient, ExitContext, ipv4, is_transitable};
use crate::firewall::{self, SharedFirewall};
use crate::membership::is_overlay_ip;
use crate::peers::{DeviceUserMap, PeerRoute, PeerTable, RouteTarget};
use crate::stats::{DropReason, ForwardMetrics};

/// Magic DNS forwarding may await an upstream resolver.  Keep enough requests
/// in flight for normal browser parallelism while bounding task and socket use
/// when a local app floods the resolver address.
const DNS_QUERIES_MAX_IN_FLIGHT: usize = 64;

/// Shared data-plane handles threaded into every per-peer reader. All fields are
/// cheap `Clone` (channels and Arc-backed handles), so a reader is spawned with a
/// single bundle instead of six separate arguments. Built per spawn by
/// `NetworkRegistry::forward_ctx`.
pub struct ForwardCtx {
    pub firewall: SharedFirewall,
    /// Swappable sender cell for the TUN writer. Peer readers outlive TUN
    /// attach/detach cycles (the control plane stays up across a VPN toggle), so
    /// they resolve the current writer per packet through an `arc_swap` `Cache`
    /// over this cell rather than capturing one sender. After a detach +
    /// re-attach the cell points at the new writer, so a reader spawned during
    /// the first `up()` keeps forwarding after the next one. See
    /// [`DaemonState::attach_tun`].
    pub tun_tx: Arc<arc_swap::ArcSwap<mpsc::Sender<Bytes>>>,
    pub token: CancellationToken,
    pub stats: Arc<ForwardMetrics>,
    pub device_user_map: DeviceUserMap,
    /// Exit-node state for the inbound path: the gateway allow policy (consulted
    /// for any datagram bound for a non-overlay destination), our own exit
    /// selection (whose return traffic bypasses the anti-spoof check), and our mesh
    /// addresses.
    pub exit: ExitContext,
}

/// True when a parsed packet is a DNS query addressed to the magic resolver IP
/// ([`dns::MAGIC_DNS_V6`]), the only address the resolver answers on and the one
/// handed to the OS.
pub(crate) fn is_magic_dns(info: &firewall::PacketInfo) -> bool {
    matches!(info.protocol, 6 | 17)
        && info.dst_port == 53
        && info.dst_ip == IpAddr::V6(dns::MAGIC_DNS_V6)
}

/// Whether an outbound packet is a reason to bring idle mesh links back up, on
/// the platforms that suspend them. A kernel echo reply to a remote ping is not,
/// and neither is anything sent to the magic resolver, which answers on this
/// device. A packet to the address it resolves to wakes the mesh.
#[cfg(any(target_os = "android", target_os = "ios", test))]
fn is_mesh_demand(info: &firewall::PacketInfo) -> bool {
    info.dst_ip != IpAddr::V6(dns::MAGIC_DNS_V6)
        && !firewall::is_icmp_echo_reply(info.protocol, info.icmp_type)
}

/// The inputs and shared handles for one TUN forwarding loop.
pub(crate) struct MeshForwarder<R> {
    pub tun: R,
    pub local_ipv6: Ipv6Addr,
    pub peers: PeerTable,
    pub firewall: SharedFirewall,
    pub token: CancellationToken,
    pub active: Arc<AtomicBool>,
    pub stats: Arc<ForwardMetrics>,
    pub resolver: Arc<dns::resolver::Resolver>,
    pub tun_tx: mpsc::Sender<Bytes>,
    pub dialer: Option<Arc<NetworkRegistry>>,
}

struct PendingDials {
    buffered: LazyDialBuffers,
    in_flight: HashSet<EndpointId>,
    completed: mpsc::Receiver<(EndpointId, bool)>,
    notify: mpsc::Sender<(EndpointId, bool)>,
}

impl PendingDials {
    fn new() -> Self {
        let (notify, completed) = mpsc::channel(64);
        Self {
            buffered: LazyDialBuffers::default(),
            in_flight: HashSet::new(),
            completed,
            notify,
        }
    }
}

/// Main TUN read loop. Reads outgoing packets from the TUN device and sends each
/// to its peer over QUIC. When there is no live connection to the destination, an
/// on-demand node buffers the packet and dials the peer (see below); with no dialer
/// the packet is dropped.
///
/// On-demand lazy dial: the loop owns two maps, `buffered` (packets waiting for a
/// peer's connection to come up, per peer) and `in_flight` (peers currently being
/// dialed), plus an internal `done` channel. A packet to an unconnected roster
/// member is buffered and, if no dial is in flight for that peer, a dial is spawned
/// that reports back on `done`. When a dial completes the loop flushes that peer's
/// buffered packets over the now-live route (or drops them if the dial failed). The
/// dial itself runs off-loop, so a slow handshake never blocks forwarding.
impl<R: crate::tun::TunRead> MeshForwarder<R> {
    pub(crate) async fn run(self) -> Result<()> {
        self.run_with_pending(PendingDials::new()).await
    }

    async fn run_with_pending(self, pending: PendingDials) -> Result<()> {
        let Self {
            mut tun,
            local_ipv6,
            peers,
            firewall,
            token,
            active,
            stats,
            resolver,
            tun_tx,
            dialer,
        } = self;
        // On-demand lazy-dial state, owned by this loop (no shared/locked buffer).
        // `LazyDialBuffers` bounds retained bytes and packets both per peer and for
        // the whole daemon, so an offline route cannot make the forwarding task grow
        // without limit during a dial timeout.
        let PendingDials {
            mut buffered,
            mut in_flight,
            completed: mut done_rx,
            notify: done_tx,
        } = pending;
        let dns_queries = Arc::new(Semaphore::new(DNS_QUERIES_MAX_IN_FLIGHT));
        // Client-side exit-node selection (cheap Arc-backed clone), consulted for
        // internet-bound packets. Default (no selection) when there is no registry.
        let exit_client = dialer
            .as_ref()
            .map(|r| r.exit_client.clone())
            .unwrap_or_default();
        let ctx = SendCtx {
            active: &active,
            firewall: &firewall,
            peers: &peers,
            stats: &stats,
            tun_tx: &tun_tx,
        };
        let mut ip_fragments = FragmentVerdicts::default();
        loop {
            let pkt = tokio::select! {
                _ = token.cancelled() => return Ok(()),
                result = tun.read_packet() => match result {
                    Ok(pkt) => pkt,
                    // The reader lost one packet and can still read. Ending the
                    // loop here would stop all outbound traffic while the daemon
                    // and its links still looked healthy (#237).
                    Err(error) if error.is::<crate::tun::UnreadablePacket>() => {
                        tracing::debug!(%error, "dropping unreadable TUN packet");
                        stats.record_drop(DropReason::TunRead);
                        continue;
                    }
                    Err(error) => return Err(error),
                },
                Some((peer, connected)) = done_rx.recv() => {
                    in_flight.remove(&peer);
                    let pkts = buffered.take(&peer);
                    flush_or_drop(&ctx, &exit_client, connected, pkts).await;
                    continue;
                }
            };
            // Standby drains the owned TUN instead of closing its reader. A
            // pinned or stale OS route must not bypass the data-plane gate.
            if !active.load(Ordering::Acquire) {
                continue;
            }
            let n = pkt.len();
            if n == 0 {
                continue;
            }
            tracing::trace!(len = n, first_byte = pkt[0], "TUN read");
            // Router solicitations and MLD reports from the kernel's own IPv6
            // stack. Not traffic, and not a drop worth counting.
            if firewall::is_link_scoped_v6(&pkt) {
                continue;
            }
            let Some(info) = firewall::parse_packet_info(&pkt) else {
                // A UDP send past the TUN MTU arrives as kernel-made fragments.
                if let Some(f) = firewall::parse_ipv6_fragment(&pkt) {
                    send_fragment(&ctx, &exit_client, &mut ip_fragments, f, pkt).await;
                    continue;
                }
                // Not IP, truncated, or IPv6 with an extension-header chain the
                // parser refuses to walk. Counted rather than merely logged: a
                // silent drop reads as the link going quiet.
                tracing::debug!(len = n, "outbound packet not classifiable, dropping");
                stats.record_drop(DropReason::Malformed);
                continue;
            };
            // OS-owned tunnels can route self-traffic through their packet flow.
            // Deliver it unchanged so the local SSH listener can identify the
            // client socket. It has no remote peer or mesh SSH port translation.
            if info.src_ip == IpAddr::V6(local_ipv6) && info.dst_ip == IpAddr::V6(local_ipv6) {
                tokio::select! {
                    _ = token.cancelled() => return Ok(()),
                    result = tun_tx.send(pkt) => {
                        result.map_err(|_| anyhow::anyhow!("TUN writer stopped"))?;
                    }
                }
                continue;
            }
            // Android keeps the TUN, DNS, and file relay alive while mesh links
            // are idle.
            #[cfg(any(target_os = "android", target_os = "ios"))]
            if let Some(reg) = dialer.as_ref() {
                if is_mesh_demand(&info) {
                    reg.transport.record_outgoing_activity();
                    reg.wake_transport().await;
                } else if firewall::is_icmp_echo_reply(info.protocol, info.icmp_type)
                    && reg.transport.is_suspended()
                {
                    continue;
                }
            }
            // Kernel NAT returns IPv4 to a gateway-owned lease. Resolve the
            // authenticated peer before restoring its local client address.
            if let IpAddr::V4(dst) = info.dst_ip
                && ipv4::is_server_addr(dst)
            {
                let route = dialer.as_ref().and_then(|reg| {
                    let lease = reg.exit_server.ipv4.return_lease(dst)?;
                    let route = peers.route_on_network(&lease.peer, &lease.network)?;
                    let user = reg.device_user_map.resolve(&route.endpoint_id);
                    reg.exit_server
                        .allows(&lease.network, &user)
                        .then_some(route)
                });
                let Some(route) = route else {
                    stats.record_drop(DropReason::ExitDenied);
                    continue;
                };
                if !is_transitable(info.src_ip) {
                    stats.record_drop(DropReason::Spoof);
                    continue;
                }
                let Ok(pkt) = ipv4::rewrite(pkt, dst, ipv4::WIRE_CLIENT_ADDR) else {
                    stats.record_drop(DropReason::Malformed);
                    continue;
                };
                let info = firewall::PacketInfo {
                    dst_ip: IpAddr::V4(ipv4::WIRE_CLIENT_ADDR),
                    ..info
                };
                send_routed(&ctx, &route, &info, pkt, Admission::Firewall).await;
                continue;
            }
            if is_magic_dns(&info) {
                let Ok(permit) = Arc::clone(&dns_queries).try_acquire_owned() else {
                    stats.record_drop(DropReason::DnsConcurrency);
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                let tun_tx = tun_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    resolver.handle_tun_query(&pkt, &info, &tun_tx).await;
                });
                continue; // do not fall through to peer routing
            }
            if info.dst_ip == IpAddr::V6(dns::MAGIC_DNS_V6) {
                if let Some(reply) = dns::packet::build_echo_reply(&pkt, &info) {
                    tokio::select! {
                        _ = token.cancelled() => return Ok(()),
                        result = tun_tx.send(reply) => {
                            result.map_err(|_| anyhow::anyhow!("TUN writer stopped"))?;
                        }
                    }
                } else {
                    tracing::debug!(
                        protocol = info.protocol,
                        dst_port = info.dst_port,
                        icmp_type = info.icmp_type,
                        "unsupported or invalid packet addressed to local DNS resolver"
                    );
                }
                continue;
            }
            let Some(route) = resolve_send_route(&peers, &exit_client, info.dst_ip) else {
                // No live connection to this destination (direct or via the exit peer).
                // Dial the destination member itself for overlay traffic, or the
                // configured exit peer for internet-bound traffic. Only known roster
                // members are dialable.
                let target = dialer.as_ref().and_then(|reg| {
                    let dst = dial_dst(&exit_client, info.dst_ip)?;
                    reg.resolve_route(dst)
                });
                let (Some(reg), Some(target)) = (dialer.as_ref(), target) else {
                    tracing::debug!(
                        dst = %info.dst_ip,
                        protocol = info.protocol,
                        dst_port = info.dst_port,
                        icmp_type = info.icmp_type,
                        "no peer for dst"
                    );
                    stats.record_drop(DropReason::NoPeer);
                    continue;
                };

                let peer = target.endpoint_id;
                if !in_flight.contains(&peer) && in_flight.len() >= LAZY_DIAL_MAX_IN_FLIGHT {
                    stats.record_drop(DropReason::LazyDialConcurrency);
                    continue;
                }
                // Buffer a bounded beginning of the flow so its first packets aren't
                // lost once connected. A single dial per peer runs at a time
                // (in_flight dedup) and is bounded by LAZY_DIAL_TIMEOUT; on completion
                // `done` flushes the retained packets (success) or drops them
                // (timeout/failure). Once either retention budget is full, drop newest
                // rather than allowing an unreachable peer to accumulate unbounded
                // memory.
                if !buffered.push(peer, pkt) {
                    stats.record_drop(DropReason::LazyDialBufferFull);
                }

                if in_flight.insert(peer) {
                    let reg = Arc::clone(reg);
                    let done = done_tx.clone();
                    let active = Arc::clone(&active);
                    tokio::spawn(async move {
                        let connected = dial_for_traffic(&reg, target, &active).await;
                        let _ = done.send((peer, connected)).await;
                    });
                }

                continue;
            };
            send_routed(&ctx, &route, &info, pkt, Admission::Firewall).await;
        }
    }
}

/// Keep packets queued during backoff. Explicit probes bypass this delay.
async fn dial_for_traffic(
    reg: &Arc<NetworkRegistry>,
    mut target: RouteTarget,
    active: &AtomicBool,
) -> bool {
    let peer = target.endpoint_id;
    if let Some(delay) = reg.reachability.retry_delay(&peer, Duration::from_secs(1)) {
        tokio::select! {
            _ = reg.shutdown_token.cancelled() => return false,
            _ = tokio::time::sleep(delay) => {}
        }
        // The peer may have left or changed networks while we waited.
        let Some(fresh) = reg.resolve_route(IpAddr::V6(target.ipv6)) else {
            return false;
        };
        if fresh.endpoint_id != peer {
            return false;
        }
        target = fresh;
    }
    active.load(Ordering::Acquire) && reg.dial_target(&target).await
}

/// The mesh peer an outbound packet is sent to: the destination itself for overlay
/// traffic, the selected exit peer for internet-bound traffic. `None` when a packet
/// is internet-bound and no exit node is selected (it has nowhere to go).
fn dial_dst(exit: &ExitClient, dst: IpAddr) -> Option<IpAddr> {
    if is_overlay_ip(dst) {
        return Some(dst);
    }
    let selection = exit.selection()?;
    if !selection.carries.carries(dst) {
        return None;
    }
    Some(IpAddr::V6(selection.ipv6))
}

/// Resolve the live route to send an outbound packet over: the destination's own
/// mesh route for overlay traffic, or the configured exit peer's route for
/// internet-bound traffic. `None` when the packet can't be routed (no live
/// connection, or nothing to route it through).
pub(super) fn resolve_send_route(
    peers: &PeerTable,
    exit: &ExitClient,
    dst: IpAddr,
) -> Option<PeerRoute> {
    if is_overlay_ip(dst) {
        // Only the IPv6 half of the overlay carries traffic. An overlay IPv4
        // destination has no peer to route to and falls through to `None`, the
        // same as an unknown address.
        return match dst {
            IpAddr::V6(v6) => peers.lookup_v6(&v6),
            IpAddr::V4(_) => None,
        };
    }
    // Internet-bound: route it through the selected exit peer, pinned to the exit
    // network's handle (the network whose allow-list permits us).
    let sel = exit.selection()?;
    if !sel.carries.carries(dst) {
        return None;
    }
    peers.route_on_network(&sel.ipv6, &sel.network)
}

/// Flush packets buffered while a peer's on-demand connection came up. On success
/// each is re-routed and sent over the now-live connection (its route may differ
/// per packet, so look it up fresh); on failure they are dropped. Called by
/// [`MeshForwarder::run`] when a dial completes.
async fn flush_or_drop(
    ctx: &SendCtx<'_>,
    exit: &ExitClient,
    connected: bool,
    pkts: VecDeque<Bytes>,
) {
    // A completed dial may arrive after Down. Its retained packets must not
    // bypass the standby gate merely because the control-plane dial succeeded.
    if !ctx.active.load(Ordering::Acquire) {
        return;
    }
    if !connected {
        for _ in &pkts {
            ctx.stats.record_drop(DropReason::NoPeer);
        }
        return;
    }

    for pkt in pkts {
        let Some(info) = firewall::parse_packet_info(&pkt) else {
            ctx.stats.record_drop(DropReason::Malformed);
            continue;
        };

        let Some(route) = resolve_send_route(ctx.peers, exit, info.dst_ip) else {
            // The connection vanished between dialing and flushing (a racing
            // teardown); the flow's retransmit will re-drive it.
            ctx.stats.record_drop(DropReason::NoPeer);
            continue;
        };
        send_routed(ctx, &route, &info, pkt, Admission::Firewall).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::QuicEngine;
    use crate::exit_node::ExitClient;
    use crate::firewall::{self, Action, Direction, SharedFirewall};
    use crate::forward::datagram_tag::untag_datagram;
    use crate::forward::fragment;
    use crate::forward::peer_reader::spawn_peer_reader;
    use crate::forward::send_path::{Admission, SendCtx, prepare_datagrams, send_routed};
    use crate::forward::ssh_nat::SSH_PORT;
    use crate::forward::testing::{
        OTHER_V6, checksummed_tcp_v4, inbound_fw, make_tcp_packet_between, no_exit, tcp_csum_v6,
    };
    use crate::membership::{derive_ipv6, is_overlay_ip};
    use crate::peers::{DeviceUserMap, PeerTable, RouteTarget};
    use crate::stats::{DropReason, ForwardMetrics};
    use bytes::Bytes;
    use iroh::SecretKey;
    use smol_str::SmolStr;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::atomic::AtomicBool;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn self_packets_return_to_tun_without_ssh_translation_or_a_peer() {
        use std::time::Duration;
        use tokio::time::timeout;

        struct Reader(mpsc::Receiver<Bytes>);
        impl crate::tun::TunRead for Reader {
            async fn read_packet(&mut self) -> Result<Bytes> {
                self.0
                    .recv()
                    .await
                    .ok_or_else(|| anyhow::anyhow!("test reader closed"))
            }
        }
        let local_ipv6 = "200::1".parse().expect("local mesh address");
        let other = "200::2".parse().expect("other mesh address");
        let packet = Bytes::from(make_tcp_packet_between(local_ipv6, local_ipv6, SSH_PORT));
        let remote = Bytes::from(make_tcp_packet_between(local_ipv6, other, SSH_PORT));
        let (input, reader) = mpsc::channel(4);
        let (tun_tx, mut output) = mpsc::channel(4);
        let token = CancellationToken::new();
        let forwarder = MeshForwarder {
            tun: Reader(reader),
            active: Arc::new(AtomicBool::new(true)),
            local_ipv6,
            peers: PeerTable::default(),
            firewall: SharedFirewall::new(firewall::FirewallConfig::default()),
            token: token.clone(),
            stats: Arc::new(ForwardMetrics::default()),
            resolver: Arc::new(dns::resolver::Resolver::new(
                dns::HostnameTable::default(),
                dns::ReverseLookupTable::default(),
            )),
            tun_tx,
            dialer: None,
        };
        let task = tokio::spawn(forwarder.run());
        input.send(remote).await.expect("send remote packet");
        input.send(packet.clone()).await.expect("send self packet");
        assert_eq!(
            timeout(Duration::from_secs(1), output.recv())
                .await
                .expect("self packet delivered"),
            Some(packet)
        );
        assert!(
            output.try_recv().is_err(),
            "remote packet must not loop back"
        );
        token.cancel();
        task.await
            .expect("forwarder task")
            .expect("forwarder stops cleanly");
    }

    #[tokio::test]
    async fn fragmented_tcp_crosses_small_quic_path_and_keeps_policy_checks() {
        check_fragmented_tcp(1280, QuicEngine::Standalone).await;
    }

    #[tokio::test]
    async fn full_tun_mtu_crosses_small_quic_path_and_keeps_policy_checks() {
        check_fragmented_tcp(crate::tun::TUN_MTU as usize, QuicEngine::Standalone).await;
    }

    #[tokio::test]
    async fn fq_codel_preserves_fragmentation_firewall_and_lazy_dial_flush() {
        check_fragmented_tcp(crate::tun::TUN_MTU as usize, QuicEngine::FqCodel).await;
    }

    /// Exercise the production sender, lazy-dial batch flush and receiver over
    /// real QUIC, with discovery disabled so full IP packets need fragmentation
    /// even on loopback.
    async fn check_fragmented_tcp(packet_len: usize, cc: QuicEngine) {
        use iroh::endpoint::{QuicTransportConfig, presets};
        use iroh::{Endpoint, RelayMode};
        use std::time::{Duration, Instant};
        use tokio::time::timeout;

        async fn endpoint(cc: QuicEngine) -> Endpoint {
            Endpoint::builder(presets::N0)
                .alpns(vec![crate::transport::mesh_alpn()])
                .relay_mode(RelayMode::Disabled)
                .transport_config(
                    QuicTransportConfig::builder()
                        .initial_mtu(1200)
                        .datagram_send_buffer_size(crate::transport::datagram_send_buffer_size(cc))
                        .mtu_discovery_config(None)
                        .build(),
                )
                .bind()
                .await
                .unwrap()
        }
        let a = endpoint(cc).await;
        let b = endpoint(cc).await;
        let connect = async {
            let alpn = crate::transport::mesh_alpn();
            let (send, recv) = tokio::join!(a.connect(b.addr(), &alpn), async {
                b.accept().await.unwrap().await.unwrap()
            },);
            (send.unwrap(), recv)
        };
        let (send, recv) = timeout(Duration::from_secs(5), connect).await.unwrap();
        assert!(send.max_datagram_size().unwrap() < 1282);
        let a_ip = crate::membership::derive_ipv6(&a.id());
        let b_ip = crate::membership::derive_ipv6(&b.id());
        let sender_peers = PeerTable::new().with_engine(cc);
        sender_peers.add(b_ip, send.clone(), b.id(), "test");
        sender_peers.note_receive_mtu(&b.id(), &send, crate::tun::TUN_MTU);
        let receiver_peers = PeerTable::new();
        receiver_peers.set_local_mtu(crate::tun::TUN_MTU);
        receiver_peers.add(a_ip, recv.clone(), a.id(), "test");
        receiver_peers.add_inbound_handle_by_id(&a.id(), &recv, 1, SmolStr::new("test"));

        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let (feedback_tx, mut feedback_rx) = mpsc::channel(16);
        let stats = Arc::new(ForwardMetrics::default());
        let send_stats = Arc::new(ForwardMetrics::default());
        receiver_peers.add(a_ip, recv.clone(), a.id(), "z-allowed");
        sender_peers.add(b_ip, send.clone(), b.id(), "z-allowed");
        let rule = firewall::FirewallRule {
            direction: Direction::In,
            action: Action::Allow,
            protocol: firewall::Protocol::Any,
            port: None,
            peer: firewall::PeerFilter::Identity(a.id()),
            network: Some("z-allowed".to_string()),
            origin: firewall::RuleOrigin::Local,
        };
        let firewall = inbound_fw(Action::Deny, vec![rule.clone()]);
        let token = CancellationToken::new();
        let reader = spawn_peer_reader(
            recv.clone(),
            a.id(),
            receiver_peers.clone(),
            ForwardCtx {
                firewall: firewall.clone(),
                tun_tx: Arc::new(arc_swap::ArcSwap::from_pointee(tun_tx)),
                token: token.clone(),
                stats: Arc::clone(&stats),
                device_user_map: DeviceUserMap::new(),
                exit: no_exit(),
            },
        );
        let sender_fw = SharedFirewall::new(firewall::FirewallConfig {
            default_inbound: Action::Deny,
            default_outbound: Action::Deny,
            rules: vec![firewall::FirewallRule {
                direction: Direction::Out,
                peer: firewall::PeerFilter::Identity(b.id()),
                ..rule
            }],
            ..Default::default()
        });
        let ctx = SendCtx {
            active: &Arc::new(AtomicBool::new(true)),
            firewall: &sender_fw,
            peers: &sender_peers,
            stats: &send_stats,
            tun_tx: &feedback_tx,
        };
        let route = sender_peers.lookup_v6(&b_ip).unwrap();
        assert_eq!(
            route.network, "test",
            "transport uses a different network than the rule"
        );
        let mut packet = make_tcp_packet_between(a_ip, b_ip, 22);
        packet.resize(packet_len, 0x5a);
        packet[4..6].copy_from_slice(&((packet_len - 40) as u16).to_be_bytes());
        packet[52] = 0x50; // TCP data offset
        packet[53] = 0x18; // PSH + ACK
        let checksum = tcp_csum_v6(&packet);
        packet[56..58].copy_from_slice(&checksum.to_be_bytes());
        let packet = Bytes::from(packet);
        let info = firewall::parse_packet_info(&packet).unwrap();
        send_routed(&ctx, &route, &info, packet.clone(), Admission::Firewall).await;
        assert_eq!(
            timeout(Duration::from_secs(5), tun_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            packet
        );
        assert!(
            feedback_rx.try_recv().is_err(),
            "no sub-1280 PTB is injected"
        );

        // The on-demand backlog mixes small and fragmented packets. Counters must
        // still count IP packets, not individual fragments.
        let small = Bytes::from(make_tcp_packet_between(a_ip, b_ip, 22));
        flush_or_drop(
            &ctx,
            &ExitClient::default(),
            true,
            VecDeque::from([small.clone(), packet.clone(), small.clone()]),
        )
        .await;
        for expected in [&small, &packet, &small] {
            assert_eq!(
                &timeout(Duration::from_secs(5), tun_rx.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                expected
            );
        }
        let sent = send_stats.snapshot(Instant::now());
        let received = stats.snapshot(Instant::now());
        assert_eq!(sent.packets_tx, 4);
        assert_eq!(received.packets_rx, 4);
        assert_eq!(sent.bytes_tx, (packet.len() * 2 + small.len() * 2) as u64);
        assert_eq!(received.bytes_rx, sent.bytes_tx);

        // A cached route must not keep an allow rule effective after membership
        // ends. The transport network still exists at both ends.
        sender_peers.remove_peer_from_network(&b_ip, "z-allowed");
        assert!(
            prepare_datagrams(&ctx, &route, &info, packet.clone(), Admission::Firewall)
                .await
                .is_none()
        );
        let reset = crate::reject::build_reject(&packet, &info).expect("denied SSH has a reset");
        assert_eq!(feedback_rx.try_recv().expect("local SSH reset"), reset);
        sender_peers.add(b_ip, send.clone(), b.id(), "z-allowed");
        receiver_peers.remove_peer_from_network(&a_ip, "z-allowed");
        send_routed(&ctx, &route, &info, packet.clone(), Admission::Firewall).await;
        timeout(Duration::from_secs(5), async {
            while stats.drop_count(DropReason::Firewall) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(tun_rx.try_recv().is_err());
        let wire = timeout(Duration::from_secs(5), send.read_datagram())
            .await
            .expect("remote SSH reset arrives")
            .expect("read remote SSH reset");
        assert_eq!(untag_datagram(&wire).expect("tagged SSH reset").1, reset);
        receiver_peers.add(a_ip, recv.clone(), a.id(), "z-allowed");

        if packet_len > usize::from(crate::tun::MIN_TUN_MTU) {
            // A smaller receive limit takes effect even on an already-cached
            // route. Feedback reaches the local host without sending the packet.
            sender_peers.note_receive_mtu(&b.id(), &send, crate::tun::MIN_TUN_MTU);
            send_routed(&ctx, &route, &info, packet.clone(), Admission::Firewall).await;
            let reply = feedback_rx
                .try_recv()
                .expect("local PTB for a smaller peer");
            assert_eq!(reply[40], 2); // ICMPv6 Packet Too Big
            assert_eq!(&reply[44..48], &1280u32.to_be_bytes());
            assert!(tun_rx.try_recv().is_err());

            // Simulate a TUN reattach while old 1500-byte packets are still in
            // flight. The receiver must return a tagged, fragmented PTB rather
            // than inject an oversized packet into the smaller TUN.
            receiver_peers.set_local_mtu(crate::tun::MIN_TUN_MTU);
            let encoded = fragment::encode(1, &packet, send.max_datagram_size().unwrap()).unwrap();
            send.send_many_datagrams(encoded.datagrams()).unwrap();
            let reply = timeout(Duration::from_secs(5), async {
                let mut reassembly = fragment::Reassembler::default();
                loop {
                    let wire = send.read_datagram().await.unwrap();
                    assert_eq!(untag_datagram(&wire).unwrap().0, 1);
                    if let Some(reply) = reassembly
                        .accept(wire, tokio::time::Instant::now())
                        .unwrap()
                    {
                        break reply;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(reply[40], 2);
            assert_eq!(&reply[44..48], &1280u32.to_be_bytes());
            assert!(tun_rx.try_recv().is_err());

            // The sender can still deliver a packet at the fallback MTU.
            let mut smaller = packet[..1280].to_vec();
            smaller[4..6].copy_from_slice(&1240u16.to_be_bytes());
            smaller[56..58].fill(0);
            let checksum = tcp_csum_v6(&smaller);
            smaller[56..58].copy_from_slice(&checksum.to_be_bytes());
            let smaller = Bytes::from(smaller);
            let info = firewall::parse_packet_info(&smaller).unwrap();
            send_routed(&ctx, &route, &info, smaller.clone(), Admission::Firewall).await;
            assert_eq!(
                timeout(Duration::from_secs(5), tun_rx.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                smaller
            );
        }

        // Reassembled packets still face source validation and the firewall.
        let mut spoofed = packet.to_vec();
        spoofed[8..24].copy_from_slice(&OTHER_V6.octets());
        let spoofed = fragment::encode(1, &spoofed, send.max_datagram_size().unwrap()).unwrap();
        send.send_many_datagrams(spoofed.datagrams()).unwrap();
        firewall.update(firewall::FirewallConfig {
            default_inbound: Action::Deny,
            default_outbound: Action::Allow,
            ..Default::default()
        });
        // Use a new source port to avoid the earlier flow's conntrack allowance.
        let mut denied = packet.to_vec();
        denied[40..42].copy_from_slice(&54321u16.to_be_bytes());
        let denied = fragment::encode(1, &denied, send.max_datagram_size().unwrap()).unwrap();
        send.send_many_datagrams(denied.datagrams()).unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = stats.snapshot(Instant::now());
                let count = |name| snapshot.drops.iter().find(|(n, _)| n == name).unwrap().1;
                if count("Spoof") >= 1 && count("Firewall") >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(tun_rx.try_recv().is_err());

        token.cancel();
        reader.await.unwrap();
        a.close().await;
        b.close().await;
    }

    #[test]
    fn magic_dns_predicate_matches_only_magic_ip_port_53() {
        let mk = |ip: IpAddr, port: u16| firewall::PacketInfo {
            src_ip: "200::5".parse().unwrap(),
            dst_ip: ip,
            protocol: 17,
            src_port: 50000,
            dst_port: port,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        assert!(is_magic_dns(&mk(IpAddr::V6(crate::dns::MAGIC_DNS_V6), 53)));
        assert!(!is_magic_dns(&mk(IpAddr::V6(crate::dns::MAGIC_DNS_V6), 80)));
        assert!(!is_magic_dns(&mk("200::9".parse().unwrap(), 53)));
        // The old v4 magic address is nobody's resolver now.
        assert!(!is_magic_dns(&mk("100.100.100.53".parse().unwrap(), 53)));
    }

    #[tokio::test]
    async fn traffic_waits_after_failure_and_rechecks_the_roster() {
        let tmp = tempfile::tempdir().unwrap();
        let (_endpoint, registry) = crate::daemon::testing::test_registry(tmp.path()).await;
        let peer = SecretKey::generate().public();
        let target = RouteTarget {
            endpoint_id: peer,
            ipv6: derive_ipv6(&peer),
            networks: vec!["removed".into()],
        };
        let active = AtomicBool::new(true);
        tokio::time::pause();
        registry.route_map.sync_add("removed", target.ipv6, peer);
        registry.reachability.note_fail(peer);
        let mut retry = std::pin::pin!(dial_for_traffic(&registry, target, &active));
        assert!(futures::poll!(&mut retry).is_pending());
        registry.route_map.remove_network("removed");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!retry.await);
        assert_eq!(registry.transport.stats.lazy_dials.get(), 0);
        tokio::time::resume();
    }

    #[test]
    fn a_dns_query_does_not_wake_idle_links() {
        let packet = |dst: Ipv6Addr, protocol, dst_port| firewall::PacketInfo {
            src_ip: IpAddr::V6("200::1".parse().unwrap()),
            dst_ip: IpAddr::V6(dst),
            protocol,
            src_port: 50000,
            dst_port,
            tcp_flags: 0,
            icmp_type: 0,
            icmp_id: 0,
            transport_offset: 40,
        };
        assert!(!is_mesh_demand(&packet(dns::MAGIC_DNS_V6, 17, 53)));
        // A SYN to a peer, on any port, is demand.
        let peer: Ipv6Addr = "200::7".parse().unwrap();
        for port in [22, 53] {
            assert!(is_mesh_demand(&packet(peer, 6, port)));
        }
    }

    mod mock_tun {
        //! Tier 1 data-path tests: inject IP packets into the production TUN read loop
        //! and observe real local QUIC datagrams or writes to an in-memory TUN. Minimal
        //! endpoints have no relay or discovery service; no OS TUN or root is needed.
        //! Run with `cargo -q test -p rayfish --lib forward::mock_tun_tests`.
        use super::super::*;
        use crate::config::QuicEngine;
        use crate::firewall::{
            Action, Direction, FirewallConfig, FirewallRule, PeerFilter, Protocol,
        };
        use crate::forward::datagram_tag::untag_datagram;
        use crate::forward::{
            SSH_PORT, TAG_LEN, fragment, spawn_peer_reader, spawn_tun_writer, tag_datagram,
        };
        use crate::membership::derive_ipv6;
        use crate::tun::{TUN_MTU, TunRead, TunWrite, UnreadablePacket};
        use futures::FutureExt;
        use iroh::Endpoint;
        use iroh::endpoint::{Connection, QuicTransportConfig, presets};
        use simple_dns::{CLASS, Name, Packet, QTYPE, Question, RCODE, TYPE};
        use smol_str::SmolStr;
        use std::time::Duration;
        use tokio::sync::oneshot;
        use tokio::task::JoinHandle;
        use tokio::time::timeout;

        const DEADLINE: Duration = Duration::from_secs(5);
        const ENGINES: [QuicEngine; 2] = [QuicEngine::Standalone, QuicEngine::FqCodel];

        enum Input {
            Packet(Bytes),
            Error(anyhow::Error),
            Processed(oneshot::Sender<()>),
        }

        struct FakeTunReader {
            input: mpsc::Receiver<Input>,
            read_started: mpsc::Sender<()>,
        }

        impl TunRead for FakeTunReader {
            async fn read_packet(&mut self) -> Result<Bytes> {
                // Only two read entries are needed for completion barriers. Tests not
                // observing the monitor deliberately discard further notifications.
                let _ = self.read_started.try_send(());
                loop {
                    match self.input.recv().await {
                        Some(Input::Packet(packet)) => return Ok(packet),
                        Some(Input::Error(error)) => return Err(error),
                        // The loop asks for its next packet only after processing the
                        // preceding one. This acknowledges admission/drop decisions,
                        // not asynchronous QUIC delivery, without a timing assertion.
                        Some(Input::Processed(done)) => done.send(()).expect("waiting test"),
                        None => anyhow::bail!("mock TUN input closed"),
                    }
                }
            }
        }

        struct FakeTunWriter(mpsc::Sender<Bytes>);

        impl TunWrite for FakeTunWriter {
            async fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
                self.0.send(Bytes::copy_from_slice(packet)).await?;
                Ok(())
            }
        }

        struct Peer {
            endpoint: Endpoint,
            local_conn: Connection,
            remote_conn: Connection,
            ipv6: Ipv6Addr,
        }

        struct Harness {
            endpoint: Endpoint,
            local_ipv6: Ipv6Addr,
            peers: Vec<Peer>,
            table: PeerTable,
            firewall: SharedFirewall,
            stats: Arc<ForwardMetrics>,
            active: Arc<AtomicBool>,
            exit: ExitContext,
            reads_started: mpsc::Receiver<()>,
            dial_completed: mpsc::Sender<(EndpointId, bool)>,
            input: Option<mpsc::Sender<Input>>,
            output: mpsc::Receiver<Bytes>,
            tun_tx: mpsc::Sender<Bytes>,
            token: CancellationToken,
            forwarder: Option<JoinHandle<Result<()>>>,
            readers: Vec<JoinHandle<()>>,
            writer: JoinHandle<()>,
        }

        impl Harness {
            async fn new(engine: QuicEngine, peer_count: usize, config: FirewallConfig) -> Self {
                Self::prepared(engine, peer_count, config, |_, _, _| {}).await
            }

            async fn prepared(
                engine: QuicEngine,
                peer_count: usize,
                config: FirewallConfig,
                before_start: impl FnOnce(Ipv6Addr, &[Peer], &mut PendingDials),
            ) -> Self {
                let endpoint = test_endpoint(engine).await;
                let local_ipv6 = derive_ipv6(&endpoint.id());
                let table = PeerTable::new().with_engine(engine);
                table.set_local_mtu(TUN_MTU);
                let firewall = SharedFirewall::new(config);
                let stats = Arc::new(ForwardMetrics::default());
                let token = CancellationToken::new();
                let (input, packets) = mpsc::channel(16);
                let (read_started, reads_started) = mpsc::channel(2);
                let active = Arc::new(AtomicBool::new(true));
                let (tun_tx, tun_rx) = mpsc::channel(16);
                let (written, output) = mpsc::channel(16);
                let writer = spawn_tun_writer(
                    FakeTunWriter(written),
                    tun_rx,
                    Arc::clone(&active),
                    Arc::clone(&stats),
                );
                // Shared by every reader, so a test can select an exit after start.
                let exit = ExitContext {
                    my_v6: local_ipv6,
                    ..Default::default()
                };
                let mut peers = Vec::new();
                let mut readers = Vec::new();
                for _ in 0..peer_count {
                    let remote = test_endpoint(engine).await;
                    let alpn = crate::transport::mesh_alpn();
                    let (local_conn, remote_conn) = timeout(DEADLINE, async {
                        tokio::join!(endpoint.connect(remote.addr(), &alpn), async {
                            remote
                                .accept()
                                .await
                                .expect("incoming connection")
                                .await
                                .expect("QUIC handshake")
                        })
                    })
                    .await
                    .expect("local QUIC handshake deadline");
                    let local_conn = local_conn.expect("connect to local peer");
                    let ipv6 = derive_ipv6(&remote.id());
                    table.add(ipv6, local_conn.clone(), remote.id(), "mesh");
                    table.note_receive_mtu(&remote.id(), &local_conn, TUN_MTU);
                    table.add_inbound_handle_by_id(
                        &remote.id(),
                        &local_conn,
                        1,
                        SmolStr::new("mesh"),
                    );
                    readers.push(spawn_peer_reader(
                        local_conn.clone(),
                        remote.id(),
                        table.clone(),
                        ForwardCtx {
                            firewall: firewall.clone(),
                            tun_tx: Arc::new(arc_swap::ArcSwap::from_pointee(tun_tx.clone())),
                            token: token.clone(),
                            stats: Arc::clone(&stats),
                            device_user_map: DeviceUserMap::new(),
                            exit: exit.clone(),
                        },
                    ));
                    peers.push(Peer {
                        endpoint: remote,
                        local_conn,
                        remote_conn,
                        ipv6,
                    });
                }
                let mut pending = PendingDials::new();
                before_start(local_ipv6, &peers, &mut pending);
                let dial_completed = pending.notify.clone();
                let forwarder = tokio::spawn(
                    MeshForwarder {
                        tun: FakeTunReader {
                            input: packets,
                            read_started,
                        },
                        active: Arc::clone(&active),
                        local_ipv6,
                        peers: table.clone(),
                        firewall: firewall.clone(),
                        token: token.clone(),
                        stats: Arc::clone(&stats),
                        resolver: Arc::new(dns::resolver::Resolver::new(
                            dns::HostnameTable::default(),
                            dns::ReverseLookupTable::default(),
                        )),
                        tun_tx: tun_tx.clone(),
                        dialer: None,
                    }
                    .run_with_pending(pending),
                );
                Self {
                    endpoint,
                    local_ipv6,
                    peers,
                    table,
                    firewall,
                    stats,
                    active,
                    exit,
                    reads_started,
                    dial_completed,
                    input: Some(input),
                    output,
                    tun_tx,
                    token,
                    forwarder: Some(forwarder),
                    readers,
                    writer,
                }
            }

            async fn inject(&self, packet: Bytes) {
                self.read(Input::Packet(packet)).await;
            }

            /// Fails the loop's next TUN read with `error`. Only for errors the loop
            /// survives: it acknowledges by asking for the read after.
            async fn inject_error(&self, error: anyhow::Error) {
                self.read(Input::Error(error)).await;
            }

            async fn read(&self, read: Input) {
                let input = self.input.as_ref().expect("open mock TUN");
                input.send(read).await.expect("inject read");
                let (done, processed) = oneshot::channel();
                input
                    .send(Input::Processed(done))
                    .await
                    .expect("queue processing acknowledgement");
                timeout(DEADLINE, processed)
                    .await
                    .expect("forwarder processes packet")
                    .expect("processing acknowledgement");
            }

            async fn receive_peer(&self, index: usize, expected: &Bytes) -> usize {
                timeout(DEADLINE, async {
                    let mut reassembly = fragment::Reassembler::default();
                    let mut frames = 0;
                    loop {
                        let wire = self.peers[index]
                            .remote_conn
                            .read_datagram()
                            .await
                            .expect("peer datagram");
                        assert_eq!(untag_datagram(&wire).expect("tagged packet").0, 1);
                        frames += 1;
                        if let Some(packet) = reassembly
                            .accept(wire, tokio::time::Instant::now())
                            .expect("valid mesh framing")
                        {
                            assert_eq!(
                                &packet, expected,
                                "packet reaches its intended peer unchanged"
                            );
                            return frames;
                        }
                    }
                })
                .await
                .expect("packet reaches peer")
            }

            fn inject_peer(&self, index: usize, packet: &Bytes) {
                self.peers[index]
                    .remote_conn
                    .send_datagram(tag_datagram(1, packet))
                    .expect("inject peer packet");
            }

            async fn receive_tun(&mut self) -> Bytes {
                timeout(DEADLINE, self.output.recv())
                    .await
                    .expect("packet reaches TUN writer")
                    .expect("open mock writer")
            }

            async fn dropped(&self, reason: DropReason, count: u64) {
                timeout(DEADLINE, async {
                    while self.stats.drop_count(reason) < count {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("peer reader records drop");
                assert_eq!(self.stats.drop_count(reason), count);
            }

            async fn shutdown(mut self) {
                self.token.cancel();
                if let Some(task) = self.forwarder.take() {
                    timeout(DEADLINE, task)
                        .await
                        .expect("forwarder stops")
                        .expect("forwarder task")
                        .expect("clean cancellation");
                }
                for reader in self.readers {
                    timeout(DEADLINE, reader)
                        .await
                        .expect("peer reader stops")
                        .expect("peer reader task");
                }
                drop(self.tun_tx);
                timeout(DEADLINE, self.writer)
                    .await
                    .expect("TUN writer drains and stops")
                    .expect("TUN writer task");
                for peer in self.peers {
                    peer.endpoint.close().await;
                }
                self.endpoint.close().await;
            }
        }

        async fn test_endpoint(engine: QuicEngine) -> Endpoint {
            Endpoint::builder(presets::Minimal)
                .alpns(vec![crate::transport::mesh_alpn()])
                .transport_config(
                    QuicTransportConfig::builder()
                        .initial_mtu(1200)
                        .mtu_discovery_config(None)
                        .datagram_send_buffer_size(crate::transport::datagram_send_buffer_size(
                            engine,
                        ))
                        .build(),
                )
                .bind()
                .await
                .expect("bind local peer")
        }

        fn policy(outbound: Action, rules: Vec<FirewallRule>) -> FirewallConfig {
            firewall::testing::config(Action::Deny, outbound, rules)
        }

        fn rule(
            direction: Direction,
            action: Action,
            port: u16,
            peer: PeerFilter,
            network: Option<&str>,
        ) -> FirewallRule {
            FirewallRule {
                network: network.map(str::to_owned),
                ..firewall::testing::rule(
                    direction,
                    action,
                    Protocol::Tcp,
                    Some((port, port)),
                    peer,
                )
            }
        }

        fn packet(
            proto: u8,
            src: Ipv6Addr,
            dst: Ipv6Addr,
            src_port: u16,
            dst_port: u16,
            flags: u8,
            len: usize,
        ) -> Bytes {
            let header = if proto == 6 { 20 } else { 8 };
            assert!(len >= 40 + header);
            let mut packet = vec![0xa5; len];
            packet[..40 + header].fill(0);
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
            packet[6] = proto;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
            packet[40..42].copy_from_slice(&src_port.to_be_bytes());
            packet[42..44].copy_from_slice(&dst_port.to_be_bytes());
            let checksum_offset = if proto == 6 {
                packet[52] = 0x50;
                packet[53] = flags;
                packet[54..56].copy_from_slice(&4096u16.to_be_bytes());
                56
            } else {
                packet[44..46].copy_from_slice(&((len - 40) as u16).to_be_bytes());
                46
            };
            let checksum = raw_ipv6_checksum(&packet);
            let checksum = if checksum == 0 { 0xffff } else { checksum };
            packet[checksum_offset..checksum_offset + 2].copy_from_slice(&checksum.to_be_bytes());
            Bytes::from(packet)
        }

        fn raw_ipv6_checksum(packet: &[u8]) -> u16 {
            let addr = |range: std::ops::Range<usize>| {
                Ipv6Addr::from(<[u8; 16]>::try_from(&packet[range]).unwrap())
            };
            crate::reject::ipv6_checksum(&addr(8..24), &addr(24..40), packet[6], &packet[40..])
        }

        #[tokio::test]
        async fn resolver_echo_and_dns_are_answered_locally_without_a_peer() {
            for engine in ENGINES {
                let mut h = Harness::new(engine, 0, policy(Action::Deny, vec![])).await;
                let magic = dns::MAGIC_DNS_V6;
                let payload = b"\x12\x34\x00\x01resolver-probe";
                let mut echo = vec![0; 44 + payload.len()];
                echo[0] = 0x60;
                let payload_len = u16::try_from(echo.len() - 40).unwrap();
                echo[4..6].copy_from_slice(&payload_len.to_be_bytes());
                echo[6] = 58;
                echo[7] = 64;
                echo[8..24].copy_from_slice(&h.local_ipv6.octets());
                echo[24..40].copy_from_slice(&magic.octets());
                echo[40] = 128;
                echo[44..].copy_from_slice(payload);
                let checksum = raw_ipv6_checksum(&echo);
                echo[42..44].copy_from_slice(&checksum.to_be_bytes());
                h.inject(Bytes::from(echo)).await;
                let reply = h.receive_tun().await;
                let info = firewall::parse_packet_info(&reply).unwrap();
                assert_eq!(info.src_ip, IpAddr::V6(magic));
                assert_eq!(info.dst_ip, IpAddr::V6(h.local_ipv6));
                assert_eq!(info.icmp_type, 129);
                assert_eq!(&reply[44..], payload);
                assert_eq!(raw_ipv6_checksum(&reply), 0);

                let mut query = Packet::new_query(123);
                query.questions.push(Question::new(
                    Name::new("missing.test-network.ray").unwrap(),
                    QTYPE::TYPE(TYPE::AAAA),
                    CLASS::IN.into(),
                    false,
                ));
                let body = query.build_bytes_vec().unwrap();
                let mut udp =
                    packet(17, h.local_ipv6, magic, 50000, 53, 0, 48 + body.len()).to_vec();
                udp[48..].copy_from_slice(&body);
                udp[46..48].fill(0);
                let checksum = raw_ipv6_checksum(&udp);
                udp[46..48].copy_from_slice(&checksum.to_be_bytes());
                h.inject(Bytes::from(udp)).await;
                let reply = h.receive_tun().await;
                let info = firewall::parse_packet_info(&reply).unwrap();
                assert_eq!(info.src_port, 53);
                assert_eq!(info.dst_port, 50000);
                assert_eq!(raw_ipv6_checksum(&reply), 0);
                let response = Packet::parse(&reply[48..]).unwrap();
                assert_eq!(response.id(), query.id());
                assert_eq!(response.rcode(), RCODE::NameError);

                h.inject(packet(6, h.local_ipv6, magic, 50001, 53, 2, 60))
                    .await;
                let reply = h.receive_tun().await;
                let info = firewall::parse_packet_info(&reply).unwrap();
                assert_eq!(info.src_port, 53);
                assert_eq!(info.dst_port, 50001);
                assert_ne!(info.tcp_flags & 0x04, 0, "TCP DNS is explicitly refused");
                assert_eq!(raw_ipv6_checksum(&reply), 0);

                h.inject(packet(17, h.local_ipv6, magic, 50002, 54, 0, 48))
                    .await;
                assert_eq!(h.stats.drop_count(DropReason::NoPeer), 0);
                assert_eq!(h.stats.packets_tx.get(), 0);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn standby_drops_outbound_packets_and_the_same_reader_resumes() {
            for engine in ENGINES {
                let h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                h.active.store(false, Ordering::Release);
                let blocked = packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 443, 2, 60);
                h.inject(blocked).await;
                assert_eq!(h.stats.packets_tx.get(), 0);
                assert!(
                    h.peers[0]
                        .remote_conn
                        .read_datagram()
                        .now_or_never()
                        .is_none()
                );
                assert!(!h.forwarder.as_ref().unwrap().is_finished());

                h.active.store(true, Ordering::Release);
                let resumed = packet(6, h.local_ipv6, h.peers[0].ipv6, 50001, 8443, 2, 60);
                h.inject(resumed.clone()).await;
                h.receive_peer(0, &resumed).await;
                assert_eq!(h.stats.packets_tx.get(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn a_lazy_dial_completion_drops_its_backlog_during_standby() {
            for engine in ENGINES {
                let mut h = Harness::prepared(
                    engine,
                    1,
                    policy(Action::Allow, vec![]),
                    |local, peers, pending| {
                        let peer = &peers[0];
                        pending.in_flight.insert(peer.endpoint.id());
                        assert!(pending.buffered.push(
                            peer.endpoint.id(),
                            packet(6, local, peer.ipv6, 50000, 443, 2, 60)
                        ));
                    },
                )
                .await;
                h.active.store(false, Ordering::Release);
                timeout(DEADLINE, h.reads_started.recv())
                    .await
                    .unwrap()
                    .unwrap();
                h.dial_completed
                    .send((h.peers[0].endpoint.id(), true))
                    .await
                    .unwrap();
                // The next read begins only after the completion branch has drained
                // the saved packets. No sleep or absence-by-timeout assertion is used.
                timeout(DEADLINE, h.reads_started.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(h.stats.packets_tx.get(), 0);
                assert!(
                    h.peers[0]
                        .remote_conn
                        .read_datagram()
                        .now_or_never()
                        .is_none()
                );

                h.active.store(true, Ordering::Release);
                let resumed = packet(6, h.local_ipv6, h.peers[0].ipv6, 50001, 8443, 2, 60);
                h.inject(resumed.clone()).await;
                h.receive_peer(0, &resumed).await;
                assert_eq!(
                    h.stats.packets_tx.get(),
                    1,
                    "old backlog must never flush after reactivation"
                );
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn standby_does_not_hide_a_genuine_tun_read_failure() {
            let mut h =
                Harness::new(QuicEngine::Standalone, 0, policy(Action::Allow, vec![])).await;
            h.active.store(false, Ordering::Release);
            h.input
                .as_ref()
                .unwrap()
                .send(Input::Error(
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "example adapter removed",
                    )
                    .into(),
                ))
                .await
                .unwrap();
            let error = timeout(DEADLINE, h.forwarder.take().unwrap())
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(error.to_string().contains("example adapter removed"));
            h.shutdown().await;
        }

        #[tokio::test]
        async fn outbound_loop_routes_each_destination_and_counts_unknown_peers() {
            for engine in ENGINES {
                let h = Harness::new(engine, 2, policy(Action::Allow, vec![])).await;
                let unknown = derive_ipv6(&iroh::SecretKey::from([255; 32]).public());
                assert!(h.table.lookup_v6(&unknown).is_none());
                h.inject(packet(6, h.local_ipv6, unknown, 50000, 443, 2, 60))
                    .await;
                assert_eq!(h.stats.drop_count(DropReason::NoPeer), 1);
                for index in [1, 0] {
                    let packet = packet(6, h.local_ipv6, h.peers[index].ipv6, 50000, 443, 2, 60);
                    h.inject(packet.clone()).await;
                    h.receive_peer(index, &packet).await;
                }
                assert_eq!(h.stats.packets_tx.get(), 2);
                assert_eq!(h.stats.bytes_tx.get(), 120);
                assert_eq!(h.stats.total_drops(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn outbound_deny_blocks_the_matching_port_and_keeps_other_traffic() {
            for engine in ENGINES {
                let rules = vec![rule(
                    Direction::Out,
                    Action::Deny,
                    443,
                    PeerFilter::Any,
                    None,
                )];
                let mut h = Harness::new(engine, 1, policy(Action::Allow, rules)).await;
                h.inject(packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 443, 2, 60))
                    .await;
                assert_eq!(h.stats.drop_count(DropReason::Firewall), 1);
                assert_eq!(h.stats.packets_tx.get(), 0);
                // A refused outbound SYN must not open a return-traffic allowance.
                let reply = packet(6, h.peers[0].ipv6, h.local_ipv6, 443, 50000, 0x12, 60);
                h.inject_peer(0, &reply);
                h.dropped(DropReason::Firewall, 2).await;
                assert_eq!(h.stats.packets_rx.get(), 0);
                assert!(h.output.try_recv().is_err());
                let allowed = packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 8443, 2, 60);
                h.inject(allowed.clone()).await;
                h.receive_peer(0, &allowed).await;
                assert_eq!(h.stats.packets_tx.get(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn outbound_whitelist_checks_both_peer_identity_and_port() {
            for engine in ENGINES {
                let h = Harness::new(engine, 2, policy(Action::Deny, vec![])).await;
                h.firewall.update(policy(
                    Action::Deny,
                    vec![rule(
                        Direction::Out,
                        Action::Allow,
                        443,
                        PeerFilter::Identity(h.peers[0].endpoint.id()),
                        None,
                    )],
                ));
                h.inject(packet(6, h.local_ipv6, h.peers[1].ipv6, 50000, 443, 2, 60))
                    .await;
                h.inject(packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 8443, 2, 60))
                    .await;
                assert_eq!(h.stats.drop_count(DropReason::Firewall), 2);
                assert_eq!(h.stats.packets_tx.get(), 0);
                let allowed = packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 443, 2, 60);
                h.inject(allowed.clone()).await;
                h.receive_peer(0, &allowed).await;
                assert_eq!(h.stats.packets_tx.get(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn scoped_rules_follow_live_shared_membership_across_transport_handles() {
            for engine in ENGINES {
                let allow = rule(
                    Direction::Out,
                    Action::Allow,
                    443,
                    PeerFilter::Any,
                    Some("z-policy"),
                );
                let h = Harness::new(engine, 1, policy(Action::Deny, vec![allow])).await;
                let peer = &h.peers[0];
                let packet = packet(6, h.local_ipv6, peer.ipv6, 50000, 443, 2, 60);
                h.inject(packet.clone()).await;
                assert_eq!(h.stats.drop_count(DropReason::Firewall), 1);
                h.table.add(
                    peer.ipv6,
                    peer.local_conn.clone(),
                    peer.endpoint.id(),
                    "z-policy",
                );
                assert_eq!(h.table.lookup_v6(&peer.ipv6).unwrap().network, "mesh");
                h.inject(packet.clone()).await;
                h.receive_peer(0, &packet).await;
                h.table.remove_peer_from_network(&peer.ipv6, "z-policy");
                h.inject(packet.clone()).await;
                assert_eq!(h.stats.drop_count(DropReason::Firewall), 2);
                assert_eq!(h.stats.packets_tx.get(), 1);

                h.firewall.update(policy(
                    Action::Allow,
                    vec![rule(
                        Direction::Out,
                        Action::Deny,
                        443,
                        PeerFilter::Any,
                        Some("z-policy"),
                    )],
                ));
                h.table.add(
                    peer.ipv6,
                    peer.local_conn.clone(),
                    peer.endpoint.id(),
                    "z-policy",
                );
                h.inject(packet.clone()).await;
                assert_eq!(h.stats.drop_count(DropReason::Firewall), 3);
                h.table.remove_peer_from_network(&peer.ipv6, "z-policy");
                assert!(h.table.shares_network_v6(&peer.ipv6, "mesh"));
                h.inject(packet.clone()).await;
                h.receive_peer(0, &packet).await;
                assert_eq!(h.stats.packets_tx.get(), 2);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn inbound_whitelist_checks_identity_port_and_live_shared_membership() {
            for engine in ENGINES {
                let mut h = Harness::new(engine, 2, policy(Action::Allow, vec![])).await;
                h.firewall.update(policy(
                    Action::Allow,
                    vec![rule(
                        Direction::In,
                        Action::Allow,
                        8080,
                        PeerFilter::Identity(h.peers[0].endpoint.id()),
                        Some("z-policy"),
                    )],
                ));
                let allowed = packet(6, h.peers[0].ipv6, h.local_ipv6, 50000, 8080, 2, 60);
                h.inject_peer(0, &allowed);
                h.dropped(DropReason::Firewall, 1).await;
                // Packets arrive under the mesh handle, while the allow rule refers to
                // another shared network. Both peers share it, so only the identity
                // selector distinguishes the whitelisted peer from the other one.
                for peer in &h.peers {
                    h.table.add(
                        peer.ipv6,
                        peer.local_conn.clone(),
                        peer.endpoint.id(),
                        "z-policy",
                    );
                }
                h.inject_peer(0, &allowed);
                assert_eq!(h.receive_tun().await, allowed);
                let other_peer = packet(6, h.peers[1].ipv6, h.local_ipv6, 50000, 8080, 2, 60);
                h.inject_peer(1, &other_peer);
                h.dropped(DropReason::Firewall, 2).await;
                let other_port = packet(6, h.peers[0].ipv6, h.local_ipv6, 50000, 8081, 2, 60);
                h.inject_peer(0, &other_port);
                h.dropped(DropReason::Firewall, 3).await;
                h.table
                    .remove_peer_from_network(&h.peers[0].ipv6, "z-policy");
                h.inject_peer(0, &allowed);
                h.dropped(DropReason::Firewall, 4).await;
                assert_eq!(h.stats.packets_rx.get(), 1);
                assert!(h.output.try_recv().is_err());
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn outbound_mtu_limits_drop_oversize_and_fragment_valid_packets() {
            for engine in ENGINES {
                let mut h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                let destination = h.peers[0].ipv6;
                let oversize = packet(
                    6,
                    h.local_ipv6,
                    destination,
                    50000,
                    443,
                    2,
                    usize::from(TUN_MTU) + 1,
                );
                h.inject(oversize).await;
                let ptb = h.receive_tun().await;
                assert_eq!(ptb[6], 58);
                assert_eq!(ptb[40], 2);
                assert_eq!(&ptb[44..48], &u32::from(TUN_MTU).to_be_bytes());
                assert_eq!(&ptb[24..40], &h.local_ipv6.octets());
                assert_eq!(h.stats.drop_count(DropReason::PacketTooBig), 1);
                assert_eq!(h.stats.packets_tx.get(), 0);

                let full = packet(
                    6,
                    h.local_ipv6,
                    destination,
                    50001,
                    443,
                    2,
                    usize::from(TUN_MTU),
                );
                assert!(h.peers[0].local_conn.max_datagram_size().unwrap() < full.len() + TAG_LEN);
                h.inject(full.clone()).await;
                assert!(h.receive_peer(0, &full).await > 1);
                assert_eq!(h.stats.packets_tx.get(), 1);
                assert_eq!(h.stats.bytes_tx.get(), u64::from(TUN_MTU));

                let peer = &h.peers[0];
                h.table.note_receive_mtu(
                    &peer.endpoint.id(),
                    &peer.local_conn,
                    crate::tun::MIN_TUN_MTU,
                );
                h.inject(full).await;
                let ptb = h.receive_tun().await;
                assert_eq!(ptb[40], 2);
                assert_eq!(&ptb[44..48], &1280u32.to_be_bytes());
                assert_eq!(h.stats.drop_count(DropReason::PacketTooBig), 2);
                assert_eq!(h.stats.packets_tx.get(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn tcp_conntrack_admits_real_replies_but_honors_denies_and_flow_close() {
            for engine in ENGINES {
                for close_flag in [1, 4] {
                    // A FIN closes only our write half; a reset closes the whole flow.
                    let mut h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                    let peer = h.peers[0].ipv6;
                    let reply = packet(6, peer, h.local_ipv6, 443, 50000, 0x12, 60);
                    h.inject_peer(0, &reply);
                    h.dropped(DropReason::Firewall, 1).await;
                    assert_eq!(h.stats.packets_rx.get(), 0);

                    let syn = packet(6, h.local_ipv6, peer, 50000, 443, 2, 60);
                    h.inject(syn.clone()).await;
                    h.receive_peer(0, &syn).await;
                    h.inject_peer(0, &reply);
                    assert_eq!(h.receive_tun().await, reply);
                    assert_eq!(h.stats.packets_rx.get(), 1);

                    h.firewall.update(policy(
                        Action::Allow,
                        vec![rule(
                            Direction::In,
                            Action::Deny,
                            50000,
                            PeerFilter::Any,
                            None,
                        )],
                    ));
                    h.inject_peer(0, &reply);
                    h.dropped(DropReason::Firewall, 2).await;
                    assert_eq!(h.stats.packets_rx.get(), 1);

                    h.firewall.update(policy(Action::Allow, vec![]));
                    let close = packet(6, h.local_ipv6, peer, 50000, 443, close_flag, 60);
                    h.inject(close.clone()).await;
                    h.receive_peer(0, &close).await;
                    if close_flag == 1 {
                        let data = packet(6, peer, h.local_ipv6, 443, 50000, 0x10, 60);
                        h.inject_peer(0, &data);
                        assert_eq!(h.receive_tun().await, data);
                        let peer_fin = packet(6, peer, h.local_ipv6, 443, 50000, 0x11, 60);
                        h.inject_peer(0, &peer_fin);
                        assert_eq!(h.receive_tun().await, peer_fin);
                        let final_ack = packet(6, h.local_ipv6, peer, 50000, 443, 0x10, 60);
                        h.inject(final_ack.clone()).await;
                        h.receive_peer(0, &final_ack).await;
                        h.inject_peer(0, &peer_fin);
                        assert_eq!(h.receive_tun().await, peer_fin);
                        assert_eq!(h.stats.packets_rx.get(), 4);
                    } else {
                        h.inject_peer(0, &reply);
                        h.dropped(DropReason::Firewall, 3).await;
                        assert_eq!(h.stats.packets_rx.get(), 1);
                        assert!(h.output.try_recv().is_err());
                    }
                    h.shutdown().await;
                }
            }
        }

        #[tokio::test]
        async fn udp_conntrack_admits_only_the_requested_return_flow() {
            for engine in ENGINES {
                let mut h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                let peer = h.peers[0].ipv6;
                let reply = packet(17, peer, h.local_ipv6, 5400, 50000, 0, 48);
                h.inject_peer(0, &reply);
                h.dropped(DropReason::Firewall, 1).await;
                let request = packet(17, h.local_ipv6, peer, 50000, 5400, 0, 48);
                h.inject(request.clone()).await;
                h.receive_peer(0, &request).await;
                h.inject_peer(0, &reply);
                assert_eq!(h.receive_tun().await, reply);
                let unsolicited = packet(17, peer, h.local_ipv6, 5400, 50001, 0, 48);
                h.inject_peer(0, &unsolicited);
                h.dropped(DropReason::Firewall, 2).await;
                assert_eq!(h.stats.packets_rx.get(), 1);
                assert!(h.output.try_recv().is_err());
                h.shutdown().await;
            }
        }

        /// An IPv4 exit flow leaves on the mesh from the wire client address and its
        /// reply reaches the TUN at the local one, through the real send and receive
        /// paths, with the firewall's conntrack admitting the reply.
        #[tokio::test]
        async fn ipv4_exit_packets_carry_the_wire_address_on_the_mesh_only() {
            use super::super::tests::checksummed_tcp_v4;
            use crate::exit_node::ExitSelection;
            use crate::membership::ExitFamilies;
            use std::net::Ipv4Addr;

            let internet = Ipv4Addr::new(8, 8, 8, 8);
            for engine in ENGINES {
                let mut h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                let gateway = h.peers[0].ipv6;
                h.exit.client.set(Some(ExitSelection {
                    carries: ExitFamilies::Dual,
                    peer_user: h.peers[0].endpoint.id(),
                    ipv6: gateway,
                    network: SmolStr::new("mesh"),
                }));
                let route = h
                    .table
                    .route_on_network(&gateway, "mesh")
                    .expect("route to the gateway");
                let syn = checksummed_tcp_v4(ipv4::LOCAL_CLIENT_ADDR, internet, 50000, 443, 2);
                let ctx = SendCtx {
                    active: &h.active,
                    firewall: &h.firewall,
                    peers: &h.table,
                    stats: &h.stats,
                    tun_tx: &h.tun_tx,
                };
                let info = firewall::parse_packet_info(&syn).expect("valid SYN");
                send_routed(&ctx, &route, &info, syn.clone(), Admission::Firewall).await;
                let on_wire = checksummed_tcp_v4(ipv4::WIRE_CLIENT_ADDR, internet, 50000, 443, 2);
                h.receive_peer(0, &on_wire).await;

                let reply = checksummed_tcp_v4(internet, ipv4::WIRE_CLIENT_ADDR, 443, 50000, 0x12);
                h.inject_peer(0, &reply);
                let delivered =
                    checksummed_tcp_v4(internet, ipv4::LOCAL_CLIENT_ADDR, 443, 50000, 0x12);
                assert_eq!(h.receive_tun().await, delivered);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn empty_and_malformed_tun_packets_do_not_prevent_eof_termination() {
            let mut h =
                Harness::new(QuicEngine::Standalone, 0, policy(Action::Allow, vec![])).await;
            h.inject(Bytes::new()).await;
            assert_eq!(h.stats.total_drops(), 0);
            h.inject(Bytes::from_static(&[0x60])).await;
            assert_eq!(h.stats.drop_count(DropReason::Malformed), 1);
            drop(h.input.take());
            let error = timeout(DEADLINE, h.forwarder.take().unwrap())
                .await
                .expect("closed TUN terminates loop")
                .expect("forwarder task")
                .expect_err("EOF must be an error");
            assert_eq!(error.to_string(), "mock TUN input closed");
            h.shutdown().await;
        }

        #[tokio::test]
        async fn an_unreadable_tun_packet_does_not_stop_forwarding() {
            // tun-rs fails a read like this when an offload record needs more segments
            // than it can split it into (#237). That packet is gone, but the device is
            // fine, so later packets must still reach their peers.
            for engine in ENGINES {
                let h = Harness::new(engine, 1, policy(Action::Allow, vec![])).await;
                let unsplittable =
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "too many GSO segments");
                h.inject_error(UnreadablePacket(unsplittable).into()).await;
                assert_eq!(h.stats.drop_count(DropReason::TunRead), 1);
                let packet = packet(6, h.local_ipv6, h.peers[0].ipv6, 50000, 443, 2, 60);
                h.inject(packet.clone()).await;
                h.receive_peer(0, &packet).await;
                assert_eq!(h.stats.packets_tx.get(), 1);
                assert_eq!(h.stats.total_drops(), 1);
                h.shutdown().await;
            }
        }

        #[tokio::test]
        async fn denied_ssh_sends_reset_in_both_directions_without_general_reject() {
            for engine in ENGINES {
                let config = policy(Action::Deny, vec![]);
                assert!(!config.reject);
                let mut h = Harness::new(engine, 1, config).await;
                let peer = h.peers[0].ipv6;
                let outbound = packet(6, h.local_ipv6, peer, 50000, SSH_PORT, 2, 60);
                h.inject(outbound).await;
                let reset = h.receive_tun().await;
                let info = firewall::parse_packet_info(&reset).expect("TCP reset");
                assert_eq!(info.src_ip, IpAddr::V6(peer));
                assert_eq!(info.dst_ip, IpAddr::V6(h.local_ipv6));
                assert_eq!(info.src_port, SSH_PORT);
                assert_eq!(info.dst_port, 50000);
                assert_eq!(reset[53], 0x14, "RST and ACK refuse the SYN");
                assert_eq!(h.stats.packets_tx.get(), 0);

                let inbound = packet(6, peer, h.local_ipv6, 50001, SSH_PORT, 2, 60);
                h.inject_peer(0, &inbound);
                let expected = crate::reject::build_reject(
                    &inbound,
                    &firewall::parse_packet_info(&inbound).expect("inbound SYN"),
                )
                .expect("SYN has a reset reply");
                h.receive_peer(0, &expected).await;
                assert_eq!(h.stats.packets_rx.get(), 0);
                assert!(h.output.try_recv().is_err());

                h.firewall.update(policy(
                    Action::Allow,
                    vec![rule(
                        Direction::In,
                        Action::Allow,
                        SSH_PORT,
                        PeerFilter::Any,
                        None,
                    )],
                ));
                h.inject_peer(0, &inbound);
                let accepted = h.receive_tun().await;
                let info = firewall::parse_packet_info(&accepted).expect("allowed SYN");
                assert_eq!(info.tcp_flags, 2, "an allowed SSH SYN reaches the host");
                h.shutdown().await;
            }
        }
    }

    #[test]
    fn remote_ping_replies_are_not_android_wake_signals() {
        let mut info = firewall::PacketInfo {
            src_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            dst_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            protocol: 58,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            icmp_type: 129,
            icmp_id: 1,
            transport_offset: 40,
        };
        assert!(firewall::is_icmp_echo_reply(info.protocol, info.icmp_type));
        info.icmp_type = 128;
        assert!(!firewall::is_icmp_echo_reply(info.protocol, info.icmp_type));
        info.protocol = 1;
        info.icmp_type = 0;
        assert!(firewall::is_icmp_echo_reply(info.protocol, info.icmp_type));
        info.icmp_type = 8;
        assert!(!firewall::is_icmp_echo_reply(info.protocol, info.icmp_type));
    }

    #[test]
    fn mesh_ipv4_is_no_longer_an_overlay_destination() {
        // `is_overlay_ip` is what the data path uses to tell "a mesh peer" from
        // "the internet". The CGNAT range is no longer ours, so an address in it
        // is not a mesh destination and falls through to the exit-node rules
        // like any other non-overlay address.
        let mesh_v4: IpAddr = "100.64.0.9".parse().unwrap();
        let mesh_v6: IpAddr = "200::9".parse().unwrap();
        let internet: IpAddr = "1.1.1.1".parse().unwrap();

        assert!(is_overlay_ip(mesh_v6));
        assert!(!is_overlay_ip(mesh_v4));
        assert!(!is_overlay_ip(internet));
    }
}
