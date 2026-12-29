//! Exactly one reader owns the datagrams of a connection, and it stops when the
//! connection does.

use std::net::IpAddr;

use bytes::Bytes;
use iroh::EndpointId;
use iroh::endpoint::Connection;
use tokio::task::JoinHandle;

use super::datagram_tag::{TAG_LEN, untag_datagram};
use super::fragment;
use super::fragment_verdicts::FragmentVerdicts;
use super::inbound::{InboundDecision, InboundPeer, evaluate_inbound};
use super::mesh_forwarder::ForwardCtx;
use super::send_path::MAX_PEER_DATAGRAM;
use super::ssh_nat::rewrite_ssh_port;
use crate::exit_node::{ipv4, is_transitable};
use crate::membership::derive_ipv6;
use crate::peers::PeerTable;
use crate::stats::DropReason;

/// Datagrams drained from a peer connection in one `read_many_datagrams` call.
/// Sized for a burst at line rate without holding a large idle buffer: each slot
/// is an empty `Bytes` between reads, so the cost when idle is the vector itself.
const RECV_BATCH: usize = 32;

/// Spawns a task that reads QUIC datagrams from a single peer connection and
/// forwards them to the TUN writer via `tun_tx`. On connection loss (or
/// cancellation) it just exits; the owning [`MeshConnection`] observes the same
/// close and reports the [`DisconnectEvent`] to the supervisor.
///
/// [`MeshConnection`]: crate::daemon::MeshConnection
pub fn spawn_peer_reader(
    conn: Connection,
    peer_id: EndpointId,
    peers: PeerTable,
    ctx: ForwardCtx,
) -> JoinHandle<()> {
    let legacy = conn.alpn() == crate::transport::MESH_V5_ALPN;
    let ForwardCtx {
        firewall,
        tun_tx,
        token,
        stats,
        device_user_map,
        exit,
    } = ctx;
    // A peer's mesh address is a pure function of its identity, so it is derived
    // once here rather than per datagram. The arrival network is still resolved
    // per datagram (see `PeerTable::resolve_inbound`): the reader starts when the
    // connection opens, and the networks it may carry change while it runs.
    let peer_ipv6 = derive_ipv6(&peer_id);
    use tracing::Instrument as _;
    // Tag every event from this reader (drops, connection-lost) with the peer so
    // the report bundle's logs are correlatable per peer. The connection carries
    // all the peer's shared networks, so the reader is per-identity, not per-net.
    let span = tracing::info_span!("peer", peer = %peer_id.fmt_short());
    let reader = async move {
        // Per-reader view of the swappable TUN sender. `Cache::load` revalidates
        // against the cell and hands back the already-held `Arc` without touching
        // its refcount, re-cloning only when `attach_tun` actually stored a new
        // sender. The steady state (sender unchanged) is then refcount-free on the
        // hottest path we have, while a re-attach still redirects this reader.
        let mut tun_tx = arc_swap::cache::Cache::new(tun_tx);
        // Reused across reads: `read_many_datagrams` drains what is buffered into
        // this slice under a single lock hold, so a burst costs one wake and one
        // lock instead of one of each per packet. Taking each entry out leaves an
        // empty `Bytes` behind, so the batch holds no packet memory between reads.
        let mut batch = vec![Bytes::new(); RECV_BATCH];
        let mut reassembly = fragment::Reassembler::default();
        let mut ip_fragments = FragmentVerdicts::default();
        loop {
            let deadline = reassembly.deadline();
            // Wait for the next batch, exiting on cancellation or connection loss.
            // Keeping the `select!` to "yield datagrams or return" leaves the
            // actual forwarding below at loop-body depth.
            let count = tokio::select! {
                _ = token.cancelled() => return,
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    for _ in 0..reassembly.expire(tokio::time::Instant::now()) {
                        stats.record_drop(DropReason::ReassemblyTimeout);
                    }
                    continue;
                }
                result = conn.read_many_datagrams(&mut batch) => match result {
                    Ok(n) => n,
                    Err(e) => {
                        // Connection closed. The owning `MeshConnection` observes
                        // the same close and reports the disconnect to the
                        // supervisor; the reader just stops forwarding.
                        tracing::debug!(peer = %peer_id.fmt_short(), error = %e, "peer datagram reader stopped");
                        return;
                    }
                },
            };
            for datagram in batch.iter_mut().take(count).map(std::mem::take) {
                if datagram.len() > MAX_PEER_DATAGRAM {
                    stats.record_drop(DropReason::Malformed);
                    continue;
                }
                if legacy && datagram.get(TAG_LEN) == Some(&0) {
                    stats.record_drop(DropReason::Malformed);
                    continue;
                }
                // Strip the network handle tag and resolve which network it names.
                let Some((handle, _)) = untag_datagram(&datagram) else {
                    stats.record_drop(DropReason::Malformed);
                    continue;
                };
                // Resolve the arrival network from the handle in one lookup,
                // which also enforces the in-band reachability wall: it returns
                // `None` unless the handle maps to a network *we* currently share with
                // this peer per our own roster. So the peer's handle table alone can't
                // smuggle a datagram into a network we don't agree it belongs to.
                let Some(network) = peers.resolve_inbound(&peer_ipv6, &conn, handle) else {
                    stats.record_drop(DropReason::Spoof);
                    continue;
                };
                // Reassemble only after validating membership, then run the same
                // source-IP, firewall and SSH NAT checks as for whole packets.
                let datagram = match reassembly.accept(datagram, tokio::time::Instant::now()) {
                    Ok(Some(packet)) => packet,
                    Ok(None) => continue,
                    Err(reason) => {
                        stats.record_drop(reason);
                        continue;
                    }
                };

                let peer_user = device_user_map.resolve(&peer_id);
                let peer = InboundPeer {
                    identity: &peer_user,
                    device: &peer_id,
                    ipv6: peer_ipv6,
                    network: &network,
                    shares_network: &|name| peers.shares_network_v6(&peer_ipv6, name),
                };
                match evaluate_inbound(&datagram, &firewall, &exit, peer, &mut ip_fragments) {
                    InboundDecision::Accept(info) => {
                        // The TUN can be replaced with a smaller one while this
                        // connection stays open. Guard in-flight packets too,
                        // before peers have received the new MTU announcement.
                        let mtu = peers.local_mtu();
                        if datagram.len() > usize::from(mtu) {
                            stats.record_drop(DropReason::PacketTooBig);
                            if let Some(reply) =
                                crate::reject::build_packet_too_big(&datagram, &info, mtu)
                                && let Some(handle) = peers.out_handle(&peer_ipv6, &network)
                            {
                                send_peer_reply(&conn, handle, &reply);
                            }
                            continue;
                        }
                        let datagram = if info.dst_ip.is_ipv4() && is_transitable(info.dst_ip) {
                            if !exit.server.offers_v4() {
                                stats.record_drop(DropReason::ExitDenied);
                                continue;
                            }
                            match exit
                                .server
                                .ipv4
                                .outbound(datagram, peer_ipv6, network.clone())
                                .await
                            {
                                Ok(packet) => packet,
                                Err(error) => {
                                    tracing::debug!(%error, "IPv4 exit translation failed");
                                    stats.record_drop(DropReason::ExitDenied);
                                    continue;
                                }
                            }
                        } else {
                            datagram
                        };
                        // An IPv4 exit return carries the wire client address;
                        // our TUN holds the local one. Only a return can be
                        // accepted with that destination.
                        let datagram = if info.dst_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR) {
                            match ipv4::client_from_wire(datagram) {
                                Ok(packet) => packet,
                                Err(_) => {
                                    stats.record_drop(DropReason::Malformed);
                                    continue;
                                }
                            }
                        } else {
                            datagram
                        };
                        stats.record_rx(datagram.len());
                        // SSH NAT: a packet to our configured mesh SSH port is rewritten to the
                        // SSH server's internal listen port before injection. The
                        // anti-spoof + firewall checks above already ran on the
                        // original packet.
                        let Some(datagram) = rewrite_ssh_port(datagram, &info, true) else {
                            stats.record_drop(DropReason::Malformed);
                            continue;
                        };
                        // Resolve the live writer for each packet: the sender is
                        // swapped on every TUN re-attach (VPN toggle). A send error
                        // means the writer is currently down (standby between a
                        // detach and the next attach); drop the packet and keep the
                        // reader alive so it forwards again once a new TUN attaches.
                        let _ = tun_tx.load().send(datagram).await;
                    }
                    InboundDecision::DropFirewall(info) => {
                        stats.record_drop(DropReason::Firewall);
                        // Denied SSH always fails fast; other traffic follows REJECT mode.
                        // Send a RST / ICMP-unreachable back over
                        // this connection so the initiator on the other host fails
                        // immediately. Its conntrack admits the reply (a RST matches
                        // its outbound flow; the seeded `allow in icmp` rule admits an
                        // ICMP error), so the initiator's app sees "connection refused".
                        if firewall.rejects_denied(&info)
                            && let Some(reply) = crate::reject::build_reject(&datagram, &info)
                        {
                            stats.record_reject();
                            if let Some(handle) = peers.out_handle(&peer_ipv6, &network) {
                                send_peer_reply(&conn, handle, &reply);
                            }
                        }
                    }
                    InboundDecision::DropMalformed => stats.record_drop(DropReason::Malformed),
                    InboundDecision::DropFragment => stats.record_drop(DropReason::Firewall),
                    InboundDecision::DropSpoof => {
                        stats.record_drop(DropReason::Spoof);
                        tracing::debug!(
                            peer = %peer_id.fmt_short(),
                            "dropped inbound packet with spoofed source IP"
                        );
                    }
                    InboundDecision::DropExit => {
                        stats.record_drop(DropReason::ExitDenied);
                        tracing::debug!(
                            peer = %peer_id.fmt_short(),
                            "dropped internet-bound packet: not an exit node for this sender"
                        );
                    }
                }
            }
            for _ in 0..reassembly.take_evicted() {
                stats.record_drop(DropReason::ReassemblyLimit);
            }
        }
    };
    tokio::spawn(reader.instrument(span))
}

/// Feedback uses our handle namespace and the same framing as ordinary packets.
/// Even a 1280-byte ICMP error may need fragmentation on a small QUIC path.
fn send_peer_reply(conn: &Connection, handle: u16, reply: &[u8]) {
    if let Some(max) = conn.max_datagram_size()
        && let Some(encoded) = fragment::encode(handle, reply, max)
    {
        let _ = conn.send_many_datagrams(encoded.datagrams());
    }
}
