//! Mesh packet forwarding between TUN device and peer QUIC connections.
//!
//! Three concurrent tasks handle the data plane:
//! - [`MeshForwarder::run`]: reads outgoing packets from TUN, routes to correct peer via [`PeerTable`]
//! - [`spawn_peer_reader`]: one per peer, reads incoming datagrams and forwards to TUN writer
//! - [`spawn_tun_writer`]: single task, writes incoming packets to the TUN device

pub(crate) mod fq_codel;
mod fragment;
mod fragment_verdicts;
mod lazy_dial;

pub(crate) mod send_limit;

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use iroh::EndpointId;
use iroh::endpoint::Connection;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::daemon::NetworkRegistry;
use crate::dns;
use crate::exit_node::{ExitClient, ExitContext, ipv4, is_transitable};
use crate::firewall::{self, Direction, SharedFirewall};
use crate::membership::{derive_ipv6, is_overlay_ip};
use crate::peers::{DeviceUserMap, PeerRoute, PeerTable, RouteTarget, SendQueue};
use crate::stats::{DropReason, ForwardMetrics};
use fragment_verdicts::FragmentVerdicts;
use lazy_dial::{LazyDialBuffers, MAX_IN_FLIGHT as LAZY_DIAL_MAX_IN_FLIGHT};
#[cfg(test)]
use lazy_dial::{
    MAX_PACKETS_PER_PEER as LAZY_DIAL_MAX_PACKETS_PER_PEER,
    MAX_PACKETS_TOTAL as LAZY_DIAL_MAX_PACKETS_TOTAL,
};

/// Maximum datagram size accepted from a peer, including the [`TAG_LEN`]-byte
/// network handle prefix. Anything larger is dropped before being parsed or
/// written to the TUN device, bounding memory use under a flood of oversized
/// datagrams from a malicious or buggy peer.
const MAX_PEER_DATAGRAM: usize = fragment::MAX_PACKET + TAG_LEN;

/// Datagrams drained from a peer connection in one `read_many_datagrams` call.
/// Sized for a burst at line rate without holding a large idle buffer: each slot
/// is an empty `Bytes` between reads, so the cost when idle is the vector itself.
const RECV_BATCH: usize = 32;

/// Bytes of the per-datagram network handle tag: a big-endian `u16` prefixed to
/// every mesh datagram. Since one connection now carries every network the two
/// peers share, the receiver can no longer infer a datagram's network from the
/// connection (ALPN) — this handle names it. `0` is reserved as invalid.
pub(crate) const TAG_LEN: usize = 2;

/// Prefix `payload` (a raw IP packet) with its outbound network `handle`,
/// producing the on-wire mesh datagram `[handle:u16 BE][ip packet…]`.
pub(crate) fn tag_datagram(handle: u16, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(TAG_LEN + payload.len());
    buf.extend_from_slice(&handle.to_be_bytes());
    buf.extend_from_slice(payload);
    buf.freeze()
}

/// Split a received mesh datagram into its network `handle` and the IP-packet
/// slice. `None` if it is too short to carry a tag.
pub(crate) fn untag_datagram(datagram: &[u8]) -> Option<(u16, &[u8])> {
    if datagram.len() < TAG_LEN {
        return None;
    }
    let handle = u16::from_be_bytes([datagram[0], datagram[1]]);
    Some((handle, &datagram[TAG_LEN..]))
}

/// Magic DNS forwarding may await an upstream resolver.  Keep enough requests
/// in flight for normal browser parallelism while bounding task and socket use
/// when a local app floods the resolver address.
const DNS_QUERIES_MAX_IN_FLIGHT: usize = 64;

/// The default port a stock `ssh` client targets (`ssh user@host.ray`). Defined here in
/// the always-compiled forward core because the userspace SSH NAT below rewrites
/// it on every platform, including Android, where the desktop-only `crate::ssh`
/// module (which re-exports this) is gated out.
pub(crate) const SSH_PORT: u16 = 22;

/// Internal port the embedded SSH server binds. The configured mesh port is translated
/// to/from this port by the userspace NAT below. Chosen below the ephemeral
/// source-port ranges so the outbound NAT (which matches `src_port == this`)
/// can't collide with a kernel-assigned ephemeral port. See `crate::ssh`.
pub(crate) const SSH_LISTEN_PORT: u16 = 30022;

/// Userspace NAT that maps this node's configured mesh SSH port to/from the embedded SSH
/// server's internal listen port ([`SSH_LISTEN_PORT`]). The kernel
/// won't let us bind `<mesh-ip>:22` alongside a host sshd on `0.0.0.0:22`, so
/// instead of an OS-firewall redirect (which would be Linux-only) we translate
/// the port inside our own forwarding path, portable across every platform the
/// TUN runs on. Inbound (peer -> us) rewrites dest `22 -> listen`; outbound
/// (us -> peer) rewrites source `listen -> 22`. Active only while `ray firewall
/// ssh` is on.
struct SshNat {
    active: AtomicBool,
    v6: Ipv6Addr,
    mesh_port: AtomicU16,
}

static SSH_NAT: OnceLock<SshNat> = OnceLock::new();

/// Register this node's mesh address. Called once at daemon
/// start; the NAT stays inactive until [`set_ssh_nat_active`].
pub fn init_ssh_nat(v6: Ipv6Addr) {
    let _ = SSH_NAT.set(SshNat {
        active: AtomicBool::new(false),
        v6,
        mesh_port: AtomicU16::new(SSH_PORT),
    });
}

/// Toggle the SSH port NAT (on when the mesh SSH server is running).
pub fn set_ssh_nat_active(on: bool) {
    if let Some(nat) = SSH_NAT.get() {
        nat.active.store(on, Ordering::Relaxed);
    }
}

pub fn set_ssh_nat_port(port: u16) {
    if let Some(nat) = SSH_NAT.get() {
        nat.mesh_port.store(port, Ordering::Relaxed);
    }
}

pub fn ssh_port() -> u16 {
    SSH_NAT
        .get()
        .map_or(SSH_PORT, |nat| nat.mesh_port.load(Ordering::Relaxed))
}

/// The NAT config, or `None` when unset or inactive.
fn ssh_nat() -> Option<&'static SshNat> {
    SSH_NAT.get().filter(|n| n.active.load(Ordering::Relaxed))
}

impl SshNat {
    fn is_ours(&self, ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V6(v) if v == self.v6)
    }
}

/// RFC 1624 incremental checksum update for a single changed 16-bit word:
/// `HC' = ~(~HC + ~m + m')`. Used so a port rewrite doesn't require recomputing
/// the whole TCP checksum.
pub(crate) fn csum_replace2(check: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!check as u32) + (!old as u32 & 0xffff) + new as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// What [`rewrite_ssh_port`] did with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshRewrite {
    /// Not an SSH NAT packet (or the NAT is off): forward it as it is.
    Untouched,
    Rewritten,
    /// An SSH NAT packet too short to hold the TCP checksum. It must be
    /// dropped: forwarded unrewritten, an inbound one would reach whatever
    /// listens on the mesh port on the host itself, such as its own sshd.
    Truncated,
}

/// Rewrite a TCP port in place for the SSH NAT, fixing the TCP checksum. When
/// `inbound`, maps the configured mesh port to [`SSH_LISTEN_PORT`];
/// otherwise maps source `SSH_LISTEN_PORT` to the mesh port. `info` is the
/// already-parsed header, so the common case (no match) costs nothing.
fn rewrite_ssh_port(pkt: &mut [u8], info: &firewall::PacketInfo, inbound: bool) -> SshRewrite {
    let Some(nat) = ssh_nat() else {
        return SshRewrite::Untouched;
    };
    if info.protocol != 6 {
        return SshRewrite::Untouched; // TCP only
    }
    // The parser already walked any IPv6 extension headers, so this is where
    // the TCP header really starts.
    let ihl = info.transport_offset;
    let mesh_port = nat.mesh_port.load(Ordering::Relaxed);
    let (port_off, old, new) = if inbound {
        if !nat.is_ours(info.dst_ip) || info.dst_port != mesh_port {
            return SshRewrite::Untouched;
        }
        (ihl + 2, mesh_port, SSH_LISTEN_PORT)
    } else {
        if !nat.is_ours(info.src_ip) || info.src_port != SSH_LISTEN_PORT {
            return SshRewrite::Untouched;
        }
        (ihl, SSH_LISTEN_PORT, mesh_port)
    };
    if pkt.len() < ihl + 18 {
        return SshRewrite::Truncated;
    }
    pkt[port_off..port_off + 2].copy_from_slice(&new.to_be_bytes());
    let ck_off = ihl + 16;
    let old_ck = u16::from_be_bytes([pkt[ck_off], pkt[ck_off + 1]]);
    let new_ck = csum_replace2(old_ck, old, new);
    pkt[ck_off..ck_off + 2].copy_from_slice(&new_ck.to_be_bytes());
    SshRewrite::Rewritten
}

/// Whether a first IPv6 fragment is TCP to the mesh SSH port. Such fragments
/// are refused, and with them the rest of their packet: SSH segments are sized
/// to the path and never fragmented in practice, and a fragmented one is the
/// shape an attempt to slip past the port rewrite would take.
fn is_ssh_fragment(info: &firewall::PacketInfo, mesh_port: u16) -> bool {
    info.protocol == 6 && info.dst_port == mesh_port
}

/// Decision returned by [`evaluate_inbound`] for a datagram received from a peer.
pub(crate) enum InboundDecision {
    /// Packet passed the firewall check and may be written to the TUN. Carries
    /// the parsed packet so the accept path does not parse it again.
    Accept(firewall::PacketInfo),
    /// Dropped by the local firewall. Carries the parsed packet so a fail-fast
    /// REJECT reply can be built without re-parsing.
    DropFirewall(firewall::PacketInfo),
    /// Dropped: too large or not a parseable IP packet.
    DropMalformed,
    /// Dropped: a later IPv6 fragment whose first fragment was not let through
    /// (refused, or not seen yet). Counted as a firewall drop, never answered:
    /// the first fragment already got any reject there was to send.
    DropFragment,
    /// Dropped: the packet's source IP is not the sending peer's assigned mesh
    /// address. A peer may only source packets from its own mesh IP, so this
    /// blocks one peer from impersonating another's IP (ingress anti-spoofing).
    DropSpoof,
    /// Dropped: the datagram is bound for a non-overlay (internet) destination but
    /// this node does not offer the sender an exit node on this network. Prevents
    /// a non-exit node from silently transiting a peer's internet traffic.
    DropExit,
}

struct InboundPeer<'a> {
    /// The user identity, which is the device identity for an unpaired peer.
    identity: &'a EndpointId,
    /// The transport identity of the connection.
    device: &'a EndpointId,
    ipv6: Ipv6Addr,
    network: &'a str,
    shares_network: &'a dyn Fn(&str) -> bool,
}

/// Pure evaluation of an inbound peer datagram against the firewall and basic
/// packet validity. Extracted from [`spawn_peer_reader`] so it can be unit-tested.
///
/// Non-IP / truncated / oversized packets are rejected (`DropMalformed`) rather
/// than passed through: previously such packets bypassed the firewall entirely.
///
/// An IPv6 fragment is classified by its first fragment: that one meets every
/// check a whole packet does, and the later ones of the same packet pass the
/// firewall only if it did (see [`fragment_verdicts`]). The address checks still
/// run on every fragment.
fn evaluate_inbound(
    packet: &[u8],
    firewall: &SharedFirewall,
    exit: &ExitContext,
    peer: InboundPeer<'_>,
    fragments: &mut FragmentVerdicts,
) -> InboundDecision {
    let InboundPeer {
        identity: peer_id,
        device,
        ipv6: peer_ipv6,
        network,
        shares_network,
    } = peer;
    if packet.len() > fragment::MAX_PACKET {
        return InboundDecision::DropMalformed;
    }
    let (info, ip_fragment) = match firewall::parse_packet_info(packet) {
        Some(info) => (info, None),
        None => match firewall::parse_ipv6_fragment(packet) {
            Some(f) => (f.info, Some(f)),
            None => return InboundDecision::DropMalformed,
        },
    };
    // Ingress anti-spoofing: a peer may only inject packets sourced from its own
    // assigned mesh address. Anything else (e.g. one peer forging another's mesh
    // IP) is dropped before the firewall or any in-daemon listener sees it, so
    // identity-from-source-IP (used by mesh SSH) stays trustworthy.
    //
    // IPv4 clients use the shared wire address only for exit transit. Gateway
    // translation assigns a lease to the authenticated peer and network.
    let src_ok = matches!(info.src_ip, IpAddr::V6(v6) if v6 == peer_ipv6)
        || (info.src_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR) && is_transitable(info.dst_ip));
    let mut returning = false;
    if !src_ok {
        // Exit-node client return traffic: replies to our internet-bound flows come
        // back from our chosen exit peer sourced from the *host we reached*, not
        // from the peer's mesh IP, so they can never satisfy the anti-spoof check.
        // Exempt them (only when the sender is our exit peer, whichever shared
        // network's handle the reply arrives under; the source is a routable public
        // address, symmetric to the outbound is_transitable check so the exit peer
        // cannot forge our LAN or loopback; and the packet is addressed to us) and
        // let them face the firewall like any other inbound packet.
        //
        // They are not waved through: the conntrack entry our own outbound packet
        // created is what admits the reply, and no inbound rule can stand in for
        // it. So the exit peer can deliver traffic for flows we opened, but cannot
        // inject unsolicited packets at our local ports.
        // (It is on-path for our real flows and can forge within them, as any
        // gateway or ISP can; that is what TLS is for. Reaching a service we never
        // dialed is a different matter, and it can't.)
        let dst_is_me = matches!(info.dst_ip, IpAddr::V6(v6) if v6 == exit.my_v6)
            || (info.dst_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR)
                && exit
                    .client
                    .selection()
                    .is_some_and(|s| s.carries.carries_v4()));
        let exit_return = exit.client.is_return_from(peer_id, peer_ipv6)
            && is_transitable(info.src_ip)
            && dst_is_me;
        returning = exit_return;
        if !exit_return {
            // A non-overlay source is a would-be exit-node reply: log why the
            // exemption did not fire so a broken return path is diagnosable.
            if !is_overlay_ip(info.src_ip) {
                tracing::debug!(
                    src = %info.src_ip,
                    dst = %info.dst_ip,
                    is_return = exit.client.is_return_from(peer_id, peer_ipv6),
                    transitable = is_transitable(info.src_ip),
                    dst_is_me,
                    peer_ip = %peer_ipv6,
                    my_v6 = %exit.my_v6,
                    "exit-return exemption did not fire; dropping as spoofed"
                );
            }
            return InboundDecision::DropSpoof;
        }
    }
    // Exit-node transit: a datagram bound for a non-overlay (internet) destination
    // is not for a mesh host at all. Forward it to the TUN (where the kernel NATs
    // it out) only if we offer this sender an exit node on this network *and* the
    // destination is one the internet could reach anyway ([`is_transitable`]:
    // loopback, link-local/metadata, ULA, private v4) *and* not on a network this
    // gateway is directly attached to ([`ExitServer::is_on_link`]: an IPv6 LAN is
    // normally a global /64, which `is_transitable` cannot recognise the way the
    // v4 arm recognises `is_private`) *and* not one of this host's own addresses
    // (the kernel would local-deliver those, skipping this firewall).
    // Otherwise drop it, so a non-exit node never leaks a peer's traffic and an
    // exit offer never doubles as a way into the gateway's own network or the
    // gateway host itself. `peer_id` is already the sender's user
    // identity, matching the allow-list. The normal inbound firewall is bypassed:
    // this is transit, not traffic addressed to us.
    if !returning && !is_overlay_ip(info.dst_ip) {
        let permitted = exit.server.allows(network, peer_id)
            && is_transitable(info.dst_ip)
            && !exit.server.is_on_link(info.dst_ip)
            && !exit.server.is_self_addr(info.dst_ip);
        return if permitted {
            InboundDecision::Accept(info)
        } else {
            InboundDecision::DropExit
        };
    }
    match ip_fragment {
        // A later fragment has no ports to judge; its first fragment decided.
        Some(f) if !f.first => {
            if fragments.admits(&f.key, tokio::time::Instant::now()) {
                InboundDecision::Accept(info)
            } else {
                InboundDecision::DropFragment
            }
        }
        Some(f) if is_ssh_fragment(&f.info, ssh_port()) => InboundDecision::DropFragment,
        whole_or_first => {
            let admitted = if returning {
                // Our outbound flow was tracked before its source became the
                // wire address, so look the reply up as the TUN will see it.
                let delivered = delivered_info(info);
                firewall.admits_reply(&delivered) || firewall.admits_error(&delivered, packet)
            } else {
                !firewall
                    .evaluate_packet(
                        Direction::In,
                        &info,
                        firewall::PeerIds {
                            device,
                            user: peer_id,
                        },
                        shares_network,
                    )
                    .is_deny()
            };
            if !admitted {
                return InboundDecision::DropFirewall(info);
            }
            if let Some(f) = whole_or_first {
                fragments.allow(f.key, tokio::time::Instant::now());
            }
            InboundDecision::Accept(info)
        }
    }
}

/// An IPv4 exit return as it reaches our TUN: addressed to the local client
/// address rather than the wire one. Other packets are unchanged.
fn delivered_info(info: firewall::PacketInfo) -> firewall::PacketInfo {
    if info.dst_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR) {
        firewall::PacketInfo {
            dst_ip: IpAddr::V4(ipv4::LOCAL_CLIENT_ADDR),
            ..info
        }
    } else {
        info
    }
}

/// Application close code a peer sends when it deliberately leaves a network
/// (`ray leave`). Distinguishes an intentional departure from a transient drop
/// (timeout/reset), so only deliberate leaves prune the canonical member list.
pub const LEAVE_CODE: u32 = 0x1ea5e;

/// Application close code used to drop a peer that floods the control plane with
/// messages (see [`crate::ratelimit::ControlGate`]). Distinct from
/// [`LEAVE_CODE`]: a flooded-out peer did not depart the network, so it is
/// treated as a non-intentional disconnect (the peer may reconnect; no quarantine).
pub const ABUSE_CODE: u32 = 0xab05e;

/// Application close code that tears down a link to a peer our verified roster no
/// longer lists (a nullified device, or a `prune_departed_peers` cleanup after
/// reconverge). It is transport teardown, never authority: membership is decided
/// only by the network-key-signed blob, and the authoritative per-network kick is
/// the in-band `ControlMsg::KickedFromNetwork`, not this close. On the receiving
/// side it is classified as [`CloseReason::Kicked`] and only affects reconnection:
/// we never evict the peer or leave a network on it. A coordinator reconnects (a
/// member cannot evict the coordinator, e.g. a flapping link's mutual prune); a
/// plain member does not (avoiding churn) and lets the in-band kick plus reconverge
/// settle its membership. The closing side does not observe its own close code
/// (that read is a local close), so it relies on the shared `pruned_peers` set to
/// suppress its reconnect loop.
pub const KICK_CODE: u32 = 0x14ced;

/// Application close code an on-demand node sends when it closes a peer connection
/// that has seen no traffic for the idle timeout. The remote peer classifies it as
/// [`CloseReason::Idle`] and does **not** reconnect (the link is re-established
/// lazily on the next packet either side sends). Distinct from a transient drop so
/// an eager peer doesn't immediately re-dial the link we deliberately let go idle.
pub const IDLE_CODE: u32 = 0x1d1e;

/// Application close code sent when a peer has selected another live QUIC
/// connection for this identity. The replacement is already in flight, so the
/// receiver must not immediately create yet another competing connection.
pub const REPLACED_CONNECTION_CODE: u32 = 0x2e91aced;

/// How a peer's connection ended, from the perspective of the side that observed
/// the close. Membership is decided solely by the network-key-signed roster, so a
/// close code is a hint about intent, never authority over who is a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Idle timeout, reset, control-flood close, or any non-graceful drop. The
    /// peer may reconnect.
    Transient,
    /// The peer closed with [`LEAVE_CODE`] (`ray leave`): it deliberately departed
    /// the last network we shared. A coordinator prunes it from the roster, and it
    /// is not reconnected.
    Left,
    /// The peer closed with [`KICK_CODE`]: it removed *us* from *its* view (a
    /// coordinator kicking us, or a member pruning what it believes is a stale
    /// roster entry). We never treat this as the peer leaving: doing so would let a
    /// member that wrongly kicks the coordinator during a flapping link evict a
    /// valid member and desync the mesh. A network-key holder keeps the peer and
    /// reconnects; the signed roster remains the sole authority.
    Kicked,
    /// The peer closed with [`IDLE_CODE`]: it deliberately let an idle connection
    /// go (on-demand teardown). Never reconnect; the link comes back lazily on the
    /// next packet either side sends.
    Idle,
    /// The peer selected another connection for this identity. Preserve an
    /// already registered successor; otherwise retry in case its handshake fails.
    Replaced,
}

impl CloseReason {
    /// Whether a coordinator should prune the peer from the signed roster on this
    /// close. Only a deliberate `ray leave` does; a kick never evicts the closer.
    pub fn prunes_member(self) -> bool {
        matches!(self, CloseReason::Left)
    }
}

/// Sent by [`spawn_peer_reader`] when a peer connection drops,
/// consumed by the reconnect loop (joiner) or cleanup task (coordinator).
///
/// Since a peer now has a single connection carrying every shared network, a
/// drop tears down the peer across **all** its networks at once (there is no
/// per-network connection). A graceful per-network departure (`ray leave` of one
/// of several shared networks) does not close the connection — it rides an
/// in-band control message and is handled by the control dispatcher, not here.
pub struct DisconnectEvent {
    pub endpoint_id: EndpointId,
    pub ipv6: Ipv6Addr,
    /// How the connection closed: a deliberate leave, a kick (the peer removed us
    /// from its view), or a transient drop. Only [`CloseReason::Left`] prunes the
    /// peer from a coordinated roster.
    pub reason: CloseReason,
    /// [`Connection::stable_id`] of the connection that dropped, so a consumer
    /// can tell whether the connection currently stored for this peer is still
    /// the one that died. `None` for a synthetic kick that is not tied to a live
    /// connection (the cold-restore reconnect seed), which always proceeds.
    ///
    /// Guards an ABA race: when a peer's process is killed and it re-dials with
    /// the same identity, the coordinator registers the fresh connection before
    /// the old one's idle timeout fires. Without this id, the stale connection's
    /// delayed disconnect would evict the fresh connection and drop the peer.
    pub conn_stable_id: Option<usize>,
}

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
                let pkt = pkt.clone();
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
fn resolve_send_route(peers: &PeerTable, exit: &ExitClient, dst: IpAddr) -> Option<PeerRoute> {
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

/// Sends one outbound IPv6 fragment. The first is judged like a whole packet
/// and decides for the rest of its packet (see [`fragment_verdicts`]). Fragments
/// need a live route: they are not buffered behind an on-demand dial, since
/// the first packets of a flow are not fragments in practice.
async fn send_fragment(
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
enum Admission {
    Firewall,
    /// A first IPv6 fragment, still subject to firewall admission.
    FirstFragment,
    /// A later IPv6 fragment whose first fragment already passed.
    Admitted,
}

impl Admission {
    fn scheduler_info(self, info: &firewall::PacketInfo) -> firewall::PacketInfo {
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
async fn prepare_datagrams(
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
    // The cheap pre-check (TCP + source port == listen port)
    // gates the copy; `rewrite_ssh_port` still confirms the source IP is ours and
    // no-ops otherwise, so ordinary traffic is untouched.
    let pkt = if info.protocol == 6 && info.src_port == SSH_LISTEN_PORT && ssh_nat().is_some() {
        let mut v = pkt.to_vec();
        if rewrite_ssh_port(&mut v, info, false) == SshRewrite::Truncated {
            ctx.stats.record_drop(DropReason::Malformed);
            return None;
        }
        Bytes::from(v)
    } else {
        pkt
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
async fn send_routed(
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
                route.note_activity();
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
                        // original packet. Cheap pre-check avoids a copy on
                        // ordinary traffic.
                        let datagram = match ssh_nat() {
                            Some(s)
                                if info.protocol == 6
                                    && info.dst_port == s.mesh_port.load(Ordering::Relaxed) =>
                            {
                                let mut v = datagram.to_vec();
                                if rewrite_ssh_port(&mut v, &info, true) == SshRewrite::Truncated {
                                    stats.record_drop(DropReason::Malformed);
                                    continue;
                                }
                                Bytes::from(v)
                            }
                            _ => datagram,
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

/// Minimum gap between two TUN write failure or oversize-drop warnings.
const WRITE_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Lets one log line through per `interval` and counts the rest, so a failure
/// that repeats at packet rate still shows up, once, with how often it happened.
struct LogBudget {
    interval: Duration,
    last: Option<Instant>,
    suppressed: u64,
}

impl LogBudget {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
            suppressed: 0,
        }
    }

    /// `Some(n)` when a line may be logged now, `n` being how many were
    /// swallowed since the last one.
    fn allow(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < self.interval)
        {
            self.suppressed += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Spawns a task that consumes packets from `tun_rx` and writes them to the TUN
/// device. Single instance per session, serializes writes without a Mutex.
/// `active` is the data-plane gate: while it is false (standby, after `ray
/// down`) inbound datagrams are dropped instead of written, so a node that
/// stays connected to peers still carries no traffic.
pub fn spawn_tun_writer<W: crate::tun::TunWrite>(
    mut tun: W,
    mut tun_rx: mpsc::Receiver<Bytes>,
    active: Arc<AtomicBool>,
    stats: Arc<ForwardMetrics>,
) -> JoinHandle<()> {
    use std::sync::atomic::Ordering;
    tokio::spawn(async move {
        let batch_size = tun.write_batch_size().max(1);
        stats.tun_write_batch_limit.set(batch_size as i64);
        stats
            .tun_tcp_offload_enabled
            .set(i64::from(tun.tcp_gso_enabled()));
        stats
            .tun_udp_offload_enabled
            .set(i64::from(tun.udp_gso_enabled()));
        let mut batch = Vec::with_capacity(batch_size);
        let mut write_error_log = LogBudget::new(WRITE_ERROR_LOG_INTERVAL);
        let mut oversize_log = LogBudget::new(WRITE_ERROR_LOG_INTERVAL);
        while let Some(packet) = tun_rx.recv().await {
            batch.clear();
            for packet in std::iter::once(packet)
                .chain(std::iter::from_fn(|| tun_rx.try_recv().ok()))
                .take(batch_size)
            {
                if !active.load(Ordering::Relaxed) {
                    // Data plane is down (standby). Drain and drop so the channel
                    // never backs up while we keep the control plane connected.
                    continue;
                }
                // A peer reader may have queued this just before a TUN reattach
                // lowered the MTU. Never pass an oversized packet to the device.
                // Nothing answers it with a Packet Too Big, so count and warn.
                if packet.len() > usize::from(tun.mtu()) {
                    stats.record_drop(DropReason::PacketTooBig);
                    if let Some(suppressed) = oversize_log.allow(Instant::now()) {
                        tracing::warn!(
                            len = packet.len(),
                            mtu = tun.mtu(),
                            suppressed,
                            "dropped packet larger than the TUN MTU"
                        );
                    }
                    continue;
                }
                batch.push(packet);
            }
            if !batch.is_empty()
                && let Err(e) = tun.write_packets(&batch).await
            {
                stats.tun_write_errors.inc();
                // A device that has gone away fails every batch; one line per
                // batch would flood the journal at packet rate.
                if let Some(suppressed) = write_error_log.allow(Instant::now()) {
                    tracing::warn!(error = %e, packets = batch.len(), suppressed, "TUN batch write failed");
                }
            } else if !batch.is_empty() {
                stats.tun_write_batches.inc();
                stats.tun_write_packets.inc_by(batch.len() as u64);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AsyncMutex;
    use crate::config::QuicEngine;
    use crate::firewall::{Action, testing};
    use crate::membership::ExitFamilies;
    use iroh::SecretKey;
    use smol_str::SmolStr;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    #[tokio::test]
    async fn standalone_datagram_burst_reaches_peer() {
        use iroh::endpoint::presets;
        use iroh::{Endpoint, RelayMode};
        use std::time::Duration;
        use tokio::time::timeout;

        let endpoint = || {
            Endpoint::builder(presets::N0)
                .alpns(vec![crate::transport::mesh_alpn()])
                .relay_mode(RelayMode::Disabled)
                .transport_config(crate::transport::quic_transport_config(
                    QuicEngine::Standalone,
                ))
        };
        let sender = endpoint().bind().await.unwrap();
        let receiver = endpoint().bind().await.unwrap();
        let alpn = crate::transport::mesh_alpn();
        let (send, recv) = timeout(Duration::from_secs(10), async {
            tokio::join!(sender.connect(receiver.addr(), &alpn), async {
                receiver.accept().await.unwrap().await.unwrap()
            })
        })
        .await
        .unwrap();
        let send = send.unwrap();
        let packets: Vec<Bytes> = (0..128u8)
            .map(|index| Bytes::from(vec![index; 1024]))
            .collect();
        send.send_many_datagrams(&packets).unwrap();
        timeout(Duration::from_secs(10), async {
            let mut received = [false; 128];
            for _ in 0..packets.len() {
                let packet = recv.read_datagram().await.unwrap();
                let index = usize::from(packet[0]);
                assert!(!received[index], "datagram arrived twice");
                assert_eq!(packet, packets[index]);
                received[index] = true;
            }
        })
        .await
        .expect("the complete burst reaches the peer");
        sender.close().await;
        receiver.close().await;
    }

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

    fn evaluate_inbound(
        packet: &[u8],
        firewall: &SharedFirewall,
        exit: &ExitContext,
        identity: &EndpointId,
        ipv6: Ipv6Addr,
        network: &str,
    ) -> InboundDecision {
        super::evaluate_inbound(
            packet,
            firewall,
            exit,
            InboundPeer {
                identity,
                device: identity,
                ipv6,
                network,
                shares_network: &|name| name == network,
            },
            &mut FragmentVerdicts::default(),
        )
    }

    /// `evaluate_inbound` for the common case: this node's own mesh address stands
    /// in for the sender's, on the network `test-net`.
    fn inbound(
        packet: &[u8],
        firewall: &SharedFirewall,
        exit: &ExitContext,
        identity: &EndpointId,
    ) -> InboundDecision {
        evaluate_inbound(packet, firewall, exit, identity, TEST_V6, "test-net")
    }

    fn fresh_peer() -> EndpointId {
        SecretKey::generate().public()
    }

    macro_rules! assert_decision {
        ($decision:expr, $variant:ident) => {
            assert!(matches!($decision, InboundDecision::$variant { .. }))
        };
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
    fn write_failures_log_once_per_interval_with_a_count() {
        let start = Instant::now();
        let mut budget = LogBudget::new(Duration::from_secs(10));
        assert_eq!(budget.allow(start), Some(0));
        for i in 1..=5 {
            assert_eq!(budget.allow(start + Duration::from_secs(i)), None);
        }
        assert_eq!(budget.allow(start + Duration::from_secs(10)), Some(5));
        assert_eq!(budget.allow(start + Duration::from_secs(11)), None);
    }

    fn test_peer(seed: u8) -> EndpointId {
        SecretKey::from([seed; 32]).public()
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
    fn lazy_dial_buffer_keeps_oldest_packets_and_releases_budget() {
        let peer = test_peer(1);
        let mut buffers = LazyDialBuffers::default();
        assert!(buffers.push(peer, Bytes::from_static(b"first")));
        assert!(buffers.push(peer, Bytes::from_static(b"second")));

        let packets = buffers.take(&peer);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0], Bytes::from_static(b"first"));
        assert_eq!(packets[1], Bytes::from_static(b"second"));
        assert_eq!(buffers.packets, 0);
        assert_eq!(buffers.bytes, 0);
        assert!(buffers.by_peer.is_empty());
    }

    #[test]
    fn lazy_dial_buffer_caps_each_peer_and_drops_newest() {
        let peer = test_peer(2);
        let mut buffers = LazyDialBuffers::default();
        for n in 0..LAZY_DIAL_MAX_PACKETS_PER_PEER {
            assert!(buffers.push(peer, Bytes::from(vec![n as u8])));
        }
        assert!(!buffers.push(peer, Bytes::from_static(b"newest")));

        let packets = buffers.take(&peer);
        assert_eq!(packets.len(), LAZY_DIAL_MAX_PACKETS_PER_PEER);
        assert_eq!(packets.front().unwrap().as_ref(), &[0]);
        assert_eq!(
            packets.back().unwrap().as_ref(),
            &[(LAZY_DIAL_MAX_PACKETS_PER_PEER - 1) as u8]
        );
    }

    #[test]
    fn lazy_dial_buffer_caps_total_retention_across_peers() {
        let mut buffers = LazyDialBuffers::default();
        for n in 0..LAZY_DIAL_MAX_PACKETS_TOTAL {
            assert!(buffers.push(test_peer((n % 8) as u8 + 3), Bytes::from_static(b"x")));
        }
        assert!(!buffers.push(test_peer(42), Bytes::from_static(b"x")));
    }

    #[test]
    fn only_a_deliberate_leave_prunes_the_member() {
        // A `ray leave` (LEAVE_CODE) is the only close a coordinator acts on by
        // pruning the member from the signed roster.
        assert!(CloseReason::Left.prunes_member());
        // A kick (the peer removed *us* from its view) must never evict the
        // closer: that is what let a flapping link's mutual prune desync the mesh.
        assert!(!CloseReason::Kicked.prunes_member());
        // A transient drop keeps the member (offline peers stay in the roster).
        assert!(!CloseReason::Transient.prunes_member());
    }

    #[derive(Default)]
    struct FakeTunWriter {
        written: Arc<AsyncMutex<Vec<Vec<u8>>>>,
    }

    impl crate::tun::TunWrite for FakeTunWriter {
        async fn write_packet(&mut self, packet: &[u8]) -> anyhow::Result<()> {
            self.written.lock().await.push(packet.to_vec());
            Ok(())
        }
    }

    #[tokio::test]
    async fn tun_writer_writes_when_active() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(true));
        let handle = spawn_tun_writer(writer, rx, active, Arc::new(ForwardMetrics::default()));
        tx.send(Bytes::from_static(b"kept")).await.unwrap();
        drop(tx); // close channel so the writer task exits
        handle.await.unwrap();
        let got = sink.lock().await;
        assert_eq!(got.as_slice(), &[b"kept".to_vec()]);
    }

    #[tokio::test]
    async fn tun_writer_counts_packets_larger_than_the_mtu() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(true));
        let stats = Arc::new(ForwardMetrics::default());
        let handle = spawn_tun_writer(writer, rx, active, Arc::clone(&stats));
        let oversize = vec![0u8; usize::from(crate::tun::TUN_MTU) + 1];
        tx.send(Bytes::from(oversize)).await.unwrap();
        tx.send(Bytes::from_static(b"kept")).await.unwrap();
        drop(tx);
        handle.await.unwrap();
        assert_eq!(sink.lock().await.as_slice(), &[b"kept".to_vec()]);
        assert_eq!(stats.drop_count(DropReason::PacketTooBig), 1);
    }

    #[tokio::test]
    async fn tun_writer_drops_when_inactive() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(false));
        let handle = spawn_tun_writer(writer, rx, active, Arc::new(ForwardMetrics::default()));
        tx.send(Bytes::from_static(b"dropped")).await.unwrap();
        drop(tx);
        handle.await.unwrap();
        assert!(sink.lock().await.is_empty());
    }

    struct BatchingTunWriter {
        batches: Arc<AsyncMutex<Vec<Vec<Vec<u8>>>>>,
    }

    impl crate::tun::TunWrite for BatchingTunWriter {
        async fn write_packet(&mut self, _packet: &[u8]) -> anyhow::Result<()> {
            unreachable!("batch-capable writer must receive write_packets")
        }

        fn write_batch_size(&self) -> usize {
            8
        }

        async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
            self.batches
                .lock()
                .await
                .push(packets.iter().map(|packet| packet.to_vec()).collect());
            Ok(())
        }
    }

    #[tokio::test]
    async fn tun_writer_drains_ready_packets_into_one_batch() {
        use std::sync::atomic::AtomicBool;
        let batches = Arc::new(AsyncMutex::new(Vec::new()));
        let writer = BatchingTunWriter {
            batches: Arc::clone(&batches),
        };
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        tx.send(Bytes::from_static(b"one")).await.unwrap();
        tx.send(Bytes::from_static(b"two")).await.unwrap();
        tx.send(Bytes::from_static(b"three")).await.unwrap();
        drop(tx);

        let stats = Arc::new(ForwardMetrics::default());
        spawn_tun_writer(
            writer,
            rx,
            Arc::new(AtomicBool::new(true)),
            Arc::clone(&stats),
        )
        .await
        .unwrap();

        assert_eq!(
            batches.lock().await.as_slice(),
            &[vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]]
        );
        assert_eq!(stats.tun_write_batches.get(), 1);
        assert_eq!(stats.tun_write_packets.get(), 3);
        assert_eq!(stats.tun_write_batch_limit.get(), 8);
    }

    /// Mesh address the test packets are sourced from; passed to
    /// `evaluate_inbound` as the sending peer's assigned IP so the ingress
    /// anti-spoof check passes.
    const TEST_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 5);
    /// Another mesh address, standing in for a peer other than the sender.
    const OTHER_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 3);

    /// An IPv6/TCP packet from `src` to `dst`, enough for
    /// `firewall::parse_packet_info` and the anti-spoof check.
    fn make_tcp_packet_between(src: Ipv6Addr, dst: Ipv6Addr, dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 44];
        p[0] = 0x60; // IPv6
        p[5] = 4; // payload length: the truncated TCP header below
        p[6] = 6; // next header = TCP
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40] = 0;
        p[41] = 80; // src port 80
        p[42] = (dst_port >> 8) as u8;
        p[43] = dst_port as u8;
        p
    }

    /// The common case: from TEST_V6 to another mesh address.
    fn make_tcp_packet(dst_port: u16) -> Vec<u8> {
        make_tcp_packet_between(TEST_V6, OTHER_V6, dst_port)
    }

    /// An IPv4 TCP packet. Nothing on the mesh produces one any more, which is
    /// the reason to build one by hand: the rules that reject it have to be
    /// exercised by something.
    fn make_tcp_packet_v4(src: [u8; 4], dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45; // IPv4, 5-word header
        p[2] = 0;
        p[3] = 24; // total length
        p[8] = 64; // TTL
        p[9] = 6; // protocol = TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20] = 0;
        p[21] = 80; // src port 80
        p[22] = (dst_port >> 8) as u8;
        p[23] = dst_port as u8;
        p
    }

    /// This node's mesh address in the `evaluate_inbound` tests. Distinct from the
    /// peer/packet addresses; only consulted by the exit return-traffic path.
    const MY_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);
    /// A routable public IPv6 host, standing in for whatever an exit tunnel
    /// reached on our behalf. Must be `is_transitable` for the return-path
    /// exemption to fire.
    const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

    /// Exit state for the firewall/anti-spoof tests: no exit offered and none
    /// selected, so neither exit path fires (their destinations are overlay IPs).
    fn no_exit() -> ExitContext {
        ExitContext {
            my_v6: MY_V6,
            ..Default::default()
        }
    }

    fn inbound_fw(default: Action, rules: Vec<firewall::FirewallRule>) -> SharedFirewall {
        SharedFirewall::new(testing::config(default, Action::Allow, rules))
    }

    fn inbound_port_rule(
        action: Action,
        protocol: firewall::Protocol,
        port: u16,
    ) -> firewall::FirewallRule {
        testing::rule(
            Direction::In,
            action,
            protocol,
            Some((port, port)),
            firewall::PeerFilter::Any,
        )
    }

    #[test]
    fn inbound_oversized_datagram_dropped_as_malformed() {
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let peer = fresh_peer();
        let huge = vec![0u8; MAX_PEER_DATAGRAM + 1];
        assert_decision!(inbound(&huge, &fw, &no_exit(), &peer), DropMalformed);
    }

    #[test]
    fn inbound_ipv6_evaluated_by_firewall() {
        let fw = inbound_fw(Action::Deny, vec![]);
        let peer = fresh_peer();
        // 44 bytes, so the TCP ports are present: without them the packet is
        // unclassifiable and would be dropped as malformed before the firewall.
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 6; // TCP
        // src is the sender's own mesh address, or the anti-spoof check drops it
        // before the firewall is consulted.
        pkt[8..24].copy_from_slice(&TEST_V6.octets());
        // dst in the overlay 200::/7 range so it takes the firewall path (a
        // non-overlay dst would instead be evaluated as exit-node transit).
        pkt[24] = 0x02;
        assert_decision!(inbound(&pkt, &fw, &no_exit(), &peer), DropFirewall);
    }

    #[test]
    fn inbound_firewall_denied_port() {
        let peer = fresh_peer();
        let fw = inbound_fw(
            Action::Allow,
            vec![inbound_port_rule(Action::Deny, firewall::Protocol::Tcp, 22)],
        );
        let blocked = make_tcp_packet(22);
        let allowed = make_tcp_packet(80);
        assert_decision!(inbound(&blocked, &fw, &no_exit(), &peer), DropFirewall);
        assert_decision!(inbound(&allowed, &fw, &no_exit(), &peer), Accept);
    }

    #[test]
    fn inbound_clean_tcp_denied_by_secure_default() {
        // The built-in default denies unsolicited inbound TCP (no service port is
        // exposed out of the box).
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let pkt = make_tcp_packet(443);
        assert_decision!(inbound(&pkt, &fw, &no_exit(), &peer), DropFirewall);
    }

    #[test]
    fn inbound_icmp_accepted_by_default() {
        // Inbound ICMP is allowed-by-default so ping/reachability works out of the
        // box even under the deny-inbound default.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60; // IPv6
        pkt[5] = 8;
        pkt[6] = 58; // next header = ICMPv6
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&TEST_V6.octets());
        pkt[24..40].copy_from_slice(&OTHER_V6.octets());
        pkt[40] = 128; // ICMPv6 echo request
        assert_decision!(inbound(&pkt, &fw, &no_exit(), &peer), Accept);
    }

    /// TCP checksum over the IPv6 pseudo-header (RFC 2460 §8.1): src, dst,
    /// the upper-layer length as a 32-bit big-endian, three zero bytes and the
    /// next-header value, followed by the TCP segment itself.
    fn tcp_csum_v6(pkt: &[u8]) -> u16 {
        tcp_csum_v6_at(pkt, 40)
    }

    /// [`tcp_csum_v6`] for a TCP header at `tcp_off`, past any extension headers.
    fn tcp_csum_v6_at(pkt: &[u8], tcp_off: usize) -> u16 {
        let tcp = &pkt[tcp_off..];
        let mut sum: u32 = 0;
        for chunk in pkt[8..40].chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        sum += tcp.len() as u32;
        sum += 6; // next header = TCP
        for (i, chunk) in tcp.chunks(2).enumerate() {
            if i == 8 {
                continue; // the checksum field itself
            }
            let v = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += v as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Held by tests that change or depend on the process-global SSH NAT port.
    static SSH_NAT_PORT_TEST: Mutex<()> = Mutex::new(());

    #[test]
    fn ssh_nat_rewrites_port_and_keeps_checksum_valid() {
        let _port = SSH_NAT_PORT_TEST.lock().unwrap_or_else(|e| e.into_inner());
        // `SSH_NAT` is a process-global `OnceLock`, so another test in this binary
        // (e.g. the headless daemon build) may seed it first, making our
        // `init_ssh_nat` a no-op. Read the addresses the NAT actually holds and
        // build the packet from those, so the test is independent of run order.
        init_ssh_nat(Ipv6Addr::LOCALHOST);
        set_ssh_nat_port(2222);
        set_ssh_nat_active(true);
        let our_v6 = ssh_nat().expect("nat active").v6;

        // IPv6 TCP packet from a peer to our configured mesh port.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload = TCP header
        pkt[6] = 6; // next header = TCP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        pkt[24..40].copy_from_slice(&our_v6.octets()); // dst (us)
        pkt[40..42].copy_from_slice(&5000u16.to_be_bytes()); // src port
        pkt[42..44].copy_from_slice(&2222u16.to_be_bytes());
        pkt[52] = 0x50; // data offset = 5 (20-byte TCP header)
        let ck = tcp_csum_v6(&pkt);
        pkt[56..58].copy_from_slice(&ck.to_be_bytes());

        let info = firewall::parse_packet_info(&pkt).unwrap();
        assert_eq!(
            rewrite_ssh_port(&mut pkt, &info, true),
            SshRewrite::Rewritten
        );
        let info2 = firewall::parse_packet_info(&pkt).unwrap();
        assert_eq!(
            info2.dst_port, SSH_LISTEN_PORT,
            "dest port rewritten from the configured port to listen"
        );
        // The incrementally-updated checksum must equal a freshly computed one.
        let field = u16::from_be_bytes([pkt[56], pkt[57]]);
        assert_eq!(
            field,
            tcp_csum_v6(&pkt),
            "checksum stays valid after rewrite"
        );

        pkt[8..24].copy_from_slice(&our_v6.octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        pkt[40..42].copy_from_slice(&SSH_LISTEN_PORT.to_be_bytes());
        pkt[42..44].copy_from_slice(&5000u16.to_be_bytes());
        let reply_ck = tcp_csum_v6(&pkt);
        pkt[56..58].copy_from_slice(&reply_ck.to_be_bytes());
        let reply = firewall::parse_packet_info(&pkt).unwrap();
        assert_eq!(
            rewrite_ssh_port(&mut pkt, &reply, false),
            SshRewrite::Rewritten
        );
        assert_eq!(firewall::parse_packet_info(&pkt).unwrap().src_port, 2222);
        assert_eq!(u16::from_be_bytes([pkt[56], pkt[57]]), tcp_csum_v6(&pkt));

        // A hop-by-hop header before TCP: the port and checksum live past it, at
        // the offset the parser found, and the extension header is left alone.
        // Kept in this test because the NAT config is process-global.
        let mut ext = vec![0u8; 68];
        ext[0] = 0x60;
        ext[4..6].copy_from_slice(&28u16.to_be_bytes()); // 8 hop-by-hop + 20 TCP
        ext[6] = 0; // next header = hop-by-hop
        ext[7] = 64;
        ext[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        ext[24..40].copy_from_slice(&our_v6.octets());
        ext[40] = 6; // hop-by-hop next header = TCP
        ext[41] = 0; // 8 octets
        ext[42] = 1; // PadN option filling the rest
        ext[43] = 4;
        ext[48..50].copy_from_slice(&5000u16.to_be_bytes());
        ext[50..52].copy_from_slice(&2222u16.to_be_bytes());
        ext[60] = 0x50;
        let ck = tcp_csum_v6_at(&ext, 48);
        ext[64..66].copy_from_slice(&ck.to_be_bytes());
        let hop_by_hop: [u8; 8] = ext[40..48].try_into().expect("8-byte slice");

        let info = firewall::parse_packet_info(&ext).unwrap();
        assert_eq!(info.transport_offset, 48);
        assert_eq!(
            rewrite_ssh_port(&mut ext, &info, true),
            SshRewrite::Rewritten
        );
        assert_eq!(ext[40..48], hop_by_hop, "extension header untouched");
        assert_eq!(
            firewall::parse_packet_info(&ext).unwrap().dst_port,
            SSH_LISTEN_PORT
        );
        assert_eq!(
            u16::from_be_bytes([ext[64], ext[65]]),
            tcp_csum_v6_at(&ext, 48),
            "checksum stays valid behind an extension header"
        );

        // A packet to the mesh port too short to hold the checksum cannot be
        // rewritten, and says so, so the caller drops it rather than handing
        // it to the host on the mesh port.
        let mut short = pkt[..40 + 16].to_vec();
        short[8..24].copy_from_slice(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9).octets());
        short[24..40].copy_from_slice(&our_v6.octets());
        short[42..44].copy_from_slice(&2222u16.to_be_bytes());
        let short_info = firewall::parse_packet_info(&short).unwrap();
        assert_eq!(
            rewrite_ssh_port(&mut short, &short_info, true),
            SshRewrite::Truncated
        );
        // Another port is left alone, however short.
        short[42..44].copy_from_slice(&80u16.to_be_bytes());
        let short_info = firewall::parse_packet_info(&short).unwrap();
        assert_eq!(
            rewrite_ssh_port(&mut short, &short_info, true),
            SshRewrite::Untouched
        );

        // Inactive -> no rewrite.
        set_ssh_nat_active(false);
        let mut pkt2 = pkt.clone();
        let info3 = firewall::parse_packet_info(&pkt2).unwrap();
        assert_eq!(
            rewrite_ssh_port(&mut pkt2, &info3, true),
            SshRewrite::Untouched
        );
        set_ssh_nat_port(SSH_PORT);
    }

    #[test]
    fn csum_replace2_round_trips() {
        // Swapping a field value and swapping it back restores the checksum.
        let c = 0x1234u16;
        assert_eq!(csum_replace2(csum_replace2(c, 22, 41384), 41384, 22), c);
    }

    /// IPv4 transit still requires a canonical source and an exit grant.
    #[test]
    fn ipv4_transit_requires_canonical_source_and_network_permission() {
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Deny, vec![]);
        let exit = no_exit();
        let packet = make_tcp_packet_v4(ipv4::WIRE_CLIENT_ADDR.octets(), [8, 8, 8, 8], 443);
        assert_decision!(
            evaluate_inbound(&packet, &fw, &exit, &peer, TEST_V6, "example"),
            DropExit
        );
        exit.server.reload([("example", &[peer.to_string()][..])]);
        assert_decision!(
            evaluate_inbound(&packet, &fw, &exit, &peer, TEST_V6, "example"),
            Accept
        );
        assert_decision!(
            evaluate_inbound(&packet, &fw, &exit, &peer, TEST_V6, "other"),
            DropExit
        );
        for destination in [
            [127, 0, 0, 1],
            [10, 0, 0, 1],
            [169, 254, 169, 254],
            [192, 0, 0, 2],
            [10, 64, 0, 2],
            [10, 65, 0, 1],
            [198, 19, 0, 1],
        ] {
            let packet = make_tcp_packet_v4(ipv4::WIRE_CLIENT_ADDR.octets(), destination, 443);
            assert!(!matches!(
                evaluate_inbound(&packet, &fw, &exit, &peer, TEST_V6, "example"),
                InboundDecision::Accept(_)
            ));
        }
        // The local address never belongs on the wire: a client translates it first.
        for source in [[192, 0, 0, 3], ipv4::LOCAL_CLIENT_ADDR.octets()] {
            let spoof = make_tcp_packet_v4(source, [8, 8, 8, 8], 443);
            assert_decision!(
                evaluate_inbound(&spoof, &fw, &exit, &peer, TEST_V6, "example"),
                DropSpoof
            );
        }
    }

    #[test]
    fn ipv4_return_traffic_requires_selected_gateway_and_open_flow() {
        let peer = fresh_peer();
        let other = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(peer);
        let mut reply = make_tcp_packet_v4([8, 8, 8, 8], ipv4::WIRE_CLIENT_ADDR.octets(), 50000);
        reply[20..22].copy_from_slice(&443u16.to_be_bytes());
        assert_decision!(inbound(&reply, &fw, &exit, &peer), DropFirewall);
        // The firewall sees our outbound flow before translation, from the local
        // address, and still admits its reply to the wire address.
        let mut request = make_tcp_packet_v4(ipv4::LOCAL_CLIENT_ADDR.octets(), [8, 8, 8, 8], 443);
        request[20..22].copy_from_slice(&50000u16.to_be_bytes());
        let info = firewall::parse_packet_info(&request).unwrap();
        assert!(
            fw.evaluate_packet(Direction::Out, &info, &peer, |name| name == "test-net")
                .is_allow()
        );
        assert!(matches!(
            inbound(&reply, &fw, &exit, &peer),
            InboundDecision::Accept(info) if info.dst_ip == IpAddr::V4(ipv4::WIRE_CLIENT_ADDR)
        ));
        assert_decision!(
            evaluate_inbound(&reply, &fw, &exit, &other, OTHER_V6, "test-net"),
            DropSpoof
        );
        // A reply to the local address did not come from a gateway.
        let mut local = make_tcp_packet_v4([8, 8, 8, 8], ipv4::LOCAL_CLIENT_ADDR.octets(), 50000);
        local[20..22].copy_from_slice(&443u16.to_be_bytes());
        assert_decision!(inbound(&local, &fw, &exit, &peer), DropSpoof);
    }

    /// A whole IPv4 TCP segment with valid IP and TCP checksums, which
    /// [`ipv4::rewrite`] needs (it refuses a truncated TCP header).
    pub(super) fn checksummed_tcp_v4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
    ) -> Bytes {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&4096u16.to_be_bytes());
        let check = tcp_v4_checksum(&p);
        p[36..38].copy_from_slice(&check.to_be_bytes());
        let check = crate::reject::icmpv4_checksum(&p[..20]);
        p[10..12].copy_from_slice(&check.to_be_bytes());
        Bytes::from(p)
    }

    /// The TCP checksum over `p`'s pseudo-header and segment: 0 when it is valid.
    pub(super) fn tcp_v4_checksum(p: &[u8]) -> u16 {
        let mut pseudo = p[12..20].to_vec();
        pseudo.extend([0, 6]);
        pseudo.extend(((p.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&p[20..]);
        crate::reject::icmpv4_checksum(&pseudo)
    }

    /// Old clients put the wire address on their TUN; new ones keep the local one
    /// and translate at the mesh boundary. A gateway cannot tell them apart, and
    /// its returns reach either.
    #[tokio::test]
    async fn old_and_new_ipv4_exit_clients_look_the_same_to_a_gateway() {
        let client = fresh_peer();
        let gateway_id = fresh_peer();
        let internet = Ipv4Addr::new(8, 8, 8, 8);
        let local = checksummed_tcp_v4(ipv4::LOCAL_CLIENT_ADDR, internet, 50000, 443, 2);
        let old_wire = checksummed_tcp_v4(ipv4::WIRE_CLIENT_ADDR, internet, 50000, 443, 2);
        let new_wire = ipv4::client_to_wire(local.clone()).unwrap();
        assert_eq!(
            new_wire, old_wire,
            "the new client's packet is the old one's"
        );

        // The gateway, unchanged on the wire: it accepts transit from the wire
        // address and leases it an address in the new pool.
        let gateway = no_exit();
        gateway
            .server
            .reload([("example", &[client.to_string()][..])]);
        let dir = tempfile::tempdir().unwrap();
        gateway
            .server
            .ipv4
            .initialize(dir.path().join("leases.json"))
            .unwrap();
        let gateway_fw = inbound_fw(Action::Deny, vec![]);
        assert_decision!(
            evaluate_inbound(
                &old_wire,
                &gateway_fw,
                &gateway,
                &client,
                TEST_V6,
                "example"
            ),
            Accept
        );
        let leased = gateway
            .server
            .ipv4
            .outbound(old_wire, TEST_V6, "example".into())
            .await
            .unwrap();
        let lease = Ipv4Addr::new(leased[12], leased[13], leased[14], leased[15]);
        assert!(ipv4::is_server_addr(lease), "{lease}");
        assert_eq!(lease.octets()[..2], [10, 65]);
        assert_eq!(tcp_v4_checksum(&leased), 0);

        // The internet answers the lease; the gateway restores the wire address,
        // which is what an old client holds and a new one expects.
        let answer = checksummed_tcp_v4(internet, lease, 443, 50000, 0x12);
        let returned = ipv4::rewrite(answer, lease, ipv4::WIRE_CLIENT_ADDR).unwrap();
        assert_eq!(&returned[16..20], &ipv4::WIRE_CLIENT_ADDR.octets());

        // The new client admits it against the flow its firewall saw leave from
        // the local address, then delivers it there.
        let client_fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let info = firewall::parse_packet_info(&local).unwrap();
        assert!(
            client_fw
                .evaluate_packet(Direction::Out, &info, &gateway_id, |name| name
                    == "test-net")
                .is_allow()
        );
        assert_decision!(
            inbound(&returned, &client_fw, &exit_via(gateway_id), &gateway_id),
            Accept
        );
        let delivered = ipv4::client_from_wire(returned).unwrap();
        assert_eq!(&delivered[16..20], &ipv4::LOCAL_CLIENT_ADDR.octets());
        assert_eq!(crate::reject::icmpv4_checksum(&delivered[..20]), 0);
        assert_eq!(tcp_v4_checksum(&delivered), 0);
    }

    #[test]
    fn inbound_mesh_ipv4_is_never_accepted() {
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Allow, vec![]);
        let pkt = make_tcp_packet_v4([100, 64, 0, 5], [100, 64, 0, 9], 80);

        // Not our exit peer: plain anti-spoofing.
        assert_decision!(inbound(&pkt, &fw, &no_exit(), &peer), DropSpoof);

        // And with the sender as our selected exit peer, where the exemption for
        // return traffic fires for real return packets. `100.64.0.0/10` is not
        // transitable and the destination is not our mesh v6, so it still cannot
        // be mistaken for one.
        assert_decision!(inbound(&pkt, &fw, &exit_via(peer), &peer), DropSpoof);
    }

    #[test]
    fn inbound_spoofed_source_ip_dropped() {
        // A packet whose source IP isn't the sending peer's assigned mesh IP is
        // dropped as spoofed, before the firewall or any in-daemon listener sees
        // it, even when the firewall would otherwise allow it.
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Allow, vec![]);
        let pkt = make_tcp_packet(80); // sourced from TEST_V6
        // Same packet, but the peer is supposedly assigned a different IP.
        assert_decision!(
            evaluate_inbound(
                &pkt,
                &fw,
                &no_exit(),
                &peer,
                Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9),
                "test-net"
            ),
            DropSpoof
        );
        // With the matching peer IP it passes.
        assert_decision!(inbound(&pkt, &fw, &no_exit(), &peer), Accept);
    }

    /// A TCP packet from TEST_V6 to `dst`, a non-overlay destination.
    fn make_packet_to(dst: Ipv6Addr) -> Vec<u8> {
        make_tcp_packet_between(TEST_V6, dst, 443)
    }

    /// A TCP packet from TEST_V6 to a public (non-overlay) destination.
    fn make_public_packet() -> Vec<u8> {
        make_packet_to(PUBLIC_V6)
    }

    #[test]
    fn internet_bound_dropped_when_not_an_exit() {
        // With no exit offered, a packet to the internet is dropped (not leaked),
        // even though the source IP is legitimate.
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Allow, vec![]);
        assert_decision!(
            inbound(&make_public_packet(), &fw, &no_exit(), &peer),
            DropExit
        );
    }

    /// A gateway does not become a way onto its own LAN. The client is allowed
    /// to transit, and the destination is a perfectly ordinary global address --
    /// it is a neighbour of the gateway's, which is the only thing that stops it.
    #[test]
    fn an_allowed_client_still_cannot_transit_onto_the_gateways_own_lan() {
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = no_exit();
        exit.server
            .reload([("test-net", vec![peer.to_string()].as_slice())]);
        exit.server.set_on_link(
            crate::exit_node::parse_host_interfaces("eth0 inet6 2001:db8:1:2::5/64 scope global")
                .on_link,
        );
        let lan_neighbour: std::net::Ipv6Addr = "2001:db8:1:2::1".parse().unwrap();
        assert!(
            matches!(
                inbound(&make_packet_to(lan_neighbour), &fw, &exit, &peer),
                InboundDecision::DropExit
            ),
            "the gateway's /64 is global, so is_transitable cannot refuse it and \
             is_self_addr does not cover a neighbour"
        );
        // And the same gateway still forwards to the actual internet.
        assert_decision!(inbound(&make_public_packet(), &fw, &exit, &peer), Accept);
    }

    #[test]
    fn internet_bound_accepted_for_allowed_exit_user() {
        // When we offer an exit to this sender, the internet-bound packet is
        // accepted for forwarding, bypassing the (deny-all) inbound firewall.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default()); // deny inbound
        let exit = no_exit();
        exit.server
            .reload([("test-net", vec![peer.to_string()].as_slice())]);
        assert_decision!(inbound(&make_public_packet(), &fw, &exit, &peer), Accept);
        // A different sender we don't allow is still dropped.
        let other = fresh_peer();
        assert_decision!(inbound(&make_public_packet(), &fw, &exit, &other), DropExit);
    }

    #[test]
    fn exit_transit_refuses_the_gateways_own_network() {
        // An allowed exit client gets the internet, not the inside of the gateway:
        // its LAN, its loopback, and above all the cloud metadata service (which
        // hands out the gateway's instance credentials) are all refused.
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Allow, vec![]);
        let exit = no_exit();
        exit.server
            .reload([("test-net", vec![peer.to_string()].as_slice())]);
        for dst in [
            // fe80::/10 link-local, which is where the v6 metadata address lives
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), // the gateway's LAN
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5), // fc00::/7 unique-local
            Ipv6Addr::LOCALHOST,                        // the gateway's loopback
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), // multicast
            Ipv6Addr::UNSPECIFIED,
        ] {
            assert!(
                matches!(
                    inbound(&make_packet_to(dst), &fw, &exit, &peer),
                    InboundDecision::DropExit
                ),
                "exit node transited a packet to {dst:?}, which is not on the internet"
            );
        }
        // A genuinely public destination still goes through.
        assert_decision!(inbound(&make_public_packet(), &fw, &exit, &peer), Accept);
    }

    #[test]
    fn exit_transit_refuses_the_gateways_own_public_ip() {
        // The gateway's own public address is globally routable, but a packet
        // transited to it is local-delivered by the gateway's kernel, reaching its
        // services without ever passing its rayfish inbound firewall. Refused: an
        // exit offer is a way to the internet, not into the gateway host.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default()); // deny inbound
        let exit = no_exit();
        exit.server
            .reload([("test-net", vec![peer.to_string()].as_slice())]);
        let self_addr = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 0x1);
        let neighbour = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 0x2);
        exit.server.set_self_addrs([IpAddr::V6(self_addr)].into());
        assert_decision!(
            inbound(&make_packet_to(self_addr), &fw, &exit, &peer),
            DropExit
        );
        // A neighboring public destination still transits.
        assert_decision!(
            inbound(&make_packet_to(neighbour), &fw, &exit, &peer),
            Accept
        );
    }

    /// A TCP packet from a public source (8.8.8.8) to `dst` (an overlay IP): the
    /// shape of exit-node return traffic arriving from our exit peer.
    fn make_return_packet(dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 44];
        p[0] = 0x60; // IPv6
        p[5] = 4; // payload length: the truncated TCP header below
        p[6] = 6; // next header = TCP
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&PUBLIC_V6.octets()); // src: from the internet
        p[24..40].copy_from_slice(&dst.octets()); // dst = our mesh IP
        p[40] = 1;
        p[41] = 0xbb; // src port 443
        p
    }

    /// Exit state where `peer` is our selected exit node on `test-net`.
    fn exit_via(peer: EndpointId) -> ExitContext {
        let exit = no_exit();
        exit.client.set(Some(crate::exit_node::ExitSelection {
            carries: ExitFamilies::Dual,
            peer_user: peer,
            ipv6: TEST_V6,
            network: SmolStr::new("test-net"),
        }));
        exit
    }

    /// The outbound half of the flow `make_return_packet` answers: our mesh IP to
    /// 8.8.8.8:443. Sending it through the firewall records the conntrack entry.
    fn open_flow_to_internet(fw: &SharedFirewall, peer: &EndpointId) {
        let mut p = vec![0u8; 44];
        p[0] = 0x60; // IPv6
        p[5] = 4;
        p[6] = 6; // next header = TCP
        p[7] = 64;
        p[8..24].copy_from_slice(&MY_V6.octets()); // src = us
        p[24..40].copy_from_slice(&PUBLIC_V6.octets()); // dst: the internet
        p[42] = 1;
        p[43] = 0xbb; // dst port 443
        let info = firewall::parse_packet_info(&p).unwrap();
        assert!(
            fw.evaluate_packet(Direction::Out, &info, peer, |name| name == "test-net")
                .is_allow()
        );
    }

    #[test]
    fn exit_return_traffic_accepted_past_antispoof() {
        // A reply from our exit peer (public src, our mesh IP as dst) is accepted
        // even though its source is not the peer's mesh IP: the anti-spoof check it
        // could never satisfy is skipped. It still goes through the firewall, and
        // what lets it past the deny-inbound default is the conntrack entry our own
        // outbound packet created.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(peer);
        open_flow_to_internet(&fw, &peer);
        assert_decision!(
            inbound(&make_return_packet(MY_V6), &fw, &exit, &peer),
            Accept
        );
    }

    #[test]
    fn exit_peer_cannot_inject_unsolicited_traffic() {
        // The exit peer carries our internet traffic, which does NOT make it trusted
        // to reach our local ports. With no flow of ours to answer, the same packet
        // is dropped by the firewall like any other unsolicited inbound traffic.
        // Otherwise `exit-node use` would silently hand that peer the ability to
        // dial every service on this host, bypassing the firewall entirely.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default()); // deny inbound
        let exit = exit_via(peer);
        assert_decision!(
            inbound(&make_return_packet(MY_V6), &fw, &exit, &peer),
            DropFirewall
        );
    }

    #[test]
    fn an_inbound_allow_does_not_admit_unsolicited_exit_traffic() {
        // An allow-inbound default (or a rule such as mesh SSH's) speaks for mesh
        // peers. A flow started from the gateway's side of the exit must still
        // answer one of ours, or anyone routing to the gateway reaches our ports.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig {
            default_inbound: firewall::Action::Allow,
            ..Default::default()
        });
        let exit = exit_via(peer);
        assert_decision!(
            inbound(&make_return_packet(MY_V6), &fw, &exit, &peer),
            DropFirewall
        );
        open_flow_to_internet(&fw, &peer);
        assert_decision!(
            inbound(&make_return_packet(MY_V6), &fw, &exit, &peer),
            Accept
        );
    }

    #[test]
    fn exit_return_traffic_not_addressed_to_us_is_spoof() {
        // The relaxation only applies to packets addressed to our own mesh IP; a
        // public-sourced packet to some other overlay IP still fails anti-spoof.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(peer);
        assert_decision!(
            inbound(
                &make_return_packet(Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 42)),
                &fw,
                &exit,
                &peer
            ),
            DropSpoof
        );
    }

    #[test]
    fn exit_return_traffic_from_wrong_peer_is_spoof() {
        // A public-sourced packet from a peer that is NOT our exit peer gets no
        // relaxation and is dropped as spoofed. The wrong peer has its own mesh IP
        // (two peers never share one), so neither the identity nor the IP match.
        let exit_peer = fresh_peer();
        let other = fresh_peer();
        let other_ip = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9);
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(exit_peer);
        assert_decision!(
            evaluate_inbound(
                &make_return_packet(MY_V6),
                &fw,
                &exit,
                &other,
                other_ip,
                "test-net"
            ),
            DropSpoof
        );
    }

    #[test]
    fn exit_return_traffic_accepted_by_ip_when_identity_differs() {
        // Regression: the exemption must admit return traffic from our exit peer
        // even when the sender's resolved user identity does not match the
        // selection's (a device-vs-user-key mismatch). The verified mesh IPv6 the
        // reader resolves for the sender is the robust match: it is derived from
        // the identity that actually dialed, so it cannot be forged. Without the
        // IP match every reply from the exit node was dropped as spoofed and
        // traffic never flowed.
        let selected_user = fresh_peer();
        let arriving_user = fresh_peer(); // resolves differently
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = no_exit();
        exit.client.set(Some(crate::exit_node::ExitSelection {
            carries: ExitFamilies::Dual,
            peer_user: selected_user,
            ipv6: TEST_V6, // the exit peer's mesh IPv6
            network: SmolStr::new("test-net"),
        }));
        open_flow_to_internet(&fw, &arriving_user);
        assert_decision!(
            evaluate_inbound(
                &make_return_packet(MY_V6),
                &fw,
                &exit,
                &arriving_user, // identity does NOT match selection.peer_user
                TEST_V6,        // but the verified mesh IP does
                "test-net"
            ),
            Accept
        );
    }

    #[test]
    fn exit_return_traffic_accepted_on_any_shared_network() {
        // The gateway tags its replies via the generic route(), which picks the
        // lexically-smallest network it shares with us, not necessarily the one we
        // selected the exit on. The exemption is scoped to the peer identity, not
        // the tag: a reply from our exit peer is accepted whichever shared
        // network's handle it arrives under.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(peer); // selected on "test-net"
        open_flow_to_internet(&fw, &peer);
        assert_decision!(
            evaluate_inbound(
                &make_return_packet(MY_V6),
                &fw,
                &exit,
                &peer,
                TEST_V6,
                "another-net"
            ),
            Accept
        );
    }

    #[test]
    fn exit_return_traffic_with_martian_source_is_spoof() {
        // Symmetric to the outbound is_transitable check: the exit peer cannot
        // inject packets sourced from private/loopback/link-local space (e.g.
        // forging our LAN gateway at fe80::1), conntrack entry or not.
        let peer = fresh_peer();
        let fw = SharedFirewall::new(firewall::FirewallConfig::default());
        let exit = exit_via(peer);
        open_flow_to_internet(&fw, &peer);
        let mut p = make_return_packet(MY_V6);
        p[8..24].copy_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
        assert_decision!(inbound(&p, &fw, &exit, &peer), DropSpoof);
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

    /// A UDP fragment from `src` to [`MY_V6`]: the first (`offset` 0) carries
    /// the UDP header for `dst_port`, a later one only payload.
    fn udp_fragment(src: Ipv6Addr, dst_port: u16, id: u32, offset: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x60;
        pkt[6] = 44;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&MY_V6.octets());
        pkt[40] = 17;
        pkt[42..44].copy_from_slice(&((offset << 3) | 1).to_be_bytes());
        pkt[44..48].copy_from_slice(&id.to_be_bytes());
        if offset == 0 {
            pkt[48..50].copy_from_slice(&5353u16.to_be_bytes());
            pkt[50..52].copy_from_slice(&dst_port.to_be_bytes());
        } else {
            // Payload that would read as an open port if taken for a header.
            pkt[48..52].copy_from_slice(&[0x11, 0x94, 0x11, 0x94]);
        }
        pkt
    }

    /// A UDP send past the MTU arrives as fragments. The first meets the
    /// firewall; the rest follow its verdict and never meet a rule on their own.
    #[test]
    fn inbound_fragments_follow_their_first_fragments_verdict() {
        let peer = fresh_peer();
        let fw = inbound_fw(
            Action::Deny,
            vec![inbound_port_rule(
                Action::Allow,
                firewall::Protocol::Udp,
                4500,
            )],
        );
        let mut verdicts = FragmentVerdicts::default();
        let mut eval = |pkt: &[u8]| {
            super::evaluate_inbound(
                pkt,
                &fw,
                &no_exit(),
                InboundPeer {
                    identity: &peer,
                    device: &peer,
                    ipv6: TEST_V6,
                    network: "test-net",
                    shares_network: &|name| name == "test-net",
                },
                &mut verdicts,
            )
        };
        // Before its first fragment, a later one has nothing to follow.
        assert_decision!(eval(&udp_fragment(TEST_V6, 0, 1, 185)), DropFragment);
        assert_decision!(eval(&udp_fragment(TEST_V6, 4500, 1, 0)), Accept);
        assert_decision!(eval(&udp_fragment(TEST_V6, 0, 1, 185)), Accept);
        // A refused first fragment refuses the rest of its packet.
        assert_decision!(eval(&udp_fragment(TEST_V6, 9999, 2, 0)), DropFirewall);
        assert_decision!(eval(&udp_fragment(TEST_V6, 0, 2, 185)), DropFragment);
        // The source check runs on every fragment, not just the first.
        let other = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 9);
        assert_decision!(eval(&udp_fragment(other, 0, 1, 185)), DropSpoof);
    }

    /// TCP fragments to the mesh SSH port are refused before the firewall, so
    /// their later fragments find no verdict to follow either.
    #[test]
    fn ssh_port_fragments_are_refused() {
        let mut first = udp_fragment(TEST_V6, 2222, 7, 0);
        first[40] = 6;
        first.resize(48 + 20, 0);
        first[48 + 12] = 5 << 4;
        let f = firewall::parse_ipv6_fragment(&first).expect("a first fragment");
        assert!(is_ssh_fragment(&f.info, 2222));
        assert!(!is_ssh_fragment(&f.info, 22));
        let udp = firewall::parse_ipv6_fragment(&udp_fragment(TEST_V6, 2222, 7, 0))
            .expect("a first fragment");
        assert!(!is_ssh_fragment(&udp.info, 2222), "UDP is not SSH");

        // Through the inbound path, with the port the NAT holds right now.
        let _port = SSH_NAT_PORT_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let peer = fresh_peer();
        let fw = inbound_fw(Action::Allow, vec![]);
        let mut verdicts = FragmentVerdicts::default();
        let mut eval = |pkt: &[u8]| {
            super::evaluate_inbound(
                pkt,
                &fw,
                &no_exit(),
                InboundPeer {
                    identity: &peer,
                    device: &peer,
                    ipv6: TEST_V6,
                    network: "test-net",
                    shares_network: &|name| name == "test-net",
                },
                &mut verdicts,
            )
        };
        let mut to_ssh = first.clone();
        to_ssh[50..52].copy_from_slice(&ssh_port().to_be_bytes());
        assert_decision!(eval(&to_ssh), DropFragment);
        let mut later = udp_fragment(TEST_V6, 0, 7, 185);
        later[40] = 6;
        assert_decision!(eval(&later), DropFragment);
    }

    #[test]
    fn inbound_tcp_accepted_when_port_explicitly_opened() {
        // An explicit allow rule opens a port under the deny-inbound default.
        let peer = fresh_peer();
        let fw = inbound_fw(
            Action::Deny,
            vec![inbound_port_rule(
                Action::Allow,
                firewall::Protocol::Tcp,
                8080,
            )],
        );
        assert_decision!(
            inbound(&make_tcp_packet(8080), &fw, &no_exit(), &peer),
            Accept
        );
        // A different port stays denied.
        assert_decision!(
            inbound(&make_tcp_packet(9090), &fw, &no_exit(), &peer),
            DropFirewall
        );
    }

    #[tokio::test]
    async fn traffic_waits_after_failure_and_rechecks_the_roster() {
        let tmp = tempfile::tempdir().unwrap();
        let (_endpoint, registry) =
            crate::daemon::accept_handler_tests::test_registry(tmp.path()).await;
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
        use crate::firewall::{Action, FirewallConfig, FirewallRule, PeerFilter, Protocol};
        use crate::membership::derive_ipv6;
        use crate::tun::{TUN_MTU, TunRead, TunWrite, UnreadablePacket};
        use futures::FutureExt;
        use iroh::Endpoint;
        use iroh::endpoint::{QuicTransportConfig, presets};
        use simple_dns::{CLASS, Name, Packet, QTYPE, Question, RCODE, TYPE};
        use smol_str::SmolStr;
        use std::time::Duration;
        use tokio::sync::oneshot;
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
}
