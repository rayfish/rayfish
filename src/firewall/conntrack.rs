//! A tracked flow only ever admits replies to traffic that was itself allowed,
//! and it expires when idle.

use std::net::IpAddr;
use std::time::Duration;

use ray_proto::Direction;
use tokio::time::Instant;

use super::packet::PacketInfo;

/// How long an idle TCP flow with traffic in both directions stays established:
/// the minimum of RFC 5382. A command that runs for an hour without output must
/// still get its result.
const TCP_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);

/// Flows the tracker holds at most. A local process that opens this many can
/// push out other flows: unanswered ones go first, so a flood that gets no reply
/// does not touch answered flows, but one that gets replies can. A pushed out
/// flow gets no more return traffic under a deny default until this host sends
/// on it again.
pub(super) const MAX_FLOWS: usize = 65_536;

/// How long an idle TCP flow stays "established" (return traffic still allowed)
/// while the peer has not answered, or after one side closed.
pub(super) const TCP_FLOW_TIMEOUT: Duration = Duration::from_secs(300);

/// Keep final ACKs and retransmitted FINs admissible for a fixed closing window.
pub(super) const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(30);

/// UDP is connectionless: use a short window so return traffic for a recent
/// outbound query/datagram is allowed, but stale entries expire quickly.
const UDP_FLOW_TIMEOUT: Duration = Duration::from_secs(30);

/// A normalized connection flow, keyed by protocol + the local and peer
/// (ip, port) endpoints. Direction-agnostic: both directions of one connection
/// map to the same `Flow`, so return traffic matches the outbound entry.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub(super) struct Flow {
    pub(super) proto: u8,
    local_ip: IpAddr,
    local_port: u16,
    peer_ip: IpAddr,
    peer_port: u16,
    /// ICMP echo identifier (0 for TCP/UDP and non-echo ICMP). ICMP has no
    /// ports, so this is what distinguishes one ping session's flow from
    /// another's; an echo-request and its reply share it, so the reply matches.
    icmp_id: u16,
}

impl Flow {
    /// The flow `info` belongs to, seen from this host in `direction`.
    pub(super) fn of(direction: Direction, info: &PacketInfo) -> Self {
        let (local_ip, local_port, peer_ip, peer_port) = match direction {
            Direction::Out => (info.src_ip, info.src_port, info.dst_ip, info.dst_port),
            Direction::In => (info.dst_ip, info.dst_port, info.src_ip, info.src_port),
        };
        Self {
            proto: info.protocol,
            local_ip,
            local_port,
            peer_ip,
            peer_port,
            icmp_id: info.icmp_id,
        }
    }
}

/// One-sided TCP close still permits data from the other side. Once both FINs
/// arrive, a fixed grace period admits the final ACK and retransmissions.
#[derive(Clone, Copy)]
pub(super) enum FlowState {
    Active { last_seen: Instant, replied: bool },
    HalfClosed { last_seen: Instant, fin: Direction },
    Closing { since: Instant },
}

impl FlowState {
    /// A flow this host just opened.
    pub(super) fn opened(now: Instant) -> Self {
        Self::Active {
            last_seen: now,
            replied: false,
        }
    }

    pub(super) fn answered(&self) -> bool {
        matches!(
            self,
            Self::Active { replied: true, .. } | Self::HalfClosed { .. }
        )
    }

    pub(super) fn active(&self, protocol: u8, now: Instant) -> bool {
        let (seen, timeout) = match self {
            Self::Active { last_seen, replied } => (
                *last_seen,
                match (protocol, replied) {
                    (6, true) => TCP_ESTABLISHED_TIMEOUT,
                    (6, false) => TCP_FLOW_TIMEOUT,
                    _ => UDP_FLOW_TIMEOUT,
                },
            ),
            // Only a TCP FIN half-closes a flow.
            Self::HalfClosed { last_seen, .. } => (*last_seen, TCP_FLOW_TIMEOUT),
            Self::Closing { since } => (*since, TCP_CLOSING_TIMEOUT),
        };
        now.saturating_duration_since(seen) < timeout
    }

    pub(super) fn record(&mut self, direction: Direction, info: &PacketInfo, now: Instant) {
        if info.protocol == 6 && direction == Direction::Out && info.tcp_flags & 0x02 != 0 {
            // A new handshake can reuse the tuple of a previously closed connection.
            *self = Self::opened(now);
            return;
        }
        let fin = info.protocol == 6 && info.tcp_flags & 0x01 != 0;
        match self {
            Self::Active { last_seen, replied } if !fin => {
                *last_seen = now;
                // Only outbound packets open a flow, so an inbound one answers.
                *replied |= direction == Direction::In;
            }
            Self::Active { .. } => {
                *self = Self::HalfClosed {
                    last_seen: now,
                    fin: direction,
                }
            }
            Self::HalfClosed { fin: first, .. } if fin && *first != direction => {
                *self = Self::Closing { since: now };
            }
            Self::HalfClosed { last_seen, .. } => *last_seen = now,
            // Closing traffic must not keep an otherwise closed connection alive.
            Self::Closing { .. } => {}
        }
    }
}
