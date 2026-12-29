//! A route is a snapshot: the packet path reads it without taking a lock on the
//! peer table.

use std::net::Ipv6Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use iroh::EndpointId;
use iroh::endpoint::Connection;
use smol_str::SmolStr;

use super::entry::LinkState;
use crate::forward::fq_codel::Sender as FqSender;
use crate::forward::send_limit::SendLimit;

/// How a connection queues outbound datagrams, fixed by the engine it was
/// opened with.
#[derive(Clone)]
pub(crate) enum SendQueue {
    /// FQ-CoDel's per-flow scheduler, spawned on the first packet.
    FqCodel(Arc<OnceLock<FqSender>>),
    /// The standalone engine's limit on QUIC's own datagram queue.
    Standalone(Arc<SendLimit>),
}

/// Result of a routing lookup: the connection to send over, the peer identity,
/// the network used to tag the packet, and the outbound
/// handle to tag the datagram with.
pub struct PeerRoute {
    pub conn: Connection,
    pub(crate) send_queue: SendQueue,
    pub endpoint_id: EndpointId,
    /// The peer's mesh address, so per-packet membership checks need no rehash.
    pub(crate) ipv6: Ipv6Addr,
    /// The network used for the outbound transport handle. A
    /// multi-homed peer has one IP, so an IP packet carries no network by itself;
    /// this is the deterministic pick (lexically-smallest shared network).
    pub network: SmolStr,
    /// The outbound datagram tag for `network` on this connection.
    pub handle: u16,
    /// The sender touches it after a successful send, so the idle reaper sees the
    /// connection as active.
    pub(crate) link: Arc<LinkState>,
}

impl PeerRoute {
    /// Whether the peer said it cannot carry IPv4 exit traffic. A peer whose
    /// announcement has not arrived yet is not refusing: the first packets of a
    /// lazy dial are flushed before it lands, and an older gateway drops IPv4 on
    /// its own.
    pub fn refuses_exit_ipv4(&self) -> bool {
        self.link.exit_ipv4() == Some(false)
    }

    /// The peer's advertised IP packet limit; conservative until it announces.
    pub fn receive_mtu(&self) -> u16 {
        self.link.receive_mtu.load(Ordering::Relaxed)
    }
}
