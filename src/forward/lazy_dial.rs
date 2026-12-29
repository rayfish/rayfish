//! Packets that wait for a dial keep their arrival order and stay within a
//! fixed limit for each peer and for the daemon.
//!
//! Bounded packet retention while an on-demand peer connection is opening.

use std::collections::{HashMap, VecDeque};

use bytes::Bytes;
use iroh::EndpointId;

pub(super) const MAX_PACKETS_PER_PEER: usize = 64;
pub(super) const MAX_BYTES_PER_PEER: usize = 128 * 1024;
pub(super) const MAX_PACKETS_TOTAL: usize = 512;
pub(super) const MAX_BYTES_TOTAL: usize = 1024 * 1024;
pub(super) const MAX_IN_FLIGHT: usize = 16;

/// Packets retained while one peer's connection establishment is in flight.
/// The forwarding loop owns this state, so it needs no locks or atomics.
#[derive(Default)]
pub(super) struct LazyDialBuffers {
    pub(super) by_peer: HashMap<EndpointId, LazyDialQueue>,
    pub(super) packets: usize,
    pub(super) bytes: usize,
}

#[derive(Default)]
pub(super) struct LazyDialQueue {
    packets: VecDeque<Bytes>,
    bytes: usize,
}

impl LazyDialBuffers {
    /// Retain the oldest packets within both the per-peer and process budgets.
    pub(super) fn push(&mut self, peer: EndpointId, packet: Bytes) -> bool {
        let bytes = packet.len();
        if self.packets >= MAX_PACKETS_TOTAL || self.bytes.saturating_add(bytes) > MAX_BYTES_TOTAL {
            return false;
        }

        let queue = self.by_peer.entry(peer).or_default();
        if queue.packets.len() >= MAX_PACKETS_PER_PEER
            || queue.bytes.saturating_add(bytes) > MAX_BYTES_PER_PEER
        {
            return false;
        }

        queue.bytes += bytes;
        queue.packets.push_back(packet);
        self.packets += 1;
        self.bytes += bytes;
        true
    }

    /// Return one peer's packets in arrival order and release their budget.
    pub(super) fn take(&mut self, peer: &EndpointId) -> VecDeque<Bytes> {
        let Some(queue) = self.by_peer.remove(peer) else {
            return VecDeque::new();
        };
        self.packets -= queue.packets.len();
        self.bytes -= queue.bytes;
        queue.packets
    }
}

#[cfg(test)]
mod tests {
    use crate::forward::lazy_dial::{
        LazyDialBuffers, MAX_PACKETS_PER_PEER as LAZY_DIAL_MAX_PACKETS_PER_PEER,
        MAX_PACKETS_TOTAL as LAZY_DIAL_MAX_PACKETS_TOTAL,
    };
    use bytes::Bytes;
    use iroh::{EndpointId, SecretKey};

    fn test_peer(seed: u8) -> EndpointId {
        SecretKey::from([seed; 32]).public()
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
}
