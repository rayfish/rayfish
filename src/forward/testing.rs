//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use iroh::{EndpointId, SecretKey};

use super::fragment_verdicts::FragmentVerdicts;
use super::inbound::{InboundDecision, InboundPeer};
use crate::AsyncMutex;
use crate::exit_node::ExitContext;
use crate::firewall::{self, Action, SharedFirewall, testing};

pub(crate) fn evaluate_inbound(
    packet: &[u8],
    firewall: &SharedFirewall,
    exit: &ExitContext,
    identity: &EndpointId,
    ipv6: Ipv6Addr,
    network: &str,
) -> InboundDecision {
    crate::forward::inbound::evaluate_inbound(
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
pub(crate) fn inbound(
    packet: &[u8],
    firewall: &SharedFirewall,
    exit: &ExitContext,
    identity: &EndpointId,
) -> InboundDecision {
    evaluate_inbound(packet, firewall, exit, identity, TEST_V6, "test-net")
}

pub(crate) fn fresh_peer() -> EndpointId {
    SecretKey::generate().public()
}

macro_rules! assert_decision {
    ($decision:expr, $variant:ident) => {
        assert!(matches!($decision, InboundDecision::$variant { .. }))
    };
}

#[derive(Default)]
pub(crate) struct FakeTunWriter {
    pub(super) written: Arc<AsyncMutex<Vec<Vec<u8>>>>,
}

impl crate::tun::TunWrite for FakeTunWriter {
    async fn write_packet(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        self.written.lock().await.push(packet.to_vec());
        Ok(())
    }
}

/// Mesh address the test packets are sourced from; passed to
/// `evaluate_inbound` as the sending peer's assigned IP so the ingress
/// anti-spoof check passes.
pub(crate) const TEST_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 5);

/// Another mesh address, standing in for a peer other than the sender.
pub(crate) const OTHER_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 3);

/// An IPv6/TCP packet from `src` to `dst`, enough for
/// `firewall::parse_packet_info` and the anti-spoof check.
pub(crate) fn make_tcp_packet_between(src: Ipv6Addr, dst: Ipv6Addr, dst_port: u16) -> Vec<u8> {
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

/// This node's mesh address in the `evaluate_inbound` tests. Distinct from the
/// peer/packet addresses; only consulted by the exit return-traffic path.
pub(crate) const MY_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);

/// Exit state for the firewall/anti-spoof tests: no exit offered and none
/// selected, so neither exit path fires (their destinations are overlay IPs).
pub(crate) fn no_exit() -> ExitContext {
    ExitContext {
        my_v6: MY_V6,
        ..Default::default()
    }
}

pub(crate) fn inbound_fw(default: Action, rules: Vec<firewall::FirewallRule>) -> SharedFirewall {
    SharedFirewall::new(testing::config(default, Action::Allow, rules))
}

/// TCP checksum over the IPv6 pseudo-header (RFC 2460 §8.1): src, dst,
/// the upper-layer length as a 32-bit big-endian, three zero bytes and the
/// next-header value, followed by the TCP segment itself.
pub(crate) fn tcp_csum_v6(pkt: &[u8]) -> u16 {
    tcp_csum_v6_at(pkt, 40)
}

/// [`tcp_csum_v6`] for a TCP header at `tcp_off`, past any extension headers.
pub(crate) fn tcp_csum_v6_at(pkt: &[u8], tcp_off: usize) -> u16 {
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
pub(crate) static SSH_NAT_PORT_TEST: Mutex<()> = Mutex::new(());

/// A whole IPv4 TCP segment with valid IP and TCP checksums, which
/// [`ipv4::rewrite`] needs (it refuses a truncated TCP header).
pub(crate) fn checksummed_tcp_v4(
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
pub(crate) fn tcp_v4_checksum(p: &[u8]) -> u16 {
    let mut pseudo = p[12..20].to_vec();
    pseudo.extend([0, 6]);
    pseudo.extend(((p.len() - 20) as u16).to_be_bytes());
    pseudo.extend_from_slice(&p[20..]);
    crate::reject::icmpv4_checksum(&pseudo)
}

pub(crate) use assert_decision;
