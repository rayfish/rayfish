//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::Ipv6Addr;

use iroh::EndpointId;
use ray_proto::{Action, Direction, Protocol};

use super::Direction::In;
use super::Protocol::Tcp;
use super::config::{FirewallConfig, FirewallRule, PeerFilter, PortRange, RuleOrigin};
#[cfg(test)]
use super::packet::IPV6_AH;
use super::packet::{IPV6_FRAGMENT, PacketInfo};
use super::rule_spec::probe_packet;

/// A local rule with no network scope. `port` is an inclusive range.
pub(crate) fn rule(
    direction: Direction,
    action: Action,
    protocol: Protocol,
    port: Option<(u16, u16)>,
    peer: PeerFilter,
) -> FirewallRule {
    FirewallRule {
        direction,
        action,
        protocol,
        port: port.map(|(start, end)| PortRange { start, end }),
        peer,
        network: None,
        origin: RuleOrigin::Local,
    }
}

pub(crate) fn config(
    default_inbound: Action,
    default_outbound: Action,
    rules: Vec<FirewallRule>,
) -> FirewallConfig {
    FirewallConfig {
        default_inbound,
        default_outbound,
        reject: false,
        disabled: false,
        rules,
    }
}

pub(crate) fn test_id(seed: u8) -> EndpointId {
    let mut key_bytes = [0u8; 32];
    key_bytes[0] = seed;
    iroh::SecretKey::from(key_bytes).public()
}

/// An IPv6 packet whose extension chain is `links` in wire order, each
/// `(kind, hdr_ext_len)`, followed by a TCP header at `tcp_off`. Ports are
/// 4444 and 443, so a walk that lands anywhere else reads zeros and the
/// caller's assertion fails rather than passing on a coincidence.
///
/// `tcp_off` is passed rather than returned so the fixture and the test agree
/// on where the header should be; a mismatch is the fixture's own bug and is
/// asserted here.
pub(crate) fn ipv6_tcp(links: &[(u8, u8)], tcp_off: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; tcp_off + 20];
    pkt[0] = 0x60;
    pkt[24] = 0x02; // an overlay destination, so callers take the firewall path
    pkt[6] = links.first().map(|(kind, _)| *kind).unwrap_or(6);
    let mut off = 40;
    for (i, (kind, len)) in links.iter().enumerate() {
        // The next link, or the upper-layer protocol once the chain runs out.
        pkt[off] = links.get(i + 1).map(|(k, _)| *k).unwrap_or(6);
        // Reserved on a Fragment header, a length everywhere else.
        pkt[off + 1] = *len;
        off += match *kind {
            IPV6_FRAGMENT => 8,
            IPV6_AH => (usize::from(*len) + 2) * 4,
            _ => (usize::from(*len) + 1) * 8,
        };
    }
    assert_eq!(off, tcp_off, "the fixture disagrees with its own tcp_off");
    pkt[tcp_off..tcp_off + 2].copy_from_slice(&4444u16.to_be_bytes());
    pkt[tcp_off + 2..tcp_off + 4].copy_from_slice(&443u16.to_be_bytes());
    pkt
}

// -- Stateful connection tracking -----------------------------------------

pub(crate) const SYN: u8 = 0x02;

// -- `ray firewall test` -------------------------------------------------

pub(crate) const LOCAL_V6: Ipv6Addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 1);

pub(crate) const PEER_V6: Ipv6Addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, 2);

pub(crate) fn probe(direction: Direction, protocol: Protocol, port: Option<u16>) -> PacketInfo {
    probe_packet(direction, protocol, port, LOCAL_V6, PEER_V6).unwrap()
}

pub(crate) fn tcp_rule(action: Action, port: u16, peer: PeerFilter) -> FirewallRule {
    rule(In, action, Tcp, Some((port, port)), peer)
}
