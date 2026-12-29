//! A malformed or truncated packet never makes this parser panic or read past
//! the end of the packet.
//!
//! IP packet classification for the firewall hot path.
//!
//! The parser is deliberately conservative. A packet is returned only when its
//! network and transport fields can be read without guessing, because those
//! fields feed rule matching and connection tracking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// ICMP (v4) and ICMPv6 protocol numbers.
pub(super) fn is_icmp(proto: u8) -> bool {
    proto == 1 || proto == 58
}

/// True when an ICMP echo request starts a flow we expect a reply for.
pub(super) fn is_icmp_echo_request(proto: u8, icmp_type: u8) -> bool {
    (proto == 1 && icmp_type == 8) || (proto == 58 && icmp_type == 128)
}

/// True when an ICMP echo reply can be treated as return traffic. Also tells
/// the Android forwarder that a kernel reply to a remote ping is not local demand.
pub(crate) fn is_icmp_echo_reply(proto: u8, icmp_type: u8) -> bool {
    (proto == 1 && icmp_type == 0) || (proto == 58 && icmp_type == 129)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// TCP flags byte (0 for non-TCP or truncated TCP header).
    pub tcp_flags: u8,
    /// ICMP/ICMPv6 type (0 for non-ICMP or truncated ICMP header).
    pub icmp_type: u8,
    /// ICMP echo identifier (0 for non-echo ICMP).
    pub icmp_id: u16,
    /// Byte offset of the transport header: IHL * 4 for IPv4, 40 plus any
    /// extension headers for IPv6. Anything that edits or reads the transport
    /// header must use this rather than assume a fixed IP header length.
    pub transport_offset: usize,
}

pub fn parse_packet_info(packet: &[u8]) -> Option<PacketInfo> {
    match packet.first()? >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

/// Whether an IPv6 packet is addressed within its own link: a link-local
/// unicast destination (`fe80::/10`) or an interface- or link-scoped multicast
/// group (`ff01::/16`, `ff02::/16`). The kernel sends router solicitations and
/// MLD reports like this into any interface it runs IPv6 on. They have no peer
/// to go to and must not leave the link, so the forwarding loop discards them
/// without counting them as drops.
pub fn is_link_scoped_v6(packet: &[u8]) -> bool {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return false;
    }
    let dst = &packet[24..40];
    let link_local_unicast = dst[0] == 0xfe && dst[1] & 0xc0 == 0x80;
    let link_scoped_multicast = dst[0] == 0xff && matches!(dst[1] & 0x0f, 1 | 2);
    link_local_unicast || link_scoped_multicast
}

fn parse_ipv4(packet: &[u8]) -> Option<PacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = (packet[0] & 0x0F) as usize;
    if ihl < 5 {
        return None;
    }
    let header_len = ihl * 4;
    if packet.len() < header_len {
        return None;
    }
    // Non-first fragments have no transport header. Refusing every fragment
    // avoids creating a flow from payload bytes or forwarding an incomplete
    // datagram when its siblings are refused.
    let frag_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
    if frag_offset != 0 {
        return None;
    }

    let protocol = packet[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    Some(packet_info(packet, protocol, header_len, src_ip, dst_ip))
}

/// IPv6 next-header values that are extension headers rather than upper-layer
/// protocols. The parser walks them before reading ports.
pub const IPV6_EXTENSION_HEADERS: [u8; 8] = [0, 43, 44, 51, 60, 135, 139, 140];

const IPV6_TLV_EXT_HEADERS: [u8; 6] = [0, 43, 60, 135, 139, 140];
pub(crate) const IPV6_AH: u8 = 51;
pub(crate) const IPV6_FRAGMENT: u8 = 44;

/// Return the actual upper-layer protocol and offset, refusing fragments,
/// truncated chains, and chains that exceed the RFC-recommended depth.
fn ipv6_upper_layer(packet: &[u8]) -> Option<(u8, usize)> {
    let chain = ipv6_chain(packet)?;
    chain
        .fragment
        .is_none()
        .then_some((chain.protocol, chain.offset))
}

/// Where an IPv6 extension-header walk ended.
struct Ipv6Chain {
    /// The upper-layer protocol, or [`IPV6_FRAGMENT`] for a non-first fragment,
    /// which carries no upper-layer header.
    protocol: u8,
    /// Offset of the upper-layer header, or of the payload on a non-first
    /// fragment.
    offset: usize,
    fragment: Option<FragmentHeader>,
}

#[derive(Clone, Copy)]
struct FragmentHeader {
    /// Fragment offset in 8-octet units; 0 on the first fragment.
    offset: u16,
    id: u32,
}

/// Walk the extension chain. A first fragment is walked through to its
/// upper-layer header, which RFC 7112 requires it to carry; a later fragment
/// stops at its Fragment header. A second Fragment header is refused.
fn ipv6_chain(packet: &[u8]) -> Option<Ipv6Chain> {
    const MAX_HEADERS: usize = 8;
    let mut next = packet[6];
    let mut off = 40;
    let mut fragment = None;
    for _ in 0..MAX_HEADERS {
        let len = match next {
            IPV6_FRAGMENT => {
                if fragment.is_some() {
                    return None;
                }
                let header = packet.get(off..off + 8)?;
                let header = FragmentHeader {
                    offset: u16::from_be_bytes([header[2], header[3]]) >> 3,
                    id: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
                };
                fragment = Some(header);
                if header.offset != 0 {
                    return Some(Ipv6Chain {
                        protocol: IPV6_FRAGMENT,
                        offset: off + 8,
                        fragment,
                    });
                }
                8
            }
            IPV6_AH => (usize::from(*packet.get(off + 1)?) + 2) * 4,
            h if IPV6_TLV_EXT_HEADERS.contains(&h) => (usize::from(*packet.get(off + 1)?) + 1) * 8,
            h => {
                return Some(Ipv6Chain {
                    protocol: h,
                    offset: off,
                    fragment,
                });
            }
        };
        next = *packet.get(off)?;
        off = off.checked_add(len)?;
        if off >= packet.len() {
            return None;
        }
    }
    None
}

/// Names the fragments of one original IPv6 packet (RFC 8200 §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub id: u32,
}

/// One fragment of an IPv6 packet, classified.
pub struct Ipv6Fragment {
    /// For the first fragment, the upper-layer fields exactly as for a whole
    /// packet. For a later one, only the addresses are real: the protocol is
    /// [`IPV6_FRAGMENT`] and the ports are 0, so it must never be matched
    /// against rules or connection tracking on its own.
    pub info: PacketInfo,
    pub key: FragmentKey,
    /// Offset 0: carries the upper-layer header and decides for the rest.
    pub first: bool,
}

/// Classifies an IPv6 fragment. `None` for anything that is not one, or whose
/// headers cannot be read; [`parse_packet_info`] handles whole packets and
/// still refuses every fragment.
pub fn parse_ipv6_fragment(packet: &[u8]) -> Option<Ipv6Fragment> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let chain = ipv6_chain(packet)?;
    let fragment = chain.fragment?;
    let first = fragment.offset == 0;
    if first && !carries_upper_header(packet, chain.protocol, chain.offset) {
        return None;
    }
    let (src, dst) = v6_addrs(packet);
    let info = packet_info(
        packet,
        chain.protocol,
        chain.offset,
        IpAddr::V6(src),
        IpAddr::V6(dst),
    );
    Some(Ipv6Fragment {
        info,
        key: FragmentKey {
            src,
            dst,
            id: fragment.id,
        },
        first,
    })
}

/// Whether a first fragment holds its whole upper-layer header, as RFC 7112
/// requires. A tiny first fragment would leave the TCP checksum or flags in a
/// later fragment, out of reach of the firewall and the SSH port rewrite, so it
/// is refused. TCP must also hold any options its data offset declares.
/// Protocols this parser does not read are left to the firewall.
fn carries_upper_header(packet: &[u8], protocol: u8, offset: usize) -> bool {
    const TCP_MIN: usize = 20;
    const UDP_LEN: usize = 8;
    const ICMPV6_LEN: usize = 8;
    let needed = match protocol {
        6 => match packet.get(offset + 12) {
            Some(byte) => usize::from(byte >> 4) * 4,
            None => return false,
        },
        17 => UDP_LEN,
        58 => ICMPV6_LEN,
        _ => 0,
    };
    if protocol == 6 && needed < TCP_MIN {
        return false;
    }
    packet.len() >= offset + needed
}

fn parse_ipv6(packet: &[u8]) -> Option<PacketInfo> {
    if packet.len() < 40 {
        return None;
    }
    let (protocol, header_len) = ipv6_upper_layer(packet)?;
    if matches!(protocol, 6 | 17) && packet.len() < header_len + 4 {
        return None;
    }
    let (src, dst) = v6_addrs(packet);
    Some(packet_info(
        packet,
        protocol,
        header_len,
        IpAddr::V6(src),
        IpAddr::V6(dst),
    ))
}

/// Source and destination of an IPv6 packet. Callers check `len >= 40`.
fn v6_addrs(packet: &[u8]) -> (Ipv6Addr, Ipv6Addr) {
    let addr = |range: std::ops::Range<usize>| {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&packet[range]);
        Ipv6Addr::from(octets)
    };
    (addr(8..24), addr(24..40))
}

fn packet_info(
    packet: &[u8],
    protocol: u8,
    header_len: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> PacketInfo {
    PacketInfo {
        src_ip,
        dst_ip,
        protocol,
        src_port: port(packet, protocol, header_len, 0),
        dst_port: port(packet, protocol, header_len, 2),
        tcp_flags: tcp_flags(packet, protocol, header_len),
        icmp_type: icmp_type(packet, protocol, header_len),
        icmp_id: icmp_id(packet, protocol, header_len),
        transport_offset: header_len,
    }
}

fn port(packet: &[u8], protocol: u8, header_len: usize, offset: usize) -> u16 {
    if protocol != 6 && protocol != 17 {
        return 0;
    }
    let Some(bytes) = packet.get(header_len + offset..header_len + offset + 2) else {
        return 0;
    };
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn tcp_flags(packet: &[u8], protocol: u8, header_len: usize) -> u8 {
    if protocol == 6 {
        packet.get(header_len + 13).copied().unwrap_or(0)
    } else {
        0
    }
}

fn icmp_type(packet: &[u8], protocol: u8, header_len: usize) -> u8 {
    if is_icmp(protocol) {
        packet.get(header_len).copied().unwrap_or(0)
    } else {
        0
    }
}

fn icmp_id(packet: &[u8], protocol: u8, header_len: usize) -> u16 {
    let kind = icmp_type(packet, protocol, header_len);
    if !is_icmp_echo_request(protocol, kind) && !is_icmp_echo_reply(protocol, kind) {
        return 0;
    }
    let bytes = match packet.get(header_len + 4..header_len + 6) {
        Some(bytes) => bytes,
        None => return 0,
    };
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Action::Allow;
    use crate::firewall::Direction::In;
    use crate::firewall::Protocol::Tcp;
    use crate::firewall::config::{FirewallConfig, PeerFilter};
    use crate::firewall::packet::{IPV6_AH, IPV6_FRAGMENT, parse_packet_info};
    use crate::firewall::testing::{config, ipv6_tcp, rule};
    use ray_proto::Action;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// IPv6 UDP from `200::1` to `200::2` behind a Fragment header with this
    /// offset (in 8-octet units), M flag set and identification 0xabcd.
    fn udp_fragment(offset: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 64];
        packet[0] = 0x60;
        packet[6] = IPV6_FRAGMENT;
        packet[8] = 0x02;
        packet[23] = 1;
        packet[24] = 0x02;
        packet[39] = 2;
        packet[40] = 17;
        packet[42..44].copy_from_slice(&((offset << 3) | 1).to_be_bytes());
        packet[44..48].copy_from_slice(&0xabcdu32.to_be_bytes());
        packet[48..50].copy_from_slice(&5353u16.to_be_bytes());
        packet[50..52].copy_from_slice(&4500u16.to_be_bytes());
        packet
    }

    #[test]
    fn a_first_fragment_is_classified_by_its_upper_layer() {
        let packet = udp_fragment(0);
        assert!(parse_packet_info(&packet).is_none(), "still refused whole");
        let fragment = parse_ipv6_fragment(&packet).expect("a fragment");
        assert!(fragment.first);
        assert_eq!(
            (
                fragment.info.protocol,
                fragment.info.src_port,
                fragment.info.dst_port
            ),
            (17, 5353, 4500)
        );
        assert_eq!(fragment.info.transport_offset, 48);
        assert_eq!(fragment.key.id, 0xabcd);
        assert_eq!(
            fragment.key.src,
            "200::1".parse::<Ipv6Addr>().expect("addr")
        );
        assert_eq!(
            fragment.key.dst,
            "200::2".parse::<Ipv6Addr>().expect("addr")
        );
    }

    /// A later fragment's first bytes are payload. Reading them as ports would
    /// let a payload pick its own firewall rule.
    #[test]
    fn a_later_fragment_has_no_ports() {
        let fragment = parse_ipv6_fragment(&udp_fragment(185)).expect("a fragment");
        assert!(!fragment.first);
        assert_eq!(
            (
                fragment.info.protocol,
                fragment.info.src_port,
                fragment.info.dst_port
            ),
            (IPV6_FRAGMENT, 0, 0)
        );
        assert_eq!(
            fragment.key,
            parse_ipv6_fragment(&udp_fragment(0)).expect("first").key
        );
    }

    #[test]
    fn only_fragments_are_fragments() {
        let mut whole = udp_fragment(0);
        whole[6] = 17;
        whole.drain(40..48);
        assert!(parse_ipv6_fragment(&whole).is_none());
        assert!(parse_packet_info(&whole).is_some());

        // A fragment header inside a fragment.
        let mut nested = udp_fragment(0);
        nested[40] = IPV6_FRAGMENT;
        assert!(parse_ipv6_fragment(&nested).is_none());

        // Truncated inside the Fragment header.
        assert!(parse_ipv6_fragment(&udp_fragment(185)[..46]).is_none());
    }

    /// A first fragment cut short inside its transport header leaves the rest
    /// of that header, the TCP checksum among it, to a later fragment.
    #[test]
    fn a_tiny_first_fragment_is_refused() {
        // UDP with only its ports.
        assert!(parse_ipv6_fragment(&udp_fragment(0)[..52]).is_none());
        assert!(parse_ipv6_fragment(&udp_fragment(0)[..56]).is_some());

        let mut tcp = udp_fragment(0);
        tcp[40] = 6;
        tcp.resize(48 + 20, 0);
        tcp[48 + 12] = 5 << 4;
        assert!(parse_ipv6_fragment(&tcp).is_some(), "a full TCP header");
        assert!(parse_ipv6_fragment(&tcp[..48 + 18]).is_none(), "18 bytes");
        assert!(parse_ipv6_fragment(&tcp[..48 + 4]).is_none(), "ports only");
        tcp[48 + 12] = 8 << 4;
        assert!(parse_ipv6_fragment(&tcp).is_none(), "options cut off");
        tcp[48 + 12] = 4 << 4;
        assert!(parse_ipv6_fragment(&tcp).is_none(), "data offset below 5");

        let mut icmp = udp_fragment(0);
        icmp[40] = 58;
        assert!(parse_ipv6_fragment(&icmp[..52]).is_none());
        assert!(parse_ipv6_fragment(&icmp[..56]).is_some());
    }

    fn ipv6_to(dst: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[24..40].copy_from_slice(&dst.octets());
        packet
    }

    #[test]
    fn link_scoped_destinations_are_recognised() {
        for dst in ["ff02::2", "ff02::16", "ff01::1", "fe80::1", "febf::1"] {
            let dst: Ipv6Addr = dst.parse().expect("address");
            assert!(is_link_scoped_v6(&ipv6_to(dst)), "{dst}");
        }
    }

    #[test]
    fn routable_destinations_are_not_link_scoped() {
        for dst in ["200::1", "2001:db8::1", "ff05::2", "ff0e::1", "fec0::1"] {
            let dst: Ipv6Addr = dst.parse().expect("address");
            assert!(!is_link_scoped_v6(&ipv6_to(dst)), "{dst}");
        }
        let mut v4 = ipv6_to("ff02::2".parse().expect("address"));
        v4[0] = 0x45;
        assert!(!is_link_scoped_v6(&v4));
        assert!(!is_link_scoped_v6(&[0x60; 39]));
    }

    #[test]
    fn parse_udp_packet() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[9] = 17; // UDP
        pkt[20] = 0x00;
        pkt[21] = 53; // src port 53
        pkt[22] = 0x04;
        pkt[23] = 0xD2; // dst port 1234

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src_port, 53);
        assert_eq!(info.dst_port, 1234);
    }

    #[test]
    fn parse_icmp_no_ports() {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[9] = 1; // ICMP

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.protocol, 1);
        assert_eq!(info.src_port, 0);
        assert_eq!(info.dst_port, 0);
    }

    #[test]
    fn parse_too_short() {
        assert!(parse_packet_info(&[0x45; 10]).is_none());
    }

    #[test]
    fn parse_ipv6_basic() {
        // 48 bytes, not 40: a UDP packet carries a UDP header, and one that does
        // not has no ports to key a conntrack entry on. See `parse_ipv6`.
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 17; // UDP next header
        pkt[24] = 0x02; // dst starts with 0x02 (200::/7)
        let info = parse_packet_info(&pkt).unwrap();
        assert!(info.dst_ip.is_ipv6());
        assert_eq!(info.protocol, 17);

        // The header alone is refused rather than reported with ports of zero.
        assert!(parse_packet_info(&pkt[..40]).is_none());
    }

    #[test]
    fn parse_not_ip() {
        let pkt = vec![0x30; 40]; // version nibble 3
        assert!(parse_packet_info(&pkt).is_none());
    }

    /// An extension header is walked past rather than read as the upper-layer
    /// protocol, and the transport offset records where the walk ended. See
    /// [`IPV6_EXTENSION_HEADERS`].
    #[test]
    fn an_ipv6_extension_header_is_walked_past_to_the_real_protocol() {
        // Hop-by-hop, then TCP. The `hdr_ext_len` of 0 means 8 octets, so the
        // TCP header starts at 48 and its ports are there, not at 40.
        let mut pkt = ipv6_tcp(&[(0u8, 0u8)], 48);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.src_port, i.dst_port)),
            Some((6, 4444, 443)),
            "byte 6 is the chain's first link, not the protocol"
        );
        assert_eq!(
            parse_packet_info(&pkt).map(|i| i.transport_offset),
            Some(48)
        );

        // Two links deep: hop-by-hop, destination options, then TCP at 56.
        pkt = ipv6_tcp(&[(0u8, 0u8), (60u8, 0u8)], 56);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );

        // The upper-layer protocols with no chain at all still parse.
        for nh in [6u8, 17, 58] {
            let mut pkt = vec![0u8; 60];
            pkt[0] = 0x60;
            pkt[6] = nh;
            pkt[24] = 0x02;
            assert_eq!(parse_packet_info(&pkt).map(|i| i.protocol), Some(nh));
        }
    }

    /// The Authentication Header is the one link measured in 4-octet units, and
    /// minus 2 rather than plus 1 (RFC 4302 §2.2). Applying the ordinary formula
    /// walks into the middle of the payload and reads two arbitrary bytes as the
    /// ports, so the arithmetic is pinned rather than left to review.
    #[test]
    fn the_authentication_headers_length_is_in_its_own_units() {
        // `hdr_ext_len` 4 means (4 + 2) * 4 = 24 octets, so TCP starts at 64.
        // The TLV formula would say (4 + 1) * 8 = 40 and look at 80.
        let pkt = ipv6_tcp(&[(IPV6_AH, 4u8)], 64);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// A TLV link is not always 8 octets, and every other test here happens to
    /// use one that is.
    ///
    /// `hdr_ext_len` counts 8-octet units *after* the first 8, so it is zero on
    /// the minimum-size header a fixture reaches for by default. Treating the
    /// length as the constant 8 therefore passes every one of those and still
    /// reads the ports out of the middle of a hop-by-hop header carrying a single
    /// option, which is ordinary traffic (a jumbogram, an MLD router alert).
    #[test]
    fn a_tlv_links_length_is_read_and_not_assumed() {
        // Hop-by-hop with `hdr_ext_len` 2, so (2 + 1) * 8 = 24 octets and TCP
        // starts at 64. Assuming 8 would look at 48, inside the option data.
        let pkt = ipv6_tcp(&[(0u8, 2u8)], 64);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );

        // The same, one link further in: a destination-options header behind it,
        // so a chain of two differently-sized TLVs has to be walked, not counted.
        let pkt = ipv6_tcp(&[(0u8, 2u8), (60u8, 1u8)], 80);
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// Every fragment is refused as a whole packet, whichever end of the
    /// datagram it is.
    ///
    /// The later ones have to be: they carry no L4 header, so keying them meant
    /// inventing `(44, 0, 0)`, which is the wildcard this whole walk exists to
    /// stop. The first one could be classified, but on its own it only buys
    /// permission to forward one fragment of a datagram whose siblings are
    /// dropped. Fragments take their own path instead (`parse_ipv6_fragment`,
    /// then `forward::fragment_verdicts`), where the first decides for the rest.
    #[test]
    fn every_fragment_of_a_datagram_is_refused() {
        // Fragment header (8 octets), then TCP at 48. Offset 0, more-fragments
        // set: the first fragment of a large datagram.
        let mut first = ipv6_tcp(&[(IPV6_FRAGMENT, 0u8)], 48);
        first[42..44].copy_from_slice(&1u16.to_be_bytes()); // offset 0, M = 1
        assert!(
            parse_packet_info(&first).is_none(),
            "a first fragment is deliverable only if its siblings are, and they are not"
        );

        // The same datagram's second fragment: offset 185 (1480 octets in).
        let mut later = first.clone();
        later[42..44].copy_from_slice(&(185u16 << 3).to_be_bytes());
        assert!(
            parse_packet_info(&later).is_none(),
            "a non-first fragment has no ports to read, so it cannot be classified"
        );

        // The same packet without the fragment header still parses: it is the
        // fragmentation that is refused, not the traffic.
        let whole = ipv6_tcp(&[], 40);
        assert_eq!(
            parse_packet_info(&whole).map(|i| (i.protocol, i.dst_port)),
            Some((6, 443))
        );
    }

    /// A chain that never reaches a protocol must not be walked forever, and a
    /// chain that runs off the end of the packet must not be read past it.
    #[test]
    fn a_chain_that_goes_nowhere_is_refused_rather_than_followed() {
        // Every link says "hop-by-hop next", so the walk never terminates.
        let mut pkt = vec![0u8; 200];
        pkt[0] = 0x60;
        pkt[6] = 0;
        pkt[24] = 0x02;
        assert!(parse_packet_info(&pkt).is_none(), "the depth cap must hold");

        // A length that points past the last byte.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[6] = 0;
        pkt[24] = 0x02;
        pkt[40] = 6; // next = TCP
        pkt[41] = 200; // ... 1608 octets away, which is not in this packet
        assert!(parse_packet_info(&pkt).is_none());

        // `No Next Header` (59) ends the chain, but it is a protocol number
        // rather than a link: it keys as `(59, 0, 0)`, which is per-protocol and
        // not the cross-protocol wildcard the walk exists to stop.
        let mut pkt = ipv6_tcp(&[(0u8, 0u8)], 48);
        pkt[40] = 59;
        assert_eq!(
            parse_packet_info(&pkt).map(|i| (i.protocol, i.src_port, i.dst_port)),
            Some((59, 0, 0))
        );
    }

    /// A non-first IPv4 fragment has the same missing L4 header as its IPv6 twin.
    /// Nothing on the mesh produces IPv4 any more, so this guards the path rather
    /// than fixing a live bug, and it costs one comparison to keep it guarded.
    #[test]
    fn a_non_first_ipv4_fragment_is_refused() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 5]);
        pkt[16..20].copy_from_slice(&[100, 64, 0, 9]);
        pkt[22] = 1;
        pkt[23] = 0xbb; // "dst port" 443, which is payload on a later fragment
        assert!(parse_packet_info(&pkt).is_some(), "offset 0 parses");

        // Fragment offset 185, i.e. 1480 octets into the datagram.
        pkt[6..8].copy_from_slice(&185u16.to_be_bytes());
        assert!(parse_packet_info(&pkt).is_none());
    }

    #[test]
    fn config_serialization_roundtrip() {
        let config = config(
            Action::Deny,
            Action::Deny,
            vec![rule(In, Allow, Tcp, Some((443, 443)), PeerFilter::Any)],
        );
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let decoded: FirewallConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(decoded.default_inbound, Action::Deny);
        assert_eq!(decoded.default_outbound, Action::Deny);
        assert_eq!(decoded.rules.len(), 1);
        assert_eq!(decoded.rules[0].port.as_ref().unwrap().start, 443);
    }

    #[test]
    fn parse_valid_ipv4_tcp() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20] = 0x1F; // src port 8080
        pkt[21] = 0x90;
        pkt[22] = 0x01; // dst port 443
        pkt[23] = 0xBB;

        let info = parse_packet_info(&pkt).unwrap();
        assert_eq!(info.src_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(info.dst_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(info.protocol, 6);
        assert_eq!(info.src_port, 8080);
        assert_eq!(info.dst_port, 443);
    }
}
