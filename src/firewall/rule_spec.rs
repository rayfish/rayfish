//! Text a person typed becomes a rule only when every part of it parses.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::{Context, Result, bail};
use ray_proto::ipc::MachineHostname;
use ray_proto::{Direction, Protocol};

use super::config::PortRange;
use super::packet::PacketInfo;

/// Parse the terms of a wildcard exclusion. `ray apply` expands group and alias
/// names before validating the resulting hostnames.
pub fn parse_excluded_peer_terms(selector: &str) -> Result<Option<Vec<&str>>> {
    let Some(terms) = selector.strip_prefix("*-") else {
        return Ok(None);
    };
    let exclusions: Vec<&str> = terms.split(',').collect();
    anyhow::ensure!(
        exclusions.iter().all(|term| !term.is_empty()),
        "invalid excluded-peer selector '{selector}'"
    );
    Ok(Some(exclusions))
}

/// Parse `*-host-a,host-b` as a wildcard with excluded peer hostnames.
/// Ordinary peer selectors return `None`.
pub fn parse_excluded_peers(selector: &str) -> Result<Option<Vec<MachineHostname>>> {
    let Some(terms) = parse_excluded_peer_terms(selector)? else {
        return Ok(None);
    };
    let mut hosts = terms
        .into_iter()
        .map(|host| {
            host.parse::<MachineHostname>()
                .with_context(|| format!("invalid excluded peer '{host}' in '{selector}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    hosts.sort();
    hosts.dedup();
    Ok(Some(hosts))
}

pub fn parse_port_range(s: &str) -> Result<PortRange> {
    // `*` = wildcard = all ports. Accepted anywhere a port spec is expected
    // (local `ray firewall add --port '*'` and suggested-firewall tokens).
    if s.trim() == "*" {
        return Ok(PortRange {
            start: 0,
            end: u16::MAX,
        });
    }
    if let Some((start, end)) = s.split_once('-') {
        let start: u16 = start.parse().context("invalid start port")?;
        let end: u16 = end.parse().context("invalid end port")?;
        if start > end {
            bail!("start port ({start}) must be <= end port ({end})");
        }
        Ok(PortRange { start, end })
    } else {
        let port: u16 = s.parse().context("invalid port number")?;
        Ok(PortRange {
            start: port,
            end: port,
        })
    }
}

/// Parse a comma-separated port list into one `PortRange` per item.
///
/// Each item is a single port, a `start-end` range, or `*` (see
/// `parse_port_range`); empty items (e.g. a trailing comma) are skipped. Used by
/// `ray firewall add --port 80,443`, which turns each range into its own rule.
/// Errors if no usable item remains.
pub fn parse_port_list(s: &str) -> Result<Vec<PortRange>> {
    let ranges = s
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .map(parse_port_range)
        .collect::<Result<Vec<_>>>()?;
    if ranges.is_empty() {
        bail!("no valid port given");
    }
    Ok(ranges)
}

/// Parse a single suggested-firewall spec token into (protocol, optional port).
///
/// Grammar (protocol is always explicit, no bare-number back-compat):
/// - `tcp:22`, `tcp:80-443`, `tcp:*` → TCP with a port / range / wildcard
/// - `udp:53`, `udp:*`              → UDP
/// - `icmp` / `icmp:*`              → ICMP (port-less; a port is an error)
/// - `any` / `any:*`                → every protocol, every port
/// - bare `tcp` / `udp`             → all ports of that protocol
///
/// A bare number (`"22"`) is rejected: use `tcp:22`. Comma-separated tokens
/// (`tcp:22,icmp`) are split by the caller, which produces one rule each.
pub fn parse_spec_token(tok: &str) -> Result<(Protocol, Option<PortRange>)> {
    let tok = tok.trim();
    match tok.split_once(':') {
        Some((proto_str, port_str)) => {
            let proto = proto_str.parse::<Protocol>().map_err(anyhow::Error::msg)?;
            match proto {
                // No port to match. To drop one would turn `any:443` into
                // every port.
                Protocol::Icmp | Protocol::Any => {
                    if !matches!(port_str.trim(), "" | "*") {
                        bail!("'{tok}': {proto} takes no port; use tcp:<port> or udp:<port>");
                    }
                    Ok((proto, None))
                }
                Protocol::Tcp | Protocol::Udp => {
                    let range = parse_port_range(port_str)?;
                    Ok((proto, Some(range)))
                }
            }
        }
        None => {
            // Bare token: must be a protocol keyword. A bare number is a
            // missing-protocol error, not an implicit TCP default.
            if tok.parse::<u16>().is_ok() {
                bail!("missing protocol prefix for '{tok}'; use e.g. 'tcp:{tok}' or 'icmp'");
            }
            let proto = tok.parse::<Protocol>().map_err(anyhow::Error::msg)?;
            match proto {
                Protocol::Icmp | Protocol::Any => Ok((proto, None)),
                // Bare `tcp`/`udp` = all ports of that protocol.
                Protocol::Tcp | Protocol::Udp => Ok((
                    proto,
                    Some(PortRange {
                        start: 0,
                        end: u16::MAX,
                    }),
                )),
            }
        }
    }
}

/// The protocol of an `any:<port>` or `icmp:<port>` token, which
/// [`parse_spec_token`] refuses.
pub(super) fn portless_protocol(tok: &str) -> Option<(Protocol, Option<PortRange>)> {
    let (name, _) = tok.split_once(':')?;
    match name.parse() {
        Ok(proto @ (Protocol::Any | Protocol::Icmp)) => Some((proto, None)),
        _ => None,
    }
}

/// Check every token of a comma-separated spec list, as it is written in a
/// suggestion.
pub fn validate_spec_list(list: &str) -> Result<()> {
    for tok in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        parse_spec_token(tok)?;
    }
    Ok(())
}

/// Parse the packet `ray firewall test` asks about: `tcp:<port>`, `udp:<port>`,
/// or `icmp`, in the [`parse_spec_token`] grammar. A spec there can cover many
/// packets; this one names a single packet, so TCP and UDP need exactly one port
/// and `any` is refused.
pub fn parse_probe(spec: &str) -> Result<(Protocol, Option<u16>)> {
    match parse_spec_token(spec)? {
        (Protocol::Any, _) => {
            bail!("'{spec}' names no single protocol; use tcp:<port>, udp:<port>, or icmp")
        }
        (Protocol::Icmp, _) => Ok((Protocol::Icmp, None)),
        (protocol, Some(range)) if range.start == range.end => Ok((protocol, Some(range.start))),
        (protocol, _) => bail!("'{spec}' is not a single port; use e.g. {protocol}:22"),
    }
}

/// The opening packet of a new exchange with a peer, as the data path would see
/// it: a TCP SYN, a UDP datagram, or an ICMPv6 echo request (the overlay is
/// IPv6-only), to `port` on the receiving end. Inbound runs from `peer` to
/// `local`, outbound the other way. Only what the rules and conntrack read is
/// filled in.
pub fn probe_packet(
    direction: Direction,
    protocol: Protocol,
    port: Option<u16>,
    local: Ipv6Addr,
    peer: Ipv6Addr,
) -> Result<PacketInfo> {
    const TCP_SYN: u8 = 0x02;
    const ICMPV6: u8 = 58;
    const ICMPV6_ECHO_REQUEST: u8 = 128;
    let (proto, dst_port, tcp_flags, icmp_type) = match (protocol, port) {
        (Protocol::Tcp, Some(port)) => (6, port, TCP_SYN, 0),
        (Protocol::Udp, Some(port)) => (17, port, 0, 0),
        (Protocol::Icmp, None) => (ICMPV6, 0, 0, ICMPV6_ECHO_REQUEST),
        (Protocol::Tcp | Protocol::Udp, None) => bail!("{protocol} needs a port"),
        (Protocol::Icmp, Some(_)) => bail!("icmp has no port"),
        (Protocol::Any, _) => bail!("name one protocol: tcp, udp, or icmp"),
    };
    let (src, dst) = match direction {
        Direction::In => (peer, local),
        Direction::Out => (local, peer),
    };
    Ok(PacketInfo {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        protocol: proto,
        src_port: 0,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_id: 0,
        // A bare IPv6 header: no extension headers precede the transport header.
        transport_offset: 40,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::Action::{Allow, Deny};
    use crate::firewall::Direction::In;
    use crate::firewall::Protocol::Tcp;
    use crate::firewall::config::PeerFilter;
    use crate::firewall::packet::is_icmp_echo_request;
    use crate::firewall::shared_firewall::{PeerIds, SharedFirewall};
    use crate::firewall::testing::{LOCAL_V6, PEER_V6, SYN, config, probe, rule, test_id};
    use ray_proto::{Direction, Protocol};
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn port_range_parsing() {
        let r = parse_port_range("80").unwrap();
        assert_eq!(r, PortRange { start: 80, end: 80 });

        let r = parse_port_range("80-443").unwrap();
        assert_eq!(
            r,
            PortRange {
                start: 80,
                end: 443
            }
        );

        assert!(parse_port_range("443-80").is_err());
        assert!(parse_port_range("abc").is_err());
        // wildcard = all ports
        assert_eq!(
            parse_port_range("*").unwrap(),
            PortRange {
                start: 0,
                end: u16::MAX
            }
        );
    }

    #[test]
    fn port_list_parsing() {
        // Single item behaves like parse_port_range.
        assert_eq!(
            parse_port_list("80").unwrap(),
            vec![PortRange { start: 80, end: 80 }]
        );
        // Comma list of discrete ports and a range, mixed.
        assert_eq!(
            parse_port_list("80,443,8000-9000").unwrap(),
            vec![
                PortRange { start: 80, end: 80 },
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8000,
                    end: 9000
                },
            ]
        );
        // Whitespace and a trailing comma are tolerated.
        assert_eq!(
            parse_port_list(" 22 , 80 ,").unwrap(),
            vec![
                PortRange { start: 22, end: 22 },
                PortRange { start: 80, end: 80 },
            ]
        );
        // One bad item fails the whole list.
        assert!(parse_port_list("80,abc").is_err());
        // Nothing usable.
        assert!(parse_port_list(",").is_err());
    }

    #[test]
    fn inbound_rules_match_either_identity_of_a_paired_device() {
        let device = test_id(2);
        let user = test_id(3);
        let ids = PeerIds {
            device: &device,
            user: &user,
        };
        for named in [device, user] {
            let fw = SharedFirewall::new(config(
                Allow,
                Allow,
                vec![rule(In, Deny, Tcp, None, PeerFilter::Identity(named))],
            ));
            let syn =
                probe_packet(In, Tcp, Some(22), Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST).unwrap();
            assert_eq!(fw.evaluate_packet(In, &syn, ids, |_| false), Deny);
        }
    }

    #[test]
    fn malformed_excluded_peer_selector_is_rejected() {
        assert!(parse_excluded_peers("*-").is_err());
        assert!(parse_excluded_peers("*-a,").is_err());
        assert!(parse_excluded_peers("*-a,,b").is_err());
        assert!(parse_excluded_peers("*-A").is_err());
    }

    #[test]
    fn parse_spec_token_grammar() {
        // proto:port
        let (p, r) = parse_spec_token("tcp:22").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().start, 22);
        // proto:range
        let (p, r) = parse_spec_token("tcp:80-443").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().end, 443);
        // proto:wildcard
        let (p, r) = parse_spec_token("udp:*").unwrap();
        assert_eq!(p, Protocol::Udp);
        assert_eq!(r.unwrap().end, u16::MAX);
        // bare icmp → port-less
        let (p, r) = parse_spec_token("icmp").unwrap();
        assert_eq!(p, Protocol::Icmp);
        assert!(r.is_none());
        // icmp:* == icmp (port ignored)
        let (p, r) = parse_spec_token("icmp:*").unwrap();
        assert_eq!(p, Protocol::Icmp);
        assert!(r.is_none());
        // bare any → port-less
        let (p, r) = parse_spec_token("any").unwrap();
        assert_eq!(p, Protocol::Any);
        assert!(r.is_none());
        // bare tcp → all ports
        let (p, r) = parse_spec_token("tcp").unwrap();
        assert_eq!(p, Protocol::Tcp);
        assert_eq!(r.unwrap().end, u16::MAX);
        // bare number → error (no implicit tcp)
        assert!(parse_spec_token("22").is_err());
        // unknown proto → error
        assert!(parse_spec_token("foo:22").is_err());
        // empty port after colon → error
        assert!(parse_spec_token("tcp:").is_err());
    }

    #[test]
    fn parse_spec_token_refuses_a_port_for_icmp_and_any() {
        assert!(parse_spec_token("any:443").is_err());
        assert!(parse_spec_token("icmp:8").is_err());
        assert!(parse_spec_token("any:").is_ok());
        assert!(parse_spec_token("any:*").is_ok());
    }

    #[test]
    fn a_probe_spec_names_one_packet() {
        assert_eq!(parse_probe("tcp:22").unwrap(), (Protocol::Tcp, Some(22)));
        assert_eq!(parse_probe("udp:53").unwrap(), (Protocol::Udp, Some(53)));
        assert_eq!(parse_probe("icmp").unwrap(), (Protocol::Icmp, None));
        for spec in ["any", "any:*", "tcp", "tcp:*", "udp:80-443", "22", "ftp:21"] {
            assert!(parse_probe(spec).is_err(), "{spec} is not one packet");
        }
    }

    #[test]
    fn a_probe_packet_opens_an_exchange_in_the_asked_direction() {
        let syn = probe(Direction::In, Protocol::Tcp, Some(22));
        assert_eq!(syn.src_ip, IpAddr::V6(PEER_V6));
        assert_eq!(syn.dst_ip, IpAddr::V6(LOCAL_V6));
        assert_eq!((syn.protocol, syn.dst_port, syn.tcp_flags), (6, 22, SYN));
        assert_eq!(syn.transport_offset, 40);

        let ping = probe(Direction::Out, Protocol::Icmp, None);
        assert_eq!(ping.src_ip, IpAddr::V6(LOCAL_V6));
        assert_eq!(ping.dst_ip, IpAddr::V6(PEER_V6));
        assert!(is_icmp_echo_request(ping.protocol, ping.icmp_type));

        for (protocol, port) in [
            (Protocol::Tcp, None),
            (Protocol::Icmp, Some(1)),
            (Protocol::Any, None),
        ] {
            assert!(probe_packet(Direction::In, protocol, port, LOCAL_V6, PEER_V6).is_err());
        }
    }
}
