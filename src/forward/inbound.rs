//! A packet reaches the host only from an address its peer owns, and only when
//! the firewall admits it.

use std::net::{IpAddr, Ipv6Addr};

use iroh::EndpointId;

use super::fragment;
use super::fragment_verdicts::FragmentVerdicts;
use super::ssh_nat::{is_ssh_fragment, ssh_port};
use crate::exit_node::{ExitContext, ipv4, is_transitable};
use crate::firewall::{self, Direction, SharedFirewall};
use crate::membership::is_overlay_ip;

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

pub(super) struct InboundPeer<'a> {
    /// The user identity, which is the device identity for an unpaired peer.
    pub(super) identity: &'a EndpointId,
    /// The transport identity of the connection.
    pub(super) device: &'a EndpointId,
    pub(super) ipv6: Ipv6Addr,
    pub(super) network: &'a str,
    pub(super) shares_network: &'a dyn Fn(&str) -> bool,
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
pub(super) fn evaluate_inbound(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_node::{ExitContext, ipv4};
    use crate::firewall::{self, Action, Direction, SharedFirewall, testing};
    use crate::forward::ssh_nat::{is_ssh_fragment, ssh_port};
    use crate::forward::testing::{
        MY_V6, OTHER_V6, SSH_NAT_PORT_TEST, TEST_V6, assert_decision, checksummed_tcp_v4,
        evaluate_inbound, fresh_peer, inbound, inbound_fw, make_tcp_packet_between, no_exit,
        tcp_v4_checksum,
    };
    use crate::membership::ExitFamilies;
    use smol_str::SmolStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

    /// A routable public IPv6 host, standing in for whatever an exit tunnel
    /// reached on our behalf. Must be `is_transitable` for the return-path
    /// exemption to fire.
    const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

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
            crate::exit_node::host_interfaces::parse_host_interfaces(
                "eth0 inet6 2001:db8:1:2::5/64 scope global",
            )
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
}
