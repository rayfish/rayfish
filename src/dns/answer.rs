//! Every query inside a Rayfish zone gets an answer here, so a mesh name never
//! leaks to a public resolver.

use std::net::{IpAddr, Ipv6Addr};

use simple_dns::rdata::{AAAA, OPT, RData, SOA};
use simple_dns::{CLASS, Name, Packet, PacketFlag, QTYPE, RCODE, ResourceRecord};

use super::hostname_table::{
    HostnameTable, ReverseLookupTable, parse_ptr_name, resolve_bare_network_name, resolve_name,
};
use crate::DNS_DOMAIN;

/// Test adapter for the default mode.
#[cfg(test)]
pub(crate) async fn handle_query(
    data: &[u8],
    table: &HostnameTable,
    reverse: &ReverseLookupTable,
) -> Option<Vec<u8>> {
    handle_query_with_short_names(data, table, reverse, true).await
}

/// Answer a query from the roster, or return `None` for "not mine": the caller
/// forwards those to the system resolver.
///
/// Outside `.ray` we claim a name only when we can actually answer it. That is
/// what keeps a network named `dev` from swallowing `zed.dev`: the lookup misses
/// the roster, we decline it, and it goes upstream like any public name.
///
/// Inside `.ray` the zone is ours whether or not the roster holds the name, so
/// a miss is answered here with NXDOMAIN rather than declined. Declining it
/// would put a public resolver's 86400 negative TTL on a name only we can ever
/// resolve.
///
/// An A query is always NODATA: the overlay carries no IPv4, so there is no
/// record of that type to hand out. NODATA rather than NXDOMAIN because the name
/// exists, and NXDOMAIN would fail the AAAA alongside it in most stub resolvers.
pub(crate) async fn handle_query_with_short_names(
    data: &[u8],
    table: &HostnameTable,
    reverse: &ReverseLookupTable,
    short_names: bool,
) -> Option<Vec<u8>> {
    let packet = Packet::parse(data).ok()?;

    let question = packet.questions.first()?;
    let name_str = question.qname.to_string();
    let name_lower = name_str.trim_end_matches('.').to_lowercase();

    let is_a = question.qtype == QTYPE::TYPE(simple_dns::TYPE::A);
    let is_aaaa = question.qtype == QTYPE::TYPE(simple_dns::TYPE::AAAA);
    let is_ptr = question.qtype == QTYPE::TYPE(simple_dns::TYPE::PTR);
    let is_soa = question.qtype == QTYPE::TYPE(simple_dns::TYPE::SOA);

    // PTR queries for in-addr.arpa / ip6.arpa
    if is_ptr {
        return handle_ptr_query(&packet, &name_lower, reverse).await;
    }

    let v6 = if in_zone(&name_lower) {
        // Inside `.ray`, the zone is ours.
        if is_soa {
            return Some(make_soa_response(&packet, &question.qname));
        }
        // A miss here is an authoritative answer, not a reason to ask the
        // internet. `.ray` is not a delegated TLD, so a forwarded query can only
        // come back NXDOMAIN carrying the root's SOA and its 86400 negative TTL.
        // Trading our own 60s SOA for that turns a roster still filling in at
        // startup into a name the OS caches as dead for a day.
        let Some(v6) = resolve_name(&name_lower, table).await else {
            tracing::info!(name = %name_lower, "DNS query NXDOMAIN");
            return Some(make_nxdomain(&packet));
        };
        v6
    } else {
        // Outside `.ray`, `<host>.<network>` is also a perfectly good public name,
        // so we take it only for A/AAAA and only when the peer is really there.
        if !short_names || !(is_a || is_aaaa) {
            return None;
        }
        resolve_bare_network_name(&name_lower, table).await?
    };
    if is_aaaa {
        tracing::info!(name = %name_lower, ip = %v6, "DNS resolved AAAA");
        return Some(make_aaaa_response(&packet, &question.qname, v6));
    }
    if is_a {
        tracing::debug!(name = %name_lower, "DNS A withheld (no mesh IPv4)");
    }
    // The roster holds the name, so this is ours to answer even though the peer
    // has no record of this type: the overlay carries no IPv4, so there is never
    // an A record to give, and going upstream would resolve a mesh peer to
    // whatever public name happens to collide with it. NODATA and not NXDOMAIN:
    // the name exists, and NXDOMAIN here would fail the AAAA lookup alongside it.
    Some(make_nodata(&packet))
}

/// Whether a lowercase name without its trailing dot is `ray` or under it.
fn in_zone(name: &str) -> bool {
    name.strip_suffix(DNS_DOMAIN)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// NXDOMAIN for a `.ray` name, used when the upstream fallback found nobody to
/// ask. The zone is ours, so failing it closed beats the SERVFAIL a client
/// would otherwise keep retrying. Returns `None` for any other name.
pub(crate) fn nxdomain_if_in_zone(data: &[u8]) -> Option<Vec<u8>> {
    let packet = Packet::parse(data).ok()?;
    let name = packet.questions.first()?.qname.to_string();
    let name_lower = name.trim_end_matches('.').to_lowercase();
    if !in_zone(&name_lower) {
        return None;
    }
    tracing::info!(name = %name_lower, "DNS query NXDOMAIN");
    Some(make_nxdomain(&packet))
}

async fn handle_ptr_query(
    packet: &Packet<'_>,
    name: &str,
    reverse: &ReverseLookupTable,
) -> Option<Vec<u8>> {
    // An IPv4 PTR is never ours: the roster holds no IPv4, and `100.64.0.0/10`
    // belongs to whichever VPN we are sharing the host with, so answering an
    // authoritative NXDOMAIN would break reverse lookups for its nodes. Only
    // reachable when we are the system-wide resolver; with split DNS,
    // `in-addr.arpa` is not routed to us at all.
    let ip = parse_ptr_name(name)?;

    if let Some(entry) = reverse.get(&ip) {
        let (hostname, network) = entry.value();
        let fqdn = format!("{hostname}.{network}.{DNS_DOMAIN}.");
        tracing::info!(ip = %ip, name = %fqdn, "DNS resolved PTR");
        return Some(make_ptr_response(packet, &packet.questions[0].qname, &fqdn));
    }

    // In our range (200::/7) but not found: NXDOMAIN.
    if crate::membership::is_overlay_ip(IpAddr::V6(ip)) {
        tracing::info!(ip = %ip, "DNS PTR NXDOMAIN (our range)");
        return Some(make_nxdomain(packet));
    }

    // A PTR for an address outside our ranges: not ours, let it go upstream.
    None
}

fn pi_soa<'a>() -> SOA<'a> {
    SOA {
        mname: Name::new_unchecked("ns.ray"),
        rname: Name::new_unchecked("admin.ray"),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 60,
    }
}

/// An authoritative reply to `query` carrying its question, with no records yet.
fn reply_to<'a>(query: &Packet<'a>) -> Packet<'a> {
    let mut response = Packet::new_reply(query.id());
    response.set_flags(PacketFlag::RESPONSE | PacketFlag::AUTHORITATIVE_ANSWER);
    response.questions = query.questions.clone();
    response
}

fn build(mut response: Packet, query: &Packet) -> Vec<u8> {
    if query.opt().is_some() {
        *response.opt_mut() = Some(OPT {
            opt_codes: vec![],
            udp_packet_size: 1232,
            version: 0,
        });
    }
    response.build_bytes_vec().unwrap_or_default()
}

/// A reply whose single answer is `rdata` for `qname`.
fn make_answer<'a>(query: &Packet<'a>, qname: &Name<'a>, rdata: RData<'a>) -> Vec<u8> {
    let mut response = reply_to(query);
    response
        .answers
        .push(ResourceRecord::new(qname.clone(), CLASS::IN, 60, rdata));
    build(response, query)
}

fn make_aaaa_response(query: &Packet, qname: &Name, ip: Ipv6Addr) -> Vec<u8> {
    make_answer(
        query,
        qname,
        RData::AAAA(AAAA {
            address: u128::from(ip),
        }),
    )
}

fn make_ptr_response(query: &Packet, qname: &Name, hostname: &str) -> Vec<u8> {
    make_answer(
        query,
        qname,
        RData::PTR(simple_dns::rdata::PTR(Name::new_unchecked(hostname))),
    )
}

fn make_soa_response(query: &Packet, qname: &Name) -> Vec<u8> {
    make_answer(query, qname, RData::SOA(pi_soa()))
}

/// A negative answer: the zone's SOA in the authority section, and `rcode`
/// saying whether the name is missing (NXDOMAIN) or just the type (NODATA).
fn make_negative(query: &Packet, rcode: RCODE) -> Vec<u8> {
    let mut response = reply_to(query);
    *response.rcode_mut() = rcode;
    response.name_servers.push(ResourceRecord::new(
        Name::new_unchecked(DNS_DOMAIN),
        CLASS::IN,
        60,
        RData::SOA(pi_soa()),
    ));
    build(response, query)
}

fn make_nxdomain(query: &Packet) -> Vec<u8> {
    make_negative(query, RCODE::NameError)
}

fn make_nodata(query: &Packet) -> Vec<u8> {
    make_negative(query, RCODE::NoError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::hostname_table::{new_hostname_table, new_reverse_table, update_hostname};
    use crate::dns::testing::{query, v6};
    use simple_dns::rdata::RData;
    use simple_dns::{Packet, RCODE, TYPE};
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    #[tokio::test]
    async fn partial_mode_only_answers_ray_names() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "example-net", "example-host", v6(5)).await;
        for name in ["example-host", "example-host.example-net"] {
            assert!(
                handle_query_with_short_names(&query(name, TYPE::AAAA), &table, &reverse, false)
                    .await
                    .is_none(),
                "{name} must go to the normal DNS path"
            );
        }
        for name in ["example-host.ray", "example-host.example-net.ray"] {
            let bytes =
                handle_query_with_short_names(&query(name, TYPE::AAAA), &table, &reverse, false)
                    .await
                    .expect("the .ray name belongs to the roster");
            let answer = Packet::parse(&bytes).expect("parse answer");
            assert_eq!(answer.rcode(), RCODE::NoError);
            assert_eq!(answer.answers.len(), 1);
        }
    }

    /// The mesh IPv4 is not routed on any node, so an A record would point an
    /// app at an address owned by another VPN. The name still resolves over
    /// IPv6, and NODATA (not NXDOMAIN) is what keeps it that way.
    #[tokio::test]
    async fn ipv6_only_withholds_a_but_still_answers_aaaa() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(5)).await;

        let ask = async |name: &str, qtype| {
            handle_query(&query(name, qtype), &table, &reverse)
                .await
                .expect("the roster holds this name, so it is ours to answer")
        };

        // A: answered, but with nothing in it. NOERROR keeps the stub resolver
        // going to the AAAA instead of failing the name outright.
        for name in ["box.dev.ray", "box.dev"] {
            let bytes = ask(name, TYPE::A).await;
            let resp = Packet::parse(&bytes).expect("parse response");
            assert_eq!(resp.rcode(), RCODE::NoError, "{name} should be NODATA");
            assert!(resp.answers.is_empty(), "{name} must not carry an A record");
        }

        // AAAA still resolves: this is the address that actually carries traffic.
        let bytes = ask("box.dev.ray", TYPE::AAAA).await;
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.answers.len(), 1);
        assert!(
            matches!(resp.answers[0].rdata, RData::AAAA(ref got) if Ipv6Addr::from(got.address) == v6(5))
        );

        // A PTR for the CGNAT range belongs to whichever VPN owns it here, so we
        // decline rather than claiming an authoritative NXDOMAIN for its nodes.
        assert!(
            handle_query(
                &query("9.0.64.100.in-addr.arpa", TYPE::PTR),
                &table,
                &reverse,
            )
            .await
            .is_none()
        );
        // Our own IPv6 range is still ours to speak for.
        assert!(
            handle_query(
                &query(
                    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.ip6.arpa",
                    TYPE::PTR
                ),
                &table,
                &reverse,
            )
            .await
            .is_some()
        );
    }

    /// The other half of the same rule, seen from the peer's side: a peer is
    /// held in the table with no IPv4, so we withhold its A record too.
    #[tokio::test]
    async fn peer_without_ipv4_gets_no_a_record() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(9)).await;

        let bytes = handle_query(&query("box.dev.ray", TYPE::A), &table, &reverse)
            .await
            .expect("the roster holds the name");
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.rcode(), RCODE::NoError);
        assert!(resp.answers.is_empty());

        let bytes = handle_query(&query("box.dev.ray", TYPE::AAAA), &table, &reverse)
            .await
            .expect("the roster holds the name");
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.answers.len(), 1);
    }

    /// The decline contract: `handle_query` returns `None` for anything the
    /// roster does not hold, which is what lets the caller fall back upstream.
    #[tokio::test]
    async fn declines_what_the_roster_does_not_hold() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(5)).await;

        let declined = |name: &'static str, qtype| {
            let (table, reverse) = (Arc::clone(&table), Arc::clone(&reverse));
            async move {
                handle_query(&query(name, qtype), &table, &reverse)
                    .await
                    .is_none()
            }
        };

        // A public name that collides with the network name, the case this
        // exists for: `box` is a peer, `zed` is not.
        assert!(declined("zed.dev", TYPE::A).await);
        assert!(!declined("box.dev", TYPE::A).await);
        // MX for a peer name outside `.ray` stays a public question.
        assert!(declined("box.dev", TYPE::MX).await);
        // An unknown `.ray` name is ours to fail, never upstream's to answer.
        assert!(!declined("nobody.dev.ray", TYPE::A).await);
        // PTRs outside our ranges do go upstream.
        assert!(declined("34.216.184.93.in-addr.arpa", TYPE::PTR).await);
        // A PTR inside `100.64.0.0/10` also goes upstream: that range is not ours
        // any more, and answering an authoritative NXDOMAIN would break reverse
        // lookups for the nodes of whatever VPN owns it here.
        assert!(declined("9.0.64.100.in-addr.arpa", TYPE::PTR).await);
        // ...but a PTR inside `200::/7` is ours to answer, hit or miss.
        assert!(
            !declined(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.ip6.arpa",
                TYPE::PTR
            )
            .await
        );
    }

    /// A `.ray` name the roster does not hold has to fail with *our* SOA and its
    /// 60s negative TTL. Declining it instead sends it to a public resolver,
    /// whose NXDOMAIN carries the root's 86400: a name queried during the gap
    /// between DNS coming up and a roster reconverging then stays dead in the OS
    /// cache for a day, long after the peer is back.
    #[tokio::test]
    async fn unknown_ray_name_nxdomains_with_our_short_soa() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();

        let resp = handle_query(&query("srv.devbox.ray", TYPE::A), &table, &reverse)
            .await
            .expect("an empty roster still answers inside our own zone");
        let resp = Packet::parse(&resp).expect("parse NXDOMAIN");
        assert_eq!(resp.rcode(), RCODE::NameError);

        let soa = resp
            .name_servers
            .first()
            .expect("NXDOMAIN carries an authority SOA");
        assert_eq!(soa.ttl, 60, "the negative TTL the client will cache");
        match &soa.rdata {
            RData::SOA(soa) => assert_eq!(soa.minimum, 60, "our SOA, not the root's"),
            other => panic!("expected SOA, got {other:?}"),
        }
    }
}
