//! Magic DNS for the `.ray` TLD.
//!
//! This module (`mod.rs`) is the roster responder: it answers A, AAAA, PTR, and
//! SOA queries for peer names. The resolver is reached via a magic IP
//! (`MAGIC_DNS_V4` = 100.100.100.53) routed through the TUN, no host-level port
//! 53 bind is made: `forward::MeshForwarder::run` intercepts UDP DNS packets destined for
//! the magic IP and hands them to [`resolver::Resolver`], which calls
//! [`handle_query_with_short_names`] and forwards whatever it declines to the system upstreams.
//!
//! Outside `.ray` a name is answered only when the roster actually holds it: a
//! `<host>.<network>` whose host is not a peer is declined so it can fall back
//! to the real DNS. Inside `.ray` every name is answered here, a miss included,
//! because no upstream can resolve a `.ray` name and only we can say it is gone.
//!
//! Submodules: [`config`] (OS resolver integration), [`resolver`] (in-daemon
//! resolver reached via the magic IP), [`packet`] (UDP reply synthesis).

pub mod config;
pub mod packet;
pub mod resolver;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use dashmap::DashMap;
use tokio::sync::RwLock;

use simple_dns::{
    CLASS, Name, Packet, PacketFlag, QTYPE, RCODE, ResourceRecord, rdata::AAAA, rdata::OPT,
    rdata::RData, rdata::SOA,
};

use crate::DNS_DOMAIN;

/// Reserved virtual IPv4 for the in-daemon Magic DNS resolver. It lives in the
/// `100.64.0.0/10` peer range (so the existing TUN route delivers packets to it)
/// but is NEVER assigned to a member and NEVER bound as a local interface
/// address, it is reachable only by being routed into the TUN, which is what
/// lets us answer DNS without competing for the host's port 53. Distinct from
/// Tailscale's 100.100.100.100 so both can coexist.
pub const MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 53);

/// The same resolver, addressed inside our own IPv6 range. The only address the
/// OS is ever pointed at: the overlay carries no IPv4.
///
/// The v4 address above is unusable on the hosts we run on. Tailscale
/// installs an anti-spoof rule (`-s 100.64.0.0/10 ! -i tailscale0 -j DROP`) that
/// drops anything sourced from the CGNAT range arriving on another interface,
/// and our reply is synthesized with the magic IP as its source and injected
/// into the TUN. The host route delivers the query fine; the reply dies in
/// netfilter, so `.ray` resolution just times out. `200::/7` is ours alone and
/// nothing filters it.
///
/// Needs no host route of its own: [`crate::tun::route_peer_range`] already
/// points all of `200::/7` at the TUN. Never assigned to a member, like the v4
/// one, though here that is a statement of intent rather than a guard:
/// [`crate::membership::derive_ipv6`] would have to hash to these exact 15 bytes.
pub const MAGIC_DNS_V6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0x53);

/// Per-network hostname to mesh IPv6 mapping. There is no second address to
/// hold: the overlay is IPv6-only, and a peer's address is derived from its
/// identity, so a name either resolves to one or the roster does not hold it.
pub type HostnameEntry = Ipv6Addr;
pub type HostnameTable = Arc<RwLock<HashMap<String, HashMap<String, HostnameEntry>>>>;

/// Reverse lookup: mesh IPv6 to (hostname, network). IPv6 alone, for the same
/// reason [`HostnameEntry`] is: the roster holds no other address.
pub type ReverseLookupTable = Arc<DashMap<Ipv6Addr, (String, String)>>;

pub fn new_hostname_table() -> HostnameTable {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn new_reverse_table() -> ReverseLookupTable {
    Arc::new(DashMap::new())
}

/// Roster names already reported by [`report_invalid_hostname`]. A name an
/// older coordinator assigned stays on the roster, and every roster sync would
/// otherwise warn about it again. Capped so a hostile roster cannot grow it;
/// past the cap, new names log at debug only.
static REPORTED_INVALID: LazyLock<Mutex<HashSet<(String, String)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
const REPORTED_INVALID_MAX: usize = 1024;

/// Say once per network and name that Magic DNS will not answer for `hostname`.
fn report_invalid_hostname(network: &str, hostname: &str) {
    let first = {
        let mut seen = REPORTED_INVALID
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        seen.len() < REPORTED_INVALID_MAX && seen.insert((network.to_owned(), hostname.to_owned()))
    };
    if first {
        tracing::warn!(%network, %hostname, "ignoring invalid hostname: Magic DNS will not answer for it");
    } else {
        tracing::debug!(%network, %hostname, "ignoring invalid hostname");
    }
}

/// Update both the hostname table and reverse lookup table atomically.
pub async fn update_hostname(
    table: &HostnameTable,
    reverse: &ReverseLookupTable,
    network: &str,
    hostname: &str,
    ipv6: Ipv6Addr,
) {
    // A name with a dot would answer for another network's `<host>.<net>.ray`.
    if !crate::hostname::is_valid_hostname(hostname) {
        report_invalid_hostname(network, hostname);
        return;
    }
    {
        let mut t = table.write().await;
        let hosts = t.entry(network.to_string()).or_default();
        // One address carries one name per network: a peer that rejoined under
        // a new name must stop answering for its old one.
        hosts.retain(|name, addr| name == hostname || *addr != ipv6);
        hosts.insert(hostname.to_string(), ipv6);
    }
    reverse.insert(ipv6, (hostname.to_string(), network.to_string()));
}

/// Remove a hostname by IP address from both tables.
pub async fn remove_hostname_by_ip(
    table: &HostnameTable,
    reverse: &ReverseLookupTable,
    network: &str,
    ipv6: Ipv6Addr,
) {
    let mut t = table.write().await;
    if let Some(hosts) = t.get_mut(network) {
        hosts.retain(|_, v6| *v6 != ipv6);
    }
    repoint_reverse(&t, reverse, ipv6);
}

/// Point the reverse entry for `ipv6` at whichever network still holds it, or
/// drop it when none does. A peer in two networks has the same mesh address in
/// both, so leaving one must not take its PTR away from the other.
fn repoint_reverse(
    table: &HashMap<String, HashMap<String, HostnameEntry>>,
    reverse: &ReverseLookupTable,
    ipv6: Ipv6Addr,
) {
    let holder = table
        .iter()
        .filter_map(|(network, hosts)| {
            let (name, _) = hosts.iter().find(|(_, v6)| **v6 == ipv6)?;
            Some((network, name))
        })
        .min();
    match holder {
        Some((network, name)) => {
            reverse.insert(ipv6, (name.clone(), network.clone()));
        }
        None => {
            reverse.remove(&ipv6);
        }
    }
}

/// Replace all hostname entries for a network with `entries`, rebuilding the
/// reverse-lookup entries to match. Used when a roster update (MemberSync or
/// group blob) arrives so renamed, added, and removed peers all reflect
/// immediately: the roster is the single source of truth for DNS.
pub async fn sync_network_hostnames(
    table: &HostnameTable,
    reverse: &ReverseLookupTable,
    network: &str,
    entries: &[(String, Ipv6Addr)],
) {
    let mut t = table.write().await;
    let mut hosts = HashMap::with_capacity(entries.len());
    for (name, v6) in entries {
        if !crate::hostname::is_valid_hostname(name) {
            report_invalid_hostname(network, name);
            continue;
        }
        hosts.insert(name.clone(), *v6);
        reverse.insert(*v6, (name.clone(), network.to_string()));
    }
    // Addresses the network no longer holds may still belong to another one.
    // Held means held by a valid name: a peer renamed to an invalid one is
    // gone from `hosts`, and its PTR must stop answering the old name.
    let previous = t.insert(network.to_string(), hosts);
    let current = &t[network];
    let dropped: Vec<Ipv6Addr> = previous
        .into_iter()
        .flat_map(HashMap::into_values)
        .filter(|v6| !current.values().any(|new| new == v6))
        .collect();
    for v6 in dropped {
        repoint_reverse(&t, reverse, v6);
    }
}

/// Remove all hostnames for a network from both tables.
pub async fn remove_network(table: &HostnameTable, reverse: &ReverseLookupTable, network: &str) {
    let mut t = table.write().await;
    if let Some(hosts) = t.remove(network) {
        for (_, ipv6) in hosts {
            repoint_reverse(&t, reverse, ipv6);
        }
    }
}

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

    let suffix = format!(".{DNS_DOMAIN}");

    if name_lower == DNS_DOMAIN || name_lower.ends_with(&suffix) {
        // Inside `.ray`, the zone is ours.
        if is_soa {
            return Some(make_soa_response(&packet, &question.qname));
        }
        // A miss here is an authoritative answer, not a reason to ask the
        // internet. `.ray` is not a delegated TLD, so a forwarded query can only
        // come back NXDOMAIN carrying the root's SOA and its 86400 negative TTL.
        // Trading our own 60s SOA for that turns a roster still filling in at
        // startup into a name the OS caches as dead for a day.
        let Some(v6) = resolve_name(&name_lower, &suffix, table).await else {
            tracing::info!(name = %name_lower, "DNS query NXDOMAIN");
            return Some(make_nxdomain(&packet));
        };
        if is_a {
            // The overlay carries no IPv4, so there is never an A record to give.
            // NODATA and not NXDOMAIN: the name exists, and NXDOMAIN here would
            // fail the AAAA lookup alongside it.
            tracing::debug!(name = %name_lower, "DNS A withheld (no mesh IPv4)");
            return Some(make_nodata(&packet));
        }
        if is_aaaa {
            tracing::info!(name = %name_lower, ip = %v6, "DNS resolved AAAA");
            return Some(make_aaaa_response(&packet, &question.qname, v6));
        }
        // The peer exists but holds no record of this type. NODATA is the
        // authoritative answer; no upstream knows better.
        return Some(make_nodata(&packet));
    }

    // Outside `.ray`, `<host>.<network>` is also a perfectly good public name,
    // so we take it only for A/AAAA and only when the peer is really there.
    if !short_names || !(is_a || is_aaaa) {
        return None;
    }
    let v6 = resolve_bare_network_name(&name_lower, table).await?;
    if is_a {
        // The roster holds the name, so this is ours to answer even though we
        // have no address of that family; going upstream would resolve a mesh
        // peer to whatever public name happens to collide with it.
        tracing::debug!(name = %name_lower, "DNS A withheld (no mesh IPv4)");
        Some(make_nodata(&packet))
    } else {
        tracing::info!(name = %name_lower, ip = %v6, "DNS resolved AAAA");
        Some(make_aaaa_response(&packet, &question.qname, v6))
    }
}

/// NXDOMAIN for a `.ray` name, used when the upstream fallback found nobody to
/// ask. The zone is ours, so failing it closed beats the SERVFAIL a client
/// would otherwise keep retrying. Returns `None` for any other name.
pub(crate) fn nxdomain_if_in_zone(data: &[u8]) -> Option<Vec<u8>> {
    let packet = Packet::parse(data).ok()?;
    let name = packet.questions.first()?.qname.to_string();
    let name_lower = name.trim_end_matches('.').to_lowercase();
    if name_lower != DNS_DOMAIN && !name_lower.ends_with(&format!(".{DNS_DOMAIN}")) {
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
    let IpAddr::V6(ip) = parse_ptr_name(name)? else {
        return None;
    };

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

/// Resolve `<hostname>.<network>` (no `.ray` suffix), the form an app uses when
/// the network name doubles as a search domain. Only a real roster hit counts:
/// a miss leaves the name to the system resolver.
async fn resolve_bare_network_name(name: &str, table: &HostnameTable) -> Option<HostnameEntry> {
    let (hostname, network) = name.rsplit_once('.')?;
    let table_guard = table.read().await;
    table_guard.get(network)?.get(hostname).copied()
}

fn parse_ptr_name(name: &str) -> Option<IpAddr> {
    if let Some(stripped) = name.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = stripped.split('.').collect();
        if parts.len() == 4 {
            let a: u8 = parts[3].parse().ok()?;
            let b: u8 = parts[2].parse().ok()?;
            let c: u8 = parts[1].parse().ok()?;
            let d: u8 = parts[0].parse().ok()?;
            return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
    }

    if let Some(stripped) = name.strip_suffix(".ip6.arpa") {
        let nibbles: Vec<&str> = stripped.split('.').collect();
        if nibbles.len() == 32 {
            let mut octets = [0u8; 16];
            for i in 0..16 {
                let hi = u8::from_str_radix(nibbles[31 - i * 2], 16).ok()?;
                let lo = u8::from_str_radix(nibbles[31 - i * 2 - 1], 16).ok()?;
                octets[i] = (hi << 4) | lo;
            }
            return Some(IpAddr::V6(Ipv6Addr::from(octets)));
        }
    }

    None
}

pub async fn resolve_name(
    name: &str,
    suffix: &str,
    table: &HostnameTable,
) -> Option<HostnameEntry> {
    let stripped = name.strip_suffix(suffix)?;
    let table_guard = table.read().await;

    // Try <hostname>.<network>.ray
    if let Some((hostname, network)) = stripped.rsplit_once('.')
        && let Some(network_hosts) = table_guard.get(network)
    {
        return network_hosts.get(hostname).copied();
    }

    // Try <hostname>.ray: all networks, the oldest one that holds the name.
    let matches: HashMap<&String, HostnameEntry> = table_guard
        .iter()
        .filter_map(|(network, hosts)| Some((network, *hosts.get(stripped)?)))
        .collect();
    let mut entries = matches.values();
    let first = *entries.next()?;
    // One device in several networks has one address, and needs no order. The
    // config is read only for a real clash.
    if entries.all(|entry| *entry == first) {
        return Some(first);
    }
    let mut names: Vec<String> = matches.keys().map(|name| (*name).clone()).collect();
    let networks = crate::config::load_for_read()
        .map(|config| config.networks)
        .unwrap_or_default();
    crate::config::sort_by_age(&mut names, &networks);
    matches.get(&names[0]).copied()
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

fn finalize_response(response: &mut Packet, query: &Packet) {
    if query.opt().is_some() {
        *response.opt_mut() = Some(OPT {
            opt_codes: vec![],
            udp_packet_size: 1232,
            version: 0,
        });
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
    finalize_response(&mut response, query);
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

    /// Two networks may hold the same hostname. The answer must not follow the
    /// iteration order of a map.
    #[tokio::test]
    async fn a_shared_hostname_resolves_the_same_way_every_time() {
        let [first, second]: [Ipv6Addr; 2] = ["200::1", "200::2"].map(|ip| ip.parse().unwrap());
        for _ in 0..32 {
            let table = new_hostname_table();
            let reverse = new_reverse_table();
            update_hostname(&table, &reverse, "work", "nas", first).await;
            update_hostname(&table, &reverse, "other", "nas", second).await;
            assert_eq!(resolve_name("nas.ray", ".ray", &table).await, Some(second));
        }
    }

    const SUFFIX: &str = ".ray";

    /// A mesh address in `200::/7`, distinct per `n`.
    fn v6(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, n)
    }

    fn entry(v6: Ipv6Addr) -> HostnameEntry {
        v6
    }

    #[tokio::test]
    async fn test_resolve_with_network() {
        let table = new_hostname_table();
        {
            let mut t = table.write().await;
            let mut hosts = HashMap::new();
            hosts.insert("alice".to_string(), entry(v6(5)));
            t.insert("gaming".to_string(), hosts);
        }
        let result = resolve_name("alice.gaming.ray", SUFFIX, &table).await;
        assert_eq!(result, Some(v6(5)));
    }

    /// A peer that rejoins under a new name is seated by hostname alone, with
    /// no roster sync to drop the name it had before.
    #[tokio::test]
    async fn a_renamed_peer_stops_answering_for_its_old_name() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let v6 = |n: u16| Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, n);
        update_hostname(&table, &reverse, "home", "old", v6(1)).await;
        update_hostname(&table, &reverse, "home", "other", v6(2)).await;
        update_hostname(&table, &reverse, "home", "new", v6(1)).await;
        assert_eq!(resolve_name("old.home.ray", SUFFIX, &table).await, None);
        assert_eq!(
            resolve_name("new.home.ray", SUFFIX, &table).await,
            Some(v6(1))
        );
        assert_eq!(
            resolve_name("other.home.ray", SUFFIX, &table).await,
            Some(v6(2))
        );
    }

    /// A member named `web.prod` on one network must not answer for host
    /// `web` on network `prod`.
    #[tokio::test]
    async fn a_dotted_hostname_never_enters_the_table() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let v6 = |n: u16| Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, n);
        update_hostname(&table, &reverse, "home", "web.prod", v6(1)).await;
        sync_network_hostnames(&table, &reverse, "lab", &[("web.prod".to_string(), v6(2))]).await;
        assert_eq!(resolve_name("web.prod.ray", SUFFIX, &table).await, None);
        assert!(reverse.get(&v6(1)).is_none());
        assert!(reverse.get(&v6(2)).is_none());
    }

    #[tokio::test]
    async fn test_sync_network_hostnames_rename_and_remove() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let v6 = |n: u16| Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, n);

        // Initial roster: alice + bob.
        sync_network_hostnames(
            &table,
            &reverse,
            "net",
            &[("alice".to_string(), v6(1)), ("bob".to_string(), v6(2))],
        )
        .await;
        assert_eq!(
            resolve_name("alice.net.ray", SUFFIX, &table).await,
            Some(v6(1))
        );
        assert_eq!(
            reverse.get(&v6(1)).map(|e| e.0.clone()),
            Some("alice".to_string())
        );

        // alice renames to laptop; bob leaves.
        sync_network_hostnames(&table, &reverse, "net", &[("laptop".to_string(), v6(1))]).await;
        assert_eq!(
            resolve_name("laptop.net.ray", SUFFIX, &table).await,
            Some(v6(1))
        );
        // Old name and departed peer no longer resolve; reverse is rebuilt.
        assert_eq!(resolve_name("alice.net.ray", SUFFIX, &table).await, None);
        assert_eq!(resolve_name("bob.net.ray", SUFFIX, &table).await, None);
        assert_eq!(reverse.get(&v6(2)).map(|e| e.0.clone()), None);
        assert_eq!(
            reverse.get(&v6(1)).map(|e| e.0.clone()),
            Some("laptop".to_string())
        );
    }

    /// A rename to an invalid name drops the peer from the table, so its PTR
    /// must go too rather than keep answering the old name.
    #[tokio::test]
    async fn a_rename_to_an_invalid_name_drops_the_ptr() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        sync_network_hostnames(&table, &reverse, "net", &[("alice".to_string(), v6(1))]).await;
        assert!(reverse.get(&v6(1)).is_some());

        sync_network_hostnames(&table, &reverse, "net", &[("web.prod".to_string(), v6(1))]).await;
        assert_eq!(resolve_name("alice.net.ray", SUFFIX, &table).await, None);
        assert!(reverse.get(&v6(1)).is_none());
    }

    #[tokio::test]
    async fn ptr_survives_leaving_one_of_two_networks() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let ip = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 7);
        let name = |reverse: &ReverseLookupTable| reverse.get(&ip).map(|e| e.value().clone());

        update_hostname(&table, &reverse, "alpha", "box", ip).await;
        update_hostname(&table, &reverse, "beta", "box", ip).await;

        remove_network(&table, &reverse, "beta").await;
        assert_eq!(
            name(&reverse),
            Some(("box".to_string(), "alpha".to_string()))
        );

        update_hostname(&table, &reverse, "beta", "box", ip).await;
        sync_network_hostnames(&table, &reverse, "beta", &[]).await;
        assert_eq!(
            name(&reverse),
            Some(("box".to_string(), "alpha".to_string()))
        );

        update_hostname(&table, &reverse, "beta", "box", ip).await;
        remove_hostname_by_ip(&table, &reverse, "beta", ip).await;
        assert_eq!(
            name(&reverse),
            Some(("box".to_string(), "alpha".to_string()))
        );

        remove_hostname_by_ip(&table, &reverse, "alpha", ip).await;
        assert_eq!(name(&reverse), None);
    }

    #[tokio::test]
    async fn test_resolve_flat() {
        let table = new_hostname_table();
        {
            let mut t = table.write().await;
            let mut hosts = HashMap::new();
            hosts.insert("bob".to_string(), entry(v6(3)));
            t.insert("work".to_string(), hosts);
        }
        let result = resolve_name("bob.ray", SUFFIX, &table).await;
        assert_eq!(result, Some(v6(3)));
    }

    #[tokio::test]
    async fn test_resolve_unknown() {
        let table = new_hostname_table();
        let result = resolve_name("nobody.ray", SUFFIX, &table).await;
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn partial_mode_only_answers_ray_names() {
        use simple_dns::{CLASS as C, PacketFlag, QCLASS, Question};

        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "example-net", "example-host", v6(5)).await;
        let query = |name: &str| {
            let mut pkt = Packet::new_query(1);
            pkt.set_flags(PacketFlag::RECURSION_DESIRED);
            pkt.questions.push(Question::new(
                Name::new_unchecked(name).into_owned(),
                QTYPE::TYPE(simple_dns::TYPE::AAAA),
                QCLASS::CLASS(C::IN),
                false,
            ));
            pkt.build_bytes_vec().expect("build query")
        };

        for name in ["example-host", "example-host.example-net"] {
            assert!(
                handle_query_with_short_names(&query(name), &table, &reverse, false)
                    .await
                    .is_none(),
                "{name} must go to the normal DNS path"
            );
        }
        for name in ["example-host.ray", "example-host.example-net.ray"] {
            let bytes = handle_query_with_short_names(&query(name), &table, &reverse, false)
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
        use simple_dns::{CLASS as C, PacketFlag, QCLASS, Question};

        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(5)).await;

        let query = |name: &str, qtype: QTYPE| {
            let mut pkt = Packet::new_query(1);
            pkt.set_flags(PacketFlag::RECURSION_DESIRED);
            pkt.questions.push(Question::new(
                Name::new_unchecked(name).into_owned(),
                qtype,
                QCLASS::CLASS(C::IN),
                false,
            ));
            pkt.build_bytes_vec().expect("build query")
        };
        let a = QTYPE::TYPE(simple_dns::TYPE::A);
        let aaaa = QTYPE::TYPE(simple_dns::TYPE::AAAA);
        let ask = async |name: &str, qtype| {
            handle_query(&query(name, qtype), &table, &reverse)
                .await
                .expect("the roster holds this name, so it is ours to answer")
        };

        // A: answered, but with nothing in it. NOERROR keeps the stub resolver
        // going to the AAAA instead of failing the name outright.
        for name in ["box.dev.ray", "box.dev"] {
            let bytes = ask(name, a).await;
            let resp = Packet::parse(&bytes).expect("parse response");
            assert_eq!(resp.rcode(), RCODE::NoError, "{name} should be NODATA");
            assert!(resp.answers.is_empty(), "{name} must not carry an A record");
        }

        // AAAA still resolves: this is the address that actually carries traffic.
        let bytes = ask("box.dev.ray", aaaa).await;
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.answers.len(), 1);
        assert!(
            matches!(resp.answers[0].rdata, RData::AAAA(ref got) if Ipv6Addr::from(got.address) == v6(5))
        );

        // A PTR for the CGNAT range belongs to whichever VPN owns it here, so we
        // decline rather than claiming an authoritative NXDOMAIN for its nodes.
        assert!(
            handle_query(
                &query(
                    "9.0.64.100.in-addr.arpa",
                    QTYPE::TYPE(simple_dns::TYPE::PTR)
                ),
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
                    QTYPE::TYPE(simple_dns::TYPE::PTR)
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
        use simple_dns::{CLASS as C, PacketFlag, QCLASS, Question};

        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(9)).await;

        let query = |qtype: QTYPE| {
            let mut pkt = Packet::new_query(1);
            pkt.set_flags(PacketFlag::RECURSION_DESIRED);
            pkt.questions.push(Question::new(
                Name::new_unchecked("box.dev.ray").into_owned(),
                qtype,
                QCLASS::CLASS(C::IN),
                false,
            ));
            pkt.build_bytes_vec().expect("build query")
        };

        let bytes = handle_query(&query(QTYPE::TYPE(simple_dns::TYPE::A)), &table, &reverse)
            .await
            .expect("the roster holds the name");
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.rcode(), RCODE::NoError);
        assert!(resp.answers.is_empty());

        let bytes = handle_query(
            &query(QTYPE::TYPE(simple_dns::TYPE::AAAA)),
            &table,
            &reverse,
        )
        .await
        .expect("the roster holds the name");
        let resp = Packet::parse(&bytes).expect("parse response");
        assert_eq!(resp.answers.len(), 1);
    }

    /// The decline contract: `handle_query` returns `None` for anything the
    /// roster does not hold, which is what lets the caller fall back upstream.
    #[tokio::test]
    async fn declines_what_the_roster_does_not_hold() {
        use simple_dns::{CLASS as C, PacketFlag, QCLASS, Question};

        let table = new_hostname_table();
        let reverse = new_reverse_table();
        update_hostname(&table, &reverse, "dev", "box", v6(5)).await;

        let query = |name: &str, qtype: QTYPE| {
            let mut pkt = Packet::new_query(1);
            pkt.set_flags(PacketFlag::RECURSION_DESIRED);
            pkt.questions.push(Question::new(
                Name::new_unchecked(name).into_owned(),
                qtype,
                QCLASS::CLASS(C::IN),
                false,
            ));
            pkt.build_bytes_vec().expect("build query")
        };
        let a = QTYPE::TYPE(simple_dns::TYPE::A);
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
        assert!(declined("zed.dev", a).await);
        assert!(!declined("box.dev", a).await);
        // MX for a peer name outside `.ray` stays a public question.
        assert!(declined("box.dev", QTYPE::TYPE(simple_dns::TYPE::MX)).await);
        // An unknown `.ray` name is ours to fail, never upstream's to answer.
        assert!(!declined("nobody.dev.ray", a).await);
        // PTRs outside our ranges do go upstream.
        assert!(
            declined(
                "34.216.184.93.in-addr.arpa",
                QTYPE::TYPE(simple_dns::TYPE::PTR)
            )
            .await
        );
        // A PTR inside `100.64.0.0/10` also goes upstream: that range is not ours
        // any more, and answering an authoritative NXDOMAIN would break reverse
        // lookups for the nodes of whatever VPN owns it here.
        assert!(
            declined(
                "9.0.64.100.in-addr.arpa",
                QTYPE::TYPE(simple_dns::TYPE::PTR)
            )
            .await
        );
        // ...but a PTR inside `200::/7` is ours to answer, hit or miss.
        assert!(
            !declined(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.ip6.arpa",
                QTYPE::TYPE(simple_dns::TYPE::PTR)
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
        use simple_dns::{CLASS as C, PacketFlag, QCLASS, Question};

        let table = new_hostname_table();
        let reverse = new_reverse_table();

        let mut pkt = Packet::new_query(1);
        pkt.set_flags(PacketFlag::RECURSION_DESIRED);
        pkt.questions.push(Question::new(
            Name::new_unchecked("srv.devbox.ray").into_owned(),
            QTYPE::TYPE(simple_dns::TYPE::A),
            QCLASS::CLASS(C::IN),
            false,
        ));
        let query = pkt.build_bytes_vec().expect("build query");

        let resp = handle_query(&query, &table, &reverse)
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

    #[test]
    fn test_parse_ptr_ipv4() {
        let ip = parse_ptr_name("5.10.64.100.in-addr.arpa");
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(100, 64, 10, 5))));
    }

    #[test]
    fn test_parse_ptr_ipv6() {
        // 0200::1 in nibble format
        let name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.ip6.arpa";
        let ip = parse_ptr_name(name);
        assert_eq!(
            ip,
            Some(IpAddr::V6(Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1)))
        );
    }

    #[test]
    fn test_parse_ptr_invalid() {
        assert_eq!(parse_ptr_name("example.com"), None);
        assert_eq!(parse_ptr_name("1.2.3.in-addr.arpa"), None);
    }

    #[tokio::test]
    async fn test_update_and_reverse_lookup() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let v6 = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);

        update_hostname(&table, &reverse, "gaming", "alice", v6).await;

        // Forward lookup works
        let result = resolve_name("alice.gaming.ray", SUFFIX, &table).await;
        assert_eq!(result, Some(v6));

        // Reverse lookup works
        let rev6 = reverse.get(&v6).map(|e| e.value().clone());
        assert_eq!(rev6, Some(("alice".to_string(), "gaming".to_string())));
    }

    /// A name an older coordinator handed out over the 63-byte label limit
    /// (`resolve_collision` once added `-1` to a 63-character base) cannot be
    /// served, but it is on the roster for good. Every roster sync used to warn
    /// about it again; once per name is enough.
    #[tokio::test]
    async fn an_invalid_roster_name_is_reported_once() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .expect("the log buffer is not poisoned")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let (table, reverse) = (new_hostname_table(), new_reverse_table());
        let long = format!("{}-1", "a".repeat(63));
        let entries = [(long.clone(), v6(1)), ("bob".to_string(), v6(2))];
        for _ in 0..3 {
            sync_network_hostnames(&table, &reverse, "warn-once-net", &entries).await;
        }
        update_hostname(&table, &reverse, "warn-once-net", &long, v6(1)).await;

        let text = String::from_utf8(logs.0.lock().expect("not poisoned").clone())
            .expect("the log is UTF-8");
        assert_eq!(
            text.matches("ignoring invalid hostname").count(),
            1,
            "{text}"
        );
        assert!(table.read().await["warn-once-net"].contains_key("bob"));
    }
}
