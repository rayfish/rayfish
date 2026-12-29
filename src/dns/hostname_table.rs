//! A name that is not a valid DNS label never enters the table, so a peer
//! cannot answer for a name in another network.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use dashmap::DashMap;
use tokio::sync::RwLock;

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

/// Resolve `<hostname>.<network>` (no `.ray` suffix), the form an app uses when
/// the network name doubles as a search domain. Only a real roster hit counts:
/// a miss leaves the name to the system resolver.
pub(super) async fn resolve_bare_network_name(
    name: &str,
    table: &HostnameTable,
) -> Option<HostnameEntry> {
    let (hostname, network) = name.rsplit_once('.')?;
    let table_guard = table.read().await;
    table_guard.get(network)?.get(hostname).copied()
}

/// The address an `ip6.arpa` name asks about.
pub(super) fn parse_ptr_name(name: &str) -> Option<Ipv6Addr> {
    let nibbles: Vec<&str> = name.strip_suffix(".ip6.arpa")?.split('.').collect();
    if nibbles.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..16 {
        let hi = u8::from_str_radix(nibbles[31 - i * 2], 16).ok()?;
        let lo = u8::from_str_radix(nibbles[31 - i * 2 - 1], 16).ok()?;
        octets[i] = (hi << 4) | lo;
    }
    Some(Ipv6Addr::from(octets))
}

pub async fn resolve_name(name: &str, table: &HostnameTable) -> Option<HostnameEntry> {
    let stripped = name.strip_suffix(DNS_DOMAIN)?.strip_suffix('.')?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::testing::v6;
    use std::collections::HashMap;
    use std::net::Ipv6Addr;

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
            assert_eq!(resolve_name("nas.ray", &table).await, Some(second));
        }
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
        let result = resolve_name("alice.gaming.ray", &table).await;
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
        assert_eq!(resolve_name("old.home.ray", &table).await, None);
        assert_eq!(resolve_name("new.home.ray", &table).await, Some(v6(1)));
        assert_eq!(resolve_name("other.home.ray", &table).await, Some(v6(2)));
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
        assert_eq!(resolve_name("web.prod.ray", &table).await, None);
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
        assert_eq!(resolve_name("alice.net.ray", &table).await, Some(v6(1)));
        assert_eq!(
            reverse.get(&v6(1)).map(|e| e.0.clone()),
            Some("alice".to_string())
        );

        // alice renames to laptop; bob leaves.
        sync_network_hostnames(&table, &reverse, "net", &[("laptop".to_string(), v6(1))]).await;
        assert_eq!(resolve_name("laptop.net.ray", &table).await, Some(v6(1)));
        // Old name and departed peer no longer resolve; reverse is rebuilt.
        assert_eq!(resolve_name("alice.net.ray", &table).await, None);
        assert_eq!(resolve_name("bob.net.ray", &table).await, None);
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
        assert_eq!(resolve_name("alice.net.ray", &table).await, None);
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
        let result = resolve_name("bob.ray", &table).await;
        assert_eq!(result, Some(v6(3)));
    }

    #[tokio::test]
    async fn test_resolve_unknown() {
        let table = new_hostname_table();
        let result = resolve_name("nobody.ray", &table).await;
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_ptr_ipv6() {
        // 0200::1 in nibble format
        let name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.ip6.arpa";
        let ip = parse_ptr_name(name);
        assert_eq!(ip, Some(Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1)));
    }

    #[test]
    fn test_parse_ptr_invalid() {
        assert_eq!(parse_ptr_name("example.com"), None);
        assert_eq!(parse_ptr_name("5.10.64.100.in-addr.arpa"), None);
        assert_eq!(parse_ptr_name("1.0.0.2.ip6.arpa"), None);
    }

    #[tokio::test]
    async fn test_update_and_reverse_lookup() {
        let table = new_hostname_table();
        let reverse = new_reverse_table();
        let v6 = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1);

        update_hostname(&table, &reverse, "gaming", "alice", v6).await;

        // Forward lookup works
        let result = resolve_name("alice.gaming.ray", &table).await;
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
