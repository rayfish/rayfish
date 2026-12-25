//! Reading, rendering and judging `/etc/resolv.conf` contents, without touching
//! the file or the network.
//!
//! Only the Linux backends use this. It is compiled for tests everywhere, so the
//! tests also run on a macOS dev host.

use std::net::{IpAddr, Ipv4Addr};

use super::backend::{SearchDomain, join_domains, resolver_addr};
use crate::DNS_DOMAIN;

/// The `(domain, routing_only)` list resolved gets for our link.
///
/// Each domain goes in once. resolved keys its per-link list by name and a
/// repeat overwrites the flag of the first, so the old `~ray` followed by a
/// plain `ray` search entry left no routing-only domain at all.
///
/// When `ray` is a search domain (short names on), it is sent as a plain search
/// domain: resolved routes on search domains too, so `.ray` still comes to us,
/// and a bare name still gets `.ray` appended. When it is not, `~ray` is sent
/// routing-only. Tailscale makes the same choice for a domain that is both. The
/// cost is that a link with no routing-only domain is one resolved would make a
/// default DNS route on its own, which is why `apply` also turns DefaultRoute
/// off explicitly.
pub(super) fn resolved_link_domains(search: &[SearchDomain]) -> Vec<(String, bool)> {
    let root = SearchDomain::root();
    let mut domains = Vec::with_capacity(search.len() + 1);
    if !search.contains(&root) {
        domains.push((root.to_string(), true));
    }
    // A selected exit takes every lookup, so the link becomes the default DNS route.
    if crate::exit_node::full_tunnel_active() {
        domains.push((".".to_owned(), true));
    }
    for d in search {
        let entry = (d.to_string(), false);
        if !domains.contains(&entry) {
            domains.push(entry);
        }
    }
    domains
}

/// [`resolved_link_domains`] spelled the way `resolvectl domain` takes it, a
/// `~` prefix marking a routing-only domain.
pub(super) fn resolvectl_domain_args(search: &[SearchDomain]) -> Vec<String> {
    resolved_link_domains(search)
        .into_iter()
        .map(|(d, route_only)| if route_only { format!("~{d}") } else { d })
        .collect()
}

/// Extract the `nameserver` entries from resolv.conf contents, either family,
/// excluding our own magic addresses (so we never capture ourselves as an
/// upstream, which would be a forward loop).
///
/// `resolv.conf(5)` separates the keyword from its value by any run of spaces or
/// tabs, and plenty of generators emit a tab. Splitting on whitespace rather
/// than matching `"nameserver "` matters more than it looks: missing an entry
/// here doesn't degrade anything, it silently leaves the forwarder with nothing
/// to forward to. A scoped link-local entry (`fe80::1%eth0`) does not parse and
/// is skipped: the forwarder cannot name the interface.
pub(super) fn parse_resolv_nameserver_ips(contents: &str) -> Vec<IpAddr> {
    contents
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            (f.next()? == "nameserver").then(|| f.next())?
        })
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| {
            *ip != IpAddr::V4(crate::dns::MAGIC_DNS_V4)
                && *ip != IpAddr::V6(crate::dns::MAGIC_DNS_V6)
        })
        .collect()
}

/// The IPv4 half of [`parse_resolv_nameserver_ips`], used to identify other
/// resolver services by their IPv4 addresses.
pub(super) fn parse_resolv_nameservers(contents: &str) -> Vec<Ipv4Addr> {
    parse_resolv_nameserver_ips(contents)
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// What glibc reads: entries past `MAXNS` are ignored in silence, so the render
/// truncates deliberately rather than write a list the resolver will cut short.
pub(super) const MAX_NAMESERVERS: usize = 3;

/// Render a direct-mode resolv.conf pointing at the magic resolver IP, with the
/// servers we captured listed after it.
///
/// Those servers are what keeps a box that trusts us from losing DNS outright:
/// if our resolver is dead, wedged, or the daemon is gone, the libc resolver
/// moves on to a real one instead of the machine having no DNS at all.
///
/// On a host we share with another mesh VPN they are load-bearing rather than a
/// safety net. Their resolver is among them (it is what their file named, so it
/// is what we captured), and the in-daemon resolver *declines* names outside
/// `.ray` on such a host, which means these lines are the path every other name
/// on the box takes. All of them are written, not just the first, because the
/// second and third are what the stub tries next.
pub(super) fn render_direct_resolv_conf(search: &[SearchDomain], fallbacks: &[IpAddr]) -> String {
    let mut s = String::from(HEADER_COMMENT);
    s.push_str(&format!("nameserver {}\n", resolver_addr()));
    for ip in fallbacks.iter().take(MAX_NAMESERVERS - 1) {
        s.push_str(&format!("nameserver {ip}\n"));
    }
    if !search.is_empty() {
        s.push_str(&format!("search {}\n", join_domains(search)));
    }
    s
}

pub(super) const HEADER_COMMENT: &str = "# Added by rayfish - do not edit\n";

/// True iff `/etc/resolv.conf` contents are ours (carry the rayfish marker).
pub(super) fn resolv_conf_is_ours(contents: &str) -> bool {
    contents.contains(HEADER_COMMENT.trim_end())
}

/// What one re-assert pass makes of the current `/etc/resolv.conf`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reassert {
    /// The file is ours. Nothing to do.
    Held,
    /// Something overwrote it that will not fight back (NetworkManager,
    /// dhclient). Put ours back.
    Rewrite,
    /// Another overlay took the file. Rebuild ours on top of what it wrote.
    Merge(Ipv4Addr),
    /// The overlay we were merged with is gone from the file. Rebuild from what
    /// replaced it, so we stop forwarding to a resolver that left.
    Reclaim,
    /// Something wrote other servers into the file: the host moved to another
    /// network. Rebuild from them.
    Replaced,
}

/// Decide what to do about the current contents, without touching the file.
/// Split out from `reassert_resolv_conf` so the decision is testable.
///
/// `merged_with` is the overlay resolver we are currently forwarding to, if any
/// (see `run_resolv_reassert`). It is what separates the two ways a file that
/// is no longer ours can read: another VPN arrived, or the one we merged with
/// left.
pub(super) fn reassert_decision(
    current: &str,
    merged_with: Option<Ipv4Addr>,
    captured: &[IpAddr],
) -> Reassert {
    if resolv_conf_is_ours(current) {
        return Reassert::Held;
    }
    // Another overlay took the file while we held it. Writing ours straight back
    // over theirs is the rewrite war `apply` used to refuse to start, only with
    // the roles swapped. Merging is what makes losing that race harmless: our
    // write keeps their resolver as the next nameserver and their search domains
    // beside ours, so whichever of us wrote last, the file still resolves both
    // meshes. The caller rate-limits how often we do it.
    if let Some(ip) = foreign_mesh_resolver(current) {
        return Reassert::Merge(ip);
    }
    // No overlay resolver in the file, and the last one we rendered pointed at
    // one: that VPN went down and restored the host's own servers. A plain
    // rewrite would put our file back naming a resolver that is gone, from a
    // forwarder still aimed at it, and take the host's DNS with it (#111). Go
    // back through detection so the upstreams are captured and probed afresh.
    match merged_with {
        Some(_) => Reassert::Reclaim,
        None if names_other_servers(current, captured) => Reassert::Replaced,
        None => Reassert::Rewrite,
    }
}

/// Whether `contents` names servers, and they are not the set we captured.
pub(super) fn names_other_servers(contents: &str, captured: &[IpAddr]) -> bool {
    let named: std::collections::HashSet<IpAddr> =
        parse_resolv_nameserver_ips(contents).into_iter().collect();
    !named.is_empty() && named != captured.iter().copied().collect()
}

/// What a stale direct-mode backup found at startup is for.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StaleBackup {
    /// The live file is one we merged into another VPN's: subtract our lines.
    StripOurs(Ipv4Addr),
    /// The live file is ours, or gone: put the host's back.
    Restore,
    /// Something else wrote the file after we did (NetworkManager, DHCP, the
    /// operator). It is newer than our backup, so the backup is dropped.
    Discard,
}

/// Decide what to do with a stale backup given the live `/etc/resolv.conf`
/// (`None` when it is missing). Same rule Tailscale's direct manager follows:
/// only overwrite a file that is still ours.
pub(super) fn stale_backup_action(current: Option<&str>) -> StaleBackup {
    let Some(current) = current else {
        return StaleBackup::Restore;
    };
    if let Some(ip) = other_overlay_resolver(current) {
        return StaleBackup::StripOurs(ip);
    }
    if resolv_conf_is_ours(current) {
        StaleBackup::Restore
    } else {
        StaleBackup::Discard
    }
}

/// The `dns=none` drop-in that tells NetworkManager to stop managing resolv.conf.
pub(super) fn nm_dns_none_dropin() -> String {
    format!("{HEADER_COMMENT}[main]\ndns=none\n")
}

/// Drop everything `DirectResolvConf` adds (our marker comment, the
/// `nameserver` line pointing at our resolver, and our own search domains) and
/// keep the rest, so what is left is the file without us in it.
///
/// This is the undo for a write that was additive: a merged file carries the
/// other VPN's resolver behind ours and its search domains beside ours, and
/// removing our half has to leave that half standing. It is also the
/// backup-less revert, where the alternative is deleting the file and taking
/// the host's DNS with it.
pub(super) fn strip_our_resolv_entries(contents: &str) -> String {
    // Both families: a file written by a build that answered on the IPv4 magic
    // address still names it, and leaving it behind would point the host at a
    // resolver that is no longer listening.
    let magic_v4 = crate::dns::MAGIC_DNS_V4.to_string();
    let magic_v6 = crate::dns::MAGIC_DNS_V6.to_string();
    let mut kept: Vec<String> = Vec::new();
    for line in contents.lines() {
        let t = line.trim();
        if t == HEADER_COMMENT.trim() || t.starts_with("# Added by rayfish") {
            continue;
        }
        let fields: Vec<&str> = t.split_whitespace().collect();
        match fields.as_slice() {
            // `nameserver <our ip>` in any spacing; other nameservers stay.
            ["nameserver", ip] if *ip == magic_v4 || *ip == magic_v6 => continue,
            // A merged `search` line is part theirs. Keep their domains in the
            // order they had them; drop the line only if all of it was ours.
            [kw @ ("search" | "domain"), rest @ ..] => {
                let theirs: Vec<&str> = rest
                    .iter()
                    .copied()
                    .filter(|d| !SearchDomain::from_host(d).is_ours())
                    .collect();
                if !theirs.is_empty() {
                    kept.push(format!("{kw} {}", theirs.join(" ")));
                }
            }
            _ => kept.push(line.to_string()),
        }
    }
    let mut out = kept.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// The CGNAT-range resolver another mesh VPN installed in `contents`, if any.
///
/// Taking over `/etc/resolv.conf` means owning DNS for the whole host, and this
/// backend backs that up with an inotify watch that rewrites the file whenever
/// something else touches it. Against a peer VPN that does exactly the same,
/// neither can own it outright, so what this address selects is *how* we write:
/// additively, keeping it as the next nameserver and forwarding to it, on a
/// cooldown (see `MERGE_COOLDOWN`) rather than by return of write.
///
/// A nameserver inside `100.64.0.0/10` that is not ours is the signal: nothing
/// in that range is a real resolver, so it can only be another overlay's magic
/// DNS. Deliberately not a check for any particular vendor's marker line.
///
/// Parsing goes through [`parse_resolv_nameservers`] for the reason stated
/// there: `resolv.conf(5)` allows any run of whitespace after the keyword, and
/// a hand-rolled `"nameserver "` match misses the generators that emit a tab.
/// Missing an entry costs nothing there; here it costs us the whole check.
pub(super) fn foreign_mesh_resolver(contents: &str) -> Option<Ipv4Addr> {
    if resolv_conf_is_ours(contents) {
        return None;
    }
    other_overlay_resolver(contents)
}

/// The first overlay-range nameserver in `contents` that is not ours, whether or
/// not the file itself is ours.
///
/// [`foreign_mesh_resolver`] answers "did someone else take this file", so it
/// stops at our own marker. This answers the question that outlives the
/// takeover: is another VPN's resolver *in* this file, including the merged one
/// we wrote ourselves. That is what `restore_file` needs, since by then the
/// file is ours by definition and their resolver is in it because we put it
/// there.
pub(super) fn other_overlay_resolver(contents: &str) -> Option<Ipv4Addr> {
    // `parse_resolv_nameservers` already drops our own magic IP.
    parse_resolv_nameservers(contents)
        .into_iter()
        .find(|ip| crate::membership::is_cgnat_range(*ip))
}

/// The first `nameserver` in `contents`, whatever its family.
///
/// glibc queries resolvers in the order they are listed and stops at the first
/// one that answers, and an authoritative NXDOMAIN is an answer. On a file that
/// something else merged (resolvconf), first place is therefore the only place
/// from which `.ray` queries ever reach us.
pub(super) fn first_nameserver(contents: &str) -> Option<IpAddr> {
    contents.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let value = (f.next()? == "nameserver").then(|| f.next())??;
        value.parse().ok()
    })
}

/// The search domains a resolv.conf names, from its `search` and `domain`
/// lines, minus our own.
///
/// Split on whitespace for the same reason as [`parse_resolv_nameservers`]:
/// `search\tlan` is as valid as `search lan`.
pub(super) fn parse_resolv_search(contents: &str) -> Vec<SearchDomain> {
    contents
        .lines()
        .flat_map(|l| {
            let mut f = l.split_whitespace();
            let keyword = f.next();
            matches!(keyword, Some("search" | "domain"))
                .then_some(f)
                .into_iter()
                .flatten()
        })
        .map(SearchDomain::from_host)
        // Ours are re-derived from the joined networks on every refresh;
        // keeping the ones this file already names would outlive a leave.
        .filter(|d| !d.is_ours())
        .collect()
}

/// What the resolver actually reads: glibc's `MAXDNSRCH`. Entries past it are
/// ignored in silence, which is why the merge below truncates deliberately
/// instead of rendering a list the host will quietly cut short.
pub(super) const MAX_SEARCH_DOMAINS: usize = 6;

/// The host's own search domains followed by ours, without duplicates, capped
/// at what the resolver reads.
///
/// Host first: on a box that already searched `lan`, a bare name that resolves
/// there keeps resolving there. Ours only add candidates, they never take one
/// away, and the cost of losing the race is one extra NXDOMAIN.
///
/// The cap inverts that priority for exactly one entry. `search_domains_for`
/// puts the catch-all `ray` last, so a host with its own domains and several
/// networks would overflow the list and lose precisely the entry that makes any
/// bare mesh name resolve. `ray` is kept at the cost of the last thing that
/// fits, and what got dropped is logged rather than silently cut.
pub(super) fn merge_search_domains(
    captured: &[SearchDomain],
    rayfish: &[SearchDomain],
) -> Vec<SearchDomain> {
    let mut out: Vec<SearchDomain> = Vec::with_capacity(captured.len() + rayfish.len());
    for d in captured.iter().chain(rayfish) {
        if !out.contains(d) {
            out.push(d.clone());
        }
    }
    if out.len() <= MAX_SEARCH_DOMAINS {
        return out;
    }
    let root = SearchDomain::root();
    let mut dropped = out.split_off(MAX_SEARCH_DOMAINS);
    if rayfish.contains(&root) && !out.contains(&root) {
        dropped.retain(|d| *d != root);
        dropped.push(out.pop().expect("cap is non-zero"));
        out.push(root);
    }
    tracing::warn!(
        dropped = ?dropped.iter().map(SearchDomain::as_str).collect::<Vec<_>>(),
        kept = ?out.iter().map(SearchDomain::as_str).collect::<Vec<_>>(),
        "more search domains than the resolver reads ({MAX_SEARCH_DOMAINS}); \
         bare names under the dropped ones need their full `.{DNS_DOMAIN}` name"
    );
    out
}

/// What quieting NetworkManager did to the upstreams we captured before it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NmQuietOutcome {
    /// Everything we captured still answers.
    Proceed,
    /// Some died, or all of them did while the operator's own `dns_upstreams`
    /// still give the forwarder somewhere to go. Not a black hole, so the
    /// takeover stands; the dead entries are named because they stay in the
    /// file we are about to write and cost a timeout each.
    Degraded(Vec<IpAddr>),
    /// Nothing we captured answers any more and the operator named nothing.
    /// Taking the file over now would own DNS for the host with no way to
    /// resolve anything outside `.ray`.
    Abort,
}

/// Classify the upstream set after `nm_quiet_install`, given what it was before.
///
/// Both sets are live probes taken either side of the quiet, so the difference
/// between them is attributable to the quiet and to nothing else. `apply` refuses
/// an empty `before` on its own, before it touches anything, which is why an
/// empty pair reads as [`NmQuietOutcome::Proceed`] here rather than as an abort:
/// "there was nothing to lose" is not a verdict about NetworkManager.
///
/// Split out from `apply` because the ordering it guards is not otherwise
/// observable. The operator's own `dns_upstreams` waives the abort for the same
/// reason it waives the `ensure!`: the forwarder gets somewhere to send queries
/// either way.
pub(super) fn nm_quiet_outcome(
    before: &[IpAddr],
    after: &[IpAddr],
    operator_upstreams: bool,
) -> NmQuietOutcome {
    if after.len() == before.len() {
        return NmQuietOutcome::Proceed;
    }
    if after.is_empty() && !operator_upstreams {
        return NmQuietOutcome::Abort;
    }
    NmQuietOutcome::Degraded(
        before
            .iter()
            .filter(|ip| !after.contains(ip))
            .copied()
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::super::backend::search_domains_for;
    use super::*;

    /// Domains as the host had them, i.e. read back from its own config.
    fn host(domains: &[&str]) -> Vec<SearchDomain> {
        domains.iter().map(|d| SearchDomain::from_host(d)).collect()
    }

    fn networks(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// resolved keys a link's domains by name, so sending `ray` twice (once
    /// routing-only, once as a search domain) let the second flag win and left
    /// the link with no routing-only domain. Each domain goes in once.
    #[test]
    fn resolved_link_domains_never_repeat_ray() {
        let with_short_names = resolved_link_domains(&search_domains_for(&networks(&["homelab"])));
        assert_eq!(
            with_short_names,
            vec![
                ("homelab.ray".to_string(), false),
                ("ray".to_string(), false)
            ]
        );
        // Short names off: `.ray` still has to route to us, routing-only.
        assert_eq!(resolved_link_domains(&[]), vec![("ray".to_string(), true)]);
        assert_eq!(
            resolvectl_domain_args(&search_domains_for(&networks(&["homelab"]))),
            ["homelab.ray", "ray"]
        );
        assert_eq!(resolvectl_domain_args(&[]), ["~ray"]);
    }

    /// A backup is only restored over a file that is still ours. Anything else
    /// wrote the live file after the crash, so it is newer than the backup.
    #[test]
    fn stale_backup_only_replaces_our_own_file() {
        let ours = "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 9.9.9.9\n";
        assert_eq!(stale_backup_action(Some(ours)), StaleBackup::Restore);
        assert_eq!(stale_backup_action(None), StaleBackup::Restore);
        assert_eq!(
            stale_backup_action(Some(
                "# Generated by NetworkManager\nnameserver 192.168.1.1\n"
            )),
            StaleBackup::Discard
        );
        let merged =
            "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 100.100.100.100\n";
        assert_eq!(
            stale_backup_action(Some(merged)),
            StaleBackup::StripOurs(Ipv4Addr::new(100, 100, 100, 100))
        );
    }

    #[test]
    fn resolv_conf_is_ours_detects_marker() {
        assert!(resolv_conf_is_ours(
            "# Added by rayfish - do not edit\nnameserver 200::53\n"
        ));
        assert!(!resolv_conf_is_ours(
            "# Generated by NetworkManager\nnameserver 192.168.1.1\n"
        ));
    }

    #[test]
    fn foreign_mesh_resolver_spots_another_overlays_dns() {
        // Tailscale's MagicDNS: in the CGNAT range, so it can only be an overlay.
        assert_eq!(
            foreign_mesh_resolver(
                "# resolv.conf generated by a VPN\nnameserver 100.100.100.100\nsearch ts.net\n"
            ),
            Some("100.100.100.100".parse::<Ipv4Addr>().unwrap())
        );
        // An ordinary file is free to take over.
        assert_eq!(
            foreign_mesh_resolver("# Generated by NetworkManager\nnameserver 192.168.1.1\n"),
            None
        );
        // Ours is not foreign, whether we look at the marker or the address.
        assert_eq!(
            foreign_mesh_resolver(
                "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 1.1.1.1\n"
            ),
            None
        );
        assert_eq!(
            foreign_mesh_resolver("nameserver 200::53\nnameserver 1.1.1.1\n"),
            None
        );
        // resolv.conf(5) separates the keyword from its value by any run of
        // whitespace, and generators do emit a tab. Missing the entry here
        // would mean taking the file over and starting the rewrite war.
        assert_eq!(
            foreign_mesh_resolver("nameserver\t100.100.100.100\n"),
            Some("100.100.100.100".parse::<Ipv4Addr>().unwrap())
        );
    }

    #[test]
    fn reassert_merges_with_another_overlay_and_rewrites_over_anything_else() {
        let theirs: Ipv4Addr = "100.100.100.100".parse().unwrap();
        let host: [IpAddr; 1] = ["192.168.1.1".parse().unwrap()];
        // Ours: nothing to do.
        assert_eq!(
            reassert_decision(
                "# Added by rayfish - do not edit\nnameserver 200::53\n",
                None,
                &host
            ),
            Reassert::Held
        );
        // A trample by something that will not fight back: put ours back now.
        assert_eq!(
            reassert_decision(
                "# Generated by NetworkManager\nnameserver 192.168.1.1\n",
                None,
                &host
            ),
            Reassert::Rewrite
        );
        // Another VPN took the file. Ours goes back on top of theirs, not
        // instead of it, and the caller waits out the cooldown first.
        assert_eq!(
            reassert_decision("nameserver 100.100.100.100\nsearch ts.net\n", None, &host),
            Reassert::Merge(theirs)
        );
        // Same file, but this time we are the ones already merged with them:
        // still a merge, because their write dropped our nameserver.
        assert_eq!(
            reassert_decision("nameserver 100.100.100.100\n", Some(theirs), &host),
            Reassert::Merge(theirs)
        );
        // The overlay we were merged with is gone and the host's own servers are
        // back. Rewriting ours here would re-render `nameserver 100.100.100.100`
        // from a forwarder still pointed at it, so go recapture instead.
        assert_eq!(
            reassert_decision(
                "# Generated by NetworkManager\nnameserver 192.168.1.1\n",
                Some(theirs),
                &host
            ),
            Reassert::Reclaim
        );
    }

    /// A lease from another network names other servers. Rewriting ours over
    /// it would keep forwarding to the old, unreachable ones.
    #[test]
    fn reassert_recaptures_servers_it_has_not_seen() {
        let captured: [IpAddr; 2] = ["192.168.1.1", "192.168.1.2"].map(|ip| ip.parse().unwrap());
        let decide = |file| reassert_decision(file, None, &captured);
        assert_eq!(decide("nameserver 10.0.0.1\n"), Reassert::Replaced);
        // The same set in another order is the same network.
        assert_eq!(
            decide("nameserver 192.168.1.2\nnameserver 192.168.1.1\n"),
            Reassert::Rewrite
        );
        // Nothing to learn from a file without servers.
        assert_eq!(decide("search lan\n"), Reassert::Rewrite);
        assert_eq!(decide("nameserver 200::53\n"), Reassert::Rewrite);
    }

    /// The undo for an additive write. What is left has to be *their* file: our
    /// marker, our nameserver, and our search domains gone, theirs untouched.
    #[test]
    fn stripping_our_entries_leaves_the_other_vpn_theirs() {
        let merged = "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 100.100.100.100\nsearch tailnet.ts.net homelab.ray ray\n";
        assert_eq!(
            strip_our_resolv_entries(merged),
            "nameserver 100.100.100.100\nsearch tailnet.ts.net\n"
        );
        // The v6 magic IP is ours too (an IPv6-only host, which is exactly the
        // host that has another VPN on 100.64.0.0/10).
        let merged_v6 = "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 100.100.100.100\nsearch ray\n";
        assert_eq!(
            strip_our_resolv_entries(merged_v6),
            "nameserver 100.100.100.100\n"
        );
        // Nothing of ours in it: left exactly as found, so a revert that reads a
        // file the other VPN just rewrote does not touch it.
        let theirs = "nameserver 100.100.100.100\nsearch tailnet.ts.net\n";
        assert_eq!(strip_our_resolv_entries(theirs), theirs);
    }

    /// `foreign_mesh_resolver` stops at our marker, because it answers "did
    /// someone take this file". The revert path has to see through the marker:
    /// the file is ours precisely because we merged theirs into it.
    #[test]
    fn other_overlay_resolver_sees_through_our_own_marker() {
        let merged =
            "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 100.100.100.100\n";
        assert_eq!(foreign_mesh_resolver(merged), None);
        assert_eq!(
            other_overlay_resolver(merged),
            Some("100.100.100.100".parse::<Ipv4Addr>().unwrap())
        );
        // Ours alone is not another overlay, or every revert would think it was
        // merged and leave the file behind.
        let plain = "# Added by rayfish - do not edit\nnameserver 200::53\n";
        assert_eq!(other_overlay_resolver(plain), None);
    }

    #[test]
    fn first_nameserver_is_the_one_glibc_asks() {
        // A file resolvconf merged from two stanzas: only the first is queried.
        let merged = "# Dynamic resolv.conf\nnameserver 100.100.100.100\nnameserver 200::53\nsearch ts.net ray\n";
        assert_eq!(
            first_nameserver(merged),
            Some("100.100.100.100".parse().unwrap())
        );
        assert_eq!(
            first_nameserver("search ray\nnameserver\t200::53\n"),
            Some("200::53".parse().unwrap())
        );
        assert_eq!(first_nameserver("search ray\n"), None);
    }

    #[test]
    fn search_domains_keep_the_hosts_own_first() {
        let rayfish = search_domains_for(&networks(&["homelab", "work"]));
        // The suffix is applied exactly once, by the constructor: a network
        // name goes in and a search domain comes out, and they are now
        // different types, so the output cannot be fed back through.
        assert_eq!(join_domains(&rayfish), "homelab.ray work.ray ray");
        // The host's own domains still resolve, and a domain named twice is
        // listed once (glibc caps the search list, so duplicates cost real
        // candidates).
        assert_eq!(
            join_domains(&merge_search_domains(&host(&["lan", "ray"]), &rayfish)),
            "lan ray homelab.ray work.ray"
        );
        assert_eq!(merge_search_domains(&[], &rayfish), rayfish);
        // Reading back a file we wrote must not turn our own domains into the
        // host's, or a `ray leave` would never drop them.
        assert!(SearchDomain::from_host("ray").is_ours());
        assert!(SearchDomain::from_host("homelab.ray").is_ours());
        assert!(!SearchDomain::from_host("lan").is_ours());
        assert!(!SearchDomain::from_host("notray").is_ours());
    }

    #[test]
    fn search_domains_overflow_keeps_the_catch_all() {
        // Three host domains plus four networks is eight entries, and the
        // resolver reads six. `ray` is last in our list, so a plain truncation
        // drops the one entry that makes any bare mesh name resolve.
        let captured = host(&["corp.example.com", "example.com", "lan"]);
        let rayfish = search_domains_for(&networks(&["a", "b", "c", "d"]));
        let merged = merge_search_domains(&captured, &rayfish);
        assert_eq!(merged.len(), 6);
        // The host's own domains outrank ours: they resolved here before.
        assert_eq!(
            join_domains(&merged),
            "corp.example.com example.com lan a.ray b.ray ray"
        );
        // Already inside the cap: nothing is rearranged.
        let small = merge_search_domains(&host(&["lan"]), &search_domains_for(&[]));
        assert_eq!(join_domains(&small), "lan ray");
    }

    #[test]
    fn search_domains_overflow_without_rayfish_does_not_add_ray() {
        let captured = host(&["a", "b", "c", "d", "e", "f", "g"]);
        let merged = merge_search_domains(&captured, &[]);
        assert_eq!(join_domains(&merged), "a b c d e f");
    }

    /// The re-assert loop reads the domains through a shared handle rather than
    /// the snapshot it started with, so a join or leave lands in the file the
    /// next repair writes. This is the staleness `SearchDomains` exists to fix.
    #[test]
    fn reassert_renders_the_live_search_list() {
        let handle = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(search_domains_for(&[])));
        assert!(render_direct_resolv_conf(&handle.load(), &[]).contains("search ray\n"));
        handle.store(std::sync::Arc::new(search_domains_for(&networks(&[
            "homelab",
        ]))));
        assert!(
            render_direct_resolv_conf(&handle.load(), &[]).contains("search homelab.ray ray\n")
        );
    }

    /// NetworkManager in `dns=dnsmasq` mode is the case this exists for: it puts
    /// its own loopback forwarder in `resolv.conf`, we capture it while it is
    /// alive, and then `dns=none` stops it. The pre-quiet capture is not evidence
    /// about the post-quiet host, and taking the file over on the strength of it
    /// owns DNS for the machine with nothing behind us.
    #[test]
    fn quieting_networkmanager_can_invalidate_the_capture_that_allowed_the_takeover() {
        let nm = "127.0.0.1".parse::<IpAddr>().unwrap();
        let router = "192.168.1.1".parse::<IpAddr>().unwrap();

        // The regression: NM's dnsmasq was the only thing we captured, and
        // quieting NM killed it. Refuse, rather than install the black hole.
        assert_eq!(
            nm_quiet_outcome(&[nm], &[], false),
            NmQuietOutcome::Abort,
            "the last surviving upstream died with NM's dnsmasq"
        );
        // The operator named their own servers, so there is still somewhere to
        // forward: the same waiver the `ensure!` gives. Still degraded, not
        // clean -- the dead entry is in the file we are about to write.
        assert_eq!(
            nm_quiet_outcome(&[nm], &[], true),
            NmQuietOutcome::Degraded(vec![nm])
        );
        // A real router alongside NM's forwarder: degraded, not fatal. The dead
        // entry is named so it can be seen rather than silently costing timeouts.
        assert_eq!(
            nm_quiet_outcome(&[nm, router], &[router], false),
            NmQuietOutcome::Degraded(vec![nm])
        );
        // Nothing died (NM absent, or not running a local forwarder).
        assert_eq!(
            nm_quiet_outcome(&[router], &[router], false),
            NmQuietOutcome::Proceed
        );
        assert_eq!(nm_quiet_outcome(&[], &[], true), NmQuietOutcome::Proceed);
    }

    /// A host that had no working DNS *before* the quiet is not evidence about
    /// NetworkManager, whatever it looks like afterwards.
    ///
    /// This is the shape a passing blip takes: a boot, a reassociating link, a
    /// capture minutes old. `apply` refuses it ahead of `backup_file` with an
    /// ordinary error the retry loop retries, so it must not reach the abort that
    /// latches the takeover off for the life of the daemon.
    #[test]
    fn nothing_answering_before_the_quiet_is_not_a_verdict_about_networkmanager() {
        assert_eq!(nm_quiet_outcome(&[], &[], false), NmQuietOutcome::Proceed);
        // And the abort still fires when something *was* answering and stopped,
        // which is the case it exists for.
        let nm = "127.0.0.1".parse::<IpAddr>().unwrap();
        assert_eq!(nm_quiet_outcome(&[nm], &[], false), NmQuietOutcome::Abort);
    }

    /// `Degraded` is not just a warning: the surviving set is what gets rendered
    /// into the file and seeded into the forwarder, and a dead entry in either
    /// costs a full lookup timeout on every off-mesh name.
    #[test]
    fn a_degraded_verdict_names_exactly_the_servers_that_died() {
        let nm = "127.0.0.1".parse::<IpAddr>().unwrap();
        let router = "192.168.1.1".parse::<IpAddr>().unwrap();
        let public = "9.9.9.9".parse::<IpAddr>().unwrap();
        // What survives is `after`, so the caller can store it directly; what is
        // reported is the complement, so the operator can see what it cost.
        assert_eq!(
            nm_quiet_outcome(&[nm, router, public], &[router, public], false),
            NmQuietOutcome::Degraded(vec![nm])
        );
        assert_eq!(
            nm_quiet_outcome(&[nm, router, public], &[public], false),
            NmQuietOutcome::Degraded(vec![nm, router])
        );
    }

    /// The scenario above is only reachable because a loopback nameserver is
    /// captured like any other. If this ever starts filtering them, the guard
    /// above becomes dead code rather than wrong.
    #[test]
    fn a_loopback_nameserver_is_captured_like_any_other() {
        let c = "# Generated by NetworkManager\nnameserver 127.0.0.1\n";
        assert_eq!(
            parse_resolv_nameservers(c),
            vec!["127.0.0.1".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn parse_resolv_nameservers_extracts_ipv4_excluding_magic() {
        // Both magic addresses are dropped by name, so each has to be present
        // or its filter could be deleted with every test still passing.
        let c = "# Generated by NetworkManager\nsearch home\nnameserver 192.168.1.1\n\
                 nameserver 100.100.100.53\nnameserver 8.8.8.8\nnameserver 200::53\n";
        assert_eq!(
            parse_resolv_nameservers(c),
            vec![
                "192.168.1.1".parse::<Ipv4Addr>().unwrap(),
                "8.8.8.8".parse::<Ipv4Addr>().unwrap()
            ]
        );
    }

    #[test]
    fn render_direct_resolv_conf_points_at_magic_ip() {
        let out = render_direct_resolv_conf(&search_domains_for(&networks(&["homelab"])), &[]);
        assert!(out.starts_with("# Added by rayfish"));
        assert!(out.contains("nameserver 200::53"));
        assert!(out.contains("search homelab.ray ray"));
    }

    /// An IPv6-only host must be pointed at the v6 resolver: the v4 one sits in
    /// `100.64.0.0/10`, which on such a host belongs to another VPN that drops
    /// our reply on the way back in.
    #[test]
    fn render_direct_resolv_conf_can_point_at_the_v6_magic_ip() {
        let out =
            render_direct_resolv_conf(&search_domains_for(&[]), &["1.1.1.1".parse().unwrap()]);
        assert!(out.contains("nameserver 200::53"));
        assert!(!out.contains("100.100.100.53"));
        // The upstream fallback is still IPv4: it is a real resolver reached
        // over the underlay, not something the mesh carries.
        assert!(out.contains("nameserver 1.1.1.1"));
    }

    /// Whichever address we installed, a revert has to take it back out. A
    /// upgrade leaves the IPv4 one sitting in a file we are the ones to clean up.
    #[test]
    fn strip_removes_either_magic_address() {
        let v6 = "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 9.9.9.9\n";
        assert_eq!(strip_our_resolv_entries(v6), "nameserver 9.9.9.9\n");
        // The v4 half is the whole reason `MAGIC_DNS_V4` still exists as a
        // constant, so it has to be the address an older build actually wrote.
        let v4 =
            "# Added by rayfish - do not edit\nnameserver 100.100.100.53\nnameserver 9.9.9.9\n";
        assert_eq!(strip_our_resolv_entries(v4), "nameserver 9.9.9.9\n");
        // And both at once: a file written across the upgrade names each.
        let both = "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 100.100.100.53\nnameserver 9.9.9.9\n";
        assert_eq!(strip_our_resolv_entries(both), "nameserver 9.9.9.9\n");
    }

    #[test]
    fn backup_less_revert_keeps_the_other_nameservers() {
        // Verbatim from a host running direct mode. A revert with no backup used
        // to delete this file outright, leaving the machine with no resolver at
        // all; it must come back as the upstream it had before we prepended ours.
        let ours =
            "# Added by rayfish - do not edit\nnameserver 200::53\nnameserver 108.61.10.10\n";
        assert_eq!(strip_our_resolv_entries(ours), "nameserver 108.61.10.10\n");
    }

    #[test]
    fn backup_less_revert_preserves_search_domains_and_options() {
        let ours = "# Added by rayfish - do not edit\nsearch home lan\nnameserver 200::53\nnameserver 1.1.1.1\noptions ndots:2\n";
        let out = strip_our_resolv_entries(ours);
        assert!(out.contains("search home lan"));
        assert!(out.contains("nameserver 1.1.1.1"));
        assert!(out.contains("options ndots:2"));
        assert!(!out.contains("100.100.100.53"));
    }

    #[test]
    fn backup_less_revert_can_empty_the_server_list_without_losing_the_file() {
        // Our resolver was the only entry. The result is a file with no servers,
        // which lets NetworkManager/resolvconf regenerate one. Still not a delete.
        let ours = "# Added by rayfish - do not edit\nnameserver 200::53\n";
        assert_eq!(strip_our_resolv_entries(ours), "\n");
    }

    #[test]
    fn render_direct_resolv_conf_no_search_line_when_empty() {
        let out = render_direct_resolv_conf(&[], &[]);
        assert!(out.contains("nameserver 200::53"));
        assert!(!out.contains("search "));
    }

    #[test]
    fn render_direct_resolv_conf_lists_fallback_after_magic_ip() {
        let out = render_direct_resolv_conf(&[], &["192.168.1.1".parse().unwrap()]);
        // Order is load-bearing: the resolver library tries entries top-down, so
        // ours must come first or `.ray` names go to the upstream and NXDOMAIN.
        let magic = out.find("nameserver 200::53").unwrap();
        let fallback = out.find("nameserver 192.168.1.1").unwrap();
        assert!(magic < fallback, "magic IP must be listed first:\n{out}");
    }

    /// Every captured server is written, not just the first: on a host where we
    /// decline names outside `.ray`, these lines *are* the resolution path for
    /// everything else, so dropping one drops what the stub tries next.
    #[test]
    fn render_direct_resolv_conf_carries_every_server_up_to_maxns() {
        let servers: Vec<IpAddr> = ["100.100.100.100", "192.168.1.1", "9.9.9.9"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let out = render_direct_resolv_conf(&[], &servers);
        assert!(out.contains("nameserver 100.100.100.100\n"));
        assert!(out.contains("nameserver 192.168.1.1\n"));
        // Ours plus two is glibc's MAXNS; a fourth line is read by nobody, and
        // writing it would only misrepresent what the host will actually try.
        assert!(!out.contains("9.9.9.9"));
        assert_eq!(out.matches("nameserver ").count(), MAX_NAMESERVERS);
    }

    #[test]
    fn parse_resolv_nameservers_accepts_tabs_and_runs_of_spaces() {
        // A generator that emits a tab, or aligns its columns, must not read as
        // "this host has no DNS servers" — that silently empties the upstream
        // set and takes the box's resolution down with it.
        let c = "nameserver\t192.168.1.1\nnameserver   8.8.8.8\n";
        assert_eq!(
            parse_resolv_nameservers(c),
            vec![
                "192.168.1.1".parse::<Ipv4Addr>().unwrap(),
                "8.8.8.8".parse::<Ipv4Addr>().unwrap()
            ]
        );
    }

    #[test]
    fn parse_resolv_search_accepts_any_whitespace_and_drops_ours() {
        let c = "search\tlan corp.example\ndomain   home\nsearch homelab.ray ray\n# search nope\nsearchx bad\n";
        assert_eq!(
            join_domains(&parse_resolv_search(c)),
            "lan corp.example home"
        );
    }

    /// IPv6 servers are upstreams too: dropping them left an IPv6-only host
    /// with nothing to forward to and a rendered file without its servers.
    #[test]
    fn ipv6_nameservers_are_captured_and_rendered() {
        let c = "nameserver 192.168.1.1\nnameserver 2001:db8::53\nnameserver 200::53\n\
                 nameserver fe80::1%eth0\n";
        assert_eq!(
            parse_resolv_nameserver_ips(c),
            ["192.168.1.1", "2001:db8::53"].map(|ip| ip.parse::<IpAddr>().unwrap())
        );
        let out = render_direct_resolv_conf(&[], &["2001:db8::53".parse().unwrap()]);
        assert!(out.contains("nameserver 200::53\nnameserver 2001:db8::53\n"));
    }

    #[test]
    fn parse_resolv_nameservers_ignores_non_nameserver_lines() {
        // `nameserver` must be the whole keyword: a prefix match would let
        // `nameservers-are-fun 1.2.3.4` or a comment through.
        let c = "# nameserver 9.9.9.9\noptions ndots:2\nsearch example.com\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_resolv_nameservers(c),
            vec!["1.1.1.1".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn nm_dns_none_dropin_carries_marker_and_setting() {
        let out = nm_dns_none_dropin();
        // Marker so revert only removes a file we own (nm_quiet_remove guard).
        assert!(resolv_conf_is_ours(&out));
        assert!(out.contains("[main]"));
        assert!(out.contains("dns=none"));
    }
}
