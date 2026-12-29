//! A search domain built from a network name gets its `.ray` suffix exactly
//! once, because only the `SearchDomain` constructors can make one.
//!
//! What every OS DNS backend is written against: the resolver address, the
//! search domains, and the [`DnsConfigurator`] trait.

use std::net::IpAddr;
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::sync::Arc;

use anyhow::Result;
#[cfg(target_os = "linux")]
use arc_swap::ArcSwap;
use async_trait::async_trait;
use smol_str::SmolStr;

use crate::DNS_DOMAIN;

/// The address to hand the OS as the `.ray` nameserver. Always the v6 one: the
/// overlay carries no IPv4, and `100.64.0.0/10` belongs to whatever other VPN
/// shares the host, which would drop our reply before it reached the stub.
pub fn resolver_addr() -> IpAddr {
    IpAddr::V6(crate::dns::MAGIC_DNS_V6)
}

/// A DNS search domain: a suffix the resolver appends to a bare name before
/// giving up on it. `homelab.ray`, `ray`, or one the host already had.
///
/// Its own type because the strings either side of [`search_domains_for`] are
/// otherwise indistinguishable: a *network name* goes in and a *search domain*
/// comes out, both `String`, and nothing stopped the output being fed back in
/// to produce `homelab.ray.ray`. The constructors are the only way to build
/// one, so the `.{DNS_DOMAIN}` suffix is applied exactly once, in one place.
///
/// `SmolStr` for the same reason network names use it in `peers`: a search
/// domain is short enough to live inline, and the whole list is cloned on every
/// join and leave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchDomain(SmolStr);

impl SearchDomain {
    /// `<network>.ray`: what makes a bare `box` resolve inside one network.
    pub(super) fn for_network(network: &str) -> Self {
        Self(SmolStr::new(format!("{network}.{DNS_DOMAIN}")))
    }

    /// `ray`: the catch-all every node carries, so `box.homelab` resolves too.
    pub(super) fn root() -> Self {
        Self(SmolStr::new_static(DNS_DOMAIN))
    }

    /// One the host already had, read back from its own resolver configuration.
    /// Unvalidated on purpose: it is the host's, and we only carry it along.
    ///
    /// Only the backends that read a file back capture these, and only Linux
    /// has one.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn from_host(domain: &str) -> Self {
        Self(SmolStr::new(domain))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Ours to manage rather than the host's.
    ///
    /// It matters when reading back a file we wrote: a daemon restarted while
    /// our own resolv.conf is in place captures its `search` line as "the
    /// host's", and without this the networks that line named would stay in the
    /// list forever, surviving the `ray leave` that should have dropped them.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn is_ours(&self) -> bool {
        self.0 == DNS_DOMAIN || self.0.ends_with(&format!(".{DNS_DOMAIN}"))
    }

    /// The bare network name this was built from, for a `<network>.ray`.
    ///
    /// `None` for the `ray` root and for anything captured from the host, which
    /// name no network of ours. Windows wants both forms and is handed only
    /// this list, so the split happens here rather than by re-splitting strings
    /// at the call site, which is the confusion the type exists to prevent.
    #[cfg(any(windows, test))]
    pub(super) fn network_name(&self) -> Option<&str> {
        self.0
            .strip_suffix(&format!(".{DNS_DOMAIN}"))
            .filter(|name| !name.is_empty() && !name.contains('.'))
    }
}

impl std::fmt::Display for SearchDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The search domains that make bare hostnames resolve: `<network>.ray` for
/// each joined network, then `ray`, so a bare `<host>` is tried as
/// `<host>.<network>.ray` and `<host>.ray`. `.ray` itself is the only domain
/// routed to us. Bare network names are deliberately never registered: a
/// network called `dev` would otherwise capture every `*.dev` lookup.
///
/// Where these end up is the active backend's business ([`DnsConfigurator::set_search_domains`]).
pub fn search_domains_for(network_names: &[String]) -> Vec<SearchDomain> {
    let mut search: Vec<SearchDomain> = network_names
        .iter()
        .map(|n| SearchDomain::for_network(n))
        .collect();
    search.push(SearchDomain::root());
    search
}

/// Render a list the way `resolv.conf` and `resolvconf` want it: space-separated.
#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
pub(super) fn join_domains(domains: &[SearchDomain]) -> String {
    domains
        .iter()
        .map(SearchDomain::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The search domains a file-owning backend currently renders, shared between
/// the configurator and its re-assert task. Swapped whole on every join/leave,
/// so the watcher reads the current list without being restarted.
#[cfg(target_os = "linux")]
pub type SearchDomains = Arc<ArcSwap<Vec<SearchDomain>>>;

#[async_trait]
pub trait DnsConfigurator: Send + Sync {
    async fn apply(&self) -> Result<()>;
    async fn revert(&self) -> Result<()>;
    fn name(&self) -> &'static str;
    /// Return the upstream DNS servers, of either family, captured from the
    /// system before rayfish overwrote resolv.conf. Seeds the resolver's
    /// forwarder. A backend that owns resolv.conf also lists them after ours,
    /// so the host still resolves names if our resolver stops answering, and
    /// so the stub has somewhere to go when we decline; the re-assert loop
    /// rewrites the same list.
    /// Default: empty (split-DNS configurators don't capture).
    fn captured_upstreams(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    /// Install the OS search domains for the currently joined networks.
    ///
    /// A split-DNS backend hands them to the manager that already holds `.ray`,
    /// out of band from any file. A backend that owns a file of its own writes the
    /// domains into it, because nothing else would: on a host that fell past
    /// resolved there is no manager to hand them to, and without them a bare `box`
    /// does not resolve.
    /// Default: nothing is installed. Every OS backend overrides it.
    async fn set_search_domains(&self, _domains: &[SearchDomain], _tun_name: &str) -> Result<()> {
        Ok(())
    }
    /// The live search-domain list this configurator renders into
    /// `/etc/resolv.conf` (direct mode only), shared with the re-assert loop so
    /// a trample-repair writes the current domains rather than the ones that
    /// were current when the watcher started.
    /// Default: none (no other backend writes the file, and it is what tells
    /// the caller which backend to start that watcher for).
    #[cfg(target_os = "linux")]
    fn search_handle(&self) -> Option<SearchDomains> {
        None
    }
    /// The other mesh's resolver, when this backend is sharing
    /// `/etc/resolv.conf` with one.
    ///
    /// Its presence is what lets the in-daemon resolver decline names outside
    /// `.ray` instead of forwarding them: the file lists it after ours, so the
    /// stub asks it directly the moment we refuse.
    /// Default: none (no other backend shares a file with anybody).
    fn shared_resolver(&self) -> Option<Ipv4Addr> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows is handed only the search domains and has to recover the bare
    /// network names from them, for the NRPT namespaces. The two lists must not
    /// be interchangeable: a bare `homelab` in the machine-wide
    /// `SuffixSearchList` would be appended to every unqualified lookup on the
    /// host, and it survived `ray down` and uninstall once because it was never
    /// recorded as one of ours.
    #[test]
    fn only_a_network_dot_ray_yields_a_network_name() {
        fn names(domains: &[SearchDomain]) -> Vec<String> {
            domains
                .iter()
                .filter_map(SearchDomain::network_name)
                .map(str::to_owned)
                .collect()
        }

        assert_eq!(
            names(&search_domains_for(&["homelab".to_owned()])),
            ["homelab"]
        );
        // The `ray` root is in every list and names no network.
        assert!(names(&search_domains_for(&[])).is_empty());
        // Nothing the host already had is ours to turn into a namespace, even
        // when it happens to end in our domain.
        assert!(names(&["corp", "other.example.com"].map(SearchDomain::from_host)).is_empty());
        // A deeper name under `.ray` is not a network either.
        assert!(names(&[SearchDomain::from_host("box.homelab.ray")]).is_empty());
    }
}
