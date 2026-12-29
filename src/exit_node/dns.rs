//! A DNS server that the exit tunnel cannot reach is never used, unless the
//! operator's replacement list has no other server.
//!
//! DNS upstream selection for an active exit tunnel.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::policy::is_transitable;
use crate::dns::resolver::is_own_resolver;
use crate::membership::{ExitFamilies, is_overlay_ip};
use crate::transport::PUBLIC_FALLBACK_DNS;

/// The IPv6 resolvers used when an IPv6-only tunnel has no configured IPv6
/// resolver of its own.
pub(super) const PUBLIC_FALLBACK_DNS_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
];

/// Use reachable public resolvers by default. Captured LAN resolvers must not
/// send exit traffic outside the tunnel. Explicit replacement remains authoritative:
/// when none of its servers is reachable, lookups fail rather than go elsewhere.
pub fn tunnel_upstreams(
    carries: ExitFamilies,
    configured: &crate::config::ServerOverride,
) -> Vec<SocketAddr> {
    // Our own resolver address is no upstream: the resolver drops it, and a
    // replacement made only of it would leave no override, so lookups would go
    // to the captured system resolvers around the exit.
    let configured_servers: Vec<IpAddr> = configured
        .servers
        .iter()
        .filter_map(|s| s.parse().ok())
        .filter(|ip| !is_own_resolver(*ip))
        .collect();
    // The gateway refuses private destinations, so a LAN resolver would only
    // time out ahead of the ones that work. Mesh resolvers do not use the exit.
    let mut servers: Vec<IpAddr> = configured_servers
        .iter()
        .copied()
        .filter(|ip| is_overlay_ip(*ip) || is_transitable(*ip))
        .filter(|ip| carries.carries(*ip))
        .collect();
    if configured.replace && !configured_servers.is_empty() {
        if servers.is_empty() {
            servers = configured_servers;
        }
    } else if carries.carries_v4() {
        servers.extend(PUBLIC_FALLBACK_DNS.into_iter().filter(|ip| ip.is_ipv4()));
    } else {
        servers.extend(PUBLIC_FALLBACK_DNS_V6.into_iter().map(IpAddr::V6));
    }
    servers
        .into_iter()
        .map(|ip| SocketAddr::from((ip, 53)))
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::exit_node::dns::{PUBLIC_FALLBACK_DNS_V6, tunnel_upstreams};
    use crate::exit_node::testing::strs;
    use crate::membership::ExitFamilies;
    #[cfg(target_os = "freebsd")]
    use anyhow::Context as _;
    use std::net::{IpAddr, SocketAddr};

    /// Our own resolver address is no upstream at all. Kept as the replacement,
    /// the resolver filters it out, the override comes up empty, and lookups go
    /// to the captured system resolvers around the exit.
    #[test]
    fn own_resolver_in_dns_upstreams_does_not_empty_the_tunnel_override() {
        use crate::config::ServerOverride;
        use ExitFamilies::{Dual, V4, V6};

        let own = ServerOverride {
            servers: strs(&["200::53"]),
            replace: true,
        };
        for carries in [V4, V6, Dual] {
            let got = tunnel_upstreams(carries, &own);
            assert!(!got.is_empty(), "{carries:?}: an empty override");
            assert!(
                got.iter()
                    .all(|a| a.ip() != IpAddr::V6(crate::dns::MAGIC_DNS_V6)),
                "{carries:?}: {got:?}"
            );
            assert!(
                got.iter().all(|a| carries.carries(a.ip())),
                "{carries:?}: {got:?}"
            );
        }
    }

    /// Every exit tunnel gets its own DNS upstreams, limited to the families it
    /// carries. The captured ones are never used under a tunnel: they can be
    /// LAN resolvers, or IPv6 servers a tunnel carrying only IPv4 cannot reach.
    #[test]
    fn every_exit_tunnel_overrides_dns_upstreams() {
        use crate::config::ServerOverride;
        use ExitFamilies::{Dual, V4, V6};

        // Both families, or IPv4 alone: the public IPv4 fallback.
        assert!(
            tunnel_upstreams(Dual, &ServerOverride::default())
                .iter()
                .all(SocketAddr::is_ipv4)
        );
        assert!(
            tunnel_upstreams(V4, &ServerOverride::default())
                .iter()
                .all(SocketAddr::is_ipv4)
        );

        // Nothing configured: the public fallback pair, on port 53.
        let got = tunnel_upstreams(V6, &ServerOverride::default());
        assert_eq!(
            got,
            PUBLIC_FALLBACK_DNS_V6
                .map(|ip| SocketAddr::from((ip, 53)))
                .to_vec()
        );

        // The operator's own IPv6 entries come first; their IPv4 ones are not
        // reachable through this tunnel and are left to `resolve_upstreams`.
        let augment = ServerOverride {
            servers: strs(&["2001:4860:4860::8844", "192.168.1.1"]),
            replace: false,
        };
        let got = tunnel_upstreams(V6, &augment);
        assert_eq!(got[0], "[2001:4860:4860::8844]:53".parse().unwrap());
        assert_eq!(got.len(), 1 + PUBLIC_FALLBACK_DNS_V6.len());

        // `replace` suppresses the fallback, exactly as it does for IPv4.
        let replace = ServerOverride {
            servers: strs(&["2001:4860:4860::8844"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &replace),
            vec!["[2001:4860:4860::8844]:53".parse::<SocketAddr>().unwrap()]
        );

        // Preserve explicit resolvers even when their family cannot be carried.
        // Those lookups fail closed instead of leaking to another resolver.
        let v4_only = ServerOverride {
            servers: strs(&["192.168.1.1"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &v4_only),
            vec!["192.168.1.1:53".parse::<SocketAddr>().unwrap()],
            "an explicit --replace list is not silently swapped for public resolvers"
        );

        // A LAN resolver cannot be reached through the exit. It is skipped
        // rather than tried, and timed out, before every public lookup.
        let lan = ServerOverride {
            servers: strs(&["192.168.1.1", "9.9.9.9"]),
            replace: false,
        };
        let got = tunnel_upstreams(V4, &lan);
        assert_eq!(got[0], "9.9.9.9:53".parse().unwrap());
        assert!(!got.contains(&"192.168.1.1:53".parse().unwrap()));
        let lan_replace = ServerOverride {
            replace: true,
            ..lan
        };
        assert_eq!(
            tunnel_upstreams(V4, &lan_replace),
            vec!["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );

        // Mixed: the IPv6 half is enough to keep everything inside the tunnel, so
        // the IPv4 entries are not needed and not used.
        let mixed = ServerOverride {
            servers: strs(&["192.168.1.1", "2001:4860:4860::8844"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &mixed),
            vec!["[2001:4860:4860::8844]:53".parse::<SocketAddr>().unwrap()]
        );

        // `replace` with nothing parseable in it: the fallback is all that is
        // left, and an empty override would forward nowhere at all.
        let junk = ServerOverride {
            servers: strs(&["not-an-address"]),
            replace: true,
        };
        assert_eq!(
            tunnel_upstreams(V6, &junk).len(),
            PUBLIC_FALLBACK_DNS_V6.len()
        );
    }
}
