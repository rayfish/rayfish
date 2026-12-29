//! The control plane resolves through servers that still answer while Rayfish
//! owns the system DNS.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Result;
use iroh::dns::DnsResolver;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use iroh::dns::NameserverConfig;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::dns;
use super::encrypted_first;
use super::underlay::is_foreign_overlay_ip;
use crate::config::ServerOverride;

/// Public resolvers appended to the endpoint's nameserver list so the daemon can
/// still find the relay and the pkarr server when the host's own DNS is down.
///
/// This is not a second resolver for the user's traffic: the endpoint's resolver
/// is only ever asked for iroh's public infrastructure names, so nothing about
/// the mesh or the names on it goes here. An operator who names their own
/// upstreams with `replace` gets exactly those instead (see
/// [`control_plane_nameservers`]).
pub(crate) const PUBLIC_FALLBACK_DNS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
];

/// At most this many nameservers are handed to the endpoint, so a host with a
/// long resolv.conf doesn't turn every lookup into a fan-out. Keep at least one
/// server from each family when both are available.
const MAX_CONTROL_PLANE_NAMESERVERS: usize = 4;

/// The nameservers the daemon uses for its *own* lookups: the operator's
/// configured upstreams, then the host's, then a public fallback.
///
/// The fallback is the point. Without it the daemon inherits whatever the host's
/// resolv.conf claims, and a machine whose only nameserver stopped answering
/// takes rayfish down with it: no relay, no pkarr, `ray join` reporting a DNS
/// failure the user cannot act on (#111). `replace` suppresses it, because an
/// operator who said "only these servers" means it.
///
/// `system` has already had overlay addresses filtered out
/// ([`dns::config::system_nameservers`](crate::dns::config::system_nameservers)),
/// which is what keeps our own magic IP out of this list: pointing the daemon at
/// its own Magic DNS makes the control plane depend on the data plane it is
/// there to bring up. `None` means the platform keeps its resolvers somewhere we
/// cannot read (Android, Windows), which is a different thing from a host that
/// has none: with nothing configured either, the answer is an empty list and the
/// platform's own reader stays behind encrypted DNS. Naming a plain public
/// server there would step over Android's Private DNS with cleartext.
pub(super) fn control_plane_nameservers(
    o: &ServerOverride,
    system: Option<Vec<IpAddr>>,
) -> Vec<IpAddr> {
    if system.is_none() && o.servers.is_empty() {
        return Vec::new();
    }
    let mut out = crate::config::resolve_upstreams(o, system.unwrap_or_default());
    if !o.replace {
        out.extend(PUBLIC_FALLBACK_DNS);
    }
    let mut seen = HashSet::new();
    out.retain(|ip| {
        !crate::membership::is_overlay_ip(*ip)
            && !matches!(ip, IpAddr::V4(v4) if crate::membership::is_cgnat_range(*v4))
            && !is_foreign_overlay_ip(*ip)
            && seen.insert(*ip)
    });
    let other_family = out.first().and_then(|first| {
        out.iter()
            .copied()
            .find(|ip| ip.is_ipv4() != first.is_ipv4())
    });
    out.truncate(MAX_CONTROL_PLANE_NAMESERVERS);
    if let Some(ip) = other_family
        && out.iter().all(|kept| kept.is_ipv4() != ip.is_ipv4())
    {
        out.truncate(MAX_CONTROL_PLANE_NAMESERVERS - 1);
        out.push(ip);
    }
    out
}

/// The resolver for the endpoint's own names (the relay, the pkarr server).
///
/// Encrypted public DNS comes first and `nameservers` only when it fails; see
/// [`encrypted_first`] for why plain DNS cannot go first or race it. Names
/// under `local_names`, the configured relay and discovery hosts, ask
/// `nameservers` first. With `replace`, the operator's servers are the only
/// ones asked.
///
/// On Linux and macOS both tiers send from sockets kept off the exit tunnel,
/// and name explicit servers instead of iroh's default, which reads resolv.conf
/// at bind and keeps it for the endpoint's life: a resolv.conf that already
/// points at our magic IP (a restart before the revert, a crash) would make
/// the control plane wait on the data plane it exists to bring up. Elsewhere an
/// empty list leaves the platform's own resolver behind encrypted DNS (Android
/// reads it over JNI).
pub(super) fn control_plane_resolver(
    nameservers: &[IpAddr],
    dns_replace: bool,
    local_names: Vec<String>,
) -> Result<DnsResolver> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if dns_replace {
            return dns::plain(nameservers);
        }
        let fallback = if nameservers.is_empty() {
            DnsResolver::new()
        } else {
            dns::plain(nameservers)?
        };
        Ok(encrypted_first::resolver(
            dns::encrypted()?,
            fallback,
            local_names,
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let plain = DnsResolver::builder()
            .add_nameserver_configs(nameservers.iter().copied().map(NameserverConfig::udp));
        if dns_replace {
            // Honour an explicit replacement even when every entry was an
            // overlay address. DNS failure must not select a public resolver.
            return Ok(plain.disable_fallback().build());
        }
        let fallback = if nameservers.is_empty() {
            DnsResolver::new()
        } else {
            plain.build()
        };
        // HTTPS before TLS: the resolver starts the first few servers in this
        // order, and a network that drops port 853 must not hold every slot.
        let encrypted = PUBLIC_ENCRYPTED_DNS
            .into_iter()
            .map(NameserverConfig::https)
            .chain(PUBLIC_ENCRYPTED_DNS.into_iter().map(NameserverConfig::tls));
        let encrypted = DnsResolver::builder()
            .add_nameserver_configs(encrypted)
            .disable_fallback()
            .build();
        Ok(encrypted_first::resolver(encrypted, fallback, local_names))
    }
}

/// The DNS names of the relay and discovery servers the operator configured.
/// The `rayfish` presets are public names, so they stay encrypted-first.
pub(super) fn configured_hosts(relay: &ServerOverride, discovery: &ServerOverride) -> Vec<String> {
    relay
        .servers
        .iter()
        .chain(&discovery.servers)
        .filter(|entry| entry.as_str() != "rayfish")
        .filter_map(|entry| match url::Url::parse(entry).ok()?.host()? {
            url::Host::Domain(name) => Some(name.to_owned()),
            url::Host::Ipv4(_) | url::Host::Ipv6(_) => None,
        })
        .collect()
}

/// Public resolvers for encrypted DNS where hickory's server groups are not
/// used. Their certificates name these addresses.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const PUBLIC_ENCRYPTED_DNS: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// The one property that must hold whatever the host's file says: the
    /// daemon never asks our own resolver for the names it needs to reach the
    /// network. Anything else and a restart that finds our own resolv.conf still
    /// in place waits on the data plane it is trying to bring up.
    #[test]
    fn configured_hosts_are_custom_domain_names() {
        let relay = ServerOverride {
            servers: vec![
                "rayfish".into(),
                "https://relay.home.example".into(),
                "http://192.0.2.7:3340".into(),
            ],
            replace: false,
        };
        let discovery = ServerOverride {
            servers: vec![
                "http://[2001:db8::1]:8080".into(),
                "https://dns.home.example/pkarr".into(),
            ],
            replace: true,
        };
        assert_eq!(
            configured_hosts(&relay, &discovery),
            ["relay.home.example", "dns.home.example"]
        );
    }

    #[test]
    fn control_plane_never_points_at_an_overlay_resolver() {
        let overlays: Vec<IpAddr> = [
            "100.100.100.53",
            "100.100.100.100",
            "200::53",
            "200::1",
            "fd7a:115c:a1e0::53",
        ]
        .map(|ip| ip.parse().unwrap())
        .to_vec();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(overlays.clone()));
        assert_eq!(got, PUBLIC_FALLBACK_DNS);
        let configured = ServerOverride {
            servers: overlays.iter().map(ToString::to_string).collect(),
            replace: true,
        };
        assert!(control_plane_nameservers(&configured, None).is_empty());
    }

    #[test]
    fn control_plane_falls_back_to_public_when_the_host_has_no_resolver() {
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![]));
        assert_eq!(got, PUBLIC_FALLBACK_DNS.to_vec());
    }

    /// A platform whose resolvers we cannot read is not a host without any: it
    /// keeps iroh's own reader, which on Android goes through JNI and honours
    /// the device's Private DNS. Naming a public server there would downgrade
    /// those lookups to cleartext.
    #[test]
    fn control_plane_defers_where_the_host_config_is_unreadable() {
        assert!(control_plane_nameservers(&ServerOverride::default(), None).is_empty());

        // Unless the operator named servers, which is an explicit instruction
        // and applies on every platform.
        let custom: IpAddr = "9.9.9.9".parse().unwrap();
        let o = ServerOverride {
            servers: vec![custom.to_string()],
            replace: false,
        };
        assert_eq!(control_plane_nameservers(&o, None)[0], custom);
    }

    #[test]
    fn control_plane_prefers_the_host_then_the_fallback() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![lan]));
        assert_eq!(got[0], lan, "the host's own resolver is asked first");
        assert_eq!(got[1..], PUBLIC_FALLBACK_DNS[..3]);
    }

    #[test]
    fn control_plane_honors_the_operator() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        let custom: IpAddr = "9.9.9.9".parse().unwrap();

        // Augment: the operator's server first, then the host's, then public.
        let aug = ServerOverride {
            servers: vec![custom.to_string()],
            replace: false,
        };
        let got = control_plane_nameservers(&aug, Some(vec![lan]));
        assert_eq!(
            got,
            vec![custom, lan, PUBLIC_FALLBACK_DNS[0], PUBLIC_FALLBACK_DNS[1]]
        );

        // Replace means only these: no host resolver, and no public fallback
        // added behind the operator's back.
        let rep = ServerOverride {
            servers: vec![custom.to_string()],
            replace: true,
        };
        assert_eq!(
            control_plane_nameservers(&rep, Some(vec![lan])),
            vec![custom]
        );
    }

    #[test]
    fn control_plane_dedupes_and_caps() {
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        // A host that already lists a public resolver must not get it twice.
        let got = control_plane_nameservers(
            &ServerOverride::default(),
            Some(vec![lan, PUBLIC_FALLBACK_DNS[0], lan]),
        );
        assert_eq!(
            got,
            vec![
                lan,
                PUBLIC_FALLBACK_DNS[0],
                PUBLIC_FALLBACK_DNS[1],
                PUBLIC_FALLBACK_DNS[2]
            ]
        );

        // A long resolv.conf is truncated rather than fanned out over.
        let many: Vec<IpAddr> = (1..=8)
            .map(|i| Ipv4Addr::new(192, 0, 2, i).into())
            .collect();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(many.clone()));
        assert_eq!(got.len(), MAX_CONTROL_PLANE_NAMESERVERS);
        assert_eq!(&got[..3], &many[..3]);
        assert!(got[3].is_ipv6());
        let configured = ServerOverride {
            servers: many.iter().map(ToString::to_string).collect(),
            replace: true,
        };
        assert_eq!(
            control_plane_nameservers(&configured, None),
            many[..MAX_CONTROL_PLANE_NAMESERVERS]
        );
    }

    #[test]
    fn control_plane_keeps_configured_ipv6_resolvers() {
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        for replace in [false, true] {
            let configured = ServerOverride {
                servers: vec![v6.to_string()],
                replace,
            };
            let got = control_plane_nameservers(&configured, Some(vec![]));
            assert_eq!(got.first(), Some(&v6));
            if replace {
                assert_eq!(got, vec![v6]);
            }
        }
    }

    #[test]
    fn control_plane_has_ipv6_fallback_with_ipv4_system_resolvers() {
        for count in [0, 2, 8] {
            let system = (1..=count)
                .map(|i| Ipv4Addr::new(192, 0, 2, i).into())
                .collect();
            let got = control_plane_nameservers(&ServerOverride::default(), Some(system));
            assert!(got.iter().any(IpAddr::is_ipv6));
            assert!(got.len() <= MAX_CONTROL_PLANE_NAMESERVERS);
        }
    }

    #[test]
    fn control_plane_keeps_system_ipv6_resolvers_and_both_families_when_capped() {
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        let got = control_plane_nameservers(&ServerOverride::default(), Some(vec![v6]));
        assert_eq!(got[0], v6);

        let mut system: Vec<IpAddr> = (1..=8)
            .map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i).into())
            .collect();
        let v4: IpAddr = "192.0.2.53".parse().unwrap();
        system.push(v4);
        let got = control_plane_nameservers(&ServerOverride::default(), Some(system.clone()));
        assert_eq!(&got[..3], &system[..3]);
        assert_eq!(got[3], v4);
    }
}
