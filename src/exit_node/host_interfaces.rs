//! A host link counts as an uplink only when it holds a default route and is
//! not a tunnel.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
use std::collections::HashSet;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
use std::net::{IpAddr, Ipv4Addr};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use super::pf::*;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
use super::server::Prefix;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use crate::child::stdout_of;

/// Every address configured on this host's interfaces and every prefix it is
/// attached to, asked of the OS (`ip -o addr` and the on-link routes on Linux,
/// `ifconfig -a` on the BSDs). `None` when a command fails, so that a refresh
/// keeps what it knew.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(super) fn host_interfaces() -> Option<HostInterfaces> {
    #[cfg(target_os = "linux")]
    {
        let mut host = parse_host_interfaces(&stdout_of("ip", &["-o", "addr", "show"])?);
        let routes = stdout_of("ip", &["-6", "route", "show", "table", "main"])?;
        add_on_link_routes(&mut host, &routes);
        Some(host)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(parse_host_interfaces(&stdout_of("ifconfig", &["-a"])?))
    }
}

/// Add the prefixes that `ip -6 route show` lists as directly reachable: a
/// prefix, a device and no gateway. A host with a DHCPv6 address holds a /128,
/// and only the route names its LAN.
#[cfg(any(target_os = "linux", test))]
fn add_on_link_routes(interfaces: &mut HostInterfaces, routes: &str) {
    for line in routes.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if !toks.contains(&"dev") || toks.contains(&"via") {
            continue;
        }
        let Some((addr, len)) = toks.first().and_then(|tok| tok.split_once('/')) else {
            continue;
        };
        if let (Ok(addr), Ok(len)) = (addr.parse(), len.parse()) {
            add_on_link(interfaces, addr, len);
        }
    }
}

/// Keep an IPv6 `addr/len` if it is global unicast, wide enough to be a network
/// rather than a host, and narrow enough not to swallow the internet. Any IPv4
/// one but `/0` is kept. See [`parse_host_interfaces`].
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
fn add_on_link(interfaces: &mut HostInterfaces, addr: IpAddr, len: u8) {
    let keep = match addr {
        IpAddr::V4(_) => (1..=32).contains(&len),
        IpAddr::V6(v6) => (32..128).contains(&len) && (v6.segments()[0] & 0xe000) == 0x2000,
    };
    let prefix = Prefix { addr, len };
    if keep && !interfaces.on_link.contains(&prefix) {
        interfaces.on_link.push(prefix);
    }
}

/// One read of the host's interface list: what the gateway must refuse as a
/// transit destination, in both of the forms it takes.
#[derive(Default)]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
pub struct HostInterfaces {
    pub addrs: HashSet<IpAddr>,
    pub on_link: Vec<Prefix>,
}

/// Read interface addresses and directly-attached prefixes from Linux's
/// `ip -o addr` or BSD's `ifconfig -a` output in one pass.
///
/// For IPv6, only global unicast (`2000::/3`) is kept, and only `32 <= len < 128`.
/// Everything narrower than /128 is already covered by `self_addrs`, and
/// everything the other bounds exclude is either refused by [`is_transitable`]
/// anyway (link-local, ULA, loopback, the overlay) or is not a prefix a host is
/// plausibly attached to. The lower bound matters most: a misparse that yielded
/// a short prefix would refuse transit to most of the internet and break the
/// exit node outright, so the failure mode of this parser is bounded on the side
/// that keeps traffic flowing.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
pub(crate) fn parse_host_interfaces(out: &str) -> HostInterfaces {
    let toks: Vec<&str> = out.split_whitespace().collect();
    let mut interfaces = HostInterfaces::default();
    for (i, tok) in toks.iter().enumerate() {
        if *tok != "inet" && *tok != "inet6" {
            continue;
        }
        let Some(raw) = toks.get(i + 1) else { break };

        let addr = raw.split(['/', '%']).next().unwrap_or(raw);
        let Ok(addr) = addr.parse::<IpAddr>() else {
            continue;
        };
        interfaces.addrs.insert(addr);
        let len = match raw.split_once('/') {
            Some((_, len)) => len.parse().ok(),
            None => match toks.get(i + 2..i + 4) {
                Some(["prefixlen", len]) => len.parse().ok(),
                Some(["netmask", mask]) => netmask_len(mask),
                _ => None,
            },
        };
        if let Some(len) = len {
            add_on_link(&mut interfaces, addr, len);
        }
    }
    interfaces
}

/// The prefix length of an IPv4 netmask, as `0xffffff00` or `255.255.255.0`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
fn netmask_len(mask: &str) -> Option<u8> {
    let bits = match mask.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => u32::from(mask.parse::<Ipv4Addr>().ok()?),
    };
    let ones = bits.leading_ones();
    (ones + bits.trailing_zeros() == 32).then(|| u8::try_from(ones).ok())?
}

/// Inspect the physical default, excluding our own full-tunnel routes.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) fn has_v6_uplink() -> bool {
    default_interface("-inet6").is_some()
}

/// Whether `name` is a tunnel interface rather than a physical uplink: `utun*` on
/// macOS, `tun*` on FreeBSD.
#[cfg(any(target_os = "macos", target_os = "freebsd", test))]
pub(super) fn is_tunnel_iface(name: &str) -> bool {
    name.starts_with("utun") || name.starts_with("tun")
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) fn has_v4_uplink() -> bool {
    default_interface("-inet").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_node::server::ExitServer;
    use std::net::IpAddr;

    /// A gateway's own IPv6 LAN is a *global* prefix, which is exactly why
    /// `is_transitable` cannot catch it: the v4 arm has `is_private()` and the v6
    /// arm has nothing equivalent. Both platforms' spellings are parsed here
    /// because neither command runs in CI.
    #[test]
    fn on_link_prefixes_are_read_from_either_platforms_interface_listing() {
        // Linux: `ip -o addr show`
        let linux = "2: eth0    inet6 2001:db8:1:2::5/64 scope global \\       valid_lft forever\n\
                     1: lo      inet6 ::1/128 scope host \\       valid_lft forever\n\
                     2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever\n\
                     3: tun0    inet6 200::5/7 scope global \\       valid_lft forever\n";
        assert_eq!(
            parse_host_interfaces(linux).on_link,
            vec![Prefix {
                addr: "2001:db8:1:2::5".parse().unwrap(),
                len: 64
            }],
            "only the global LAN prefix: loopback, link-local and the overlay are \
             refused by is_transitable already, and /128 is a self address"
        );

        // BSD: `ifconfig -a`
        let bsd = "en0: flags=8863 mtu 1500\n\
                   \tinet6 fe80::aede:48ff:fe00:1122%en0 prefixlen 64 scopeid 0x4\n\
                   \tinet6 2001:db8:99::7 prefixlen 64 autoconf secured\n\
                   lo0: flags=8049 mtu 16384\n\
                   \tinet6 ::1 prefixlen 128\n";
        assert_eq!(
            parse_host_interfaces(bsd).on_link,
            vec![Prefix {
                addr: "2001:db8:99::7".parse().unwrap(),
                len: 64
            }]
        );
    }

    /// IPv4 networks come with a prefix length on Linux and a netmask on BSD.
    #[test]
    fn on_link_ipv4_networks_are_read_from_a_length_or_a_netmask() {
        let on_link = |out: &str| parse_host_interfaces(out).on_link;
        let lan = vec![Prefix {
            addr: "203.0.113.5".parse().unwrap(),
            len: 24,
        }];
        assert_eq!(on_link("2: eth0    inet 203.0.113.5/24 brd x"), lan);
        assert_eq!(
            on_link("inet 203.0.113.5 netmask 0xffffff00 broadcast"),
            lan
        );
        assert_eq!(on_link("inet 203.0.113.5 netmask 255.255.255.0"), lan);
        for bad in ["/0", "/33", " netmask 0x0", " netmask 255.0.255.0", ""] {
            assert!(on_link(&format!("inet 203.0.113.5{bad} x")).is_empty());
        }

        let server = ExitServer::new();
        server.set_on_link(lan);
        assert!(server.is_on_link("203.0.113.200".parse().unwrap()));
        assert!(!server.is_on_link("203.0.114.1".parse().unwrap()));
    }

    /// DHCPv6 gives a /128 address, and the LAN prefix is only a route.
    #[test]
    fn on_link_routes_cover_a_prefix_that_no_address_names() {
        let mut host =
            parse_host_interfaces("2: eth0    inet6 2001:db8:1:2::5/128 scope global dynamic");
        add_on_link_routes(
            &mut host,
            "2001:db8:1:2::/64 dev eth0 proto ra metric 100 pref medium\n\
             2001:db8:9::/64 via fe80::1 dev eth0 proto ra\n\
             unreachable 2001:db8:8::/48 dev lo proto static\n\
             2000::/3 dev wg0 scope link\n\
             2001:db8:7::1 dev eth0\n\
             default via fe80::1 dev eth0\n\
             \tnexthop via fe80::2 dev eth1 weight 1\n\
             garbage\n",
        );
        assert_eq!(
            host.on_link,
            vec![Prefix {
                addr: "2001:db8:1:2::".parse().unwrap(),
                len: 64
            }]
        );
    }

    /// The bound that matters: a misparse yielding a short prefix would refuse
    /// transit to most of the internet, which breaks the exit node outright. The
    /// parser fails toward keeping traffic flowing.
    #[test]
    fn an_implausibly_short_prefix_is_not_treated_as_on_link() {
        let absurd = "eth0 inet6 2000::1/3 scope global\n\
                      eth0 inet6 2001:db8::1/31 scope global\n";
        assert!(parse_host_interfaces(absurd).on_link.is_empty());
        // /32 is the documented lower bound and is kept.
        assert_eq!(
            parse_host_interfaces("eth0 inet6 2001:db8::1/32 x")
                .on_link
                .len(),
            1
        );
    }

    /// Containment, including the boundary a `/64` draws.
    #[test]
    fn an_on_link_prefix_contains_its_neighbours_and_nothing_else() {
        let server = ExitServer::new();
        server.set_on_link(
            parse_host_interfaces("eth0 inet6 2001:db8:1:2::5/64 scope global").on_link,
        );
        // The gateway's neighbours: reachable from the gateway, not "the internet".
        for neighbour in ["2001:db8:1:2::1", "2001:db8:1:2::dead:beef"] {
            assert!(
                server.is_on_link(neighbour.parse::<IpAddr>().unwrap()),
                "{neighbour} shares the gateway's /64"
            );
        }
        // One bit outside the /64, and ordinary internet destinations.
        for outside in [
            "2001:db8:1:3::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(
                !server.is_on_link(outside.parse::<IpAddr>().unwrap()),
                "{outside} is not on the gateway's link and must still transit"
            );
        }
        // IPv4 is never asked: `is_transitable` already refuses every private range.
        assert!(!server.is_on_link("192.168.1.1".parse().unwrap()));
        // A gateway that read nothing refuses nothing extra.
        assert!(!ExitServer::new().is_on_link("2001:db8:1:2::1".parse().unwrap()));
    }

    /// Both `has_v6_uplink` and the socket pin ask "is this a real uplink", and
    /// neither runs on Linux, so the shared predicate is pinned here. A gateway
    /// that answers `utun` to `route -n get -inet6 default` is reading its own
    /// client tunnel's `::/1` back, not an uplink it could masquerade onto.
    #[test]
    fn a_tunnel_interface_is_not_an_uplink() {
        for tun in ["utun0", "utun9", "tun0", "tun42"] {
            assert!(is_tunnel_iface(tun), "{tun} is a tunnel");
        }
        for phys in ["en0", "eth0", "bridge100", "wlan0", "lo0"] {
            assert!(!is_tunnel_iface(phys), "{phys} is a real interface");
        }
    }

    #[test]
    fn host_address_parser_reads_ip_and_ifconfig_output() {
        // `ip -o addr show` (Linux)
        let linux = "\
    1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 51.15.20.7/24 brd 51.15.20.255 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:bc8:710:d1::1/64 scope global \\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::1c:2ff:fe33:4455/64 scope link \\       valid_lft forever preferred_lft forever";
        let addrs = parse_host_interfaces(linux).addrs;
        assert!(addrs.contains(&"51.15.20.7".parse().unwrap()));
        assert!(addrs.contains(&"2001:bc8:710:d1::1".parse().unwrap()));
        assert!(addrs.contains(&"127.0.0.1".parse().unwrap()));

        // `ifconfig -a` (macOS/FreeBSD), including a zone-suffixed link-local.
        let mac = "\
    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 fe80::8aa:bbcc:ddee:ff00%en0 prefixlen 64 secured scopeid 0xb
\tinet6 2a01:cb00:11:2200:1:2:3:4 prefixlen 64 autoconf secured";
        let addrs = parse_host_interfaces(mac).addrs;
        assert!(addrs.contains(&"192.168.1.5".parse().unwrap()));
        assert!(addrs.contains(&"2a01:cb00:11:2200:1:2:3:4".parse().unwrap()));
        assert!(addrs.contains(&"fe80::8aa:bbcc:ddee:ff00".parse().unwrap()));
    }
}
