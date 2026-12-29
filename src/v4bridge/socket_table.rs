//! Only a listener bound to every IPv4 address, and to no IPv6 one, is offered
//! for bridging.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use crate::forward::SSH_LISTEN_PORT;

/// Ports at or above this are not bridged. A program that takes a fresh high
/// port on every run would otherwise have the bridge bind and unbind it on
/// every rescan, for a socket nobody is going to dial by number.
const EPHEMERAL_FLOOR: u16 = 32768;

/// The ports to bridge: an IPv4 wildcard listener, no IPv6 listener already
/// covering the mesh address, and not one of the ports this daemon owns.
/// `None` means the host's listeners could not be read at all.
///
/// `ours` are the ports this bridge already holds on the mesh address. They
/// have to be named, because a bridged port *is* an IPv6 listener on the mesh
/// address from the next scan's point of view: without this the bridge reads
/// its own socket as the service having grown IPv6 support, unbinds, finds the
/// port bare again and rebinds, leaving every bridged port answering half the
/// time.
pub(super) fn bridgeable_ports(
    mesh: Ipv6Addr,
    ours: &BTreeSet<u16>,
    ssh_port: u16,
) -> Option<BTreeSet<u16>> {
    let mut ports = wildcard_v4_only_ports(mesh, ours)?;
    ports.retain(|p| is_bridgeable_port_for(*p, ssh_port));
    Some(ports)
}

/// The bridge skips the configured mesh SSH port and its internal listener port.
fn is_bridgeable_port_for(port: u16, ssh_port: u16) -> bool {
    port != SSH_LISTEN_PORT && port != ssh_port && port < EPHEMERAL_FLOOR
}

#[cfg(target_os = "linux")]
fn wildcard_v4_only_ports(mesh: Ipv6Addr, ours: &BTreeSet<u16>) -> Option<BTreeSet<u16>> {
    let v4 = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let v6 = std::fs::read_to_string("/proc/net/tcp6").ok()?;
    Some(parse_proc_net(&v4, &v6, mesh, ours))
}

#[cfg(target_os = "macos")]
fn wildcard_v4_only_ports(mesh: Ipv6Addr, ours: &BTreeSet<u16>) -> Option<BTreeSet<u16>> {
    let out = crate::child::stdout_of("netstat", &["-an", "-p", "tcp"])?;
    Some(parse_netstat(&out, mesh, ours))
}

/// Every other host, Android included: its `/proc/net/tcp` shows only the
/// caller's own sockets, so there is nothing to enumerate.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn wildcard_v4_only_ports(_mesh: Ipv6Addr, _ours: &BTreeSet<u16>) -> Option<BTreeSet<u16>> {
    None
}

/// Ports with a `0.0.0.0` TCP listener in `/proc/net/tcp` and no listener in
/// `/proc/net/tcp6` that already covers the mesh address.
///
/// A `::ffff:0.0.0.0` row in `tcp6` is a v4-mapped bind, which accepts IPv4
/// only, so it does not disqualify a port: it is another way to spell the
/// listener we are here to bridge. That is why the address is decoded rather
/// than string-matched.
///
/// A mesh-address row for a port in `ours` is this bridge's own listener and is
/// not coverage; see [`bridgeable_ports`].
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net(v4: &str, v6: &str, mesh: Ipv6Addr, ours: &BTreeSet<u16>) -> BTreeSet<u16> {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for local in listening_locals(v4) {
        let Some((addr, port)) = local.split_once(':') else {
            continue;
        };
        // Wildcard only: a listener on a specific IPv4 address is not one the
        // host offers everywhere, and a loopback one is deliberately local.
        if addr.len() != 8 || u32::from_str_radix(addr, 16) != Ok(0) {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port, 16) {
            ports.insert(port);
        }
    }
    for local in listening_locals(v6) {
        let Some((addr, port)) = local.split_once(':') else {
            continue;
        };
        let Some(addr) = parse_proc_v6_addr(addr) else {
            continue;
        };
        if addr != Ipv6Addr::UNSPECIFIED && addr != mesh {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port, 16)
            && !(addr == mesh && ours.contains(&port))
        {
            ports.remove(&port);
        }
    }
    ports
}

/// The `local_address` column of every row in `TCP_LISTEN` (`0A`). The columns
/// are `sl local_address rem_address st ...` after one header line.
#[cfg(any(target_os = "linux", test))]
fn listening_locals(table: &str) -> impl Iterator<Item = &str> {
    table.lines().skip(1).filter_map(|line| {
        let mut fields = line.split_whitespace();
        let local = fields.nth(1)?;
        let state = fields.nth(1)?;
        (state == "0A").then_some(local)
    })
}

/// Decode the 32 hex characters `/proc/net/tcp6` prints for an address. The
/// kernel prints the four `s6_addr32` words with `%08X`, so on a little-endian
/// host each word comes back byte-swapped and `to_le_bytes` puts it back.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_v6_addr(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
        *chunk = word.to_le_bytes();
    }
    Some(Ipv6Addr::from(bytes))
}

/// Ports with a `tcp4` wildcard listener in `netstat -an -p tcp` output and no
/// `tcp6`/`tcp46` listener already covering the mesh address. macOS names the
/// family in the first column, which is the whole signal: `tcp46` is a
/// dual-stack socket and `tcp4` is the IPv4-only one this bridges.
#[cfg(any(target_os = "macos", test))]
fn parse_netstat(out: &str, mesh: Ipv6Addr, ours: &BTreeSet<u16>) -> BTreeSet<u16> {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    let mut covered: BTreeSet<u16> = BTreeSet::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[fields.len() - 1] != "LISTEN" {
            continue;
        }
        // `<host>.<port>`, where the host is `*` for a wildcard bind and an
        // address (with a `%scope` suffix on a link-local one) otherwise.
        let Some((host, port)) = fields[3].rsplit_once('.') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        match fields[0] {
            "tcp4" if host == "*" => {
                ports.insert(port);
            }
            "tcp6" | "tcp46" => {
                let on_mesh = host
                    .split('%')
                    .next()
                    .and_then(|h| h.parse::<Ipv6Addr>().ok())
                    .is_some_and(|a| a == mesh);
                // A mesh-address listener on a port we hold is our own; see
                // `bridgeable_ports`.
                if on_mesh && ours.contains(&port) {
                    continue;
                }
                if host == "*" || on_mesh {
                    covered.insert(port);
                }
            }
            _ => {}
        }
    }
    ports.retain(|p| !covered.contains(p));
    ports
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4bridge::testing::MESH;
    use std::net::Ipv6Addr;

    /// The bridge holds no port yet, the state every scan but the first sees.
    fn nothing() -> BTreeSet<u16> {
        BTreeSet::new()
    }

    /// The 32 hex characters `/proc/net/tcp6` prints for `addr`.
    fn proc_v6(addr: Ipv6Addr) -> String {
        let octets = addr.octets();
        let mut s = String::new();
        for word in octets.as_chunks::<4>().0 {
            s.push_str(&format!("{:08X}", u32::from_le_bytes(*word)));
        }
        s
    }

    /// A `/proc/net/tcp` table with the header the kernel prints. `rows` are
    /// `local_address` / `state` pairs, the only two columns that matter.
    fn proc_table(rows: &[(&str, &str)]) -> String {
        let mut out = String::from(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
        for (i, (local, state)) in rows.iter().enumerate() {
            out.push_str(&format!(
                "{i:4}: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1000 1 0000000000000000 100 0 0 10 0\n"
            ));
        }
        out
    }

    #[test]
    fn a_wildcard_ipv4_listener_is_bridged() {
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[]);
        assert_eq!(
            parse_proc_net(&v4, &v6, MESH, &nothing()),
            BTreeSet::from([4000]),
            "0.0.0.0:4000 is exactly the case this exists for"
        );
    }

    #[test]
    fn a_loopback_listener_is_left_alone() {
        // 127.0.0.1 is `0100007F` little-endian. Bound to loopback on purpose,
        // so the mesh must not be able to reach it.
        let v4 = proc_table(&[("0100007F:0FA0", "0A")]);
        assert!(parse_proc_net(&v4, &proc_table(&[]), MESH, &nothing()).is_empty());
    }

    #[test]
    fn a_listener_on_one_ipv4_address_is_left_alone() {
        // 192.168.1.5, a bind the host does not offer everywhere.
        let v4 = proc_table(&[("0501A8C0:0FA0", "0A")]);
        assert!(parse_proc_net(&v4, &proc_table(&[]), MESH, &nothing()).is_empty());
    }

    #[test]
    fn a_socket_that_is_not_listening_is_not_a_listener() {
        // `01` is TCP_ESTABLISHED: an outbound connection from an ephemeral
        // port, which has no service behind it.
        let v4 = proc_table(&[("00000000:0FA0", "01")]);
        assert!(parse_proc_net(&v4, &proc_table(&[]), MESH, &nothing()).is_empty());
    }

    #[test]
    fn a_dual_stack_listener_needs_no_bridge() {
        // `::` in tcp6 alongside the tcp4 row a dual-stack socket also shows.
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[("00000000000000000000000000000000:0FA0", "0A")]);
        assert!(
            parse_proc_net(&v4, &v6, MESH, &nothing()).is_empty(),
            "the port already answers over IPv6"
        );
    }

    #[test]
    fn a_listener_on_the_mesh_address_needs_no_bridge() {
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[(format!("{}:0FA0", proc_v6(MESH)).as_str(), "0A")]);
        assert!(parse_proc_net(&v4, &v6, MESH, &nothing()).is_empty());
    }

    #[test]
    fn the_bridges_own_listener_is_not_read_as_coverage() {
        // Live bug: a bridged port is itself an IPv6 listener on the mesh
        // address, so the next scan read it as the service having grown IPv6
        // support and unbound it, and the one after that rebound it. Every
        // bridged port answered for 15 seconds out of every 30.
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[(format!("{}:0FA0", proc_v6(MESH)).as_str(), "0A")]);
        assert_eq!(
            parse_proc_net(&v4, &v6, MESH, &BTreeSet::from([4000])),
            BTreeSet::from([4000]),
            "the port we already hold stays bridged"
        );
    }

    #[test]
    fn a_wildcard_listener_still_ends_the_bridge_on_a_port_we_hold() {
        // The other direction: a service that grows a `::` listener while we
        // are in front of it must take its port back, or the bridge stands
        // between it and the address it wanted.
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[("00000000000000000000000000000000:0FA0", "0A")]);
        assert!(
            parse_proc_net(&v4, &v6, MESH, &BTreeSet::from([4000])).is_empty(),
            "a `::` listener is never ours"
        );
    }

    #[test]
    fn a_v4_mapped_listener_is_still_ipv4_only() {
        // `::ffff:0.0.0.0` accepts IPv4 alone, so it is another spelling of the
        // listener this bridges, not a reason to skip the port.
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[("0000000000000000FFFF000000000000:0FA0", "0A")]);
        assert_eq!(
            parse_proc_net(&v4, &v6, MESH, &nothing()),
            BTreeSet::from([4000])
        );
    }

    #[test]
    fn a_listener_on_ipv6_loopback_does_not_cover_the_mesh_address() {
        let v4 = proc_table(&[("00000000:0FA0", "0A")]);
        let v6 = proc_table(&[("00000000000000000000000001000000:0FA0", "0A")]);
        assert_eq!(
            parse_proc_net(&v4, &v6, MESH, &nothing()),
            BTreeSet::from([4000]),
            "::1 answers nothing a peer can dial"
        );
    }

    #[test]
    fn the_ports_the_daemon_owns_are_never_bridged() {
        assert!(!is_bridgeable_port_for(22, 22));
        assert!(is_bridgeable_port_for(22, 2222));
        assert!(!is_bridgeable_port_for(2222, 2222));
        assert!(!is_bridgeable_port_for(SSH_LISTEN_PORT, 2222));
        assert!(!is_bridgeable_port_for(EPHEMERAL_FLOOR, 2222));
        assert!(!is_bridgeable_port_for(50000, 2222));
        assert!(is_bridgeable_port_for(4000, 2222));
        assert!(is_bridgeable_port_for(80, 2222));
    }

    #[test]
    fn netstat_tells_ipv4_only_from_dual_stack() {
        let out = "\
    Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.4000                 *.*                    LISTEN
tcp46      0      0  *.8080                 *.*                    LISTEN
tcp4       0      0  *.8080                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.5000         *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp4       0      0  192.168.1.5.49152      203.0.113.9.443        ESTABLISHED
";
        assert_eq!(
            parse_netstat(out, MESH, &nothing()),
            BTreeSet::from([4000]),
            "8080 is dual-stack, 5000 is loopback, 631 is v6-only, the last row is not a listener"
        );
    }

    #[test]
    fn netstat_reads_a_listener_on_the_mesh_address_as_covering_the_port() {
        let out = format!(
            "\
    Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.4000                 *.*                    LISTEN
tcp6       0      0  {MESH}.4000            *.*                    LISTEN
"
        );
        assert!(parse_netstat(&out, MESH, &nothing()).is_empty());
        assert_eq!(
            parse_netstat(&out, MESH, &BTreeSet::from([4000])),
            BTreeSet::from([4000]),
            "on a port we hold, that mesh-address row is our own listener"
        );
    }
}
