//! Every route added here points at our own interface.

#[cfg(target_os = "linux")]
use std::future::Future;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
#[cfg(not(target_os = "android"))]
use std::net::Ipv6Addr;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use anyhow::Context;
#[cfg(not(target_os = "android"))]
use anyhow::Result;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use tokio::process::Command;

#[cfg(target_os = "linux")]
use super::interface::tun_link_mtu;
#[cfg(target_os = "windows")]
use super::windows;

/// The overlay range, `200::/7`, as the route the TUN carries.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(super) const OVERLAY: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0);

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(super) const OVERLAY_LEN: u8 = 7;

/// The interface index of `tun_name`.
#[cfg(target_os = "linux")]
pub(super) async fn tun_link_index(handle: &rtnetlink::Handle, tun_name: &str) -> Result<u32> {
    use futures::TryStreamExt;

    Ok(handle
        .link()
        .get()
        .match_name(tun_name.to_owned())
        .execute()
        .try_next()
        .await
        .context("query TUN link")?
        .with_context(|| format!("TUN link {tun_name} not found"))?
        .header
        .index)
}

/// Run `f` with a netlink handle and the interface index of `tun_name`.
///
/// Every netlink call below needs the same preamble (open a socket, spawn the
/// connection driver, resolve the link index) and must abort that driver task on
/// every path out, success or error. Doing it here keeps each caller down to the
/// one call it actually makes.
#[cfg(target_os = "linux")]
pub(super) async fn with_tun_link<T, F, Fut>(tun_name: &str, f: F) -> Result<T>
where
    F: FnOnce(rtnetlink::Handle, u32) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let (connection, handle, _) = rtnetlink::new_connection().context("open netlink socket")?;
    let conn = tokio::spawn(connection);

    let result = async {
        let index = tun_link_index(&handle, tun_name).await?;
        f(handle.clone(), index).await
    }
    .await;

    conn.abort();
    result
}

/// Assign our IPv6 `/128` at creation and again on activation in case Linux
/// flushed it on link-down. [`route_peer_range`] installs the peer route.
///
/// Without CONFIG_IPV6_MULTIPLE_TABLES, the automatic prefix route and the
/// local host route share a table and the same /128. Replacing the address
/// can then delete the local route, losing all replies including Magic DNS.
#[cfg(target_os = "linux")]
pub async fn ensure_ipv6_addr(tun_name: &str, v6: Ipv6Addr) -> Result<()> {
    use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags};

    with_tun_link(tun_name, async |handle, index| {
        let mut request = handle.address().add(index, IpAddr::V6(v6), 128);
        request
            .message_mut()
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Noprefixroute));
        request
            .replace()
            .execute()
            .await
            .context("add TUN IPv6 address via netlink")
    })
    .await
}

/// Routes the peer range into the TUN. Must be called *after* the interface is
/// up (see [`set_link_up`]): the kernel does not reliably install an IPv6
/// connected route while the link is down, and peer traffic would otherwise leak
/// out the host's default IPv6 route. `200::/7` is the whole range, magic DNS
/// (`dns::MAGIC_DNS_V6`) included, so nothing else needs a host route.
/// Idempotent, safe to call on every `up` cycle.
///
/// The route carries `RTAX_MTU` taken from the TUN's live MTU, so TCP over the
/// overlay is sized for the device rather than for whatever the kernel would
/// otherwise assume. `RTAX_ADVMSS` is left unset: the kernel derives it from
/// the route MTU, which it also lowers if the device MTU drops later, where a
/// fixed value would keep advertising the old size. A TUN has no ICMP layer: a packet
/// too large for it is dropped without an ICMPv6 Packet Too Big, so a mismatch
/// shows up as a connection that carries headers and then stalls.
#[cfg(target_os = "linux")]
pub async fn route_peer_range(tun_name: &str) -> Result<()> {
    let policy = crate::config::load_for_read()?.tcp_congestion;
    with_tun_link(tun_name, async |handle, index| {
        let mtu = tun_link_mtu(&handle, index).await;
        let algorithm = match policy {
            crate::config::TcpCongestion::System => None,
            crate::config::TcpCongestion::Bbr => Some("bbr"),
        };
        install_peer_route(&handle, index, mtu, algorithm).await
    })
    .await
}

#[cfg(target_os = "linux")]
async fn install_peer_route(
    handle: &rtnetlink::Handle,
    index: u32,
    mtu: u16,
    algorithm: Option<&str>,
) -> Result<()> {
    use rtnetlink::RouteMessageBuilder;
    use rtnetlink::packet_core::DefaultNla;
    use rtnetlink::packet_route::route::{RouteAttribute, RouteMetric};

    let make_route = |algorithm: Option<&str>| {
        let mut route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(OVERLAY, OVERLAY_LEN)
            .output_interface(index)
            .build();
        let mut metrics = vec![RouteMetric::Mtu(u32::from(mtu))];
        if let Some(algorithm) = algorithm {
            // RTAX_CC_ALGO is a NUL-terminated name. The typed CcAlgo variant
            // currently models it as u32, so preserve its actual wire encoding.
            const RTAX_CC_ALGO: u16 = 16;
            let mut name = algorithm.as_bytes().to_vec();
            name.push(0);
            metrics.push(RouteMetric::Other(DefaultNla::new(RTAX_CC_ALGO, name)));
        }
        route.attributes.push(RouteAttribute::Metrics(metrics));
        route
    };
    if let Some(algorithm) = algorithm {
        match handle
            .route()
            .add(make_route(Some(algorithm)))
            .replace()
            .execute()
            .await
        {
            Ok(()) => return Ok(()),
            Err(error) => {
                tracing::warn!(%error, %algorithm, "mesh TCP congestion policy unavailable; using system policy")
            }
        }
    }
    handle
        .route()
        .add(make_route(None))
        .replace()
        .execute()
        .await
        .context("add 200::/7 route via netlink")
}

#[cfg(target_os = "illumos")]
pub async fn route_peer_range(tun_name: &str) -> Result<()> {
    // Same range as the Linux version: 200::/7 covers all mesh addresses.
    const PREFIX: &str = "200::/7";

    // The gateway is the interface's own IPv6 address (point-to-point).
    let ifc = tokio::process::Command::new("/sbin/ifconfig")
        .args([tun_name, "inet6"])
        .output()
        .await?;
    let text = String::from_utf8_lossy(&ifc.stdout);
    let gw = text
        .split_whitespace()
        .skip_while(|w| *w != "inet6")
        .nth(1)
        .map(|a| a.split('/').next().unwrap_or(a).to_owned())
        .ok_or_else(|| anyhow::anyhow!("no inet6 address on {tun_name}"))?;

    // Idempotent: drop any stale route first, ignore the result.
    let _ = tokio::process::Command::new("/sbin/route")
        .args(["delete", "-inet6", PREFIX, &gw])
        .output()
        .await;

    let out = tokio::process::Command::new("/sbin/route")
        .args(["add", "-inet6", PREFIX, &gw, "-interface"])
        .output()
        .await?;
    if out.status.success() {
        Ok(())
    } else {
        anyhow::bail!(
            "route add {PREFIX} via {tun_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub async fn route_peer_range(tun_name: &str) -> Result<()> {
    // utun is point-to-point, so the address prefix alone does not reliably
    // create the range route; macOS also drops it across an `up`/`down` cycle,
    // so it is re-added on every activate. `route add` fails if the route
    // already exists (e.g. an earlier `up`), so delete any stale entry first and
    // ignore its result. `200::/7` covers `dns::MAGIC_DNS_V6` too.
    const NET: &str = "200::/7";
    let route = |op: &str| {
        Command::new("route")
            .args(["-n", op, "-inet6", "-net", NET, "-interface", tun_name])
            .status()
    };
    let _ = route("delete").await;
    let status = route("add").await.context("run route add -inet6 200::/7")?;
    anyhow::ensure!(
        status.success(),
        "route add -inet6 200::/7 failed with {status}"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
pub async fn route_peer_range(tun_name: &str) -> Result<()> {
    windows::ensure_route(tun_name, OVERLAY, OVERLAY_LEN).await
}

/// The full-tunnel default as two half-space routes per family: `0.0.0.0/1` +
/// `128.0.0.0/1` and `::/1` + `8000::/1`. Each is more specific than a real
/// default route, so together they capture everything by longest-prefix match
/// without touching (or having to restore) the system default. The wg-quick
/// approach; Linux does not use it (its full tunnel is a policy-routing table,
/// see `exit_node::install_client_routing`).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const SPLIT_DEFAULT: [(&str, &str); 4] = [
    ("-inet", "0.0.0.0/1"),
    ("-inet", "128.0.0.0/1"),
    ("-inet6", "::/1"),
    ("-inet6", "8000::/1"),
];

/// Capture both families, including any family the selected exit cannot carry.
/// The caller installs loop prevention and direct-egress protection first.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub async fn route_default_via_tun(tun_name: &str) -> Result<()> {
    crate::exit_node::add_client_ipv4(tun_name)?;
    for (family, net) in SPLIT_DEFAULT {
        let _ = Command::new("route")
            .args(split_args("delete", family, net, tun_name))
            .status()
            .await;
        let add = split_args("add", family, net, tun_name);
        let status = Command::new("route")
            .args(add)
            .status()
            .await
            .with_context(|| format!("run route {}", add.join(" ")))?;
        anyhow::ensure!(
            status.success(),
            "route {} failed with {status}",
            add.join(" ")
        );
    }
    Ok(())
}

/// The `route` arguments for one [`SPLIT_DEFAULT`] entry.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn split_args<'a>(verb: &'a str, family: &'a str, net: &'a str, tun: &'a str) -> [&'a str; 7] {
    ["-n", verb, family, "-net", net, "-interface", tun]
}

/// Removes the full-tunnel half-space routes. Best-effort and idempotent: routes
/// that are already gone (never installed, or dropped with the utun) are fine.
///
/// Always both families, whatever mode installed them, so a daemon restarted into
/// the other one still clears what the last left behind.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub async fn unroute_default_via_tun(tun_name: &str) {
    crate::exit_node::remove_client_ipv4(tun_name);
    for (family, net) in SPLIT_DEFAULT {
        let _ = Command::new("route")
            .args(split_args("delete", family, net, tun_name))
            .status()
            .await;
    }
}

/// Install host routes for our *own* dual-stack addresses via the loopback
/// interface so traffic to ourselves (e.g. `ping laptop.field.ray` resolving to
/// our own IP) is short-circuited locally instead of being sent out the TUN,
/// where the forwarding loop would drop it as "no peer for dst".
///
/// On a normal broadcast interface macOS auto-installs a `<own-ip> -> lo0` route
/// for exactly this. A point-to-point `utun` does not get one (the local address
/// only exists as the source end of the `addr --> gateway` pair), so we add it
/// explicitly, mirroring what Tailscale does. Delete-then-add keeps it
/// idempotent across `up`/`down` cycles. Must run after the address is assigned.
///
/// On Linux this is a no-op: assigning an address makes the kernel add a
/// `local` route in the `local` table that already delivers self-traffic via
/// loopback, so pinging your own TUN address works out of the box.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub async fn route_self_loopback(v6: Ipv6Addr) -> Result<()> {
    let addr = v6.to_string();
    let route = |op: &str| {
        Command::new("route")
            .args(["-n", op, "-inet6", "-host", &addr, "-interface", "lo0"])
            .status()
    };
    let _ = route("delete").await;
    let status = route("add")
        .await
        .context("run route add (loopback self-route)")?;
    anyhow::ensure!(
        status.success(),
        "route add -inet6 -host {addr} via lo0 failed with {status}"
    );
    Ok(())
}

#[cfg(all(
    not(target_os = "macos"),
    not(target_os = "android"),
    not(target_os = "freebsd")
))]
pub async fn route_self_loopback(_v6: Ipv6Addr) -> Result<()> {
    // Linux installs the loopback `local` route automatically on address
    // assignment; self-traffic already works without an explicit route.
    Ok(())
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root, /dev/net/tun, iproute2, and an isolated network namespace"]
    async fn tcp_route_policy_restores_system_and_falls_back_without_losing_mtu() {
        use tun_rs::DeviceBuilder;

        let before = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control").unwrap();
        let dev = DeviceBuilder::new()
            .name("policy-test")
            .mtu(1280)
            .offload(false)
            .build_async()
            .unwrap();
        let name = dev.name().unwrap();
        super::with_tun_link(&name, async |handle, index| {
            for (requested, expected) in [
                (Some("bbr"), Some("bbr")),
                (None, None),
                (Some("unavailable-test"), None),
            ] {
                super::install_peer_route(&handle, index, 1280, requested)
                    .await
                    .unwrap();
                let output = std::process::Command::new("ip")
                    .args(["-j", "-6", "route", "show", "200::/7", "dev", &name])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let routes: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(routes[0]["metrics"][0]["mtu"], 1280);
                assert_eq!(routes[0]["metrics"][0]["congestion"].as_str(), expected);
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control").unwrap(),
            before
        );
    }

    /// Pin the split-default `route` arguments, which no CI host runs.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn split_args_name_the_half_space_on_the_tunnel() {
        let argv: Vec<String> = super::SPLIT_DEFAULT
            .iter()
            .map(|(family, net)| super::split_args("add", family, net, "utun9").join(" "))
            .collect();
        assert_eq!(
            argv,
            [
                "-n add -inet -net 0.0.0.0/1 -interface utun9",
                "-n add -inet -net 128.0.0.0/1 -interface utun9",
                "-n add -inet6 -net ::/1 -interface utun9",
                "-n add -inet6 -net 8000::/1 -interface utun9",
            ]
        );
    }
}
