//! An interface that refuses the preferred MTU gets the IPv6 minimum of 1280,
//! never less.

#[cfg(any(
    not(any(target_os = "android", target_os = "ios")),
    target_os = "linux"
))]
use std::io::Error as IoError;
#[cfg(any(
    not(any(target_os = "android", target_os = "ios")),
    target_os = "linux",
    target_os = "windows"
))]
use std::net::Ipv6Addr;
#[cfg(target_os = "windows")]
use std::path::PathBuf;

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    windows,
    target_os = "freebsd"
))]
use anyhow::Context;

#[cfg(any(
    not(any(target_os = "android", target_os = "ios")),
    target_os = "linux",
    not(embedded_tun)
))]
use anyhow::Result;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use tokio::process::Command;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tun_rs::DeviceBuilder;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::device::{TunReader, TunWriter, split_device};
#[cfg(target_os = "linux")]
use super::interface_route::{ensure_ipv6_addr, with_tun_link};

/// Maximum IP packet size for the tunnel. Mesh fragmentation carries packets
/// over smaller QUIC paths. Keep Android's VpnService MTU in sync with this.
pub const TUN_MTU: u16 = 1500;

/// IPv6's minimum link MTU, used when the device rejects the preferred MTU.
pub const MIN_TUN_MTU: u16 = 1280;

/// The MTU a desktop TUN is created with. Linux uses IPv6's minimum, as
/// Tailscale does: a 1500-byte packet never fits one QUIC datagram (about
/// 1420 bytes on a 1500-byte path once discovery has run, about 1170 before),
/// so at 1500 every full-sized packet went out as two mesh fragments, doubling
/// the packet rate and the chance of losing it. 1280 fits one datagram on any
/// ordinary path after discovery; mesh fragmentation still covers the rest.
///
/// Nothing on the wire changes. Each side announces the size it accepts and
/// the other clamps to it, and [`TUN_MTU`] stays the largest packet the mesh
/// carries, so a peer at 1500 and one at 1280 interoperate. Other platforms
/// keep 1500 until their packet interfaces are moved together.
#[cfg(target_os = "linux")]
const PREFERRED_TUN_MTU: u16 = MIN_TUN_MTU;

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios")))]
const PREFERRED_TUN_MTU: u16 = TUN_MTU;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn configure_mtu(preferred: u16, mut set: impl FnMut(u16) -> Result<(), IoError>) -> Result<u16> {
    match set(preferred) {
        Ok(()) => Ok(preferred),
        Err(error) if preferred > MIN_TUN_MTU => {
            tracing::warn!(%error, mtu = MIN_TUN_MTU, "TUN rejected preferred MTU; trying fallback");
            set(MIN_TUN_MTU).context("set fallback TUN MTU to 1280")?;
            Ok(MIN_TUN_MTU)
        }
        Err(error) => Err(error).context("set TUN MTU to 1280"),
    }
}

/// Creates a TUN device with this node's mesh address and shares it between
/// independent read/write halves. The device gets our own `/128` and nothing
/// else; the `200::/7` peer range is routed in separately by [`route_peer_range`]
/// after link-up, because the kernel does not reliably install an IPv6 connected
/// route while the link is down.
///
/// No IPv4 is assigned at all. `100.64.0.0/10` belongs to whatever other VPN
/// shares the host, and the overlay carries no IPv4 to put there.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn create(v6: Ipv6Addr) -> Result<(TunReader, TunWriter, String)> {
    create_with_offload(v6, true).await
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) async fn create_with_offload(
    v6: Ipv6Addr,
    _linux_offload: bool,
) -> Result<(TunReader, TunWriter, String)> {
    // `ipv6(v6, 128)` assigns just our own address (a /128, no connected route).
    // `enable(true)` brings the link up at creation (as the old `.up()` did);
    // `set_link_up` and the peer-range route helpers still run later on
    // activate. Linux does the same two steps over netlink. No IPv4 is assigned
    // at all: the overlay is IPv6-only, and `100.64.0.0/10` belongs to whatever
    // else may be sharing the host.
    // Create at IPv6's minimum first so a rejected preferred MTU cannot prevent
    // device creation. Upgrade separately: only MTU errors trigger fallback.
    let builder = DeviceBuilder::new().mtu(MIN_TUN_MTU);
    // Linux creates the device bare and configures it in `configure_linux_tun`:
    // its per-device IPv6 settings have to be in place before the address
    // goes on and the link comes up.
    #[cfg(not(target_os = "linux"))]
    let builder = builder.ipv6(v6, 128).enable(true);
    #[cfg(target_os = "linux")]
    // TUN offload hands the reader whole TCP/UDP segments to split into
    // datagrams. Keep it paired with mesh QUIC segmentation offload: without
    // GSO, cheap TUN reads outrun one-datagram sends and the standalone
    // engine's datagram queue becomes a standing delay.
    let builder = builder.name(LINUX_TUN_NAME).offload(_linux_offload);
    #[cfg(target_os = "windows")]
    let builder = builder
        .mtu_v6(MIN_TUN_MTU)
        .name(WINDOWS_TUN_NAME)
        .description("Rayfish")
        .wintun_file(wintun_library_path().to_string_lossy().into_owned());
    #[cfg(target_os = "linux")]
    let device = builder.build_async().map_err(linux_create_error)?;
    #[cfg(not(target_os = "linux"))]
    let device = builder.build_async().context("create tun-rs device")?;
    #[cfg(target_os = "linux")]
    configure_linux_tun(&device.name().context("read TUN device name")?, v6).await?;
    let mtu = configure_mtu(PREFERRED_TUN_MTU, |mtu| {
        device.set_mtu(mtu)?;
        #[cfg(target_os = "windows")]
        device.set_mtu_v6(mtu)?;
        Ok(())
    })?;

    #[cfg(target_os = "windows")]
    let tun_name = device.name().context("read Windows TUN adapter name")?;
    #[cfg(not(target_os = "windows"))]
    let tun_name = device.name().unwrap_or_else(|_| "unknown".to_string());
    #[cfg(target_os = "linux")]
    tracing::info!(
        ipv6 = %v6,
        tun = %tun_name,
        mtu,
        tun_tcp_offload = device.tcp_gso(),
        tun_udp_offload = device.udp_gso(),
        mesh_quic_segmentation_offload = _linux_offload,
        "TUN device created"
    );
    #[cfg(not(target_os = "linux"))]
    tracing::info!(ipv6 = %v6, tun = %tun_name, mtu, "TUN device created");

    let (reader, writer) = split_device(device, mtu);
    Ok((reader, writer, tun_name))
}

/// Interface name pattern on Linux. The kernel's default `tun0` says nothing
/// about who owns the device, and on a host with more than one tunnel it is
/// whoever started first. `%d` is `TUNSETIFF`'s own placeholder: the kernel
/// substitutes the lowest free index, so this comes out `rayfish0` and a second
/// device gets `rayfish1` rather than `EBUSY`. `device.name()` reads the
/// resolved name back off the fd, so the rest of the daemon sees the real one.
///
/// Linux only. macOS numbers its own `utunN` and will not take another name,
/// and FreeBSD's `tun` cloner insists on a `tun` prefix.
#[cfg(target_os = "linux")]
const LINUX_TUN_NAME: &str = "rayfish%d";

/// Explains a failed Linux TUN creation. Opening `/dev/net/tun` and claiming an
/// interface are the steps that fail in a container or under a service unit
/// without the capability, and the bare errno says neither.
#[cfg(target_os = "linux")]
fn linux_create_error(error: IoError) -> anyhow::Error {
    let hint = match error.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ENODEV) | Some(libc::ENXIO) => Some(
            "/dev/net/tun is missing: load the tun module (modprobe tun), or in a \
             container pass the device in (--device /dev/net/tun)",
        ),
        Some(libc::EPERM) | Some(libc::EACCES) => Some(
            "creating a TUN device needs CAP_NET_ADMIN and access to /dev/net/tun \
             (in a container: --cap-add NET_ADMIN --device /dev/net/tun)",
        ),
        _ => None,
    };
    match hint {
        Some(hint) => anyhow::Error::new(error).context(hint),
        None => anyhow::Error::new(error).context("create tun-rs device"),
    }
}

/// Explains a failed IPv6 address assignment. The kernel answers EACCES when
/// IPv6 is disabled on the device and EAFNOSUPPORT when it is disabled at boot,
/// and the first reads exactly like a missing capability.
#[cfg(any(target_os = "linux", test))]
fn ipv6_disabled_hint(errno: Option<i32>) -> Option<&'static str> {
    matches!(errno, Some(libc::EACCES) | Some(libc::EAFNOSUPPORT)).then_some(
        "IPv6 is disabled on this host (net.ipv6.conf.*.disable_ipv6 or ipv6.disable=1); \
         the mesh is IPv6-only and cannot run without it",
    )
}

/// The OS error code inside a netlink failure, if the kernel sent one.
#[cfg(target_os = "linux")]
fn netlink_errno(error: &anyhow::Error) -> Option<i32> {
    error
        .chain()
        .find_map(|cause| match cause.downcast_ref::<rtnetlink::Error>() {
            Some(rtnetlink::Error::NetlinkError(message)) => message.to_io().raw_os_error(),
            _ => None,
        })
}

/// Per-device IPv6 settings for the TUN, written under
/// `/proc/sys/net/ipv6/conf/<tun>/`. All but `disable_ipv6` are best-effort.
///
/// - `keep_addr_on_down = 1`: Linux otherwise flushes the global address when
///   anything takes the link down, and nothing outside `ray up` puts it back.
/// - `addr_gen_mode = 1`: no link-local address. The mesh never uses one, and
///   without it the kernel sends no router solicitations into the tunnel.
/// - `router_solicitations = 0`: the same, for kernels that ignore the above.
#[cfg(target_os = "linux")]
const LINUX_TUN_IPV6_CONF: [(&str, &str); 3] = [
    ("keep_addr_on_down", "1"),
    ("addr_gen_mode", "1"),
    ("router_solicitations", "0"),
];

#[cfg(target_os = "linux")]
fn set_tun_ipv6_conf(tun_name: &str) {
    use crate::sysctl::{ipv6_conf, read_sysctl, write_sysctl};

    let disable = ipv6_conf(tun_name, "disable_ipv6");
    let current = read_sysctl(&disable);
    if !current.is_empty() && current != "0" {
        match write_sysctl(&disable, "0") {
            Ok(()) => tracing::info!(tun = %tun_name, "enabled IPv6 on the TUN device"),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), tun = %tun_name, "cannot enable IPv6 on the TUN device")
            }
        }
    }
    for (key, value) in LINUX_TUN_IPV6_CONF {
        if let Err(error) = write_sysctl(&ipv6_conf(tun_name, key), value) {
            tracing::warn!(error = %format!("{error:#}"), tun = %tun_name, key, value, "cannot set TUN IPv6 sysctl");
        }
    }
}

/// Configures a freshly created Linux TUN: IPv6 settings first, then our `/128`,
/// then link-up. The settings must precede link-up, since the link-local
/// address is generated the moment the link comes up.
///
/// A host may disable IPv6 for new interfaces by default. The overlay is
/// IPv6-only, so this turns it back on for our own device alone and leaves the
/// host's other interfaces as they are.
#[cfg(target_os = "linux")]
async fn configure_linux_tun(tun_name: &str, v6: Ipv6Addr) -> Result<()> {
    let name = tun_name.to_owned();
    tokio::task::spawn_blocking(move || set_tun_ipv6_conf(&name))
        .await
        .context("TUN IPv6 settings task")?;
    if let Err(error) = ensure_ipv6_addr(tun_name, v6).await {
        return Err(match ipv6_disabled_hint(netlink_errno(&error)) {
            Some(hint) => error.context(hint),
            None => error,
        });
    }
    set_link_up(tun_name).await
}

/// Wintun adapter name. Fixed rather than generated, so a restart reattaches to
/// the adapter this daemon created instead of leaving a second one behind.
#[cfg(target_os = "windows")]
const WINDOWS_TUN_NAME: &str = "rayfish";

#[cfg(target_os = "windows")]
fn wintun_library_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("wintun.dll")))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("wintun.dll"))
}

#[cfg(target_os = "windows")]
fn windows_link_args(tun_name: &str, up: bool) -> Option<[String; 5]> {
    // Disabling a live Wintun adapter terminates its session and reader. Standby
    // keeps that session open, pins overlay traffic to the adapter, withdraws
    // DNS, and gates forwarding instead of allowing a physical-route fallback.
    if !up {
        return None;
    }
    Some([
        "interface".to_owned(),
        "set".to_owned(),
        "interface".to_owned(),
        format!("name={tun_name}"),
        "admin=enabled".to_owned(),
    ])
}

/// The largest TCP MSS in an `mtu`-byte IPv6 packet: the MTU less the 40-byte
/// IPv6 header and the 20-byte TCP header.
#[cfg(any(target_os = "linux", test))]
pub(crate) const fn mss_for_mtu(mtu: u16) -> u16 {
    mtu.saturating_sub(40 + 20)
}

/// The MTU configured on link `index`, read back rather than assumed:
/// `configure_mtu` can fall back, and an operator can change it later.
///
/// Clamped to the range the mesh carries. When it cannot be read, falls back to
/// [`MIN_TUN_MTU`], which fits any TUN we create; guessing high would bring the
/// stall back.
#[cfg(target_os = "linux")]
pub(super) async fn tun_link_mtu(handle: &rtnetlink::Handle, index: u32) -> u16 {
    use futures::TryStreamExt;
    use rtnetlink::packet_route::link::LinkAttribute;

    let link = handle
        .link()
        .get()
        .match_index(index)
        .execute()
        .try_next()
        .await
        .context("query the TUN link")
        .and_then(|link| link.context("TUN link not found"));
    let mtu = link.and_then(|link| {
        link.attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Mtu(mtu) => Some(mtu),
                _ => None,
            })
            .context("TUN link has no MTU attribute")
    });
    match mtu {
        Ok(mtu) => u16::try_from(mtu)
            .unwrap_or(TUN_MTU)
            .clamp(MIN_TUN_MTU, TUN_MTU),
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                mtu = MIN_TUN_MTU,
                "could not read the TUN MTU; sizing the overlay route for the minimum"
            );
            MIN_TUN_MTU
        }
    }
}

/// Bring the TUN interface administratively up (used when activating the VPN).
#[cfg(not(embedded_tun))]
pub async fn set_link_up(tun_name: &str) -> Result<()> {
    set_link_state(tun_name, true).await
}

/// Put the owned TUN on standby without closing its session. Windows keeps its
/// adapter up and gates forwarding, because disabling Wintun ends the reader;
/// the other desktop platforms can lower the link without losing the device.
#[cfg(not(embedded_tun))]
pub async fn set_link_down(tun_name: &str) -> Result<()> {
    set_link_state(tun_name, false).await
}

#[cfg(not(embedded_tun))]
async fn set_link_state(tun_name: &str, up: bool) -> Result<()> {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let state = if up { "up" } else { "down" };
        let status = Command::new("ifconfig")
            .args([tun_name, state])
            .status()
            .await
            .context("run ifconfig")?;
        anyhow::ensure!(status.success(), "ifconfig {state} failed with {status}");
    }
    #[cfg(target_os = "linux")]
    {
        // Netlink rather than `ip link set`, for the same reason the address and
        // route helpers above use it: a shell-out puts iproute2 on the daemon's
        // runtime PATH, and a service unit without it fails this one step while
        // every netlink call around it succeeds. That leaves the link never
        // brought up (or, on standby, never brought down) with the address and
        // the `200::/7` route still in place, which reads as a working VPN that
        // silently swallows every packet.
        use rtnetlink::LinkUnspec;

        with_tun_link(tun_name, async |handle, index| {
            let msg = LinkUnspec::new_with_index(index);
            let msg = if up { msg.up() } else { msg.down() };
            handle
                .link()
                .set(msg.build())
                .execute()
                .await
                .context("set TUN link state via netlink")
        })
        .await?;
    }
    #[cfg(target_os = "illumos")]
    {
        // The TUN is IPv6-only, so only the inet6 stream exists; a plain
        // `ifconfig tunN up` would address the unplumbed IPv4 side and fail.
        let state = if up { "up" } else { "down" };
        let status = tokio::process::Command::new("/sbin/ifconfig")
            .args([tun_name, "inet6", state])
            .status()
            .await
            .context("run ifconfig")?;
        anyhow::ensure!(
            status.success(),
            "ifconfig inet6 {state} failed with {status}"
        );
    }
    #[cfg(target_os = "windows")]
    {
        let Some(args) = windows_link_args(tun_name, up) else {
            return Ok(());
        };
        let output = crate::child::WindowsProcessRunner::default()
            .output("netsh.exe", args)
            .await
            .context("run netsh interface set interface")?;
        anyhow::ensure!(
            output.status.success(),
            "netsh interface {} failed: {}",
            if up { "enabled" } else { "disabled" },
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root, /dev/net/tun, iproute2, and an isolated network namespace"]
    async fn repeated_ipv6_assignment_keeps_only_the_local_host_route() {
        #[track_caller]
        fn assert_only_local_route(name: &str, addr: std::net::Ipv6Addr) {
            let output = std::process::Command::new("ip")
                .args(["-j", "-6", "route", "show", "table", "all", "exact"])
                .arg(format!("{addr}/128"))
                .args(["dev", name])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "ip -6 route failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let routes: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(routes.len(), 1, "{routes:?}");
            assert_eq!(routes[0]["type"], "local", "{routes:?}");
        }

        let dev = tun_rs::DeviceBuilder::new()
            .name("addr-test")
            .mtu(super::MIN_TUN_MTU)
            .offload(false)
            .build_async()
            .unwrap();
        let name = dev.name().unwrap();
        let addr = "206::123".parse().unwrap();
        // Assign the address at creation, then replace it on activation.
        super::configure_linux_tun(&name, addr).await.unwrap();
        assert_only_local_route(&name, addr);

        super::ensure_ipv6_addr(&name, addr).await.unwrap();
        assert_only_local_route(&name, addr);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn preferred_mtu_rejection_retries_at_ipv6_minimum() {
        let mut attempts = Vec::new();
        let mtu = super::configure_mtu(super::TUN_MTU, |mtu| {
            attempts.push(mtu);
            if mtu > 1280 {
                Err(std::io::ErrorKind::InvalidInput.into())
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(mtu, 1280);
        assert_eq!(attempts, [1500, 1280]);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn mtu_setup_does_not_hide_a_failed_fallback() {
        let mut attempts = Vec::new();
        let result = super::configure_mtu(super::TUN_MTU, |mtu| {
            attempts.push(mtu);
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert!(result.is_err());
        assert_eq!(attempts, [1500, 1280]);
    }

    /// EACCES from an address add is the kernel saying IPv6 is disabled, not
    /// that the daemon lacks a capability, and the error has to say so.
    #[test]
    fn a_refused_ipv6_address_names_disabled_ipv6() {
        for errno in [libc::EACCES, libc::EAFNOSUPPORT] {
            let hint = super::ipv6_disabled_hint(Some(errno)).expect("explained");
            assert!(hint.contains("IPv6 is disabled"), "{hint}");
        }
        assert_eq!(super::ipv6_disabled_hint(Some(libc::EEXIST)), None);
        assert_eq!(super::ipv6_disabled_hint(None), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_tun_open_names_the_device_or_the_capability() {
        use super::IoError;

        let missing = super::linux_create_error(IoError::from_raw_os_error(libc::ENOENT));
        assert!(format!("{missing:#}").contains("/dev/net/tun is missing"));
        let denied = super::linux_create_error(IoError::from_raw_os_error(libc::EPERM));
        assert!(format!("{denied:#}").contains("CAP_NET_ADMIN"));
        let other = super::linux_create_error(IoError::from_raw_os_error(libc::EBUSY));
        assert!(format!("{other:#}").starts_with("create tun-rs device"));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn a_minimum_preferred_mtu_is_set_once() {
        use std::io::ErrorKind;

        let mut attempts = Vec::new();
        let result = super::configure_mtu(super::MIN_TUN_MTU, |mtu| {
            attempts.push(mtu);
            Err(ErrorKind::PermissionDenied.into())
        });
        assert!(result.is_err());
        assert_eq!(attempts, [1280]);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn supported_preferred_mtu_needs_no_retry() {
        let mut attempts = Vec::new();
        let mtu = super::configure_mtu(super::TUN_MTU, |mtu| {
            attempts.push(mtu);
            Ok(())
        })
        .unwrap();
        assert_eq!(mtu, 1500);
        assert_eq!(attempts, [1500]);
    }

    #[test]
    fn mss_follows_the_tun_mtu() {
        assert_eq!(super::mss_for_mtu(super::MIN_TUN_MTU), 1220);
        assert_eq!(super::mss_for_mtu(super::TUN_MTU), 1440);
        assert_eq!(super::mss_for_mtu(0), 0);
    }

    /// The Wintun adapter is configured by generated PowerShell, so the
    /// generators are what there is to pin without a Windows host: an
    /// apostrophe in an adapter name must not end the quoted argument, and the
    /// route script must scope itself to our interface index rather than
    /// touching the machine's routing table at large.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_link_args_enable_the_adapter_but_preserve_its_session_on_standby() {
        let up = super::windows_link_args("Rayfish Tunnel", true).unwrap();
        assert_eq!(
            up,
            [
                "interface",
                "set",
                "interface",
                "name=Rayfish Tunnel",
                "admin=enabled",
            ]
        );

        let quoted = super::windows_link_args("O'Brien", true).unwrap();
        assert_eq!(quoted[3], "name=O'Brien");
        assert!(super::windows_link_args("Rayfish Tunnel", false).is_none());
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_standby_does_not_require_disabling_an_adapter() {
        super::set_link_down("nonexistent-test-adapter")
            .await
            .unwrap();
    }

    /// The overlay is IPv6-only. A `100.64.0.0/10` entry here would put a route
    /// for another VPN's range into our adapter.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_peer_routes_are_the_overlay_range_only() {
        use crate::tun::interface_route::{OVERLAY, OVERLAY_LEN};

        assert_eq!(OVERLAY.to_string(), "200::");
        assert_eq!(OVERLAY_LEN, 7);
        assert_eq!(super::WINDOWS_TUN_NAME, "rayfish");
    }

    /// `tun-rs` loads Wintun by path, so the wrong name here is a runtime
    /// failure with no compile-time signal.
    #[cfg(target_os = "windows")]
    #[test]
    fn wintun_library_contract_ends_in_dll() {
        assert_eq!(
            super::wintun_library_path()
                .file_name()
                .and_then(|name| name.to_str()),
            Some("wintun.dll")
        );
    }
}
