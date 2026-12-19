//! TUN device creation and I/O.
//!
//! The device is split into independent [`TunReader`] and [`TunWriter`] halves.
//! Linux uses tun-rs framing for segmentation offload, while macOS packet
//! tunnels duplicate the utun descriptor for batched reads and writes. No I/O
//! resource is serialized behind a lock.

#[cfg(target_os = "macos")]
mod apple;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows_firewall;
#[cfg(target_os = "windows")]
mod windows_routes;
#[cfg(target_os = "windows")]
pub(crate) use windows_firewall::ensure_echo_request_access;

#[cfg(target_os = "linux")]
pub(crate) use linux::{overlay_route_warnings, spawn_repair_watcher};

// These support the desktop TUN setup (address/route/link configuration via
// `ifconfig`/`ip`/netlink) and the CGNAT preflight, none of which compile on
// Android where the packet interface is a `VpnService` fd.
use std::future::Future;
#[cfg(not(target_os = "android"))]
use std::io::Error as IoError;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use std::mem::{size_of, zeroed};
#[cfg(target_os = "linux")]
use std::net::IpAddr;

#[cfg(not(target_os = "android"))]
use std::net::Ipv6Addr;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
#[cfg(target_os = "windows")]
use std::path::PathBuf;
// Windows uses bounded subprocesses for interface administration and native
// IP Helper calls for routes. Linux configures its interface through netlink.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use std::process::Command;
#[cfg(not(target_os = "android"))]
use std::sync::Arc;

#[cfg(not(target_os = "android"))]
use anyhow::Context;
#[cfg(not(target_os = "android"))]
use anyhow::Result;
#[cfg(not(target_os = "android"))]
use anyhow::anyhow;
use bytes::Bytes;
#[cfg(not(target_os = "android"))]
use bytes::BytesMut;
// The desktop TUN device (the `tun-rs` crate) only exists off Android, where the
// packet interface is a `VpnService` fd instead.
#[cfg(target_os = "linux")]
use futures::SinkExt;
#[cfg(not(target_os = "android"))]
use futures::StreamExt;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use libc::{AF_SYSTEM, F_DUPFD_CLOEXEC, c_char, fcntl, getpeername, ioctl, sockaddr, socklen_t};
#[cfg(not(target_os = "android"))]
use tun_rs::AsyncDevice;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tun_rs::DeviceBuilder;
#[cfg(target_os = "linux")]
use tun_rs::async_framed::DeviceFramedWrite;
#[cfg(not(target_os = "android"))]
use tun_rs::async_framed::{BytesCodec, DeviceFramedRead};

/// Read side of a packet interface. Returns one owned IP packet. Abstracts the
/// concrete TUN device so the forwarding loop can run over any packet source:
/// the desktop TUN, an Android `VpnService` fd, or an in-memory fake in tests.
/// The packet's allocation passes directly to the forwarding loop and transport.
///
/// Contract: an empty packet means "no packet this time, retry". End-of-stream
/// must surface as `Err`, never as a stream of empty packets, or the forwarding
/// loop would busy-spin. A packet the device delivered but the reader could not
/// decode surfaces as [`UnreadablePacket`], and the loop keeps reading. Any
/// other error stops the loop.
///
/// **`read_packet` MUST be cancel-safe.** The forwarding loop races it in a `select!` against
/// dial-completion and shutdown, so the future can be dropped before it resolves.
/// A dropped read must leave the reader ready for the next call. Readers should
/// keep their receive allocation internally until a complete packet is ready.
pub trait TunRead: Send + 'static {
    fn read_packet(&mut self) -> impl Future<Output = anyhow::Result<Bytes>> + Send;
}

/// A packet the device delivered that the reader could not decode, such as a
/// Linux offload record that needs more segments than tun-rs can split it into
/// (#237). That entire record is lost, potentially containing multiple IP
/// packets. The next read starts clean; the forwarding loop counts one failed
/// record and keeps reading.
#[derive(Debug)]
pub struct UnreadablePacket(pub std::io::Error);

impl std::fmt::Display for UnreadablePacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unreadable TUN packet: {}", self.0)
    }
}

impl std::error::Error for UnreadablePacket {}

/// Write side of a packet interface. Writes one IP packet to the device.
pub trait TunWrite: Send + 'static {
    /// Largest IP packet this interface can accept.
    fn mtu(&self) -> u16 {
        TUN_MTU
    }

    /// Whether the interface accepted TCP segmentation/receive offload.
    fn tcp_gso_enabled(&self) -> bool {
        false
    }

    /// Whether the interface accepted UDP segmentation/receive offload.
    fn udp_gso_enabled(&self) -> bool {
        false
    }

    fn write_packet(&mut self, packet: &[u8]) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Preferred number of packets for one write operation. Implementations
    /// that can coalesce packets should override this together with
    /// [`Self::write_packets`].
    fn write_batch_size(&self) -> usize {
        1
    }

    /// Writes a packet batch. The default preserves the single-packet contract
    /// for platforms without a batching API.
    fn write_packets<'a>(
        &'a mut self,
        packets: &'a [Bytes],
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'a {
        async move {
            for packet in packets {
                self.write_packet(packet).await?;
            }
            Ok(())
        }
    }
}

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

/// Read half of the TUN device. Owned by [`crate::forward::MeshForwarder::run`].
#[cfg(not(target_os = "android"))]
pub struct TunReader {
    #[cfg(not(target_os = "macos"))]
    framed: DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>,
    #[cfg(target_os = "macos")]
    inner: MacTunReader,
}

#[cfg(target_os = "macos")]
enum MacTunReader {
    Framed(DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>),
    Batched(apple::Reader),
}

/// Write half of the TUN device. Owned by [`forward::spawn_tun_writer`].
#[cfg(not(target_os = "android"))]
pub struct TunWriter {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    dev: Arc<AsyncDevice>,
    #[cfg(target_os = "linux")]
    framed: DeviceFramedWrite<BytesCodec, Arc<AsyncDevice>>,
    #[cfg(target_os = "linux")]
    tcp_gso: bool,
    #[cfg(target_os = "linux")]
    udp_gso: bool,
    #[cfg(target_os = "macos")]
    inner: MacTunWriter,
    mtu: u16,
}

#[cfg(target_os = "macos")]
enum MacTunWriter {
    Device(Arc<AsyncDevice>),
    Batched(apple::Writer),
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

#[cfg(not(target_os = "android"))]
fn split_device(device: AsyncDevice, mtu: u16) -> (TunReader, TunWriter) {
    #[cfg(target_os = "linux")]
    let tcp_gso = device.tcp_gso();
    #[cfg(target_os = "linux")]
    let udp_gso = device.udp_gso();
    let dev = Arc::new(device);
    #[cfg(not(target_os = "macos"))]
    let framed = framed_reader(Arc::clone(&dev));
    #[cfg(target_os = "linux")]
    let writer = TunWriter {
        framed: DeviceFramedWrite::new(dev, BytesCodec::new()),
        tcp_gso,
        udp_gso,
        mtu,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let writer = TunWriter { dev, mtu };
    #[cfg(target_os = "macos")]
    let writer = TunWriter {
        inner: MacTunWriter::Device(Arc::clone(&dev)),
        mtu,
    };
    #[cfg(target_os = "macos")]
    let reader = TunReader {
        inner: MacTunReader::Framed(framed_reader(dev)),
    };
    #[cfg(not(target_os = "macos"))]
    let reader = TunReader { framed };
    (reader, writer)
}

#[cfg(not(target_os = "android"))]
fn framed_reader(dev: Arc<AsyncDevice>) -> DeviceFramedRead<BytesCodec, Arc<AsyncDevice>> {
    let mut reader = DeviceFramedRead::new(dev, BytesCodec::new());
    // tun-rs sizes its buffer from the initial device MTU. Keep room for every
    // supported packet if the interface MTU increases while this reader lives.
    reader.set_read_buffer_size(reader.read_buffer_size().max(usize::from(TUN_MTU)));
    reader
}

/// Opens the utun interface owned by `NEPacketTunnelProvider` without routing
/// packets through Swift. The provider keeps its descriptor; Rayfish owns a
/// duplicate that is closed when the attached data plane stops.
///
/// Only macOS takes the batched `sendmsg_x`/`recvmsg_x` path: those are private
/// symbols, and App Store review rejects iOS apps that look them up.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn open_packet_tunnel() -> Result<(TunReader, TunWriter)> {
    let fd = packet_tunnel_fd()?;
    #[cfg(target_os = "macos")]
    if apple::is_available() {
        let (reader, writer) = apple::split(fd).context("enable batched packet tunnel I/O")?;
        return Ok((
            TunReader {
                inner: MacTunReader::Batched(reader),
            },
            TunWriter {
                inner: MacTunWriter::Batched(writer),
                mtu: TUN_MTU,
            },
        ));
    }
    let raw_fd = fd.into_raw_fd();
    // SAFETY: `raw_fd` is an owned duplicate of the provider's open utun fd.
    let device = unsafe { AsyncDevice::from_fd(raw_fd) }.context("open packet tunnel utun fd")?;
    Ok(split_device(device, TUN_MTU))
}

/// `struct ctl_info` from `<sys/kern_control.h>`. libc declares it for macOS only,
/// but iOS has the same kernel ABI and needs it to find the utun fd.
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[repr(C)]
#[allow(dead_code)] // Mirrors the C layout; not every field is read.
struct ctl_info {
    ctl_id: u32,
    ctl_name: [c_char; 96],
}

/// `struct sockaddr_ctl` from `<sys/kern_control.h>`, see [`ctl_info`].
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[repr(C)]
#[allow(dead_code)] // Mirrors the C layout; not every field is read.
struct sockaddr_ctl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// `_IOWR('N', 3, struct ctl_info)`.
#[cfg(any(target_os = "macos", target_os = "ios"))]
const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

// The macOS build checks the copies against libc's declarations.
#[cfg(target_os = "macos")]
const _: () = {
    assert!(size_of::<ctl_info>() == size_of::<libc::ctl_info>());
    assert!(size_of::<sockaddr_ctl>() == size_of::<libc::sockaddr_ctl>());
    assert!(CTLIOCGINFO == libc::CTLIOCGINFO);
};

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn packet_tunnel_fd() -> Result<OwnedFd> {
    const MAX_FD: RawFd = 1024;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

    // Both C structs are plain integer arrays and are valid when zeroed.
    let mut info: ctl_info = unsafe { zeroed() };
    for (destination, source) in info
        .ctl_name
        .iter_mut()
        .zip(UTUN_CONTROL_NAME.iter().copied())
    {
        *destination = source as c_char;
    }

    for fd in 0..=MAX_FD {
        // `getpeername` initializes the address and updates its length on success.
        let mut address: sockaddr_ctl = unsafe { zeroed() };
        let mut address_len = size_of::<sockaddr_ctl>() as socklen_t;
        // SAFETY: both pointers refer to writable values of the advertised size.
        let result = unsafe {
            getpeername(
                fd,
                (&mut address as *mut sockaddr_ctl).cast::<sockaddr>(),
                &mut address_len,
            )
        };
        if result != 0
            || (address_len as usize) < size_of::<sockaddr_ctl>()
            || i32::from(address.sc_family) != AF_SYSTEM
        {
            continue;
        }

        if info.ctl_id == 0 {
            // SAFETY: `info` is writable and has the layout required by CTLIOCGINFO.
            if unsafe { ioctl(fd, CTLIOCGINFO, &mut info) } != 0 {
                continue;
            }
        }
        if address.sc_id != info.ctl_id {
            continue;
        }

        // SAFETY: `fd` was accepted by `getpeername`; fcntl returns a new owned fd.
        let duplicate = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(IoError::last_os_error()).context("duplicate packet tunnel utun fd");
        }
        // SAFETY: `duplicate` is a fresh descriptor returned by fcntl.
        return Ok(unsafe { OwnedFd::from_raw_fd(duplicate) });
    }

    Err(anyhow!("packet tunnel utun fd was not found"))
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

/// The IPv6 overlay routed into the Wintun adapter.
#[cfg(target_os = "windows")]
const WINDOWS_PEER_PREFIX: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0);
#[cfg(target_os = "windows")]
const WINDOWS_PEER_PREFIX_LEN: u8 = 7;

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

/// The overlay range, `200::/7`, as the netlink route the TUN carries.
#[cfg(target_os = "linux")]
const OVERLAY: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0);
#[cfg(target_os = "linux")]
const OVERLAY_LEN: u8 = 7;

/// The interface index of `tun_name`.
#[cfg(target_os = "linux")]
async fn tun_link_index(handle: &rtnetlink::Handle, tun_name: &str) -> Result<u32> {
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
async fn with_tun_link<T, F, Fut>(tun_name: &str, f: F) -> Result<T>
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
async fn tun_link_mtu(handle: &rtnetlink::Handle, index: u32) -> u16 {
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
    let _ = route("delete");
    let status = route("add").context("run route add -inet6 200::/7")?;
    anyhow::ensure!(
        status.success(),
        "route add -inet6 200::/7 failed with {status}"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
pub async fn unroute_peer_range(tun_name: &str) -> Result<()> {
    windows_routes::remove(tun_name, WINDOWS_PEER_PREFIX, WINDOWS_PEER_PREFIX_LEN).await
}

#[cfg(all(not(target_os = "android"), not(target_os = "windows")))]
pub async fn unroute_peer_range(_tun_name: &str) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
pub async fn route_peer_range(tun_name: &str) -> Result<()> {
    windows_routes::ensure(tun_name, WINDOWS_PEER_PREFIX, WINDOWS_PEER_PREFIX_LEN).await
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
            .status();
        let add = split_args("add", family, net, tun_name);
        let status = Command::new("route")
            .args(add)
            .status()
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
            .status();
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
    let _ = route("delete");
    let status = route("add").context("run route add (loopback self-route)")?;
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
        let status = std::process::Command::new("/sbin/ifconfig")
            .args([tun_name, "inet6", state])
            .status()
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
        let output = crate::windows_process::WindowsProcessRunner::default()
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

#[cfg(not(target_os = "android"))]
impl TunRead for TunReader {
    async fn read_packet(&mut self) -> anyhow::Result<Bytes> {
        #[cfg(target_os = "macos")]
        match &mut self.inner {
            MacTunReader::Framed(framed) => framed_packet(framed.next().await),
            MacTunReader::Batched(reader) => reader.read_packet().await.map_err(Into::into),
        }
        #[cfg(not(target_os = "macos"))]
        framed_packet(self.framed.next().await)
    }
}

/// One item from a tun-rs framed reader. `None` means the device closed.
#[cfg(not(target_os = "android"))]
fn framed_packet(item: Option<std::io::Result<BytesMut>>) -> anyhow::Result<Bytes> {
    let packet = item.ok_or_else(|| anyhow!("TUN device closed"))?;
    #[cfg(target_os = "linux")]
    let packet = packet.map_err(read_error)?;
    #[cfg(not(target_os = "linux"))]
    let packet = packet?;
    Ok(packet.freeze())
}

/// Sorts a Linux framed read error. A failed read of the device carries an OS
/// error code and stops the forwarding loop. tun-rs raises its own errors,
/// without one, for a record it read but could not split or decode, and its
/// next read starts clean. Other platforms keep every error fatal: their
/// readers have not been checked for this.
#[cfg(any(target_os = "linux", test))]
fn read_error(error: std::io::Error) -> anyhow::Error {
    if error.raw_os_error().is_none() {
        UnreadablePacket(error).into()
    } else {
        error.into()
    }
}

#[cfg(not(target_os = "android"))]
impl TunWrite for TunWriter {
    fn mtu(&self) -> u16 {
        self.mtu
    }

    #[cfg(target_os = "linux")]
    fn tcp_gso_enabled(&self) -> bool {
        self.tcp_gso
    }

    #[cfg(target_os = "linux")]
    fn udp_gso_enabled(&self) -> bool {
        self.udp_gso
    }

    async fn write_packet(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        self.framed.send(Bytes::copy_from_slice(packet)).await?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        self.dev.send(packet).await?;
        #[cfg(target_os = "macos")]
        match &mut self.inner {
            MacTunWriter::Device(dev) => {
                dev.send(packet).await?;
            }
            MacTunWriter::Batched(writer) => {
                writer
                    .write_packets(&[Bytes::copy_from_slice(packet)])
                    .await?
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn write_batch_size(&self) -> usize {
        tun_rs::IDEAL_BATCH_SIZE
    }

    #[cfg(target_os = "macos")]
    fn write_batch_size(&self) -> usize {
        match self.inner {
            MacTunWriter::Device(_) => 1,
            MacTunWriter::Batched(_) => apple::BATCH_SIZE,
        }
    }

    #[cfg(target_os = "linux")]
    async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
        let Some((last, packets)) = packets.split_last() else {
            return Ok(());
        };
        for packet in packets {
            self.framed.feed(packet.clone()).await?;
        }
        self.framed.send(last.clone()).await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
        match &mut self.inner {
            MacTunWriter::Device(dev) => {
                for packet in packets {
                    dev.send(packet).await?;
                }
                Ok(())
            }
            MacTunWriter::Batched(writer) => {
                writer.write_packets(packets).await.map_err(Into::into)
            }
        }
    }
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root, /dev/net/tun, and an isolated network namespace"]
    async fn framed_reader_preserves_packets_after_mtu_increase() {
        use std::net::{Ipv4Addr, SocketAddrV4};
        use std::sync::Arc;
        use std::time::Duration;

        use futures::StreamExt;
        use tokio::net::UdpSocket;
        use tun_rs::DeviceBuilder;

        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        let dev = Arc::new(
            DeviceBuilder::new()
                .name("mtu-test")
                .mtu(super::MIN_TUN_MTU)
                .ipv4(address, 24, None)
                .offload(false)
                .build_async()
                .unwrap(),
        );
        let mut reader = super::framed_reader(Arc::clone(&dev));
        dev.set_mtu(super::TUN_MTU).unwrap();
        let socket = UdpSocket::bind(SocketAddrV4::new(address, 0))
            .await
            .unwrap();
        let payload = vec![0x42; usize::from(super::TUN_MTU) - 20 - 8];
        socket
            .send_to(&payload, SocketAddrV4::new(peer, 12345))
            .await
            .unwrap();
        let receive = async {
            loop {
                let packet = reader.next().await.unwrap().unwrap();
                if packet.first().is_some_and(|byte| byte >> 4 == 4) && packet.get(9) == Some(&17) {
                    return packet;
                }
            }
        };
        let packet = tokio::time::timeout(Duration::from_secs(5), receive)
            .await
            .unwrap();
        assert_eq!(packet.len(), usize::from(super::TUN_MTU));
        assert_eq!(&packet[28..], payload);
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

    /// A Linux read error with an OS error code means the device failed, so it
    /// still stops the forwarding loop. tun-rs's own errors are about one packet
    /// it read but could not split, which the loop drops and reads past (#237).
    #[test]
    fn only_device_read_errors_are_fatal() {
        let device = super::read_error(std::io::Error::from_raw_os_error(libc::EBADF));
        assert!(!device.is::<super::UnreadablePacket>());
        let packet = super::read_error(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many GSO segments",
        ));
        assert!(packet.is::<super::UnreadablePacket>());
        assert_eq!(
            packet.to_string(),
            "unreadable TUN packet: too many GSO segments"
        );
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
        assert_eq!(super::WINDOWS_PEER_PREFIX.to_string(), "200::");
        assert_eq!(super::WINDOWS_PEER_PREFIX_LEN, 7);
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
