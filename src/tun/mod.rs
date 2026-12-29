//! A TUN created here starts with only this node's `/128` mesh address; routes
//! are added separately.
//!
//! TUN device creation and I/O.
//!
//! The device is split into independent [`TunReader`] and [`TunWriter`] halves.
//! Linux uses tun-rs framing for segmentation offload, while macOS packet
//! tunnels duplicate the utun descriptor for batched reads and writes. No I/O
//! resource is serialized behind a lock.

#[cfg(target_os = "macos")]
mod apple;
mod device;
mod interface;
mod interface_route;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod packet_tunnel;
#[cfg(target_os = "windows")]
mod windows;

pub use device::{TunRead, TunWrite, UnreadablePacket};
#[cfg(not(target_os = "android"))]
pub use device::{TunReader, TunWriter};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use interface::create;
#[cfg(target_os = "linux")]
pub(crate) use interface::create_with_offload;
#[cfg(target_os = "linux")]
pub(crate) use interface::mss_for_mtu;
pub use interface::{MIN_TUN_MTU, TUN_MTU};
#[cfg(not(embedded_tun))]
pub use interface::{set_link_down, set_link_up};
#[cfg(target_os = "linux")]
pub use interface_route::ensure_ipv6_addr;
#[cfg(any(
    target_os = "linux",
    target_os = "illumos",
    any(target_os = "macos", target_os = "freebsd"),
    target_os = "windows"
))]
pub use interface_route::route_peer_range;
#[cfg(not(target_os = "android"))]
pub use interface_route::route_self_loopback;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use interface_route::{route_default_via_tun, unroute_default_via_tun};
#[cfg(target_os = "linux")]
pub(crate) use linux::{overlay_route_warnings, spawn_repair_watcher};
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use packet_tunnel::open_packet_tunnel;
#[cfg(target_os = "windows")]
pub(crate) use windows::ensure_echo_request_access;

#[cfg(target_os = "linux")]
use interface_route::{OVERLAY, OVERLAY_LEN, tun_link_index, with_tun_link};
