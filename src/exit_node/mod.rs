//! An exit node carries internet traffic only for peers that a network's
//! allow-list permits, and for nobody while on standby.
//!
//! Exit nodes: the runtime policy consulted on the data path, and the kernel state
//! (forwarding, NAT, policy routing) that a gateway and its clients need.
//!
//! Rayfish's own firewall is entirely userspace (peer -> daemon -> TUN), but an
//! exit node is a kernel job on both ends. On the **gateway**, once the daemon
//! writes a client's packet to the TUN with a public destination the kernel has to
//! route it out the uplink, which needs IP forwarding plus a NAT masquerade so
//! replies come back ([`ExitServer::apply_os`] -> [`enable`] / [`disable`]). On the
//! **client**, a full tunnel means every route decision changes, including for the
//! node's own iroh transport ([`install_client_routing`]).
//!
//! **Offering** an exit node works on Linux (nftables), macOS and FreeBSD (pf).
//! **Using** one works on Linux and macOS. Both rest on keeping iroh's own sockets
//! out of the tunnel they are carrying ([`configure_socket`]): Linux marks them
//! (`SO_MARK`) and policy-routes the mark around the tunnel; macOS pins them to the
//! physical default-route interface (`IP_BOUND_IF`), which bypasses the routing
//! table altogether. FreeBSD has no equivalent we can reach through iroh yet.
//!
//! The per-network allow decision ([`ExitServer`]) and the client's selection
//! ([`ExitClient`]) are plain userspace state, live on every platform, and are
//! bundled for the data path as [`ExitContext`].

mod client;
mod dns;
#[cfg(target_os = "linux")]
mod gateway_firewall;
pub(crate) mod host_interfaces;
pub mod ipv4;
#[cfg(target_os = "linux")]
mod linux;
mod loop_prevention;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod pf;
#[cfg(target_os = "macos")]
mod pf_client;
mod policy;
mod server;
mod sysctl_snapshot;
#[cfg(test)]
pub(crate) mod testing;

pub use client::{ExitClient, ExitContext, ExitSelection};
pub use dns::tunnel_upstreams;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", test))]
pub use host_interfaces::HostInterfaces;
#[cfg(target_os = "linux")]
pub use linux::{
    KernelCheck, check_kernel_state, disable, install_client_routing, reassert_forward_firewall,
    teardown_client_routing,
};
#[cfg(target_os = "linux")]
pub(crate) use loop_prevention::if_index;
pub use loop_prevention::{LoopPrevention, SOCKET_MARK, full_tunnel_active, set_full_tunnel};
#[cfg(target_os = "macos")]
pub use loop_prevention::{
    capture_physical_defaults, clear_physical_defaults, exclude_from_tunnel,
    remove_tunnel_exclusions,
};
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use pf::{add_client_ipv4, disable, remove_client_ipv4};
#[cfg(target_os = "macos")]
pub(crate) use pf::{pf_load_anchor, pfctl};
#[cfg(target_os = "macos")]
pub(crate) use pf_client::{
    ControlDnsServer, allow_control_dns, install_client_filter, remove_client_filter,
};
pub use policy::is_transitable;
pub use server::{ExitServer, Prefix};

#[cfg(target_os = "linux")]
use linux::*;

/// Ranges that never reach the internet, so a client guard that blocks them
/// protects nothing: RFC 1918, CGNAT (Tailscale), loopback, link-local,
/// multicast and broadcast, and their IPv6 counterparts. Selecting an exit keeps
/// these reachable directly.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const NON_INTERNET_V4: [&str; 8] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
];

#[cfg(any(target_os = "linux", target_os = "macos"))]
const NON_INTERNET_V6: [&str; 4] = ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

/// The overlay source range a gateway masquerades when forwarding out its uplink.
/// One family, because the overlay only ever carries one.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
const V6_OVERLAY: &str = "200::/7";

/// No-op where we have no gateway implementation: there is no kernel state to undo.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
pub fn disable() {}

/// No-op off Linux. Only there does the client full tunnel leave state that can
/// outlive the process (policy rules and an nft table). The macOS client's state
/// dies with the daemon on its own: the split-default routes sit on the utun, which
/// the kernel destroys (routes included) when the owning fd closes, and the socket
/// pinning lives inside the process. So the panic hook, which calls this on every
/// platform, has nothing to do here.
#[cfg(not(target_os = "linux"))]
pub fn teardown_client_routing(_tun_name: Option<&str>) {}
