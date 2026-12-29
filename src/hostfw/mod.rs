//! Host firewall rules that belong to others are never removed or replaced
//! here.
//!
//! Detection of host-firewall rules that would silently swallow mesh traffic.
//!
//! The mesh SSH server cannot bind `<mesh-ip>:22` while a host sshd holds
//! `0.0.0.0:22`, so it binds [`SSH_LISTEN_PORT`] and the forwarding path
//! rewrites the port (see `crate::ssh`). The kernel therefore sees inbound mesh
//! SSH as a connection to that port, not to 22, and an operator who allowed
//! "22/tcp" in ufw or firewalld has not allowed it. With a default-DROP INPUT
//! policy the SYN dies in the host firewall: our listener is up, the mesh
//! firewall permits the flow, ICMP still works, and `ssh` just hangs.
//!
//! Enabling mesh SSH adds an interface-scoped TCP allow rule through active UFW,
//! or ip6tables when no firewall manager is active. Other firewall managers get
//! a warning and a suggested command. UFW rules persist across restarts; raw
//! rules are restored on startup when needed. Disabling SSH stops the listener
//! without deleting any host firewall rules.
//!
//! Detection is deliberately conservative. A verdict of [`Verdict::WouldBlock`]
//! requires positive evidence of a default-deny inbound policy *and* the
//! absence of anything that could let the port through. Anything unparseable or
//! unreadable is [`Verdict::Unknown`], which stays quiet: a wrong warning
//! pointing at the firewall wastes more time than no warning at all.

mod inbound_tcp;
mod pf;
#[cfg(target_os = "linux")]
pub(crate) mod tailscale;

pub use inbound_tcp::{Manager, Verdict, ensure_inbound_tcp};
#[cfg(target_os = "linux")]
pub(crate) use inbound_tcp::{detect_manager, run};
pub use pf::{TUN_ANCHOR, pf_pass_rules};
#[cfg(target_os = "macos")]
pub use pf::{install_tun_passthrough, pf_block_warning, remove_tun_passthrough};
