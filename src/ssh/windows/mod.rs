//! Stopping the server cancels every connection and waits for its sessions and
//! forwards to end.
//!
//! Embedded SSH over authenticated mesh addresses on Windows.
//!
//! Peer grants are shared with Unix. Windows sessions obtain their own account
//! token and run outside the service identity; local self-connections are refused
//! because a mesh address alone cannot identify a local Windows socket owner.

mod handler;
mod host_firewall;
mod limits;
mod login;
mod process;
mod server;
#[cfg(test)]
pub(crate) mod testing;

pub use server::SshServer;
