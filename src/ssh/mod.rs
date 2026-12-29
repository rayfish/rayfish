//! A mesh peer opens an SSH session only through a grant, and only as an account
//! that grant names. The grant rules, host key, protocol settings and connection
//! slots are shared; each platform has its own server because sessions, accounts
//! and sockets have nothing in common.

mod authz;
mod key_store;
mod protocol;
mod slots;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub(crate) use crate::forward::SSH_LISTEN_PORT;
pub use authz::{SshAuthz, new_authz};
#[cfg(unix)]
pub use unix::SshServer;
#[cfg(any(target_os = "macos", all(unix, test)))]
pub use unix::app_helper;
#[cfg(windows)]
pub use windows::SshServer;
