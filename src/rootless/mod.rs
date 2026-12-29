//! Rootless mode needs no TUN device and no root privileges.
//!
//! Rootless Linux networking. The mesh carries ordinary IPv6 packets; smoltcp
//! replaces the kernel stack, and only configured proxies and forwards use it.

mod http;
mod options;
pub(crate) mod proxy;
pub(crate) mod stack;

pub use options::{Expose, LocalForward, Options, Target, loopback_listener};
