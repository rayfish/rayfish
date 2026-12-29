//! Shared wire protocol for rayfish.
//!
//! Both the `ray` daemon/CLI and GUI frontends speak the same [`ipc::IpcMessage`]
//! enum over a length-prefixed msgpack Unix socket. This crate is the single source
//! of truth for that protocol so frontends never hand-mirror it.

pub mod firewall;
pub mod invite;
pub mod ipc;
mod network_mode;
pub mod policy;
pub mod settings;

pub use firewall::{Action, Direction, Protocol};
pub use network_mode::{GroupMode, TransportMode};
pub use policy::{HostSuggestions, SuggestedFirewall};
pub use settings::{FirewallKey, GlobalKey, NetworkKey, NodeKey};
