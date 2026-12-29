//! A `Node` runs at most one Rayfish core: a second `start` does nothing, and a
//! `start` during `stop` waits for the old core to shut down or time out.
//!
//! Swift bindings for the Rayfish core running in an Apple packet tunnel.

mod error;
#[cfg(unix)]
mod handoff;
#[cfg(target_os = "macos")]
mod logging;
mod migration;
mod node;
mod node_view;

pub use error::AppleError;
pub use node::Node;
pub use node_view::{
    ConnectionRequest, ExitNodeNetwork, FirewallRule, FirewallState, GlobalSetting, InboundPolicy,
    IncomingFile, IncomingFileState, Invitation, InvitationState, JoinRequest, ManagedMachine,
    Network, NetworkFirewall, NetworkGroup, NodeInboundStatus, NodeMeshStatus, NodeRequestStatus,
    NodeServiceStatus, NodeSshStatus, NodeStatus, Peer, SshRule,
};

uniffi::setup_scaffolding!();
