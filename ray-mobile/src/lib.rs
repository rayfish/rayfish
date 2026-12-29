//! A `Node` holds at most one running core: a `start` that loses a race shuts
//! its own core down and keeps the winner.
//!
//! `ray-mobile`: a UniFFI cdylib that drives the `rayfish` mesh core on Android.
//!
//! The `Node` wraps a real headless [`rayfish::daemon::DaemonState`]
//! (`build_headless`), reusing the desktop daemon's create/join/pair/status
//! logic instead of reimplementing any protocol. The control plane (endpoint,
//! network connections) comes up on [`Node::start`]; the data plane (the
//! zero-copy forward loop over the `VpnService` fd) is attached on [`Node::up`]
//! and stopped on [`Node::down`], leaving the control plane connected.
//!
//! No platform specifics leak into the core: the fd handling lives in
//! [`android_tun`], and everything else is a thin map from the core's
//! typed results to the UniFFI records below.

#[cfg(target_os = "android")]
mod android_jni;
// Also built for Linux tests, which exercise the fd handling on a pipe.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod android_tun;
mod diag;
mod error;
mod file_events;
mod network_view;
mod node;
mod node_view;

pub use error::{RayError, error_message};
pub use file_events::{FileChangeListener, FileWatch};
pub use node::Node;
pub use node_view::{
    FileOffer, FirewallRuleInfo, FirewallStateInfo, HealthSnapshot, IdentityBackup, InboundPolicy,
    InboundSettings, Invitation, InvitationState, LinkAction, NetworkConnState, NetworkDetail,
    NetworkFirewallInfo, NetworkGroupInfo, NetworkHealth, NetworkInfo, PeerConnState, PeerInfo,
    PendingRequest, QueuedSend, QuicEngine, Status, Transfer, TransferState,
};

uniffi::setup_scaffolding!();
