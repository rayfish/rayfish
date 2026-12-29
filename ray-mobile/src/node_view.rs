//! The app gets plain values copied from the daemon, never a handle into its
//! state.

use rayfish::config::QuicEngine as CoreQuicEngine;
#[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
use rayfish::daemon::Done;
use rayfish::{config, ipc};
#[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
use rayfish::{hostname, identity};

/// Snapshot returned by `create` / `join`.
#[derive(uniffi::Record)]
pub struct NetworkInfo {
    pub name: String,
    pub node_id: String,
    pub ipv6: String,
    /// True when the join was queued for coordinator approval (no IP yet).
    pub pending: bool,
}

/// An encrypted identity backup and the public key it restores to.
#[derive(uniffi::Record)]
pub struct IdentityBackup {
    /// The base58 `enc1` blob. This is the secret: anyone holding it and the
    /// password holds the identity, so it belongs in a password manager or
    /// behind the file picker, never in a log or a share sheet preview.
    pub code: String,
    /// The identity the code restores to, for showing the user which one they
    /// just wrote out.
    pub public_key: String,
}

/// Three-state peer liveness, mirroring [`ipc::PeerState`]. `Idle` is not
/// "unreachable": on an on-demand node (which mobile always is) every link
/// self-closes after the idle timeout, so a reachable peer sits in `Idle` until
/// something dials it. Only `Offline` means a reach attempt recently failed.
#[derive(uniffi::Enum, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnState {
    Active,
    Idle,
    Offline,
}

impl From<ipc::PeerState> for PeerConnState {
    fn from(s: ipc::PeerState) -> Self {
        match s {
            ipc::PeerState::Active => Self::Active,
            ipc::PeerState::Idle => Self::Idle,
            ipc::PeerState::Offline => Self::Offline,
        }
    }
}

/// One peer in a network snapshot.
#[derive(Clone, uniffi::Record)]
pub struct PeerInfo {
    /// The peer's mesh IPv6, derived from its identity. The only address it has:
    /// the overlay carries no IPv4.
    pub ipv6: String,
    pub node_id: String,
    pub hostname: String,
    pub state: PeerConnState,
}

/// Whether the daemon has this network registered, for the UI's status dot.
///
/// A saved network the daemon has not registered yet still has to be listed.
/// Dropping it makes every network vanish for the seconds a cold start spends
/// restoring them, and makes a restore that never lands indistinguishable from a
/// network the user never joined. `ray status` has always shown these (its
/// `inactive_networks` block); this is the same thing for the phone.
#[derive(uniffi::Enum, Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetworkConnState {
    /// Registered by the daemon: the rest of this snapshot is live.
    Connected,
    /// Saved, restore still in flight and not yet failed once.
    Connecting,
    /// Saved but carrying nothing: either a restore that has failed at least
    /// once (see [`NetworkDetail::reason`]) or a deliberately stopped node.
    NotConnected,
}

/// A local folder/group used to organize networks on this device.
#[derive(uniffi::Record)]
pub struct NetworkGroupInfo {
    pub name: String,
    pub created_at: u64,
}

impl From<config::NetworkGroup> for NetworkGroupInfo {
    fn from(group: config::NetworkGroup) -> Self {
        Self {
            name: group.name,
            created_at: group.created_at.as_secs(),
        }
    }
}

/// One network this node belongs to, with its peers.
#[derive(uniffi::Record)]
pub struct NetworkDetail {
    pub name: String,
    pub ipv6: String,
    pub hostname: String,
    pub is_coordinator: bool,
    pub peers: Vec<PeerInfo>,
    pub state: NetworkConnState,
    /// The daemon's one-line reason for the last failed restore, when `state` is
    /// [`NetworkConnState::NotConnected`] because of one. `None` otherwise.
    pub reason: Option<String>,
    #[uniffi(default = 0)]
    pub pending_suggestions: u32,
    #[uniffi(default = false)]
    pub auto_accept_firewall: bool,
    #[uniffi(default = None)]
    pub group: Option<String>,
    #[uniffi(default = None)]
    pub created_at: Option<u64>,
}

/// Packet forwarding engine, applied when the node next starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum QuicEngine {
    Standalone,
    FqCodel,
}

impl From<CoreQuicEngine> for QuicEngine {
    fn from(engine: CoreQuicEngine) -> Self {
        match engine {
            CoreQuicEngine::Standalone => Self::Standalone,
            CoreQuicEngine::FqCodel => Self::FqCodel,
        }
    }
}

/// Health/addresses/networks snapshot for the UI.
#[derive(uniffi::Record)]
pub struct Status {
    pub running: bool,
    pub node_id: String,
    pub ipv6: String,
    pub peers: Vec<PeerInfo>,
    pub networks: Vec<NetworkDetail>,
    pub pending_networks: Vec<String>,
    /// The user identity peers connect to and invite: the primary device's
    /// endpoint. `None` while the node is stopped.
    pub identity: Option<String>,
    #[uniffi(default = [])]
    pub network_groups: Vec<NetworkGroupInfo>,
}

/// Which strangers may send connect requests and invitations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InboundPolicy {
    Anyone,
    /// Only peers that share a network with this node.
    Known,
    Nobody,
}

impl From<config::InboundPolicy> for InboundPolicy {
    fn from(policy: config::InboundPolicy) -> Self {
        match policy {
            config::InboundPolicy::Anyone => Self::Anyone,
            config::InboundPolicy::Known => Self::Known,
            config::InboundPolicy::Nobody => Self::Nobody,
        }
    }
}

impl From<InboundPolicy> for config::InboundPolicy {
    fn from(policy: InboundPolicy) -> Self {
        match policy {
            InboundPolicy::Anyone => Self::Anyone,
            InboundPolicy::Known => Self::Known,
            InboundPolicy::Nobody => Self::Nobody,
        }
    }
}

/// The inbound policy and the identities refused outright.
#[derive(uniffi::Record)]
pub struct InboundSettings {
    pub policy: InboundPolicy,
    pub blocked: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InvitationState {
    Pending,
    Accepted,
    Declined,
}

impl From<ipc::InvitationStatus> for InvitationState {
    fn from(status: ipc::InvitationStatus) -> Self {
        match status {
            ipc::InvitationStatus::Pending => Self::Pending,
            ipc::InvitationStatus::Accepted => Self::Accepted,
            ipc::InvitationStatus::Declined => Self::Declined,
        }
    }
}

/// An invitation a coordinator delivered to this node. The code stays in the
/// node: accepting by `id` is all the app needs.
#[derive(uniffi::Record)]
pub struct Invitation {
    pub id: String,
    pub network: String,
    pub coordinator: String,
    pub received_secs: u64,
    pub state: InvitationState,
}

impl From<ipc::InvitationInfo> for Invitation {
    fn from(info: ipc::InvitationInfo) -> Self {
        Self {
            id: info.id,
            network: info.network.into(),
            coordinator: info.coordinator.to_string(),
            received_secs: info.received,
            state: info.status.into(),
        }
    }
}

/// One network's liveness, for the health snapshot.
#[derive(uniffi::Record)]
pub struct NetworkHealth {
    pub name: String,
    pub connected: bool,
}

/// Lightweight health vitals for auto-telemetry. Cheap to build (reads a status
/// snapshot + the diagnostics counters); safe to call before `start`.
#[derive(uniffi::Record)]
pub struct HealthSnapshot {
    pub running: bool,
    pub network_count: u32,
    pub peers_online: u32,
    pub networks: Vec<NetworkHealth>,
    pub mesh_up: bool,
    pub node_id: String,
    pub mesh_ipv6: String,
    pub warn_count: u64,
    pub error_count: u64,
    pub recent_errors: Vec<String>,
}

/// One firewall rule as shown in the UI.
#[derive(uniffi::Record)]
pub struct FirewallRuleInfo {
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub port: String,
    pub peer: String,
    pub network: String,
    #[uniffi(default = None)]
    pub suggested_by: Option<String>,
}

/// Per-network firewall settings and pending coordinator suggestions.
#[derive(uniffi::Record)]
pub struct NetworkFirewallInfo {
    pub network: String,
    pub auto_accept: bool,
    pub pending_rules: Vec<FirewallRuleInfo>,
}

/// Current firewall posture and rules, for the UI.
#[derive(uniffi::Record)]
pub struct FirewallStateInfo {
    pub default_inbound: String,
    pub default_outbound: String,
    pub disabled: bool,
    pub rules: Vec<FirewallRuleInfo>,
    #[uniffi(default = false)]
    pub reject: bool,
    #[uniffi(default = [])]
    pub networks: Vec<NetworkFirewallInfo>,
}

/// A pending incoming file offer, for the notifications UI.
#[derive(uniffi::Record)]
pub struct FileOffer {
    pub id: u64,
    pub from: String,
    pub filename: String,
    pub size: u64,
    pub mime_type: String,
    /// True when the sender is one of this user's own paired devices. The UI
    /// auto-accepts these (own-device shares) without a manual tap.
    pub own_device: bool,
}

/// An outbound send still queued for a peer that hasn't taken the offer yet.
/// `id` is what [`Node::cancel_send`] takes; it is the outbox's own id, not a
/// transfer-registry id.
#[derive(uniffi::Record)]
pub struct QueuedSend {
    pub id: u64,
    /// The recipient's short endpoint id.
    pub peer: String,
    pub filename: String,
    pub size: u64,
}

/// Where a transfer is. A send is `Offered` until the peer accepts and starts
/// pulling the bytes: `send_file` returns once the offer lands, not once the file
/// has arrived, so `Done` on an outgoing transfer is the real "they have it".
#[derive(uniffi::Enum)]
pub enum TransferState {
    Offered,
    Transferring,
    Done,
    Failed,
}

/// One in-flight (or recently finished) file transfer, either direction.
#[derive(uniffi::Record)]
pub struct Transfer {
    pub id: u64,
    pub outgoing: bool,
    pub peer: String,
    pub filename: String,
    pub size: u64,
    pub transferred: u64,
    pub state: TransferState,
}

/// A pending request awaiting the user's decision: an incoming `ray connect`
/// friend request, or a network-join request on a network we coordinate.
#[derive(uniffi::Record)]
pub struct PendingRequest {
    pub short_id: String,
    pub hostname: Option<String>,
    pub waiting_secs: u64,
}

/// The outcome of following a `rayfish://` deep link, reflected in the UI.
#[derive(uniffi::Enum)]
pub enum LinkAction {
    Joined(NetworkInfo),
    Paired,
}

impl From<ipc::PendingRequestInfo> for PendingRequest {
    fn from(r: ipc::PendingRequestInfo) -> Self {
        Self {
            short_id: r.short_id,
            hostname: r.hostname,
            waiting_secs: r.waiting_secs,
        }
    }
}

impl From<QuicEngine> for CoreQuicEngine {
    fn from(engine: QuicEngine) -> Self {
        match engine {
            QuicEngine::Standalone => Self::Standalone,
            QuicEngine::FqCodel => Self::FqCodel,
        }
    }
}
