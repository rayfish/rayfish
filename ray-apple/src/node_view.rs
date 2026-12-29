//! The app gets plain values copied from the daemon, never a handle into its
//! state.

use rayfish::config;
use rayfish::config::settings::GlobalKey;
use rayfish::daemon::{FileQueues, OpResult};
use rayfish::ipc::{self, InvitationInfo, InvitationStatus, TransferFileState};

#[derive(uniffi::Record)]
pub struct NodeStatus {
    pub mesh: NodeMeshStatus,
    pub requests: NodeRequestStatus,
    pub files: Vec<IncomingFile>,
    pub ssh: NodeSshStatus,
    pub services: NodeServiceStatus,
    pub exit_nodes: Vec<ExitNodeNetwork>,
    pub file_auto_accept_peers: Vec<String>,
    pub inbound: NodeInboundStatus,
}

#[derive(uniffi::Record)]
pub struct NetworkGroup {
    pub name: String,
    pub created_at: u64,
}

#[derive(uniffi::Record)]
pub struct NodeMeshStatus {
    pub active: bool,
    pub ipv6: String,
    pub networks: Vec<Network>,
    pub network_groups: Vec<NetworkGroup>,
}

#[derive(uniffi::Record)]
pub struct NodeRequestStatus {
    pub pending_requests: Vec<JoinRequest>,
    pub identity: Option<String>,
    pub connection_requests: Vec<ConnectionRequest>,
}

/// Who may ask this node for a connection, and what coordinators sent it.
#[derive(uniffi::Record)]
pub struct NodeInboundStatus {
    pub policy: InboundPolicy,
    pub blocked: Vec<String>,
    pub invitations: Vec<Invitation>,
}

/// Which strangers may send connect requests and invitations.
#[derive(Clone, Copy, uniffi::Enum)]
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

#[derive(uniffi::Enum)]
pub enum InvitationState {
    Pending,
    Accepted,
    Declined,
}

impl From<InvitationStatus> for InvitationState {
    fn from(status: InvitationStatus) -> Self {
        match status {
            InvitationStatus::Pending => Self::Pending,
            InvitationStatus::Accepted => Self::Accepted,
            InvitationStatus::Declined => Self::Declined,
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

#[derive(uniffi::Record)]
pub struct NodeSshStatus {
    pub enabled: bool,
    pub rules: Vec<SshRule>,
}

#[derive(uniffi::Record)]
pub struct NodeServiceStatus {
    pub dns_enabled: bool,
    pub mdns_enabled: bool,
    pub mdns_active: bool,
    pub v4_bridge_enabled: bool,
    pub quic_fq_codel: bool,
}

#[derive(uniffi::Record)]
pub struct ExitNodeNetwork {
    pub network: String,
    pub using: Option<String>,
    pub available: Vec<String>,
    pub refused: Vec<String>,
    pub problem: Option<String>,
}

#[derive(uniffi::Record)]
pub struct ManagedMachine {
    pub identity: String,
    pub hostname: String,
    pub ipv6: String,
    pub state: String,
    pub networks: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct ConnectionRequest {
    pub id: String,
    pub hostname: Option<String>,
    pub waiting_secs: u64,
}

#[derive(uniffi::Enum)]
pub enum IncomingFileState {
    Pending,
    Transferring,
    Received,
}

#[derive(uniffi::Record)]
pub struct IncomingFile {
    pub id: u64,
    pub peer: String,
    pub filename: String,
    pub size: u64,
    pub transferred: u64,
    pub state: IncomingFileState,
    pub destination: Option<String>,
}

#[derive(Clone, Copy, uniffi::Enum)]
pub enum GlobalSetting {
    Dns,
    Mdns,
    Ssh,
    /// On selects FQ-CoDel scheduling, off standalone forwarding.
    /// Applies when the endpoint next binds.
    QuicFqCodel,
}

#[derive(uniffi::Record)]
pub struct Network {
    pub name: String,
    pub hostname: String,
    pub ipv6: String,
    pub role: String,
    pub peers: Vec<Peer>,
    pub pending_suggestions: u32,
    pub auto_accept_firewall: bool,
    pub group: Option<String>,
}

#[derive(uniffi::Record)]
pub struct Peer {
    pub identity: String,
    pub hostname: String,
    pub ipv6: String,
    pub state: String,
    pub latency_ms: Option<u32>,
    pub is_own_device: bool,
    /// Short description of a connection quality problem, shown as a tooltip.
    pub connection_issue: Option<String>,
}

#[derive(uniffi::Record)]
pub struct SshRule {
    pub network: String,
    pub peer: String,
    pub users: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct JoinRequest {
    pub network: String,
    pub id: String,
    pub hostname: Option<String>,
    pub waiting_secs: u64,
}

#[derive(uniffi::Record)]
pub struct FirewallRule {
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub port: String,
    pub peer: String,
    pub network: String,
    pub suggested_by: Option<String>,
}

#[derive(uniffi::Record)]
pub struct NetworkFirewall {
    pub network: String,
    pub auto_accept: bool,
    pub pending_rules: Vec<FirewallRule>,
}

#[derive(uniffi::Record)]
pub struct FirewallState {
    pub default_inbound: String,
    pub default_outbound: String,
    pub reject: bool,
    pub disabled: bool,
    pub rules: Vec<FirewallRule>,
    pub networks: Vec<NetworkFirewall>,
}

pub(super) fn firewall_rule(rule: ipc::FirewallRuleView) -> FirewallRule {
    FirewallRule {
        direction: rule.direction.to_string(),
        action: rule.action.to_string(),
        protocol: rule.protocol.to_string(),
        port: rule.port,
        peer: rule.peer,
        network: rule.network,
        suggested_by: rule.suggested_by,
    }
}

pub(super) fn incoming_files(queues: FileQueues) -> Vec<IncomingFile> {
    queues
        .incoming
        .into_iter()
        .map(|file| IncomingFile {
            id: file.id,
            peer: file.from,
            filename: file.filename,
            size: file.size,
            transferred: 0,
            state: IncomingFileState::Pending,
            destination: None,
        })
        .chain(queues.transfers.into_iter().filter_map(|file| {
            (!file.outgoing
                && matches!(
                    file.state,
                    TransferFileState::Transferring | TransferFileState::Done
                ))
            .then_some(IncomingFile {
                id: file.id,
                peer: file.peer,
                filename: file.filename,
                size: file.size,
                transferred: file.transferred,
                state: if matches!(file.state, TransferFileState::Done) {
                    IncomingFileState::Received
                } else {
                    IncomingFileState::Transferring
                },
                destination: file
                    .destination
                    .map(|path| path.to_string_lossy().into_owned()),
            })
        }))
        .collect()
}

/// The invitations in a status snapshot. An unreadable inbox shows none
/// rather than failing the whole status, which would blank the app.
pub(super) fn invitations(listed: OpResult<Vec<InvitationInfo>>) -> Vec<Invitation> {
    match listed {
        Ok(invitations) => invitations
            .into_iter()
            .map(|invitation| Invitation {
                id: invitation.id,
                network: invitation.network.into(),
                coordinator: invitation.coordinator.to_string(),
                received_secs: invitation.received,
                state: invitation.status.into(),
            })
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "could not read invitations");
            Vec::new()
        }
    }
}

impl From<GlobalSetting> for GlobalKey {
    fn from(setting: GlobalSetting) -> Self {
        match setting {
            GlobalSetting::Dns => Self::Dns,
            GlobalSetting::Mdns => Self::Mdns,
            GlobalSetting::Ssh => Self::Ssh,
            GlobalSetting::QuicFqCodel => Self::QuicEngine,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AppleError;
    use rayfish::daemon::OpError;
    use rayfish::ipc::TransferFileState;
    use std::path::PathBuf;

    #[test]
    fn unreadable_invitations_leave_the_status_usable() {
        let failed = Err(OpError::msg("parsing invitations.toml"));
        assert!(invitations(failed).is_empty());
    }

    #[test]
    fn command_errors_keep_the_daemon_message() {
        assert!(matches!(
            AppleError::from(OpError::msg("denied")),
            AppleError::Network(message) if message == "denied"
        ));
    }

    #[test]
    fn file_status_includes_offers_and_active_or_successful_receives() {
        use rayfish::ipc::{PendingFileInfo, TransferFileInfo};

        let files = incoming_files(FileQueues {
            incoming: vec![PendingFileInfo {
                id: 1,
                from: "sender".into(),
                filename: "offer.txt".into(),
                size: 8,
                mime_type: "text/plain".into(),
                own_device: false,
            }],
            outbox: Vec::new(),
            transfers: vec![
                TransferFileInfo {
                    error: None,
                    id: 2,
                    outgoing: false,
                    peer: "sender".into(),
                    filename: "received.txt".into(),
                    size: 8,
                    transferred: 8,
                    state: TransferFileState::Done,
                    destination: Some(PathBuf::from("/path/to/work/received.txt")),
                },
                TransferFileInfo {
                    error: None,
                    id: 5,
                    outgoing: false,
                    peer: "sender".into(),
                    filename: "moving.txt".into(),
                    size: 8,
                    transferred: 4,
                    state: TransferFileState::Transferring,
                    destination: None,
                },
                TransferFileInfo {
                    error: None,
                    id: 3,
                    outgoing: true,
                    peer: "receiver".into(),
                    filename: "sent.txt".into(),
                    size: 8,
                    transferred: 8,
                    state: TransferFileState::Done,
                    destination: None,
                },
                TransferFileInfo {
                    error: None,
                    id: 4,
                    outgoing: false,
                    peer: "sender".into(),
                    filename: "failed.txt".into(),
                    size: 8,
                    transferred: 0,
                    state: TransferFileState::Failed,
                    destination: None,
                },
            ],
        });
        assert_eq!(files.len(), 3);
        assert!(matches!(files[0].state, IncomingFileState::Pending));
        assert_eq!(files[1].filename, "received.txt");
        assert!(matches!(files[1].state, IncomingFileState::Received));
        assert_eq!(
            files[1].destination.as_deref(),
            Some("/path/to/work/received.txt")
        );
        assert_eq!(files[2].filename, "moving.txt");
        assert_eq!(files[2].transferred, 4);
        assert!(matches!(files[2].state, IncomingFileState::Transferring));
    }
}
