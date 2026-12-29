use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
#[cfg(unix)]
use std::io::IoSlice;
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use iroh::{EndpointAddr, EndpointId};
use iroh_tickets::{ParseError as TicketParseError, Ticket};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(unix)]
use tokio::io::Interest;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
#[cfg(windows)]
use tokio::time::Instant;
use tokio_util::codec::{Decoder, Encoder, Framed, LengthDelimitedCodec};
#[cfg(windows)]
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID};

use crate::{
    Action, Direction, GroupMode, NetworkKey, NodeKey, Protocol, SuggestedFirewall, TransportMode,
};

fn default_mesh_ssh_port() -> u16 {
    22
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcMessage {
    // Requests
    Create {
        mode: GroupMode,
        name: Option<String>,
        hostname: Option<String>,
        transport: Option<TransportMode>,
    },
    Join {
        network_key: String,
        name: Option<String>,
        hostname: Option<String>,
        transport: Option<TransportMode>,
        /// One-time invite secret to present for invite-gated admission. When set,
        /// `coordinator` is dialed directly (no pkarr lookup).
        #[serde(default)]
        invite: Option<Vec<u8>>,
        /// Coordinator endpoint id to dial directly when joining via an invite.
        #[serde(default)]
        coordinator: Option<EndpointId>,
        /// Auto-install coordinator-suggested firewall rules on this network
        /// without a manual review queue (`--auto-accept-firewall`).
        #[serde(default, alias = "allow_trusted")]
        auto_accept_firewall: bool,
        /// Auto-accept incoming file offers from our own paired devices on this
        /// network (`--auto-accept-files`).
        #[serde(default)]
        auto_accept_files: bool,
    },
    Leave {
        name: String,
    },
    /// Rename a saved network on this node only (`ray rename`). Like a join
    /// alias, the name is local: peers and the signed blob keep their own.
    /// Mutating (root/operator).
    RenameNetwork {
        network: String,
        new_name: String,
    },
    Nuke {
        name: String,
        force: bool,
    },
    /// Coordinator-only: remove a member from a closed network. Prunes it from the
    /// roster + approved list, republishes the signed blob, and disconnects it
    /// mesh-wide. `peer` is a hostname / mesh IP / short id of a current member.
    ///
    /// Membership follows the user identity, so naming one device removes every
    /// row that user holds. When that set is larger than one row, an unconfirmed
    /// request is answered with [`IpcMessage::KickConfirm`] listing what would
    /// go, and the CLI asks before sending the same request with `confirm` set.
    /// Defaulted to `false` so a request from a CLI that predates the field is
    /// held at the confirmation step rather than silently kicking a whole user.
    Kick {
        network: String,
        peer: String,
        #[serde(default)]
        confirm: bool,
    },
    Status,
    /// Build a diagnostic bundle (logs + metrics + sanitized status) on disk and
    /// return its path plus a pre-filled GitHub issue title/body. Open to any
    /// local user, like `Status`.
    Report,
    /// Read the daemon's rolling log files. `since` keeps only lines newer than
    /// that long ago (`None` = everything since the last daily rotation);
    /// `follow` keeps the stream open and forwards new lines as they land.
    ///
    /// The only multi-frame reply in the protocol: the daemon answers with a
    /// run of [`IpcMessage::LogChunk`]s, terminated by [`IpcMessage::Ok`] when
    /// `follow` is false and never terminated when it is true (the client hangs
    /// up instead). Open to any local user, like `Status`.
    Logs {
        #[serde(default)]
        since: Option<Duration>,
        #[serde(default)]
        follow: bool,
    },
    Shutdown,
    /// Activate the VPN: bring the TUN interface up, configure system DNS, and
    /// reconnect all saved networks. Handled by the already-running daemon, so
    /// no root privileges are needed on the client. An optional `hostname` sets
    /// the personal default hostname used for future creates/joins.
    Up {
        #[serde(default)]
        hostname: Option<String>,
    },
    /// Put the daemon on standby: tear down active network connections, revert
    /// system DNS, and bring the TUN interface down. The daemon process keeps
    /// running so it can be reactivated with `Up`.
    Down,
    FirewallAdd {
        direction: Direction,
        action: Action,
        protocol: Protocol,
        port: Option<String>,
        peer: Option<String>,
        #[serde(default)]
        network: Option<String>,
    },
    FirewallRemove {
        index: usize,
    },
    FirewallShow,
    /// `ray firewall test`: how the local firewall would treat a new packet from
    /// (`In`) or to (`Out`) `peer`, and what decided it. Nothing is sent and no
    /// conntrack state is recorded. `peer` is resolved like `FirewallAdd`'s, and
    /// only on `network` when one is given. `port` is `None` for ICMP. Open
    /// read, like `FirewallShow`.
    FirewallTest {
        peer: String,
        direction: Direction,
        protocol: Protocol,
        port: Option<u16>,
        #[serde(default)]
        network: Option<String>,
    },
    /// Coordinator-only: replace the network's suggested firewall rules and
    /// republish the signed blob. Authority comes from holding the network's
    /// secret key; works on any network (suggestions are advisory).
    FirewallSuggest {
        network: String,
        suggestions: SuggestedFirewall,
    },
    /// Read the current suggested firewall rules for a network (open, like other
    /// reads). Used by `ray firewall suggest` (read-modify-write) and `ray apply`.
    FirewallSuggestions {
        network: String,
    },
    /// Read the suggested rules queued for manual review on a network (a node that
    /// did not opt into `--auto-accept-firewall`). Open read, like `FirewallShow`.
    FirewallPending {
        network: String,
    },
    /// Accept the queued suggested rules for a network: install them (replacing
    /// the prior `Network(net)` set) and clear the queue.
    FirewallAccept {
        network: String,
    },
    /// Discard the queued suggested rules for a network without installing them.
    FirewallDeny {
        network: String,
    },
    /// Resolve individual queued suggestions (from the interactive picker):
    /// install the `accept` views and drop both `accept`+`deny` from the queue.
    /// Matching is by view value, so it's robust to queue reordering.
    FirewallResolveSuggestions {
        network: String,
        accept: Vec<FirewallRuleView>,
        deny: Vec<FirewallRuleView>,
    },
    /// Add (`allow=true`) or remove (`allow=false`) a peer from a network's SSH
    /// allow list. `peer` is a resolved peer EndpointId (hex) or `"*"` (any peer
    /// on the network). `users` are the local accounts the peer may log in as on
    /// allow (empty = any non-root user, `"*"` = any incl. root); ignored on
    /// deny, which drops the peer's rule. `ray firewall ssh allow|deny <net> <peer>`.
    FirewallSshAllow {
        network: String,
        peer: String,
        #[serde(default)]
        users: Vec<String>,
        allow: bool,
    },
    /// Read the SSH server state + per-network allow lists (open read).
    FirewallSshShow,
    /// Add (`allow=true`) or remove (`allow=false`) a peer from a network's
    /// exit-node allow list (`ray exit-node allow|disallow <net> <peer>`). `peer`
    /// is a resolved peer identity (hex) or `"*"` (any member). A non-empty list
    /// makes this node offer itself as an exit node and gates real forwarding;
    /// the daemon also advertises the offer in the signed blob. Mutating.
    ExitNodeAllow {
        network: String,
        peer: String,
        allow: bool,
    },
    /// Select (`peer = Some`) or clear (`peer = None`) the exit node this node
    /// routes all non-mesh traffic through (`ray exit-node use|none <net>`).
    /// `peer` is a hostname / mesh IP / short id, validated against the roster
    /// (must advertise `exit_node`). Mutating; takes effect on the next `ray up`.
    ExitNodeUse {
        network: String,
        peer: Option<String>,
    },
    /// Read exit-node state: this node's own offer (allow list) and selection per
    /// network, plus which roster peers advertise `exit_node` (open read).
    ExitNodeStatus {
        network: Option<String>,
    },
    /// Read the IPv4 listener bridge's state (`ray v4-bridge`, open read).
    V4BridgeShow,
    SetHostname {
        network: String,
        hostname: String,
    },
    /// Bind a local, per-network alias to a user/device identity (`ray alias set`).
    /// Node-local only: never rides the signed blob. `identity` is already
    /// canonicalized to the string `ray identityof` prints. Mutating (root/operator).
    AliasSet {
        network: String,
        identity: String,
        alias: String,
    },
    /// Remove a local alias by its name (`ray alias rm`). Mutating.
    AliasRemove {
        network: String,
        alias: String,
    },
    /// List a network's local aliases (`ray alias list`). Open read.
    AliasList {
        network: String,
    },
    /// Response to `AliasList`: `alias name -> identity string`.
    AliasListResponse {
        aliases: BTreeMap<String, String>,
    },
    /// Create a local network group/folder (`ray group create`). Mutating.
    GroupCreate {
        name: String,
    },
    /// Rename a local network group/folder (`ray group rename`). Mutating.
    GroupRename {
        name: String,
        new_name: String,
    },
    /// Delete a local network group/folder (`ray group delete`), leaving its
    /// networks ungrouped. Mutating.
    GroupDelete {
        name: String,
    },
    /// List local network groups in display order (`ray group list`). Open read.
    GroupList,
    /// Response to `GroupList`.
    GroupListResponse {
        groups: Vec<NetworkGroup>,
    },
    SendFile {
        path: String,
        peer: String,
    },
    /// Internal daemon request after a Windows in-band upload has been staged.
    /// This frame is generated inside the daemon and must be rejected at the IPC
    /// wire boundary; it is never a client-authorized file-transfer request.
    SendFileStaged {
        path: String,
        filename: String,
        peer: String,
    },
    /// Send a file to a peer, passing the already-open file as an SCM_RIGHTS
    /// descriptor on the same connection (see [`send_with_fd`]). The client
    /// opens the file with its own privileges, so filesystem permissions and
    /// macOS TCC grants apply to the caller, not to the root daemon. `SendFile`
    /// stays for frontends that cannot pass descriptors.
    SendFileFd {
        filename: String,
        peer: String,
    },
    /// Windows named-pipe file transfer. The path never crosses IPC; the daemon
    /// receives the bytes into a server-created temporary file.
    SendFileBegin {
        filename: String,
        peer: String,
        /// Initial metadata hint; stream completion is determined by the EOF
        /// `SendFileChunk { done: true }` frame because the file may change.
        size: u64,
    },
    /// A data chunk. The terminal frame has `done=true` and an empty payload;
    /// declared metadata size is not used to decide stream completion.
    SendFileChunk {
        data: Vec<u8>,
        done: bool,
    },
    ListFiles,
    /// Cancel an outbound send in the outbox (`ray files cancel <id>`): one
    /// still waiting for its peer, or one the peer has not confirmed.
    CancelSend {
        id: u64,
    },
    /// Cancel an outgoing transfer that has already been offered or started.
    CancelTransfer {
        id: u64,
    },
    AcceptFile {
        id: u64,
        output: Option<String>,
    },
    /// Decline a pending inbound offer (`ray files reject <id>`). Local only:
    /// the entry leaves the queue and nothing is sent to the sender, so their
    /// offer is left unpulled exactly as if it had been ignored.
    RejectFile {
        id: u64,
    },
    StartPairing,
    PairWithDevice {
        endpoint_id: EndpointId,
        secret: Vec<u8>,
    },
    /// List this user's paired devices (enumerated from the network rosters).
    /// Reply: [`IpcMessage::PairedDevices`].
    ListPairedDevices,
    /// Create an encrypted identity backup in the daemon-owned config tree.
    /// This is a mutation because it releases the local identity to an
    /// authorized caller, wrapped by the caller-supplied password.
    BackupIdentity {
        password: Option<String>,
        onepassword: bool,
    },
    /// Restore an encrypted identity backup into the daemon-owned config tree.
    RestoreIdentity {
        backup: String,
        password: Option<String>,
    },
    /// Revoke one of this user's paired devices (`ray unpair`). Primary-only.
    /// Saves the revocation, nullifies the device's cert in the signed blob of
    /// every network this node coordinates and severs it there, then tells the
    /// device to wipe its own cert until it confirms. Reply: [`IpcMessage::Ok`] /
    /// [`IpcMessage::Error`].
    Unpair {
        /// Device identifier: hostname, mesh IP, short id, or full endpoint id.
        device: String,
    },
    /// Creates a controller ticket for enrolling one or more machines.
    MachineEnrollmentCreate {
        expires_in: Duration,
        reusable: bool,
    },
    /// Lists controller tickets and their current status.
    MachineEnrollmentList,
    /// Revokes a controller ticket.
    MachineEnrollmentRevoke {
        credential: EnrollmentCredentialSelector,
    },
    /// Enrolls this machine with the controller identified by `ticket`.
    EnrollController {
        ticket: EnrollmentTicket,
    },
    /// Lists controllers authorized to manage this machine.
    ControllerList,
    /// Revokes one controller, or all controllers when `identity` is absent.
    ControllerRevoke {
        identity: Option<ControllerSelector>,
    },
    /// Lists machines enrolled with this controller.
    ManagedMachines {
        probe: bool,
    },
    /// Removes one enrolled machine from this controller.
    ManagedMachineForget {
        machine: ManagedMachineSelector,
    },
    /// Confirms an existing remote controller grant and issues its recovery receipt.
    ManagedMachineConfirm {
        machine: EndpointId,
    },
    /// Asks an enrolled machine to join a network.
    DelegatedJoin {
        machine: ManagedMachineSelector,
        network: NetworkName,
        hostname: Option<MachineHostname>,
        auto_accept_firewall: bool,
        auto_accept_files: bool,
    },
    /// Asks an enrolled machine to leave a network.
    DelegatedLeave {
        machine: ManagedMachineSelector,
        network: NetworkName,
    },
    /// Replace the apply-managed mesh SSH grants on an enrolled machine.
    DelegatedSshApply {
        machine: EndpointId,
        network: NetworkName,
        grants: BTreeMap<String, Vec<String>>,
    },
    /// Authorize a local user (by UID) to control the daemon without root, the
    /// way `tailscale up --operator` does. Root-only.
    SetOperator {
        uid: u32,
    },
    /// Mint an invite for a closed network (coordinator / network-key holder only).
    InviteCreate {
        network: String,
        expires_secs: u64,
        /// Hostname the coordinator assigns authoritatively on redemption
        /// (single-use only; rejected together with `reusable`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        /// Mint a reusable (multi-use, expiring) key that rides the signed blob,
        /// so any network-key holder can admit. Hostname is not authoritative.
        #[serde(default)]
        reusable: bool,
    },
    /// Deliver an invite privately to `recipient` for a network this node
    /// coordinates (`ray apply --invite-missing`). Queued while unreachable.
    InviteDeliver {
        network: NetworkName,
        recipient: EndpointId,
    },
    /// `ray invitations`: received private invitations, metadata only. Open
    /// read.
    Invitations,
    /// `ray invitations accept <id>`: join the invitation's network.
    InvitationAccept {
        id: String,
        hostname: Option<MachineHostname>,
    },
    /// `ray invitations decline <id>`: refuse it and block the sender.
    InvitationDecline {
        id: String,
    },
    /// List invites for a network (coordinator-only).
    InviteList {
        network: String,
    },
    /// Revoke an unused invite by id (coordinator-only).
    InviteRevoke {
        network: String,
        id: String,
    },
    /// List peers awaiting live approval on a closed network (coordinator-only).
    Requests {
        network: String,
    },
    /// Admit a pending peer by short id (coordinator-only).
    AcceptRequest {
        network: String,
        id: String,
    },
    /// Drop a pending peer's join request by short id (coordinator-only).
    DenyRequest {
        network: String,
        id: String,
    },
    /// Coordinator-only: grant the per-network secret key to a member, making it
    /// a co-coordinator (can publish / suggest firewall rules). Queues for
    /// delivery when the peer is not currently connected.
    AdminAdd {
        network: String,
        identity: String,
    },
    /// Coordinator-only: cancel a queued admin grant that has not yet been
    /// delivered.
    AdminCancel {
        network: String,
        identity: String,
    },
    /// List the identities this coordinator has granted the network key to
    /// (plus itself and any queued grants). Open read.
    AdminList {
        network: String,
    },
    /// `ray connect <identity>`: request a direct 2-peer connection. Dials the
    /// identity (or a LAN sighting) on the connect ALPN and waits for the
    /// recipient's approval.
    Connect {
        peer: String,
        hostname: Option<String>,
    },
    /// `ray connections`: list pending incoming connect requests. Open read.
    Connections,
    /// `ray connections approve <id>`: approve a pending connect request by short
    /// id, minting a 2-peer network with the requester pre-approved.
    ApproveConnection {
        id: String,
    },
    /// `ray connect deny <id>`: drop a pending connect request and block the
    /// requester on the connect channel.
    ConnectDeny {
        id: String,
    },
    /// Drop a pending connect request without blocking the requester, for apps
    /// that have no way to unblock. Mutation.
    ConnectReject {
        id: String,
    },
    /// `ray connect cancel <peer>`: stop retrying an outgoing connect request.
    /// `peer` is the peer's identity or a prefix of it.
    ConnectCancel {
        peer: String,
    },
    /// `ray mdns scan`: list rayfish nodes seen on the LAN over mDNS. A sighting
    /// is not a relationship, so this is an open read.
    /// Reply: [`IpcMessage::LanPeersList`].
    ListLanPeers,
    /// `ray ping <peer>`: active liveness probe. Resolves `peer`, sends `count`
    /// echo probes over the mesh connection, and returns per-probe RTTs. Open
    /// read, like `Status`.
    Ping {
        peer: String,
        count: u32,
        interval_ms: u64,
    },
    /// `ray netcheck`: local endpoint diagnostics (bound port, home relay,
    /// reachability). Open read.
    Netcheck,
    /// Set one settings key (`config::settings`), whatever store backs it: the
    /// daemon dispatches on the key's scope, so this one variant serves
    /// `ray config set`, `ray mdns`, `ray auto-update`, `ray firewall
    /// on|off|reject|default`, `ray firewall ssh on|off` and `ray files
    /// download-dir|download-user`. `value` is the raw word; the registry parses
    /// it.
    ///
    /// Routed through the daemon rather than written client-side so the write
    /// always lands in the config dir the daemon reads: on non-Linux,
    /// `config_dir()` comes from the process environment, so a client-side write
    /// from a different `HOME` than the service's would silently miss it.
    /// Mutation (root/operator).
    ConfigSet {
        key: NodeKey,
        value: String,
        /// Only meaningful for list-valued global keys (`relay`,
        /// `discovery-dns`, `dns-upstreams`): append when unset, replace the
        /// whole list when set. Firewall- and network-scoped keys ignore it,
        /// since none of those keys are list-valued today.
        #[serde(default)]
        replace: bool,
    },
    /// Reset a global config key to its default (`ray config unset`). Mutation.
    ConfigUnset {
        key: NodeKey,
    },
    /// Read global config keys (`ray config get`), answered with `ConfigValues`.
    /// `key = None` returns every key. Open read, like `Status` — routed through
    /// the daemon so reads and writes agree on which config dir is authoritative.
    ConfigGet {
        key: Option<NodeKey>,
    },
    /// Set one per-network setting (`networks/<name>.toml`). The key type is
    /// what keeps a global or firewall key out of a network file; an empty
    /// `value` resets the key to its default, matching `ConfigUnset`.
    NetConfigSet {
        network: String,
        key: NetworkKey,
        value: String,
    },
    /// Read per-network settings. `key: None` returns every `net.` key. Open
    /// read, like `ConfigGet` and `FirewallShow`.
    NetConfigGet {
        network: String,
        key: Option<NetworkKey>,
    },

    // Responses
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
    /// Answer to an unconfirmed [`IpcMessage::Kick`] that would remove more than
    /// one roster row: every row the kick would take, for the CLI to print
    /// before it asks. Nothing has been removed when this is sent.
    KickConfirm {
        network: String,
        /// The row the caller's argument resolved to, for the prompt's wording.
        display: String,
        targets: Vec<KickTarget>,
    },
    Created {
        name: String,
        network_key: EndpointId,
        my_ipv6: Ipv6Addr,
    },
    Joined {
        name: String,
        my_ipv6: Ipv6Addr,
    },
    StatusResponse(NodeStatus),
    /// Reply to `Ping`. `probes` holds one entry per probe attempt, in order:
    /// the measured round-trip in milliseconds, or `None` if no reply was
    /// observed. `probe_details` distinguishes timeouts from local failures.
    PingResponse {
        /// Resolved display name for the peer (hostname if known, else short id).
        peer_name: String,
        conn_type: ConnType,
        remote_addr: Option<String>,
        /// Network whose connection the probes traversed.
        network: String,
        probes: Vec<Option<f64>>,
        /// Per-probe observations, in the same order as `probes`. Empty from
        /// older daemons. The top-level path fields above remain a final
        /// snapshot for compatibility; they must not label individual probes.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        probe_details: Vec<PingProbeDetails>,
    },
    /// Reply to `Netcheck`. Local endpoint diagnostics. Fields the underlying
    /// iroh API does not reliably expose are left `None` rather than guessed.
    NetcheckResponse {
        /// Bound UDP port of the shared endpoint.
        bound_port: u16,
        /// True when the bound port is the fixed `RAYFISH_LISTEN_PORT` (manually
        /// forwardable); false when the daemon fell back to an ephemeral port.
        port_is_fixed: bool,
        /// Home relay URL the endpoint currently prefers.
        home_relay: Option<String>,
        /// Round-trip to the home relay, if measurable.
        relay_latency_ms: Option<f64>,
        /// Observed public IPv4 / mapped address, if known.
        public_ipv4: Option<String>,
        /// Observed public IPv6 address, if known.
        public_ipv6: Option<String>,
        /// Whether UDP appears to work (the endpoint has a usable direct path).
        udp: bool,
    },
    /// The device's local firewall (reply to `FirewallShow`). Structured so the
    /// CLI renders it with color on the *user's* TTY and serializes it for
    /// `--json`.
    FirewallState {
        /// Default action for inbound traffic that matches no explicit rule.
        /// (Inbound ICMP is always allowed-by-default regardless of this.)
        default_inbound: Action,
        /// Default action for outbound traffic that matches no explicit rule.
        default_outbound: Action,
        /// "Fail fast" REJECT mode (opt-in, default off): when on, denied packets
        /// get a TCP RST / ICMP-unreachable reply instead of a silent drop.
        #[serde(default)]
        reject: bool,
        /// Global kill switch (`ray firewall off`). When true the firewall is not
        /// enforcing: every packet is allowed regardless of rules/defaults.
        #[serde(default)]
        disabled: bool,
        rules: Vec<FirewallRuleView>,
    },
    /// Reply to `FirewallTest`.
    FirewallTestResult {
        /// The peer's hostname, or its short id when it has none.
        peer_name: String,
        /// The identity the rules were matched against, as a short id: inbound,
        /// a paired device's user identity; outbound, the device itself.
        identity: String,
        action: Action,
        /// The rule that decided, with its index in `FirewallState::rules` (its
        /// `ray firewall show` number). `None` when a default decided, or the
        /// firewall is off.
        rule_index: Option<usize>,
        rule: Option<FirewallRuleView>,
        /// The firewall is off (`ray firewall off`): every packet passes.
        disabled: bool,
        /// Denied with REJECT mode on: answered instead of dropped.
        reject: bool,
        /// Denied by the inbound default, which still admits return traffic of
        /// a connection this device opened.
        return_traffic: bool,
        /// Networks this node shares with the peer, the ones a network-scoped
        /// rule can match on.
        networks: Vec<String>,
        /// Whether the peer is connected. When it is not, `networks` comes from
        /// the rosters: the networks it would share on connecting.
        connected: bool,
    },
    /// Current suggested firewall rules for a network (reply to
    /// `FirewallSuggestions`).
    FirewallSuggestionsResponse {
        suggestions: SuggestedFirewall,
    },
    /// Materialized suggested rules queued for manual review on a network (reply
    /// to `FirewallPending`). The CLI renders these as an interactive picker on a
    /// TTY, or a static table otherwise.
    FirewallPendingResponse {
        network: String,
        rules: Vec<FirewallRuleView>,
    },
    /// Embedded mesh SSH state (reply to `FirewallSshShow`): whether the server
    /// is enabled, and each network's allow list.
    FirewallSshState {
        enabled: bool,
        #[serde(default = "default_mesh_ssh_port")]
        port: u16,
        /// `(network, allow-entries)` for networks with at least one rule.
        networks: Vec<(String, Vec<SshAllowView>)>,
    },
    /// Exit-node state (reply to `ExitNodeStatus`): one entry per network.
    ExitNodeState {
        networks: Vec<ExitNodeStatusView>,
    },
    /// IPv4 listener bridge state (reply to `V4BridgeShow`).
    V4BridgeState(V4BridgeView),
    FileList {
        files: Vec<PendingFileInfo>,
        /// Outbound sends queued for delivery (peer offline). Absent on daemons
        /// that predate queued sends.
        #[serde(default)]
        outbox: Vec<OutboxFileInfo>,
        /// In-flight and recently finished transfers.
        #[serde(default)]
        transfers: Vec<TransferFileInfo>,
    },
    PairingTicket {
        ticket: String,
    },
    PairingComplete {
        user_identity: EndpointId,
    },
    /// This user's paired devices (reply to `ListPairedDevices`).
    PairedDevices {
        devices: Vec<PairedDeviceInfo>,
    },
    /// Returns a newly created machine-enrollment ticket.
    MachineEnrollmentCreated {
        id: EnrollmentCredentialId,
        ticket: EnrollmentTicket,
        expires_at: UnixTimestampSecs,
        reusable: bool,
    },
    /// Returns controller tickets and their current status.
    MachineEnrollments {
        enrollments: Vec<MachineEnrollmentInfo>,
    },
    /// Returns controllers authorized to manage this machine.
    Controllers {
        controllers: Vec<ControllerInfo>,
    },
    /// Returns machines enrolled with this controller.
    ManagedMachinesResponse {
        machines: Vec<ManagedMachineInfo>,
    },
    /// Encrypted identity backup returned by [`IpcMessage::BackupIdentity`].
    IdentityBackup {
        code: String,
        public_key: String,
    },
    /// Nodes seen on the LAN over mDNS (reply to `ListLanPeers`).
    LanPeersList {
        peers: Vec<LanPeerInfo>,
        /// `false` when mDNS is off, so the client can say so instead of
        /// reporting an empty LAN.
        mdns_enabled: bool,
    },
    /// One piece of a streamed log response (reply to [`IpcMessage::Logs`]).
    /// Raw bytes, not lines: the daemon splits on whatever boundary keeps a
    /// frame under [`MAX_FRAME_LEN`], so a chunk is only meaningful when the
    /// run is concatenated in order.
    LogChunk {
        data: Vec<u8>,
    },
    /// A diagnostic bundle was written to `path` (a `.tgz`, owned by the caller).
    /// `issue_title`/`issue_body` pre-fill a GitHub issue; the user attaches the
    /// bundle file manually.
    ReportBundle {
        path: String,
        issue_title: String,
        issue_body: String,
    },
    /// An invite was minted; `code` is the shareable invite string.
    InviteCreated {
        code: String,
        id: String,
        expires_secs: u64,
    },
    /// Received private invitations (reply to `Invitations`).
    InvitationsResponse {
        invitations: Vec<InvitationInfo>,
    },
    /// The list of invites for a network.
    InviteListResponse {
        invites: Vec<InviteInfo>,
    },
    /// The list of peers awaiting live approval. For `Connections`, also the
    /// requests this node sent that are still waiting on their peer.
    PendingRequests {
        requests: Vec<PendingRequestInfo>,
        #[serde(default)]
        outgoing: Vec<OutgoingConnectInfo>,
    },
    /// The list of network key-holders (reply to `AdminList`): the local node
    /// plus every identity it has granted the key to.
    AdminListResponse {
        admins: Vec<AdminInfo>,
    },
    /// Reply to `ConfigGet`: `(key, value)` rows as `config::config_get` renders.
    ConfigValues {
        rows: Vec<(String, String)>,
    },
}

/// A display-oriented view of one firewall rule, sent over IPC so the CLI can
/// render (with color) and serialize (`--json`) without depending on the
/// daemon-side `firewall::FirewallRule` type. All fields are pre-stringified;
/// `PartialEq`/`Eq`/`Hash` let the daemon value-match views back to queued rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FirewallRuleView {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    /// Port or range: `"443"`, `"8000-9000"`, or `"*"`.
    pub port: String,
    /// `"any"` or a peer's short id.
    pub peer: String,
    /// `"any"` or a network name.
    pub network: String,
    /// `Some(net)` if this rule was suggested by network `net`; `None` if local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_by: Option<String>,
}

/// One mesh-SSH allow entry as shown by `ray firewall ssh show`. `peer` is `"*"`
/// or a peer identity (hex); `users` is the permitted login accounts (empty =
/// any non-root user, `"*"` = any incl. root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAllowView {
    pub peer: String,
    pub users: Vec<String>,
}

/// The IPv4 listener bridge as shown by `ray v4-bridge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4BridgeView {
    /// The `v4-bridge` setting.
    pub enabled: bool,
    /// Whether the bridge is up: enabled, with the data plane up.
    pub running: bool,
    /// The host address bridged connections dial the local service from, so
    /// the source address that service sees. `None` while not running, before
    /// the first scan, and on a host with no IPv4 address but loopback.
    pub host_v4: Option<Ipv4Addr>,
    /// The ports bridged onto the mesh address, ascending.
    pub ports: Vec<u16>,
    /// The macOS app's launchd helper runs the bridge in its own process, so
    /// `host_v4` and `ports` are not known to the daemon.
    #[serde(default)]
    pub in_app_helper: bool,
}

/// Exit-node state for one network as shown by `ray exit-node status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitNodeStatusView {
    pub network: String,
    /// This node's own allow list (`ray exit-node allow`): `"*"` or peer
    /// identities. Non-empty means this node offers itself as an exit node.
    pub allow: Vec<String>,
    /// The exit peer this node routes non-mesh traffic through (`ray exit-node
    /// use`), as a display string, or `None` for direct egress.
    pub using: Option<String>,
    /// Roster peers advertising `exit_node` (display strings: hostname or short
    /// id), so the user can see who is available to route through.
    pub available: Vec<String>,
    /// Gateways whose roster entry explicitly claims IPv6 egress. An unknown
    /// claim is absent from both family lists but remains selectable.
    #[serde(default)]
    pub available_v6: Vec<String>,
    /// Gateways this node would refuse. Computed by the daemon using the same
    /// rule as selection, independently of the individual family lists.
    #[serde(default)]
    pub refused: Vec<String>,
    /// Why the `using` selection above is not the tunnel that is actually
    /// installed, or `None` when it is (and when nothing is selected).
    ///
    /// The selection is config and the tunnel is kernel state, and they are
    /// deliberately allowed to disagree: a gateway that stops being usable does
    /// not clear the config, so `ray exit-node status` still shows what to change.
    /// The reason can change without a new selection, for example when the
    /// gateway republishes a family claim.
    #[serde(default)]
    pub not_in_effect: Option<String>,
    /// Which families the tunnel through `using` carries. Unsupported families
    /// remain captured and blocked. Meaningless when `using` is `None`.
    #[serde(default)]
    pub tunnel_v4: bool,
    #[serde(default)]
    pub tunnel_v6: bool,
    /// Gateways whose roster entry explicitly claims IPv4 egress. Together with
    /// `available_v6`, distinguishes single-family offers from dual-stack ones.
    #[serde(default)]
    pub available_v4: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminInfo {
    /// Short id of the key-holder.
    pub short_id: String,
    /// `true` if this is the local node.
    pub self_node: bool,
    /// `true` if the grant is queued and awaiting delivery on next connection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
    /// Roster hostname or local alias, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

/// One of this user's paired secondary devices (reply to `ListPairedDevices`),
/// enumerated from the network rosters as members whose `user_identity` is ours
/// but whose device id is not.
#[derive(Debug, Serialize, Deserialize)]
pub struct PairedDeviceInfo {
    /// The device's transport endpoint id (what `ray unpair` revokes).
    pub device_id: EndpointId,
    /// Short id form for display.
    pub short_id: String,
    /// The device's hostname if known from any roster.
    pub hostname: Option<String>,
    /// Networks this device is currently a member of.
    pub networks: Vec<String>,
}

/// Status of one controller ticket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineEnrollmentInfo {
    /// Short identifier used to select the credential.
    pub id: EnrollmentCredentialId,
    /// Expiration time in seconds since the Unix epoch.
    pub expires_at: UnixTimestampSecs,
    /// Whether the credential may enroll more than one machine.
    pub reusable: bool,
    /// Number of distinct machines enrolled with the credential.
    pub uses: u64,
    /// Current credential status.
    pub status: MachineEnrollmentStatus,
}

/// Lifecycle state of a controller ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum MachineEnrollmentStatus {
    /// Valid and unused.
    Pending,
    /// Consumed by a machine and not reusable.
    Used,
    /// Past its expiration time.
    Expired,
    /// Explicitly revoked by the controller.
    Revoked,
}

/// Controller authorized to manage the local machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerInfo {
    /// Controller endpoint identity.
    pub identity: EndpointId,
    /// Enrollment time in seconds since the Unix epoch.
    pub enrolled_at: UnixTimestampSecs,
}

/// Machine enrolled with the local controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedMachineInfo {
    /// Machine endpoint identity.
    pub identity: EndpointId,
    /// Stable hostname used by delegated commands.
    pub hostname: MachineHostname,
    /// Enrollment time in seconds since the Unix epoch.
    pub enrolled_at: UnixTimestampSecs,
    /// Last successful contact time in seconds since the Unix epoch.
    pub last_seen: Option<UnixTimestampSecs>,
    /// Result of the latest status probe.
    pub state: ManagedMachineState,
    /// Networks reported by the latest successful status probe.
    #[serde(default)]
    pub networks: Vec<NetworkName>,
}

/// Reachability and authorization state of an enrolled machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ManagedMachineState {
    /// The machine responded and authorized this controller.
    Online,
    /// The machine did not respond.
    Offline,
    /// The machine responded but no longer authorizes this controller.
    Unauthorized,
    /// The machine was not probed.
    Unknown,
}

/// Whole seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixTimestampSecs(u64);

impl UnixTimestampSecs {
    /// Creates a timestamp from whole seconds since the Unix epoch.
    pub fn from_secs(seconds: u64) -> Self {
        Self(seconds)
    }

    /// Returns whole seconds since the Unix epoch.
    pub fn as_secs(self) -> u64 {
        self.0
    }

    /// Adds a duration, saturating at [`u64::MAX`].
    pub fn saturating_add(self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration.as_secs()))
    }
}

impl fmt::Display for UnixTimestampSecs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Whether `name` is a lowercase DNS label of at most 63 characters.
pub fn is_valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 {
        return false;
    }
    if name.starts_with('-') || name.ends_with('-') {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Valid lowercase DNS label used to identify a managed machine.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct MachineHostname(String);

impl MachineHostname {
    /// Validates and creates a machine hostname.
    pub fn new(value: String) -> Result<Self, InvalidMachineHostname> {
        if !is_valid_hostname(&value) {
            return Err(InvalidMachineHostname);
        }
        Ok(Self(value))
    }
}

impl AsRef<str> for MachineHostname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<MachineHostname> for String {
    fn from(hostname: MachineHostname) -> Self {
        hostname.0
    }
}

impl fmt::Display for MachineHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for MachineHostname {
    type Err = InvalidMachineHostname;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value.to_string())
    }
}

impl<'de> Deserialize<'de> for MachineHostname {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Error returned when a machine hostname is not a lowercase DNS label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidMachineHostname;

impl fmt::Display for InvalidMachineHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hostname must be a lowercase DNS label of at most 63 characters")
    }
}

impl std::error::Error for InvalidMachineHostname {}

/// The shared surface of a free-form string newtype: `new`, `AsRef<str>`,
/// `Display` and an infallible `FromStr`.
macro_rules! string_newtype {
    ($name:ident, $new_doc:literal) => {
        impl $name {
            #[doc = $new_doc]
            pub fn new(value: String) -> Self {
                Self(value)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = Infallible;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Ok(Self::new(value.to_string()))
            }
        }
    };
}

/// Network name carried across the IPC and management protocols.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NetworkName(String);

string_newtype!(NetworkName, "Wraps a network name.");

/// Where a received invitation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, strum::Display)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum InvitationStatus {
    Pending,
    Accepted,
    Declined,
}

/// A received invitation, metadata only: its code never crosses IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationInfo {
    pub id: String,
    /// The sender's label for the network.
    pub network: NetworkName,
    /// The coordinator that sent it (authenticated).
    pub coordinator: EndpointId,
    /// Unix seconds it arrived.
    pub received: u64,
    pub status: InvitationStatus,
}

impl From<NetworkName> for String {
    fn from(network: NetworkName) -> Self {
        network.0
    }
}

/// Short identifier for a stored enrollment credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnrollmentCredentialId(String);

string_newtype!(
    EnrollmentCredentialId,
    "Wraps an enrollment credential identifier."
);

/// Full or prefix selector for an enrollment credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnrollmentCredentialSelector(String);

string_newtype!(
    EnrollmentCredentialSelector,
    "Wraps an enrollment credential selector."
);

/// Shareable capability for enrolling a machine with a controller.
///
/// The ticket contains current dialing information for the controller and a
/// secret enrollment credential. Treat its string form as a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentTicket {
    controller: EndpointAddr,
    secret: [u8; 32],
}

#[derive(Serialize, Deserialize)]
enum EnrollmentTicketWireFormat {
    Variant1 {
        controller: EndpointAddr,
        secret: [u8; 32],
    },
}

impl EnrollmentTicket {
    /// Creates a ticket for `controller` using the supplied enrollment secret.
    pub fn new(controller: EndpointAddr, secret: [u8; 32]) -> Self {
        Self { controller, secret }
    }

    /// Returns the controller address carried by the ticket.
    pub fn controller(&self) -> &EndpointAddr {
        &self.controller
    }

    /// Returns the secret credential carried by the ticket.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

impl Ticket for EnrollmentTicket {
    const KIND: &'static str = "raymachine";

    fn encode_bytes(&self) -> Vec<u8> {
        let wire = EnrollmentTicketWireFormat::Variant1 {
            controller: self.controller.clone(),
            secret: self.secret,
        };
        postcard::to_stdvec(&wire)
            .expect("enrollment ticket fields always have a valid postcard representation")
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, TicketParseError> {
        let EnrollmentTicketWireFormat::Variant1 { controller, secret } =
            postcard::from_bytes(bytes)?;
        Ok(Self { controller, secret })
    }
}

impl fmt::Debug for EnrollmentTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentTicket([redacted])")
    }
}

impl fmt::Display for EnrollmentTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode_string())
    }
}

impl FromStr for EnrollmentTicket {
    type Err = TicketParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::decode_string(value.trim())
    }
}

impl Serialize for EnrollmentTicket {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.encode_string())
    }
}

impl<'de> Deserialize<'de> for EnrollmentTicket {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

/// Hostname, short identity, or full identity selecting a managed machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ManagedMachineSelector(String);

string_newtype!(ManagedMachineSelector, "Wraps a managed-machine selector.");

impl From<EndpointId> for ManagedMachineSelector {
    fn from(identity: EndpointId) -> Self {
        Self(identity.to_string())
    }
}

/// Full or prefix endpoint identity selecting a controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ControllerSelector(String);

string_newtype!(ControllerSelector, "Wraps a controller selector.");

/// One roster row a pending kick would remove (reply to an unconfirmed
/// [`IpcMessage::Kick`]).
#[derive(Debug, Serialize, Deserialize)]
pub struct KickTarget {
    /// The row's hostname on this network, if the roster carries one.
    pub hostname: Option<String>,
    /// Short id form of the row's identity, for display.
    pub short_id: String,
    /// Whether this row is the user's own identity rather than one of the
    /// devices paired to it.
    pub primary: bool,
}

/// One rayfish node seen on the local network over mDNS. A sighting says only
/// that the node exists and where it is; it carries no membership or trust.
#[derive(Debug, Serialize, Deserialize)]
pub struct LanPeerInfo {
    /// The peer's transport endpoint id (what `ray connect` accepts for a
    /// neighbour on the LAN).
    pub endpoint_id: EndpointId,
    /// Short id form for display.
    pub short_id: String,
    /// Socket addresses the peer advertised, already formatted.
    pub addrs: Vec<String>,
    /// Seconds since the peer was last advertised.
    pub last_seen_secs: u64,
    /// A network already shared with this peer, if any.
    pub shared_network: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InviteInfo {
    pub id: String,
    /// One of `pending`, `redeemed`, `revoked`, `expired`.
    pub status: String,
    pub created: u64,
    pub expires: u64,
    pub redeemer: Option<String>,
    /// Hostname assigned authoritatively on redemption (single-use invites only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// True for a reusable (multi-use) key; false for a single-use invite.
    #[serde(default)]
    pub reusable: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PendingRequestInfo {
    pub short_id: String,
    pub hostname: Option<String>,
    pub waiting_secs: u64,
}

/// A `ray connect` request this node sent that the peer has not answered.
/// The daemon keeps retrying it until they do or it is cancelled.
#[derive(Debug, Serialize, Deserialize)]
pub struct OutgoingConnectInfo {
    pub short_id: String,
    /// The full identity the request goes to.
    pub identity: String,
    /// Seconds since the request was first sent.
    pub waiting_secs: u64,
    /// What the last attempt ran into, if it failed.
    #[serde(default)]
    pub last_error: Option<String>,
}

/// An outbound send in the daemon's outbox: waiting for its peer to come
/// online, or delivered and not confirmed after its transfer ended.
#[derive(Debug, Serialize, Deserialize)]
pub struct OutboxFileInfo {
    pub id: u64,
    /// The peer name as given to `ray send` (hostname or short id).
    pub peer: String,
    pub filename: String,
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PendingFileInfo {
    pub id: u64,
    pub from: String,
    pub filename: String,
    pub size: u64,
    pub mime_type: String,
    /// True when the sender resolves to one of the recipient's own paired
    /// devices (used by the mobile UI to auto-accept own-device offers).
    #[serde(default)]
    pub own_device: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFileInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub id: u64,
    pub outgoing: bool,
    pub peer: String,
    pub filename: String,
    pub size: u64,
    pub transferred: u64,
    pub state: TransferFileState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<PathBuf>,
}

/// An outgoing connection's terminal refusal, reported by the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionErrorInfo {
    pub peer: EndpointId,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferFileState {
    /// Outgoing: the offer is delivered, the peer has not started pulling yet.
    Offered,
    /// Bytes are moving.
    Transferring,
    /// The recipient has every byte, fetched or already cached.
    Done,
    /// The transfer failed or was aborted.
    Failed,
}

/// A mesh-protocol version mismatch on a network: what its signed record
/// advertises against what this daemon speaks.
///
/// The network is registered from its verified roster blob (that ride is not
/// version-gated), but the versioned mesh ALPN refuses every dial, so no peer on
/// it is reachable until one side is upgraded. Carried per network so `ray
/// status` can name both versions instead of just saying "incompatible".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshVersionMismatch {
    /// Mesh protocol version the network's signed pkarr record advertises.
    pub network: u32,
    /// Mesh protocol version this daemon speaks.
    pub ours: u32,
}

/// A network saved in the daemon's config that the daemon has not registered:
/// its restore has not landed yet and keeps retrying.
///
/// Reported by the daemon rather than read from config by the CLI. The daemon is
/// the only side that can read its own config directory (on macOS it is
/// root-owned and the CLI runs as someone else) and the only side that knows why
/// the restore is failing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InactiveNetwork {
    pub name: String,
    /// The last restore failure, as a one-line message. `None` before the first
    /// attempt has failed.
    #[serde(default)]
    pub reason: Option<String>,
    /// The network as the daemon's config last saved it, so `ray status` can
    /// show the group, its roster and its join code while the restore retries
    /// instead of a bare name with nothing under it. Every peer in it reads
    /// offline: there is no registration yet, so there is no link to any of
    /// them. `None` from a daemon predating this field.
    #[serde(default)]
    pub saved: Option<NetworkStatus>,
}

/// Reply to `Status`: this node's identity, networks and counters.
#[derive(Debug, Serialize, Deserialize)]
pub struct NodeStatus {
    pub endpoint_id: EndpointId,
    pub mdns_enabled: bool,
    /// Whether this node opted into automatic stable updates. Reflects the
    /// running daemon's setting (which can differ from on-disk config until a
    /// restart). Defaulted so an older CLI/daemon pair still deserializes.
    #[serde(default)]
    pub auto_update: bool,
    /// Whether the VPN is active (TUN up, networks connected) or on standby.
    pub active: bool,
    /// What to share for `ray connect`: the paired user identity, or this
    /// endpoint when unpaired. `None` from daemons that predate it.
    #[serde(default)]
    pub identity: Option<EndpointId>,
    /// The running daemon's compiled version (`CARGO_PKG_VERSION`). The CLI
    /// compares it to its own version and hints `ray update` on a mismatch
    /// — e.g. after a self-update where the daemon never restarted onto the
    /// new binary. Empty when talking to a daemon predating this field.
    #[serde(default)]
    pub daemon_version: String,
    pub networks: Vec<NetworkStatus>,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    /// Incoming file offers awaiting `ray files accept` (global, not
    /// per-network). Shown in the status "pending" summary.
    #[serde(default)]
    pub pending_files: usize,
    /// Incoming `ray connect` requests awaiting `ray connections approve`
    /// (global). Shown in the status "pending" summary.
    #[serde(default)]
    pub pending_connects: usize,
    /// Refused outgoing direct connections, cleared by a new attempt.
    #[serde(default)]
    pub connection_errors: Vec<ConnectionErrorInfo>,
    /// Networks this node has asked to join but has not yet been admitted
    /// to (persisted `AppConfig.pending_joins`), minus any that are now
    /// active. Shown in the UI as "waiting for approval".
    #[serde(default)]
    pub pending_networks: Vec<String>,
    /// Networks saved in the daemon's config that it has not registered —
    /// a restore that has not landed. Reported here rather than read from
    /// config by the CLI, which resolves the *caller's* config directory
    /// and so sees an empty one wherever the daemon's is root-owned.
    #[serde(default)]
    pub inactive_networks: Vec<InactiveNetwork>,
    /// Nodes seen on the LAN over mDNS that we do not already share a
    /// network with, i.e. the ones still to link up with. Peers we do share
    /// a network with are omitted: they show in `networks` instead. Empty
    /// when mDNS is off. `ray mdns scan` lists the full set.
    #[serde(default)]
    pub lan_peers: Vec<LanPeerInfo>,
    /// Local network groups/folders in display order (sorted by `created_at`
    /// by default). Local to this device only, never shared over the mesh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_groups: Vec<NetworkGroup>,
}

/// A local folder/group used to organize networks on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGroup {
    pub name: String,
    #[serde(default)]
    pub created_at: UnixTimestampSecs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub name: String,
    pub role: NetworkRole,
    /// Admission mode, known only to a coordinator. Members do not receive it.
    #[serde(default)]
    pub mode: Option<GroupMode>,
    pub my_ipv6: Ipv6Addr,
    pub my_hostname: Option<String>,
    pub network_key: Option<String>,
    pub member_count: usize,
    pub peers: Vec<PeerStatus>,
    /// Suggested firewall rules queued for review on this node for this network
    /// (`ray firewall pending <net>`). Surfaced in the status summary.
    #[serde(default)]
    pub pending_suggestions: usize,
    /// Peers awaiting live approval on this network — coordinator-only
    /// (`ray requests <net>` / `ray accept`). Surfaced in the status summary.
    #[serde(default)]
    pub pending_requests: usize,
    /// Node-local aliases for this network (`alias name -> identity string`,
    /// set via `ray alias`). Display-only and never in the signed blob; also
    /// seeds `ray apply`'s `aliases:` map.
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Per-network ephemeral auto-kick TTL in seconds, if the policy is on
    /// (`ray ephemeral <net> <dur>`). `None` = off. Shown on the network line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_ttl_secs: Option<u64>,
    /// The exit peer this node routes non-mesh traffic through on this network
    /// (`ray exit-node use`), as a display string, or `None` for direct egress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub my_exit_node: Option<String>,
    /// True when this node offers itself as an exit node on this network (its
    /// `exit_allow` list is non-empty). Without it, `ray status` would show every
    /// peer's exit offer but never your own.
    #[serde(default)]
    pub exit_offering: bool,
    /// Set when this network's signed record advertises a mesh protocol version
    /// this daemon does not speak. The network is registered (its roster came
    /// from the verified blob) but every dial on it fails the ALPN gate, so
    /// `ray status` marks it incompatible instead of showing it as healthy.
    #[serde(default)]
    pub incompatible: Option<MeshVersionMismatch>,
    /// Local folder/group this network is assigned to on this device, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Local creation/join timestamp on this device, used to order networks by
    /// creation time by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<UnixTimestampSecs>,
}

#[derive(
    Debug, Clone, PartialEq, Serialize, Deserialize, derive_more::IsVariant, strum::Display,
)]
#[strum(serialize_all = "lowercase")]
pub enum NetworkRole {
    Coordinator,
    Member,
    /// An auto-minted 2-peer direct connection (`ray connect`). Display-only: the
    /// node is structurally still the coordinator or a member, but `ray status`
    /// surfaces these as `direct` and hides the (non-shareable) room id.
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub endpoint_id: EndpointId,
    pub ipv6: Ipv6Addr,
    pub hostname: Option<String>,
    pub user_identity: Option<EndpointId>,
    /// True when this peer is another of the local user's own paired devices
    /// (its resolved user identity equals ours).
    #[serde(default)]
    pub is_own_device: bool,
    /// True when a mesh dial to this peer last failed because it speaks an
    /// incompatible mesh protocol version (the ALPN gate rejected it). Such a
    /// peer can't connect and would otherwise look identical to a plain offline
    /// peer; status flags it so the user knows to run `ray update`. Cleared on any
    /// successful (re)connection.
    #[serde(default)]
    pub incompatible: bool,
    pub connection: Option<ConnectionInfo>,
    /// Current RTT exceeds the peer's preceding rolling median plus one
    /// standard deviation. False until enough samples establish a baseline.
    #[serde(default)]
    pub rtt_high: bool,
    /// Coarse liveness for the three-state display (Tailscale-style). `Active`
    /// when a live connection exists; `Offline` only after an actual reach attempt
    /// failed and no later success cleared it; `Idle` otherwise (a known roster
    /// member we simply have no live link to). On-demand nodes hold no connections
    /// when idle, so a bare `connection.is_none()` must read as `Idle`, not offline.
    #[serde(default)]
    pub state: PeerState,
    /// True when this peer advertises itself as an exit node on this network
    /// (`Member.exit_node` in the signed roster). Shown as a badge in status.
    #[serde(default)]
    pub exit_node: bool,
    /// True when this is the peer we currently route our internet traffic through
    /// (`ray exit-node use`). Distinguishes the one exit node actually carrying our
    /// traffic from the others that merely offer.
    #[serde(default)]
    pub exit_in_use: bool,
    /// True when this peer holds the network's secret key (`Member.is_coordinator`
    /// in the signed roster): the node that admits members and signs the blob.
    /// Shown as a marker in status, since "who approves a join" is otherwise only
    /// visible on the coordinator's own header.
    #[serde(default)]
    pub is_coordinator: bool,
}

/// Three-state peer liveness for `ray status`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    derive_more::IsVariant,
    strum::Display,
)]
#[strum(serialize_all = "lowercase")]
pub enum PeerState {
    /// A live mesh connection to the peer exists right now.
    Active,
    /// No live connection, but no failed reach either: presumed reachable (dialed
    /// lazily on demand). The optimistic default for a freshly booted node.
    #[default]
    Idle,
    /// A recent reach attempt failed and wasn't cleared by a later success.
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub conn_type: ConnType,
    pub remote_addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub datagrams_tx: u64,
    pub datagrams_rx: u64,
    pub lost_packets: u64,
    #[serde(default)]
    pub quality: ConnectionQuality,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_issue: Option<ConnectionIssue>,
}

/// A locally observed selected QUIC path, not the route of a specific packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingSelectedPath {
    pub conn_type: ConnType,
    pub remote_addr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingProbeOutcome {
    Reply,
    Timeout,
    SendFailed,
    ReplyWaitFailed,
    ConnectionClosed,
    NoConnection,
}

/// Observations spanning one probe, including its send and reply wait. Even
/// equal before/after snapshots do not prove the path stayed unchanged: a
/// selected-path event may have switched away and back in between.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingProbeDetails {
    pub outcome: PingProbeOutcome,
    pub selected_path_before: Option<PingSelectedPath>,
    pub selected_path_after: Option<PingSelectedPath>,
    pub selection_changed: bool,
    /// A lagged/overflowed event stream prevents a claim of stable selection.
    pub path_history_incomplete: bool,
    /// This probe used a different connection than the preceding probe that
    /// obtained a connection handle (which may already have been closed).
    pub connection_changed: bool,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    derive_more::IsVariant,
    strum::Display,
)]
#[strum(serialize_all = "lowercase")]
pub enum ConnectionQuality {
    #[default]
    Good,
    Degraded,
    Congested,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    derive_more::IsVariant,
    strum::Display,
)]
pub enum ConnectionIssue {
    #[strum(to_string = "high latency")]
    HighLatency,
    #[strum(to_string = "packet loss")]
    PacketLoss,
    #[strum(to_string = "send queue full")]
    SendQueue,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, derive_more::IsVariant, strum::Display,
)]
#[strum(serialize_all = "lowercase")]
pub enum ConnType {
    Direct,
    Relay,
    Tor,
    Unknown,
}

/// Maximum IPC frame size (body). Matches the previous hand-rolled guard;
/// `LengthDelimitedCodec` rejects anything larger so a malformed/hostile peer
/// can't make us allocate an unbounded buffer.
///
/// Public because a multi-frame reply has to size its own frames against it:
/// [`IpcMessage::LogChunk`] carries as much as fits and no more.
pub const MAX_FRAME_LEN: usize = 1_048_576;

/// How many log bytes one [`IpcMessage::LogChunk`] carries.
///
/// A quarter of [`MAX_FRAME_LEN`], not all of it: msgpack writes a `Vec<u8>`
/// as an array of integers, and every byte over `0x7f` costs two, so the frame
/// can be twice the payload plus the envelope. `test_log_chunk_fits_a_frame`
/// pins the worst case.
pub const LOG_CHUNK_BYTES: usize = MAX_FRAME_LEN / 4;

/// A codec that frames msgpack-serialized `T`s using tokio's
/// [`LengthDelimitedCodec`] (a 4-byte big-endian length prefix — the wire format
/// is unchanged, so this stays compatible with the previous hand-rolled
/// framing). Framing is delegated to the battle-tested tokio codec; this layer
/// only does the msgpack (de)serialization on top of each length-delimited
/// frame.
///
/// Structs are serialized with `to_vec_named` (field-name maps, not positional
/// arrays). IPC has no version negotiation and is read by a CLI whose binary is
/// swapped before the daemon restarts, so both sides must tolerate a field the
/// other does not know; a named map is what makes that free, and it is why
/// `skip_serializing_if` is still safe on the types below.
///
/// The network wire made the opposite choice (see the Wire protocol section in `AGENTS.md`): it is
/// array-encoded, gated on an ALPN, and a `skip_serializing_if` there shifts
/// every later field into the wrong slot. `HostSuggestions` crosses both
/// boundaries and so carries no skips at all.
///
/// The decoder (`from_slice`) handles both named and unnamed representations,
/// so it's forward-compatible with older peers.
pub struct MsgpackCodec<T> {
    framed: LengthDelimitedCodec,
    _t: PhantomData<T>,
}

impl<T> MsgpackCodec<T> {
    pub fn new() -> Self {
        Self {
            framed: LengthDelimitedCodec::builder()
                .length_field_length(4)
                .max_frame_length(MAX_FRAME_LEN)
                .new_codec(),
            _t: PhantomData,
        }
    }
}

impl<T> Default for MsgpackCodec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Serialize> Encoder<T> for MsgpackCodec<T> {
    type Error = anyhow::Error;

    fn encode(&mut self, item: T, dst: &mut BytesMut) -> Result<()> {
        let body = rmp_serde::to_vec_named(&item).context("serialize IPC message")?;
        self.framed
            .encode(Bytes::from(body), dst)
            .context("frame IPC message")?;
        Ok(())
    }
}

impl<T: DeserializeOwned> Decoder for MsgpackCodec<T> {
    type Item = T;
    type Error = anyhow::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<T>> {
        match self.framed.decode(src).context("frame IPC message")? {
            Some(frame) => Ok(Some(
                rmp_serde::from_slice(&frame).context("decode IPC message")?,
            )),
            None => Ok(None),
        }
    }
}

#[cfg(unix)]
pub type IpcFramed = Framed<UnixStream, MsgpackCodec<IpcMessage>>;
#[cfg(windows)]
pub type IpcFramed = Framed<NamedPipeClient, MsgpackCodec<IpcMessage>>;

static SOCKET_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Select an instance before making or serving any IPC connections.
pub fn set_socket_path(path: PathBuf) -> Result<()> {
    SOCKET_PATH
        .set(path)
        .map_err(|_| anyhow::anyhow!("IPC instance already selected"))
}

pub fn socket_path() -> PathBuf {
    if let Some(path) = SOCKET_PATH.get() {
        return path.clone();
    }
    if cfg!(windows) {
        PathBuf::from(r"\\.\pipe\rayfish")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/rayfish.sock")
    } else {
        PathBuf::from("/var/run/rayfish/rayfish.sock")
    }
}

#[cfg(unix)]
pub async fn connect() -> Result<IpcFramed> {
    connect_with_context(|| "daemon not running; start it with: sudo ray up".to_string()).await
}

/// Connect to the daemon socket, using `missing_context` when the socket is
/// absent or unreachable (rather than refused by permissions).
#[cfg(unix)]
pub async fn connect_with_context(missing_context: impl FnOnce() -> String) -> Result<IpcFramed> {
    let path = socket_path();
    let stream = match UnixStream::connect(&path).await {
        Ok(stream) => stream,
        Err(error) => {
            let context = connect_error_context(&error, missing_context);
            return Err(error).context(context);
        }
    };
    Ok(Framed::new(stream, MsgpackCodec::new()))
}

/// What a failed socket connect means to the user. A refusal is a running
/// daemon this user may not talk to, not a missing one.
#[cfg(unix)]
fn connect_error_context(
    error: &std::io::Error,
    missing_context: impl FnOnce() -> String,
) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        "not authorized to connect to the rayfish daemon".to_string()
    } else {
        missing_context()
    }
}

#[cfg(windows)]
pub async fn connect_with_context(_missing_context: impl FnOnce() -> String) -> Result<IpcFramed> {
    connect().await
}

#[cfg(windows)]
pub async fn connect() -> Result<IpcFramed> {
    const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    let deadline = Instant::now() + PIPE_CONNECT_TIMEOUT;
    let stream = loop {
        match ClientOptions::new().open(r"\\.\pipe\rayfish") {
            Ok(stream) => break stream,
            Err(error) => match classify_pipe_open_error(&error) {
                PipeOpenError::Busy if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                PipeOpenError::Busy => {
                    anyhow::bail!(
                        "Rayfish service pipe remained busy for {PIPE_CONNECT_TIMEOUT:?}; retry later"
                    )
                }
                PipeOpenError::NotFound => {
                    return Err(error).context("daemon not running; start the Rayfish service");
                }
                PipeOpenError::Other(code) => {
                    return Err(error).context(format!(
                        "cannot connect to Rayfish service pipe (Windows error {code})"
                    ));
                }
            },
        }
    };
    verify_windows_server_is_local_system(&stream)?;
    Ok(Framed::new(stream, MsgpackCodec::new()))
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum PipeOpenError {
    Busy,
    NotFound,
    Other(i32),
}

#[cfg(windows)]
fn classify_pipe_open_error(error: &std::io::Error) -> PipeOpenError {
    match error.raw_os_error() {
        Some(231) => PipeOpenError::Busy,       // ERROR_PIPE_BUSY
        Some(2 | 3) => PipeOpenError::NotFound, // FILE/PATH_NOT_FOUND
        Some(code) => PipeOpenError::Other(code),
        None => PipeOpenError::Other(-1),
    }
}

/// The SID of `NT AUTHORITY\SYSTEM`, the account the service runs as.
#[cfg(windows)]
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Refuse a pipe that some other account is squatting on.
///
/// Reaching `\\.\pipe\rayfish` proves nothing by itself. Any process may create
/// a named pipe under any name not already taken, so if the service is not
/// running, an unprivileged one can sit on that name and collect whatever the
/// next `ray` command sends it. The client has to establish that the far end
/// really is the service before it says anything to it.
///
/// This asks the kernel who owns the pipe object rather than asking the server
/// process about itself. Owner is the right question anyway, but the reason it
/// is asked this way is that the obvious version does not work: reading the
/// server's token means `OpenProcess` against a LocalSystem service, which a
/// standard user is not allowed to do. Every unprivileged `ray status` failed
/// there, after opening the pipe perfectly well, and the daemon it had just
/// connected to was reported as not running.
///
/// Reading the owner needs only `READ_CONTROL`, which the pipe's `GENERIC_READ`
/// grant already carries, so this works from any account that can open the pipe
/// at all. It is no weaker: the owner is stamped by the kernel at creation from
/// the creator's token, and an unprivileged process cannot put `S-1-5-18` on an
/// object it creates. An elevated administrator can, but one of those can
/// replace the service outright, so it was never on the other side of this line.
#[cfg(windows)]
fn verify_windows_server_is_local_system(stream: &NamedPipeClient) -> Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let pipe = stream.as_raw_handle() as HANDLE;
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    anyhow::ensure!(
        status == ERROR_SUCCESS && !owner.is_null(),
        "cannot read the owner of the Rayfish service pipe (Windows error {status})"
    );
    // `owner` points into `descriptor`, so it has to be read out before the free.
    let sid = unsafe { sid_to_string(owner) };
    unsafe { LocalFree(descriptor.cast()) };
    let sid = sid?;
    anyhow::ensure!(
        sid == LOCAL_SYSTEM_SID,
        "refusing IPC pipe owned by {sid} rather than LocalSystem"
    );
    Ok(())
}

/// Format a SID the way `ray` and the settings file spell one, `S-1-5-...`.
///
/// # Safety
///
/// `sid` must point at a valid SID that stays valid for the call.
#[cfg(windows)]
unsafe fn sid_to_string(sid: PSID) -> Result<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = std::ptr::null_mut();
    anyhow::ensure!(
        unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0 && !text.is_null(),
        "cannot format the Rayfish service pipe owner SID"
    );
    let mut len = 0;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    let owned = OsString::from_wide(unsafe { std::slice::from_raw_parts(text, len) })
        .to_string_lossy()
        .into_owned();
    unsafe { LocalFree(text.cast()) };
    Ok(owned)
}

pub fn framed<S>(stream: S) -> Framed<S, MsgpackCodec<IpcMessage>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Framed::new(stream, MsgpackCodec::new())
}

pub async fn send<S>(
    framed: &mut Framed<S, MsgpackCodec<IpcMessage>>,
    msg: IpcMessage,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use futures::SinkExt;
    framed.send(msg).await
}

pub async fn recv<S>(framed: &mut Framed<S, MsgpackCodec<IpcMessage>>) -> Result<IpcMessage>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use futures::StreamExt;
    framed.next().await.context("connection closed")?
}

/// Cap on SCM_RIGHTS descriptors accepted per request. One is all any message
/// uses today; the cap keeps a hostile client from stuffing the daemon's fd
/// table through a single connection.
pub const MAX_IPC_FDS: usize = 4;

/// Send `msg` as a normal length-prefixed frame with `fd` attached to its
/// first byte as SCM_RIGHTS ancillary data. The receiver must read with
/// [`recv_with_fds`]: a plain `read()` consumes the bytes but silently drops
/// the descriptor.
#[cfg(unix)]
pub async fn send_with_fd(stream: &UnixStream, msg: &IpcMessage, fd: BorrowedFd<'_>) -> Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

    let body = rmp_serde::to_vec_named(msg).context("serialize IPC message")?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&u32::try_from(body.len())?.to_be_bytes());
    frame.extend_from_slice(&body);

    let mut sent = 0;
    let mut fd_sent = false;
    while sent < frame.len() {
        let n = stream
            .async_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(&frame[sent..])];
                let fds = [fd.as_raw_fd()];
                // The descriptor rides the first sendmsg that accepts bytes;
                // continuation writes after a partial send carry no ancillary.
                let cmsgs: &[ControlMessage] = if fd_sent {
                    &[]
                } else {
                    &[ControlMessage::ScmRights(&fds)]
                };
                sendmsg::<()>(stream.as_raw_fd(), &iov, cmsgs, MsgFlags::empty(), None)
                    .map_err(std::io::Error::from)
            })
            .await?;
        fd_sent = true;
        sent += n;
    }
    Ok(())
}

/// Room in the receive control buffer, in descriptors. It is above what one
/// message can carry (`SCM_MAX_FD` is 253 on Linux, and XNU limits the
/// control data of one message to a 2048 byte cluster), so the kernel never
/// has to truncate it.
#[cfg(unix)]
const SCM_FD_ROOM: usize = 512;

/// One `recvmsg`, with every SCM_RIGHTS descriptor it delivered already owned.
#[cfg(unix)]
struct Received {
    len: usize,
    fds: Vec<OwnedFd>,
    /// The control data did not fit, so some descriptors are missing.
    truncated: bool,
}

/// This reads the control data itself: nix refuses to iterate a truncated
/// buffer, which would leak the descriptors the kernel did install.
#[cfg(unix)]
fn recv_chunk(socket: RawFd, chunk: &mut [u8], control_len: usize) -> std::io::Result<Received> {
    use nix::libc;

    // `u64` elements give the buffer the alignment of `cmsghdr`.
    let mut control = vec![0u64; control_len.div_ceil(size_of::<u64>())];
    let mut iov = libc::iovec {
        iov_base: chunk.as_mut_ptr().cast(),
        iov_len: chunk.len(),
    };
    // SAFETY: an all-zero `msghdr` is valid: no name, no buffers, no flags.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iov;
    header.msg_iovlen = 1;
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = control_len as _;
    // CLOEXEC on Linux/Android so a received fd never leaks into a spawned
    // child; macOS has no MSG_CMSG_CLOEXEC.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = 0;
    // SAFETY: `header` points at `iov` and `control`, which are writable for
    // the lengths given and outlive the call.
    let len = unsafe { libc::recvmsg(socket, &mut header, flags) };
    let len = usize::try_from(len).map_err(|_| std::io::Error::last_os_error())?;

    let mut fds = Vec::new();
    let end = control.as_ptr() as usize + header.msg_controllen as usize;
    // SAFETY: `header` describes the control data `recvmsg` just wrote.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&header) };
    while !cmsg.is_null() {
        // SAFETY: `CMSG_FIRSTHDR` and `CMSG_NXTHDR` return only headers that
        // lie within the control data.
        let (level, kind, cmsg_len) = unsafe {
            (
                (*cmsg).cmsg_level,
                (*cmsg).cmsg_type,
                (*cmsg).cmsg_len as usize,
            )
        };
        if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
            // SAFETY: the data of a header starts inside the control buffer
            // or at its end.
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            // A truncated message may claim more than was written.
            // SAFETY: `CMSG_LEN` only computes a size.
            let claimed = cmsg_len.saturating_sub(unsafe { libc::CMSG_LEN(0) } as usize);
            let count = claimed.min(end.saturating_sub(data as usize)) / size_of::<RawFd>();
            for index in 0..count {
                // SAFETY: `count` keeps the read inside the control data. The
                // kernel just installed this descriptor, and nothing else
                // owns it.
                fds.push(unsafe {
                    OwnedFd::from_raw_fd(data.cast::<RawFd>().add(index).read_unaligned())
                });
            }
        }
        // SAFETY: `cmsg` is a header of `header`.
        cmsg = unsafe { libc::CMSG_NXTHDR(&header, cmsg) };
    }
    Ok(Received {
        len,
        fds,
        truncated: header.msg_flags & libc::MSG_CTRUNC != 0,
    })
}

/// Read one request frame, capturing any SCM_RIGHTS descriptors delivered
/// with it. The daemon reads every request through this (not through the
/// framed codec) because ancillary data is only surfaced by `recvmsg` with a
/// control buffer; any other read on the socket would drop the descriptors.
#[cfg(unix)]
pub async fn recv_with_fds(stream: &UnixStream) -> Result<(IpcMessage, Vec<OwnedFd>)> {
    // SAFETY: `CMSG_SPACE` only computes a size.
    let control_len =
        unsafe { nix::libc::CMSG_SPACE((SCM_FD_ROOM * size_of::<RawFd>()) as _) } as usize;
    let mut buf: Vec<u8> = Vec::new();
    let mut fds: Vec<OwnedFd> = Vec::new();
    loop {
        if buf.len() >= 4 {
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
            if len > MAX_FRAME_LEN {
                anyhow::bail!("IPC frame too large ({len} bytes)");
            }
            if buf.len() >= 4 + len {
                let msg = rmp_serde::from_slice(&buf[4..4 + len]).context("decode IPC message")?;
                return Ok((msg, fds));
            }
        }

        let mut chunk = [0u8; 8192];
        let mut received = stream
            .async_io(Interest::READABLE, || {
                recv_chunk(stream.as_raw_fd(), &mut chunk, control_len)
            })
            .await?;
        fds.append(&mut received.fds);
        // Dropping the OwnedFds closes everything the client pushed.
        if received.truncated || fds.len() > MAX_IPC_FDS {
            anyhow::bail!("too many file descriptors in IPC request");
        }
        if received.len == 0 {
            anyhow::bail!("connection closed mid-frame");
        }
        buf.extend_from_slice(&chunk[..received.len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode as the IPC codec does (named maps) and decode again.
    fn roundtrip(msg: &IpcMessage) -> IpcMessage {
        let bytes = rmp_serde::to_vec_named(msg).unwrap();
        rmp_serde::from_slice(&bytes).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn connect_errors_tell_refusal_apart() {
        use std::io::{Error, ErrorKind};
        let context = |kind| connect_error_context(&Error::from(kind), || "missing".to_string());
        assert_eq!(context(ErrorKind::NotFound), "missing");
        let refused = context(ErrorKind::PermissionDenied);
        assert!(refused.contains("not authorized"), "{refused}");
    }

    #[test]
    fn status_enums_display_their_status_words() {
        assert_eq!(NetworkRole::Coordinator.to_string(), "coordinator");
        assert_eq!(PeerState::Offline.to_string(), "offline");
        assert_eq!(ConnectionQuality::Degraded.to_string(), "degraded");
        assert_eq!(ConnType::Relay.to_string(), "relay");
        assert_eq!(ConnectionIssue::SendQueue.to_string(), "send queue full");
    }

    #[test]
    fn management_state_names_match_their_serde_names() {
        for status in [
            MachineEnrollmentStatus::Pending,
            MachineEnrollmentStatus::Used,
            MachineEnrollmentStatus::Expired,
            MachineEnrollmentStatus::Revoked,
        ] {
            let bytes = rmp_serde::to_vec(&status).expect("a unit variant serializes");
            let serde_name: String =
                rmp_serde::from_slice(&bytes).expect("a unit variant is a string");
            assert_eq!(serde_name, <&str>::from(status));
        }
        for state in [
            ManagedMachineState::Online,
            ManagedMachineState::Offline,
            ManagedMachineState::Unauthorized,
            ManagedMachineState::Unknown,
        ] {
            let bytes = rmp_serde::to_vec(&state).expect("a unit variant serializes");
            let serde_name: String =
                rmp_serde::from_slice(&bytes).expect("a unit variant is a string");
            assert_eq!(serde_name, <&str>::from(state));
        }
    }

    #[test]
    fn test_request_roundtrip() {
        let req = IpcMessage::Create {
            mode: GroupMode::Open,
            name: None,
            hostname: None,
            transport: None,
        };
        let decoded = roundtrip(&req);
        match decoded {
            IpcMessage::Create { mode, .. } => {
                assert_eq!(mode, GroupMode::Open);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn in_band_file_frames_roundtrip() {
        for request in [
            IpcMessage::SendFileBegin {
                filename: "a.txt".into(),
                peer: "peer1".into(),
                size: 5,
            },
            IpcMessage::SendFileChunk {
                data: b"hello".to_vec(),
                done: true,
            },
        ] {
            let decoded = roundtrip(&request);
            assert!(matches!(
                decoded,
                IpcMessage::SendFileBegin { .. } | IpcMessage::SendFileChunk { .. }
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_pipe_open_errors_keep_busy_distinct_from_absence() {
        assert_eq!(
            classify_pipe_open_error(&std::io::Error::from_raw_os_error(231)),
            PipeOpenError::Busy
        );
        assert_eq!(
            classify_pipe_open_error(&std::io::Error::from_raw_os_error(2)),
            PipeOpenError::NotFound
        );
        assert_eq!(
            classify_pipe_open_error(&std::io::Error::from_raw_os_error(5)),
            PipeOpenError::Other(5)
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_refuses_a_pipe_owned_by_anyone_but_local_system() {
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

        // A pipe this test process owns stands in for a squatter's: the name is
        // this test's own, not the daemon's, so nothing here can disturb a real
        // service on the machine. Assumes the suite is not run as LocalSystem,
        // which would make the process indistinguishable from the daemon and is
        // not how anyone runs `cargo test`.
        let name = r"\\.\pipe\rayfish-test-owner-is-not-local-system";
        let _server = ServerOptions::new()
            .create(name)
            .expect("create a pipe under a name reserved for this test");
        let client = ClientOptions::new().open(name).expect("open the test pipe");

        let error = verify_windows_server_is_local_system(&client)
            .expect_err("a pipe owned by an ordinary account must be refused");
        assert!(
            format!("{error:#}").contains("rather than LocalSystem"),
            "refused for the wrong reason: {error:#}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn send_file_fd_roundtrip() {
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::os::fd::AsFd;

        let (client, server) = UnixStream::pair().unwrap();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"payload bytes").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let msg = IpcMessage::SendFileFd {
            filename: "report.pdf".to_string(),
            peer: "peer1".to_string(),
        };
        send_with_fd(&client, &msg, file.as_fd()).await.unwrap();

        let (decoded, fds) = recv_with_fds(&server).await.unwrap();
        match decoded {
            IpcMessage::SendFileFd { filename, peer } => {
                assert_eq!(filename, "report.pdf");
                assert_eq!(peer, "peer1");
            }
            other => panic!("wrong variant: {other:?}"),
        }
        assert_eq!(fds.len(), 1);

        let mut received = std::fs::File::from(fds.into_iter().next().unwrap());
        let mut contents = String::new();
        received.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "payload bytes");
    }

    /// Send one request with `count` descriptors, all write ends of one pipe.
    /// Returns the read end, which reaches end of file only once every copy
    /// of them is closed.
    #[cfg(unix)]
    fn send_pipe_writers(sender: &UnixStream, count: usize) -> std::io::PipeReader {
        use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

        let (reader, writer) = std::io::pipe().unwrap();
        let fds = vec![writer.as_raw_fd(); count];
        let body = rmp_serde::to_vec_named(&IpcMessage::Status).unwrap();
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        let sent = sendmsg::<()>(
            sender.as_raw_fd(),
            &[IoSlice::new(&frame)],
            &[ControlMessage::ScmRights(&fds)],
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        assert_eq!(sent, frame.len());
        // SAFETY: `reader` is an open descriptor, and this only changes its
        // status flags, so that a leaked writer fails the test instead of
        // blocking it.
        let rc = unsafe {
            nix::libc::fcntl(
                reader.as_raw_fd(),
                nix::libc::F_SETFL,
                nix::libc::O_NONBLOCK,
            )
        };
        assert_eq!(rc, 0);
        reader
    }

    /// macOS installs the descriptors it cuts off and does not say which, so
    /// there only the size of the real buffer prevents a leak.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_truncated_control_message_still_hands_over_its_descriptors() {
        use std::io::Read;

        let (client, server) = UnixStream::pair().unwrap();
        client.writable().await.unwrap();
        let mut reader = send_pipe_writers(&client, 6);
        server.readable().await.unwrap();

        // Room for two descriptors only.
        // SAFETY: `CMSG_SPACE` only computes a size.
        let room = unsafe { nix::libc::CMSG_SPACE(8) } as usize;
        let received = recv_chunk(server.as_raw_fd(), &mut [0; 64], room).unwrap();
        assert!(received.truncated);
        assert!(!received.fds.is_empty());
        drop(received);
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn excess_descriptors_are_refused_and_closed() {
        use std::io::Read;

        for count in [MAX_IPC_FDS + 1, 6, 64] {
            let (client, server) = UnixStream::pair().unwrap();
            client.writable().await.unwrap();
            let mut reader = send_pipe_writers(&client, count);

            assert!(recv_with_fds(&server).await.is_err(), "{count}");
            assert_eq!(reader.read(&mut [0]).unwrap(), 0, "{count}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recv_with_fds_handles_plain_frames() {
        use futures::SinkExt;

        let (client, server) = UnixStream::pair().unwrap();
        let mut framed = framed(client);
        framed.send(IpcMessage::Status).await.unwrap();

        let (decoded, fds) = recv_with_fds(&server).await.unwrap();
        assert!(matches!(decoded, IpcMessage::Status));
        assert!(fds.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn send_file_fd_survives_multi_chunk_frames() {
        use std::os::fd::AsFd;

        let (client, server) = UnixStream::pair().unwrap();
        let file = tempfile::tempfile().unwrap();

        // A frame much larger than the 8 KiB recv chunk, so the descriptor
        // (attached to the first bytes) must survive a multi-read assembly.
        let msg = IpcMessage::SendFileFd {
            filename: "x".repeat(100 * 1024),
            peer: "peer1".to_string(),
        };
        let send = send_with_fd(&client, &msg, file.as_fd());
        let recv = recv_with_fds(&server);
        let (sent, received) = tokio::join!(send, recv);
        sent.unwrap();
        let (decoded, fds) = received.unwrap();
        match decoded {
            IpcMessage::SendFileFd { filename, .. } => assert_eq!(filename.len(), 100 * 1024),
            other => panic!("wrong variant: {other:?}"),
        }
        assert_eq!(fds.len(), 1);
    }

    #[test]
    fn exit_node_requests_roundtrip() {
        for req in [
            IpcMessage::ExitNodeAllow {
                network: "n".into(),
                peer: "*".into(),
                allow: true,
            },
            IpcMessage::ExitNodeUse {
                network: "n".into(),
                peer: Some("host".into()),
            },
            IpcMessage::ExitNodeUse {
                network: "n".into(),
                peer: None,
            },
            IpcMessage::ExitNodeStatus { network: None },
            IpcMessage::V4BridgeShow,
        ] {
            let decoded = roundtrip(&req);
            assert_eq!(format!("{req:?}"), format!("{decoded:?}"));
        }
    }

    #[test]
    fn exit_node_state_roundtrips() {
        let resp = IpcMessage::ExitNodeState {
            networks: vec![ExitNodeStatusView {
                network: "n".into(),
                allow: vec!["*".into()],
                using: Some("gw".into()),
                available: vec!["gw".into(), "v4only".into()],
                available_v6: vec!["gw".into()],
                available_v4: vec!["gw".into(), "v4only".into()],
                refused: vec!["v4only".into()],
                not_in_effect: Some("the peer is not in this network's roster".into()),
                tunnel_v4: false,
                tunnel_v6: true,
            }],
        };
        let decoded = roundtrip(&resp);
        match decoded {
            IpcMessage::ExitNodeState { networks } => {
                assert_eq!(networks.len(), 1);
                assert_eq!(networks[0].using.as_deref(), Some("gw"));
                // `available_v6` is a subset of `available`, not a replacement:
                // an IPv6-only client needs both lists to say "this gateway
                // exists but cannot carry your only family".
                assert_eq!(networks[0].available_v6, vec!["gw".to_string()]);
                assert_eq!(networks[0].available_v4, vec!["gw", "v4only"]);
                // A selection that is configured but not installed says so, or
                // `using: gw` reads as a tunnel that is carrying traffic.
                assert!(networks[0].not_in_effect.is_some());
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn v4_bridge_state_roundtrips() {
        let view = V4BridgeView {
            enabled: true,
            running: true,
            host_v4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ports: vec![80, 5432, 8080],
            in_app_helper: false,
        };
        match roundtrip(&IpcMessage::V4BridgeState(view.clone())) {
            IpcMessage::V4BridgeState(decoded) => assert_eq!(decoded, view),
            other => panic!("wrong variant: {other:?}"),
        }
        let idle = V4BridgeView {
            enabled: false,
            running: false,
            host_v4: None,
            ports: Vec::new(),
            in_app_helper: false,
        };
        match roundtrip(&IpcMessage::V4BridgeState(idle.clone())) {
            IpcMessage::V4BridgeState(decoded) => assert_eq!(decoded, idle),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// `available_v6` is `#[serde(default)]`, so a reply from a daemon that
    /// predates it still decodes: a CLI upgraded ahead of its daemon reads no
    /// IPv6-capable gateways, which is what that daemon meant.
    #[test]
    fn exit_node_state_decodes_without_the_ipv6_fields() {
        #[derive(Serialize)]
        struct OldView {
            network: String,
            allow: Vec<String>,
            using: Option<String>,
            available: Vec<String>,
        }
        let bytes = rmp_serde::to_vec_named(&OldView {
            network: "n".into(),
            allow: vec![],
            using: None,
            available: vec!["gw".into()],
        })
        .unwrap();
        let decoded: ExitNodeStatusView = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(decoded.available, vec!["gw".to_string()]);
        assert!(decoded.available_v6.is_empty());
        assert!(decoded.available_v4.is_empty());
    }

    #[test]
    fn firewall_suggest_roundtrips_through_named_codec() {
        // `HostSuggestions` reaches the CLI through this codec and the mesh
        // through the signed blob, and the two encodings disagree about what an
        // absent field means. It carries no `skip_serializing_if` for that
        // reason (see `a_deny_only_suggestion_does_not_decode_as_an_allow`); this
        // pins the IPC half, that one pins the wire half.
        use crate::policy::HostSuggestions;
        use std::collections::BTreeMap;

        let mut fw: SuggestedFirewall = BTreeMap::new();
        fw.insert(
            "alpha".to_string(),
            HostSuggestions {
                allows: [("beta".to_string(), "22".to_string())].into(),
                denies: BTreeMap::new(),
            },
        );
        fw.insert(
            "gamma".to_string(),
            HostSuggestions {
                allows: [("alpha".to_string(), "8080".to_string())].into(),
                denies: BTreeMap::new(),
            },
        );
        let msg = IpcMessage::FirewallSuggest {
            network: "net1".to_string(),
            suggestions: fw,
        };

        let mut codec = MsgpackCodec::<IpcMessage>::new();
        let mut buf = BytesMut::new();
        codec.encode(msg, &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().expect("frame not complete");
        match decoded {
            IpcMessage::FirewallSuggest {
                network,
                suggestions,
            } => {
                assert_eq!(network, "net1");
                assert_eq!(suggestions.len(), 2);
                let gamma = suggestions.get("gamma").unwrap();
                assert_eq!(gamma.allows.get("alpha").map(|s| s.as_str()), Some("8080"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn firewall_test_roundtrips() {
        for msg in [
            IpcMessage::FirewallTest {
                peer: "laptop".into(),
                direction: Direction::In,
                protocol: Protocol::Tcp,
                port: Some(22),
                network: Some("home".into()),
            },
            IpcMessage::FirewallTest {
                peer: "laptop".into(),
                direction: Direction::Out,
                protocol: Protocol::Icmp,
                port: None,
                network: None,
            },
            IpcMessage::FirewallTestResult {
                peer_name: "laptop".into(),
                identity: "k3x9f2a1b0".into(),
                action: Action::Allow,
                rule_index: Some(2),
                rule: Some(FirewallRuleView {
                    direction: Direction::In,
                    action: Action::Allow,
                    protocol: Protocol::Tcp,
                    port: "22".into(),
                    peer: "any".into(),
                    network: "home".into(),
                    suggested_by: Some("home".into()),
                }),
                disabled: false,
                reject: false,
                return_traffic: false,
                networks: vec!["home".into()],
                connected: true,
            },
            IpcMessage::FirewallTestResult {
                peer_name: "laptop".into(),
                identity: "k3x9f2a1b0".into(),
                action: Action::Deny,
                rule_index: None,
                rule: None,
                disabled: false,
                reject: true,
                return_traffic: true,
                networks: vec![],
                connected: false,
            },
        ] {
            let decoded = roundtrip(&msg);
            assert_eq!(format!("{msg:?}"), format!("{decoded:?}"));
        }
    }

    #[test]
    fn test_response_roundtrip() {
        let key = iroh::SecretKey::generate().public();
        let resp = IpcMessage::Created {
            name: "test".to_string(),
            network_key: key,
            my_ipv6: Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 5),
        };
        let decoded = roundtrip(&resp);
        match decoded {
            IpcMessage::Created {
                name,
                network_key,
                my_ipv6,
            } => {
                assert_eq!(name, "test");
                assert_eq!(network_key, key);
                assert_eq!(my_ipv6, Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 5));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_report_bundle_roundtrip() {
        let resp = IpcMessage::ReportBundle {
            path: "/tmp/rayfish-report-123.tgz".to_string(),
            issue_title: "[report] diagnostics".to_string(),
            issue_body: "body".to_string(),
        };
        let bytes = rmp_serde::to_vec(&resp).unwrap();
        let decoded: IpcMessage = rmp_serde::from_slice(&bytes).unwrap();
        match decoded {
            IpcMessage::ReportBundle { path, .. } => {
                assert!(path.ends_with(".tgz"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_logs_request_roundtrip() {
        let req = IpcMessage::Logs {
            since: Some(Duration::from_secs(9000)),
            follow: true,
        };
        let decoded = roundtrip(&req);
        match decoded {
            IpcMessage::Logs { since, follow } => {
                assert_eq!(since, Some(Duration::from_secs(9000)));
                assert!(follow);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// A `LogChunk` is a `Vec<u8>`, which msgpack writes as an array of ints:
    /// a byte over 0x7f costs two. The daemon sizes chunks against
    /// `MAX_FRAME_LEN` and so has to allow for that expansion, so pin the
    /// worst case here — all-high bytes, a full chunk's worth — rather than
    /// discovering it as a runtime "frame too large" on a log line with
    /// non-ASCII in it.
    #[test]
    fn test_log_chunk_fits_a_frame() {
        let chunk = IpcMessage::LogChunk {
            data: vec![0xffu8; LOG_CHUNK_BYTES],
        };
        let mut buf = BytesMut::new();
        MsgpackCodec::new().encode(chunk, &mut buf).unwrap();
        assert!(
            buf.len() <= MAX_FRAME_LEN,
            "a full log chunk framed to {} bytes, over the {MAX_FRAME_LEN} cap",
            buf.len()
        );
    }

    #[test]
    fn test_invite_create_roundtrip() {
        let req = IpcMessage::InviteCreate {
            network: "gaming".to_string(),
            expires_secs: 604_800,
            hostname: None,
            reusable: true,
        };
        // The IPC codec uses `to_vec_named`; positional encoding can't survive a
        // `skip_serializing_if` field followed by another field.
        let decoded = roundtrip(&req);
        match decoded {
            IpcMessage::InviteCreate {
                network,
                expires_secs,
                hostname: _,
                reusable,
            } => {
                assert_eq!(network, "gaming");
                assert_eq!(expires_secs, 604_800);
                assert!(reusable);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn managed_hostname_rejects_non_dns_labels() {
        assert!("build-box".parse::<MachineHostname>().is_ok());
        assert!("Build Box".parse::<MachineHostname>().is_err());
        assert!("-build-box".parse::<MachineHostname>().is_err());
        let encoded = rmp_serde::to_vec_named("Build Box").unwrap();
        assert!(rmp_serde::from_slice::<MachineHostname>(&encoded).is_err());
    }

    #[test]
    fn delegated_join_roundtrip_preserves_domain_types() {
        let request = IpcMessage::DelegatedJoin {
            machine: ManagedMachineSelector::new("build-box".to_string()),
            network: NetworkName::new("infra".to_string()),
            hostname: Some("build-box".parse().unwrap()),
            auto_accept_firewall: true,
            auto_accept_files: true,
        };
        let decoded = roundtrip(&request);
        match decoded {
            IpcMessage::DelegatedJoin {
                machine,
                network,
                hostname,
                ..
            } => {
                assert_eq!(machine.as_ref(), "build-box");
                assert_eq!(network.as_ref(), "infra");
                assert_eq!(hostname.unwrap().as_ref(), "build-box");
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn enrollment_ticket_debug_is_redacted() {
        let controller = EndpointAddr::from(iroh::SecretKey::generate().public());
        let ticket = EnrollmentTicket::new(controller, [7; 32]);
        let debug = format!("{ticket:?}");
        assert_eq!(debug, "EnrollmentTicket([redacted])");
    }

    #[test]
    fn enrollment_ticket_string_and_ipc_roundtrip() {
        let controller = EndpointAddr::from(iroh::SecretKey::generate().public());
        let ticket = EnrollmentTicket::new(controller.clone(), [7; 32]);

        let encoded = ticket.to_string();
        assert!(encoded.starts_with("raymachine"));
        let decoded: EnrollmentTicket = encoded.parse().unwrap();
        assert_eq!(decoded.controller(), &controller);
        assert_eq!(decoded.secret(), &[7; 32]);

        let ipc_bytes = rmp_serde::to_vec_named(&ticket).unwrap();
        let ipc_decoded: EnrollmentTicket = rmp_serde::from_slice(&ipc_bytes).unwrap();
        assert_eq!(ipc_decoded, ticket);
    }

    #[test]
    fn enrollment_ticket_rejects_another_ticket_kind() {
        let error = "endpointaaaa".parse::<EnrollmentTicket>().unwrap_err();
        assert!(error.to_string().contains("wrong prefix"));
    }

    #[test]
    fn test_invite_list_response_roundtrip() {
        let resp = IpcMessage::InviteListResponse {
            invites: vec![InviteInfo {
                id: "ab3f9c01".to_string(),
                status: "pending".to_string(),
                created: 1000,
                expires: 2000,
                redeemer: None,
                hostname: None,
                reusable: false,
            }],
        };
        let decoded = roundtrip(&resp);
        match decoded {
            IpcMessage::InviteListResponse { invites } => {
                assert_eq!(invites.len(), 1);
                assert_eq!(invites[0].status, "pending");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_join_with_invite_roundtrip() {
        let coord = iroh::SecretKey::generate().public();
        let req = IpcMessage::Join {
            network_key: "abc".to_string(),
            name: None,
            hostname: None,
            transport: None,
            invite: Some(vec![1, 2, 3]),
            coordinator: Some(coord),
            auto_accept_firewall: false,
            auto_accept_files: false,
        };
        let bytes = rmp_serde::to_vec(&req).unwrap();
        let decoded: IpcMessage = rmp_serde::from_slice(&bytes).unwrap();
        match decoded {
            IpcMessage::Join {
                invite,
                coordinator,
                ..
            } => {
                assert_eq!(invite, Some(vec![1, 2, 3]));
                assert_eq!(coordinator, Some(coord));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_connect_roundtrip() {
        let req = IpcMessage::Connect {
            peer: "peerabc".to_string(),
            hostname: Some("laptop".to_string()),
        };
        let decoded = roundtrip(&req);
        match decoded {
            IpcMessage::Connect { peer, hostname } => {
                assert_eq!(peer, "peerabc");
                assert_eq!(hostname.as_deref(), Some("laptop"));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn config_mutation_messages_roundtrip() {
        // Every single-value setting rides these three variants (`ray mdns`,
        // `ray config set`, `ray files download-dir`, `ray firewall off`, ...);
        // the wire types must survive the named-map codec.
        for msg in [
            IpcMessage::ConfigSet {
                key: NodeKey::Global(crate::GlobalKey::AutoUpdate),
                value: "off".to_string(),
                replace: false,
            },
            IpcMessage::ConfigSet {
                key: NodeKey::Global(crate::GlobalKey::DownloadDir),
                value: "/srv/dl".to_string(),
                replace: false,
            },
            IpcMessage::ConfigUnset {
                key: NodeKey::Global(crate::GlobalKey::Relay),
            },
            IpcMessage::ConfigGet { key: None },
            IpcMessage::NetConfigSet {
                network: "gaming".to_string(),
                key: NetworkKey::EphemeralTtl,
                value: "7200".to_string(),
            },
            IpcMessage::NetConfigGet {
                network: "gaming".to_string(),
                key: None,
            },
        ] {
            roundtrip(&msg);
        }

        let resp = IpcMessage::ConfigValues {
            rows: vec![("auto-update".to_string(), "off".to_string())],
        };
        match roundtrip(&resp) {
            IpcMessage::ConfigValues { rows } => {
                assert_eq!(rows, vec![("auto-update".to_string(), "off".to_string())]);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_status_response_roundtrip() {
        let ep_id = iroh::SecretKey::generate().public();
        let peer_id = iroh::SecretKey::generate().public();
        let resp = IpcMessage::StatusResponse(NodeStatus {
            endpoint_id: ep_id,
            mdns_enabled: true,
            auto_update: false,
            active: true,
            identity: Some(ep_id),
            daemon_version: "0.1.0".to_string(),
            networks: vec![NetworkStatus {
                name: "gaming".to_string(),
                role: NetworkRole::Coordinator,
                mode: Some(GroupMode::Restricted),
                my_ipv6: Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 5),
                my_hostname: Some("alice".to_string()),
                network_key: Some("abc123".to_string()),
                member_count: 2,
                peers: vec![PeerStatus {
                    endpoint_id: peer_id,
                    ipv6: Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 6),
                    hostname: None,
                    user_identity: None,
                    is_own_device: false,
                    incompatible: false,
                    connection: None,
                    rtt_high: false,
                    state: PeerState::Idle,
                    exit_node: false,
                    exit_in_use: false,
                    is_coordinator: false,
                }],
                pending_suggestions: 0,
                pending_requests: 0,
                aliases: BTreeMap::new(),
                ephemeral_ttl_secs: None,
                my_exit_node: None,
                exit_offering: false,
                incompatible: None,
                group: Some("Company A".to_string()),
                created_at: Some(UnixTimestampSecs::from_secs(1_700_000_000)),
            }],
            packets_rx: 0,
            packets_tx: 0,
            bytes_rx: 0,
            bytes_tx: 0,
            pending_files: 0,
            pending_connects: 0,
            connection_errors: vec![ConnectionErrorInfo {
                peer: peer_id,
                message: "connection denied by recipient".into(),
            }],
            pending_networks: vec![],
            inactive_networks: vec![],
            lan_peers: vec![LanPeerInfo {
                endpoint_id: peer_id,
                short_id: peer_id.fmt_short().to_string(),
                addrs: vec!["192.168.1.31:57012".to_string()],
                last_seen_secs: 4,
                shared_network: None,
            }],
            network_groups: vec![NetworkGroup {
                name: "Company A".to_string(),
                created_at: UnixTimestampSecs::from_secs(1_700_000_000),
            }],
        });
        // The IPC codec uses `to_vec_named`; positional encoding can't survive
        // NetworkStatus's `skip_serializing_if` fields (ephemeral_ttl_secs,
        // my_exit_node) sitting ahead of exit_offering.
        let bytes = rmp_serde::to_vec_named(&resp).unwrap();
        let decoded: IpcMessage = rmp_serde::from_slice(&bytes).unwrap();
        match decoded {
            IpcMessage::StatusResponse(NodeStatus {
                endpoint_id,
                networks,
                lan_peers,
                connection_errors,
                ..
            }) => {
                assert_eq!(endpoint_id, ep_id);
                assert_eq!(networks.len(), 1);
                assert_eq!(networks[0].peers[0].endpoint_id, peer_id);
                assert_eq!(lan_peers.len(), 1);
                assert_eq!(lan_peers[0].endpoint_id, peer_id);
                assert_eq!(connection_errors[0].peer, peer_id);
                assert_eq!(
                    connection_errors[0].message,
                    "connection denied by recipient"
                );
            }
            _ => panic!("wrong variant"),
        }

        // `StatusResponse` was a struct variant; a reader built before it
        // wrapped `NodeStatus` still decodes the reply.
        #[derive(Deserialize)]
        enum OldReader {
            StatusResponse {
                endpoint_id: EndpointId,
                active: bool,
            },
        }
        let OldReader::StatusResponse {
            endpoint_id,
            active,
        } = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(endpoint_id, ep_id);
        assert!(active);
    }

    /// A newtype variant around a struct encodes exactly like the struct
    /// variant it replaced.
    #[test]
    fn a_wrapped_struct_variant_keeps_its_encoding() {
        #[derive(Serialize)]
        struct Fields {
            a: u8,
            b: String,
        }
        #[derive(Serialize)]
        enum Wrapped {
            V(Fields),
        }
        #[derive(Serialize)]
        enum Inline {
            V { a: u8, b: String },
        }
        let wrapped = Wrapped::V(Fields {
            a: 1,
            b: "x".into(),
        });
        let inline = Inline::V {
            a: 1,
            b: "x".into(),
        };
        assert_eq!(
            rmp_serde::to_vec_named(&wrapped).unwrap(),
            rmp_serde::to_vec_named(&inline).unwrap()
        );
    }

    #[test]
    fn lan_peer_messages_roundtrip() {
        let ep_id = iroh::SecretKey::from_bytes(&[7u8; 32]).public();
        let req = rmp_serde::to_vec_named(&IpcMessage::ListLanPeers).unwrap();
        assert!(matches!(
            rmp_serde::from_slice::<IpcMessage>(&req).unwrap(),
            IpcMessage::ListLanPeers
        ));

        let resp = IpcMessage::LanPeersList {
            peers: vec![LanPeerInfo {
                endpoint_id: ep_id,
                short_id: ep_id.fmt_short().to_string(),
                addrs: vec!["192.168.1.24:41641".to_string()],
                last_seen_secs: 3,
                shared_network: Some("home".to_string()),
            }],
            mdns_enabled: true,
        };
        match roundtrip(&resp) {
            IpcMessage::LanPeersList {
                peers,
                mdns_enabled,
            } => {
                assert!(mdns_enabled);
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].endpoint_id, ep_id);
                assert_eq!(peers[0].addrs, vec!["192.168.1.24:41641".to_string()]);
                assert_eq!(peers[0].shared_network.as_deref(), Some("home"));
            }
            _ => panic!("wrong variant"),
        }
    }

    mod ping_compatibility {
        use super::super::*;

        #[derive(Serialize, Deserialize)]
        enum OldReply {
            PingResponse {
                peer_name: String,
                conn_type: ConnType,
                remote_addr: Option<String>,
                network: String,
                probes: Vec<Option<f64>>,
            },
        }

        fn observations() -> Vec<PingProbeDetails> {
            let direct = PingSelectedPath {
                conn_type: ConnType::Direct,
                remote_addr: "ip:192.0.2.1:41383".into(),
            };
            let relay = PingSelectedPath {
                conn_type: ConnType::Relay,
                remote_addr: "relay:https://relay.example/".into(),
            };
            vec![PingProbeDetails {
                outcome: PingProbeOutcome::Reply,
                selected_path_before: Some(direct),
                selected_path_after: Some(relay),
                selection_changed: true,
                path_history_incomplete: false,
                connection_changed: false,
            }]
        }

        #[test]
        fn old_ping_reply_has_no_per_probe_path_evidence() {
            let old = OldReply::PingResponse {
                peer_name: "peer".into(),
                conn_type: ConnType::Relay,
                remote_addr: Some("relay:https://relay.example/".into()),
                network: "net".into(),
                probes: vec![Some(7.0), None],
            };
            let encoded = rmp_serde::to_vec_named(&old).unwrap();
            let IpcMessage::PingResponse {
                probes,
                probe_details,
                ..
            } = rmp_serde::from_slice(&encoded).unwrap()
            else {
                panic!("wrong variant")
            };
            assert_eq!(probes, vec![Some(7.0), None]);
            assert!(probe_details.is_empty());
        }

        #[test]
        fn ping_observations_roundtrip_and_old_clients_ignore_them() {
            let response = IpcMessage::PingResponse {
                peer_name: "peer".into(),
                conn_type: ConnType::Relay,
                remote_addr: Some("relay:https://relay.example/".into()),
                network: "net".into(),
                probes: vec![Some(7.0)],
                probe_details: observations(),
            };
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            let IpcMessage::PingResponse { probe_details, .. } =
                rmp_serde::from_slice(&encoded).unwrap()
            else {
                panic!("wrong variant")
            };
            assert_eq!(probe_details, observations());
            let OldReply::PingResponse {
                probes, conn_type, ..
            } = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(probes, vec![Some(7.0)]);
            assert_eq!(conn_type, ConnType::Relay);
        }
    }
}
