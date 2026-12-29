//! Only `start` starts the node: every other call on a stopped node fails or
//! reads saved state.

use std::net::{Ipv4Addr, SocketAddr};
#[cfg(target_os = "android")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::EndpointId;
use rayfish::config::QuicEngine as CoreQuicEngine;
use rayfish::config::settings::{GlobalKey, NetworkKey};
use rayfish::daemon::{DaemonState, Done, FirewallView, JoinOutcome, build_headless, transfers};
use rayfish::deeplink::{self, RayfishLink};
use rayfish::firewall::{Action, Direction, Protocol};
use rayfish::invite::DecodedInvite;
use rayfish::membership::GroupMode;
#[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
use rayfish::membership::{self};
use rayfish::{config, control, hostname, identity, ipc, keybackup};
use tokio::runtime::Runtime;
use tokio::time::timeout;

#[cfg(target_os = "android")]
use super::android_tun::{AndroidTunReader, AndroidTunWriter};
use super::diag;
use super::error::RayError;
use super::file_events::{FileChangeListener, FileWatch};
use super::network_view::{
    firewall_rule_info, merge_networks, network_auto_accept_firewall, network_detail,
    saved_networks_status,
};
use super::node_view::{
    FileOffer, FirewallStateInfo, HealthSnapshot, IdentityBackup, InboundPolicy, InboundSettings,
    Invitation, LinkAction, NetworkConnState, NetworkFirewallInfo, NetworkHealth, NetworkInfo,
    PeerConnState, PendingRequest, QueuedSend, QuicEngine, Status, Transfer, TransferState,
};

/// How long [`Node::stop`] waits for the daemon to close before giving up. Long
/// enough for QUIC connections to terminate cleanly and the blob store to flush,
/// short enough that a caller on an Android main/binder thread is never held for
/// what the system would count as an ANR.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long [`Node::start`] waits for the daemon to build. Generous, because a
/// cold start does disk and network work (identity, endpoint bind, relay probe)
/// on a phone that may be on a bad link; this is a backstop against a build that
/// never returns at all, not a latency budget.
const START_TIMEOUT: Duration = Duration::from_secs(45);

/// The FFI object. Owns a multi-thread tokio runtime and, once started, an
/// `Arc<DaemonState>` shared with the core's background tasks.
#[derive(uniffi::Object)]
pub struct Node {
    runtime: Runtime,
    // Never held across a `runtime.block_on(...)`: lock briefly to read/clone the
    // `Arc<DaemonState>` or to commit `start`, release, then run async work.
    state: Mutex<Option<Arc<DaemonState>>>,
}

impl Node {
    /// Clone out the started `DaemonState`, or `NotStarted`. Releases the lock
    /// before returning so callers never hold it across `block_on`.
    fn state(&self) -> Result<Arc<DaemonState>, RayError> {
        self.state
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or(RayError::NotStarted)
    }

    /// Run a synchronous daemon operation against the running state.
    fn call<T, E: Into<RayError>>(
        &self,
        f: impl FnOnce(&DaemonState) -> Result<T, E>,
    ) -> Result<(), RayError> {
        f(&*self.state()?).map(drop).map_err(Into::into)
    }

    /// Run an async daemon operation to completion on the node's runtime.
    fn run_with<T, E: Into<RayError>, F: Future<Output = Result<T, E>>>(
        &self,
        f: impl FnOnce(Arc<DaemonState>) -> F,
    ) -> Result<T, RayError> {
        self.runtime.block_on(f(self.state()?)).map_err(Into::into)
    }

    /// [`Self::run_with`] for operations whose success value is unused.
    fn run<T, E: Into<RayError>, F: Future<Output = Result<T, E>>>(
        &self,
        f: impl FnOnce(Arc<DaemonState>) -> F,
    ) -> Result<(), RayError> {
        self.run_with(f).map(drop)
    }

    fn edit_blocked(&self, peer: &str, remove: bool) -> Result<(), RayError> {
        self.run(|s| async move { s.edit_peer_list(GlobalKey::Blocked, peer, remove).await })
    }

    fn set_global(&self, key: GlobalKey, value: &str) -> Result<(), RayError> {
        self.run(|s| async move { s.config_set(key, value).await })
    }

    /// This node's endpoint id, read from a fresh `status()` snapshot.
    fn node_id(state: &Arc<DaemonState>) -> String {
        state.status().endpoint_id.to_string()
    }
}

#[uniffi::export]
impl Node {
    /// `config_dir` is the app-private directory (Kotlin `Context.getFilesDir()`)
    /// where identity + config live. It is published to the core through
    /// `config::set_config_dir_override`, which `config::config_dir()` honors
    /// ahead of `RAYFISH_CONFIG_DIR` on every platform.
    #[uniffi::constructor]
    pub fn new(config_dir: String) -> Arc<Self> {
        // Capture the core's tracing output for Android diagnostics. Idempotent;
        // safe to call once per process (Node is a process singleton).
        diag::install();
        // Set before any core call reads config. Not an environment write: that
        // is undefined behaviour once the runtime's threads are up, and it also
        // let one test redirect another's config reads mid-test.
        config::set_config_dir_override(PathBuf::from(&config_dir));
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        // An iOS packet tunnel is killed past roughly 50 MB. Every worker brings
        // its own stack and allocator caches, and the mesh needs few of them.
        #[cfg(target_os = "ios")]
        builder.worker_threads(2).max_blocking_threads(8);
        let runtime = builder
            .enable_all()
            .build()
            .expect("failed to build tokio runtime");
        Arc::new(Self {
            runtime,
            state: Mutex::new(None),
        })
    }

    /// Build the headless daemon (identity, endpoint, blob store, resolver) and
    /// bring the saved networks' control plane up. Idempotent: a second call is a
    /// no-op success. Must run before `join`/`create`/`pair`/`up`.
    ///
    pub fn start(&self) -> Result<(), RayError> {
        // Fast path: already started. Check briefly, then release the lock.
        if self.state.lock().unwrap().is_some() {
            return Ok(());
        }

        // Bounded, because the one way this call can fail to return is fatal to
        // the app: opening the blob store takes redb's exclusive lock on
        // `blobs.db`, and a second open does not fail, it waits. So a rebuild
        // that overlaps a store the previous daemon has not released yet would
        // block here forever, on a thread that holds NodeHolder's monitor, and
        // every later start/stop/up would queue behind it (the reported "the
        // phone never came back online"). Failing is recoverable; wedging is not.
        let state = self
            .runtime
            .block_on(async { timeout(START_TIMEOUT, build_headless(true)).await })
            .map_err(|_| {
                tracing::error!(
                    timeout_secs = START_TIMEOUT.as_secs(),
                    "Node.start: building the daemon timed out"
                );
                RayError::Network("node start timed out".to_string())
            })?
            .map_err(RayError::network)?;

        // Commit under the lock, re-checking for a racing `start` that won while
        // we were building. If one did, keep the winner and shut ours down: a
        // plain drop would leave a second endpoint live and, worse, a second
        // blob store holding the exclusive redb lock on `blobs.db`, which no
        // later `start` in this process could then reopen.
        let loser = {
            let mut guard = self.state.lock().unwrap();
            match guard.is_none() {
                true => {
                    *guard = Some(state);
                    None
                }
                false => Some(state),
            }
        };
        if let Some(loser) = loser {
            tracing::warn!("Node.start: a concurrent start won; shutting the extra daemon down");
            self.runtime.block_on(loser.shutdown_and_close());
        }
        Ok(())
    }

    /// Join an existing network by invite code (or a bare room id / network
    /// pubkey). Maps the core's join result to a [`NetworkInfo`].
    pub fn join(&self, code: String) -> Result<NetworkInfo, RayError> {
        let state = self.state()?;

        let target = DecodedInvite::join_target(&code);
        let result = self.runtime.block_on(state.join_network(
            &target.network_key,
            None,
            None,
            target.invite,
            target.coordinator,
            false, // auto_accept_firewall
            true,  // auto_accept_files (own-device offers, identity-checked)
        ));

        match result.map_err(|e| RayError::JoinFailed(e.to_string()))? {
            JoinOutcome::Joined(joined) => Ok(NetworkInfo {
                name: joined.name,
                node_id: Self::node_id(&state),
                ipv6: joined.my_ipv6.to_string(),
                pending: false,
            }),
            // Closed network without a valid invite: queued for coordinator approval
            // and retried in the background. Report it as pending so the UI can say so.
            JoinOutcome::Queued(_) => Ok(NetworkInfo {
                name: target.network_key,
                node_id: Self::node_id(&state),
                ipv6: String::new(),
                pending: true,
            }),
        }
    }

    /// Create a new network (default CLOSED membership) and register this node as
    /// its coordinator. `name` is optional; the core generates one if absent.
    pub fn create(&self, name: Option<String>) -> Result<NetworkInfo, RayError> {
        let state = self.state()?;

        // Default (CLOSED) membership: `GroupMode::Restricted`. No `--open`
        // affordance on mobile.
        let created =
            self.runtime
                .block_on(state.create_network(GroupMode::default(), name, None))?;
        Ok(NetworkInfo {
            name: created.name,
            node_id: Self::node_id(&state),
            ipv6: created.my_ipv6.to_string(),
            pending: false,
        })
    }

    /// Mint a single-use invite code for `network` (default 7d TTL), to share.
    pub fn invite(&self, network: String) -> Result<String, RayError> {
        // 7 days, single-use, coordinator-picked hostname (None).
        self.run_with(|s| async move {
            s.invite_create(&network, 7 * 24 * 60 * 60, None, false)
                .await
        })
        .map(|invite| invite.code)
    }

    /// Leave `network`: tears down its runtime and removes it from config.
    pub fn leave(&self, network: String) -> Result<(), RayError> {
        self.run(|s| async move { s.leave_network(&network).await })
    }

    /// Set this device's hostname on `network`. Validated by the core.
    pub fn set_hostname(&self, network: String, hostname: String) -> Result<(), RayError> {
        self.run(|s| async move {
            s.set_hostname(&network, &hostname)
                .await
                .map_err(|e| RayError::BadCode(e.to_string()))
        })
    }

    /// The device's default hostname (seeds every join, incl. pairing
    /// auto-joins). Empty when unset. Config-only; safe before `start`.
    pub fn default_hostname(&self) -> String {
        config::load()
            .ok()
            .and_then(|c| c.default_hostname)
            .unwrap_or_default()
    }

    /// Set the device's default hostname. Validated with the core's hostname
    /// rules; rejected names leave the stored value untouched. Config-only;
    /// safe before `start`.
    pub fn set_default_hostname(&self, name: String) -> Result<(), RayError> {
        if !hostname::is_valid_hostname(&name) {
            return Err(RayError::BadCode(format!(
                "invalid hostname '{name}': use 1-63 lowercase ASCII letters, digits, or hyphens (no leading/trailing hyphen)"
            )));
        }
        config::update_settings(|cfg| {
            cfg.default_hostname = Some(name);
            Ok(())
        })
        .map_err(RayError::network)?;
        Ok(())
    }

    /// Name the device after its Settings name on first run, so pairing
    /// auto-joins all use one name. Folded into a hostname the way the desktop
    /// folds its OS hostname, or `phone` when nothing usable is left. No-op once
    /// a name is set.
    pub fn seed_default_hostname(&self, name: String) -> Result<(), RayError> {
        let name = hostname::mesh_form(&name).unwrap_or_else(|| "phone".to_string());
        // One read-modify-write, so a rename landing at the same time wins.
        config::update_settings(|cfg| {
            if cfg.default_hostname.as_deref().is_none_or(str::is_empty) {
                cfg.default_hostname = Some(name);
            }
            Ok(())
        })
        .map_err(RayError::network)?;
        Ok(())
    }

    /// Saved engine selection. Available before the node starts.
    pub fn quic_engine(&self) -> Result<QuicEngine, RayError> {
        config::load()
            .map(|cfg| cfg.quic_engine.into())
            .map_err(RayError::network)
    }

    /// Save the engine selection. Restart the node to apply it.
    pub fn set_quic_engine(&self, engine: QuicEngine) -> Result<(), RayError> {
        let engine = CoreQuicEngine::from(engine);
        config::update_settings(|cfg| {
            config::config_set(cfg, GlobalKey::QuicEngine, engine.as_ref(), false)
        })
        .map(|_| ())
        .map_err(RayError::network)
    }

    /// Current firewall posture and rules.
    pub fn firewall_show(&self) -> Result<FirewallStateInfo, RayError> {
        let state = self.state()?;
        let FirewallView {
            default_inbound,
            default_outbound,
            reject,
            disabled,
            rules,
        } = state.firewall_show();
        let settings = config::load().ok();
        let mut networks: Vec<NetworkFirewallInfo> = state
            .status()
            .networks
            .into_iter()
            .map(|network| {
                let auto_accept = network_auto_accept_firewall(settings.as_ref(), &network.name);
                let pending_rules = state
                    .firewall_pending_rules(&network.name)
                    .unwrap_or_default()
                    .into_iter()
                    .map(firewall_rule_info)
                    .collect();
                NetworkFirewallInfo {
                    network: network.name,
                    auto_accept,
                    pending_rules,
                }
            })
            .collect();
        networks.sort_by_key(|n| n.network.to_lowercase());
        Ok(FirewallStateInfo {
            default_inbound: default_inbound.to_string(),
            default_outbound: default_outbound.to_string(),
            disabled,
            rules: rules.into_iter().map(firewall_rule_info).collect(),
            reject,
            networks,
        })
    }

    /// Add a firewall rule. `port`/`peer`/`network` are optional.
    pub fn firewall_add(
        &self,
        direction: String,
        action: String,
        protocol: String,
        port: Option<String>,
        peer: Option<String>,
        network: Option<String>,
    ) -> Result<(), RayError> {
        let state = self.state()?;
        let direction: Direction = direction.parse().map_err(RayError::Network)?;
        let action: Action = action.parse().map_err(RayError::Network)?;
        let protocol: Protocol = protocol.parse().map_err(RayError::Network)?;
        let result = self.runtime.block_on(state.firewall_add(
            direction,
            action,
            protocol,
            port.as_deref(),
            peer.as_deref(),
            network.as_deref(),
        ));
        result?;
        Ok(())
    }

    /// Remove the rule at the given index (as shown by firewall_show).
    pub fn firewall_remove(&self, index: u32) -> Result<(), RayError> {
        self.call(|s| s.firewall_remove(index as usize))
    }

    /// Set the inbound default action ("allow" or "deny"). Inbound ICMP-allow
    /// is a separate built-in and is unaffected.
    pub fn firewall_set_default_inbound(&self, action: String) -> Result<(), RayError> {
        let state = self.state()?;
        let action: Action = action.parse().map_err(RayError::Network)?;
        state.firewall_default(action)?;
        Ok(())
    }

    /// Set the outbound default action ("allow" or "deny").
    pub fn firewall_set_default_outbound(&self, action: String) -> Result<(), RayError> {
        let state = self.state()?;
        let action: Action = action.parse().map_err(RayError::Network)?;
        state.firewall_default_outbound(action)?;
        Ok(())
    }

    /// Enable or pause packet-firewall enforcement while keeping stored rules.
    pub fn firewall_set_enabled(&self, enabled: bool) -> Result<(), RayError> {
        self.call(|s| s.firewall_set_enabled(enabled))
    }

    /// Send TCP RST / ICMPv6 admin-prohibited instead of silently dropping blocked packets.
    pub fn firewall_set_reject(&self, reject: bool) -> Result<(), RayError> {
        self.call(|s| s.firewall_set_reject(reject))
    }

    /// Accept pending coordinator-suggested firewall rules for `network`.
    pub fn firewall_accept_suggestions(&self, network: String) -> Result<(), RayError> {
        self.call(|s| s.firewall_accept_suggestions(&network))
    }

    /// Dismiss pending coordinator-suggested firewall rules for `network`.
    pub fn firewall_deny_suggestions(&self, network: String) -> Result<(), RayError> {
        self.call(|s| s.firewall_deny_suggestions(&network))
    }

    /// Automatically apply coordinator-suggested firewall rules for `network`.
    pub fn set_network_firewall_auto_accept(
        &self,
        network: String,
        enabled: bool,
    ) -> Result<(), RayError> {
        let value = if enabled { "on" } else { "off" };
        self.run(|s| async move {
            s.net_config_set(&network, NetworkKey::AutoAcceptFirewall, value)
                .await
        })
    }

    /// Create a local network group/folder on this device.
    pub fn create_network_group(&self, name: String) -> Result<(), RayError> {
        config::create_network_group(&name).map_err(RayError::network)?;
        Ok(())
    }

    /// Rename a local network group/folder and update every network assigned to it.
    pub fn rename_network_group(&self, name: String, new_name: String) -> Result<(), RayError> {
        config::rename_network_group(&name, &new_name).map_err(RayError::network)?;
        Ok(())
    }

    /// Delete a local network group/folder, leaving its networks ungrouped.
    pub fn delete_network_group(&self, name: String) -> Result<(), RayError> {
        config::delete_network_group(&name).map_err(RayError::network)?;
        Ok(())
    }

    /// Assign a network to a local group (auto-creating it if needed), or clear
    /// its group when `group` is `None` or empty.
    pub fn set_network_group(
        &self,
        network: String,
        group: Option<String>,
    ) -> Result<(), RayError> {
        config::assign_network_group(&network, group.as_deref()).map_err(RayError::network)?;
        Ok(())
    }

    // --- Notifications: pending file offers, connect requests, join requests ---

    /// Send a file to a peer. `path` is a readable file path (the core reads its
    /// bytes and adds them to the blob store); `peer` is any identifier the core
    /// resolves: a hostname, mesh address, short id, or full endpoint id.
    /// Offers the file over `FILES_ALPN`; the recipient pulls the bytes on accept
    /// (or auto-accepts if it is one of the sender's own paired devices). Needs
    /// only the control plane ([`Node::start`]), not the tunnel, but the peer must
    /// be reachable. Runs to completion synchronously; callers drive it off the UI
    /// thread (Android's share flow runs it in a foreground service).
    /// The host OS reported a network change (Wi-Fi/cellular switch, roam,
    /// airplane-mode flip). Android blocks netlink route updates for apps, so
    /// the core cannot observe these itself (netwatch's Android monitor is a
    /// stub): the app must forward `ConnectivityManager` default-network
    /// callbacks here. The core rebinds its QUIC socket and re-probes paths.
    /// Cheap, idempotent, safe to call on every callback; a no-op before
    /// [`Node::start`].
    pub fn network_changed(&self) {
        if let Ok(state) = self.state() {
            self.runtime.block_on(state.network_changed());
        }
    }

    /// Dial an idle peer to check it is really reachable before sending to it,
    /// and leave the link up so the file offer lands on an awake device. Returns
    /// false when the peer did not answer; the caller can still send, the offer
    /// just parks in the outbox until the peer comes back.
    ///
    /// Blocks for up to the core's lazy-dial timeout. Cheap and immediate when a
    /// live connection already exists. A stopped node returns false.
    pub fn wake_peer(&self, peer: String) -> bool {
        let Ok(state) = self.state() else {
            return false;
        };
        self.runtime.block_on(state.wake_peer(&peer))
    }

    pub fn send_file(&self, path: String, peer: String) -> Result<(), RayError> {
        self.run(|s| async move { s.send_file(&path, &peer).await })
    }

    /// Subscribe to file/transfer changes, including one initial reconciliation.
    /// Close the returned handle when the platform observer stops.
    pub fn watch_files(
        &self,
        listener: Box<dyn FileChangeListener>,
    ) -> Result<Arc<FileWatch>, RayError> {
        let changes = self.state()?.subscribe_file_changes();
        Ok(FileWatch::start(&self.runtime, changes, listener))
    }

    /// Incoming file offers waiting to be accepted or declined.
    pub fn list_file_offers(&self) -> Result<Vec<FileOffer>, RayError> {
        let state = self.state()?;
        Ok(state
            .list_files()
            .incoming
            .into_iter()
            .map(|f| FileOffer {
                id: f.id,
                from: f.from,
                filename: f.filename,
                size: f.size,
                mime_type: f.mime_type,
                own_device: f.own_device,
            })
            .collect())
    }

    /// Outbound sends still sitting in the daemon's outbox, waiting for their
    /// peer. These are the only sends that can still be called off: once the
    /// offer is delivered the entry leaves the outbox and the file is the
    /// recipient's to accept or decline.
    pub fn list_queued_sends(&self) -> Result<Vec<QueuedSend>, RayError> {
        let state = self.state()?;
        Ok(state
            .list_files()
            .outbox
            .into_iter()
            .map(|e| QueuedSend {
                id: e.id,
                peer: e.peer,
                filename: e.filename,
                size: e.size,
            })
            .collect())
    }

    /// Call off a queued send, by the id from [`Node::list_queued_sends`].
    /// Fails if the offer has already been delivered, since there is nothing
    /// left on this side to withdraw.
    pub fn cancel_send(&self, id: u64) -> Result<(), RayError> {
        self.call(|s| s.cancel_send(id))
    }

    /// Cancel an outgoing transfer that has already been offered or started.
    pub fn cancel_transfer(&self, id: u64) -> Result<(), RayError> {
        self.call(|s| s.cancel_transfer(id))
    }

    /// In-flight and recently finished transfers, both directions. Terminal entries
    /// linger for 60s so a poller can see them before they expire. Cheap: safe to
    /// poll on a timer while a notification is on screen.
    pub fn list_transfers(&self) -> Result<Vec<Transfer>, RayError> {
        let state = self.state()?;
        Ok(state
            .list_transfers()
            .into_iter()
            .map(|t| Transfer {
                id: t.id,
                outgoing: t.outgoing,
                peer: t.peer,
                filename: t.filename,
                size: t.size,
                transferred: t.transferred,
                state: match t.state {
                    transfers::TransferState::Offered => TransferState::Offered,
                    transfers::TransferState::Transferring => TransferState::Transferring,
                    transfers::TransferState::Done => TransferState::Done,
                    transfers::TransferState::Failed => TransferState::Failed,
                },
            })
            .collect())
    }

    /// Accept a file offer, saving it under `output_dir` (an app-writable path).
    pub fn accept_file_offer(&self, id: u64, output_dir: String) -> Result<(), RayError> {
        let state = self.state()?;
        let out = if output_dir.is_empty() {
            None
        } else {
            Some(output_dir)
        };
        self.runtime.block_on(state.accept_file(id, out, None))?;
        Ok(())
    }

    /// Decline a file offer without downloading it.
    pub fn reject_file_offer(&self, id: u64) -> Result<(), RayError> {
        self.call(|s| s.reject_file(id))
    }

    /// Incoming `ray connect` friend requests waiting for a decision.
    pub fn list_connect_requests(&self) -> Result<Vec<PendingRequest>, RayError> {
        let state = self.state()?;
        Ok(state
            .list_connections()
            .into_iter()
            .map(PendingRequest::from)
            .collect())
    }

    /// Approve an incoming connect request (mints a direct 2-peer network).
    pub fn approve_connect_request(&self, short_id: String) -> Result<(), RayError> {
        self.run(|s| async move { s.approve_connection(&short_id).await })
    }

    /// Decline an incoming connect request.
    pub fn reject_connect_request(&self, short_id: String) -> Result<(), RayError> {
        self.call(|s| s.reject_connect(&short_id))
    }

    /// Decline an incoming connect request and block the requester.
    pub fn block_connect_request(&self, short_id: String) -> Result<(), RayError> {
        self.run(|s| async move { s.deny_connection(&short_id).await })
    }

    /// Ask the user behind `peer` (an identity) for a direct connection. They
    /// must approve it before a private network is created.
    pub fn connect_peer(&self, peer: String, hostname: Option<String>) -> Result<String, RayError> {
        self.run_with(|s| async move { s.connect(peer.trim(), hostname).await })
            .map(|r| r.summary())
    }

    /// Invitations coordinators delivered to this node, newest state included.
    pub fn list_invitations(&self) -> Result<Vec<Invitation>, RayError> {
        let invitations = self.run_with(|s| async move { s.list_invitations().await })?;
        Ok(invitations.into_iter().map(Invitation::from).collect())
    }

    /// Join the network an invitation names.
    pub fn accept_invitation(&self, id: String) -> Result<(), RayError> {
        self.run(|s| async move { s.accept_invitation(&id, None).await })
    }

    pub fn decline_invitation(&self, id: String) -> Result<(), RayError> {
        self.run(|s| async move { s.decline_invitation(&id).await })
    }

    /// Deliver an invite for `network` to `recipient`'s identity. An offline
    /// recipient is not an error: the node retries until the invite expires.
    pub fn send_invite(&self, network: String, recipient: String) -> Result<String, RayError> {
        let recipient: EndpointId = recipient.trim().parse().map_err(RayError::network)?;
        let state = self.state()?;
        let Done(message) = self
            .runtime
            .block_on(state.deliver_invite(&network, recipient))?;
        Ok(message)
    }

    /// Who may send connect requests and invitations, and who is blocked.
    pub fn inbound_settings(&self) -> Result<InboundSettings, RayError> {
        let settings = config::load_inbound().map_err(RayError::network)?;
        Ok(InboundSettings {
            policy: settings.inbound.into(),
            blocked: settings.blocked.iter().map(ToString::to_string).collect(),
        })
    }

    pub fn set_inbound_policy(&self, policy: InboundPolicy) -> Result<(), RayError> {
        let value = config::InboundPolicy::from(policy);
        self.set_global(GlobalKey::Inbound, value.as_ref())
    }

    /// Block `peer` (an identity, or a hostname this node knows).
    pub fn block_peer(&self, peer: String) -> Result<(), RayError> {
        self.edit_blocked(&peer, false)
    }

    pub fn unblock_peer(&self, peer: String) -> Result<(), RayError> {
        self.edit_blocked(&peer, true)
    }

    /// Join requests awaiting approval on a network we coordinate.
    pub fn list_join_requests(&self, network: String) -> Result<Vec<PendingRequest>, RayError> {
        let state = self.state()?;
        let requests = state.list_requests(&network)?;
        Ok(requests.into_iter().map(PendingRequest::from).collect())
    }

    /// Approve a pending join request on a network we coordinate.
    pub fn accept_join_request(&self, network: String, short_id: String) -> Result<(), RayError> {
        self.run(|s| async move { s.accept_request(&network, &short_id).await })
    }

    /// Deny a pending join request on a network we coordinate.
    pub fn deny_join_request(&self, network: String, short_id: String) -> Result<(), RayError> {
        self.call(|s| s.deny_request(&network, &short_id))
    }

    /// Whether this device already holds a device cert (it was paired to a
    /// primary). A paired device cannot start or accept further pairing, so the
    /// UI hides the pairing controls when this is true. Returns false before
    /// [`Node::start`] or when no cert is present.
    pub fn is_paired(&self) -> bool {
        self.state()
            .map(|s| s.current_device_cert().is_some())
            .unwrap_or(false)
    }

    /// Begin pairing: returns a ticket to show (as QR) to a device that will
    /// scan and call `pair`.
    pub fn start_pairing(&self) -> Result<String, RayError> {
        let state = self.state()?;
        state
            .start_pairing()
            .map_err(|error| RayError::PairFailed(error.to_string()))
    }

    /// Pair this device with a primary device using a scanned/pasted pairing
    /// ticket (`bs58(endpoint_id[32] || secret[32])`).
    pub fn pair(&self, ticket: String) -> Result<(), RayError> {
        let state = self.state()?;

        let (endpoint, secret) = control::decode_pairing_ticket(&ticket)
            .map_err(|e| RayError::BadCode(e.to_string()))?;

        self.runtime
            .block_on(state.pair_with_device(endpoint, secret.to_vec()))
            .map(drop)
            .map_err(|error| RayError::PairFailed(error.to_string()))
    }

    /// Unpair this device from its primary: leave every network it joined under
    /// the shared identity (peers drop it right away) and delete the stored
    /// device cert. Only meaningful when [`Node::is_paired`] is true; a node with
    /// no cert returns an error. Requires [`Node::start`].
    pub fn unpair(&self) -> Result<(), RayError> {
        let state = self.state()?;
        self.runtime
            .block_on(state.unpair_self())
            .map(drop)
            .map_err(|error| RayError::PairFailed(error.to_string()))
    }

    /// Whether this device has an identity on disk yet.
    ///
    /// False only before anything has started the node, since the first start
    /// mints one. That makes it the "has this person used the app" question, so
    /// the platform can offer a restore on a fresh install and never show that
    /// screen again, with no first-run flag of its own to keep in step.
    ///
    /// Reads a file. Does not need (and does not do) a [`Node::start`].
    pub fn has_identity(&self) -> bool {
        identity::load_existing()
            .map(|k| k.is_some())
            .unwrap_or(false)
    }

    /// Encrypt this device's identity, pairing certificate, and saved networks
    /// under `password` and return the backup code for a file or password manager.
    /// Format and threat model are in
    /// [`keybackup`]; the same code restores on desktop with
    /// `ray pair restore <code>`.
    ///
    /// Does not need [`Node::start`]: the key is read off disk, and mints one if
    /// the device has none yet, exactly as a start would.
    pub fn backup_identity(&self, password: String) -> Result<IdentityBackup, RayError> {
        let backup = keybackup::backup_current_identity(&password).map_err(RayError::network)?;
        // The public key is fine to log; the code never is.
        tracing::info!(id = %backup.public_key, "wrote identity backup");
        Ok(IdentityBackup {
            code: backup.code,
            public_key: backup.public_key,
        })
    }

    /// Replace this device's identity with the one in `code`.
    ///
    /// Refuses in two cases the caller is expected to handle rather than force:
    /// [`RayError::NodeRunning`] if the node has not been stopped (the endpoint
    /// is bound to the old key), and [`RayError::IdentityExists`] if a different
    /// identity is already on the device and `replace_existing` is false. Call
    /// again with the flag once the user has confirmed.
    ///
    /// A current backup restores the device cert and saved networks too. An old
    /// key-only backup clears a cert tied to a different key. Restoring the same
    /// identity can still recover missing metadata from a current backup.
    ///
    /// Returns the restored identity's public key. The caller must restart the
    /// node afterwards for it to take effect.
    pub fn restore_identity(
        &self,
        code: String,
        password: String,
        replace_existing: bool,
    ) -> Result<String, RayError> {
        if self.state.lock().unwrap().is_some() {
            return Err(RayError::NodeRunning);
        }

        let backup =
            keybackup::decrypt_backup(&code, &password).map_err(|_| RayError::BadBackup)?;
        let restored = backup.secret_key.public().to_string();

        // Deliberately not `load_or_create`: on a device with no identity yet
        // that would mint one, and the restore would then have to ask the user
        // for permission to overwrite a key it had just invented.
        let existing = identity::load_existing().map_err(RayError::network)?;
        let same_identity = existing
            .as_ref()
            .is_some_and(|key| key.public() == backup.secret_key.public());
        if let Some(existing) = existing
            && !replace_existing
            && !same_identity
        {
            return Err(RayError::IdentityExists(existing.public().to_string()));
        }

        let destroyed = keybackup::install(&backup, same_identity).map_err(RayError::network)?;
        if !destroyed.is_empty() {
            tracing::warn!(networks = ?destroyed, "destroyed networks were not restored");
        }

        tracing::info!(id = %restored, "restored identity from backup");
        Ok(restored)
    }

    /// Point the Magic DNS resolver at the phone's DNS so non-`.ray` queries are
    /// forwarded instead of refused. On Android there is no `resolv.conf` to
    /// capture (the desktop path), so the platform passes upstreams here before
    /// the tunnel captures all DNS. Requires [`Node::start`] first.
    ///
    /// Each entry may be a bare IPv4 (forwarded as cleartext UDP on port 53) or
    /// an `ip:port` socket address. The platform points this at a loopback
    /// `DnsResolver.rawQuery` proxy (`127.0.0.1:<port>`) so non-`.ray` lookups
    /// honor the system Private DNS (DoT/DoH); entries that parse as neither are
    /// ignored.
    pub fn set_dns_upstreams(&self, servers: Vec<String>) -> Result<(), RayError> {
        let state = self.state()?;
        let parsed: Vec<SocketAddr> = servers
            .iter()
            .filter_map(|s| {
                s.parse::<SocketAddr>().ok().or_else(|| {
                    s.parse::<Ipv4Addr>()
                        .ok()
                        .map(|ip| SocketAddr::from((ip, 53u16)))
                })
            })
            .collect();
        state.set_dns_upstream_addrs(parsed);
        Ok(())
    }

    /// Bring the data plane up over the `VpnService` fd: attach the fd's
    /// reader/writer to the running daemon and mark the data plane active.
    /// Requires [`Node::start`] first.
    pub fn up(&self, tun_fd: i32) -> Result<(), RayError> {
        #[cfg(not(target_os = "android"))]
        {
            let _ = tun_fd;
            Err(RayError::Network(
                "VpnService data plane is only supported on Android".to_owned(),
            ))
        }
        #[cfg(target_os = "android")]
        {
            // Kotlin calls `up(pfd.detachFd())`, so this descriptor is ours before
            // the first line of the body runs: its `ParcelFileDescriptor` no longer
            // owns anything and cannot close it for us. Take ownership here, ahead
            // of anything fallible, so every early return below closes it.
            //
            // Leaking it on a failure path is not a mere fd leak: the fd is the only
            // handle on the `VpnService` interface, so an unowned one keeps that
            // interface established for the life of the process. Android tears the
            // VPN down when the interface disappears (the framework's
            // `interfaceRemoved` observer), so a stranded fd leaves the system
            // showing a connected VPN while the app has fallen back to standby and
            // reports the tunnel off, with no way to disconnect short of Settings.
            // SAFETY: `tun_fd` came from Kotlin's `detachFd()`; nothing else owns or
            // closes it, so wrapping it here closes it exactly once.
            let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };

            let state = self.state()?;

            // `AndroidTunReader`/`AndroidTunWriter` wrap the fd in a `tokio` `AsyncFd`,
            // which registers with the reactor and must be built inside the runtime
            // context. `up` runs on a plain service thread, so enter the runtime for
            // the duration of this call before constructing them.
            let _guard = self.runtime.enter();

            // The writer owns a single `dup` of the fd; the reader consumes the
            // detached fd itself. Build the writer's dup first, while `tun` is still
            // owned here, so a failure closes it. Two owned fds, each closed exactly
            // once on drop (when `detach_tun`/`Drop` tears the tasks down).
            let writer = AndroidTunWriter::new(tun.as_raw_fd()).map_err(RayError::network)?;
            let reader = AndroidTunReader::new(tun).map_err(RayError::network)?;

            self.runtime.block_on(async {
                state.attach_tun(reader, writer).await;
                // Mark the data plane active (and configure Magic DNS) the same way
                // `run_daemon` does after attaching the desktop TUN.
                state.activate(None).await;
            });
            Ok(())
        }
    }

    /// Bring the data plane up over the utun interface of the iOS
    /// `NEPacketTunnelProvider` this process hosts. Call it once the provider's
    /// network settings are applied, so the interface exists. NetworkExtension
    /// owns the routes and DNS, so unlike Android's [`Node::up`] this configures
    /// nothing on the host. Requires [`Node::start`] first.
    pub fn up_packet_tunnel(&self) -> Result<(), RayError> {
        #[cfg(not(target_os = "ios"))]
        {
            Err(RayError::Network(
                "the packet tunnel data plane is only supported on iOS".to_owned(),
            ))
        }
        #[cfg(target_os = "ios")]
        {
            let state = self.state()?;
            // Opening the async utun registers it with the reactor, and this runs
            // on a provider thread outside the runtime.
            let _guard = self.runtime.enter();
            let (reader, writer) = rayfish::tun::open_packet_tunnel().map_err(RayError::network)?;
            self.runtime
                .block_on(state.attach_external_tun(reader, writer));
            Ok(())
        }
    }

    /// Tear the data plane down (stop the forward loop, close the fds) while
    /// keeping the control plane connected. Requires [`Node::start`] first.
    pub fn down(&self) -> Result<(), RayError> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            Err(RayError::Network(
                "the mobile data plane is only supported on Android and iOS".to_owned(),
            ))
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let state = self.state()?;
            state.detach_tun();
            Ok(())
        }
    }

    /// Fully tear down the control plane so the device goes offline: peers can
    /// no longer reach it and it drops out of every network's membership view.
    /// Cancels the daemon shutdown token and releases the shared state; the
    /// endpoint closes once the background tasks wind down. A later
    /// [`Node::start`] rebuilds from scratch. No-op if not started.
    ///
    /// This is the mobile "disable" semantics: unlike [`Node::down`] (standby,
    /// control plane stays connected), `stop` takes the node offline outright.
    pub fn stop(&self) {
        // Take the Arc out under the lock so the next `start` sees `None` and
        // rebuilds a fresh daemon. Block until the endpoint has closed so the
        // rebuilt endpoint does not overlap the old one (which would leave a
        // coordinator holding a stale session and the device showing offline).
        tracing::info!("Node.stop: taking node fully offline (mobile disable)");
        let state = self.state.lock().unwrap().take();
        if let Some(state) = state {
            // Tear the data plane down first: abort the TUN writer + mesh tasks so
            // both dups of the Android VPN fd close and the interface comes down.
            // `shutdown_and_close` cancels the token, shuts the router down and
            // closes the endpoint, but never touches the TUN tasks; the writer
            // does not observe the token either, so without this the fd would
            // leak and the tunnel would linger after disable.
            state.detach_tun();
            // Bounded: this runs on an Android main/binder thread by way of
            // NodeHolder.stopNode, so a wedged protocol handler or store actor
            // must not hang the app. Giving up here can leave the blob store's
            // redb lock held, in which case the next start() waits out its own
            // timeout and reports a failure. A recoverable failure beats a frozen
            // UI.
            let closed = self.runtime.block_on(async {
                timeout(SHUTDOWN_TIMEOUT, state.shutdown_and_close())
                    .await
                    .is_ok()
            });
            if closed {
                tracing::info!("Node.stop: data plane detached and endpoint closed");
            } else {
                tracing::error!(
                    timeout_secs = SHUTDOWN_TIMEOUT.as_secs(),
                    "Node.stop: shutdown timed out; the node may not restart until the app is restarted"
                );
            }
        } else {
            tracing::info!("Node.stop: no live state (already stopped)");
        }
    }

    /// Peers + addresses + running flag + per-network detail for the UI.
    /// Empty snapshot before [`Node::start`].
    pub fn status(&self) -> Status {
        let Some(state) = self.state.lock().unwrap().as_ref().cloned() else {
            // Stopped (the user disabled the tunnel): the control plane is gone,
            // so there is no live snapshot. Read the saved networks off disk and
            // present them offline (running: false, every peer offline) so the UI
            // can still list the user's networks with a red status dot.
            return saved_networks_status();
        };

        let ipc::NodeStatus {
            endpoint_id,
            active,
            networks,
            network_groups,
            pending_networks,
            inactive_networks,
            identity,
            ..
        } = state.status();

        let settings = config::load().ok();
        let mut detail = Vec::with_capacity(networks.len() + inactive_networks.len());
        let mut flat_peers = Vec::new();
        for n in &networks {
            let auto_accept = network_auto_accept_firewall(settings.as_ref(), &n.name);
            let network = network_detail(n, NetworkConnState::Connected, None, auto_accept);
            flat_peers.extend(network.peers.iter().cloned());
            detail.push(network);
        }
        // The node's own mesh address derives from its identity, so it needs no
        // joined network to be known. It is what the tunnel binds.
        let ipv6 = rayfish::membership::derive_ipv6(&endpoint_id).to_string();
        // `flat_peers` stays live-only on purpose: it is the set of peers we
        // hold connection state for, and an unregistered network has none.
        let detail = merge_networks(detail, &inactive_networks, &ipv6, settings.as_ref());
        Status {
            running: active,
            node_id: endpoint_id.to_string(),
            ipv6,
            peers: flat_peers,
            networks: detail,
            pending_networks,
            identity: identity.map(|id| id.to_string()),
            network_groups: network_groups.into_iter().map(Into::into).collect(),
        }
    }

    /// Lightweight health vitals for auto-telemetry. Reuses `status()` for mesh
    /// state and reads the diagnostics counters. Cumulative WARN/ERROR counts
    /// (since process start); reading does not reset them.
    pub fn health_snapshot(&self) -> HealthSnapshot {
        let s = self.status();
        let networks: Vec<NetworkHealth> = s
            .networks
            .iter()
            .map(|n| NetworkHealth {
                name: n.name.clone(),
                connected: n.peers.iter().any(|p| p.state == PeerConnState::Active),
            })
            .collect();
        let peers_online = s
            .peers
            .iter()
            .filter(|p| p.state == PeerConnState::Active)
            .count() as u32;
        HealthSnapshot {
            running: s.running,
            network_count: s.networks.len() as u32,
            peers_online,
            networks,
            mesh_up: peers_online > 0,
            node_id: s.node_id.chars().take(10).collect(),
            mesh_ipv6: s.ipv6.clone(),
            warn_count: diag::warn_count(),
            error_count: diag::error_count(),
            recent_errors: diag::recent_errors(),
        }
    }

    /// The full buffered core log, for the "Send diagnostics" button.
    pub fn log_snapshot(&self) -> String {
        diag::snapshot()
    }

    /// Follow a `rayfish://join/<code>` or `rayfish://pair/<ticket>` deep link,
    /// dispatching to [`Node::join`] / [`Node::pair`]. Requires [`Node::start`].
    pub fn handle_link(&self, uri: String) -> Result<LinkAction, RayError> {
        let link =
            deeplink::parse_rayfish_uri(&uri).map_err(|e| RayError::BadCode(e.to_string()))?;
        match link {
            RayfishLink::Join(code) => self.join(code).map(LinkAction::Joined),
            RayfishLink::Pair(ticket) => self.pair(ticket).map(|()| LinkAction::Paired),
        }
    }

    /// Accept any code the user pastes or scans and route it: a `rayfish://`
    /// deep link, a bare invite code, or a bare pairing ticket. The two bare
    /// forms are distinct encodings, so we can tell them apart. A pairing ticket
    /// is checked before falling through to `join`, because otherwise it would
    /// hit `join`'s bare-room-id fallback and fail with a confusing "invalid
    /// network key" error. Everything that is not a pairing ticket goes to
    /// `join`, which still handles both a full invite and a bare room id.
    pub fn submit_code(&self, input: String) -> Result<LinkAction, RayError> {
        let code = input.trim().to_string();
        if code.starts_with("rayfish://") {
            return self.handle_link(code);
        }
        if control::decode_pairing_ticket(&code).is_ok() {
            return self.pair(code).map(|()| LinkAction::Paired);
        }
        self.join(code).map(LinkAction::Joined)
    }
}

/// Process-wide lock serializing tests that construct a [`Node`], since
/// `Node::new` points the process-wide config override at its argument and lib
/// tests share one process across parallel threads. Without it a second
/// `Node::new` redirects config reads out from under a test that is midway
/// through writing and reading its own config dir, and the write lands in one
/// directory while the read comes back empty from another.
#[cfg(test)]
pub(super) static CONFIG_DIR_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "linux"))]
    use super::*;
    #[cfg(not(target_os = "linux"))]
    use crate::node::{CONFIG_DIR_LOCK, Node};
    #[cfg(not(target_os = "linux"))]
    use crate::node_view::QuicEngine;
    #[cfg(not(target_os = "linux"))]
    use rayfish::config::QuicEngine as CoreQuicEngine;
    #[cfg(not(target_os = "linux"))]
    use rayfish::{config, identity};

    #[cfg(target_os = "android")]
    mod tun_fd_ownership {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        use super::super::*;

        /// Kotlin calls `up(pfd.detachFd())`, so the fd is already detached by the
        /// time `up` is entered: it owns that descriptor on every path out,
        /// including the failures. Leaking it leaves the `VpnService` interface
        /// established with nobody able to close it, so Android keeps showing a
        /// connected VPN while the app believes the tunnel is off (issue #116).
        #[test]
        fn up_closes_the_detached_fd_when_the_node_is_not_started() {
            // Held for the whole test: Node::new below moves the config override,
            // which another test's config reads would otherwise pick up.
            let _dir_lock = CONFIG_DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            let dir = std::env::temp_dir().join(format!("rayfish-updfd-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let node = Node::new(dir.to_string_lossy().to_string());

            // A socket stands in for the tunnel: its peer reads end of file once
            // the end handed to `up` is closed.
            let (tun, mut observer) = UnixStream::pair().unwrap();
            observer
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            // Never started, so this is the `NotStarted` early return.
            assert!(
                node.up(tun.into_raw_fd()).is_err(),
                "up() should fail on a stopped node"
            );
            let read = observer
                .read(&mut [0])
                .expect("up() must close the fd it was handed when it fails");
            assert_eq!(read, 0);
        }
    }

    mod device_name {
        use super::super::*;
        use crate::{Node, QuicEngine, error_message};

        #[test]
        fn error_message_is_sentence_case() {
            assert_eq!(
                error_message(RayError::BadBackup),
                "Wrong password, or the backup is damaged"
            );
            assert_eq!(error_message(RayError::Network(String::new())), "");
        }

        #[test]
        fn stopped_status_does_not_create_an_identity() {
            let _dir_lock = CONFIG_DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            let dir = std::env::temp_dir().join(format!("rayfish-noid-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let node = Node::new(dir.to_string_lossy().to_string());

            let status = node.status();
            assert!(!status.running);
            assert!(status.node_id.is_empty());
            assert!(
                identity::load_existing().unwrap().is_none(),
                "reading status minted an identity"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn set_default_hostname_persists_and_rejects_invalid() {
            // Serialize against the other test that builds a Node, so its config
            // directory cannot bleed into the reads below.
            let _dir_lock = CONFIG_DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            // Isolated config dir; Node::new points the config override at it.
            let dir = std::env::temp_dir().join(format!("rayfish-dn-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let node = Node::new(dir.to_string_lossy().to_string());

            #[cfg(not(windows))]
            {
                node.seed_default_hostname("iPhone 15 Pro".into()).unwrap();
                assert_eq!(node.default_hostname(), "iphone-15-pro");

                node.set_default_hostname("my-phone".into()).unwrap();
                assert_eq!(node.default_hostname(), "my-phone");
                assert_eq!(
                    rayfish::config::load().unwrap().default_hostname.as_deref(),
                    Some("my-phone")
                );

                // Invalid name is rejected and does not overwrite the stored value.
                assert!(node.set_default_hostname("BAD NAME".into()).is_err());
                assert_eq!(node.default_hostname(), "my-phone");

                // A name the user chose is never replaced by the model.
                node.seed_default_hostname("Pixel 9".into()).unwrap();
                assert_eq!(node.default_hostname(), "my-phone");

                assert_eq!(node.quic_engine().unwrap(), QuicEngine::Standalone);
                node.set_quic_engine(QuicEngine::FqCodel).unwrap();
                assert_eq!(node.quic_engine().unwrap(), QuicEngine::FqCodel);
                assert_eq!(config::load().unwrap().quic_engine, CoreQuicEngine::FqCodel);
                node.set_quic_engine(QuicEngine::Standalone).unwrap();
                assert_eq!(node.quic_engine().unwrap(), QuicEngine::Standalone);
                assert_eq!(node.default_hostname(), "my-phone");
            }

            assert!(node.up(-1).is_err());
            assert!(node.down().is_err());
        }
    }
}
