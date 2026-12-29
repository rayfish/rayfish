//! Network runtime handlers for `Daemon`: coordinator restore, nuke,
//! connect-all, activate/deactivate (data plane), teardown, leave. Split out of `daemon/mod.rs`.

use super::super::diagnostics::short_network_key;
use super::super::*;
use std::future::Future;
// The desktop-gated `start_ssh` binds SSH listeners on concrete IPs, and the
// macOS exit-node helpers below match on underlay addresses. macOS without the
// desktop feature (the ray-mobile host build) still needs the import.
#[cfg(any(feature = "desktop", target_os = "macos"))]
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::sync::PoisonError;
use std::sync::RwLock;
use tokio::sync::{MutexGuard as AsyncMutexGuard, Semaphore};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use tokio::time::MissedTickBehavior;

use super::super::network_registry::Claim;
use super::network_setup::{RestoredGroupBlob, mesh_version_is_speakable};

/// How long `ray exit-node use` waits for the exit peer to answer through the
/// finished tunnel before returning anyway. Long enough to cover a re-punch after
/// the routing change (the netwatch-driven rebind lands a few seconds in), short
/// enough that a broken exit node does not hang the command.
#[cfg(target_os = "macos")]
const EXIT_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// How often the exit node's state is checked: on Linux for kernel state that
/// another tool removed, on a gateway for new host addresses.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
const EXIT_KERNEL_CHECK: Duration = Duration::from_secs(30);

#[cfg(target_os = "linux")]
const TAILSCALE_CGROUP_CHECK: Duration = Duration::from_secs(1);

/// Per-attempt wait for a control pong. Also paces the readiness loop.
#[cfg(target_os = "macos")]
const NUDGE_REPLY_WAIT: Duration = Duration::from_millis(500);

/// The roster rows one `ray kick` removes: the named identity and every device
/// held by the same user. Returns `(targets, any_is_coordinator, display)`, or
/// `None` when nothing in the roster matches.
///
/// Membership follows the user identity while a roster row is per device, and
/// this is where the two are reconciled. Kicking used to take the *first* row
/// matching either the device or its user, which meant naming a paired
/// secondary removed its primary (seated earlier) and left the secondary in the
/// network. Removing the whole user is the only reading that matches what the
/// rest of the daemon does with a pairing: `ssh` and the firewall resolve a
/// device to its user and grant on that, so access cannot be taken away one
/// device at a time. Revoking a single device is `ray unpair`, which nullifies
/// its cert mesh-wide rather than editing one network's roster.
fn kick_targets(
    members: &MemberList,
    candidate: EndpointId,
    candidate_user: EndpointId,
) -> Option<(Vec<EndpointId>, bool, String)> {
    let rows: Vec<&Member> = members
        .iter()
        .filter(|m| {
            m.identity == candidate
                || m.identity == candidate_user
                || m.user_identity == Some(candidate_user)
        })
        .collect();
    // Name the row the caller pointed at, falling back to the primary's, so the
    // message says what they typed rather than a sibling device.
    let named = rows
        .iter()
        .find(|m| m.identity == candidate)
        .or(rows.first())?;
    let display = named
        .hostname
        .clone()
        .unwrap_or_else(|| named.identity.fmt_short().to_string());
    Some((
        rows.iter().map(|m| m.identity).collect(),
        rows.iter().any(|m| m.is_coordinator),
        display,
    ))
}

/// How long shutdown waits for an `up` or `down` in progress. Below the 20
/// seconds systemd and launchd give a stopping service.
const SHUTDOWN_LIFECYCLE_WAIT: Duration = Duration::from_secs(10);

/// First and last backoff step for the member-network restore retry loop.
const RESTORE_RETRY_MIN: Duration = Duration::from_secs(2);
const RESTORE_RETRY_MAX: Duration = Duration::from_secs(60);
/// How often the restore supervisor re-checks that every saved network is live.
/// Matches [`RESTORE_RETRY_MAX`]: a network being restored is already retrying
/// at that rate, so sweeping faster only re-reads the config for nothing.
const RESTORE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum spacing between two peer-triggered sweeps. See
/// [`NetworkRegistry::run_restore_supervisor`].
const NUDGE_DEBOUNCE: Duration = Duration::from_secs(5);
const MAX_PENDING_RESUME_ATTEMPTS: usize = 4;

/// Resume only persisted join requests. A successful Pending response installs
/// the ordinary approval retry, so this startup owner stops at that handoff.
async fn resume_pending_join<Check, Join, Attempt>(
    network_key: &str,
    shutdown: &CancellationToken,
    mut still_pending: Check,
    mut join: Join,
) where
    Check: FnMut() -> Result<bool>,
    Join: FnMut() -> Attempt,
    Attempt: Future<Output = OpResult<JoinOutcome>>,
{
    let mut backoff = BACKOFF_INITIAL;
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        match still_pending() {
            Ok(false) => return,
            Ok(true) => {
                // Only the idempotent join is retried. Shutdown can abandon a
                // handshake; its network tasks share the registry's token.
                let response = tokio::select! {
                    _ = shutdown.cancelled() => return,
                    response = join() => response,
                };
                match response {
                    Err(error) => {
                        tracing::warn!(net = %short_network_key(network_key), %error, retry_in = ?backoff, "pending join resume failed, retrying");
                    }
                    Ok(_) => return,
                }
            }
            Err(error) => {
                tracing::warn!(net = %short_network_key(network_key), %error, retry_in = ?backoff, "could not read pending join state, retrying");
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(backoff) => {},
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Turn a complete content-addressed blob into coordinator state, reconciling the
/// one authority the blob cannot revoke: possession of the network secret key.
/// Existing signed metadata is preserved; only the local key-holder role and its
/// online timestamp are local facts refreshed at boot.
fn materialize_coordinator_roster(
    mut restored: RestoredGroupBlob,
    local_identity: EndpointId,
    persisted_hostname: Option<String>,
) -> RestoredGroupBlob {
    match restored.blob.members.get_mut(&local_identity) {
        Some(local) => {
            local.is_coordinator = true;
            local.last_seen = None;
        }
        None => restored.blob.members.add(Member {
            identity: local_identity,
            is_coordinator: true,
            hostname: persisted_hostname,
            user_identity: None,
            device_cert: None,
            last_seen: None,
            exit_node: false,
            exit_families: ExitFamilies::Unknown,
        }),
    }
    restored
}

fn apply_coordinator_restore_to_config(
    config: &mut config::NetworkConfig,
    mode: GroupMode,
    members: &MemberList,
    approved: &ApprovedList,
    net_secret_key: &SecretKey,
    last_group_hash: Option<blake3::Hash>,
    last_group_hash_published: bool,
) {
    config.group_mode = mode;
    config.pending_hostname = None;
    config.members = to_member_entries(members.iter());
    config.approved = to_approved_entries(approved.iter());
    config.network_secret_key = Some(net_secret_key.clone());
    config.network_public_key = Some(net_secret_key.public());
    if let Some(hash) = last_group_hash {
        config.last_group_hash = Some(hash);
        config.last_group_hash_published = last_group_hash_published;
    }
}

impl NetworkRegistry {
    /// Rebuild a network's roster for a coordinator restart from the published,
    /// network-key-signed `GroupBlob` (members + approved + suggested firewall +
    /// reusable keys). A transient resolve/fetch failure is an error so the
    /// restore supervisor retries without publishing stale local config.
    async fn restore_member_roster(
        &self,
        name: &str,
        net_public_key: EndpointId,
        net_config: &config::NetworkConfig,
    ) -> Result<RestoredGroupBlob> {
        let persisted_peers: Vec<_> = net_config.members.iter().map(|m| m.identity).collect();
        let data = self
            .restore_roster_from_blob(
                net_public_key,
                net_config.last_group_hash,
                net_config.last_group_hash_published,
                net_config.last_record_timestamp,
                &persisted_peers,
            )
            .await
            .with_context(|| format!("restore complete roster for '{name}'"))?;
        let restored = materialize_coordinator_roster(
            data,
            self.transport.identity.local_identity(),
            net_config.my_hostname.clone(),
        );
        tracing::info!(
            network = %name,
            members = restored.blob.members.len(),
            "restored roster from complete group blob"
        );
        Ok(restored)
    }

    /// Restores a coordinator network from saved config (uses the existing name).
    pub(crate) async fn restore_coordinator_network(
        self: &Arc<Self>,
        name: &str,
        mode: GroupMode,
    ) -> Result<CreatedNetwork> {
        anyhow::ensure!(
            !self.networks.contains_key(name),
            "network '{name}' already active"
        );

        let my_ip = self.transport.identity.local_ipv6();

        // Load persisted network secret key from config.
        let net_config = config::load_network(name)?.context("network is no longer saved")?;
        let net_secret_key = net_config
            .network_secret_key
            .clone()
            .context("no network secret key in config — cannot restore as coordinator")?;
        let net_public_key = net_secret_key.public();
        // Held until the network is installed: a join of the same network under
        // another name would otherwise go live beside this one.
        let key_claim = self
            .claim_network_key(net_public_key)
            .with_context(|| format!("network '{name}' is already being joined or restored"))?;
        self.check_destruction(name, net_public_key, Some(&net_secret_key))
            .await?;
        let persisted_hostname = net_config.my_hostname.clone();

        // Restore membership from the authoritative published GroupBlob. The blob
        // (members + approved) is signed by the per-network key and published
        // to DHT, so it is the source of truth and survives a daemon restart. The
        // local blob store still holds the bytes we published before going down, so
        // we read them back by the hash in the pkarr record (falling back to a seed
        // peer. If neither source has it, restoration fails and is retried without
        // publishing anything.
        // Restoring from the blob is also what prevents a clobber: the rebuilt
        // snapshot hashes identical to the published record, so the periodic
        // re-publish becomes a no-op instead of overwriting the roster with a
        // coordinator-only stub.
        let RestoredGroupBlob {
            blob: group,
            hash: source_hash,
            published: source_published,
        } = self
            .restore_member_roster(name, net_public_key, &net_config)
            .await?;

        let mut net_state = NetworkState {
            network_secret_key: Some(net_secret_key.clone()),
            mode,
            // Raised by each record this node publishes, from where it was.
            last_record_timestamp: net_config.last_record_timestamp,
            ..NetworkState::new(group, net_public_key, name)
        };

        let last_group_hash = self.seal_group_snapshot(&mut net_state).await?;
        // Another path may have registered this network while the roster was
        // resolving. Its state is the live one, so neither rewrite its config
        // nor sign a record of ours. Under another name it is the same network.
        anyhow::ensure!(
            !self.networks.contains_key(name),
            "network '{name}' already active"
        );
        if let Some(live) = self.live_name_of_key(net_public_key) {
            anyhow::bail!("already in this network as '{live}'");
        }
        let restored_hash_was_published = source_published && last_group_hash == source_hash;

        // Replace only the blob-derived projection on the latest saved config.
        // Everything else in this file is node-local policy and must survive
        // both a coordinator restart and writes made while restoration awaited.
        let updated = config::update_network(name, |latest| {
            apply_coordinator_restore_to_config(
                latest,
                mode,
                &net_state.group.members,
                &net_state.group.approved,
                &net_secret_key,
                Some(last_group_hash),
                restored_hash_was_published,
            );
            Ok(())
        })?;
        anyhow::ensure!(updated.is_some(), "network is no longer saved");
        let state = Arc::new(RwLock::new(net_state));

        // Never replace a handle another path registered meanwhile: the old
        // handle's tasks would keep running on a second state for the same
        // network, and its publisher would sign that state's roster over the
        // live one's.
        let installed = self
            .install_network(NetworkInstall {
                name,
                network_key: net_public_key,
                state,
                cancel: self.shutdown_token.child_token(),
                invite_lock: Arc::new(AsyncMutex::new(())),
                // A coordinator holds the network key and publishes a version
                // this build supports, including the rollout compatibility
                // version.
                incompatible: None,
                authority: Some(RecordAuthority {
                    key: net_secret_key,
                    // The publisher renews the record in the background. Waiting
                    // for discovery here kept the network inactive for seconds
                    // after a restart, and members that dialed in were refused.
                    initially_published: None,
                }),
                reconverge_worker: None,
                my_hostname: None,
                // Full mesh: a restarting coordinator reconnects to peers that
                // have not dialed in yet, without blocking restore on them.
                dial: Some(MemberDial {
                    my_hostname: persisted_hostname,
                }),
                key_claim: &key_claim,
            })
            .await;
        anyhow::ensure!(installed, "network '{name}' already active");
        if !net_config.pending_admins.is_empty() {
            for peer in &net_config.pending_admins {
                self.pending_admin_peers.insert(*peer);
            }
            self.admin_grant_nudge.notify_one();
        }

        tracing::info!(name = %name, key = %net_public_key.fmt_short(), ip = %my_ip, "network restored (coordinator)");

        Ok(CreatedNetwork {
            name: name.to_string(),
            network_key: net_public_key,
            my_ipv6: derive_ipv6(&self.transport.identity.local_identity()),
        })
    }

    #[tracing::instrument(skip(self), fields(net = name))]
    pub(crate) async fn nuke_network(self: &Arc<Self>, name: &str, force: bool) -> IpcMessage {
        let (is_coordinator, has_other_members, has_other_coordinators) = {
            let Some(handle) = self.networks.get(name) else {
                return ipc_err(format!("not in network '{name}'"));
            };
            let state = handle.state.read().unwrap();
            let my_id = self.transport.endpoint.id();
            let is_coord = state
                .group
                .members
                .get(&my_id)
                .map(|m| m.is_coordinator)
                .unwrap_or(false);
            let others = state.group.members.iter().len() > 1;
            // An offline coordinator still owns the network. Connectivity must
            // not turn a local departure into destruction for everyone else.
            let other_coordinators = state
                .group
                .members
                .iter()
                .any(|member| member.identity != my_id && member.is_coordinator);
            (is_coord, others, other_coordinators)
        };

        if !is_coordinator {
            return ipc_err("only the coordinator can nuke a network");
        }

        if has_other_members && !force {
            return ipc_err(
                "network has other members; use --force to leave, or destroy if the last coordinator",
            );
        }

        if has_other_coordinators {
            if let Err(error) = self.publish_coordinator_departure(name).await {
                return ipc_err(format!("cannot leave network '{name}': {error:#}"));
            }
            return match self.leave_network(name).await {
                Ok(_) => IpcMessage::Ok {
                    message: format!("left network '{name}'; other coordinators keep it running"),
                },
                Err(e) => e.into(),
            };
        }

        let key = self
            .networks
            .get(name)
            .and_then(|h| h.state.read().ok()?.network_secret_key.clone());
        let Some(key) = key else {
            return ipc_err("only a network key holder can nuke a network");
        };
        let result = async {
            let packet = dht::destruction::encode(&key)?;
            self.destroy_network(name, packet).await
        }
        .await;
        match result {
            Ok(()) => IpcMessage::Ok {
                message: format!("destroyed network '{name}'"),
            },
            Err(error) => ipc_err(format!("{error:#}")),
        }
    }

    /// Publish a roster without this coordinator while its publisher is still
    /// active. An offline coordinator needs this record to learn the departure.
    async fn publish_coordinator_departure(&self, name: &str) -> Result<()> {
        let handle = self
            .networks
            .get(name)
            .context("network is no longer active")?;
        let state = Arc::clone(&handle.state);
        let cancel = handle.cancel.clone();
        drop(handle);
        let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
        let _commit = commit.lock().await;
        let my_id = self.transport.endpoint.id();
        let (key, bytes, seeds) = {
            let state = state.read().unwrap();
            let key = state
                .network_secret_key
                .clone()
                .context("network key is unavailable")?;
            let mut members = state.group.members.clone();
            let departing = members
                .remove(&my_id)
                .context("coordinator is absent from roster")?;
            anyhow::ensure!(
                departing.is_coordinator,
                "local member is not a coordinator"
            );
            let mut seeds: Vec<EndpointId> = members
                .iter()
                .filter(|member| member.is_coordinator)
                .map(|member| member.identity)
                .collect();
            anyhow::ensure!(!seeds.is_empty(), "no other coordinator remains");
            // The departing daemon still serves blobs after leaving the mesh.
            // An offline coordinator needs this seed to fetch the new snapshot.
            seeds.push(my_id);
            let bytes = canonical_group_bytes(&GroupBlob {
                members,
                ..state.group.clone()
            });
            (key, bytes, seeds)
        };
        let client = &self.transport.pkarr;
        anyhow::ensure!(
            dht::destruction::resolve(
                client,
                dht::destruction::discovery_key(&key).public(),
                key.public(),
            )
            .await?
            .is_none(),
            "network has already been destroyed"
        );
        self.transport.blob_store.blobs().add_slice(&bytes).await?;
        dht::publish_network(client, &key, &blake3::hash(&bytes), &seeds).await?;
        // The publisher must stop before it can overwrite this final roster.
        cancel.cancel();
        Ok(())
    }

    /// Remove a member from a closed network. Coordinator-only (any network-key
    /// holder). Prunes the target from the roster + approved list, republishes the
    /// signed blob, and broadcasts a `MemberSync` so every member reconverges and
    /// drops the target mesh-wide (`prune_departed_peers`); the coordinator also
    /// closes its own link to the target immediately. Refused on open networks
    /// (the target would auto-re-join) and against coordinators / self.
    pub(crate) async fn kick_member(
        self: &Arc<Self>,
        network: &str,
        peer: &str,
        confirm: bool,
    ) -> IpcMessage {
        let Some(h) = self.networks.get(network) else {
            return ipc_err(format!("network '{network}' not found"));
        };
        let (has_key, mode) = {
            let s = h.state.read().unwrap();
            (s.network_secret_key.is_some(), s.mode)
        };
        let (state, dht_notify) = (Arc::clone(&h.state), h.dht_notify.clone());
        drop(h);
        if !has_key {
            return ipc_err("only a coordinator (network key holder) can kick a member");
        }
        if mode == GroupMode::Open {
            return ipc_err(format!(
                "'{network}' is an open network — a kicked peer can re-join immediately. \
                     Kicking only takes effect on a closed network."
            ));
        }

        // Resolve within the named roster so the same hostname on another
        // network cannot select the wrong member.
        let Some(candidate) = self.resolve_peer_in_network(network, peer) else {
            return ipc_err(format!("could not resolve peer '{peer}'"));
        };
        let candidate_user = self.device_user_map.resolve(&candidate);
        // Membership follows the user identity, so a kick removes the person and
        // every device they hold rather than whichever roster row matched first.
        // It used to take the first: naming a paired secondary resolved to its
        // primary, and since the primary's row is normally seated earlier,
        // `ray kick <phone>` removed the *laptop* and left the phone in place.
        // The removed member's own row is matched too, so a device with no live
        // pairing (a stale row from a reinstall) is still kickable by its own id.
        let (targets, is_coord, display) = {
            let s = state.read().unwrap();
            let Some(t) = kick_targets(&s.group.members, candidate, candidate_user) else {
                return ipc_err(format!("'{peer}' is not a member of '{network}'"));
            };
            t
        };
        if targets.contains(&self.transport.endpoint.id()) {
            return ipc_err("cannot kick yourself — use `ray leave` or `ray nuke`");
        }
        if is_coord {
            return ipc_err(format!(
                "'{display}' is a coordinator (holds the network key); kicking can't remove \
                     its access. Revoke the key instead."
            ));
        }

        // Naming one device takes the whole user (see `kick_targets`), which is
        // not something the command line says out loud: the argument names one
        // row and three can go. Hand the set back and let the CLI ask, unless the
        // caller already answered (`--yes`, or a second request after the
        // prompt). A single-row kick is what it looks like, so it goes straight
        // through and scripts calling it keep working.
        if targets.len() > 1 && !confirm {
            let rows = {
                let s = state.read().unwrap();
                targets
                    .iter()
                    .map(|id| {
                        let row = s.group.members.get(id);
                        ipc::KickTarget {
                            hostname: row.and_then(|m| m.hostname.clone()),
                            short_id: id.fmt_short().to_string(),
                            primary: *id == candidate_user,
                        }
                    })
                    .collect()
            };
            return IpcMessage::KickConfirm {
                network: network.to_string(),
                display,
                targets: rows,
            };
        }

        // The two calls the ephemeral pruner makes, which is what
        // `remove_member_roster_only`'s doc has always claimed the manual kick
        // shared with it. It did not: this path closed the removed member's
        // connection with `KICK_CODE` instead, and a close code cannot name a
        // network, so it is not a kick the removed member can act on.
        // `confirm_kick_and_leave` runs off the in-band, network-scoped
        // `ControlMsg::KickedFromNetwork`, which only
        // `finalize_removal` sends. The signed-record poll remains the fallback
        // when that best-effort message is missed. `finalize_removal` revokes the
        // local route before publishing and closes the transport after the notice
        // when no other authorized network shares it.
        for member_id in &targets {
            remove_member_roster_only(self, network, &state, *member_id).await;
        }
        // One finalize for the whole set: it publishes the snapshot once and
        // sends every removed member its own `KickedFromNetwork`, so a person and
        // their devices leave on the same record rather than on N republished ones.
        finalize_removal(self, network, &state, &dht_notify, &targets).await;
        self.drop_pending_admins(network, &targets);

        for member_id in &targets {
            tracing::info!(peer = %member_id.fmt_short(), network = %network, "kicked member");
        }
        let devices = match targets.len() {
            1 => String::new(),
            n => format!(" and {} paired device(s)", n - 1),
        };
        IpcMessage::Ok {
            message: format!("kicked '{display}'{devices} from '{network}'"),
        }
    }

    /// Restore one saved member network, retrying until it lands.
    ///
    /// Restoring a membership needs the network's signed pkarr record, so it
    /// needs working DNS and a route off the box. After an abrupt reboot the
    /// daemon can start before either is true: the service manager brings us up
    /// as soon as the network target is nominally ready, and on Linux a leftover
    /// rayfish `/etc/resolv.conf` points the process resolver at our own Magic
    /// DNS before it has upstreams. A one-shot restore turned that transient
    /// failure into a permanent one: the network never registered, `ray status`
    /// showed it inactive, and only a manual `ray restart` brought it back. So
    /// retry with backoff until the join lands, the network is gone from the
    /// config (leave/nuke), or the daemon shuts down.
    ///
    /// `claim` is this loop's hold on the name. A warm resume registers the
    /// network at once, so it gives the claim up before checking the record's
    /// mesh version: an offline boot can leave that record unreadable for as
    /// long as it lasts, and `ray network rename` is refused while the name is
    /// claimed.
    async fn restore_member_network(
        self: Arc<Self>,
        saved: config::NetworkConfig,
        net_pubkey: EndpointId,
        claim: Claim,
    ) {
        let name = saved.name.as_str();
        match self.warm_resume_member_network(&saved, net_pubkey).await {
            Ok(true) => {
                drop(claim);
                self.restore_errors.remove(name);
                let Some(m) = self.warm_resume_mismatch(name, net_pubkey).await else {
                    return;
                };
                // Marked like a cold restore of the same record: the loop
                // below holds it open until the coordinator republishes. A
                // path that claimed the name meanwhile (a rename) owns it.
                self.restore_errors.insert(
                    name.to_string(),
                    format!(
                        "runs mesh protocol v{}, this build speaks v{}",
                        m.network, m.ours
                    ),
                );
                tracing::warn!(network = %name, network_version = m.network, our_version = m.ours, "warm-resumed member network runs an incompatible mesh protocol version; waiting for the coordinator to republish");
                let Some(claim) = self.claim_registration(name) else {
                    return;
                };
                self.member_restore_loop(&saved, net_pubkey).await;
                drop(claim);
                return;
            }
            Ok(false) => {}
            Err(e) => {
                // The normal signed-record restore immediately below remains
                // the fallback: a bad or absent local cache must never make
                // a saved network unrecoverable.
                tracing::warn!(network = %name, error = %e, "warm resume failed; falling back to signed-record restore");
            }
        }
        self.member_restore_loop(&saved, net_pubkey).await;
        drop(claim);
    }

    /// The signed-record restore loop of [`Self::restore_member_network`], run
    /// under the caller's claim on the name.
    async fn member_restore_loop(
        self: &Arc<Self>,
        saved: &config::NetworkConfig,
        net_pubkey: EndpointId,
    ) {
        let name = saved.name.as_str();
        let network_key = net_pubkey.to_string();
        let mut delay = RESTORE_RETRY_MIN;
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            // A network already registered as version-incompatible was built from
            // its signed blob alone: it is visible and marked in `ray status`, but
            // no peer on it is reachable until its coordinator republishes at a
            // version this build speaks. Re-running the join would only be refused
            // as "already in network", so watch the record instead and rebuild
            // only once it matches. Leaving the registration untouched meanwhile
            // is the point: tearing it down each retry would put the network back
            // to invisible between attempts.
            let stuck = match self.incompatible_registration(name) {
                Some(mismatch) => {
                    !self
                        .mesh_version_recovered(name, net_pubkey, &mismatch)
                        .await
                }
                None => false,
            };
            if stuck {
                if self.after_attempt(name, &mut delay, attempt).await {
                    continue;
                }
                return;
            }
            match self
                .join_network_inner(
                    &network_key,
                    Some(name),
                    saved.my_hostname.clone(),
                    None,
                    None,
                    saved.auto_accept_firewall,
                    saved.auto_accept_files,
                    false,
                )
                .await
            {
                Ok(TryJoin::Joined(JoinedNetwork { ref name, my_ipv6 })) => {
                    // Registered, but possibly only from the blob because the
                    // record advertises a mesh version we don't speak. That is
                    // not the end of the restore: stay in the loop so a
                    // coordinator republish promotes it.
                    match self.incompatible_registration(name) {
                        Some(m) => {
                            self.restore_errors.insert(
                                name.clone(),
                                format!(
                                    "runs mesh protocol v{}, this build speaks v{}",
                                    m.network, m.ours
                                ),
                            );
                            tracing::warn!(network = %name, ip = %my_ipv6, attempt, network_version = m.network, our_version = m.ours, "registered member network as version-incompatible; waiting for the coordinator to republish");
                        }
                        None => {
                            self.restore_errors.remove(name);
                            tracing::info!(network = %name, ip = %my_ipv6, attempt, "restored member network");
                            return;
                        }
                    }
                }
                // Queued for live approval on a closed network. `TryJoin::Pending`
                // and `dial_reconnect` both document that the caller retries until
                // `ray accept` lets us in, so retry: settling here strands the
                // network until someone notices and restarts the daemon.
                Ok(TryJoin::Pending) => {
                    tracing::warn!(network = %name, attempt, retry_in = ?delay, "restore queued for approval on a closed network, retrying");
                }
                Err(e) => {
                    // Keep the reason where `ray status` can read it: a saved
                    // network that never registers otherwise renders as a bare
                    // "inactive" with the explanation only in the daemon log.
                    self.restore_errors
                        .insert(name.to_string(), format!("{e:#}"));
                    // The first failure is worth flagging; the rest are just the
                    // shape of waiting for connectivity, so keep them at debug.
                    if attempt == 1 {
                        tracing::warn!(network = %name, error = %e, retry_in = ?delay, "failed to restore network, retrying");
                    } else {
                        tracing::debug!(network = %name, error = %e, attempt, retry_in = ?delay, "failed to restore network, retrying");
                    }
                }
            }

            if !self.after_attempt(name, &mut delay, attempt).await {
                return;
            }
        }
    }

    /// Check a warm-resumed network's signed record for the mesh version the
    /// warm path skipped reading, and flag the registration as a cold restore
    /// would. Retries an unreadable record on the restore backoff: an unknown
    /// version is not a healthy one. `None` once the record says the version
    /// is speakable, or when the network is gone or the daemon stops.
    pub(in crate::daemon::mesh) async fn warm_resume_mismatch(
        &self,
        name: &str,
        net_pubkey: EndpointId,
    ) -> Option<MeshVersionMismatch> {
        let ours = transport::MESH_PROTOCOL_VERSION;
        let mut delay = RESTORE_RETRY_MIN;
        loop {
            match self.record_mesh_version(net_pubkey).await {
                Ok(Some(network)) if !mesh_version_is_speakable(Some(network), ours) => {
                    let mismatch = MeshVersionMismatch { network, ours };
                    let mut handle = self.networks.get_mut(name)?;
                    handle.incompatible = Some(mismatch.clone());
                    return Some(mismatch);
                }
                Ok(_) => return None,
                Err(e) => {
                    tracing::debug!(network = %name, error = %e, retry_in = ?delay, "could not read the record of a warm-resumed network, retrying");
                }
            }
            tokio::select! {
                _ = self.shutdown_token.cancelled() => return None,
                _ = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(RESTORE_RETRY_MAX);
            if !self.networks.contains_key(name) {
                return None;
            }
        }
    }

    /// The version mismatch a registered network is flagged with. `None` covers
    /// both "not registered" and "registered and healthy".
    fn incompatible_registration(&self, name: &str) -> Option<MeshVersionMismatch> {
        self.networks.get(name).and_then(|h| h.incompatible.clone())
    }

    /// Sleep out one restore backoff step, then say whether the loop goes on
    /// (`false` ends it).
    ///
    /// Every exit from the restore loop has to be greppable, otherwise a network
    /// that is saved but not live has no explanation anywhere. A registration
    /// flagged version-incompatible is not an exit: it holds the network open
    /// (and marked) in `ray status` while the loop waits for its coordinator to
    /// republish at a version this build speaks.
    async fn after_attempt(&self, name: &str, delay: &mut Duration, attempt: u32) -> bool {
        tokio::select! {
            _ = self.shutdown_token.cancelled() => return false,
            _ = tokio::time::sleep(*delay) => {}
        }
        *delay = (*delay * 2).min(RESTORE_RETRY_MAX);

        if self.networks.contains_key(name) && self.incompatible_registration(name).is_none() {
            tracing::debug!(network = %name, attempt, "network registered by another path, ending restore");
            self.restore_errors.remove(name);
            return false;
        }
        if let Ok(cfg) = config::load()
            && !cfg.networks.iter().any(|n| n.name == name)
        {
            tracing::debug!(network = %name, "network no longer saved, giving up restore");
            self.restore_errors.remove(name);
            return false;
        }
        true
    }

    /// The mesh protocol version a network's signed record advertises. `Ok(None)`
    /// means the record predates the field; `Err` means it could not be read at
    /// all, which says nothing about the version.
    async fn record_mesh_version(&self, net_pubkey: EndpointId) -> Result<Option<u32>> {
        let client = &self.transport.pkarr;
        let record = dht::resolve_network_packet(client, net_pubkey).await?;
        Ok(dht::mesh_version_from_record(&record))
    }

    /// Re-read a version-incompatible network's record and, if the coordinator
    /// has since republished at a version this build speaks, drop the blob-only
    /// registration so the caller can run a real restore over it. Returns whether
    /// it did.
    ///
    /// Tearing down is the only thing this touches, and only on a version that
    /// now matches: a mismatch that still holds must leave the registration
    /// exactly where it is, or each retry would take the network out of
    /// `ray status` and put it back.
    async fn mesh_version_recovered(
        &self,
        name: &str,
        net_pubkey: EndpointId,
        mismatch: &MeshVersionMismatch,
    ) -> bool {
        let record_version = match self.record_mesh_version(net_pubkey).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(network = %name, error = %e, "could not re-read the network record; keeping the incompatible registration");
                return false;
            }
        };
        if !mesh_version_is_speakable(record_version, transport::MESH_PROTOCOL_VERSION) {
            return false;
        }
        tracing::info!(
            network = %name,
            was = mismatch.network,
            now = ?record_version,
            "network republished at a mesh version this build speaks; rebuilding the registration"
        );
        self.teardown_network_runtime(name).await;
        true
    }

    /// Start a saved network's restore, unless one is already running for it. A
    /// coordinator holds the network key and restores locally; a member has to
    /// reconverge from the signed record.
    pub(crate) fn spawn_restore(
        self: &Arc<Self>,
        net: &config::NetworkConfig,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if net.network_secret_key.is_some() {
            self.spawn_coordinator_restore(net)
        } else {
            self.spawn_member_restore(net)
        }
    }

    /// Start a member network's restore loop, unless one is already running for
    /// it. The [`restoring`](NetworkRegistry::restoring) guard is what lets the
    /// startup path and the supervisor's sweep both call this freely. Returns
    /// the loop's handle, for a caller with work to do once it ends.
    pub(crate) fn spawn_member_restore(
        self: &Arc<Self>,
        net: &config::NetworkConfig,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let Some(net_pubkey) = net.network_public_key else {
            tracing::warn!(network = %net.name, "no network public key in config, skipping restore");
            return None;
        };
        let claim = self.claim_registration(&net.name)?;
        let me = Arc::clone(self);
        let saved = net.clone();
        Some(tokio::spawn(async move {
            me.restore_member_network(saved, net_pubkey, claim).await;
        }))
    }

    /// Start a coordinator network's restore, unless one is already running for
    /// it. Returns the handle so startup can await it as a barrier; the sweep
    /// drops it. Unlike the member path this is a single attempt, so the sweep's
    /// tick is what retries it.
    pub(crate) fn spawn_coordinator_restore(
        self: &Arc<Self>,
        net: &config::NetworkConfig,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let claim = self.claim_registration(&net.name)?;
        let me = Arc::clone(self);
        let name = net.name.clone();
        let mode = net.group_mode;
        Some(tokio::spawn(async move {
            match me.restore_coordinator_network(&name, mode).await {
                Ok(_) => tracing::info!(network = %name, "restored coordinator network"),
                Err(e) => {
                    tracing::warn!(network = %name, error = %format!("{e:#}"), "failed to restore network");
                }
            }
            drop(claim);
        }))
    }

    /// Keep every saved network live. Sweeps on a tick and whenever a peer sends
    /// traffic for a network we have saved but not registered, restarting the
    /// restore for anything missing.
    ///
    /// The startup restore alone is not enough: it can end (a member loop that
    /// gives up because the network registered by another path, a coordinator
    /// restore that failed once) and nothing revisits the decision, leaving a
    /// network that is saved but dead until someone notices and restarts the
    /// daemon. A node in that state looks healthy: it stays connected to its
    /// peers and answers `ray ping`, while every packet for the missing network
    /// is dropped as belonging to an unknown one.
    pub(crate) async fn run_restore_supervisor(self: Arc<Self>) {
        loop {
            let nudged = tokio::select! {
                _ = self.shutdown_token.cancelled() => return,
                _ = tokio::time::sleep(RESTORE_SWEEP_INTERVAL) => false,
                _ = self.restore_nudge.notified() => true,
            };
            self.sweep_missing_networks();
            // A nudge comes from peer traffic, so its rate is the peer's to
            // choose. Hold the floor after serving one: `Notify` collapses
            // everything that arrives meanwhile into a single pending wake-up, so
            // a peer spraying frames for an unknown network costs one sweep per
            // debounce window rather than one per frame.
            if nudged {
                tokio::select! {
                    _ = self.shutdown_token.cancelled() => return,
                    _ = tokio::time::sleep(NUDGE_DEBOUNCE) => {}
                }
            }
        }
    }

    /// One pass: start a restore for every saved network that is neither live
    /// nor already being restored.
    fn sweep_missing_networks(self: &Arc<Self>) {
        let app_config = match config::load() {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "failed to load config during restore sweep");
                return;
            }
        };
        let missing = missing_networks(
            &app_config.networks,
            |name| self.networks.contains_key(name),
            |name| self.restoring.contains(name),
        );
        for net in missing {
            // Debug, not info: this repeats every sweep for as long as a network
            // stays unrestorable. The restore it starts logs its own outcome
            // (info on success, warn on failure), which is the part worth seeing.
            tracing::debug!(network = %net.name, "saved network is not live, restoring it");
            self.spawn_restore(net);
        }
    }

    /// Ask the restore supervisor to sweep now. Called from the control demux
    /// when a peer sends a frame for a network we have saved but not live: the
    /// peer is back, so there is no reason to sit out the rest of the tick.
    ///
    /// Deliberately does no work of its own (no config read, no map scan) beyond
    /// waking the supervisor: it runs per dropped frame, at a rate the peer
    /// chooses. The supervisor decides whether anything actually needs restoring
    /// and rate-limits itself.
    pub(crate) fn nudge_restore(&self) {
        self.restore_nudge.notify_one();
    }

    /// Connect to every saved network (control plane). Run once at daemon
    /// startup so mesh connections follow the daemon lifecycle, not the data
    /// plane: `ray down` keeps these connected so the node stays online to
    /// peers. Connections are dropped only on leave/nuke/shutdown.
    pub(crate) async fn connect_all_networks(self: &Arc<Self>) {
        let app_config = match config::load() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load config during connect");
                return;
            }
        };
        let mut coordinator_restores = Vec::new();
        for net in &app_config.networks {
            let restore = self.spawn_restore(net);
            if net.network_secret_key.is_some() {
                coordinator_restores.extend(restore);
            }
        }

        // Barrier: wait until every saved coordinator network has registered (its
        // local restore (roster + accept handler) is done) before returning, so
        // `run_daemon` opens the IPC server only once these networks are visible to
        // `ray status`. Peer dialing runs in the background (see
        // `restore_coordinator_network`), so this never blocks on connectivity;
        // member networks reconnect via their own loop and appear as they connect.
        for restore in coordinator_restores {
            let _ = restore.await;
        }

        // Resume closed-network joins that were still awaiting approval at shutdown.
        let pending_attempts = Arc::new(Semaphore::new(MAX_PENDING_RESUME_ATTEMPTS));
        for pending in &app_config.pending_joins {
            // `networks` is keyed by name, the pending entry by network key. A
            // network already live under any name was admitted, so its marker
            // is stale: drop it rather than queue a join that can only fail.
            if let Ok(key) = pending.network_key.parse::<EndpointId>()
                && self.is_live_network_key(key)
            {
                if let Err(error) = config::remove_pending_join(&pending.network_key) {
                    tracing::warn!(%error, "could not remove a stale pending join");
                }
                continue;
            }
            let me = Arc::clone(self);
            let key = pending.network_key.clone();
            let name = pending.name.clone();
            let transport = pending.transport.clone();
            let attempts = Arc::clone(&pending_attempts);
            tokio::spawn(async move {
                resume_pending_join(
                    &key,
                    &me.shutdown_token,
                    || {
                        let saved = config::load()?;
                        Ok(saved
                            .pending_joins
                            .iter()
                            .any(|pending| pending.network_key == key)
                            && !key
                                .parse::<EndpointId>()
                                .is_ok_and(|id| me.is_live_network_key(id)))
                    },
                    || async {
                        let _permit = attempts.acquire().await.map_err(|error| {
                            OpError::msg(format!("pending join queue closed: {error}"))
                        })?;
                        me.join_network(
                            &key,
                            name.as_deref(),
                            None,
                            None,
                            None,
                            false,
                            false,
                            transport.clone(),
                        )
                        .await
                    },
                )
                .await;
            });
        }

        tracing::info!(
            networks = app_config.networks.len(),
            "control plane connected"
        );
    }
}

impl Daemon {
    /// Rebuild the live per-network SSH allow-list snapshot from persisted
    /// config, so a running listener authorizes against current rules. Cheap and
    /// only called on SSH config changes / activation (not the hot path).
    #[cfg(feature = "desktop")]
    pub(crate) fn rebuild_ssh_authz(&self) {
        let mut map = HashMap::new();
        if let Ok(cfg) = config::load() {
            if !cfg.ssh_allow.is_empty() {
                map.insert("*".to_string(), cfg.ssh_allow.clone());
            }
            for n in &cfg.networks {
                if !n.ssh_allow.is_empty() || !n.managed_ssh_allow.is_empty() {
                    let mut rules = n.ssh_allow.clone();
                    rules.extend(n.managed_ssh_allow.iter().cloned());
                    map.insert(n.name.clone(), rules);
                }
            }
        }
        self.ssh_authz.store(Arc::new(map));
    }

    /// Start the embedded mesh SSH listeners on this node's mesh addresses, if
    /// not already running. Idempotent. Bound to the data plane: called from
    /// `activate` when `ssh_enabled`, and from the `ssh on` IPC while active.
    #[cfg(feature = "desktop")]
    pub(crate) fn start_ssh(self: &Arc<Self>) {
        if crate::instance::is_rootless() {
            return;
        }
        let mut guard = self.ssh_token.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let token = CancellationToken::new();
        *guard = Some(token.clone());
        drop(guard);
        self.rebuild_ssh_authz();
        let my_v6 = derive_ipv6(&self.transport.identity.local_identity());
        let ssh_port = config::load().map_or(crate::forward::SSH_PORT, |cfg| cfg.ssh_port);
        crate::forward::set_ssh_nat_port(ssh_port);
        #[cfg(target_os = "macos")]
        if self.app_ssh_helper.load(Ordering::SeqCst) {
            crate::ssh::app_helper::spawn(
                my_v6,
                Arc::clone(&self.registry),
                Arc::clone(&self.ssh_authz),
                token,
            );
            return;
        }
        let server =
            crate::ssh::SshServer::new(Arc::clone(&self.registry), Arc::clone(&self.ssh_authz));
        // The overlay carries no IPv4, so there is one address to bind and it is
        // the derived mesh IPv6.
        let binds = vec![IpAddr::V6(my_v6)];
        server.spawn(binds, token);
        // Turn on the userspace port NAT so the configured mesh port reaches the listener.
        crate::forward::set_ssh_nat_active(true);
    }

    /// Start the IPv4 listener bridge, if not already running. Idempotent.
    /// Bound to the data plane for the same reason as the SSH listeners: it
    /// binds this node's mesh address, which goes down with the TUN.
    #[cfg(feature = "desktop")]
    pub(crate) fn start_v4_bridge(self: &Arc<Self>) {
        if crate::instance::is_rootless() {
            return;
        }
        let mut guard = self.v4_bridge.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let token = CancellationToken::new();
        let my_v6 = derive_ipv6(&self.transport.identity.local_identity());
        #[cfg(target_os = "macos")]
        if self.app_ssh_helper.load(Ordering::SeqCst) {
            *guard = Some(RunningV4Bridge {
                token: token.clone(),
                state: None,
            });
            drop(guard);
            crate::ssh::app_helper::spawn_v4_bridge(my_v6, token);
            return;
        }
        let bridge = crate::v4bridge::V4Bridge::new(my_v6);
        *guard = Some(RunningV4Bridge {
            token: token.clone(),
            state: Some(bridge.state()),
        });
        drop(guard);
        bridge.spawn(token);
    }

    /// Stop the IPv4 listener bridge if running. Idempotent.
    #[cfg(feature = "desktop")]
    pub(crate) fn stop_v4_bridge(&self) {
        if let Some(bridge) = self.v4_bridge.lock().unwrap().take() {
            bridge.token.cancel();
        }
    }

    /// Stop the SSH listeners if running. Idempotent.
    #[cfg(feature = "desktop")]
    pub(crate) fn stop_ssh(&self) {
        crate::forward::set_ssh_nat_active(false);
        if let Some(t) = self.ssh_token.lock().unwrap().take() {
            t.cancel();
        }
    }

    /// Activate the VPN: bring the TUN interface up, configure system DNS.
    /// Idempotent: a no-op if already active. Runs entirely inside the
    /// (root) daemon, so the IPC client needs no privileges.
    ///
    /// Required link or peer-route failures return `Error` after standby cleanup.
    /// Optional services return `Ok` with warnings. Setup is serialized with
    /// disconnect. Windows publishes its active state only after setup finishes.
    /// Part of the embedding API (used by `ray-mobile` and future embedders):
    /// bring the data plane up (mark active, configure Magic DNS). On Android the
    /// packet interface + routes are the `VpnService`'s job, so those desktop
    /// route calls are skipped.
    pub async fn activate(self: &Arc<Self>, hostname: Option<String>) -> IpcMessage {
        let _lifecycle = self.data_plane_lifecycle.lock().await;
        // A request still in flight must not undo the standby that shutdown did.
        if self.registry.shutdown_token.is_cancelled() {
            return ipc_err("the daemon is shutting down");
        }
        // Persist the personal default hostname first (before the already-active
        // short-circuit) so `ray up --hostname X` records the new default even
        // when the VPN is already up. Used as the fallback for future
        // creates/joins; doesn't rename networks already joined.
        if let Some(h) = hostname {
            if !crate::hostname::is_valid_hostname(&h) {
                return ipc_err(format!(
                    "invalid hostname '{h}': use 1-63 lowercase ASCII letters, digits, or hyphens (no leading/trailing hyphen)"
                ));
            }
            if let Err(e) = config::update_settings(|cfg| {
                cfg.default_hostname = Some(h);
                Ok(())
            }) {
                tracing::warn!(error = %e, "failed to persist default hostname");
            }
        }

        #[cfg(windows)]
        let already_active = self.active.load(Ordering::SeqCst);
        #[cfg(not(windows))]
        let already_active = self.active.swap(true, Ordering::SeqCst);
        if already_active {
            return IpcMessage::Ok {
                message: "already up".to_string(),
            };
        }

        #[cfg(windows)]
        {
            publish_activation(&self.active, self.activate_data_plane()).await
        }
        #[cfg(not(windows))]
        self.activate_data_plane().await
    }

    async fn activate_data_plane(self: &Arc<Self>) -> IpcMessage {
        // Re-resolve every network's signed record now. A battery-powered node
        // polls on a long interval, so a device coming up after a spell on
        // standby would otherwise route from whatever the roster looked like
        // when it went down.
        self.registry.poll_nudge.notify_waiters();

        if crate::instance::is_rootless() {
            return IpcMessage::Ok {
                message: "rootless userspace networking up".into(),
            };
        }

        // Non-fatal problems hit while activating. The daemon stays up, but we
        // return these to the client so `ray up` can tell the user something is
        // wrong instead of silently reporting success on a degraded VPN.
        let mut warnings: Vec<String> = Vec::new();

        // The TUN device/routes are managed by the OS on desktop. On Android and
        // iOS the platform owns the packet interface and configures its routes,
        // so these desktop route calls don't apply.
        #[cfg(not(embedded_tun))]
        {
            let tun_name = self.registry.tun_name.load().as_str().to_owned();
            let my_v6 = derive_ipv6(&self.transport.identity.local_identity());
            if let Err(response) = require_tun_setup(
                &self.active,
                tun::set_link_up(&tun_name).await,
                "failed to bring the TUN interface up",
                self.deactivate_data_plane(),
            )
            .await
            {
                return ipc_err(response);
            }

            // Linux drops the TUN's global IPv6 address whenever the link goes
            // down (`ray down`) and never restores it, so re-assign it here or
            // this node answers on IPv4 only for the rest of the daemon's life.
            #[cfg(target_os = "linux")]
            if let Err(e) = tun::ensure_ipv6_addr(&tun_name, my_v6).await {
                let err = format!("{e:#}");
                tracing::warn!(error = %err, "failed to assign TUN IPv6 address");
                warnings.push(format!("failed to assign TUN IPv6 address: {err}"));
            }

            // Route the 200::/7 peer range into the TUN. Must happen after
            // link-up: on Linux the kernel won't install an IPv6 connected route
            // while the link is down, so without this peer traffic leaks out the
            // default route.
            // `200::/7` also delivers `dns::MAGIC_DNS_V6`, so the resolver needs
            // no host route of its own.
            #[cfg(not(target_os = "windows"))]
            let route = tun::route_peer_range(&tun_name).await;
            #[cfg(target_os = "windows")]
            let (route, echo_access) = tokio::join!(
                tun::route_peer_range(&tun_name),
                tun::ensure_echo_request_access(&tun_name, my_v6),
            );
            if let Err(response) = require_tun_setup(
                &self.active,
                route,
                "failed to route IPv6 peer range into TUN",
                self.deactivate_data_plane(),
            )
            .await
            {
                return ipc_err(response);
            }

            #[cfg(target_os = "windows")]
            if let Err(error) = echo_access {
                let error = format!("{error:#}");
                tracing::warn!(%error, "failed to allow mesh ICMPv6 echo requests");
                warnings.push(format!(
                    "failed to allow mesh ICMPv6 echo requests: {error}"
                ));
            }

            // Another interface routing part of `200::/7` wins over ours for
            // that part, and the mesh just looks dead. Say which one. The
            // metric is left alone: lowering it would break the other overlay
            // instead, and which one should win is the operator's call.
            #[cfg(target_os = "linux")]
            match tun::overlay_route_warnings(&tun_name).await {
                Ok(found) => {
                    for w in found {
                        tracing::warn!("{w}");
                        warnings.push(w);
                    }
                }
                Err(e) => tracing::debug!(error = %format!("{e:#}"), "cannot list IPv6 routes"),
            }

            #[cfg(target_os = "linux")]
            if let Some(warning) = self.reassert_tailscale_path_exclusion().await {
                tracing::warn!("{warning}");
                warnings.push(warning);
            }

            // Something else on the host can take the link down or delete the
            // address or route later; put them back while we are up.
            #[cfg(target_os = "linux")]
            {
                let token = CancellationToken::new();
                if let Some(old) = self
                    .tun_watch_token
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .replace(token.clone())
                {
                    old.cancel();
                }
                tun::spawn_repair_watcher(
                    tun_name.clone(),
                    my_v6,
                    Arc::clone(&self.active),
                    Arc::clone(&self.registry.exit_reapply),
                    token,
                );
            }

            // Another VPN's kill switch ends in a catch-all block, and its
            // allow-list names the private ranges, which `200::/7` is not one
            // of: without a pass rule of ours ahead of it the mesh dies the
            // moment that VPN connects, with the packets dropped before they
            // ever reach the TUN. See `crate::hostfw`.
            #[cfg(target_os = "macos")]
            if config::load().map(|c| c.pf_passthrough).unwrap_or(true) {
                if let Err(e) = crate::hostfw::install_tun_passthrough(&tun_name) {
                    let err = format!("{e:#}");
                    tracing::warn!(error = %err, "failed to load the pf passthrough anchor");
                    warnings.push(format!("failed to load the pf passthrough anchor: {err}"));
                }
            } else if let Some(w) = crate::hostfw::pf_block_warning() {
                // Turned off by hand on a host where something is in fact
                // default-denying. Say which ruleset, or the operator is left
                // reading a mesh that is up and carries nothing.
                tracing::warn!("{w}");
                warnings.push(w);
            }

            // Loop our own addresses back through lo0 so self-traffic (e.g.
            // pinging our own hostname) is answered locally instead of leaving via
            // the TUN, where the forwarding loop would drop it as "no peer for
            // dst". No-op on Linux (kernel installs the `local` route
            // automatically).
            if let Err(e) = tun::route_self_loopback(my_v6).await {
                let err = format!("{e:#}");
                tracing::warn!(error = %err, "failed to install loopback self-route");
                warnings.push(format!("failed to install loopback self-route: {err}"));
            }
        }

        // Clone the TUN name out of the lock before awaiting: the embedder
        // (mobile) stores it behind a mutex, and a std guard can't be held across
        // an await point.
        let dns_tun_name = self.registry.tun_name.load().as_str().to_owned();
        self.registry
            .dns
            .configure(&dns_tun_name, &mut warnings)
            .await;

        // Start the embedded mesh SSH server if enabled. It binds the mesh IPs'
        // configured port, so it follows the data plane (mesh addresses must be up).
        #[cfg(feature = "desktop")]
        if config::load().map(|c| c.ssh_enabled).unwrap_or(false) {
            self.start_ssh();
            // Mesh SSH listens on a NAT'd port, so a host firewall allowing
            // "22/tcp" still drops it and the failure looks like a dead network
            // rather than a firewall rule. Permit it through UFW or ip6tables on the mesh
            // interface and surface any remaining block with the `ray up` warnings.
            // The probe shells out to ufw/firewall-cmd/iptables: off the worker.
            let tun_name = dns_tun_name.clone();
            let port = crate::ssh::SSH_LISTEN_PORT;
            if let Ok(Some(w)) = tokio::task::spawn_blocking(move || {
                crate::hostfw::ensure_inbound_tcp(&tun_name, port).warning(port)
            })
            .await
            {
                tracing::warn!("{w}");
                warnings.push(w);
            }
        }

        // Bridge the host's IPv4-only listeners onto the mesh address. Same
        // lifetime as the SSH server and for the same reason: it binds that
        // address. What it exposes is what `0.0.0.0` already exposes, and the
        // firewall still decides who reaches it (see `crate::v4bridge`).
        #[cfg(feature = "desktop")]
        if config::load().map(|c| c.v4_bridge).unwrap_or(true) {
            self.start_v4_bridge();
        }

        // From here until `deactivate()`, the roster's exit-offer flag is kept in
        // sync with the loaded gateway policy (see `sync_exit_offers`).
        self.registry
            .exit_sync_enabled
            .store(true, Ordering::SeqCst);
        warnings.extend(self.apply_exit_node().await);

        tracing::info!("data plane activated");
        if warnings.is_empty() {
            IpcMessage::Ok {
                message: "VPN up".to_string(),
            }
        } else {
            // Logged as well as returned: at service start nobody is holding the
            // IPC socket to read the reply, and a node that came up half
            // configured would otherwise leave no trace of it in `ray logs`.
            tracing::warn!(
                problems = %warnings.join("; "),
                "data plane activated with problems"
            );
            let mut message = "VPN up. Some things need attention:".to_string();
            for w in &warnings {
                message.push_str("\n  - ");
                message.push_str(w);
            }
            IpcMessage::Ok { message }
        }
    }

    /// Reconcile every piece of exit-node state with the on-disk config: the
    /// gateway allow policy and its kernel forwarding/NAT, and the client selection
    /// and its full-tunnel routing. Both halves are idempotent and both directions
    /// (install / remove) are handled, so this is the single entry point used by
    /// `activate` and by any `ray exit-node` change made while up. Returns a
    /// user-facing warning if either half could not be put in place.
    pub(crate) async fn apply_exit_node(&self) -> Option<String> {
        if crate::instance::is_rootless() {
            return None;
        }
        // One reconcile at a time (see `Daemon::exit_reconcile`): the kernel
        // enable's snapshot-then-write is not safe to interleave.
        let started = tokio::time::Instant::now();
        let guard = self.exit_reconcile.lock().await;
        self.apply_exit_node_locked(&guard, started).await
    }

    /// [`apply_exit_node`](Self::apply_exit_node) for a caller already holding
    /// `exit_reconcile`, which `_guard` proves. `started` is when it asked.
    async fn apply_exit_node_locked(
        &self,
        _guard: &AsyncMutexGuard<'_, ()>,
        started: tokio::time::Instant,
    ) -> Option<String> {
        let locked = started.elapsed();
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        let reload = match self.registry.reload_exit_state() {
            Ok(warning) => warning,
            Err(error) => {
                return Some(format!(
                    "cannot read exit configuration; existing routing is retained: {error}"
                ));
            }
        };
        #[cfg(target_os = "macos")]
        if self.external_exit_tun.load(Ordering::Acquire) {
            self.apply_external_exit_client().await;
            self.registry.exit_install_error.store(None);
            self.apply_exit_dns();
            return reload;
        }
        if tun_name.is_empty() {
            let problem = self.registry.exit_client.is_active().then(|| {
                "exit routing is not available in this platform's packet-tunnel integration yet"
                    .to_string()
            });
            self.registry
                .exit_install_error
                .store(problem.clone().map(Arc::new));
            return problem;
        }

        let reloaded = started.elapsed();
        // Both halves run even if the first one failed: they are independent roles,
        // and each one's teardown path has to happen regardless.
        let server = apply_exit_server_os(&self.registry.exit_server, &tun_name).await;
        let served = started.elapsed();
        let client = self.apply_exit_client(&tun_name).await;
        // Report installation failures even though the selection and traffic
        // guard remain in place.
        self.registry
            .exit_install_error
            .store(client.clone().map(Arc::new));
        // `None` from `apply_exit_client` means the install succeeded (or that
        // there was nothing to install, in which case the selection is inactive).
        self.apply_exit_dns();
        let clients = started.elapsed();
        // Advertise what actually survived the reconcile: a failed enable cleared
        // the offers, so this also withdraws a stale advertisement rather than
        // keeping clients routed into a gateway that forwards nothing.
        self.registry.sync_exit_offers().await;
        // This runs inside the IPC request, so anything slow here is time the user
        // spends staring at `ray exit-node use`. Timed per phase because a stall in
        // any of them is indistinguishable from the outside.
        tracing::debug!(
            lock = ?locked,
            reload = ?(reloaded - locked),
            server = ?(served - reloaded),
            client = ?(clients - served),
            sync_offers = ?(started.elapsed() - clients),
            total = ?started.elapsed(),
            "exit reconcile timing"
        );
        reload.or(server).or(client)
    }

    /// Prepare exit forwarding while NetworkExtension still owns the host routes.
    /// Call before installing its default routes so the transport can bind to the
    /// physical interface first.
    #[cfg(target_os = "macos")]
    pub async fn prepare_external_exit_node(&self) -> anyhow::Result<()> {
        let selected = config::load()?
            .networks
            .iter()
            .any(|network| network.exit_node_use.is_some());
        self.external_exit_tun.store(true, Ordering::Release);
        if !selected {
            self.external_exit_staging.store(false, Ordering::Release);
        }
        if let Some(warning) = self.apply_exit_node().await {
            tracing::warn!(warning, "external exit-node state needs attention");
        }
        self.external_exit_staging.store(false, Ordering::Release);
        Ok(())
    }

    /// Pin the underlay before NetworkExtension installs capture routes. Until
    /// the selection is committed, packets arriving on the TUN are dropped.
    #[cfg(target_os = "macos")]
    pub async fn prepare_external_exit_transport(&self) {
        self.external_exit_tun.store(true, Ordering::Release);
        self.external_exit_staging.store(true, Ordering::Release);
        crate::exit_node::capture_physical_defaults();
        if crate::exit_node::set_full_tunnel(true) {
            self.transport.endpoint.network_change().await;
        }
    }

    #[cfg(target_os = "macos")]
    pub async fn select_external_exit_node(
        &self,
        network: &str,
        peer: Option<String>,
    ) -> IpcMessage {
        let selecting = peer.is_some();
        let reply = self.registry.exit_node_use(network, peer).await;
        if !matches!(reply, IpcMessage::Ok { .. }) {
            return reply;
        }
        if selecting {
            let configured = match config::load() {
                Ok(settings) => settings,
                Err(error) => return ipc_err(error.to_string()),
            };
            for other in configured
                .networks
                .iter()
                .filter(|n| n.name != network && n.exit_node_use.is_some())
            {
                let cleared = self.registry.exit_node_use(&other.name, None).await;
                if !matches!(cleared, IpcMessage::Ok { .. }) {
                    return cleared;
                }
            }
        }
        match self.prepare_external_exit_node().await {
            Ok(()) => reply,
            Err(error) => ipc_err(error.to_string()),
        }
    }

    pub fn external_exit_node_status(&self) -> IpcMessage {
        self.registry.exit_node_status(None)
    }

    #[cfg(target_os = "macos")]
    async fn apply_external_exit_client(&self) {
        let selected = self.registry.exit_client.is_active()
            || self.external_exit_staging.load(Ordering::Acquire);
        if selected {
            if !crate::exit_node::full_tunnel_active() {
                crate::exit_node::capture_physical_defaults();
            }
            if crate::exit_node::set_full_tunnel(true) {
                self.transport.endpoint.network_change().await;
            }
            let _ = self.exit_peer_conn().await;
        } else {
            if crate::exit_node::set_full_tunnel(false) {
                self.transport.endpoint.network_change().await;
            }
            crate::exit_node::clear_physical_defaults();
        }
    }

    /// Spawn the daemon-lifetime listener that re-runs the exit reconcile when a
    /// reconverge nudges [`NetworkRegistry::exit_reapply`]: the roster just gained
    /// the exit peer a pending selection has been waiting for (boot before the
    /// first reconverge), so the full tunnel can finally go in without waiting for
    /// the next `ray up`. A channel rather than a direct call because the kernel
    /// plumbing lives here on `Daemon`, above the registry in the service graph.
    pub(crate) fn spawn_exit_reapply_listener(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = daemon.registry.shutdown_token.cancelled() => break,
                    _ = daemon.registry.exit_reapply.notified() => {}
                }
                if !daemon.active.load(Ordering::SeqCst) {
                    continue;
                }
                if let Some(warning) = daemon.apply_exit_node().await {
                    tracing::warn!(warning, "exit-node re-apply after roster update");
                }
            }
        });
    }

    /// Spawn the daemon-lifetime check that the exit node's kernel state is still
    /// there. Our nft tables and `ip rule`s live outside the process, and a
    /// firewall reload, `nft flush ruleset` or a network manager restart removes
    /// them without telling us: a gateway then forwards without masquerading, and
    /// a client's tunnel quietly stops. Every [`EXIT_KERNEL_CHECK`] this re-applies
    /// whatever went missing, re-reads the gateway's own addresses, and re-adds
    /// the host-firewall forwarding exceptions, Tailscale path exclusion and
    /// mesh SSH accept a reload dropped. Linux only, the
    /// one platform whose exit state another tool commonly flushes.
    #[cfg(target_os = "linux")]
    pub(crate) fn spawn_exit_kernel_watch(self: &Arc<Self>) {
        use crate::hostfw::tailscale::ServiceCgroup;

        enum Check {
            Kernel,
            TailscaleCgroup,
        }

        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EXIT_KERNEL_CHECK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut cgroup_tick = tokio::time::interval(TAILSCALE_CGROUP_CHECK);
            cgroup_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut last_cgroup = None;
            // The first tick is immediate, and `activate` has just applied.
            tick.tick().await;
            loop {
                let check = tokio::select! {
                    _ = daemon.registry.shutdown_token.cancelled() => break,
                    _ = tick.tick() => Check::Kernel,
                    _ = cgroup_tick.tick() => Check::TailscaleCgroup,
                };
                if daemon.active.load(Ordering::SeqCst) {
                    match check {
                        Check::Kernel => daemon.check_exit_kernel_state().await,
                        Check::TailscaleCgroup => {
                            if crate::instance::is_rootless() {
                                continue;
                            }
                            // Only stat the cgroup on this faster tick. Invoke
                            // firewall tools when its kernel identity changes.
                            // A failed read leaves existing protection in place;
                            // the full reconcile reports the error on its tick.
                            let Ok(Ok(cgroup)) =
                                tokio::task::spawn_blocking(ServiceCgroup::current).await
                            else {
                                continue;
                            };
                            if cgroup == last_cgroup {
                                continue;
                            }
                            last_cgroup = cgroup;
                        }
                    }
                    if let Some(warning) = daemon.reassert_tailscale_path_exclusion().await {
                        tracing::debug!(warning, "Tailscale path exclusion unavailable");
                    }
                    #[cfg(feature = "desktop")]
                    if matches!(check, Check::Kernel) {
                        daemon.reassert_ssh_host_firewall().await;
                    }
                }
            }
        });
    }

    /// A BSD gateway keeps its forwarding state, but its addresses and on-link
    /// prefixes change with the network it is on. Transit is refused to both, so
    /// read them again every [`EXIT_KERNEL_CHECK`].
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn spawn_exit_kernel_watch(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EXIT_KERNEL_CHECK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            // The first tick is immediate, and `activate` has just applied.
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = daemon.registry.shutdown_token.cancelled() => break,
                    _ = tick.tick() => {}
                }
                let server = daemon.registry.exit_server.clone();
                if !daemon.active.load(Ordering::SeqCst) || !server.is_active() {
                    continue;
                }
                if let Err(error) =
                    tokio::task::spawn_blocking(move || server.refresh_host_interfaces()).await
                {
                    tracing::warn!(%error, "gateway address refresh failed");
                }
            }
        });
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    pub(crate) fn spawn_exit_kernel_watch(self: &Arc<Self>) {}

    /// Serialize with standby cleanup so a reload repair cannot reinstall the
    /// guard after `ray down`. Firewall commands stay off runtime workers.
    #[cfg(target_os = "linux")]
    async fn reassert_tailscale_path_exclusion(&self) -> Option<String> {
        if crate::instance::is_rootless() {
            return None;
        }
        let _guard = self.exit_reconcile.lock().await;
        if !self.active.load(Ordering::SeqCst) {
            return None;
        }
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        match tokio::task::spawn_blocking(move || crate::hostfw::tailscale::ensure(&tun_name)).await
        {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!(
                "failed to exclude Tailscale from mesh paths: {error}"
            )),
            Err(error) => Some(format!("Tailscale path exclusion task failed: {error}")),
        }
    }

    /// The same tick puts back the mesh SSH host-firewall accept `ray up` added,
    /// which the same reload drops. Quiet: `ray up` already warned with the fix.
    #[cfg(all(target_os = "linux", feature = "desktop"))]
    async fn reassert_ssh_host_firewall(&self) {
        if self
            .ssh_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
        {
            return;
        }
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        let port = crate::forward::SSH_LISTEN_PORT;
        if let Ok(Some(warning)) = tokio::task::spawn_blocking(move || {
            crate::hostfw::ensure_inbound_tcp(&tun_name, port).warning(port)
        })
        .await
        {
            tracing::debug!(warning, "host firewall still blocks mesh SSH");
        }
    }

    /// One pass of [`spawn_exit_kernel_watch`](Self::spawn_exit_kernel_watch).
    /// The read-only probe runs without the reconcile lock, so a clean pass
    /// never waits on (or holds up) a reconcile. Anything found is read again
    /// under the lock before acting, since the first read may have caught a
    /// reconcile half-done.
    #[cfg(target_os = "linux")]
    async fn check_exit_kernel_state(&self) {
        if self
            .probe_exit_kernel()
            .await
            .is_none_or(|check| check.is_clean())
        {
            return;
        }
        let started = tokio::time::Instant::now();
        let guard = self.exit_reconcile.lock().await;
        // `ray down` may have run while this waited for the lock. It tears the
        // exit state down under the same lock, so re-applying now would put
        // back the forwarding and NAT it just removed.
        if !self.active.load(Ordering::SeqCst) {
            return;
        }
        let Some(check) = self.probe_exit_kernel().await else {
            return;
        };
        if check.forward_firewall {
            let tun_name = self.registry.tun_name.load().as_str().to_owned();
            let _ = tokio::task::spawn_blocking(move || {
                crate::exit_node::reassert_forward_firewall(&tun_name)
            })
            .await;
        }
        let missing = check.missing();
        if missing.is_empty() {
            return;
        }
        tracing::warn!(
            missing = %missing.join(", "),
            "exit-node kernel state was removed from outside rayfish (a firewall \
             reload or `nft flush ruleset`?); re-applying"
        );
        if let Some(warning) = self.apply_exit_node_locked(&guard, started).await {
            tracing::warn!(
                warning,
                "exit-node re-apply after kernel state went missing"
            );
        }
    }

    /// Read what the exit roles in effect need from the kernel, and re-read the
    /// gateway's own addresses. `None` when neither role is in effect.
    #[cfg(target_os = "linux")]
    async fn probe_exit_kernel(&self) -> Option<crate::exit_node::KernelCheck> {
        let server = self.registry.exit_server.clone();
        let serving = server.is_active();
        // A failed install was already reported and rolled back; retrying it on
        // a timer is not this check's job.
        let using = self.registry.exit_client.is_active()
            && self.registry.exit_install_error.load().is_none();
        if !serving && !using {
            return None;
        }
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        tokio::task::spawn_blocking(move || {
            if serving {
                server.refresh_host_interfaces();
            }
            crate::exit_node::check_kernel_state(serving, using, &tun_name)
        })
        .await
        .ok()
    }

    /// After a `ray exit-node` mutation: if the data plane is up, reconcile the
    /// runtime state and kernel plumbing now (otherwise `activate()` picks it up
    /// on `ray up`), folding any reconcile warning into the reply so a failed
    /// install is never reported as plain success.
    pub(crate) async fn reconcile_exit_node(&self, resp: IpcMessage) -> IpcMessage {
        if !self.active.load(Ordering::SeqCst) {
            // Data plane on standby: persisted but not in effect until `ray up`.
            // (When the data plane is up we fall through and apply it now, so the
            // reply must not claim `ray up` is needed.)
            return match resp {
                IpcMessage::Ok { message } => IpcMessage::Ok {
                    message: format!("{message} (takes effect on `ray up`)"),
                },
                other => other,
            };
        }
        match (self.apply_exit_node().await, resp) {
            (Some(warning), IpcMessage::Ok { message }) => IpcMessage::Ok {
                message: format!("{message}\nwarning: {warning}"),
            },
            (_, resp) => resp,
        }
    }

    /// Forward DNS through the selected exit, restoring captured resolvers on disconnect.
    fn apply_exit_dns(&self) {
        let over = self.registry.exit_client.selection().map(|selection| {
            let configured = config::load().map(|c| c.dns_upstreams).unwrap_or_default();
            crate::exit_node::tunnel_upstreams(selection.carries, &configured)
        });
        self.registry.dns.resolver.set_tunnel_upstreams(over);
    }

    /// Install or remove the client full-tunnel routing to match the selection.
    /// The kernel plumbing spawns a series of `ip`/`nft` children and waits on
    /// them, so it runs on the blocking pool rather than stalling a runtime
    /// worker (this is called from the IPC dispatcher and `activate()`).
    #[cfg(target_os = "linux")]
    async fn apply_exit_client(&self, tun_name: &str) -> Option<String> {
        let install = self.registry.exit_client.is_active();
        let owned_tun_name = tun_name.to_owned();
        let result = tokio::task::spawn_blocking(move || {
            if !install {
                crate::exit_node::teardown_client_routing(Some(&owned_tun_name));
                return Ok(());
            }
            crate::exit_node::install_client_routing(&owned_tun_name)
        })
        .await;
        if crate::exit_node::set_full_tunnel(install) {
            self.registry.dns.reassert_os_config(tun_name).await;
        }
        match result {
            Ok(Ok(())) => None,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to install exit-node client routing");
                Some(format!("failed to route traffic through exit node: {e}"))
            }
            Err(e) => Some(format!("exit-node routing task failed: {e}")),
        }
    }

    /// Install or remove the client full tunnel to match the selection.
    ///
    /// macOS has no fwmark: loop prevention instead pins iroh's sockets to the
    /// physical default-route interface (`exit_node::configure_socket`), and the
    /// pin only lands on a (re)bind, which `Endpoint::network_change` forces. So
    /// ordering matters both ways: pin and rebind *before* the default routes go
    /// in, and take the routes out *before* releasing the pin, so there is never
    /// a moment where iroh's own traffic can be routed into the tunnel it is
    /// carrying. The rebind is skipped when the pin state did not flip (re-apply
    /// while up, or teardown when no tunnel was installed).
    #[cfg(target_os = "macos")]
    async fn apply_exit_client(&self, tun_name: &str) -> Option<String> {
        let result = if !self.registry.exit_client.is_active() {
            tun::unroute_default_via_tun(tun_name).await;
            crate::exit_node::remove_client_filter();
            crate::exit_node::remove_tunnel_exclusions();
            crate::exit_node::clear_physical_defaults();
            if crate::exit_node::set_full_tunnel(false) {
                self.transport.endpoint.network_change().await;
                // The rebind that releases the pin drops every direct path too.
                self.nudge_all_peers();
            }
            None
        } else {
            // Keep iroh's own underlay traffic off the tunnel with host routes: the
            // relay servers (resolved now, while DNS is still split) and, below,
            // the exit peer's direct addresses.
            let relay_ips = self.relay_underlay_ips().await;
            crate::exit_node::exclude_from_tunnel(&relay_ips);
            // Snapshot the physical default interfaces while the routing table is
            // still clean. Once the split defaults are in, a live lookup answers
            // "the tunnel" for any family without a default route of its own, and
            // pinning iroh there routes its transport into its own tunnel.
            crate::exit_node::capture_physical_defaults();
            // Pin and rebind before the routes go in: `network_change` rebinds
            // iroh's UDP socket to apply the pin, and until it has, the transport
            // has nothing keeping it out of the tunnel.
            // Rebind whenever the pin state changed, which now includes the tunnel
            // narrowing or widening under a live selection, not just coming up.
            if crate::exit_node::set_full_tunnel(true) {
                self.transport.endpoint.network_change().await;
            }
            let conn = self.exit_peer_conn().await;
            // The exit peer's own direct addresses need the same treatment as the
            // relays, and are only knowable from the live connection. Without this
            // the direct path is the one thing still routed into the tunnel: it
            // blackholes, iroh spends ~20s failing over, and only the relay (which
            // does have a host route) carries traffic.
            if let Some(conn) = &conn {
                crate::exit_node::exclude_from_tunnel(&peer_underlay_ips(conn));
            }
            let failure = self.route_exit_defaults(tun_name).await;
            if failure.is_none() {
                // Only now is the routing table in its final shape. Everything
                // before this point gets invalidated by it: a rebind drops every
                // hole-punched path, and installing the routes makes netwatch fire
                // its own network change a few seconds later, which drops them
                // again. So wait here, at the end, or the command returns while
                // the tunnel is still settling and the first `curl` hangs.
                self.nudge_all_peers();
                if let Some(conn) = conn {
                    self.await_exit_ready(&conn).await;
                }
            }
            failure
        };
        // Re-apply system DNS to match the now-settled full-tunnel state: route
        // *all* DNS through Magic DNS while the tunnel is up (so resolution goes
        // out via the exit), split `.ray`-only otherwise.
        self.registry.dns.reassert_os_config(tun_name).await;
        result
    }

    /// Nudge every live peer connection so it re-punches a direct path after the
    /// full-tunnel rebind dropped it to the relay. Fire-and-forget (the mesh is
    /// still reachable over the relay meanwhile); only the exit peer is worth
    /// blocking on, which [`warm_exit_peer`](Self::warm_exit_peer) does.
    #[cfg(target_os = "macos")]
    fn nudge_all_peers(&self) {
        let exit_ip = self.registry.exit_client.selection().map(|s| s.ipv6);
        for (ip, conn) in self.registry.peers.all_connections() {
            if Some(ip) == exit_ip {
                continue; // warmed synchronously below
            }
            let router = self.protocol_router.clone();
            tokio::spawn(async move { nudge_holepunch(&router, &conn).await });
        }
    }

    /// The live connection to the selected exit peer, dialing it if there is none.
    #[cfg(target_os = "macos")]
    async fn exit_peer_conn(&self) -> Option<Connection> {
        let sel = self.registry.exit_client.selection()?;
        // Dial only when there is no live connection. Dialing on top of one opens a
        // *second* QUIC connection to the same peer, and with one reader per peer
        // the two ends settle on different connections: we send every exit packet
        // down ours while the gateway reads its own, and nothing crosses in either
        // direction. Same gate the on-demand data path and `ray ping` use.
        if let Some(conn) = self.registry.peers.conn_for_ip(&sel.ipv6) {
            return Some(conn);
        }
        let target = self.registry.resolve_route(IpAddr::V6(sel.ipv6))?;
        self.registry.dial_target(&target).await;
        self.registry.peers.conn_for_ip(&sel.ipv6)
    }

    /// Block until the exit peer answers over the finished tunnel, so
    /// `ray exit-node use` returns only once traffic through it actually works.
    ///
    /// The readiness signal is a control ping that comes *back*. Path state is not
    /// enough: every failure this feature has had (the transport pinned into its own
    /// tunnel, the split connection, relay traffic captured by the tunnel) presented
    /// as a healthy-looking path carrying nothing, and each one showed up here as a
    /// ping that never returned. On expiry we proceed anyway rather than fail the
    /// command, since the tunnel is installed and may still come good.
    #[cfg(target_os = "macos")]
    async fn await_exit_ready(&self, conn: &Connection) {
        let started = tokio::time::Instant::now();
        let ready = tokio::time::timeout(EXIT_READY_TIMEOUT, async {
            loop {
                // Re-check every round: hole-punching discovers new candidate
                // addresses as it goes, and one that appears without a host route
                // around the tunnel is a path that will blackhole.
                crate::exit_node::exclude_from_tunnel(&peer_underlay_ips(conn));
                if nudge_holepunch(&self.protocol_router, conn).await {
                    break;
                }
            }
        })
        .await
        .is_ok();
        if ready {
            tracing::debug!(took = ?started.elapsed(), "exit peer reachable through the tunnel");
        } else {
            tracing::warn!(
                timeout = ?EXIT_READY_TIMEOUT,
                "exit peer did not answer through the tunnel; traffic may not flow yet"
            );
        }
    }

    /// Resolve iroh's relay servers to their IPv4 addresses so they can be routed
    /// around the full tunnel. Resolved via the system resolver, so call this
    /// while DNS is still split (before the tunnel's DNS catch-all goes in).
    #[cfg(target_os = "macos")]
    async fn relay_underlay_ips(&self) -> Vec<IpAddr> {
        // The configured relay set (custom override + n0 default fallback), the
        // same the endpoint dials. Excluding the whole set (a handful of host
        // routes) covers whichever relay it is actually homed on.
        let relay_mode = config::load()
            .ok()
            .and_then(|c| crate::transport::build_relay_mode(&c.relay).ok().flatten())
            .unwrap_or(iroh::RelayMode::Default);
        let urls = relay_mode.relay_map().urls::<Vec<iroh::RelayUrl>>();
        let mut ips = Vec::new();
        for url in urls {
            let Some(host) = url.host_str() else { continue };
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.push(ip);
                continue;
            }
            if let Ok(resolver) = self.transport.endpoint.dns_resolver()
                && let Ok(addrs) = resolver
                    .lookup_ipv4_ipv6(host, Duration::from_secs(3))
                    .await
            {
                for ip in addrs {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        ips
    }

    /// Leave protection installed on failure; only an explicit disconnect restores direct egress.
    #[cfg(target_os = "macos")]
    async fn route_exit_defaults(&self, tun_name: &str) -> Option<String> {
        if let Err(error) = crate::exit_node::install_client_filter(tun_name) {
            return Some(format!("failed to protect exit traffic: {error}"));
        }
        tun::route_default_via_tun(tun_name)
            .await
            .err()
            .map(|error| format!("failed to route traffic through exit node: {error}"))
    }

    /// Using an exit node needs full-tunnel routing plus loop prevention for the
    /// node's own transport, which only Linux (`SO_MARK` + policy routing) and
    /// macOS (`IP_BOUND_IF` socket pinning) have. Say so, rather than reporting
    /// success while every packet keeps leaving the local uplink. Offering an
    /// exit node works on every platform.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    async fn apply_exit_client(&self, _tun_name: &str) -> Option<String> {
        self.registry.exit_client.is_active().then(|| {
            "using an exit node is not supported on this platform yet; traffic still \
             leaves this host directly. Clear it with `ray exit-node none`."
                .to_string()
        })
    }

    /// Put the daemon on standby: take the data plane offline (revert system
    /// DNS, bring the TUN link down, stop forwarding) while keeping the control
    /// plane connected. Network connections, control readers, and pollers stay
    /// live so the node remains online to peers and keeps receiving roster/blob
    /// updates. Connections are dropped only on leave/nuke/shutdown. Idempotent.
    pub(crate) async fn deactivate(&self) -> IpcMessage {
        let _lifecycle = self.data_plane_lifecycle.lock().await;
        if !self.active.swap(false, Ordering::SeqCst) {
            return IpcMessage::Ok {
                message: "already on standby".into(),
            };
        }

        self.deactivate_data_plane().await
    }

    /// [`Self::deactivate`] for daemon shutdown, which an activation that hangs
    /// must not block: after [`SHUTDOWN_LIFECYCLE_WAIT`] it reverts anyway, so
    /// the host does not keep our DNS once the process is gone.
    pub(crate) async fn deactivate_for_shutdown(&self) {
        // Only the wait for the lock is bounded: cancelling a revert half way
        // would lose what it still had to restore.
        let lifecycle =
            tokio::time::timeout(SHUTDOWN_LIFECYCLE_WAIT, self.data_plane_lifecycle.lock()).await;
        let was_active = self.active.swap(false, Ordering::SeqCst);
        match lifecycle {
            Ok(_) if !was_active => return,
            Ok(_) => {}
            Err(_) => tracing::warn!("data plane setup did not finish; reverting it anyway"),
        }
        self.deactivate_data_plane().await;
    }

    // Also called while activation is still inactive. Rollback must always
    // undo partial setup, without reacquiring the lifecycle lock.
    async fn deactivate_data_plane(&self) -> IpcMessage {
        if crate::instance::is_rootless() {
            return IpcMessage::Ok {
                message: "rootless userspace networking on standby".into(),
            };
        }

        // First, so the watcher does not undo the link-down below.
        #[cfg(target_os = "linux")]
        if let Some(token) = self
            .tun_watch_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            token.cancel();
        }

        // The SSH listeners and the IPv4 bridge bind the mesh IPs, which go down
        // with the data plane.
        #[cfg(feature = "desktop")]
        self.stop_ssh();
        #[cfg(feature = "desktop")]
        self.stop_v4_bridge();

        // Clone the TUN name out of the lock before awaiting (see `activate`);
        // the DnsService reverts system DNS and clears the TUN search domains.
        let tun_name = self.registry.tun_name.load().as_str().to_owned();
        self.registry.dns.revert(&tun_name).await;

        // Windows keeps Wintun and its overlay route alive in standby. The
        // forwarding gates drop traffic in both directions; removing the route
        // would let mesh addresses fall back to the physical default route.

        // Remove the macOS packet-filter exception when entering standby,
        // including paths where lowering the interface fails.
        #[cfg(target_os = "macos")]
        crate::hostfw::remove_tun_passthrough();

        #[cfg(not(embedded_tun))]
        if let Err(e) = tun::set_link_down(&tun_name).await {
            tracing::warn!(error = %format!("{e:#}"), "failed to bring TUN interface down");
        }

        // Exit-node server: drop the allow policy so no transit happens while on
        // standby, then reconcile (which removes the kernel forwarding/NAT). With no
        // offers left this is the teardown path, which never reports a problem.
        // Under the reconcile lock: this must not interleave with an in-flight
        // `apply_exit_node` (the reapply listener, a late IPC mutation), which
        // could otherwise re-enable what this is tearing down, or worse, snapshot
        // the half-torn-down sysctls as "original".
        let _guard = self.exit_reconcile.lock().await;
        #[cfg(target_os = "linux")]
        if let Err(error) = tokio::task::spawn_blocking(crate::hostfw::tailscale::remove).await {
            tracing::warn!(%error, "Tailscale path exclusion cleanup task failed");
        }
        self.registry.exit_server.clear();
        let _ = apply_exit_server_os(&self.registry.exit_server, &tun_name).await;

        // Withdraw the roster advertisement while the offers are still cleared and
        // syncing is still enabled: connections stay up on standby, so a peer that
        // kept routing through us would blackhole against the empty allow list
        // otherwise. `activate()` re-advertises. Then disable syncing, so a
        // reconverge during standby leaves the (withdrawn) flag alone.
        self.registry.sync_exit_offers().await;
        self.registry
            .exit_sync_enabled
            .store(false, Ordering::SeqCst);

        // Exit-node client: clear the selection, then reconcile, which removes the
        // full tunnel (Linux policy routing; macOS split-default routes + socket
        // pinning). Teardown never reports a problem.
        self.registry.exit_client.set(None);
        let _ = self.apply_exit_client(&tun_name).await;
        // Standby is not a failed install: leaving the last one recorded would
        // have `ray exit-node status` blame it for a tunnel that is down because
        // the user put it down.
        self.registry.exit_install_error.store(None);
        // With the tunnel gone this drops any DNS override, so standby does not
        // leave the forwarder pointed at a resolver chosen for a tunnel that no
        // longer exists.
        self.apply_exit_dns();

        tracing::info!("VPN on standby");
        IpcMessage::Ok {
            message: "VPN on standby (still connected to peers)".into(),
        }
    }

    /// Part of the embedding API (used by `ray-mobile` and future embedders):
    /// leave a network (close connections, tear down runtime, forget config).
    #[tracing::instrument(skip(self), fields(net = name))]
    pub async fn leave_network(&self, name: &str) -> OpResult<Done> {
        self.registry.leave_network(name).await
    }

    /// Grant `network`'s key to `peer`, making it a co-coordinator.
    pub async fn admin_add(&self, network: &str, peer: &str) -> IpcMessage {
        self.registry.admin_add(network, peer).await
    }
}

/// Required setup failures close the forwarding gate before rollback begins.
#[cfg(any(not(embedded_tun), test))]
async fn require_tun_setup(
    active: &AtomicBool,
    outcome: Result<()>,
    operation: &'static str,
    cleanup: impl Future<Output = IpcMessage>,
) -> Result<(), String> {
    if let Err(error) = outcome {
        active.store(false, Ordering::SeqCst);
        let mut message = format!("{operation}: {error:#}");
        tracing::error!(%error, operation, "required TUN setup failed");
        if let IpcMessage::Error {
            message: cleanup_error,
        } = cleanup.await
        {
            message.push_str(&format!("; standby cleanup also failed: {cleanup_error}"));
        }
        return Err(message);
    }
    Ok(())
}

#[cfg(any(windows, test))]
async fn publish_activation(
    active: &AtomicBool,
    setup: impl Future<Output = IpcMessage>,
) -> IpcMessage {
    let outcome = setup.await;
    active.store(matches!(outcome, IpcMessage::Ok { .. }), Ordering::SeqCst);
    outcome
}

/// Run [`ExitServer::apply_os`](crate::exit_node::ExitServer::apply_os) on the
/// blocking pool: enabling or disabling the gateway spawns a series of
/// `nft`/`pfctl`/`sysctl` children and waits on them, which must not stall a
/// runtime worker (this is reached from the IPC dispatcher, `activate()`, and
/// `deactivate()`).
async fn apply_exit_server_os(
    server: &crate::exit_node::ExitServer,
    tun_name: &str,
) -> Option<String> {
    let server = server.clone();
    let tun_name = tun_name.to_owned();
    match tokio::task::spawn_blocking(move || server.apply_os(&tun_name)).await {
        Ok(warning) => warning,
        Err(e) => Some(format!("exit-node reconcile task failed: {e}")),
    }
}

/// Send one control ping on `conn` and report whether the pong came back within
/// [`NUDGE_REPLY_WAIT`].
///
/// Doubles as the hole-punch nudge: iroh only upgrades off the relay once there is
/// traffic on the connection, so the ping drives the upgrade whether or not the
/// caller cares about the answer.
#[cfg(target_os = "macos")]
async fn nudge_holepunch(router: &ProtocolRouter, conn: &Connection) -> bool {
    let nonce: u64 = rand::random();
    let (tx, rx) = tokio::sync::oneshot::channel();
    router.pending_pongs().insert(nonce, tx);
    if let Ok((mut send, _)) = conn.open_bi().await {
        let _ = control::send_msg(&mut send, None, &control::ControlMsg::Ping { nonce }).await;
    }
    let answered = tokio::time::timeout(NUDGE_REPLY_WAIT, rx).await.is_ok();
    router.pending_pongs().remove(&nonce);
    answered
}

/// The exit peer's own underlay addresses, as iroh currently knows them.
///
/// These are the addresses our QUIC packets to the exit peer are actually sent to,
/// so they are exactly what must be routed around the full tunnel. Relay paths are
/// skipped: the relay servers are excluded separately, by name, before DNS moves
/// into the tunnel.
///
/// Both families. Which one a peer's *underlay* is reachable over is not ours to
/// pick, and the tunnel carries IPv6, so an IPv6 underlay path is precisely the one
/// that would otherwise be swallowed by the tunnel it is carrying.
#[cfg(target_os = "macos")]
fn peer_underlay_ips(conn: &Connection) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for path in conn.paths().iter() {
        if let iroh::TransportAddr::Ip(addr) = path.remote_addr()
            && !ips.contains(&addr.ip())
        {
            ips.push(addr.ip());
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    mod coordinator_restore {
        use super::super::*;
        use crate::membership::test_id as id;

        fn member(identity: EndpointId, coordinator: bool) -> Member {
            Member {
                is_coordinator: coordinator,
                last_seen: Some(42),
                ..Member::for_test(identity)
            }
        }

        fn blob(members: Vec<Member>) -> crate::membership::GroupBlob {
            crate::membership::GroupBlob {
                members: members.into(),
                approved: Default::default(),
                name: Some("signed-name".to_string()),
                ..Default::default()
            }
        }

        fn restored(blob: crate::membership::GroupBlob) -> RestoredGroupBlob {
            RestoredGroupBlob {
                blob,
                hash: blake3::hash(b"source"),
                published: true,
            }
        }

        #[test]
        fn restore_repairs_an_existing_key_holder() {
            let me = id(1);
            let mut existing = member(me, false);
            existing.hostname = Some("signed-host".to_string());
            existing.exit_node = true;
            existing.exit_families = ExitFamilies::V6;

            let restored = materialize_coordinator_roster(restored(blob(vec![existing])), me, None);
            let mine = restored.blob.members.get(&me).unwrap();

            assert!(mine.is_coordinator);
            assert_eq!(mine.hostname.as_deref(), Some("signed-host"));
            assert!(mine.exit_node);
            assert_eq!(mine.exit_families, ExitFamilies::V6);
            assert_eq!(mine.last_seen, None);
        }

        #[test]
        fn restore_inserts_an_absent_key_holder_without_dropping_the_roster() {
            let me = id(1);
            let peer = id(2);

            let restored = materialize_coordinator_roster(
                restored(blob(vec![member(peer, true)])),
                me,
                Some("local-host".to_string()),
            );

            assert_eq!(restored.blob.members.iter().len(), 2);
            assert!(restored.blob.members.get(&peer).is_some());
            let mine = restored.blob.members.get(&me).unwrap();
            assert!(mine.is_coordinator);
            assert_eq!(mine.hostname.as_deref(), Some("local-host"));
        }

        #[test]
        fn restore_preserves_complete_blob_policy_state() {
            let me = id(1);
            let approved_id = id(2);
            let nullified = id(3);
            let (key_hash, key) = crate::membership::ReusableKey::from_secret(b"key", 10, 20);
            let approved = ApprovedEntry {
                hostname: Some("waiting".to_string()),
                ..ApprovedEntry::for_test(approved_id)
            };
            let mut source = blob(vec![member(me, true)]);
            source.approved.approve(approved.clone());
            source.reusable_keys.insert(key_hash.clone(), key.clone());
            source.nullifiers.insert(nullified);

            let restored = materialize_coordinator_roster(restored(source), me, None);

            assert_eq!(
                restored.blob.approved.iter().collect::<Vec<_>>(),
                vec![&approved]
            );
            assert_eq!(restored.blob.reusable_keys.get(&key_hash), Some(&key));
            assert_eq!(restored.blob.nullifiers, BTreeSet::from([nullified]));
        }

        #[test]
        fn restore_changes_only_blob_derived_config_fields() {
            let me = id(1);
            let key = SecretKey::generate();
            let hash = blake3::hash(b"complete snapshot");
            let mut members = MemberList::new();
            members.add(member(me, true));
            let mut config = config::NetworkConfig {
                name: "local-name".to_string(),
                pending_hostname: Some("queued-rename".to_string()),
                transport: Some(config::TransportMode::Tor),
                auto_accept_firewall: true,
                ephemeral_ttl_secs: Some(7_200),
                exit_allow: vec!["*".to_string()],
                ..Default::default()
            };

            apply_coordinator_restore_to_config(
                &mut config,
                GroupMode::Restricted,
                &members,
                &ApprovedList::new(),
                &key,
                Some(hash),
                true,
            );

            assert_eq!(config.name, "local-name");
            assert_eq!(config.transport, Some(config::TransportMode::Tor));
            assert!(config.auto_accept_firewall);
            assert_eq!(config.ephemeral_ttl_secs, Some(7_200));
            assert_eq!(config.exit_allow, vec!["*"]);
            assert_eq!(config.pending_hostname, None);
            assert_eq!(config.last_group_hash, Some(hash));
            assert!(config.last_group_hash_published);
            assert_eq!(config.network_public_key, Some(key.public()));

            apply_coordinator_restore_to_config(
                &mut config,
                GroupMode::Restricted,
                &members,
                &ApprovedList::new(),
                &key,
                None,
                false,
            );
            assert_eq!(
                config.last_group_hash,
                Some(hash),
                "a failed replacement snapshot write must retain the recovery pointer"
            );
        }
    }

    mod kick_target {
        use super::super::*;
        use crate::membership::test_id as id;

        fn member(identity: EndpointId, user: Option<EndpointId>, hostname: &str) -> Member {
            Member {
                hostname: Some(hostname.to_string()),
                user_identity: user,
                ..Member::for_test(identity)
            }
        }

        /// Laptop (primary, seated in its own right) plus a phone paired to it.
        fn roster() -> (MemberList, EndpointId, EndpointId) {
            let laptop = id(1);
            let phone = id(2);
            let mut members = MemberList::new();
            members.add(member(laptop, None, "laptop"));
            members.add(member(phone, Some(laptop), "phone"));
            (members, laptop, phone)
        }

        #[test]
        fn kicking_a_paired_device_takes_the_whole_user() {
            let (members, laptop, phone) = roster();
            // What `ray kick <phone>` resolves to: the phone's id, and the user
            // identity its cert names, which is the laptop.
            let (targets, _, display) = kick_targets(&members, phone, laptop).unwrap();
            assert_eq!(targets.len(), 2, "both devices of the user must be removed");
            assert!(targets.contains(&laptop) && targets.contains(&phone));
            assert_eq!(display, "phone", "the message names what the caller typed");
        }

        #[test]
        fn kicking_the_primary_takes_its_devices_too() {
            let (members, laptop, phone) = roster();
            let (targets, _, display) = kick_targets(&members, laptop, laptop).unwrap();
            assert!(targets.contains(&laptop) && targets.contains(&phone));
            assert_eq!(display, "laptop");
        }

        #[test]
        fn an_unpaired_row_is_kicked_alone() {
            // A stale row left by a reinstall: no live pairing, so `resolve` hands
            // back the device id itself and only that row goes.
            let (mut members, _laptop, _phone) = roster();
            let ghost = id(3);
            members.add(member(ghost, None, "old-phone"));
            let (targets, _, display) = kick_targets(&members, ghost, ghost).unwrap();
            assert_eq!(targets, vec![ghost]);
            assert_eq!(display, "old-phone");
        }

        #[test]
        fn a_stranger_matches_nothing() {
            let (members, _laptop, _phone) = roster();
            let stranger = id(9);
            assert!(kick_targets(&members, stranger, stranger).is_none());
        }
    }

    mod pending_join_resume {
        use std::sync::atomic::AtomicBool;

        use tokio::sync::{mpsc, oneshot};
        use tokio::time::advance;

        use super::super::*;

        type Reply = OpResult<JoinOutcome>;

        async fn attempt(replies: mpsc::Sender<oneshot::Sender<Reply>>) -> Reply {
            let (reply, response) = oneshot::channel();
            replies.send(reply).await.unwrap();
            response.await.unwrap()
        }

        fn queued() -> Reply {
            Ok(JoinOutcome::Queued(Done("waiting for approval".into())))
        }

        #[tokio::test(start_paused = true)]
        async fn failed_resume_retries_then_hands_off_once() {
            let cancel = CancellationToken::new();
            let (replies, mut attempts) = mpsc::channel(1);
            let resume = resume_pending_join(
                "test-network",
                &cancel,
                || Ok(true),
                || attempt(replies.clone()),
            );
            tokio::pin!(resume);
            assert!(futures::poll!(&mut resume).is_pending());
            attempts
                .try_recv()
                .unwrap()
                .send(Err(OpError::msg("temporary discovery failure")))
                .unwrap();
            assert!(futures::poll!(&mut resume).is_pending());

            advance(BACKOFF_INITIAL - Duration::from_nanos(1)).await;
            assert!(futures::poll!(&mut resume).is_pending());
            assert!(attempts.try_recv().is_err());
            advance(Duration::from_nanos(1)).await;
            assert!(futures::poll!(&mut resume).is_pending());
            attempts.try_recv().unwrap().send(queued()).unwrap();
            assert!(futures::poll!(&mut resume).is_ready());
            assert!(attempts.try_recv().is_err());
        }

        #[tokio::test(start_paused = true)]
        async fn removed_pending_marker_stops_retries() {
            let saved = AtomicBool::new(true);
            let cancel = CancellationToken::new();
            let (replies, mut attempts) = mpsc::channel(1);
            let resume = resume_pending_join(
                "test-network",
                &cancel,
                || Ok(saved.load(Ordering::Relaxed)),
                || attempt(replies.clone()),
            );
            tokio::pin!(resume);
            assert!(futures::poll!(&mut resume).is_pending());
            attempts
                .try_recv()
                .unwrap()
                .send(Err(OpError::msg("coordinator denied the join")))
                .unwrap();
            assert!(futures::poll!(&mut resume).is_pending());
            saved.store(false, Ordering::Relaxed);
            advance(BACKOFF_INITIAL).await;
            assert!(futures::poll!(&mut resume).is_ready());
            assert!(attempts.try_recv().is_err());
        }

        #[tokio::test(start_paused = true)]
        async fn unreadable_config_is_retried_without_a_blind_join() {
            let readable = AtomicBool::new(false);
            let cancel = CancellationToken::new();
            let (replies, mut attempts) = mpsc::channel(1);
            let resume = resume_pending_join(
                "test-network",
                &cancel,
                || {
                    anyhow::ensure!(
                        readable.load(Ordering::Relaxed),
                        "config is temporarily unavailable"
                    );
                    Ok(true)
                },
                || attempt(replies.clone()),
            );
            tokio::pin!(resume);
            assert!(futures::poll!(&mut resume).is_pending());
            assert!(attempts.try_recv().is_err());
            readable.store(true, Ordering::Relaxed);
            advance(BACKOFF_INITIAL).await;
            assert!(futures::poll!(&mut resume).is_pending());
            attempts.try_recv().unwrap().send(queued()).unwrap();
            assert!(futures::poll!(&mut resume).is_ready());
        }

        #[tokio::test(start_paused = true)]
        async fn shutdown_cancels_an_inflight_resume() {
            let cancel = CancellationToken::new();
            let (replies, mut attempts) = mpsc::channel(1);
            let resume = resume_pending_join(
                "test-network",
                &cancel,
                || Ok(true),
                || attempt(replies.clone()),
            );
            tokio::pin!(resume);
            assert!(futures::poll!(&mut resume).is_pending());
            let reply = attempts.try_recv().unwrap();
            cancel.cancel();
            assert!(futures::poll!(&mut resume).is_ready());
            assert!(reply.is_closed());
        }
    }

    mod activation {
        use tokio::sync::oneshot;

        use super::super::*;

        #[tokio::test]
        async fn required_peer_route_failure_closes_forwarding_before_cleanup_and_returns_error() {
            let active = AtomicBool::new(true);
            let cleaned = AtomicBool::new(false);
            let (entered, mut started) = oneshot::channel();
            let (release, blocked) = oneshot::channel();
            let result = require_tun_setup(
                &active,
                Err(anyhow::anyhow!("controlled peer-route failure")),
                "failed to route IPv6 peer range into TUN",
                async {
                    assert!(!active.load(Ordering::SeqCst));
                    entered.send(()).unwrap();
                    blocked.await.unwrap();
                    cleaned.store(true, Ordering::SeqCst);
                    IpcMessage::Ok {
                        message: "standby".into(),
                    }
                },
            );
            tokio::pin!(result);
            assert!(futures::poll!(&mut result).is_pending());
            started.try_recv().unwrap();
            assert!(!active.load(Ordering::SeqCst));
            assert!(!cleaned.load(Ordering::SeqCst));
            release.send(()).unwrap();
            assert!(matches!(result.await, Err(message)
                if message.contains("failed to route IPv6 peer range into TUN")
                    && message.contains("controlled peer-route failure")));
            assert!(cleaned.load(Ordering::SeqCst));
            assert!(!active.load(Ordering::SeqCst));
        }

        #[tokio::test]
        async fn required_peer_route_success_does_not_run_standby_cleanup() {
            let active = AtomicBool::new(true);
            let result = require_tun_setup(&active, Ok(()), "peer-route setup", async {
                panic!("successful setup must not run standby cleanup")
            })
            .await;
            assert!(result.is_ok());
            assert!(active.load(Ordering::SeqCst));
        }

        #[tokio::test]
        async fn windows_activation_publishes_connected_only_after_setup_finishes() {
            let active = AtomicBool::new(false);
            let (complete, setup) = oneshot::channel();
            let activation = publish_activation(&active, async {
                setup.await.unwrap();
                IpcMessage::Ok {
                    message: "VPN up".into(),
                }
            });
            tokio::pin!(activation);
            assert!(futures::poll!(&mut activation).is_pending());
            assert!(!active.load(Ordering::SeqCst));
            complete.send(()).unwrap();
            assert!(matches!(activation.await, IpcMessage::Ok { .. }));
            assert!(active.load(Ordering::SeqCst));
        }

        #[tokio::test]
        async fn windows_route_failure_cannot_publish_connected_even_after_cleanup() {
            let active = AtomicBool::new(false);
            let cleaned = AtomicBool::new(false);
            let response = publish_activation(&active, async {
                match require_tun_setup(
                    &active,
                    Err(anyhow::anyhow!("controlled native route error")),
                    "failed to route IPv6 peer range into TUN",
                    async {
                        cleaned.store(true, Ordering::SeqCst);
                        IpcMessage::Ok {
                            message: "standby".into(),
                        }
                    },
                )
                .await
                {
                    Ok(()) => IpcMessage::Ok {
                        message: "VPN up".into(),
                    },
                    Err(error) => ipc_err(error),
                }
            })
            .await;
            assert!(
                matches!(response, IpcMessage::Error { message } if message.contains("controlled native route error"))
            );
            assert!(cleaned.load(Ordering::SeqCst));
            assert!(!active.load(Ordering::SeqCst));
        }

        /// `down` must wait for an `up` in progress, or the rest of the activation
        /// installs DNS and listeners on a daemon that says it is on standby.
        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn up_and_down_wait_for_the_one_in_progress() {
            let _env = config::TestConfigDir::new();
            let daemon = build_headless(false).await.unwrap();

            let in_progress = daemon.data_plane_lifecycle.lock().await;
            let up = daemon.activate(None);
            tokio::pin!(up);
            assert!(futures::poll!(&mut up).is_pending());
            assert!(!daemon.active.load(Ordering::SeqCst));

            daemon.active.store(true, Ordering::SeqCst);
            let down = daemon.deactivate();
            tokio::pin!(down);
            assert!(futures::poll!(&mut down).is_pending());
            assert!(daemon.active.load(Ordering::SeqCst));
            daemon.active.store(false, Ordering::SeqCst);
            drop(in_progress);
            daemon.shutdown_and_close().await;
        }

        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn shutdown_does_not_wait_forever_for_a_hung_activation() {
            let _env = config::TestConfigDir::new();
            let daemon = build_headless(false).await.unwrap();

            let _hung = daemon.data_plane_lifecycle.lock().await;
            daemon.active.store(true, Ordering::SeqCst);
            tokio::time::pause();
            daemon.deactivate_for_shutdown().await;

            assert!(!daemon.active.load(Ordering::SeqCst));
            tokio::time::resume();
            daemon.shutdown_and_close().await;
        }
    }
}
