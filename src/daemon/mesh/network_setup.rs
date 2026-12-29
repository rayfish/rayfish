//! Network create + join handlers for `Daemon`: `create_network*`, the join
//! handshake (`join_network*`, dial/fetch/restore-roster helpers). Split out of `daemon/mod.rs`.

use super::super::diagnostics::short_network_key;
use super::super::network_registry::Claim;
use super::super::*;
use futures::StreamExt;

/// A cold resume should give every recently known peer an equal chance to win
/// the first connection race.  This cap avoids turning a large roster into an
/// unbounded NAT-punch / relay storm.
const WARM_DIAL_CONCURRENCY: usize = 12;

/// Borrowed bundle of the per-join inputs threaded through the dial + finalize
/// phases of `join_network_inner`, so each phase takes one argument instead of a
/// dozen. The references point at locals that live for the whole join.
struct JoinContext<'a> {
    display_name: &'a str,
    my_hostname: &'a str,
    net_pubkey: EndpointId,
    /// Exact GroupBlob hash committed by the signed record used for this join.
    group_hash: blake3::Hash,
    /// Single-use invite secret to redeem at admission, if any. Cloned per dial
    /// attempt (a fresh join may try several coordinators).
    invite: Option<Vec<u8>>,
    auto_accept_firewall: bool,
    /// Seed for per-network auto-accept of file offers from own devices
    /// (`--auto-accept-files`); persisted, config wins on reconnect/restore.
    auto_accept_files: bool,
    invite_lock: Arc<AsyncMutex<()>>,
    /// Coordinator named by the invite or pairing, and whether the join may
    /// fall through to the roster's other coordinators.
    coordinator: Option<JoinCoordinator>,
    /// Set on a restore whose network record advertises a mesh protocol version
    /// this build does not speak. Only [`VersionGate::Record`] can produce it,
    /// so it is always `None` on a fresh join.
    mismatch: Option<MeshVersionMismatch>,
    /// This join's hold on `net_pubkey`, kept until the network is installed.
    key_claim: &'a Claim<EndpointId>,
}

/// What a mesh-protocol version mismatch means for the path that hit it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VersionGate {
    /// A fresh `ray join`. Admission needs a mesh connection the versioned ALPN
    /// refuses, so nothing can be registered and the precise error is the whole
    /// answer.
    Refuse,
    /// A restore of a network this node is already a member of. Its roster blob
    /// rides the (unversioned) blob ALPN and still decodes, so the network
    /// registers from it and the mismatch is recorded for `ray status` instead
    /// of taking the network out of existence.
    Record,
}

/// A network's verified roster blob plus what its signed record said about the
/// mesh protocol version.
struct ResolvedNetwork {
    blob: crate::membership::GroupBlob,
    /// Exact content hash committed by the verified network record.
    hash: blake3::Hash,
    /// `Some` when the record advertises a version this build does not speak and
    /// the caller asked to record that rather than refuse.
    mismatch: Option<MeshVersionMismatch>,
}

/// Where coordinator restore learned the complete blob hash it is allowed to
/// apply. A live signed record wins unless the local pointer is a durably stored
/// authored generation whose publication had not yet been confirmed. The plain
/// cached fallback exists to republish after an already-published record expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreHashSource {
    Published,
    Cached,
    LocalPending,
}

#[derive(Debug, PartialEq, Eq)]
struct RestoreTarget {
    hash: blake3::Hash,
    peers: Vec<EndpointId>,
    source: RestoreHashSource,
}

pub(crate) struct RestoredGroupBlob {
    pub(crate) blob: crate::membership::GroupBlob,
    pub(crate) hash: blake3::Hash,
    pub(crate) published: bool,
}

/// Select the exact content-addressed blob a coordinator may restore. Persisted
/// members are transport hints only: they can supply bytes for `hash`, but can
/// neither choose the hash nor become roster data themselves.
fn select_restore_target(
    published: Option<(blake3::Hash, Vec<EndpointId>)>,
    cached: Option<blake3::Hash>,
    cached_is_published: bool,
    persisted_peers: &[EndpointId],
) -> Option<RestoreTarget> {
    let pending = cached.filter(|_| !cached_is_published);
    let (hash, mut peers, source) = if let Some(hash) = pending {
        let peers = published.map(|(_, peers)| peers).unwrap_or_default();
        (hash, peers, RestoreHashSource::LocalPending)
    } else {
        match published {
            Some((hash, peers)) => (hash, peers, RestoreHashSource::Published),
            None => (cached?, Vec::new(), RestoreHashSource::Cached),
        }
    };
    peers.extend_from_slice(persisted_peers);
    peers.sort_by_key(|id| *id.as_bytes());
    peers.dedup();
    Some(RestoreTarget {
        hash,
        peers,
        source,
    })
}

/// Whether a restore may follow a record authored at `timestamp`. One older than
/// `floor`, the last record this node applied or published, is a stale copy:
/// to restore and republish it would bring back members removed since. Without
/// a `cached` snapshot there is nothing newer to restore, so any record serves.
fn restorable_record(timestamp: u64, floor: Option<u64>, cached: Option<blake3::Hash>) -> bool {
    cached.is_none() || floor.is_none_or(|floor| timestamp >= floor)
}

fn apply_join_record_pointer(
    net: &mut config::NetworkConfig,
    net_pubkey: EndpointId,
    group_hash: blake3::Hash,
) {
    net.network_public_key = Some(net_pubkey);
    net.last_group_hash = Some(group_hash);
    net.last_group_hash_published = true;
}

/// Finish a join's durable authority transition. Plain members cache the signed
/// record they initially fetched. A freshly promoted direct-network key-holder
/// instead persists the key together with the exact admitted generation and
/// marks that authored authority as pending until its own publisher confirms it.
fn apply_finalized_join_config(
    net: &mut config::NetworkConfig,
    net_pubkey: EndpointId,
    initial_group_hash: blake3::Hash,
    held_key: Option<&SecretKey>,
    converged_hash: Option<blake3::Hash>,
    direct_exact_hash: Option<blake3::Hash>,
    direct_hash_published: Option<bool>,
) -> Result<()> {
    if let Some(key) = held_key {
        let current_hash = converged_hash
            .context("co-coordinator join has no exact admitted group snapshot hash")?;
        // Reconvergence may have advanced the complete signed state between the
        // Welcome and finalization. Preserve provenance already persisted for
        // that generation; otherwise the live generation must still be the exact
        // record bound to the key grant.
        let published = if net.last_group_hash == Some(current_hash) {
            net.last_group_hash_published
        } else {
            anyhow::ensure!(
                direct_exact_hash == Some(current_hash),
                "co-coordinator join advanced beyond its exact admission record without durable provenance"
            );
            direct_hash_published
                .context("co-coordinator join has no admission publication provenance")?
        };
        net.network_secret_key = Some(key.clone());
        net.network_public_key = Some(net_pubkey);
        net.last_group_hash = Some(current_hash);
        net.last_group_hash_published = published;
    } else {
        let admitted_hash = if direct_exact_hash.is_some() {
            converged_hash.context("member join has no exact signed admission hash")?
        } else {
            initial_group_hash
        };
        apply_join_record_pointer(net, net_pubkey, admitted_hash);
        if direct_exact_hash.is_some() {
            net.last_group_hash_published = direct_hash_published
                .context("member join has no signed admission publication provenance")?;
        }
    }
    Ok(())
}

/// Whether the mesh version a network's record advertises is one this build can speak.
///
/// An absent version means a record published before the field existed: not a
/// refusal, just unknown, so the ALPN gate decides for those.
pub(super) fn mesh_version_is_speakable(record_version: Option<u32>, ours: u32) -> bool {
    record_version.is_none_or(|v| {
        v == ours
            || (ours == transport::MESH_PROTOCOL_VERSION
                && transport::MESH_BACKWARDS_COMPAT.contains(&v))
    })
}

/// Compare the mesh version a network's signed record advertises against ours,
/// and turn a mismatch into whatever `gate` says it means here.
fn gate_mesh_version(
    record_version: Option<u32>,
    ours: u32,
    gate: VersionGate,
) -> Result<Option<MeshVersionMismatch>> {
    let Some(network) = record_version else {
        return Ok(None);
    };
    if mesh_version_is_speakable(Some(network), ours) {
        return Ok(None);
    }
    anyhow::ensure!(
        gate == VersionGate::Record,
        "incompatible mesh protocol: this network runs v{network}, this build speaks v{ours} \
         - run `ray update` so both sides match"
    );
    Ok(Some(MeshVersionMismatch { network, ours }))
}

/// This machine's default hostname, steered clear of names other members of the
/// roster already hold.
fn default_join_hostname(members: &MemberList, me: EndpointId) -> String {
    let taken: Vec<&str> = members
        .iter()
        .filter(|m| m.identity != me)
        .filter_map(|m| m.hostname.as_deref())
        .collect();
    crate::hostname::default_hostname(config::load().ok().and_then(|c| c.default_hostname), &taken)
}

fn reconnect_coordinator(
    explicit: Option<EndpointId>,
    members: &MemberList,
    my_identity: EndpointId,
) -> Option<EndpointId> {
    explicit.filter(|id| *id != my_identity).or_else(|| {
        members
            .iter()
            .find(|member| member.is_coordinator && member.identity != my_identity)
            .map(|member| member.identity)
    })
}

/// What a queued join retries with, kept from the request that queued it.
struct PendingJoinRetry {
    key: EndpointId,
    name: Option<String>,
    hostname: Option<String>,
    invite: Option<Vec<u8>>,
    coordinator: Option<JoinCoordinator>,
    auto_accept_firewall: bool,
    auto_accept_files: bool,
    transport: Option<config::TransportMode>,
}

/// A live mesh connection produced by the dial phase: the per-network state cell
/// plus the cancellation token that `finalize_join` folds into the
/// `NetworkHandle`.
struct EstablishedMesh {
    state: SharedNetworkState,
    direct_exact_hash: Option<blake3::Hash>,
    direct_hash_published: Option<bool>,
    /// `None` when the network registers without a handshake.
    reconverge_worker: Option<JoinHandle<()>>,
    cancel: CancellationToken,
}

impl EstablishedMesh {
    /// A network registered from its blob, with no handshake behind it.
    fn cold(state: SharedNetworkState, cancel: CancellationToken) -> Self {
        Self {
            state,
            direct_exact_hash: None,
            direct_hash_published: None,
            reconverge_worker: None,
            cancel,
        }
    }
}

impl Daemon {
    /// Part of the embedding API (used by `ray-mobile` and future embedders):
    /// create a new network and register this node as its coordinator.
    #[tracing::instrument(skip(self, hostname), fields(mode = ?mode))]
    pub async fn create_network(
        &self,
        mode: GroupMode,
        name: Option<String>,
        hostname: Option<String>,
    ) -> OpResult<CreatedNetwork> {
        Ok(self
            .registry
            .create_network_inner(mode, name, hostname, false, None)
            .await?)
    }

    /// Part of the embedding API (used by `ray-mobile` and future embedders):
    /// join an existing network by key (optionally with an invite/coordinator).
    /// Thin delegate to the network registry, which owns the join path.
    #[allow(clippy::too_many_arguments)]
    pub async fn join_network(
        self: &Arc<Self>,
        network_key: &str,
        name: Option<&str>,
        hostname: Option<String>,
        invite: Option<Vec<u8>>,
        coordinator: Option<EndpointId>,
        auto_accept_firewall: bool,
        auto_accept_files: bool,
    ) -> OpResult<JoinOutcome> {
        self.registry
            .join_network(
                network_key,
                name,
                hostname,
                invite,
                coordinator.map(JoinCoordinator::Preferred),
                auto_accept_firewall,
                auto_accept_files,
                None,
            )
            .await
    }
}

/// Refuse a transport this build cannot honor, rather than create or join a
/// network that silently runs without it.
pub(crate) fn ensure_transport_supported(transport: Option<&config::TransportMode>) -> Result<()> {
    if transport.is_some_and(config::TransportMode::is_tor) && !cfg!(feature = "tor") {
        anyhow::bail!("Tor support requires a build with --features tor");
    }
    Ok(())
}

/// Save the transport asked for at create or join on network `name`. The
/// endpoint is built at startup from the saved networks (see `bootstrap`), so
/// the saved choice is what turns Tor on.
pub(crate) fn save_network_transport(
    name: &str,
    transport: Option<&config::TransportMode>,
) -> Result<()> {
    let Some(transport) = transport else {
        return Ok(());
    };
    config::update_network(name, |net| {
        net.transport = Some(transport.clone());
        Ok(())
    })?
    .context("network config was deleted")?;
    if transport.is_tor() {
        tracing::info!(network = %name, "Tor transport saved; it is enabled when the daemon starts");
    }
    Ok(())
}

impl NetworkRegistry {
    /// Join an existing network by key (optionally with an invite/coordinator).
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        skip(self, network_key, hostname, invite),
        fields(net = %name.map_or_else(|| short_network_key(network_key), str::to_string))
    )]
    pub async fn join_network(
        self: &Arc<Self>,
        network_key: &str,
        name: Option<&str>,
        hostname: Option<String>,
        invite: Option<Vec<u8>>,
        coordinator: Option<JoinCoordinator>,
        auto_accept_firewall: bool,
        auto_accept_files: bool,
        // `--tor`: saved on the network once admitted, now or after approval.
        transport: Option<config::TransportMode>,
    ) -> OpResult<JoinOutcome> {
        match self
            .join_network_inner(
                network_key,
                name,
                hostname.clone(),
                invite.clone(),
                coordinator,
                auto_accept_firewall,
                auto_accept_files,
                true,
            )
            .await
        {
            Ok(TryJoin::Joined(joined)) => {
                let _ = config::remove_pending_join(network_key);
                if let Err(e) = save_network_transport(&joined.name, transport.as_ref()) {
                    return Err(OpError::msg(format!(
                        "joined, but could not save the transport: {e:#}"
                    )));
                }
                Ok(JoinOutcome::Joined(joined))
            }
            Ok(TryJoin::Pending) => {
                // Closed network: queued for live approval. Retry in the
                // background on a backoff until `ray accept` admits us.
                let Ok(key) = network_key.parse::<EndpointId>() else {
                    return Err(OpError::msg("invalid network key"));
                };
                Ok(JoinOutcome::Queued(self.queue_pending_join(
                    PendingJoinRetry {
                        key,
                        name: name.map(|s| s.to_string()),
                        hostname,
                        invite,
                        coordinator,
                        auto_accept_firewall,
                        auto_accept_files,
                        transport,
                    },
                )))
            }
            Err(e) => {
                self.record_join_denial(network_key, &e);
                Err(e.into())
            }
        }
    }

    /// Start the retry for a join the coordinator has queued, and record it so
    /// the retry resumes after a restart. A retry already running for this
    /// network keeps the options it was started with, so the caller is told
    /// and the saved entry is left alone.
    fn queue_pending_join(self: &Arc<Self>, retry: PendingJoinRetry) -> Done {
        let entry = config::PendingJoinEntry {
            network_key: retry.key.to_string(),
            name: retry.name.clone(),
            transport: retry.transport.clone(),
        };
        if self.spawn_pending_join_retry(retry).is_none() {
            return Done(
                "a join request for this network is already queued and keeps the options it was sent with (run `ray status` to check)"
                    .to_string(),
            );
        }
        if let Err(error) = config::add_pending_join(entry) {
            tracing::warn!(%error, "could not save the pending join; it will not resume after a restart");
        }
        Done(
            "join request sent - waiting for coordinator approval (run `ray status` to check)"
                .to_string(),
        )
    }

    /// Start the background retry for a join queued for approval, unless one is
    /// already running for this network. The loop ends once the network is
    /// live by any path, when it is destroyed or the join is denied, or at
    /// shutdown. Returns the loop's handle, or `None` when one already runs.
    fn spawn_pending_join_retry(
        self: &Arc<Self>,
        retry: PendingJoinRetry,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let claim = Claim::take(&self.pending_join_retries, retry.key)?;
        let me = Arc::clone(self);
        Some(tokio::spawn(async move {
            me.retry_pending_join(retry).await;
            drop(claim);
        }))
    }

    async fn retry_pending_join(self: Arc<Self>, retry: PendingJoinRetry) {
        let PendingJoinRetry {
            key,
            name,
            hostname,
            invite,
            coordinator,
            auto_accept_firewall,
            auto_accept_files,
            transport,
        } = retry;
        let nk = key.to_string();
        let mut backoff = BACKOFF_INITIAL;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60 * 60);
        loop {
            if self.pending_join_landed(key) {
                return;
            }
            tokio::select! {
                _ = self.shutdown_token.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => {
                    let display = name.clone().unwrap_or_else(|| nk.clone());
                    self.restore_errors.insert(display, "join approval timed out; retry the join".to_string());
                    if let Err(error) = config::remove_pending_join(&nk) {
                        tracing::warn!(%error, "could not remove expired pending join");
                    }
                    return;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
            if config::destruction::load(key).ok().flatten().is_some() {
                let _ = config::remove_pending_join(&nk);
                return;
            }
            if self.pending_join_landed(key) {
                return;
            }
            match self
                .join_network_inner(
                    &nk,
                    name.as_deref(),
                    hostname.clone(),
                    invite.clone(),
                    coordinator,
                    auto_accept_firewall,
                    auto_accept_files,
                    true,
                )
                .await
            {
                Ok(TryJoin::Joined(joined)) => {
                    let _ = config::remove_pending_join(&nk);
                    if let Err(e) = save_network_transport(&joined.name, transport.as_ref()) {
                        tracing::error!(net = %short_network_key(&nk), error = %e, "could not save the network transport");
                    }
                    tracing::info!(net = %short_network_key(&nk), "approval granted - joined");
                    return;
                }
                Ok(TryJoin::Pending) => continue,
                Err(e) => {
                    if self.record_join_denial(&nk, &e) {
                        return;
                    }
                    tracing::warn!(net = %short_network_key(&nk), error = %e, "join retry failed");
                }
            }
        }
    }

    /// Whether a queued join's network is live now, by this retry or any other
    /// path. Drops the restart marker when it is: the join is done.
    fn pending_join_landed(&self, key: EndpointId) -> bool {
        if !self.is_live_network_key(key) {
            return false;
        }
        if let Err(error) = config::remove_pending_join(&key.to_string()) {
            tracing::warn!(%error, "could not remove a landed pending join");
        }
        true
    }

    /// Record a terminal refusal for status and remove the restart retry marker.
    fn record_join_denial(&self, network_key: &str, error: &anyhow::Error) -> bool {
        let Some(denial) = error.downcast_ref::<JoinDenied>() else {
            return false;
        };
        self.restore_errors
            .insert(denial.network.clone(), denial.to_string());
        tracing::error!("{denial}");
        if let Err(error) = config::remove_pending_join(network_key) {
            tracing::error!(%error, "could not remove denied pending join");
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn join_network_inner(
        self: &Arc<Self>,
        network_key: &str,
        alias: Option<&str>,
        hostname: Option<String>,
        invite: Option<Vec<u8>>,
        coordinator: Option<JoinCoordinator>,
        // Auto-install coordinator-suggested firewall rules on this network
        // (`--auto-accept-firewall`); persisted so it survives restarts.
        auto_accept_firewall: bool,
        // Seed for per-network auto-accept of file offers from own devices
        // (`--auto-accept-files`); persisted, config wins on reconnect/restore.
        auto_accept_files: bool,
        // True for a fresh join (we send a JoinRequest first); false when
        // restoring a network we're already a member of (legacy handshake where
        // the coordinator speaks first).
        initial: bool,
    ) -> Result<TryJoin> {
        let net_pubkey: EndpointId = network_key.parse().context("invalid network key")?;

        // A network already live under another name must not be joined or
        // restored again: the dial registers its accept handler by key, over
        // the live one's. The key stays claimed until the handle is installed,
        // so a second join of it under another name cannot pass this check
        // while the first is still dialing.
        let key_claim = self
            .claim_network_key(net_pubkey)
            .context("this network is already being joined or restored; try again shortly")?;
        if let Some(live) = self.live_name_of_key(net_pubkey)
            && Some(live.as_str()) != alias
        {
            anyhow::bail!("already in this network as '{live}'");
        }

        // A fresh join claims its name the way a create or a restore does, and
        // holds the claim until its handle is registered. A join saves the
        // network's config before that, and a restore sweep landing in the gap
        // would otherwise bring up a second live state for the same network. A
        // restore (`initial == false`) runs under its caller's claim.
        let mut registration = None;

        // A name given with `--name` (or a restore's saved one) is used as is, so
        // it must be free or this network's own: a restore, or a rejoin of a
        // network whose saved config the join then updates.
        if let Some(a) = alias {
            match self.name_owner(a)? {
                NameOwner::Free => {}
                NameOwner::Network(key) if key == net_pubkey => {
                    if self.networks.contains_key(a) {
                        anyhow::bail!("already in network '{a}'");
                    }
                }
                NameOwner::Network(_) | NameOwner::Unknown => anyhow::bail!(
                    "network name '{a}' belongs to another network on this node; \
                     choose another --name"
                ),
            }
            if initial {
                registration = Some(self.claim_join_registration(a)?);
            }
        }

        // A fresh join has to be admitted by a coordinator over a mesh connection
        // the versioned ALPN would refuse, so a version mismatch there is fatal
        // and the precise message is the right answer. A restore is already a
        // member: it registers from the verified blob and records the mismatch.
        let gate = if initial {
            VersionGate::Refuse
        } else {
            VersionGate::Record
        };
        let ResolvedNetwork {
            blob: data,
            hash: group_hash,
            mismatch,
        } = self.resolve_and_fetch_blob(net_pubkey, gate).await?;

        // If our own primary has nullified this device in the signed blob
        // (`ray unpair`), tear ourselves out instead of trying (and failing) to
        // join. This is the reliable teardown path when the device was offline at
        // unpair time (so it never got the primary's notice) and the coordinator
        // now rejects its cert at the mesh handshake: the blob is fetched from the
        // record's seed peers, needs no mesh admission, and this runs on every
        // startup restore + reconnect. Spawn the unpair (delete the cert + leave
        // every network) so it runs off this join path; it keeps a pairing that
        // completes first.
        if let Some(cert) = self.current_device_cert()
            && self_is_nullified(&cert, &data.members, &data.nullifiers)
        {
            tracing::warn!(network = %short_network_key(network_key), "this device is nullified by its primary in the signed blob; unpairing self");
            let registry = Arc::clone(self);
            tokio::spawn(async move {
                registry.unpair_nullified(cert).await;
            });
            anyhow::bail!("this device has been unpaired by its primary");
        }

        // Use coordinator's network name from GroupBlob, or user alias, or truncated key as fallback
        let blob_name = data
            .name
            .clone()
            .unwrap_or_else(|| network_key[..network_key.len().min(8)].to_string());
        let display_name_owned = match alias {
            Some(a) => a.to_string(),
            // The coordinator chose this name, and another network here may hold
            // it: take the next free suffix rather than that network's config.
            None => self.unclaimed_network_name(&blob_name, Some(net_pubkey))?,
        };
        let display_name = display_name_owned.as_str();
        if initial && registration.is_none() {
            registration = Some(self.claim_join_registration(display_name)?);
        }
        self.restore_errors.remove(display_name);

        if self.networks.contains_key(display_name) {
            anyhow::bail!("already in network '{display_name}'");
        }

        let my_hostname = match hostname {
            Some(h) => {
                anyhow::ensure!(
                    crate::hostname::is_valid_hostname(&h),
                    "invalid hostname '{h}': use 1-63 lowercase ASCII letters, digits, or hyphens (no leading/trailing hyphen)"
                );
                h
            }
            // No name given: this machine's own, unless the roster we just
            // fetched already has it. The blob is in hand before we dial, so
            // that clash is visible here and needs nothing from the wire.
            None => default_join_hostname(&data.members, self.transport.identity.local_identity()),
        };

        // One invite-ledger lock for this network, shared between the join's
        // control listener (which may handle InviteShare/InviteUsed once this
        // node is promoted to co-coordinator) and the coordinator handler we may
        // register below, so all ledger access stays serialized.
        let invite_lock = Arc::new(AsyncMutex::new(()));

        let ctx = JoinContext {
            display_name,
            my_hostname: &my_hostname,
            net_pubkey,
            group_hash,
            invite,
            auto_accept_firewall,
            auto_accept_files,
            invite_lock: Arc::clone(&invite_lock),
            coordinator,
            mismatch,
            key_claim: &key_claim,
        };

        // Establish the mesh link. A fresh join tries each coordinator in the
        // blob's dial order (minter first) until one welcomes us; a reconnect/
        // restore uses the legacy single-coordinator handshake where the
        // coordinator speaks first. Either may return `None` (closed network,
        // queued for `ray accept`), propagate that to the caller as `Pending`.
        let established = if initial {
            self.dial_fresh_join(&ctx, &data).await?
        } else {
            self.dial_reconnect(&ctx, &data).await?
        };
        let Some(mesh) = established else {
            return Ok(TryJoin::Pending);
        };

        let joined = self.finalize_join(ctx, mesh, None).await;
        drop(registration);
        joined.map(TryJoin::Joined)
    }

    /// Claim `name` for a fresh join, or refuse while a create, restore or
    /// another join is bringing it up.
    fn claim_join_registration(&self, name: &str) -> Result<Claim> {
        self.claim_registration(name).with_context(|| {
            format!("network '{name}' is already being joined or restored; try again shortly")
        })
    }

    /// Resolve a network's signed pkarr record, gate on mesh-protocol version,
    /// and fetch + verify its `GroupBlob` from a seed peer. The version check is
    /// a pre-dial courtesy: the versioned ALPN is the hard gate but fails
    /// opaquely, so comparing the network-key-signed record up front yields a
    /// precise, actionable error instead.
    ///
    /// `gate` says what a mismatch means here. On a fresh join it is fatal (see
    /// [`VersionGate`]); on a restore the blob is still fetched and returned, so
    /// the caller can register the network from it and mark it incompatible.
    async fn resolve_and_fetch_blob(
        &self,
        net_pubkey: EndpointId,
        gate: VersionGate,
    ) -> Result<ResolvedNetwork> {
        if let Some(packet) = config::destruction::load(net_pubkey)? {
            self.forget_destroyed_key(&packet).await?;
            anyhow::bail!("network has been destroyed");
        }
        let pkarr_client = &self.transport.pkarr;
        let record = dht::resolve_network_packet(pkarr_client, net_pubkey)
            .await
            .context("could not look up this network")?;

        if dht::destruction::is_destroyed(&record) {
            self.forget_destroyed_key(&record).await?;
            anyhow::bail!("network has been destroyed");
        }
        let mismatch = gate_mesh_version(
            dht::mesh_version_from_record(&record),
            transport::MESH_PROTOCOL_VERSION,
            gate,
        )?;

        let (expected_hash, peer_ids) =
            dht::decode_network_record(&record).context("invalid network record")?;
        if peer_ids.is_empty() {
            anyhow::bail!("no peers found in network record");
        }
        let blob_hash = iroh_blobs::Hash::from_bytes(*expected_hash.as_bytes());

        let mut last_err = None;
        for peer_id in &peer_ids {
            match self.try_fetch_group_blob(*peer_id, blob_hash).await {
                Ok(blob) => {
                    return Ok(ResolvedNetwork {
                        blob,
                        hash: expected_hash,
                        mismatch,
                    });
                }
                Err(e) => {
                    // `{e:#}` not `{e}`: the outermost context here is a flat
                    // "failed to connect to peer", and the reason a joiner could
                    // not reach a seed is the whole content of the report.
                    let reason = format!("{e:#}");
                    tracing::warn!(peer = %peer_id.fmt_short(), error = %reason, "failed to fetch blob");
                    last_err = Some((*peer_id, reason));
                }
            }
        }
        // Carry the last seed's reason into the message. Without it `ray join`
        // says only that every peer failed, which is the one thing the person
        // running it already knows.
        match last_err {
            Some((peer, reason)) => anyhow::bail!(
                "could not fetch group blob from any peer (last was {}: {reason})",
                peer.fmt_short()
            ),
            None => anyhow::bail!("could not fetch group blob from any peer"),
        }
    }

    /// Fresh-join dial: try each coordinator in `coordinator_dial_order` (minter
    /// first) until one welcomes us. `Ok(None)` means a coordinator queued the
    /// request (`JoinPending`). Continue to the other coordinators so any of them
    /// can approve it; the caller retries with backoff until admitted.
    async fn dial_fresh_join(
        self: &Arc<Self>,
        ctx: &JoinContext<'_>,
        data: &crate::membership::GroupBlob,
    ) -> Result<Option<EstablishedMesh>> {
        let my_id = self.transport.identity.local_identity();
        let order = fresh_join_dial_order(ctx.coordinator, &data.members, my_id)?;

        let mut last_err = anyhow::anyhow!("no coordinators tried");
        let mut pending = false;
        for coordinator_id in &order {
            // Reconnect + cleanup are daemon-wide now (the connection supervisor),
            // so no per-network reconnect task; readers report to the shared sender.
            let cancel = self.shutdown_token.child_token();

            // Joins to the same peer (pairing queues one per network) share one
            // connection and run their handshakes on it side by side.
            let DialedPeer { conn, claim } = match self.connect_mesh_peer(*coordinator_id).await {
                Ok(dialed) => dialed,
                Err(e) => {
                    tracing::warn!(coordinator = %coordinator_id.fmt_short(), error = %e, "coordinator unreachable, trying next");
                    cancel.cancel();
                    last_err = anyhow::anyhow!("coordinator offline: {e}");
                    continue;
                }
            };

            match self
                .run_join_handshake(ctx, data, conn, claim, true, &cancel)
                .await
            {
                Ok(JoinResult::Joined {
                    state,
                    direct_exact_hash,
                    direct_hash_published,
                    reconverge_worker,
                }) => {
                    return Ok(Some(EstablishedMesh {
                        state,
                        direct_exact_hash,
                        direct_hash_published,
                        reconverge_worker: Some(reconverge_worker),
                        cancel,
                    }));
                }
                Ok(JoinResult::Pending) => {
                    cancel.cancel();
                    pending = true;
                }
                Err(e) => {
                    cancel.cancel();
                    if e.is::<JoinDenied>() {
                        return Err(e);
                    }
                    tracing::warn!(coordinator = %coordinator_id.fmt_short(), error = %e, "coordinator unreachable, trying next");
                    last_err = e;
                }
            }
        }

        if pending {
            return Ok(None);
        }
        anyhow::bail!(
            "no coordinator admitted the join (tried {}): {last_err:#}",
            order.len()
        )
    }

    /// Build an unconnected member state from a locally retained, previously
    /// verified group blob.  The immediate group poller reconciles it against
    /// the current signed record after registration.
    fn member_state_from_blob(
        &self,
        ctx: &JoinContext<'_>,
        data: &crate::membership::GroupBlob,
    ) -> SharedNetworkState {
        let mut state = NetworkState {
            // Cold restore and warm resume: the floor saved when it last rose,
            // so a record from before then is still refused.
            last_record_timestamp: saved_record_floor(ctx.display_name, ctx.net_pubkey),
            ..NetworkState::new(data.clone(), ctx.net_pubkey, ctx.display_name)
        };
        state.refresh_snapshot();
        Arc::new(std::sync::RwLock::new(state))
    }

    /// Reconnect/restore dial: the coordinator speaks first, so pick the single
    /// coordinator from the blob and run the legacy handshake. `Ok(None)` when
    /// queued for live approval (caller retries on backoff).
    async fn dial_reconnect(
        self: &Arc<Self>,
        ctx: &JoinContext<'_>,
        data: &crate::membership::GroupBlob,
    ) -> Result<Option<EstablishedMesh>> {
        let my_identity = self.transport.identity.local_identity();
        let coordinator_id = reconnect_coordinator(
            ctx.coordinator.map(JoinCoordinator::id),
            &data.members,
            my_identity,
        )
        .context("no coordinator found in network record")?;

        // The reconnect loop is spawned unconditionally and up front. A member
        // already holds the verified blob, so being *in* the network does not
        // depend on the coordinator answering right now: if it is offline at
        // restore we still register the network from the blob and let this loop
        // dial it back when it returns. Without this a member that reboots while
        // its coordinator is down silently drops the network from its running
        // state until a lucky restart.
        // Reconnect + cleanup are daemon-wide now (the connection supervisor).
        let cancel = self.shutdown_token.child_token();

        // Seed the route map from the verified blob so the data path can re-dial the
        // coordinator or any member that has since been idle-closed, before the first
        // reconverge poll populates it.
        self.sync_routes(ctx.display_name, &data.members);

        let mut seed_from_blob = false;
        // A version-incompatible network gets no handshake: the versioned mesh
        // ALPN refuses the dial, so attempting one only spends the restore's
        // budget on a connection that cannot exist. Register from the verified
        // blob so the network is visible (and marked) instead of vanishing, and
        // let the restore loop watch for a coordinator republish. The member
        // dials below still run, and each one failing the ALPN gate is what
        // flags the peer rows incompatible too.
        if let Some(ref m) = ctx.mismatch {
            tracing::warn!(
                network = %ctx.display_name,
                network_version = m.network,
                our_version = m.ours,
                "network runs an incompatible mesh protocol version; registering from the signed blob, no peer on it is reachable"
            );
            self.seed_absent_members(ctx.display_name, &data.members);
            return Ok(Some(EstablishedMesh::cold(
                self.member_state_from_blob(ctx, data),
                cancel,
            )));
        }

        let (state, reconverge_worker) = match self.connect_mesh_peer(coordinator_id).await {
            Ok(DialedPeer { conn, claim }) => match self
                .run_join_handshake(ctx, data, conn, claim, false, &cancel)
                .await
            {
                Ok(JoinResult::Joined {
                    state,
                    reconverge_worker,
                    ..
                }) => (state, Some(reconverge_worker)),
                Ok(JoinResult::Pending) => {
                    // Closed network: queued for live approval. Stop the just-
                    // spawned reconnect loop (nothing connected yet); caller
                    // retries on a backoff until `ray accept` lets us in.
                    cancel.cancel();
                    return Ok(None);
                }
                Err(e) => {
                    // Dialed the coordinator but the handshake failed. We still
                    // hold the verified blob, so register from it and let the
                    // reconnect loop recover rather than dropping the network.
                    tracing::warn!(coordinator = %coordinator_id.fmt_short(), error = %e, "coordinator handshake failed on restore; registering from blob, reconnect loop will retry");
                    seed_from_blob = true;
                    (self.member_state_from_blob(ctx, data), None)
                }
            },
            Err(e) => {
                // Coordinator offline at restore: register from the blob so the
                // network stays live; the reconnect loop dials it back once it
                // returns.
                tracing::warn!(coordinator = %coordinator_id.fmt_short(), error = %e, "coordinator offline on restore; registering from blob, reconnect loop will retry");
                seed_from_blob = true;
                (self.member_state_from_blob(ctx, data), None)
            }
        };

        if seed_from_blob {
            self.seed_absent_members(ctx.display_name, &data.members);
        }

        Ok(Some(EstablishedMesh {
            state,
            direct_exact_hash: None,
            direct_hash_published: None,
            reconverge_worker,
            cancel,
        }))
    }

    /// Kick a reconnect for every roster member but ourselves on a cold
    /// registration (one with no live handshake).
    ///
    /// The daemon-wide supervisor is edge-triggered on disconnects and these
    /// peers aren't in the table, so nothing else would dial them. NB: the
    /// `NetworkHandle` is inserted by `finalize_join` after this returns, so the
    /// dial's per-network target lookup must tolerate a brief absence — the
    /// supervisor re-checks `self.networks` at dial time, by when it's present.
    fn seed_absent_members(self: &Arc<Self>, network: &str, members: &MemberList) {
        let me = self.transport.identity.local_identity();
        let net = SmolStr::new(network);
        for m in members {
            if m.identity == me {
                continue;
            }
            Arc::clone(self).spawn_reconnect(m.identity, vec![net.clone()]);
        }
    }

    /// Register a saved member network from its last *published and locally
    /// verified* group blob, without making startup wait for pkarr.  The member
    /// poller that [`finalize_join`](Self::finalize_join) starts resolves the
    /// current signed record immediately, so this is a warm-resume optimisation
    /// rather than a second source of authority.
    pub(crate) async fn warm_resume_member_network(
        self: &Arc<Self>,
        saved: &config::NetworkConfig,
        net_pubkey: EndpointId,
    ) -> Result<bool> {
        let name = saved.name.as_str();
        let key_claim = self
            .claim_network_key(net_pubkey)
            .with_context(|| format!("network '{name}' is already being joined or restored"))?;
        // Another path registered it meanwhile. `finalize_join` refuses too, but
        // the route seeding before it would already touch the live network.
        self.ensure_not_live(name, net_pubkey)?;
        self.check_destruction(name, net_pubkey, None).await?;
        // A locally authored-but-unpublished pointer belongs to coordinator
        // recovery. A member warm-resume only trusts a record it previously saw
        // published by the network key.
        let Some(group_hash) = saved
            .last_group_hash
            .filter(|_| saved.last_group_hash_published)
        else {
            return Ok(false);
        };
        let blob_hash = iroh_blobs::Hash::from_bytes(*group_hash.as_bytes());
        let Ok(bytes) = self.transport.blob_store.blobs().get_bytes(blob_hash).await else {
            return Ok(false);
        };
        let Ok(data) = verify_group_blob(&bytes, &group_hash) else {
            tracing::warn!(network = %name, %group_hash, "discarding invalid cached group blob during warm resume");
            return Ok(false);
        };
        let my_identity = self.transport.identity.local_identity();
        if !data.members.is_member(&my_identity) {
            tracing::warn!(network = %name, %group_hash, "cached group blob does not contain this member; skipping warm resume");
            return Ok(false);
        }

        // The persisted name is normally present.  The roster copy is the
        // fallback for older configs, and a generated name preserves the normal
        // restore behaviour for a very old partial config.
        let my_hostname = saved
            .my_hostname
            .clone()
            .or_else(|| {
                data.members
                    .get(&my_identity)
                    .and_then(|member| member.hostname.clone())
            })
            .unwrap_or_else(|| default_join_hostname(&data.members, my_identity));
        let invite_lock = Arc::new(AsyncMutex::new(()));
        let ctx = JoinContext {
            display_name: name,
            my_hostname: &my_hostname,
            net_pubkey,
            group_hash,
            invite: None,
            auto_accept_firewall: saved.auto_accept_firewall,
            auto_accept_files: saved.auto_accept_files,
            invite_lock,
            coordinator: None,
            // Not known without the record. The restore loop reads it once the
            // network is registered and flags the handle on a mismatch.
            mismatch: None,
            key_claim: &key_claim,
        };

        let mesh = EstablishedMesh::cold(
            self.member_state_from_blob(&ctx, &data),
            self.shutdown_token.child_token(),
        );
        // Dial immediately and concurrently.  `seed_absent_members` remains
        // the retry backstop for peers that lose this first race.
        let dial = MemberDial {
            my_hostname: Some(my_hostname.clone()),
        };
        self.finalize_join(ctx, mesh, Some(dial)).await?;
        self.seed_absent_members(name, &data.members);
        tracing::info!(network = %name, %group_hash, "warm-resumed member network from cached verified roster");
        Ok(true)
    }

    /// Run the mesh handshake over an established connection (shared by both dial
    /// paths). `initial` distinguishes a fresh join (we speak first) from a
    /// reconnect/restore (we re-announce, then reconverge from the signed record).
    #[allow(clippy::too_many_arguments)]
    async fn run_join_handshake(
        self: &Arc<Self>,
        ctx: &JoinContext<'_>,
        data: &crate::membership::GroupBlob,
        conn: iroh::endpoint::Connection,
        dial_claim: Option<DialClaim>,
        initial: bool,
        cancel: &CancellationToken,
    ) -> Result<JoinResult> {
        join_mesh_shared(
            conn,
            ctx.display_name,
            Arc::clone(self),
            JoinParams {
                my_hostname: Some(ctx.my_hostname.to_string()),
                net_pubkey: ctx.net_pubkey,
                device_cert: self.current_device_cert(),
                invite_secret: ctx.invite.clone(),
                group_blob: data.clone(),
                auto_accept_firewall: ctx.auto_accept_firewall,
                auto_accept_files: ctx.auto_accept_files,
                initial,
                dial_claim,
            },
            cancel.clone(),
            Arc::clone(&ctx.invite_lock),
            self.protocol_router()
                .context("the daemon is shutting down")?,
        )
        .await
    }

    /// Refuse a join whose name is taken, or whose network is live under
    /// another name.
    fn ensure_not_live(&self, display_name: &str, net_pubkey: EndpointId) -> Result<()> {
        if self.networks.contains_key(display_name) {
            anyhow::bail!("already in network '{display_name}'");
        }
        if let Some(live) = self.live_name_of_key(net_pubkey) {
            anyhow::bail!("already in this network as '{live}'");
        }
        Ok(())
    }

    /// Undo what a join that will not register left behind: its tasks, its
    /// accept handler, and the peers and routes it added under `display_name`.
    /// A live network with the same key or name owns what is registered under
    /// it, so that is left in place.
    fn abandon_join(&self, display_name: &str, net_pubkey: EndpointId, cancel: &CancellationToken) {
        cancel.cancel();
        if !self.is_live_network_key(net_pubkey) {
            self.conn.unregister(&net_pubkey);
        }
        if !self.networks.contains_key(display_name) {
            for (_ip, conn) in self.peers.remove_by_network(display_name) {
                conn.close(VarInt::from_u32(0), b"failed join");
            }
            self.route_map.remove_network(display_name);
        }
    }

    /// Persist the network public key, seed the blob store, then install the
    /// network ([`Self::install_network`]) and apply its suggested firewall.
    /// Runs once the dial phase produced a live mesh connection, or a cold
    /// registration produced a state from the saved blob.
    async fn finalize_join(
        self: &Arc<Self>,
        ctx: JoinContext<'_>,
        mesh: EstablishedMesh,
        dial: Option<MemberDial>,
    ) -> Result<JoinedNetwork> {
        let EstablishedMesh {
            state,
            direct_exact_hash,
            direct_hash_published,
            reconverge_worker,
            cancel,
        } = mesh;
        let JoinContext {
            display_name,
            my_hostname,
            net_pubkey,
            group_hash,
            invite_lock,
            mismatch,
            key_claim,
            ..
        } = ctx;

        // Never replace a live handle, nor run a second one for the same key:
        // its tasks would keep running on a second state for the same network.
        // Checked before the config write too, so a losing registration does
        // not rewrite the live one's record pointer.
        if let Err(e) = self.ensure_not_live(display_name, net_pubkey) {
            self.abandon_join(display_name, net_pubkey, &cancel);
            return Err(e);
        }

        // Serialize the authority transition with every snapshot mutation. This
        // binds the durable key and provenance to one exact live generation.
        let snapshot_commit = Arc::clone(&state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        let (held_key, converged_hash, floor) = {
            let state = state.read().unwrap();
            (
                state.network_secret_key.clone(),
                state.converged_hash,
                state.last_record_timestamp,
            )
        };

        // Set the network public key on the state. It is not part of GroupBlob,
        // so refreshing here would only overwrite the exact signed convergence
        // hash adopted by a direct-network co-coordinator.
        state.write().unwrap().network_public_key = net_pubkey;
        let snapshot = state
            .read()
            .unwrap()
            .snapshot
            .as_ref()
            .map(|s| s.msgpack_bytes.clone());
        if let Some(bytes) = snapshot
            && let Err(e) = self.transport.blob_store.blobs().add_slice(&bytes).await
        {
            tracing::warn!(error = %e, "failed to store local group snapshot");
        }

        // Persist either the plain member's signed record pointer or the direct
        // co-coordinator's key plus exact admitted hash in one transaction. The
        // key is not exposed through a coordinator handler until this succeeds.
        let persist_result = config::update_network(display_name, |net| {
            raise_saved_record_floor(net, floor);
            apply_finalized_join_config(
                net,
                net_pubkey,
                group_hash,
                held_key.as_ref(),
                converged_hash,
                direct_exact_hash,
                direct_hash_published,
            )
        })
        .and_then(|updated| updated.context("network config was deleted while joining"));
        let finalized_config = match persist_result {
            Ok(config) => config,
            Err(e) => {
                drop(commit_guard);
                self.abandon_join(display_name, net_pubkey, &cancel);
                return Err(e);
            }
        };
        drop(commit_guard);

        let initially_published = converged_hash.filter(|&hash| {
            finalized_config.last_group_hash == Some(hash)
                && finalized_config.last_group_hash_published
        });
        let installed = self
            .install_network(NetworkInstall {
                name: display_name,
                network_key: net_pubkey,
                state: Arc::clone(&state),
                cancel: cancel.clone(),
                invite_lock,
                incompatible: mismatch,
                // Exposes coordinator authority only now that the key and its
                // exact complete hash are saved.
                authority: held_key.map(|key| RecordAuthority {
                    key,
                    initially_published,
                }),
                reconverge_worker,
                my_hostname: Some(my_hostname),
                dial,
                key_claim,
            })
            .await;
        if !installed {
            self.abandon_join(display_name, net_pubkey, &cancel);
            self.ensure_not_live(display_name, net_pubkey)?;
            anyhow::bail!("already in network '{display_name}'");
        }
        apply_suggested_firewall(
            &self.firewall,
            self.transport.identity.local_identity(),
            display_name,
            &state,
        );

        tracing::info!(network = %display_name, key = %net_pubkey.fmt_short(), "joined network");

        Ok(JoinedNetwork {
            name: display_name.to_string(),
            my_ipv6: derive_ipv6(&self.transport.identity.local_identity()),
        })
    }

    /// Fetch the complete GroupBlob used to restore a coordinated network. A
    /// pending locally-authored hash wins over an older reachable record; once
    /// its publication is confirmed, the live signed record wins again. If no
    /// record is reachable, the last complete hash persisted alongside the
    /// network config lets a sole coordinator read the same content-addressed
    /// bytes back and republish it. Persisted member identities are only fetch
    /// hints for that exact hash; their lossy config roster is never applied.
    /// A record older than `floor` counts as unreachable.
    pub(crate) async fn restore_roster_from_blob(
        &self,
        net_pubkey: EndpointId,
        cached_hash: Option<blake3::Hash>,
        cached_is_published: bool,
        floor: Option<u64>,
        persisted_peers: &[EndpointId],
    ) -> Result<RestoredGroupBlob> {
        let resolved = match dht::resolve_network_packet(&self.transport.pkarr, net_pubkey).await {
            Ok(packet) => {
                if dht::destruction::is_destroyed(&packet) {
                    self.forget_destroyed_key(&packet).await?;
                    anyhow::bail!("network has been destroyed");
                }
                let record = SignedGroupRecord::from_packet(&packet)
                    .context("decode signed pkarr record for roster restore")?;
                if restorable_record(record.timestamp, floor, cached_hash) {
                    Some((record.hash, record.seeds))
                } else {
                    tracing::warn!(
                        network = %net_pubkey.fmt_short(),
                        "discovery served a record older than the last one applied; ignoring it"
                    );
                    None
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "network record unavailable during roster restore");
                None
            }
        };
        let target =
            select_restore_target(resolved, cached_hash, cached_is_published, persisted_peers)
                .context("signed network record was unavailable")?;
        let target_was_published = target.source != RestoreHashSource::LocalPending;
        match target.source {
            RestoreHashSource::Cached => {
                tracing::warn!(
                    network = %net_pubkey.fmt_short(),
                    error = "signed network record was unavailable",
                    hash = %target.hash,
                    "network record unavailable; restoring its last complete local snapshot"
                );
            }
            RestoreHashSource::LocalPending => {
                tracing::warn!(
                    network = %net_pubkey.fmt_short(),
                    hash = %target.hash,
                    "restoring a durably authored local snapshot whose publication was not confirmed"
                );
            }
            RestoreHashSource::Published => {}
        }

        let expected_hash = target.hash;
        let blob_hash = iroh_blobs::Hash::from_bytes(*expected_hash.as_bytes());

        // Local blob store first: snapshots are permanently retained when they
        // are authored or fetched, so the normal restart has no network trip.
        if let Some(blob) = self.stored_group_blob(expected_hash).await? {
            return Ok(RestoredGroupBlob {
                blob,
                hash: expected_hash,
                published: target_was_published,
            });
        }

        // A current record's seeds and the saved roster are only transport hints:
        // every peer must provide bytes matching the selected hash.
        for peer_id in &target.peers {
            if *peer_id == self.transport.endpoint.id() {
                continue;
            }
            if fetch_blob_from(
                &self.transport.endpoint,
                &self.transport.blob_store,
                *peer_id,
                blob_hash,
            )
            .await
            .is_err()
            {
                continue;
            }
            if let Some(blob) = self.stored_group_blob(expected_hash).await? {
                return Ok(RestoredGroupBlob {
                    blob,
                    hash: expected_hash,
                    published: target_was_published,
                });
            }
        }
        anyhow::bail!("group blob {expected_hash} not found locally or at any known peer");
    }

    /// The local blob `hash` names, verified and kept from garbage collection.
    /// `None` when the store has no valid copy.
    async fn stored_group_blob(&self, hash: blake3::Hash) -> Result<Option<GroupBlob>> {
        let blob_store = &self.transport.blob_store;
        let blob_hash = iroh_blobs::Hash::from_bytes(*hash.as_bytes());
        let Ok(bytes) = blob_store.blobs().get_bytes(blob_hash).await else {
            return Ok(None);
        };
        let Ok(blob) = verify_group_blob(&bytes, &hash) else {
            return Ok(None);
        };
        retain_group_blob(blob_store, &bytes).await?;
        Ok(Some(blob))
    }

    pub(crate) async fn try_fetch_group_blob(
        &self,
        peer_id: EndpointId,
        blob_hash: iroh_blobs::Hash,
    ) -> Result<crate::membership::GroupBlob> {
        fetch_blob_from(
            &self.transport.endpoint,
            &self.transport.blob_store,
            peer_id,
            blob_hash,
        )
        .await?;
        let bytes = self
            .transport
            .blob_store
            .blobs()
            .get_bytes(blob_hash)
            .await
            .map_err(|e| anyhow::anyhow!("blob read failed: {e}"))?;
        let blob = crate::membership::decode_group_blob(&bytes)?;
        retain_group_blob(&self.transport.blob_store, &bytes).await?;
        Ok(blob)
    }

    /// Dial every known member of a network: open a QUIC connection on the
    /// network ALPN, send `MeshHello`, register the peer in the PeerTable, and
    /// spawn a peer reader for each. Shared by the join path and coordinator
    /// restore so a restarting coordinator/co-coordinator proactively
    /// reconnects to **all** known members (full mesh), not just the peers
    /// that happen to dial in. Failures per-peer are logged at debug and
    /// skipped (the reconnect loop + group poller are the backstop).
    pub(crate) async fn dial_all_members(
        self: &Arc<Self>,
        members: &MemberList,
        net_pubkey: EndpointId,
        network_name: &str,
        my_identity: EndpointId,
        my_hostname: Option<String>,
    ) {
        // Announce the current name (a pending rename or the confirmed one),
        // read fresh from config, rather than a value captured before a rename.
        let my_hostname = outgoing_hostname(network_name).or(my_hostname);
        let network_name = network_name.to_string();
        let members: Vec<Member> = members
            .iter()
            .filter(|m| m.identity != my_identity)
            .cloned()
            .collect();
        let this = Arc::clone(self);
        futures::stream::iter(members)
            .for_each_concurrent(Some(WARM_DIAL_CONCURRENCY), move |member| {
                let this = Arc::clone(&this);
                let network_name = network_name.clone();
                let my_hostname = my_hostname.clone();
                async move {
                    this.dial_known_member(
                        member,
                        net_pubkey,
                        &network_name,
                        my_identity,
                        my_hostname,
                    )
                    .await;
                }
            })
            .await;
    }

    /// One bounded member dial within [`Self::dial_all_members`].  Split out so
    /// the fan-out scheduling above cannot accidentally make a stale peer block
    /// every peer behind it.
    async fn dial_known_member(
        self: &Arc<Self>,
        member: Member,
        net_pubkey: EndpointId,
        network_name: &str,
        my_identity: EndpointId,
        my_hostname: Option<String>,
    ) {
        let m = member;
        // Bounded inside the dialer, so a dead peer with a stale discovery
        // record can't stall restore for iroh's full internal handshake
        // timeout; the connection supervisor retries anything still
        // unreachable. A dial another network already has in flight to this
        // peer is shared rather than repeated.
        let dialed = self.connect_mesh_peer(m.identity).await;
        match dialed {
            Ok(DialedPeer {
                conn: peer_conn,
                claim,
            }) => {
                if let Err(error) = send_mesh_hello(
                    &peer_conn,
                    net_pubkey,
                    network_name,
                    &ControlMsg::MeshHello {
                        identity: my_identity,
                        hostname: my_hostname.clone(),
                        device_cert: self.current_device_cert(),
                    },
                )
                .await
                {
                    self.reachability.note_fail(m.identity);
                    tracing::debug!(
                        network = %network_name,
                        peer = %m.identity.fmt_short(),
                        error = %error,
                        "member hello did not complete; connection supervisor will retry"
                    );
                    return;
                }
                crate::spawn_path_logger(peer_conn.clone(), m.identity.fmt_short().to_string());
                // Register the route, then drive the new connection's control
                // demux (which owns the data reader) and announce our handles.
                let Some(router) = self.protocol_router() else {
                    return;
                };
                // `members` is a copy: a kick during the dial only shows in the
                // live roster.
                if !self.roster_lists(network_name, m.identity) {
                    return;
                }
                register_dialed_peer(self, &router, peer_conn, m.identity, network_name).await;
                // Registered: later callers find the connection in the peer table.
                drop(claim);
                // Eager-connect reachability: a successful dial marks the peer
                // reachable so `ray status` shows it active/idle, not offline.
                self.reachability.note_ok(m.identity);
                tracing::info!(
                    network = %network_name,
                    peer = %m.identity.fmt_short(),
                    "dialed known member on restore/join (full mesh)"
                );
            }
            Err(e) => {
                // Distinguish an incompatible-version peer (ALPN gate) from a
                // merely-unreachable one, so `ray status` can flag it instead
                // of showing plain offline. A success later clears this in
                // `PeerTable::add`.
                if transport::is_alpn_mismatch(&format!("{e:#}")) {
                    self.peers.mark_incompatible(m.identity);
                } else {
                    self.peers.clear_incompatible(&m.identity);
                }
                // Record the failed reach so status shows the peer offline from
                // startup, not optimistically idle.
                self.reachability.note_fail(m.identity);
                tracing::debug!(
                    network = %network_name,
                    peer = %m.identity.fmt_short(),
                    error = %e,
                    "could not dial member yet; connection supervisor will retry"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::test_id as id;

    /// A restore of a network we already belong to must not be undone by the
    /// version gate. The roster blob is not ALPN-gated, so the network still
    /// registers from it; the mismatch is recorded and shown. Without this the
    /// network vanished from `ray status` entirely, which reads as "gone", not
    /// as "you and it are on different protocol versions".
    #[test]
    fn a_restore_records_a_version_mismatch_instead_of_failing() {
        let mismatch = gate_mesh_version(Some(2), 4, VersionGate::Record)
            .expect("a restore never fails on the version")
            .expect("a differing version is a mismatch");
        assert_eq!(
            mismatch,
            MeshVersionMismatch {
                network: 2,
                ours: 4
            }
        );
    }

    /// A fresh join has to be admitted by a coordinator over a mesh connection
    /// the versioned ALPN refuses, so there is nothing to register and the
    /// precise message is the whole answer.
    #[test]
    fn a_fresh_join_still_fails_on_a_version_mismatch() {
        let err = gate_mesh_version(Some(2), 4, VersionGate::Refuse)
            .expect_err("a fresh join cannot proceed on a mismatch");
        let msg = format!("{err:#}");
        assert!(msg.contains("this network runs v2"), "{msg}");
        assert!(msg.contains("this build speaks v4"), "{msg}");
        assert!(msg.contains("ray update"), "{msg}");
    }

    #[test]
    fn a_matching_version_is_not_a_mismatch_on_either_path() {
        assert!(
            gate_mesh_version(Some(4), 4, VersionGate::Record)
                .unwrap()
                .is_none()
        );
        assert!(
            gate_mesh_version(Some(4), 4, VersionGate::Refuse)
                .unwrap()
                .is_none()
        );
    }

    /// Records published before the version field carry no version at all.
    /// Treating that as a mismatch would flag every older network incompatible
    /// on a guess; the ALPN gate is what decides for those.
    #[test]
    fn an_absent_version_is_not_a_mismatch() {
        assert!(mesh_version_is_speakable(None, 4));
        assert!(
            gate_mesh_version(None, 4, VersionGate::Refuse)
                .unwrap()
                .is_none()
        );
        assert!(
            gate_mesh_version(None, 4, VersionGate::Record)
                .unwrap()
                .is_none()
        );
    }

    /// The check the restore loop runs on every retry over a network it
    /// registered as incompatible: a coordinator republish at our version is
    /// what lets the blob-only registration be rebuilt as a normal one.
    #[test]
    fn a_republished_matching_version_is_speakable_again() {
        assert!(!mesh_version_is_speakable(Some(2), 4));
        assert!(mesh_version_is_speakable(Some(4), 4));
    }

    #[test]
    fn v5_and_v6_records_are_speakable_by_v7() {
        for older in [5, 6] {
            assert!(mesh_version_is_speakable(Some(older), 7));
            assert!(
                gate_mesh_version(Some(older), 7, VersionGate::Refuse)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(!mesh_version_is_speakable(Some(4), 7));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn pending_join_reuses_a_shared_connection_and_reaches_both_coordinators() {
        join_two_coordinators(false).await;
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn denied_join_stops_even_if_another_coordinator_queued_it() {
        join_two_coordinators(true).await;
    }

    #[allow(clippy::await_holding_lock)]
    async fn join_two_coordinators(deny: bool) {
        use iroh::RelayMode;
        use iroh::endpoint::presets;

        use tokio::time::timeout;

        let _env = config::TestConfigDir::new();
        let daemon = build_headless(false).await.unwrap();
        let alpn = transport::mesh_alpn();
        let mut members = Vec::new();
        let mut servers = Vec::new();
        let mut endpoints = Vec::new();
        for _ in 0..2 {
            endpoints.push(
                Endpoint::builder(presets::N0)
                    .alpns(vec![alpn.clone()])
                    .relay_mode(RelayMode::Disabled)
                    .bind()
                    .await
                    .unwrap(),
            );
        }
        // The join dials coordinators in roster order, which is identity order.
        // Coordinator 0 (already connected, queues the join) must come first so
        // it sees a request before coordinator 1's denial ends the join.
        endpoints.sort_by_key(|endpoint| endpoint.id());
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            daemon
                .transport
                .warm_lookup
                .add_endpoint_info(endpoint.addr());
            let endpoint_id = endpoint.id();
            members.push(Member {
                is_coordinator: true,
                ..Member::for_test(endpoint_id)
            });
            servers.push(tokio::spawn(async move {
                let connection = timeout(Duration::from_secs(15), async {
                    endpoint.accept().await.unwrap().await.unwrap()
                })
                .await
                .unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                assert!(matches!(
                    control::recv_msg(&mut recv).await.unwrap(),
                    ControlMsg::JoinRequest { .. }
                ));
                let reply = if deny && index == 1 {
                    ControlMsg::JoinDenied {
                        reason: "operator denied the join request".into(),
                    }
                } else {
                    ControlMsg::JoinPending
                };
                control::send_msg(&mut send, Some(id(90)), &reply)
                    .await
                    .unwrap();
                let _ = timeout(Duration::from_secs(5), connection.closed()).await;
                endpoint.close().await;
            }));
            if index == 0 {
                let conn = transport::connect_to_peer_with_alpn(
                    &daemon.transport.endpoint,
                    endpoint_id,
                    &alpn,
                )
                .await
                .unwrap();
                daemon
                    .registry
                    .peers
                    .add(derive_ipv6(&endpoint_id), conn, endpoint_id, "existing");
            }
        }
        let data = crate::membership::GroupBlob {
            members: members.into(),
            approved: Default::default(),
            name: Some("box".into()),
            ..Default::default()
        };
        let key_claim = daemon.registry.claim_network_key(id(90)).unwrap();
        let context = JoinContext {
            display_name: "box",
            my_hostname: "studio",
            net_pubkey: id(90),
            group_hash: blake3::hash(b"test roster"),
            invite: None,
            auto_accept_firewall: false,
            auto_accept_files: false,
            invite_lock: Arc::new(AsyncMutex::new(())),
            coordinator: None,
            mismatch: None,
            key_claim: &key_claim,
        };
        let network_key = id(90).to_string();
        config::add_pending_join(config::PendingJoinEntry {
            network_key: network_key.clone(),
            name: Some("box".into()),
            transport: None,
        })
        .unwrap();
        let outcome = timeout(
            Duration::from_secs(15),
            daemon.registry.dial_fresh_join(&context, &data),
        )
        .await
        .unwrap();
        if deny {
            let error = match outcome {
                Err(error) => error,
                Ok(_) => panic!("an explicit denial must terminate the join"),
            };
            assert_eq!(
                error.to_string(),
                "coordinator denied joining to box: operator denied the join request"
            );
            assert!(daemon.registry.record_join_denial(&network_key, &error));
            assert!(config::load().unwrap().pending_joins.is_empty());
            let NodeStatus {
                inactive_networks,
                pending_networks,
                ..
            } = daemon.status();
            assert!(pending_networks.is_empty());
            assert!(inactive_networks.iter().any(|network| network.name == "box"
                && network.reason.as_deref() == Some(error.to_string().as_str())));
        } else {
            assert!(outcome.unwrap().is_none());
            let error = anyhow::anyhow!("coordinator offline");
            assert!(!daemon.registry.record_join_denial(&network_key, &error));
            assert_eq!(config::load().unwrap().pending_joins.len(), 1);
        }
        for server in servers {
            server.await.unwrap();
        }
        daemon.shutdown_and_close().await;
    }

    #[test]
    fn reconnect_never_selects_the_locally_listed_coordinator() {
        let me = id(1);
        let other = id(2);
        let member = |identity| crate::membership::Member {
            identity,
            is_coordinator: true,
            hostname: None,
            user_identity: None,
            device_cert: None,
            last_seen: None,
            exit_node: false,
            exit_families: ExitFamilies::Unknown,
        };
        let roster = MemberList::from(vec![member(me), member(other)]);

        assert_eq!(reconnect_coordinator(None, &roster, me), Some(other));
        assert_eq!(reconnect_coordinator(Some(me), &roster, me), Some(other));
    }

    #[test]
    fn join_caches_the_signed_record_hash_not_a_local_projection() {
        let net_pubkey = id(1);
        let signed_hash = blake3::hash(b"signed complete roster");
        let local_partial_hash = blake3::hash(b"local partial roster");
        let mut net = config::empty_network_config("joined");
        net.last_group_hash = Some(local_partial_hash);

        apply_join_record_pointer(&mut net, net_pubkey, signed_hash);

        assert_eq!(net.network_public_key, Some(net_pubkey));
        assert_eq!(net.last_group_hash, Some(signed_hash));
        assert!(net.last_group_hash_published);
        assert_ne!(net.last_group_hash, Some(local_partial_hash));
    }

    #[test]
    fn ordinary_join_persists_its_exact_admission_without_coordinator_authority() {
        let network_key = id(1);
        let before_admission = blake3::hash(b"discovery roster");
        let admitted = blake3::hash(b"signed admitted roster");
        let mut net = config::empty_network_config("joined");
        apply_finalized_join_config(
            &mut net,
            network_key,
            before_admission,
            None,
            Some(admitted),
            Some(admitted),
            Some(true),
        )
        .unwrap();
        assert_eq!(net.last_group_hash, Some(admitted));
        assert_eq!(net.network_public_key, Some(network_key));
        assert!(net.network_secret_key.is_none());
        assert!(net.last_group_hash_published);
    }

    #[test]
    fn direct_join_commits_the_key_with_the_exact_admitted_generation() {
        let key = SecretKey::generate();
        let net_pubkey = key.public();
        let pre_admission = blake3::hash(b"record used to find the coordinator");
        let admitted = blake3::hash(b"record containing the admitted co-coordinator");
        let mut net = config::empty_network_config("direct");

        apply_finalized_join_config(
            &mut net,
            net_pubkey,
            pre_admission,
            Some(&key),
            Some(admitted),
            Some(admitted),
            Some(true),
        )
        .unwrap();

        assert_eq!(
            net.network_secret_key.as_ref().map(SecretKey::to_bytes),
            Some(key.to_bytes())
        );
        assert_eq!(net.network_public_key, Some(net_pubkey));
        assert_eq!(net.last_group_hash, Some(admitted));
        assert_ne!(net.last_group_hash, Some(pre_admission));
        assert!(
            net.last_group_hash_published,
            "the original coordinator confirmed publication before Welcome"
        );
    }

    #[test]
    fn unconfirmed_direct_admission_remains_pending_until_a_key_holder_publishes_it() {
        let key = SecretKey::generate();
        let admitted = blake3::hash(b"durable but not confirmed published");
        let mut net = config::empty_network_config("direct");

        apply_finalized_join_config(
            &mut net,
            key.public(),
            blake3::hash(b"pre-admission"),
            Some(&key),
            Some(admitted),
            Some(admitted),
            Some(false),
        )
        .unwrap();

        assert_eq!(net.last_group_hash, Some(admitted));
        assert!(!net.last_group_hash_published);
    }

    #[test]
    fn direct_join_preserves_provenance_for_a_newer_durable_generation() {
        let key = SecretKey::generate();
        let admitted = blake3::hash(b"admission record");
        let newer = blake3::hash(b"newer signed record applied during finalization");
        let mut net = config::empty_network_config("direct");
        net.last_group_hash = Some(newer);
        net.last_group_hash_published = true;

        apply_finalized_join_config(
            &mut net,
            key.public(),
            blake3::hash(b"pre-admission"),
            Some(&key),
            Some(newer),
            Some(admitted),
            Some(false),
        )
        .unwrap();

        assert_eq!(net.last_group_hash, Some(newer));
        assert!(net.last_group_hash_published);
        assert_eq!(
            net.network_secret_key.as_ref().map(SecretKey::to_bytes),
            Some(key.to_bytes())
        );
    }

    #[test]
    fn direct_join_rejects_an_unpersisted_generation_advance() {
        let key = SecretKey::generate();
        let admitted = blake3::hash(b"admission record");
        let newer = blake3::hash(b"unpersisted newer record");
        let mut net = config::empty_network_config("direct");

        let err = apply_finalized_join_config(
            &mut net,
            key.public(),
            blake3::hash(b"pre-admission"),
            Some(&key),
            Some(newer),
            Some(admitted),
            Some(false),
        )
        .expect_err("a different live generation needs its own durable provenance");

        assert!(format!("{err:#}").contains("advanced beyond its exact admission record"));
        assert!(net.network_secret_key.is_none());
        assert!(net.last_group_hash.is_none());
    }

    #[test]
    fn direct_join_refuses_to_persist_authority_without_an_exact_generation() {
        let key = SecretKey::generate();
        let mut net = config::empty_network_config("direct");

        let err = apply_finalized_join_config(
            &mut net,
            key.public(),
            blake3::hash(b"pre-admission"),
            Some(&key),
            None,
            None,
            Some(false),
        )
        .expect_err("authority without a complete recovery generation must fail");

        assert!(format!("{err:#}").contains("no exact admitted group snapshot hash"));
        assert!(net.network_secret_key.is_none());
        assert!(net.last_group_hash.is_none());
    }

    #[test]
    fn a_published_restore_hash_wins_over_the_cached_hash() {
        let published = blake3::hash(b"published");
        let cached = blake3::hash(b"cached");
        let record_seed = id(1);
        let saved_member = id(2);

        let target = select_restore_target(
            Some((published, vec![record_seed])),
            Some(cached),
            true,
            &[saved_member],
        )
        .expect("published record is a restore target");

        assert_eq!(target.hash, published);
        assert_eq!(target.source, RestoreHashSource::Published);
        let mut expected = vec![record_seed, saved_member];
        expected.sort_by_key(|id| *id.as_bytes());
        assert_eq!(target.peers, expected);
    }

    #[test]
    fn an_unconfirmed_local_generation_wins_over_the_older_record() {
        let published = blake3::hash(b"published");
        let pending = blake3::hash(b"pending local generation");
        let record_seed = id(1);

        let target = select_restore_target(
            Some((published, vec![record_seed])),
            Some(pending),
            false,
            &[],
        )
        .expect("pending durable snapshot is a restore target");

        assert_eq!(target.hash, pending);
        assert_eq!(target.source, RestoreHashSource::LocalPending);
        assert_eq!(target.peers, vec![record_seed]);
    }

    #[test]
    fn an_unreachable_record_uses_the_last_complete_snapshot_hash() {
        let cached = blake3::hash(b"cached");
        let saved_member = id(2);

        let target = select_restore_target(None, Some(cached), true, &[saved_member])
            .expect("cached complete snapshot is a restore target");

        assert_eq!(target.hash, cached);
        assert_eq!(target.source, RestoreHashSource::Cached);
        assert_eq!(target.peers, vec![saved_member]);
    }

    #[test]
    fn a_restore_ignores_a_record_older_than_its_floor() {
        let cached = Some(blake3::hash(b"cached"));
        assert!(!restorable_record(9, Some(10), cached));
        assert!(restorable_record(10, Some(10), cached));
        assert!(restorable_record(9, None, cached));
        assert!(restorable_record(9, Some(10), None));
    }

    #[test]
    fn restore_has_no_target_without_a_record_or_cached_snapshot() {
        assert!(select_restore_target(None, None, true, &[id(2)]).is_none());
    }

    #[test]
    fn restore_fetch_hints_are_deduplicated() {
        let hash = blake3::hash(b"published");
        let peer = id(1);
        let target = select_restore_target(Some((hash, vec![peer])), None, true, &[peer]).unwrap();
        assert_eq!(target.peers, vec![peer]);
    }

    /// A saved network that is not active, as one whose restore has not landed.
    fn save_inactive_network(name: &str, key: &SecretKey) {
        config::save_network(&config::NetworkConfig {
            network_secret_key: Some(key.clone()),
            network_public_key: Some(key.public()),
            ..config::empty_network_config(name)
        })
        .unwrap();
    }

    fn saved_key(name: &str) -> Option<EndpointId> {
        config::load_network(name)
            .unwrap()
            .and_then(|net| net.network_public_key)
    }

    /// A network's local name is its config's file name, so a create or join
    /// under the name of a saved network that is not active would overwrite that
    /// network's config, its secret key included. Both are refused instead.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_saved_network_keeps_its_name_while_inactive() {
        let _config = config::TestConfigDir::new();
        let daemon = build_headless(false).await.unwrap();
        let saved = SecretKey::generate();
        save_inactive_network("home", &saved);

        let created = daemon
            .registry
            .create_network_inner(
                GroupMode::Restricted,
                Some("home".into()),
                None,
                false,
                None,
            )
            .await
            .expect_err("a saved inactive network's name is refused");
        assert!(created.to_string().contains("saved network"), "{created:#}");
        let other = SecretKey::generate().public();
        let joined = daemon
            .registry
            .join_network_inner(
                &other.to_string(),
                Some("home"),
                None,
                None,
                None,
                false,
                false,
                true,
            )
            .await;
        let error = joined
            .err()
            .expect("a join under another network's name is refused");
        assert!(
            format!("{error:#}").contains("another network"),
            "{error:#}"
        );
        assert_eq!(saved_key("home"), Some(saved.public()));
        daemon.shutdown_and_close().await;
    }

    /// A name this node picks itself takes the next free suffix instead. The
    /// network that holds a name keeps it, so a rejoin lands on its own config.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_picked_name_skips_names_other_networks_hold() {
        let _config = config::TestConfigDir::new();
        let daemon = build_headless(false).await.unwrap();
        let (first, second) = (SecretKey::generate(), SecretKey::generate());
        save_inactive_network("gaming", &first);
        save_inactive_network("gaming-1", &second);
        config::save_network(&config::empty_network_config("lan")).unwrap();
        let registry = &daemon.registry;

        let fresh = SecretKey::generate().public();
        assert_eq!(
            registry
                .unclaimed_network_name("gaming", Some(fresh))
                .unwrap(),
            "gaming-2"
        );
        assert_eq!(
            registry.unclaimed_network_name("gaming", None).unwrap(),
            "gaming-2"
        );
        assert_eq!(
            registry
                .unclaimed_network_name("gaming", Some(first.public()))
                .unwrap(),
            "gaming"
        );
        assert_eq!(
            registry
                .unclaimed_network_name("gaming", Some(second.public()))
                .unwrap(),
            "gaming-1"
        );
        // A saved config that records no key is no network's own.
        assert_eq!(registry.name_owner("lan").unwrap(), NameOwner::Unknown);
        assert_eq!(
            registry.unclaimed_network_name("lan", Some(fresh)).unwrap(),
            "lan-1"
        );
        assert_eq!(registry.name_owner("office").unwrap(), NameOwner::Free);
        // A name at the length limit leaves no room for a suffix: the candidate
        // is cut short to stay a valid name rather than failing the lookup.
        let longest = "a".repeat(63);
        save_inactive_network(&longest, &SecretKey::generate());
        assert_eq!(
            registry
                .unclaimed_network_name(&longest, Some(fresh))
                .unwrap(),
            format!("{}-1", "a".repeat(61))
        );
        daemon.shutdown_and_close().await;
    }

    /// A discovery relay that holds every request until `open` is set, then
    /// answers a publish with 200 and a resolve with 404.
    async fn gated_relay(open: tokio::sync::watch::Receiver<bool>) -> url::Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut open = open.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&chunk[..n]),
                        }
                    }
                    if open.wait_for(|open| *open).await.is_err() {
                        return;
                    }
                    let status = if request.starts_with(b"PUT") {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        url
    }

    /// A create saves the network's config before its first record publish
    /// returns, and registers the handle only after. A restore sweep landing in
    /// that gap used to see a saved network that was not live and restore it,
    /// leaving two coordinator states whose publishers fought over the record:
    /// a joiner admitted by one was then removed by the other's older roster.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_restore_sweep_skips_a_network_still_being_created() {
        let _config = config::TestConfigDir::new();
        let (open_tx, open_rx) = tokio::sync::watch::channel(false);
        let relay = gated_relay(open_rx).await;
        config::update_settings(|cfg| {
            cfg.mdns_enabled = false;
            cfg.discovery_dns = config::ServerOverride {
                servers: vec![relay.to_string()],
                replace: true,
            };
            Ok(())
        })
        .unwrap();
        let daemon = build_headless(false).await.unwrap();
        let registry = Arc::clone(&daemon.registry);

        let create = tokio::spawn({
            let registry = Arc::clone(&registry);
            async move {
                registry
                    .create_network_inner(
                        GroupMode::Restricted,
                        Some("lab".into()),
                        None,
                        false,
                        None,
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while config::load_network("lab").unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the create saves its config before publishing");
        assert!(
            !registry.networks.contains_key("lab"),
            "publish is held open"
        );

        let saved = config::load().unwrap();
        let missing = missing_networks(
            &saved.networks,
            |name| registry.networks.contains_key(name),
            |name| registry.restoring.contains(name),
        );
        assert!(
            missing.iter().all(|m| m.name != "lab"),
            "a sweep would restore a network that is still being created"
        );
        assert!(registry.claim_registration("lab").is_none());

        open_tx.send(true).unwrap();
        let created = create.await.unwrap().unwrap();
        assert_eq!(created.name, "lab");
        assert!(registry.networks.contains_key("lab"));
        assert!(!registry.restoring.contains("lab"), "the claim is released");
        daemon.shutdown_and_close().await;
    }

    /// `ray rename` refuses an invalid name, a name another saved network holds,
    /// the network's own name and a network it does not know, and moves nothing.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn rename_refuses_names_it_cannot_take() {
        let _config = config::TestConfigDir::new();
        let daemon = build_headless(false).await.unwrap();
        let (home, lab) = (SecretKey::generate(), SecretKey::generate());
        save_inactive_network("home", &home);
        save_inactive_network("lab", &lab);

        for (from, to, refusal) in [
            ("home", "lab", "belongs to another network"),
            ("home", "Lab", "invalid network name"),
            ("home", "home", "already has that name"),
            ("office", "work", "not found"),
        ] {
            let reply = daemon.registry.rename_network(from, to).await;
            assert!(
                matches!(&reply, IpcMessage::Error { message } if message.contains(refusal)),
                "{from} -> {to}: {reply:?}"
            );
        }
        assert_eq!(saved_key("home"), Some(home.public()));
        assert_eq!(saved_key("lab"), Some(lab.public()));
        assert!(config::load_network("work").unwrap().is_none());
        daemon.shutdown_and_close().await;
    }

    /// `ray create --tor` reached the daemon and was dropped there, so the
    /// network never asked for Tor and the endpoint never enabled it. It is now
    /// saved on the network, or refused when this build has no Tor support.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn create_saves_the_requested_transport() {
        let _config = config::TestConfigDir::new();
        let daemon = build_headless(false).await.unwrap();
        let create = IpcMessage::Create {
            mode: GroupMode::Restricted,
            name: Some("onion".into()),
            hostname: Some("test-node".into()),
            transport: Some(config::TransportMode::Tor),
        };
        let resp = daemon.handle_authorized_request(create, None, vec![]).await;
        let saved = config::load_network("onion").unwrap();
        if cfg!(feature = "tor") {
            assert!(matches!(resp, IpcMessage::Created { .. }), "{resp:?}");
            assert_eq!(
                saved.and_then(|net| net.transport),
                Some(config::TransportMode::Tor)
            );
        } else {
            assert!(
                matches!(&resp, IpcMessage::Error { message } if message.contains("--features tor")),
                "{resp:?}"
            );
            assert!(saved.is_none());
        }
        daemon.shutdown_and_close().await;
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_saved_transport_lands_on_the_created_network() {
        let _config = config::TestConfigDir::new();
        config::save_network(&config::empty_network_config("onion")).unwrap();
        save_network_transport("onion", Some(&config::TransportMode::Tor)).unwrap();
        assert_eq!(
            config::load_network("onion").unwrap().unwrap().transport,
            Some(config::TransportMode::Tor)
        );
    }

    mod lifecycle {
        //! How a network comes to be live and who owns what runs for it: pending-join
        //! retries, the restore sweep racing a fresh join, warm resume, promotion.

        use super::super::*;

        fn empty_state(net_pubkey: EndpointId, name: &str) -> SharedNetworkState {
            let mut state = NetworkState::new(
                GroupBlob {
                    name: Some(name.to_string()),
                    ..Default::default()
                },
                net_pubkey,
                name,
            );
            state.refresh_snapshot();
            Arc::new(std::sync::RwLock::new(state))
        }

        /// Install a live member handle for `name`, as a finished join leaves one.
        fn hold_live(
            registry: &NetworkRegistry,
            name: &str,
            net_pubkey: EndpointId,
        ) -> CancellationToken {
            let cancel = CancellationToken::new();
            registry.networks.insert(
                name.to_string(),
                NetworkHandle {
                    name: name.to_string(),
                    network_key: net_pubkey,
                    role: NetworkRole::Member,
                    state: empty_state(net_pubkey, name),
                    dht_notify: None,
                    cancel: cancel.clone(),
                    tasks: vec![],
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            cancel
        }

        /// A pending join for a network that is already live, under a local name that
        /// is not its key, is stale. Startup used to look the key up in the
        /// name-keyed map, miss, and queue a join that could only fail.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn startup_drops_a_pending_join_for_a_live_network() {
            let _config = config::TestConfigDir::new();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();
            config::add_pending_join(config::PendingJoinEntry {
                network_key: key.to_string(),
                name: Some("home".into()),
                transport: None,
            })
            .unwrap();
            hold_live(&daemon.registry, "home", key);

            daemon.registry.connect_all_networks().await;

            assert!(config::load().unwrap().pending_joins.is_empty());
            daemon.shutdown_and_close().await;
        }

        /// A discovery relay that has no records and reports each lookup it serves.
        async fn watching_relay() -> tokio::sync::mpsc::UnboundedReceiver<()> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::TcpListener;

            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            set_discovery(url);
            let (lookups, seen) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let lookups = lookups.clone();
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        let mut chunk = [0; 4096];
                        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => request.extend_from_slice(&chunk[..n]),
                            }
                        }
                        if request.starts_with(b"GET") {
                            let _ = lookups.send(());
                        }
                        let reply = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(reply.as_bytes()).await;
                    });
                }
            });
            seen
        }

        /// Join `key` under `name` with no invite, hostname or flags.
        async fn try_join(
            registry: &Arc<NetworkRegistry>,
            key: EndpointId,
            name: &str,
            initial: bool,
        ) -> Result<TryJoin> {
            registry
                .join_network_inner(
                    &key.to_string(),
                    Some(name),
                    None,
                    None,
                    None,
                    false,
                    false,
                    initial,
                )
                .await
        }

        /// Point discovery at the one relay `url`, with local discovery off.
        fn set_discovery(url: String) {
            config::update_settings(|cfg| {
                cfg.mdns_enabled = false;
                cfg.discovery_dns = config::ServerOverride {
                    servers: vec![url],
                    replace: true,
                };
                Ok(())
            })
            .unwrap();
        }

        /// Discovery pointed at a port nothing listens on, so a publisher fails fast
        /// instead of reaching a public relay.
        fn offline_discovery() {
            set_discovery("http://127.0.0.1:1/pkarr".into());
        }

        fn roster_row(
            identity: EndpointId,
            is_coordinator: bool,
            last_seen: Option<u64>,
        ) -> Member {
            Member {
                is_coordinator,
                last_seen,
                ..Member::for_test(identity)
            }
        }

        /// A member promoted by an admin grant coordinates from then on, so it runs
        /// what every coordinator runs. Promotion used to start only the publisher:
        /// an ephemeral network that lost its original coordinator kept offline
        /// members forever.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_promoted_member_prunes_stale_members() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = Arc::clone(&daemon.registry);
            let network_key = SecretKey::generate();
            let me = registry.transport.identity.local_identity();
            let stale = SecretKey::generate().public();
            config::save_network(&config::NetworkConfig {
                network_public_key: Some(network_key.public()),
                ephemeral_ttl_secs: Some(3_600),
                ..config::empty_network_config("home")
            })
            .unwrap();
            hold_live(&registry, "home", network_key.public());
            let state = Arc::clone(&registry.networks.get("home").unwrap().state);
            {
                let mut state = state.write().unwrap();
                state.group.members.add(roster_row(me, true, None));
                state.group.members.add(roster_row(stale, false, Some(1)));
                state.network_secret_key = Some(network_key.clone());
                state.refresh_snapshot();
            }

            // The pruner needs no transport. Stopping it first keeps the endpoint's
            // own timers from spinning once the clock is paused.
            daemon.shutdown_and_close().await;
            tokio::time::pause();
            assert!(registry.promote_to_coordinator("home", network_key));
            // The pruner's first sweep runs a minute after it starts. Advance the
            // clock by hand: auto-advance waits on blocking-pool work in real time.
            // Let the pruner start its timer first, or the advance happens before it.
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(61)).await;
            let mut polls = 0;
            while state.read().unwrap().group.members.get(&stale).is_some() {
                polls += 1;
                assert!(
                    polls < 10_000,
                    "the promoted coordinator prunes a member offline past the TTL"
                );
                tokio::task::yield_now().await;
            }
            registry.networks.get("home").unwrap().cancel.cancel();
        }

        fn retry_for(key: EndpointId) -> PendingJoinRetry {
            PendingJoinRetry {
                key,
                name: Some("home".into()),
                hostname: None,
                invite: None,
                coordinator: None,
                auto_accept_firewall: false,
                auto_accept_files: false,
                transport: None,
            }
        }

        /// A join queued twice retries once. Each `ray join`, startup resume and paired
        /// primary used to start its own loop, and none of them stopped once another
        /// had landed the join: they kept retrying into "already in network".
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_queued_join_has_one_retry_loop() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();

            let first = daemon.registry.spawn_pending_join_retry(retry_for(key));
            assert!(first.is_some());
            assert!(
                daemon
                    .registry
                    .spawn_pending_join_retry(retry_for(key))
                    .is_none(),
                "a second loop for the same network"
            );
            daemon.shutdown_and_close().await;
            first.unwrap().await.unwrap();
            assert!(
                !daemon.registry.pending_join_retries.contains(&key),
                "the key is released when the loop ends"
            );
        }

        /// A second `ray join` for a network whose retry already runs is told so, and
        /// the saved entry keeps the running retry's options. A second `--tor` join
        /// used to report a fresh request while the running loop dropped its transport.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_second_queued_join_is_told_a_retry_runs() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();

            let first = daemon.registry.queue_pending_join(retry_for(key));
            let Done(message) = first;
            assert!(
                message.contains("waiting for coordinator approval"),
                "{message}"
            );
            let second = daemon.registry.queue_pending_join(PendingJoinRetry {
                transport: Some(config::TransportMode::Tor),
                ..retry_for(key)
            });
            let Done(message) = second;
            assert!(message.contains("already queued"), "{message}");
            let saved = config::load().unwrap().pending_joins;
            assert_eq!(saved.len(), 1);
            assert_eq!(saved[0].transport, None);
            daemon.shutdown_and_close().await;
        }

        /// A retry stops once its network is live, and drops the restart marker.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_queued_join_stops_retrying_once_the_network_is_live() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();
            config::add_pending_join(config::PendingJoinEntry {
                network_key: key.to_string(),
                name: Some("home".into()),
                transport: None,
            })
            .unwrap();
            hold_live(&daemon.registry, "home", key);

            let retry = daemon
                .registry
                .spawn_pending_join_retry(retry_for(key))
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), retry)
                .await
                .expect("the retry ends once the network is live")
                .unwrap();
            assert!(config::load().unwrap().pending_joins.is_empty());
            daemon.shutdown_and_close().await;
        }

        /// A fresh join of a network live under another name is refused before it
        /// dials. It used to pass the name check, and the dial replaced the live
        /// network's accept handler before `finalize_join` noticed.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_fresh_join_refuses_a_network_live_under_another_name() {
            refuses_a_network_live_under_another_name(true).await;
        }

        /// A restore of a saved name is refused the same way when the network is live
        /// under another one, as after a `ray join --name lab` of a saved `home`.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_restore_refuses_a_network_live_under_another_name() {
            refuses_a_network_live_under_another_name(false).await;
        }

        async fn refuses_a_network_live_under_another_name(initial: bool) {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();
            hold_live(&daemon.registry, "home", key);

            let joined = try_join(&daemon.registry, key, "other", initial).await;
            let Err(error) = joined else {
                panic!("a second join of a live network");
            };
            assert_eq!(error.to_string(), "already in this network as 'home'");
            daemon.shutdown_and_close().await;
        }

        /// Two joins of one network under two names, as with `ray join --name a` and
        /// `--name b` of the same invite, or a restore of a saved name racing a join:
        /// the second is refused while the first is still dialing, before it can
        /// register an accept handler over the first's.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_join_waits_out_another_join_of_the_same_network() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();
            let _first = daemon.registry.claim_network_key(key).unwrap();

            for initial in [true, false] {
                let joined = try_join(&daemon.registry, key, "lab", initial).await;
                let Err(error) = joined else {
                    panic!("a second join of a network being joined");
                };
                assert!(
                    error.to_string().contains("already being joined"),
                    "{error:#}"
                );
            }
            assert!(daemon.registry.claim_registration("lab").is_some());
            daemon.shutdown_and_close().await;
        }

        fn member_handler(
            registry: &Arc<NetworkRegistry>,
            name: &str,
            key: EndpointId,
        ) -> AcceptHandler {
            AcceptHandler::Member(Arc::new(MemberAcceptState {
                network_name: name.to_string(),
                state: empty_state(key, name),
                net_pubkey: key,
                my_identity: registry.transport.endpoint.id(),
                registry: Arc::clone(registry),
                invite_lock: Arc::new(AsyncMutex::new(())),
                reconverge_notify: Arc::new(tokio::sync::Notify::new()),
            }))
        }

        /// A join that loses to a live network drops the handler it registered,
        /// unless a live network has the same key and so owns that handler.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn an_abandoned_join_drops_only_what_no_live_network_owns() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = &daemon.registry;

            let losing = SecretKey::generate().public();
            hold_live(registry, "home", SecretKey::generate().public());
            registry
                .conn
                .register(losing, member_handler(registry, "home", losing));
            let cancel = CancellationToken::new();
            registry.abandon_join("home", losing, &cancel);
            assert!(cancel.is_cancelled());
            assert!(!registry.conn.is_registered(&losing));

            let live = SecretKey::generate().public();
            hold_live(registry, "work", live);
            registry
                .conn
                .register(live, member_handler(registry, "work", live));
            registry.abandon_join("work", live, &CancellationToken::new());
            assert!(registry.conn.is_registered(&live));
            daemon.shutdown_and_close().await;
        }

        /// Save `name` as a member network whose last published roster (this node plus
        /// `others`) is in the local blob store, as a warm resume finds it at startup.
        async fn cache_member_network(
            registry: &NetworkRegistry,
            name: &str,
            network_key: EndpointId,
            others: &[EndpointId],
        ) -> config::NetworkConfig {
            let me = registry.transport.identity.local_identity();
            let mut members = MemberList::new();
            members.add(roster_row(me, false, None));
            for other in others {
                members.add(roster_row(*other, true, None));
            }
            let bytes = crate::membership::canonical_group_bytes(&GroupBlob {
                members: members.clone(),
                name: Some(name.to_string()),
                ..Default::default()
            });
            let hash = blake3::hash(&bytes);
            registry
                .transport
                .blob_store
                .blobs()
                .add_slice(&bytes)
                .await
                .unwrap();
            let saved = config::NetworkConfig {
                network_public_key: Some(network_key),
                last_group_hash: Some(hash),
                last_group_hash_published: true,
                my_hostname: Some("studio".into()),
                ..config::empty_network_config(name)
            };
            config::save_network(&saved).unwrap();
            saved
        }

        /// A fresh join claims its name the way create and restore do. Without the
        /// claim a restore sweep could start on the config the join had just saved
        /// and register a second live state beside the join's.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_fresh_join_waits_out_a_restore_of_the_same_name() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let key = SecretKey::generate().public();
            let restoring = daemon.registry.claim_registration("home").unwrap();

            let joined = try_join(&daemon.registry, key, "home", true).await;
            let error = joined.err().expect("the name is being restored");
            assert!(
                format!("{error:#}").contains("already being joined or restored"),
                "{error:#}"
            );
            drop(restoring);
            daemon.shutdown_and_close().await;
        }

        /// Registration never replaces a live handle. A restore that lost the race to
        /// another path used to overwrite it, leaving the first handle's tasks running
        /// forever on a state nothing could reach.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_warm_resume_never_replaces_a_live_network() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = Arc::clone(&daemon.registry);
            let key = SecretKey::generate().public();
            let saved = cache_member_network(&registry, "home", key, &[]).await;
            let live_cancel = hold_live(&registry, "home", key);
            let live_state = Arc::clone(&registry.networks.get("home").unwrap().state);

            let resumed = registry.warm_resume_member_network(&saved, key).await;

            assert!(resumed.is_err(), "the network is already live");
            let handle = registry.networks.get("home").unwrap();
            assert!(Arc::ptr_eq(&handle.state, &live_state));
            assert!(!live_cancel.is_cancelled());
            drop(handle);
            daemon.shutdown_and_close().await;
        }

        /// A member network registered from its cached roster still reconverges when
        /// a peer says the roster changed. Warm resume used to register its accept
        /// handler with a notify nothing listened on, so every `MemberSync` and
        /// `BlobUpdated` was dropped until the next poll, and a queued rename was
        /// never retried.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_warm_resumed_member_reconverges_on_a_trigger() {
            let _config = config::TestConfigDir::new();
            let mut lookups = watching_relay().await;
            let daemon = build_headless(false).await.unwrap();
            let registry = Arc::clone(&daemon.registry);
            let key = SecretKey::generate().public();
            let saved = cache_member_network(&registry, "home", key, &[]).await;

            assert!(
                registry
                    .warm_resume_member_network(&saved, key)
                    .await
                    .unwrap()
            );
            // The group poller resolves the record once at start.
            tokio::time::timeout(Duration::from_secs(10), lookups.recv())
                .await
                .expect("the poller looks the record up")
                .unwrap();
            let Some(AcceptHandler::Member(handler)) = registry.conn.handler_for(&key) else {
                panic!("a member accept handler is registered");
            };
            handler.reconverge_notify.notify_one();

            tokio::time::timeout(Duration::from_secs(10), lookups.recv())
                .await
                .expect("the trigger reconverges against the signed record")
                .unwrap();
            daemon.shutdown_and_close().await;
        }

        /// A warm resume gives up its claim on the name while the record it checks
        /// the mesh version against is unreadable. It used to hold the claim until the
        /// record was read, so on an offline boot `ray network rename` was refused as
        /// "still being restored" for as long as the boot stayed offline.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_warm_resume_releases_its_claim_while_the_record_is_unreadable() {
            let _config = config::TestConfigDir::new();
            // Every lookup is a 404, so the version check keeps retrying.
            let mut lookups = watching_relay().await;
            let daemon = build_headless(false).await.unwrap();
            let registry = Arc::clone(&daemon.registry);
            let key = SecretKey::generate().public();
            cache_member_network(&registry, "home", key, &[]).await;

            let restore = registry
                .spawn_member_restore(&config::load_network("home").unwrap().unwrap())
                .unwrap();
            // One lookup is the group poller's first, the other the version check's.
            for _ in 0..2 {
                tokio::time::timeout(Duration::from_secs(10), lookups.recv())
                    .await
                    .expect("the record is looked up")
                    .unwrap();
            }
            assert!(registry.networks.contains_key("home"));
            assert!(
                registry.claim_registration("home").is_some(),
                "the name is free while the version check retries"
            );
            daemon.shutdown_and_close().await;
            restore.await.unwrap();
        }

        /// A warm resume marks a network whose record advertises a mesh version this
        /// build does not speak, as the cold restore of the same record does. It used
        /// to register it as healthy: `ray status` showed a network no peer on it could
        /// reach, and nothing watched for the coordinator to republish.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_warm_resume_records_an_incompatible_mesh_version() {
            let _config = config::TestConfigDir::new();
            let relay = super::super::super::destruction::tests::Relay::start().await;
            set_discovery(relay.url.to_string());
            let daemon = build_headless(false).await.unwrap();
            let registry = Arc::clone(&daemon.registry);
            let network_key = SecretKey::generate();
            let saved = cache_member_network(&registry, "home", network_key.public(), &[]).await;
            let old = transport::MESH_PROTOCOL_VERSION - 3;
            assert!(!mesh_version_is_speakable(
                Some(old),
                transport::MESH_PROTOCOL_VERSION
            ));
            let record = dht::encode_network_record_at(
                &network_key,
                &saved.last_group_hash.unwrap(),
                &[SecretKey::generate().public()],
                old,
            )
            .unwrap();
            let client = registry.transport.pkarr.clone();
            dht::publish_record(&client, &record).await.unwrap();

            // The two steps a warm restore takes, run in turn so the check's result
            // is awaited rather than polled for.
            assert!(
                registry
                    .warm_resume_member_network(&saved, network_key.public())
                    .await
                    .unwrap()
            );
            let flagged = tokio::time::timeout(
                Duration::from_secs(10),
                registry.warm_resume_mismatch("home", network_key.public()),
            )
            .await
            .expect("the record is read")
            .expect("the version is incompatible");
            let expected = MeshVersionMismatch {
                network: old,
                ours: transport::MESH_PROTOCOL_VERSION,
            };
            assert_eq!(flagged, expected);
            assert_eq!(
                registry
                    .networks
                    .get("home")
                    .and_then(|h| h.incompatible.clone()),
                Some(expected),
                "the warm-resumed network is marked incompatible"
            );
            daemon.shutdown_and_close().await;
        }

        fn member_install<'a>(
            name: &'a str,
            key_claim: &'a Claim<EndpointId>,
            state: SharedNetworkState,
        ) -> NetworkInstall<'a> {
            let key = *key_claim.held();
            NetworkInstall {
                name,
                network_key: key,
                state,
                cancel: CancellationToken::new(),
                invite_lock: Arc::new(AsyncMutex::new(())),
                incompatible: None,
                authority: None,
                reconverge_worker: None,
                my_hostname: None,
                dial: None,
                key_claim,
            }
        }

        /// A handshake that fails after registering its member handler leaves that
        /// handler on a state no network owns. Registering the network from the blob
        /// used to keep it, because a handler was already there, so every trigger
        /// woke a worker reconverging the dead state.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_member_registered_from_the_blob_replaces_a_failed_handshakes_handler() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = &daemon.registry;
            let key = SecretKey::generate().public();
            registry
                .conn
                .register(key, member_handler(registry, "home", key));

            let state = empty_state(key, "home");
            let key_claim = registry.claim_network_key(key).unwrap();
            assert!(
                registry
                    .install_network(member_install("home", &key_claim, Arc::clone(&state)))
                    .await
            );

            let Some(AcceptHandler::Member(handler)) = registry.conn.handler_for(&key) else {
                panic!("a member accept handler is registered");
            };
            assert!(Arc::ptr_eq(&handler.state, &state));
            daemon.shutdown_and_close().await;
        }

        /// An install that loses to a live network starts nothing on its state and
        /// stops the reconverge worker its handshake started. Its tasks used to be
        /// spawned before the name was checked, so the poller's immediate first apply
        /// could write the loser's roster into the winner's saved network.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_losing_install_runs_nothing_on_its_state() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = &daemon.registry;
            let key = SecretKey::generate().public();
            hold_live(registry, "home", key);

            let state = empty_state(key, "home");
            let (alive, stopped) = tokio::sync::oneshot::channel::<()>();
            let worker = tokio::spawn(async move {
                let _alive = alive;
                std::future::pending::<()>().await;
            });
            let key_claim = registry.claim_network_key(key).unwrap();
            let mut install = member_install("home", &key_claim, Arc::clone(&state));
            install.reconverge_worker = Some(worker);
            assert!(!registry.install_network(install).await);

            assert_eq!(
                Arc::strong_count(&state),
                1,
                "no task holds the losing install's state"
            );
            let ended = tokio::time::timeout(Duration::from_secs(5), stopped)
                .await
                .expect("the handshake's worker is stopped");
            assert!(ended.is_err(), "the worker was aborted, not finished");
            daemon.shutdown_and_close().await;
        }

        /// Installing over a live network stops what it spawned and leaves the live
        /// handle and its handler alone.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn an_install_gives_way_to_a_live_network() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = &daemon.registry;
            let key = SecretKey::generate().public();
            let live_cancel = hold_live(registry, "home", key);
            let live_handler = member_handler(registry, "home", key);
            let AcceptHandler::Member(ref live_member) = live_handler else {
                unreachable!("member_handler builds a member handler");
            };
            let live_handler_state = Arc::clone(&live_member.state);
            registry.conn.register(key, live_handler);
            let live_state = Arc::clone(&registry.networks.get("home").unwrap().state);

            let key_claim = registry.claim_network_key(key).unwrap();
            let install = member_install("home", &key_claim, empty_state(key, "home"));
            let cancel = install.cancel.clone();
            assert!(!registry.install_network(install).await);

            assert!(cancel.is_cancelled());
            assert!(!live_cancel.is_cancelled());
            assert!(Arc::ptr_eq(
                &registry.networks.get("home").unwrap().state,
                &live_state
            ));
            let Some(AcceptHandler::Member(handler)) = registry.conn.handler_for(&key) else {
                panic!("the live handler stays registered");
            };
            assert!(Arc::ptr_eq(&handler.state, &live_handler_state));
            daemon.shutdown_and_close().await;
        }

        /// A controller's delegated join is admitted by the controller or not at all.
        /// The controller here holds the network's invite secret but does not
        /// coordinate it, and refuses the dial. The join used to fall through to the
        /// real coordinator, which would admit the machine on that secret.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_delegated_join_never_falls_through_to_another_coordinator() {
            use iroh::RelayMode;
            use iroh::endpoint::presets;

            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let bind = |alpn: Vec<u8>| {
                Endpoint::builder(presets::N0)
                    .alpns(vec![alpn])
                    .relay_mode(RelayMode::Disabled)
                    .bind()
            };
            // Speaks no mesh ALPN, so a dial to it fails at once.
            let controller = bind(b"not-mesh".to_vec()).await.unwrap();
            let coordinator = bind(transport::mesh_alpn()).await.unwrap();
            for endpoint in [&controller, &coordinator] {
                daemon
                    .transport
                    .warm_lookup
                    .add_endpoint_info(endpoint.addr());
            }
            let server = tokio::spawn({
                let coordinator = coordinator.clone();
                async move {
                    let Some(incoming) = coordinator.accept().await else {
                        return false;
                    };
                    let connection = incoming.await.unwrap();
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    assert!(matches!(
                        control::recv_msg(&mut recv).await.unwrap(),
                        ControlMsg::JoinRequest { .. }
                    ));
                    control::send_msg(&mut send, None, &ControlMsg::JoinPending)
                        .await
                        .unwrap();
                    let _ = send.finish();
                    connection.closed().await;
                    true
                }
            });
            let data = GroupBlob {
                members: MemberList::from(vec![
                    roster_row(coordinator.id(), true, None),
                    roster_row(controller.id(), false, None),
                ]),
                name: Some("box".into()),
                ..Default::default()
            };
            let net_pubkey = SecretKey::generate().public();
            let key_claim = daemon.registry.claim_network_key(net_pubkey).unwrap();
            let context = JoinContext {
                display_name: "box",
                my_hostname: "studio",
                net_pubkey,
                group_hash: blake3::hash(b"test roster"),
                invite: Some(vec![7; 16]),
                auto_accept_firewall: false,
                auto_accept_files: false,
                invite_lock: Arc::new(AsyncMutex::new(())),
                coordinator: Some(JoinCoordinator::Required(controller.id())),
                mismatch: None,
                key_claim: &key_claim,
            };

            let outcome = tokio::time::timeout(
                Duration::from_secs(15),
                daemon.registry.dial_fresh_join(&context, &data),
            )
            .await
            .expect("the join ends");
            let error = match outcome {
                Err(error) => error,
                Ok(established) => panic!(
                    "a delegated join reached another coordinator (queued: {})",
                    established.is_none()
                ),
            };
            assert!(
                error.to_string().contains("is not a coordinator"),
                "{error:#}"
            );
            daemon.shutdown_and_close().await;
            coordinator.close().await;
            assert!(!server.await.unwrap(), "the real coordinator was dialed");
            controller.close().await;
        }

        /// Installing a live network's key under a second name is refused, and the
        /// first install keeps its handle, accept handler and tasks. The name claim
        /// alone let both go live: two handles on one key, each with a poller, and
        /// leaving either unregistered the handler the other relied on.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn a_second_install_of_a_live_key_is_refused() {
            let _config = config::TestConfigDir::new();
            offline_discovery();
            let daemon = build_headless(false).await.unwrap();
            let registry = &daemon.registry;
            let key = SecretKey::generate().public();
            let key_claim = registry.claim_network_key(key).unwrap();

            let home_state = empty_state(key, "home");
            let home = member_install("home", &key_claim, Arc::clone(&home_state));
            let home_cancel = home.cancel.clone();
            assert!(registry.install_network(home).await);

            let lab_state = empty_state(key, "lab");
            let (alive, stopped) = tokio::sync::oneshot::channel::<()>();
            let worker = tokio::spawn(async move {
                let _alive = alive;
                std::future::pending::<()>().await;
            });
            let mut lab = member_install("lab", &key_claim, Arc::clone(&lab_state));
            lab.reconverge_worker = Some(worker);
            let lab_cancel = lab.cancel.clone();
            assert!(!registry.install_network(lab).await, "the key is live");

            assert!(lab_cancel.is_cancelled());
            assert!(!registry.networks.contains_key("lab"));
            assert_eq!(
                Arc::strong_count(&lab_state),
                1,
                "no task holds the losing install's state"
            );
            let ended = tokio::time::timeout(Duration::from_secs(5), stopped)
                .await
                .expect("the losing install's worker is stopped");
            assert!(ended.is_err(), "the worker was aborted, not finished");

            assert!(!home_cancel.is_cancelled());
            {
                let handle = registry.networks.get("home").expect("home stays live");
                assert!(Arc::ptr_eq(&handle.state, &home_state));
                assert!(!handle.tasks.is_empty());
                assert!(handle.tasks.iter().all(|task| !task.is_finished()));
            }
            let Some(AcceptHandler::Member(handler)) = registry.conn.handler_for(&key) else {
                panic!("home's member accept handler stays registered");
            };
            assert!(Arc::ptr_eq(&handler.state, &home_state));
            daemon.shutdown_and_close().await;
        }
    }
}
