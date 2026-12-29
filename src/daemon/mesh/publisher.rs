//! DHT publishers for the mesh core: the notify-driven network-record
//! publisher, the lazy co-coordinator publisher, and the shared snapshot-refresh + publish step.
//! Also holds the thin `Daemon` direct-connection (`ray connect`) handlers that
//! delegate to `ConnectService`.

use iroh_dns::pkarr::SignedPacket;

use super::super::*;

/// Renew records with enough margin for scheduler/network delay that a healthy
/// coordinator never lets its five-minute pkarr lease expire.
const RECORD_REPUBLISH_INTERVAL: Duration = Duration::from_secs((dht::RECORD_TTL / 2) as u64);

/// Sign a record for the current snapshot while the caller holds
/// `snapshot_commit`, refusing a snapshot a reconverge has since replaced.
///
/// The replay floor is not raised here but by [`publish_signed_record`], once
/// a discovery backend has taken the record and under the same lock that clears the
/// authored marker. Raising it at signing would, when the publish then fails,
/// refuse another coordinator's newer record discovery still serves, and the
/// retry would publish over that edit.
pub(crate) fn sign_current_network_record(
    state: &SharedNetworkState,
    key: &SecretKey,
    hash: blake3::Hash,
    seeds: &[EndpointId],
) -> Result<SignedPacket> {
    anyhow::ensure!(
        !state.read().unwrap().needs_reconverge(hash),
        "cannot sign a group snapshot that is no longer current"
    );
    dht::encode_network_record(key, &hash, seeds)
}

fn has_authored_snapshot(state: &SharedNetworkState, network: &str) -> bool {
    let durability_pending = state.read().unwrap().unconfirmed_durable_hash.is_some();
    durability_pending || pending_authored_group_hash(state, network).is_some()
}

/// A clean publisher learns the canonical roster before renewing its lease, so
/// a renewal cannot republish over an edit another coordinator made since this
/// node's group poller last looked. Unpublished local mutations keep their
/// publication priority. `Ok(false)` defers the renewal.
///
/// The record goes through [`apply_group_record`], the same routine as the
/// poller, so the floor, the authored-snapshot guard and our own removal are
/// handled once.
async fn synchronize_before_renewal(
    state: &SharedNetworkState,
    registry: &Arc<NetworkRegistry>,
    network: &str,
    network_key: EndpointId,
) -> Result<bool> {
    if has_authored_snapshot(state, network) {
        return Ok(true);
    }
    let packet = match registry.transport.pkarr.resolve(network_key).await {
        Ok(Some(packet)) => packet,
        // A genesis record or expired lease has no canonical successor.
        Ok(None) => return Ok(true),
        Err(_) if has_authored_snapshot(state, network) => return Ok(true),
        Err(error) => return Err(error.context("could not check the canonical network record")),
    };
    if dht::destruction::is_destroyed(&packet) {
        registry.schedule_destruction(network, packet);
        return Ok(false);
    }
    let record = SignedGroupRecord::from_packet(&packet)?;
    if has_authored_snapshot(state, network) {
        return Ok(true);
    }
    let device_cert = crate::identity::load_device_cert().ok().flatten();
    let outcome = apply_group_record(registry, network, state, &device_cert, &record).await;
    Ok(match outcome {
        // Adopted the canonical roster, already held it, or it is older than
        // what this node last published: renew.
        ReconvergeOutcome::Applied | ReconvergeOutcome::Current | ReconvergeOutcome::Stale => true,
        // A local edit landed meanwhile and now has priority.
        ReconvergeOutcome::Superseded => has_authored_snapshot(state, network),
        // `Unconfirmed` is for mesh records only; this one came from the relay.
        ReconvergeOutcome::Unfetched
        | ReconvergeOutcome::Departed
        | ReconvergeOutcome::Unconfirmed => false,
    })
}

/// Re-import verified bytes to mint the permanent tag that protects membership
/// snapshots from blob GC. Remote fetches populate the store without a tag.
pub(crate) async fn retain_group_blob(blob_store: &FsStore, bytes: &[u8]) -> Result<()> {
    blob_store
        .blobs()
        .add_slice(bytes)
        .await
        .context("retain verified group blob")?;
    Ok(())
}

pub(crate) async fn snapshot_is_publishable(
    blob_store: &FsStore,
    state: &SharedNetworkState,
    network: &str,
    hash: blake3::Hash,
) -> bool {
    {
        let live = state.read().unwrap();
        if live.destroyed {
            return false;
        }
        if live.converged_hash != Some(hash) {
            tracing::warn!(network, %hash, "not publishing a group snapshot that differs from live state");
            return false;
        }
        if live.unconfirmed_durable_hash.is_some() {
            tracing::warn!(network, %hash, "not publishing a group snapshot before its durability retry succeeds");
            return false;
        }
    }
    let hash_is_persisted = config::load_network(network)
        .ok()
        .flatten()
        .is_some_and(|net| net.last_group_hash == Some(hash));
    if !hash_is_persisted {
        tracing::warn!(network, %hash, "not publishing a group snapshot without a recovery pointer");
        return false;
    }
    let blob_hash = iroh_blobs::Hash::from_bytes(*hash.as_bytes());
    if blob_store.blobs().get_bytes(blob_hash).await.is_err() {
        tracing::warn!(network, %hash, "not publishing a group snapshot absent from local storage");
        return false;
    }
    true
}

/// Retry a failed persistence/publication attempt well before the existing
/// five-minute record can expire. The deadline is absolute: notifications wake
/// the loop to inspect changed state but do not push this retry back.
const RECORD_PUBLISH_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const RECORD_PUBLISH_RETRY_MAX: Duration = Duration::from_secs(60);
const RECORD_PUBLISH_RETRY_LIMIT: u32 = 12;

#[derive(Default)]
struct PublishRetries {
    hash: Option<blake3::Hash>,
    failures: u32,
}

impl PublishRetries {
    /// When to try `hash` again. After [`RECORD_PUBLISH_RETRY_LIMIT`] failures it
    /// waits as long as between two renewals. It never gives up: the record
    /// expires, and after an outage nothing else would publish it again.
    fn failed(&mut self, hash: blake3::Hash, now: Instant) -> (blake3::Hash, Instant) {
        if self.hash != Some(hash) {
            self.hash = Some(hash);
            self.failures = 0;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= RECORD_PUBLISH_RETRY_LIMIT {
            if self.failures == RECORD_PUBLISH_RETRY_LIMIT {
                tracing::error!(%hash, "network record publication failed repeatedly; retrying less often");
            }
            return (hash, now + RECORD_REPUBLISH_INTERVAL);
        }
        let delay = RECORD_PUBLISH_RETRY_INTERVAL
            .saturating_mul(1 << (self.failures - 1).min(4))
            .min(RECORD_PUBLISH_RETRY_MAX);
        (hash, now + delay)
    }
}

fn mark_group_hash_durability_pending(
    state: &SharedNetworkState,
    hash: blake3::Hash,
    published: bool,
) {
    let mut state = state.write().unwrap();
    if state.converged_hash == Some(hash) {
        let published = state
            .unconfirmed_durable_hash
            .filter(|pending| pending.hash == hash)
            .is_some_and(|pending| pending.published)
            || published;
        state.unconfirmed_durable_hash = Some(PendingSnapshotDurability { hash, published });
    }
}

fn confirm_current_group_hash_durable(state: &SharedNetworkState, hash: blake3::Hash) {
    let mut state = state.write().unwrap();
    if state.converged_hash == Some(hash) {
        // A durable current generation supersedes every older rename outcome.
        state.unconfirmed_durable_hash = None;
    }
}

fn configured_group_hash(network: &str) -> Option<blake3::Hash> {
    config::load_network(network)
        .ok()
        .flatten()
        .and_then(|net| net.last_group_hash)
}

fn group_hash_needing_persistence(
    state: &SharedNetworkState,
    network: &str,
) -> Option<blake3::Hash> {
    let (converged, durability_pending) = {
        let state = state.read().unwrap();
        (state.converged_hash?, state.unconfirmed_durable_hash)
    };
    let configured = config::load_network(network).ok().flatten();
    let needs_write = durability_pending.is_some()
        || configured
            .as_ref()
            .is_none_or(|net| net.last_group_hash != Some(converged));
    needs_write.then_some(converged)
}

pub(crate) fn pending_authored_group_hash(
    state: &SharedNetworkState,
    network: &str,
) -> Option<blake3::Hash> {
    let converged = {
        let state = state.read().unwrap();
        state.network_secret_key.as_ref()?;
        state.converged_hash?
    };
    let net = config::load_network(network).ok().flatten()?;
    (net.last_group_hash == Some(converged) && !net.last_group_hash_published).then_some(converged)
}

/// Whether `retry` still holds back an attempt for `hash` at `now`.
fn retry_pending(retry: Option<(blake3::Hash, Instant)>, hash: blake3::Hash, now: Instant) -> bool {
    retry.is_some_and(|(retry_hash, deadline)| retry_hash == hash && now < deadline)
}

fn attempt_is_due(
    hash: blake3::Hash,
    last_publish: Option<(blake3::Hash, Instant)>,
    retry: Option<(blake3::Hash, Instant)>,
    now: Instant,
) -> bool {
    if retry_pending(retry, hash, now) {
        return false;
    }
    last_publish.is_none_or(|(last_hash, published_at)| {
        last_hash != hash || now.duration_since(published_at) >= RECORD_REPUBLISH_INTERVAL
    })
}

fn next_attempt_deadline(
    target: Option<blake3::Hash>,
    last_publish: Option<(blake3::Hash, Instant)>,
    retry: Option<(blake3::Hash, Instant)>,
    now: Instant,
) -> Instant {
    let Some(hash) = target else {
        return now + RECORD_REPUBLISH_INTERVAL;
    };
    if let Some((retry_hash, deadline)) = retry
        && retry_hash == hash
        && deadline > now
    {
        return deadline;
    }
    match last_publish {
        Some((last_hash, published_at)) if last_hash == hash => {
            published_at + RECORD_REPUBLISH_INTERVAL
        }
        _ => now,
    }
}

/// The proof that this network was destroyed, if there is one: the copy saved
/// locally, else the one in discovery. A saved proof that cannot be read falls
/// back to discovery. `Err` only when discovery cannot answer either.
async fn destruction_proof(client: &PkarrClient, key: &SecretKey) -> Result<Option<SignedPacket>> {
    match config::destruction::load(key.public()) {
        Ok(Some(packet)) => return Ok(Some(packet)),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "cannot read local network destruction status, checking discovery");
        }
    }
    dht::destruction::resolve(
        client,
        dht::destruction::discovery_key(key).public(),
        key.public(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_network_publisher(
    net_secret_key: SecretKey,
    state: SharedNetworkState,
    registry: Arc<NetworkRegistry>,
    network_name: String,
    initially_published: Option<blake3::Hash>,
    notify: Arc<tokio::sync::Notify>,
    token: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let blob_store = registry.transport.blob_store.clone();
        let peers = registry.peers.clone();
        let endpoint_id = registry.transport.endpoint.id();
        let mut last_publish: Option<(blake3::Hash, Instant)> =
            initially_published.map(|hash| (hash, Instant::now()));
        let mut retry: Option<(blake3::Hash, Instant)> = None;
        let mut failures = PublishRetries::default();
        loop {
            let now = Instant::now();
            let needs_persistence = group_hash_needing_persistence(&state, &network_name);
            let configured = configured_group_hash(&network_name);
            let target = needs_persistence.or(configured);
            let due = target.is_some_and(|hash| {
                !retry_pending(retry, hash, now)
                    && (needs_persistence.is_some()
                        || attempt_is_due(hash, last_publish, retry, now))
            });

            if due {
                if state.read().map(|s| s.destroyed).unwrap_or(true) {
                    break;
                }
                let proof =
                    match destruction_proof(&registry.transport.pkarr, &net_secret_key).await {
                        Ok(proof) => proof,
                        Err(error) => {
                            tracing::warn!(%error, "cannot verify network destruction status");
                            if let Some(hash) = target {
                                retry = Some(failures.failed(hash, Instant::now()));
                            }
                            continue;
                        }
                    };
                if let Some(packet) = proof {
                    registry.schedule_destruction(&network_name, packet);
                    break;
                }
                match synchronize_before_renewal(
                    &state,
                    &registry,
                    &network_name,
                    net_secret_key.public(),
                )
                .await
                {
                    Ok(true) => {}
                    outcome => {
                        if let Err(error) = outcome {
                            tracing::warn!(%error, "deferring network record renewal");
                        }
                        retry = target.map(|hash| failures.failed(hash, Instant::now()));
                        continue;
                    }
                }
                // Decide and sign under the commit lock, publish after releasing
                // it. The relay round trip can take seconds, and admissions and
                // reconverges on this network queue on the same lock. Signing
                // under it keeps record timestamps in commit order, so the relay
                // never keeps an older generation over a newer one.
                let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
                let commit_guard = commit.lock().await;
                if token.is_cancelled() {
                    break;
                }
                let mut persistence_ready = true;
                if let Some(hash) = group_hash_needing_persistence(&state, &network_name) {
                    persistence_ready =
                        persist_group_hash_locked(&state, &blob_store, &network_name, hash, false)
                            .await;
                    if !persistence_ready {
                        retry = Some(failures.failed(hash, Instant::now()));
                    }
                }

                let mut prepared = None;
                if persistence_ready
                    && let Some(hash) = configured_group_hash(&network_name)
                    && attempt_is_due(hash, last_publish, retry, Instant::now())
                {
                    if snapshot_is_publishable(&blob_store, &state, &network_name, hash).await {
                        let mut seed_peers = network_peer_ids(&peers, &network_name);
                        seed_peers.push(endpoint_id);
                        seed_peers.sort();
                        seed_peers.dedup();
                        match sign_current_network_record(
                            &state,
                            &net_secret_key,
                            hash,
                            &seed_peers,
                        ) {
                            Ok(packet) => prepared = Some((hash, packet, seed_peers.len())),
                            Err(e) => {
                                tracing::warn!(error = %e, "failed to build network record");
                                retry = Some(failures.failed(hash, Instant::now()));
                            }
                        }
                    } else {
                        retry = Some(failures.failed(hash, Instant::now()));
                    }
                }
                drop(commit_guard);

                if let Some((hash, packet, seed_count)) = prepared {
                    match publish_signed_record(
                        &registry.transport.pkarr,
                        &state,
                        &network_name,
                        hash,
                        &packet,
                    )
                    .await
                    {
                        Ok(true) => {
                            tracing::info!(peers = seed_count, "published network record");
                            last_publish = Some((hash, Instant::now()));
                            retry = None;
                            failures = PublishRetries::default();
                            registry.records_published.send_replace(());
                        }
                        outcome => {
                            if let Err(e) = outcome {
                                tracing::warn!(error = %e, "failed to publish network record");
                            }
                            retry = Some(failures.failed(hash, Instant::now()));
                        }
                    }
                }
            }

            let now = Instant::now();
            let target = group_hash_needing_persistence(&state, &network_name)
                .or_else(|| configured_group_hash(&network_name));
            let deadline = next_attempt_deadline(target, last_publish, retry, now);
            tokio::select! {
                _ = token.cancelled() => break,
                _ = notify.notified() => {},
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {},
            }
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotPersist {
    Persisted,
    Superseded,
    Failed,
}

fn persist_current_snapshot_hash(
    state: &SharedNetworkState,
    network: &str,
    hash: blake3::Hash,
) -> SnapshotPersist {
    // The caller holds `snapshot_commit`, so this generation cannot change while
    // the config transaction runs. Read it before taking the process-wide config
    // lock to preserve the state -> config lock order used by mutation paths.
    let current = state
        .read()
        .unwrap()
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.hash == hash);
    if !current {
        return SnapshotPersist::Superseded;
    }
    if write_group_hash_pointer(state, network, hash, false) {
        SnapshotPersist::Persisted
    } else {
        SnapshotPersist::Failed
    }
}

/// Write the recovery pointer for `hash` and settle its durability marker:
/// confirmed on success, pending on any failure.
fn write_group_hash_pointer(
    state: &SharedNetworkState,
    network: &str,
    hash: blake3::Hash,
    published: bool,
) -> bool {
    let floor = state.read().unwrap().last_record_timestamp;
    match config::update_network(network, |net| {
        let already_published = net.last_group_hash == Some(hash) && net.last_group_hash_published;
        net.last_group_hash = Some(hash);
        net.last_group_hash_published = already_published || published;
        raise_saved_record_floor(net, floor);
        Ok(())
    }) {
        Ok(Some(_)) => {
            confirm_current_group_hash_durable(state, hash);
            true
        }
        Ok(None) => {
            mark_group_hash_durability_pending(state, hash, published);
            tracing::warn!(
                network,
                "failed to persist group snapshot hash: network was deleted"
            );
            false
        }
        Err(e) => {
            // Atomic rename may have installed this exact generation before the
            // parent-directory sync failed. Treat every such error as ambiguous
            // until an exact retry completes its durability barrier.
            mark_group_hash_durability_pending(state, hash, published);
            tracing::warn!(network, error = %e, "failed to persist complete group snapshot hash");
            false
        }
    }
}

pub(crate) async fn persist_group_hash_locked(
    state: &SharedNetworkState,
    blob_store: &FsStore,
    network: &str,
    hash: blake3::Hash,
    published: bool,
) -> bool {
    // Every caller holds `snapshot_commit`, so capture all state before entering
    // the config transaction. Config callbacks must never take a NetworkState
    // guard: mutation paths use the opposite (state -> config) lock order.
    let (current, snapshot_bytes, pending_published) = {
        let state = state.read().unwrap();
        (
            !state.destroyed && state.converged_hash == Some(hash),
            state
                .snapshot
                .as_ref()
                .filter(|snapshot| snapshot.hash == hash)
                .map(|snapshot| snapshot.msgpack_bytes.clone()),
            state
                .unconfirmed_durable_hash
                .filter(|pending| pending.hash == hash)
                .map(|pending| pending.published),
        )
    };
    if !current {
        return false;
    }
    // An exact retry preserves the provenance of the failed write rather than
    // letting whichever caller noticed it reinterpret a fetched generation as
    // locally authored (or vice versa).
    let published = pending_published.unwrap_or(published);
    let blob_hash = iroh_blobs::Hash::from_bytes(*hash.as_bytes());
    if let Err(missing_error) = blob_store.blobs().get_bytes(blob_hash).await {
        // A transient store failure may have left the authored snapshot live but
        // not imported. Its bytes remain in state, so retry the missing first
        // step instead of waiting forever for a blob that no task recreates.
        let Some(bytes) = snapshot_bytes else {
            mark_group_hash_durability_pending(state, hash, published);
            tracing::warn!(
                network,
                %hash,
                error = %missing_error,
                "failed to persist recovery pointer for a group snapshot absent from local storage"
            );
            return false;
        };
        if let Err(e) = blob_store.blobs().add_slice(&bytes).await {
            mark_group_hash_durability_pending(state, hash, published);
            tracing::warn!(
                network,
                %hash,
                error = %e,
                "failed to retry storing complete group snapshot"
            );
            return false;
        }
    }
    write_group_hash_pointer(state, network, hash, published)
}

/// Publish a record signed under `state`'s commit lock, then mark its
/// generation published if it is still the recovery pointer. No lock is held
/// across the relay call. The mark takes the lock again because it compares
/// against the pointer, and a commit may have moved it while the publish was in
/// flight. `Ok(false)` means it did, and a newer record is owed.
///
/// The record's timestamp also becomes this node's replay floor, and the record
/// the one it hands reconnecting members, under the same lock as the mark. The group poller reads this coordinator's own network
/// record, and without the floor a stale copy served after this publish names
/// an older blob, reads as newer than nothing, and is applied and then
/// republished over our own edit.
pub(crate) async fn publish_signed_record(
    client: &PkarrClient,
    state: &SharedNetworkState,
    network: &str,
    hash: blake3::Hash,
    packet: &SignedPacket,
) -> Result<bool> {
    dht::publish_record(client, packet).await?;
    let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
    let _commit = commit.lock().await;
    let published = packet.timestamp().as_micros();
    raise_record_floor(state, packet);
    Ok(mark_group_hash_published(network, hash, published))
}

/// Refuse any record authored before `packet`, a record discovery accepted, and
/// keep it as the latest unless a later one is already held.
fn raise_record_floor(state: &SharedNetworkState, packet: &SignedPacket) {
    let published = packet.timestamp().as_micros();
    let mut state = state.write().unwrap();
    let floor = state
        .last_record_timestamp
        .map_or(published, |floor| floor.max(published));
    state.last_record_timestamp = Some(floor);
    state.retain_record(packet);
}

/// Raise the saved replay floor, never lower it: a write carrying an older
/// floor than the saved one keeps the saved one.
pub(crate) fn raise_saved_record_floor(net: &mut config::NetworkConfig, floor: Option<u64>) {
    net.last_record_timestamp = net.last_record_timestamp.max(floor);
}

/// Save a floor rise that no recovery pointer write carries: a renewal of the
/// roster already held. A failure only costs the restart that floor.
pub(crate) fn persist_record_floor(network: &str, floor: u64) {
    if let Err(e) = config::update_network(network, |net| {
        raise_saved_record_floor(net, Some(floor));
        Ok(())
    }) {
        tracing::warn!(network, error = %format!("{e:#}"), "failed to save the record floor");
    }
}

/// The replay floor saved for `network` under `key`, to seed a state rebuilt
/// from config. `None` when nothing was saved, the saved network is another
/// one, or the config cannot be read, which leaves the state as open as it was
/// before the floor was saved at all.
pub(crate) fn saved_record_floor(network: &str, key: EndpointId) -> Option<u64> {
    match config::load_network(network) {
        Ok(net) => net
            .filter(|net| net.network_public_key == Some(key))
            .and_then(|net| net.last_record_timestamp),
        Err(e) => {
            tracing::warn!(network, error = %format!("{e:#}"), "failed to read the saved record floor");
            None
        }
    }
}

/// Mark `hash` published if it is still the recovery pointer, and save the
/// floor its record (authored at `published`) raised either way.
pub(crate) fn mark_group_hash_published(network: &str, hash: blake3::Hash, published: u64) -> bool {
    let mut current = false;
    match config::update_network(network, |net| {
        current = net.last_group_hash == Some(hash);
        if current {
            net.last_group_hash_published = true;
        }
        raise_saved_record_floor(net, Some(published));
        Ok(())
    }) {
        Ok(Some(_)) => current,
        Ok(None) => {
            tracing::warn!(
                network,
                "failed to mark published group hash: network was deleted"
            );
            false
        }
        Err(e) => {
            tracing::warn!(network, error = %format!("{e:#}"), "failed to mark group hash as published");
            false
        }
    }
}

pub(crate) async fn confirm_pending_snapshot_durability(
    state: &SharedNetworkState,
    blob_store: &FsStore,
    network: &str,
) -> bool {
    let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
    let _commit = commit.lock().await;
    // Re-read the complete marker under the generation lock. Carrying only H2's
    // provenance across this await could otherwise mark a newly authored H3 as
    // already published.
    let pending = { state.read().unwrap().unconfirmed_durable_hash };
    let Some(pending) = pending else {
        return true;
    };
    persist_group_hash_locked(state, blob_store, network, pending.hash, pending.published).await
}

pub(crate) async fn persist_group_hash_if_needed(
    state: &SharedNetworkState,
    blob_store: &FsStore,
    network: &str,
    hash: blake3::Hash,
    published: bool,
) -> bool {
    let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
    let _commit = commit.lock().await;
    let (current, pending) = {
        let state = state.read().unwrap();
        (
            state.converged_hash == Some(hash),
            state.unconfirmed_durable_hash,
        )
    };
    if !current {
        return false;
    }
    let effective_published = pending
        .filter(|pending| pending.hash == hash)
        .map(|pending| pending.published)
        .unwrap_or(published);
    let already_durable = pending.is_none()
        && config::load_network(network)
            .ok()
            .flatten()
            .is_some_and(|net| {
                net.last_group_hash == Some(hash)
                    && (!effective_published || net.last_group_hash_published)
            });
    if already_durable {
        return true;
    }
    persist_group_hash_locked(state, blob_store, network, hash, effective_published).await
}

/// Commit the latest snapshot while the caller holds this state's
/// `snapshot_commit` guard.
pub(crate) async fn commit_current_snapshot(
    state: &SharedNetworkState,
    blob_store: &FsStore,
    dht_notify: &Option<Arc<tokio::sync::Notify>>,
) -> bool {
    let ready_to_publish = loop {
        let snapshot = {
            let mut s = state.write().unwrap();
            if s.destroyed {
                return false;
            }
            s.refresh_snapshot();
            s.snapshot.as_ref().map(|snap| {
                (
                    s.network_name.clone(),
                    snap.hash,
                    snap.msgpack_bytes.clone(),
                )
            })
        };
        let Some((network, hash, bytes)) = snapshot else {
            break false;
        };
        if let Err(e) = blob_store.blobs().add_slice(&bytes).await {
            mark_group_hash_durability_pending(state, hash, false);
            tracing::warn!(error = %e, "failed to store complete group snapshot");
            break false;
        }
        match persist_current_snapshot_hash(state, &network, hash) {
            SnapshotPersist::Persisted => break true,
            SnapshotPersist::Superseded => continue,
            SnapshotPersist::Failed => break false,
        }
    };
    // Success wakes publication; failure wakes the same tracked task to retry
    // storage or the exact config durability barrier on its short deadline.
    if let Some(notify) = dht_notify {
        notify.notify_one();
    }
    ready_to_publish
}

/// The IPC reply for a change that reached live state but whose snapshot could
/// not be stored or its recovery pointer saved. The publisher keeps retrying,
/// so the change is not lost, but it is not published yet either.
pub(crate) fn unsaved_snapshot_error(network: &str) -> OpError {
    OpError::msg(format!(
        "could not save the updated roster for '{network}'; it is not published yet and will be retried"
    ))
}

/// The note appended to the reply for a change that stays live although its
/// snapshot could not be saved. See [`unsaved_snapshot_error`].
pub(crate) fn unsaved_snapshot_warning(network: &str) -> String {
    format!(
        "warning: could not save the updated roster for '{network}'; it is not published yet and will be retried"
    )
}

pub(crate) async fn update_snapshot_and_publish(
    state: &SharedNetworkState,
    blob_store: &FsStore,
    dht_notify: &Option<Arc<tokio::sync::Notify>>,
) -> bool {
    let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
    let _commit = commit.lock().await;
    commit_current_snapshot(state, blob_store, dht_notify).await
}

impl Daemon {
    /// `ray connect <identity>`: request a direct connection to that identity.
    pub async fn connect(&self, peer: &str, hostname: Option<String>) -> OpResult<ConnectOutcome> {
        self.connect.connect(peer, hostname).await
    }

    /// `ray connect`: list pending incoming connect requests.
    pub fn list_connections(&self) -> Vec<ipc::PendingRequestInfo> {
        self.connect.list_connections()
    }

    /// Decline a pending connect request: drop it without minting a network or
    /// blocking. The requester's retry loop is told so on its next attempt.
    pub fn reject_connect(&self, id_prefix: &str) -> OpResult<Done> {
        self.connect.reject_connection(id_prefix)
    }

    /// `ray connect approve <id>`: approve a pending connect request, minting
    /// a 2-peer network with the requester pre-approved.
    pub async fn approve_connection(&self, id_prefix: &str) -> OpResult<Done> {
        self.connect.approve_connection(id_prefix).await
    }

    /// `ray connect deny <id>`: drop a pending request and block the requester.
    pub async fn deny_connection(&self, id_prefix: &str) -> OpResult<Done> {
        self.connect.deny_connection(id_prefix).await
    }

    /// `ray invitations`: invitations received from coordinators.
    pub async fn list_invitations(&self) -> OpResult<Vec<ipc::InvitationInfo>> {
        self.connect.list_invitations().await
    }

    /// `ray invitations accept <id>`: join the invited network.
    pub async fn accept_invitation(
        &self,
        id: &str,
        hostname: Option<ipc::MachineHostname>,
    ) -> OpResult<JoinOutcome> {
        self.connect.accept_invitation(id, hostname).await
    }

    /// `ray invitations decline <id>`.
    pub async fn decline_invitation(&self, id: &str) -> OpResult<Done> {
        self.connect.decline_invitation(id).await
    }

    /// Deliver an invite for `network` straight to `recipient`'s identity.
    pub async fn deliver_invite(&self, network: &str, recipient: EndpointId) -> OpResult<Done> {
        self.connect.deliver_invite(network, recipient).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_snapshot(hash: blake3::Hash) -> SharedNetworkState {
        Arc::new(RwLock::new(NetworkState {
            snapshot: Some(GroupSnapshot {
                hash,
                msgpack_bytes: Vec::new(),
            }),
            ..NetworkState::new(
                GroupBlob {
                    name: Some("test".to_string()),
                    ..Default::default()
                },
                SecretKey::generate().public(),
                "test",
            )
        }))
    }

    #[test]
    fn durable_current_generation_supersedes_an_older_ambiguous_rename() {
        let old = blake3::hash(b"ambiguous old generation");
        let current = blake3::hash(b"durable current generation");
        let state = state_with_snapshot(current);
        {
            let mut state = state.write().unwrap();
            state.converged_hash = Some(current);
            state.unconfirmed_durable_hash = Some(PendingSnapshotDurability {
                hash: old,
                published: false,
            });
        }

        confirm_current_group_hash_durable(&state, current);

        assert_eq!(state.read().unwrap().unconfirmed_durable_hash, None);
    }

    #[test]
    fn persistence_error_marks_only_the_current_generation_ambiguous() {
        let old = blake3::hash(b"old generation");
        let current = blake3::hash(b"current generation");
        let state = state_with_snapshot(current);
        state.write().unwrap().converged_hash = Some(current);

        mark_group_hash_durability_pending(&state, old, false);
        assert_eq!(state.read().unwrap().unconfirmed_durable_hash, None);

        mark_group_hash_durability_pending(&state, current, false);
        assert_eq!(
            state.read().unwrap().unconfirmed_durable_hash,
            Some(PendingSnapshotDurability {
                hash: current,
                published: false,
            })
        );
    }

    #[test]
    fn renewal_deadline_is_absolute_across_notifications() {
        let hash = blake3::hash(b"group");
        let published_at = Instant::now();
        let expected = published_at + RECORD_REPUBLISH_INTERVAL;

        assert_eq!(
            next_attempt_deadline(
                Some(hash),
                Some((hash, published_at)),
                None,
                published_at + Duration::from_secs(1),
            ),
            expected
        );
        assert_eq!(
            next_attempt_deadline(
                Some(hash),
                Some((hash, published_at)),
                None,
                published_at + Duration::from_secs(2),
            ),
            expected
        );
    }

    #[test]
    fn failed_publication_retries_on_its_short_deadline() {
        let hash = blake3::hash(b"group");
        let now = Instant::now();
        let retry_at = now + RECORD_PUBLISH_RETRY_INTERVAL;
        let retry = Some((hash, retry_at));

        assert!(!attempt_is_due(hash, None, retry, now));
        assert_eq!(
            next_attempt_deadline(Some(hash), None, retry, now),
            retry_at
        );
        assert!(attempt_is_due(hash, None, retry, retry_at));
    }

    #[test]
    fn publication_failures_back_off_to_the_renewal_interval() {
        let hash = blake3::hash(b"group");
        let now = Instant::now();
        let mut retries = PublishRetries::default();
        for expected in [5, 10, 20, 40, 60, 60, 60, 60, 60, 60, 60] {
            let (_, deadline) = retries.failed(hash, now);
            assert_eq!(deadline - now, Duration::from_secs(expected));
        }
        for _ in 0..2 {
            assert_eq!(retries.failed(hash, now).1 - now, RECORD_REPUBLISH_INTERVAL);
        }
        let next = blake3::hash(b"new group");
        assert_eq!(retries.failed(next, now).1 - now, Duration::from_secs(5));
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // serializes this process-global env override
    async fn authored_snapshot_remains_converged_after_commit() {
        let _config = config::TestConfigDir::new();
        config::save_network(&config::empty_network_config("test")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::load(tmp.path()).await.unwrap();
        let state = state_with_snapshot(blake3::hash(b"stale"));
        state.write().unwrap().network_secret_key = Some(SecretKey::generate());

        assert!(commit_current_snapshot(&state, &store, &None).await);

        let s = state.read().unwrap();
        assert_eq!(
            s.converged_hash,
            s.snapshot.as_ref().map(|snapshot| snapshot.hash)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // serializes this process-global env override
    async fn pointer_retry_recreates_a_locally_authored_blob_after_store_failure() {
        let env = config::TestConfigDir::new();
        let _config_dir = &env.dir;
        let blobs_dir = tempfile::tempdir().unwrap();

        let bytes = b"authored complete group".to_vec();
        let hash = blake3::hash(&bytes);
        let state = state_with_snapshot(hash);
        {
            let mut s = state.write().unwrap();
            s.snapshot.as_mut().unwrap().msgpack_bytes = bytes.clone();
            s.converged_hash = Some(hash);
        }
        config::save_network(&config::empty_network_config("test")).unwrap();
        let store = FsStore::load(blobs_dir.path()).await.unwrap();
        let blob_hash = iroh_blobs::Hash::from_bytes(*hash.as_bytes());
        assert!(!store.blobs().has(blob_hash).await.unwrap());

        assert!(persist_group_hash_if_needed(&state, &store, "test", hash, false).await);

        assert_eq!(store.blobs().get_bytes(blob_hash).await.unwrap(), bytes);
        let net = config::load_network("test").unwrap().unwrap();
        assert_eq!(net.last_group_hash, Some(hash));
        assert!(!net.last_group_hash_published);
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // serializes this process-global env override
    async fn published_provenance_is_bound_to_the_expected_generation() {
        let env = config::TestConfigDir::new();
        let _config_dir = &env.dir;
        let blobs_dir = tempfile::tempdir().unwrap();

        let published = blake3::hash(b"published generation");
        let authored = blake3::hash(b"new authored generation");
        let state = state_with_snapshot(authored);
        state.write().unwrap().converged_hash = Some(authored);
        let mut net = config::empty_network_config("test");
        net.last_group_hash = Some(authored);
        net.last_group_hash_published = false;
        config::save_network(&net).unwrap();
        let store = FsStore::load(blobs_dir.path()).await.unwrap();

        assert!(
            !persist_group_hash_if_needed(&state, &store, "test", published, true).await,
            "a published H2 must not mark a newer authored H3 as published"
        );
        let net = config::load_network("test").unwrap().unwrap();
        assert_eq!(net.last_group_hash, Some(authored));
        assert!(!net.last_group_hash_published);
    }

    #[test]
    fn superseded_snapshot_cannot_replace_the_newer_recovery_pointer() {
        let env = config::TestConfigDir::new();
        let _config_dir = &env.dir;

        let old = blake3::hash(b"old snapshot");
        let current = blake3::hash(b"current snapshot");
        let state = state_with_snapshot(current);
        let mut net = config::empty_network_config("test");
        net.last_group_hash = Some(current);
        config::save_network(&net).unwrap();

        assert_eq!(
            persist_current_snapshot_hash(&state, "test", old),
            SnapshotPersist::Superseded
        );
        assert_eq!(
            config::load_network("test")
                .unwrap()
                .unwrap()
                .last_group_hash,
            Some(current)
        );
    }

    #[tokio::test]
    async fn retained_group_blob_survives_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = iroh_blobs::store::fs::options::Options::new(tmp.path());
        opts.gc = Some(iroh_blobs::store::GcConfig {
            interval: Duration::from_millis(100),
            add_protected: None,
        });
        let store = FsStore::load_with_opts(tmp.path().join("blobs.db"), opts)
            .await
            .unwrap();

        let bytes = vec![7u8; 64 * 1024];
        let retained = iroh_blobs::Hash::from_bytes(*blake3::hash(&bytes).as_bytes());
        retain_group_blob(&store, &bytes).await.unwrap();

        let canary_path = tmp.path().join("canary.bin");
        std::fs::write(&canary_path, vec![3u8; 64 * 1024]).unwrap();
        let canary_tag = store
            .blobs()
            .add_path(&canary_path)
            .temp_tag()
            .await
            .unwrap();
        let canary = canary_tag.hash();
        drop(canary_tag);

        tokio::time::timeout(Duration::from_secs(30), async {
            while store.blobs().has(canary).await.unwrap() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("gc never collected the untagged canary");
        assert!(
            store.blobs().has(retained).await.unwrap(),
            "a retained group blob must survive gc"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // serializes this process-global env override
    async fn publication_requires_both_the_recovery_pointer_and_blob() {
        let env = config::TestConfigDir::new();
        let _config_dir = &env.dir;
        let blobs_dir = tempfile::tempdir().unwrap();

        let store = FsStore::load(blobs_dir.path()).await.unwrap();
        let bytes = b"complete signed group";
        let hash = blake3::hash(bytes);
        let state = state_with_snapshot(hash);
        state.write().unwrap().converged_hash = Some(hash);
        let mut net = config::empty_network_config("test");
        net.last_group_hash = Some(hash);
        config::save_network(&net).unwrap();

        assert!(!snapshot_is_publishable(&store, &state, "test", hash).await);
        store.blobs().add_slice(bytes).await.unwrap();
        assert!(snapshot_is_publishable(&store, &state, "test", hash).await);

        let new_bytes = b"new live state";
        let new_hash = blake3::hash(new_bytes);
        state.write().unwrap().converged_hash = Some(new_hash);
        assert!(
            !snapshot_is_publishable(&store, &state, "test", hash).await,
            "a stale durable pointer must not override newer live state"
        );
        assert!(
            !persist_group_hash_if_needed(&state, &store, "test", new_hash, false).await,
            "a recovery pointer must not advance before its blob is stored"
        );
        assert_eq!(configured_group_hash("test"), Some(hash));

        store.blobs().add_slice(new_bytes).await.unwrap();
        assert!(persist_group_hash_if_needed(&state, &store, "test", new_hash, false).await);
        let pending = config::load_network("test").unwrap().unwrap();
        assert_eq!(pending.last_group_hash, Some(new_hash));
        assert!(!pending.last_group_hash_published);
        assert!(mark_group_hash_published("test", new_hash, 1));
        assert!(
            config::load_network("test")
                .unwrap()
                .unwrap()
                .last_group_hash_published
        );

        state.write().unwrap().converged_hash = Some(hash);
        config::update_network("test", |net| {
            net.last_group_hash = Some(blake3::hash(b"newer complete group"));
            Ok(())
        })
        .unwrap();
        assert!(!snapshot_is_publishable(&store, &state, "test", hash).await);
    }

    /// A saved proof that cannot be read is a reason to ask the relay, not to
    /// stop publishing: the publisher used to return for good on this error and
    /// the network's record expired.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn an_unreadable_saved_proof_falls_back_to_the_relay() {
        use super::super::destruction::tests::Relay;

        let _env = config::TestConfigDir::new();
        let dir = &_env.dir;
        let key = SecretKey::from([12; 32]);
        let saved = dir.path().join("destroyed-networks");
        std::fs::create_dir_all(&saved).unwrap();
        std::fs::write(saved.join(format!("{}.pkarr", key.public())), b"garbage").unwrap();
        assert!(config::destruction::load(key.public()).is_err());
        let relay = Relay::start().await;
        let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let client = dht::create_pkarr_client(&endpoint, &relay.url).unwrap();

        let proof = destruction_proof(&client, &key).await.unwrap();

        assert!(proof.is_none());
        endpoint.close().await;
    }

    mod renewal {
        //! A coordinator's lease renewal first adopts a newer canonical record, so it
        //! cannot republish over another coordinator's edit. The daemon's own pkarr
        //! client talks to a local relay whose reply each scenario picks.

        use std::sync::Mutex;

        use iroh::{RelayMode, endpoint::presets, protocol::Router};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
            sync::oneshot,
        };
        use url::Url;

        use super::super::*;

        enum CanonicalReply {
            Record(SignedPacket),
            Missing,
            Unavailable,
        }

        /// The canonical reply is set after the daemon starts, since the record names
        /// a blob that holds the daemon's own identity.
        type Canonical = Arc<Mutex<CanonicalReply>>;

        struct TestRelay {
            url: Url,
            canonical: Canonical,
            published: oneshot::Receiver<SignedPacket>,
            task: JoinHandle<()>,
        }

        impl Drop for TestRelay {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        impl TestRelay {
            async fn start(network: EndpointId) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}/", listener.local_addr().unwrap())
                    .parse()
                    .unwrap();
                let (published, receiver) = oneshot::channel();
                let published = Arc::new(Mutex::new(Some(published)));
                let canonical: Canonical = Arc::new(Mutex::new(CanonicalReply::Missing));
                let task = tokio::spawn({
                    let canonical = Arc::clone(&canonical);
                    async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                continue;
                            };
                            let canonical = Arc::clone(&canonical);
                            let published = Arc::clone(&published);
                            // The daemon's other discovery traffic shares this relay; one
                            // connection it drops must not stop the others being served.
                            tokio::spawn(async move {
                                let _ = serve(stream, network, &canonical, &published).await;
                            });
                        }
                    }
                });
                Self {
                    url,
                    canonical,
                    published: receiver,
                    task,
                }
            }

            fn reply(&self, reply: CanonicalReply) {
                *self.canonical.lock().unwrap() = reply;
            }

            /// Point the daemon's discovery (and so its pkarr client) at this relay.
            fn configure(&self) {
                config::update_settings(|cfg| {
                    cfg.mdns_enabled = false;
                    cfg.discovery_dns = config::ServerOverride {
                        servers: vec![self.url.to_string()],
                        replace: true,
                    };
                    Ok(())
                })
                .unwrap();
            }
        }

        async fn serve(
            mut stream: TcpStream,
            network: EndpointId,
            canonical: &Mutex<CanonicalReply>,
            published: &Mutex<Option<oneshot::Sender<SignedPacket>>>,
        ) -> Result<()> {
            let mut request = Vec::new();
            let body_start = loop {
                if let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
                let mut chunk = [0; 2048];
                let count = stream.read(&mut chunk).await?;
                anyhow::ensure!(count != 0, "an HTTP request must include its headers");
                request.extend_from_slice(&chunk[..count]);
                anyhow::ensure!(request.len() <= 8192, "oversized test request");
            };
            let header = String::from_utf8(request[..body_start].to_vec())?;
            let body_length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            anyhow::ensure!(
                body_length <= SignedPacket::MAX_BYTES,
                "oversized test body"
            );
            while request.len() < body_start + body_length {
                let mut chunk = [0; 2048];
                let count = stream.read(&mut chunk).await?;
                anyhow::ensure!(count != 0, "an HTTP body must be complete");
                request.extend_from_slice(&chunk[..count]);
            }
            let first = header.lines().next().unwrap_or_default();
            let is_network = first
                .split_whitespace()
                .nth(1)
                .is_some_and(|path| path.ends_with(&network.to_z32()));
            let (status, body) = if first.starts_with("PUT ") && is_network {
                let packet = SignedPacket::from_relay_payload(
                    &network,
                    &request[body_start..body_start + body_length],
                )?;
                if let Some(sender) = published.lock().unwrap().take() {
                    let _ = sender.send(packet);
                }
                ("200 OK", Vec::new())
            } else if first.starts_with("PUT ") {
                ("200 OK", Vec::new())
            } else if is_network {
                match &*canonical.lock().unwrap() {
                    CanonicalReply::Record(packet) => {
                        ("200 OK", packet.to_relay_payload().to_vec())
                    }
                    CanonicalReply::Missing => ("404 Not Found", Vec::new()),
                    CanonicalReply::Unavailable => ("503 Service Unavailable", Vec::new()),
                }
            } else {
                // The separate destruction-discovery record is absent.
                ("404 Not Found", Vec::new())
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            stream.write_all(&body).await?;
            Ok(())
        }

        fn member(identity: EndpointId, coordinator: bool) -> Member {
            Member {
                is_coordinator: coordinator,
                ..Member::for_test(identity)
            }
        }

        /// The encoded snapshot bytes a state would publish.
        fn snapshot_bytes(state: &SharedNetworkState) -> Vec<u8> {
            state
                .read()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .msgpack_bytes
                .clone()
        }

        /// The roster hash saved in the network's config.
        fn saved_hash() -> Option<blake3::Hash> {
            config::load_network("test")
                .unwrap()
                .unwrap()
                .last_group_hash
        }

        fn network_state(key: &SecretKey, members: Vec<Member>) -> SharedNetworkState {
            let mut state = NetworkState {
                network_secret_key: Some(key.clone()),
                ..NetworkState::new(
                    GroupBlob {
                        members: MemberList::from(members),
                        name: Some("test".into()),
                        ..Default::default()
                    },
                    key.public(),
                    "test",
                )
            };
            state.refresh_snapshot();
            Arc::new(RwLock::new(state))
        }

        #[derive(Clone, Copy)]
        enum Scenario {
            NewCanonical,
            UnpublishedLocal,
            MissingCanonical,
            UnavailableCanonical,
        }

        #[allow(clippy::await_holding_lock)] // serializes the process-wide config override
        async fn renewal_scenario(scenario: Scenario) {
            let _env = config::TestConfigDir::new();
            let _directory = &_env.dir;
            let key = SecretKey::generate();
            let mut relay = TestRelay::start(key.public()).await;
            relay.configure();
            let daemon = build_headless(false).await.unwrap();
            let me = daemon.transport.endpoint.id();
            let admitted = SecretKey::generate().public();
            let local = network_state(&key, vec![member(me, true)]);
            let canonical = network_state(&key, vec![member(me, true), member(admitted, false)]);
            let old_bytes = snapshot_bytes(&local);
            let new_bytes = snapshot_bytes(&canonical);
            let old_hash = blake3::hash(&old_bytes);
            let new_hash = blake3::hash(&new_bytes);
            for bytes in [&old_bytes, &new_bytes] {
                daemon
                    .transport
                    .blob_store
                    .blobs()
                    .add_slice(bytes)
                    .await
                    .unwrap();
            }
            let provider = Endpoint::builder(presets::N0)
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let provider_id = provider.id();
            daemon
                .transport
                .warm_lookup
                .add_endpoint_info(provider.addr());
            let router = Router::builder(provider)
                .accept(
                    iroh_blobs::protocol::ALPN,
                    BlobsProtocol::new(&daemon.transport.blob_store, None),
                )
                .spawn();
            let record = dht::encode_network_record(&key, &new_hash, &[provider_id]).unwrap();
            relay.reply(match scenario {
                Scenario::NewCanonical | Scenario::UnpublishedLocal => {
                    CanonicalReply::Record(record)
                }
                Scenario::MissingCanonical => CanonicalReply::Missing,
                Scenario::UnavailableCanonical => CanonicalReply::Unavailable,
            });
            config::save_network(&config::NetworkConfig {
                network_public_key: Some(key.public()),
                network_secret_key: Some(key.clone()),
                last_group_hash: Some(old_hash),
                last_group_hash_published: !matches!(scenario, Scenario::UnpublishedLocal),
                ..config::empty_network_config("test")
            })
            .unwrap();
            let notify = Arc::new(tokio::sync::Notify::new());
            let token = daemon.registry.shutdown_token.child_token();
            daemon.registry.networks.insert(
                "test".into(),
                NetworkHandle {
                    name: "test".into(),
                    network_key: key.public(),
                    role: NetworkRole::Coordinator,
                    state: Arc::clone(&local),
                    dht_notify: Some(Arc::clone(&notify)),
                    cancel: token.clone(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            if matches!(scenario, Scenario::UnavailableCanonical) {
                assert!(
                    synchronize_before_renewal(&local, &daemon.registry, "test", key.public())
                        .await
                        .is_err()
                );
                assert_eq!(local.read().unwrap().converged_hash, Some(old_hash));
                assert_eq!(saved_hash(), Some(old_hash));
            } else {
                let mut publication = daemon.registry.records_published.subscribe();
                let publisher = spawn_network_publisher(
                    key.clone(),
                    Arc::clone(&local),
                    Arc::clone(&daemon.registry),
                    "test".into(),
                    None,
                    notify,
                    token.clone(),
                );
                let packet = tokio::time::timeout(Duration::from_secs(5), &mut relay.published)
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(5), publication.changed())
                    .await
                    .unwrap()
                    .unwrap();
                let expected = if matches!(scenario, Scenario::NewCanonical) {
                    new_hash
                } else {
                    old_hash
                };
                assert_eq!(dht::decode_network_record(&packet).unwrap().0, expected);
                assert_eq!(local.read().unwrap().converged_hash, Some(expected));
                assert_eq!(
                    local.read().unwrap().last_record_timestamp,
                    Some(packet.timestamp().as_micros())
                );
                assert_eq!(saved_hash(), Some(expected));
                if matches!(scenario, Scenario::NewCanonical) {
                    assert!(local.read().unwrap().group.members.is_member(&admitted));
                    // The pre-renewal roster, authored before what this node then
                    // published, cannot roll the admission back.
                    assert_eq!(
                        apply_group_record(
                            &daemon.registry,
                            "test",
                            &local,
                            &None,
                            &SignedGroupRecord {
                                hash: old_hash,
                                seeds: vec![provider_id],
                                timestamp: packet.timestamp().as_micros().checked_sub(1).unwrap(),
                                packet: None,
                            },
                        )
                        .await,
                        ReconvergeOutcome::Stale
                    );
                    assert!(local.read().unwrap().group.members.is_member(&admitted));
                    assert_eq!(saved_hash(), Some(new_hash));
                }
                token.cancel();
                publisher.await.unwrap();
            }
            drop(relay);
            router.shutdown().await.unwrap();
            daemon.shutdown_and_close().await;
        }

        #[tokio::test]
        async fn clean_publisher_adopts_canonical_admission_before_renewing() {
            renewal_scenario(Scenario::NewCanonical).await;
        }

        #[tokio::test]
        async fn unpublished_local_snapshot_keeps_publication_priority() {
            renewal_scenario(Scenario::UnpublishedLocal).await;
        }

        #[tokio::test]
        async fn missing_canonical_record_allows_expired_lease_recovery() {
            renewal_scenario(Scenario::MissingCanonical).await;
        }

        #[tokio::test]
        async fn unavailable_canonical_record_defers_clean_renewal() {
            renewal_scenario(Scenario::UnavailableCanonical).await;
        }
    }
}
