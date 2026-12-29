//! Verified-blob reconvergence: resolve the network-key-signed pkarr record,
//! fetch + verify the `GroupBlob`, re-seat IP collisions, then apply the roster
//! to DNS and re-materialize suggested firewall rules. The group poller and the
//! peer-cleanup-adjacent helpers that drive reconvergence live here.

use std::net::Ipv6Addr;

use super::super::*;

/// How often a node re-resolves the signed record when nothing triggers it: a
/// minute, or 15 minutes on a battery-powered node, where every tick is a radio
/// wakeup that usually learns nothing. Coordinators push `MemberSync` to members
/// they can dial, so there the poll is a backstop for a trigger that was missed
/// entirely (every coordinator offline while the blob changed), not the
/// mechanism. Reconvergence still happens promptly on wake: bringing the data
/// plane up fires `NetworkRegistry::poll_nudge`, which resolves immediately.
///
/// Keyed on the platform, not on `on_demand`: that is a desktop config key
/// (`GlobalKey::OnDemand`) a wired node can set for its own reasons, and a
/// 15-minute-stale roster is not what it asked for by setting it.
const GROUP_POLL_INTERVAL: Duration =
    Duration::from_secs(if cfg!(any(target_os = "android", target_os = "ios")) {
        15 * 60
    } else {
        60
    });

/// The rules `network` suggests for this node now, with the roster they were
/// resolved against. `None` while this node has no assigned hostname.
pub(crate) fn suggested_rules(
    my_identity: EndpointId,
    network_name: &str,
    state: &std::sync::RwLock<NetworkState>,
) -> Option<(Vec<firewall::FirewallRule>, MemberList)> {
    let (suggestions, members): (SuggestedFirewall, MemberList) = {
        let s = state.read().unwrap();
        (s.group.suggested_firewall.clone(), s.roster())
    };
    // Derive my hostname from the member roster (the authoritative source) rather
    // than the join-time claim.
    let my_hostname = members.get(&my_identity).and_then(|m| m.hostname.clone())?;
    let map: HashMap<&str, EndpointId> = members
        .iter()
        .filter_map(|m| m.hostname.as_deref().map(|h| (h, m.identity)))
        .collect();
    let resolve = |h: &str| map.get(h).copied();
    let excluded_map: HashMap<&str, EndpointId> = members
        .iter()
        .filter_map(|m| {
            m.hostname
                .as_deref()
                .map(|h| (h, m.user_identity.unwrap_or(m.identity)))
        })
        .collect();
    let resolve_excluded = |h: &str| excluded_map.get(h).copied();
    let rules = firewall::materialize_suggestions_with_exclusion_resolver(
        network_name,
        &my_hostname,
        &suggestions,
        &resolve,
        &resolve_excluded,
    );
    Some((rules, members))
}

/// Materialize this node's suggested firewall rules for `network` from the
/// verified blob state, then either install them (replacing the prior
/// `Network(net)` set, leaving `Local` rules untouched) when the node opted into
/// `--auto-accept-firewall`, or queue them for manual `ray firewall accept`.
/// Manual consent still applies what only narrows access (see
/// [`firewall::FirewallConfig::retire_suggestions`]). A
/// node with no assigned hostname is a no-op. Peer hostnames are resolved against
/// the blob's member list, so a rule for a not-yet-joined peer appears once it
/// joins and the roster updates.
pub(crate) fn apply_suggested_firewall(
    firewall: &SharedFirewall,
    my_identity: EndpointId,
    network_name: &str,
    state: &std::sync::RwLock<NetworkState>,
) {
    let Some((rules, members)) = suggested_rules(my_identity, network_name, state) else {
        return;
    };

    // Auto-install only if this node opted into `--auto-accept-firewall` for the
    // network; otherwise queue the materialized rules for `ray firewall accept`.
    let auto_accept = config::load()
        .ok()
        .and_then(|c| {
            c.networks
                .into_iter()
                .find(|n| n.name == network_name)
                .map(|n| n.auto_accept_firewall)
        })
        .unwrap_or(false);
    if auto_accept {
        firewall.replace_network_rules(network_name, rules, |config| {
            if let Err(e) = firewall::save_firewall(config) {
                tracing::warn!(error = %e, network = network_name, "failed to persist firewall config");
            }
        });
        state.write().unwrap().pending_suggestions.clear();
        tracing::info!(
            network = network_name,
            "auto-accepted suggested firewall rules"
        );
    } else {
        // Without consent only what narrows access: withdrawn allows go, and new
        // exclusions apply.
        let named: HashSet<EndpointId> = members
            .iter()
            .filter(|m| m.hostname.is_some())
            .map(|m| m.identity)
            .collect();
        let _ = firewall.try_edit(
            |config| {
                config
                    .retire_suggestions(network_name, &rules, |id| named.contains(id))
                    .then_some(())
                    .ok_or(())
            },
            |config| {
                if let Err(e) = firewall::save_firewall(config) {
                    tracing::warn!(error = %e, network = network_name, "failed to persist firewall config");
                }
            },
        );
        // Don't re-queue suggestions this node already installed: an accepted
        // rule is re-materialized on every blob reconverge, so without this it
        // reappears in the pending queue indefinitely and re-accepting it stacks
        // a duplicate. A coordinator flipping a rule's action still surfaces for
        // review.
        let installed = firewall.get_config();
        let fresh: Vec<firewall::FirewallRule> = rules
            .into_iter()
            .filter(|r| {
                !installed.rules.iter().any(|i| {
                    matches!(&i.origin, firewall::RuleOrigin::Network(n) if n == network_name)
                        && i.covers(r)
                })
            })
            .collect();
        let count = fresh.len();
        state.write().unwrap().pending_suggestions = fresh;
        tracing::info!(
            network = network_name,
            count,
            "queued suggested firewall rules for review"
        );
    }
}

/// Resolve the network's *signed* group-blob hash, seed peers, and author
/// timestamp from the pkarr record. This is the sole authority for the
/// roster/firewall.
///
/// The timestamp comes back with the rest because the DHT can serve a stale
/// record (that is the whole reason the `SignedRecord` mesh fast path exists),
/// and a stale one must not undo a fresher record we already applied. Same floor,
/// same reason, as the mesh path.
pub(crate) async fn resolve_signed(
    client: &PkarrClient,
    net_pubkey: EndpointId,
) -> Option<SignedGroupRecord> {
    let packet = dht::resolve_network_packet(client, net_pubkey).await.ok()?;
    SignedGroupRecord::from_packet(&packet).ok()
}

/// Every peer currently connected on `network`.
pub(crate) fn network_peer_ids(peers: &PeerTable, network: &str) -> Vec<EndpointId> {
    peers
        .peers_for_network(network)
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

/// How long one peer has to serve a group blob, its connect included.
const BLOB_SOURCE_TIMEOUT: Duration = Duration::from_secs(30);

/// Fetch `hash` from `peer` into the local store. Bounded, because a peer that
/// accepts the request and never answers would otherwise keep its caller from
/// the next source, and so from every later roster change.
pub(crate) async fn fetch_blob_from(
    endpoint: &Endpoint,
    blob_store: &FsStore,
    peer: EndpointId,
    hash: iroh_blobs::Hash,
) -> Result<()> {
    tokio::time::timeout(BLOB_SOURCE_TIMEOUT, async {
        let conn = transport::connect_to_peer_with_alpn(endpoint, peer, iroh_blobs::protocol::ALPN)
            .await?;
        blob_store
            .remote()
            .fetch(conn, HashAndFormat::raw(hash))
            .await
            .map_err(|e| anyhow::anyhow!("blob fetch failed: {e}"))?;
        Ok(())
    })
    .await
    .context("the peer did not serve the blob in time")?
}

/// Fetch the group blob for `signed` from any connected peer or seed, and verify
/// its bytes against `signed`. Returns the verified blob, or `None` if no source
/// could serve a blob matching the signed hash. The blob is content-addressed by
/// `signed`, so a peer can only ever serve the authentic blob, never a forgery.
///
/// The two ways this returns `None` are told apart in the log, and the second one
/// stops the loop early. Bytes that do not hash to `signed` are that peer's
/// problem, so the next source is worth trying. Bytes that hash correctly and
/// then fail to decode are *everyone's*: the blob is content-addressed, so every
/// source serves those same bytes, and what we are looking at is a publisher on a
/// build whose `GroupBlob` is not the shape ours is (the roster rides the shared
/// `iroh_blobs` ALPN, which gates nothing). That reads as an unreachable
/// coordinator when it is a version split, and it repeats every group poll, so
/// the decode error itself goes in the log rather than being swallowed with the
/// dial failures.
pub(crate) async fn fetch_verified_blob(
    registry: &NetworkRegistry,
    network_name: &str,
    signed: blake3::Hash,
    seeds: &[EndpointId],
) -> Option<crate::membership::GroupBlob> {
    let blob_store = &registry.transport.blob_store;
    let blob_hash = iroh_blobs::Hash::from_bytes(*signed.as_bytes());
    let mut peer_ids = network_peer_ids(&registry.peers, network_name);
    peer_ids.extend_from_slice(seeds);
    peer_ids.sort();
    peer_ids.dedup();
    for pid in &peer_ids {
        if let Err(error) =
            fetch_blob_from(&registry.transport.endpoint, blob_store, *pid, blob_hash).await
        {
            tracing::debug!(
                network = %network_name,
                peer = %pid.fmt_short(),
                error = %format!("{error:#}"),
                "reconverge: a peer did not serve the group blob"
            );
            continue;
        }
        let Ok(bytes) = blob_store.blobs().get_bytes(blob_hash).await else {
            continue;
        };
        if blake3::hash(&bytes) != signed {
            tracing::warn!(
                network = %network_name,
                peer = %pid.fmt_short(),
                "reconverge: a peer served bytes that do not match the signed hash"
            );
            continue;
        }
        match crate::membership::decode_group_blob(&bytes) {
            Ok(data) => {
                if let Err(e) = retain_group_blob(blob_store, &bytes).await {
                    tracing::warn!(
                        network = %network_name,
                        peer = %pid.fmt_short(),
                        error = %e,
                        "reconverge: failed to retain verified group blob"
                    );
                    return None;
                }
                return Some(data);
            }
            Err(e) => {
                tracing::warn!(
                    network = %network_name,
                    peer = %pid.fmt_short(),
                    error = %e,
                    "reconverge: the signed group blob does not decode against this build; \
                     the network's coordinator is on an incompatible version"
                );
                return None;
            }
        }
    }
    None
}

/// Compute a generation directly from the blob-bearing fields. `snapshot` is a
/// publication cache and may lag mutations that have not reached
/// `refresh_snapshot` yet, so it cannot safely guard an in-flight reconverge.
fn current_group_hash(state: &NetworkState) -> blake3::Hash {
    group_blob_hash(&state.group)
}

/// Retain a verified renewal and its timestamp only while its hash still names
/// the live roster. Different hashes advance the floor after successful apply.
fn observe_current_record(state: &SharedNetworkState, record: &SignedGroupRecord) -> bool {
    let mut live = state.write().unwrap();
    if live.needs_reconverge(record.hash) {
        return false;
    }
    if record_is_newer(record.timestamp, live.last_record_timestamp) {
        live.last_record_timestamp = Some(record.timestamp);
    }
    // Also when the floor did not rise: one restored from config comes without
    // the record that set it.
    if live.last_record_timestamp == Some(record.timestamp)
        && let Some(packet) = &record.packet
    {
        live.retain_record(packet);
    }
    true
}

/// Our own primary nullified this device's `cert` in a verified blob: tear
/// ourselves out on a separate task, so teardown does not wait on the caller,
/// unless the device has paired again by the time that task runs.
fn spawn_self_unpair(
    registry: &Arc<NetworkRegistry>,
    network_name: &str,
    cert: control::DeviceCert,
) {
    tracing::warn!(network = %network_name, "this device is nullified by its primary in the signed blob; unpairing self");
    let registry = Arc::clone(registry);
    tokio::spawn(async move {
        registry.unpair_nullified(cert).await;
    });
}

/// A network-key-signed record, already verified: the group blob it names, the
/// seed peers that can serve it, and when it was authored.
pub(crate) struct SignedGroupRecord {
    pub(crate) hash: blake3::Hash,
    pub(crate) seeds: Vec<EndpointId>,
    /// The record's author timestamp in microseconds, checked against
    /// `last_record_timestamp` so a stale copy cannot roll the roster back.
    pub(crate) timestamp: u64,
    /// The record as signed, for a coordinator to hand on. `None` only in tests
    /// that make up a timestamp.
    pub(crate) packet: Option<SignedPacket>,
}

impl SignedGroupRecord {
    /// Decode a verified network record packet.
    pub(crate) fn from_packet(packet: &SignedPacket) -> Result<Self> {
        let (hash, seeds) = dht::decode_network_record(packet)?;
        Ok(Self {
            hash,
            seeds,
            timestamp: packet.timestamp().as_micros(),
            packet: Some(packet.clone()),
        })
    }
}

/// Reconverge the live network state from the signed pkarr record and apply it
/// (roster + DNS + suggested firewall). Invoked when a peer sends a `MemberSync`
/// or `BlobUpdated` *hint*: the hint is only a trigger; the roster/firewall come
/// exclusively from the network-key-signed record, never from the peer message.
pub(crate) async fn reconverge_and_apply(
    registry: &Arc<NetworkRegistry>,
    net_pubkey: EndpointId,
    network_name: &str,
    state: &SharedNetworkState,
    device_cert: &Option<control::DeviceCert>,
) {
    if !confirm_pending_snapshot_durability(state, &registry.transport.blob_store, network_name)
        .await
    {
        tracing::debug!(network = %network_name, "reconverge: waiting for the current snapshot durability retry");
        return;
    }
    let Some(record) = resolve_signed(&registry.transport.pkarr, net_pubkey).await else {
        tracing::debug!(network = %network_name, "reconverge: signed record unavailable");
        return;
    };
    apply_group_record(registry, network_name, state, device_cert, &record).await;
}

/// Outcome of applying a signed group record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReconvergeOutcome {
    /// Roster (and suggested firewall) updated from the new blob.
    Applied,
    /// We already hold the blob the record names; nothing was fetched.
    Current,
    /// The record is no newer than the last one applied, so it was refused.
    Stale,
    /// A record handed over the mesh would remove this node, but no floor is
    /// set to tell whether it is current. Left to a relay-resolved record.
    Unconfirmed,
    /// The blob could not be fetched from any peer or seed; nothing changed.
    Unfetched,
    /// State changed while the blob was in flight, so its result was discarded.
    Superseded,
    /// This node is no longer part of the network (kicked, or its own primary
    /// nullified this device). The caller should stop polling this network.
    Departed,
}

/// Where a verified signed record came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordSource {
    /// Resolved from a pkarr relay, which keeps the newest record it took.
    Relay,
    /// Handed over the mesh by a peer, which can be anyone holding the network
    /// id and can pick any record the network ever published.
    Mesh,
}

/// Converge on a verified signed record. The one apply routine behind every
/// source of records: the trigger-driven reconverge, the group poller, and the
/// `SignedRecord` fast path (a coordinator hands a reconnecting member the
/// current record over the mesh). Each used to carry its own copy, and the copies
/// drifted: one skipped DNS and routes, one skipped the timestamp floor, one
/// missed our own removal.
///
/// The hash always comes from a network-key-signed record; the blob itself is
/// verified in `fetch_verified_blob`.
pub(crate) async fn apply_group_record(
    registry: &Arc<NetworkRegistry>,
    network_name: &str,
    state: &SharedNetworkState,
    device_cert: &Option<control::DeviceCert>,
    record: &SignedGroupRecord,
) -> ReconvergeOutcome {
    apply_group_record_from(
        registry,
        network_name,
        state,
        device_cert,
        record,
        RecordSource::Relay,
    )
    .await
}

/// [`apply_group_record`] for a record from `source`.
pub(crate) async fn apply_group_record_from(
    registry: &Arc<NetworkRegistry>,
    network_name: &str,
    state: &SharedNetworkState,
    device_cert: &Option<control::DeviceCert>,
    record: &SignedGroupRecord,
    source: RecordSource,
) -> ReconvergeOutcome {
    let blob_store = &registry.transport.blob_store;
    let my_identity = registry.transport.identity.local_identity();
    if !confirm_pending_snapshot_durability(state, blob_store, network_name).await {
        tracing::debug!(network = %network_name, "reconverge: waiting for the current snapshot durability retry");
        return ReconvergeOutcome::Superseded;
    }
    if pending_authored_group_hash(state, network_name)
        .is_some_and(|pending| pending != record.hash)
    {
        tracing::debug!(network = %network_name, "reconverge: keeping a durably authored snapshot until its publication is confirmed");
        return ReconvergeOutcome::Superseded;
    }
    let (floor, generation) = {
        let s = state.read().unwrap();
        (s.last_record_timestamp, current_group_hash(&s))
    };
    // A renewal names the blob we already hold: no fetch, but its newer
    // timestamp still raises the replay floor, so an older record for a
    // different roster cannot roll the network back afterwards.
    if observe_current_record(state, record) {
        if record_is_newer(record.timestamp, floor) {
            persist_record_floor(network_name, record.timestamp);
        }
        // A prior apply may have reached live state while its config write failed.
        // Retry the durable pointer even though no blob reconvergence is needed;
        // the stored verified bytes make this safe and stale pointers stay
        // unpublishable in the meantime.
        persist_group_hash_if_needed(state, blob_store, network_name, record.hash, true).await;
        // Already converged on the signed hash. Even so, check whether we have
        // been nullified in the blob we already hold (e.g. we applied it while
        // still offline-blocked from ever receiving the primary's notice): if so,
        // tear ourselves out. Otherwise keep driving any unconfirmed local rename
        // (the drain no-ops unless `pending_hostname` is set).
        let (roster, nullifiers) = {
            let s = state.read().unwrap();
            (s.roster(), s.group.nullifiers.clone())
        };
        if let Some(cert) = device_cert
            && self_is_nullified(cert, &roster, &nullifiers)
        {
            spawn_self_unpair(registry, network_name, cert.clone());
            return ReconvergeOutcome::Departed;
        }
        drain_pending_rename(&roster, network_name, my_identity, device_cert, registry).await;
        // Re-sync the exit-offer flag on this path too. An offer broadcast can
        // miss entirely (activation at boot races the first peer connections;
        // every coordinator offline), and a missed offer never changes the blob,
        // so the apply path below would never run and the offer would stay
        // invisible forever. Quiet no-op when the flag already matches.
        registry.sync_exit_offers().await;
        return ReconvergeOutcome::Current;
    }
    // The record names a different blob than we hold. Take it only if it was
    // authored after the last one we applied: the DHT (or a peer replaying an
    // old record over the mesh) can serve a copy older than the record we
    // already applied, and applying that would undo the roster rather than
    // update it.
    if !record_is_newer(record.timestamp, floor) {
        tracing::debug!(
            network = %network_name,
            record_ts = record.timestamp,
            floor,
            "reconverge: refusing a signed record older than the last applied"
        );
        return ReconvergeOutcome::Stale;
    }
    // Fetch from any connected peer *or* the record's seed peers. The seeds
    // matter: a node that has been isolated (e.g. an unpaired device the
    // coordinator already severed) has no connected peers, so a connected-only
    // fetch could never discover its own removal or nullification.
    let Some(data) = fetch_verified_blob(registry, network_name, record.hash, &record.seeds).await
    else {
        tracing::warn!(network = %network_name, "reconverge: could not fetch verified blob");
        return ReconvergeOutcome::Unfetched;
    };
    // A peer can hand over any record the network ever published, including one
    // from before this node joined, which does not list it. Without a floor
    // nothing says that record is not current, so leaving on it is for a record
    // the relay served.
    if source == RecordSource::Mesh
        && state.read().unwrap().last_record_timestamp.is_none()
        && blob_removes_us(&data, my_identity, device_cert)
    {
        tracing::warn!(network = %network_name, "not leaving on a record handed over the mesh before any record set the floor");
        return ReconvergeOutcome::Unconfirmed;
    }
    commit_group_blob(
        registry,
        network_name,
        state,
        device_cert,
        record,
        generation,
        data,
    )
    .await
}

/// Whether applying `data` would take this node out of the network: it no
/// longer lists us, or our own primary nullified this device.
fn blob_removes_us(
    data: &crate::membership::GroupBlob,
    my_identity: EndpointId,
    device_cert: &Option<control::DeviceCert>,
) -> bool {
    let listed = data.members.iter().any(|m| m.identity == my_identity)
        || data.approved.iter().any(|a| a.identity == my_identity);
    !listed
        || device_cert
            .as_ref()
            .is_some_and(|cert| self_is_nullified(cert, &data.members, &data.nullifiers))
}

/// Apply a fetched, verified blob for `record`: the half of
/// [`apply_group_record`] after the network fetch. `generation` is the live
/// group hash read before the fetch, so a mutation that landed meanwhile
/// discards this result instead of being overwritten by it.
async fn commit_group_blob(
    registry: &Arc<NetworkRegistry>,
    network_name: &str,
    state: &SharedNetworkState,
    device_cert: &Option<control::DeviceCert>,
    record: &SignedGroupRecord,
    generation: blake3::Hash,
    data: crate::membership::GroupBlob,
) -> ReconvergeOutcome {
    let my_identity = registry.transport.identity.local_identity();
    // Self-unpair: if our own device cert is nullified in this (verified, signed)
    // blob and the blob is coordinated by our *own* primary, the primary has
    // revoked this device. Tear ourselves out (delete the cert + leave every
    // network) even if the primary's notice has not reached us yet (e.g. we
    // were offline at unpair time). The own-primary-coordinator gate stops a
    // foreign network's coordinator from forcing a global deauth by listing our
    // key. See `self_is_nullified`.
    let nullified = device_cert
        .as_ref()
        .filter(|cert| self_is_nullified(cert, &data.members, &data.nullifiers))
        .cloned();
    let self_removed =
        !data.members.is_member(&my_identity) && !data.approved.is_approved(&my_identity);

    let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
    let commit_guard = commit.lock().await;
    // A local author may have refreshed live state before its blob and recovery
    // pointer became durable while this fetch was in flight. Re-check provenance
    // under the same commit lock before an older signed record can replace it.
    if state.read().unwrap().unconfirmed_durable_hash.is_some() {
        tracing::debug!(network = %network_name, "reconverge: local snapshot durability became pending while fetching");
        return ReconvergeOutcome::Superseded;
    }
    if pending_authored_group_hash(state, network_name)
        .is_some_and(|pending| pending != record.hash)
    {
        tracing::debug!(network = %network_name, "reconverge: keeping a durably authored snapshot until its publication is confirmed");
        return ReconvergeOutcome::Superseded;
    }
    // No tiebreak: an address is blake3 of the identity, so two coordinators
    // admitting concurrently cannot produce a roster with duplicate addresses.
    // Revalidate and replace under one write guard so a mutation cannot land in
    // the gap and then be overwritten by this fetched state.
    let roster = {
        let mut s = state.write().unwrap();
        if s.destroyed {
            return ReconvergeOutcome::Departed;
        }
        if current_group_hash(&s) != generation {
            tracing::debug!(network = %network_name, "reconverge: local roster changed while fetching; discarding stale result");
            return ReconvergeOutcome::Superseded;
        }
        // Another path may have applied a newer record while this fetch was in
        // flight without changing the generation (it named the blob we hold).
        if !record_is_newer(record.timestamp, s.last_record_timestamp) {
            return ReconvergeOutcome::Superseded;
        }
        if let Some(cert) = nullified {
            drop(s);
            spawn_self_unpair(registry, network_name, cert);
            return ReconvergeOutcome::Departed;
        }
        if self_removed {
            drop(s);
            tracing::warn!(network = %network_name, "we have been removed from the network");
            // Run cleanup on a task of its own. Teardown cancels and awaits
            // every network task, possibly including the one running this.
            let registry = Arc::clone(registry);
            let network_name = network_name.to_owned();
            tokio::spawn(async move {
                registry.remove_kicked_network(&network_name).await;
            });
            return ReconvergeOutcome::Departed;
        }
        // What the network agreed on, which is not our re-encoding of it unless
        // the publisher writes the same bytes we would. See `converged_hash`.
        s.group = data;
        s.refresh_snapshot();
        s.converged_hash = Some(record.hash);
        // Only now: a record we could not fetch must stay acceptable to the
        // next attempt.
        s.last_record_timestamp = Some(record.timestamp);
        if let Some(packet) = &record.packet {
            s.retain_record(packet);
        }
        s.roster()
    };
    // Drop any live connection to a peer the signed roster no longer lists (it was
    // kicked, or left while we were offline). Removing it from the roster alone
    // stops us *routing* to it, but the peer reader keeps injecting its inbound
    // datagrams until the connection closes, so close it. This is the security
    // boundary: the kicked device does not have to receive or honor a message.
    // We record the peer in `pruned_peers` first: closing wakes our own reconnect
    // loop, which would otherwise re-dial the peer (it still lists us).
    prune_departed_peers(
        &registry.peers,
        &registry.device_user_map,
        &registry.pruned_peers,
        state,
        network_name,
        my_identity,
    );
    persist_group_hash_locked(
        state,
        &registry.transport.blob_store,
        network_name,
        record.hash,
        true,
    )
    .await;
    drop(commit_guard);
    registry.sync_routes(network_name, &roster);
    apply_roster_to_dns(
        &roster,
        network_name,
        my_identity,
        &registry.dns.hostname_table,
        &registry.dns.reverse_table,
    )
    .await;
    apply_suggested_firewall(&registry.firewall, my_identity, network_name, state);
    // The mirror of the prune: a peer we are already connected to that this roster
    // now lists, but whose connection never got registered for this network.
    attach_rejoined_peers(
        &registry.peers,
        &registry.device_user_map,
        &roster,
        network_name,
        my_identity,
    )
    .await;
    // If a local rename is still unconfirmed by this just-applied blob, keep
    // delivering it to the coordinator set until it lands.
    drain_pending_rename(&roster, network_name, my_identity, device_cert, registry).await;
    // Exit-node reconciliation. The fresh roster may have wiped our advertised
    // offer (a coordinator rebuild) or missed one made while every coordinator was
    // offline: re-sync the flag with what we actually offer. And it may carry the
    // exit peer a pending client selection has been waiting on since boot, or a
    // changed capability claim from the gateway a live tunnel already points at:
    // nudge the daemon to re-run the exit reconcile. Quiet no-ops otherwise.
    registry.sync_exit_offers().await;
    registry.nudge_exit_reapply();
    tracing::info!(network = %network_name, "reconverged from signed record");
    ReconvergeOutcome::Applied
}

/// Whether this device's own cert has been nullified by its **own primary** in a
/// verified blob, the signal to self-unpair. True iff (1) our `device_key` is in
/// the blob's `nullifiers`, and (2) the blob is coordinated by our user identity
/// (a coordinator member whose identity is our `cert.user_identity`). The second
/// condition ensures only our primary can trigger a global teardown; a foreign
/// network listing our key just gets us pruned there, not deauthorized everywhere.
pub(crate) fn self_is_nullified(
    cert: &control::DeviceCert,
    members: &MemberList,
    nullifiers: &std::collections::BTreeSet<EndpointId>,
) -> bool {
    nullifiers.contains(&cert.device_key)
        && members
            .iter()
            .any(|m| m.is_coordinator && m.identity == cert.user_identity)
}

/// Close and drop every connection to a peer that `network`'s current roster no
/// longer contains. Runs on every node after it applies a verified roster, so a
/// kicked (or departed) peer is severed mesh-wide, not just by the coordinator
/// that removed it. Each pruned peer is recorded in `pruned_peers` so this node's
/// reconnect loop skips the re-dial that closing the connection would trigger.
pub(crate) fn prune_departed_peers(
    peers: &PeerTable,
    device_user_map: &peers::DeviceUserMap,
    pruned_peers: &DashSet<(String, EndpointId)>,
    state: &SharedNetworkState,
    network_name: &str,
    my_identity: EndpointId,
) {
    // Device keys nullified on this network (`ray unpair`), read once.
    let nullifiers = state.read().unwrap().group.nullifiers.clone();
    for (peer_id, _ip, _conn) in peers.peers_for_network_with_conn(network_name) {
        // Membership is by roster identity, which for a paired peer is its user
        // identity, not the transport id the PeerTable is keyed on. Check both.
        let user_id = device_user_map.resolve(&peer_id);
        // A nullifier revokes the peer's certificate. A roster row with no
        // certificate can still authorize an independent membership.
        let nullified = nullifiers.contains(&peer_id);
        let roster = state.read().unwrap();
        let still_member =
            roster.group.members.is_member(&peer_id) || roster.group.members.is_member(&user_id);
        let independent_member =
            roster.group.members.get(&peer_id).is_some_and(|member| {
                member.user_identity.is_none() && member.device_cert.is_none()
            });
        drop(roster);
        if nullified && independent_member {
            device_user_map.remove(&peer_id);
            continue;
        }
        if !nullified && (still_member || peer_id == my_identity || user_id == my_identity) {
            continue;
        }
        tracing::info!(peer = %peer_id.fmt_short(), network = %network_name, "pruning peer no longer in roster");
        // One connection carries every shared network, so only close it when this
        // was the peer's last network with us; otherwise just drop this network's
        // route and leave the peer reachable on the others.
        if let Some(conn) = revoke_peer_network(
            peers,
            pruned_peers,
            network_name,
            peer_id,
            derive_ipv6(&peer_id),
        ) {
            conn.close(
                VarInt::from_u32(forward::KICK_CODE),
                b"removed from network",
            );
        }
    }
}

/// Revoke one peer's authorization on one network. Returns its transport only
/// when no other authorized network still shares it, so the caller can close it.
pub(crate) fn revoke_peer_network(
    peers: &PeerTable,
    pruned_peers: &DashSet<(String, EndpointId)>,
    network: &str,
    peer_id: EndpointId,
    peer_ip: Ipv6Addr,
) -> Option<Connection> {
    pruned_peers.insert((network.to_string(), peer_id));
    peers.remove_peer_from_network(&peer_ip, network)
}

/// Register the connections we already hold for peers this roster lists but whose
/// link was never registered for `network`.
///
/// One connection carries every network two peers share, and it is registered per
/// network as each side's `MeshHello` for that network is processed. A hello is
/// only registered if the network's roster already names the sender, so one that
/// arrives while the roster is still converging (a restart, a fresh join, a blob
/// that lands after the link) is dropped and never retried: the connection then
/// carries a network the peer table does not list. That is not cosmetic, the set
/// is the in-band reachability wall, so `resolve_inbound` drops the
/// network's inbound datagrams and `ray status` shows the peer `Idle` on it while
/// it is plainly `Active` on another. Reconverge is the right place to repair it:
/// it runs exactly when a verified roster arrives, which is the information that
/// was missing when the hello landed.
pub(crate) async fn attach_rejoined_peers(
    peers: &PeerTable,
    device_user_map: &peers::DeviceUserMap,
    members: &MemberList,
    network_name: &str,
    my_identity: EndpointId,
) {
    for m in members {
        if m.identity == my_identity {
            continue;
        }
        // The roster keys a paired peer by its user identity, while the peer table
        // is keyed on the transport (device) id, so resolve through the same map
        // the prune pass uses before looking the connection up.
        let Some((ip, conn)) = peers.connected_device_for(&m.identity, device_user_map) else {
            continue;
        };
        if peers.attach_network(&ip, network_name).is_none() {
            continue;
        }
        tracing::info!(
            peer = %m.identity.fmt_short(),
            network = %network_name,
            "attached an existing connection to a network its handshake missed"
        );
        // The peer cannot decode datagrams tagged with a handle it has never been
        // told about, so the repair is only half done until we re-announce.
        crate::daemon::announce_network_handles(peers, &conn, ip).await;
    }
}

pub(crate) async fn apply_roster_to_dns(
    members: &MemberList,
    network_name: &str,
    my_identity: EndpointId,
    hostname_table: &dns::HostnameTable,
    reverse_table: &dns::ReverseLookupTable,
) {
    // The roster is the source of truth for DNS. Every member has exactly one
    // address and it is derived, not stored, so the entry is a bare `Ipv6Addr`:
    // there is no A record to hold back and nothing that can be missing.
    let mut entries: Vec<(String, Ipv6Addr)> = members
        .iter()
        .filter_map(|m| {
            m.hostname
                .as_ref()
                .map(|h| (h.clone(), derive_ipv6(&m.identity)))
        })
        .collect();

    // Our own name in the freshly-fetched (authoritative) blob.
    let blob_self = members.get(&my_identity).and_then(|m| m.hostname.clone());

    let _ = config::update_network(network_name, |net| {
        match net.pending_hostname.clone() {
            // A locally-requested rename is in flight. Until the blob confirms
            // it, keep showing/persisting the requested name and don't let a
            // stale blob clobber it back to the old one.
            Some(pending) if !rename_satisfied(&pending, blob_self.as_deref()) => {
                tracing::info!(
                    network = %network_name,
                    pending = %pending,
                    blob = blob_self.as_deref().unwrap_or("<none>"),
                    "rename still unconfirmed by signed blob; holding local name and keeping it queued for delivery"
                );
                if members.iter().any(|m| m.identity == my_identity) {
                    // Override our own DNS entry so `.ray` resolution and
                    // `ray status` reflect the pending name immediately.
                    let v6 = derive_ipv6(&my_identity);
                    entries.retain(|(_, addr)| *addr != v6);
                    entries.push((pending.clone(), v6));
                }
                if net.my_hostname.as_deref() != Some(pending.as_str()) {
                    net.my_hostname = Some(pending);
                }
            }
            // Either the rename landed, or there was none: follow the blob and
            // clear any (now-confirmed) pending intent.
            pending => {
                if let Some(p) = &pending {
                    tracing::info!(
                        network = %network_name,
                        requested = %p,
                        confirmed = blob_self.as_deref().unwrap_or("<none>"),
                        "rename confirmed by signed blob; clearing pending intent"
                    );
                    net.pending_hostname = None;
                }
                if let Some(mine) = blob_self.clone()
                    && net.my_hostname.as_deref() != Some(mine.as_str())
                {
                    net.my_hostname = Some(mine);
                }
            }
        }
        Ok(())
    });

    dns::sync_network_hostnames(hostname_table, reverse_table, network_name, &entries).await;
}

pub(crate) fn spawn_group_poller(
    net_pubkey: EndpointId,
    state: SharedNetworkState,
    registry: Arc<NetworkRegistry>,
    network_name: String,
    token: CancellationToken,
) -> JoinHandle<()> {
    let registry = Arc::clone(&registry);
    tokio::spawn(async move {
        // `interval` fires its first tick immediately, so the poller does an
        // at-start resolve (catching a blob that changed while we were offline or
        // mid-restart) and then settles into its cadence. Without this the first
        // re-check was a full interval after boot.
        let mut tick = tokio::time::interval(GROUP_POLL_INTERVAL);
        let nudge = Arc::clone(&registry.poll_nudge);
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tick.tick() => {},
                // The data plane came up. Resolve now rather than at the next
                // tick, and re-arm so a nudge doesn't shorten the cadence.
                _ = nudge.notified() => tick.reset(),
            }

            // Re-advertise the exit offer if the signed roster still disagrees
            // with what this node actually offers. Delivery can miss entirely
            // (activation at boot runs before the network is registered; every
            // coordinator unreachable), and a missed offer never changes the
            // blob, so no reconverge trigger would ever heal it. Quiet local
            // no-op when the flag already matches.
            registry.sync_exit_offers().await;

            let packet =
                match dht::resolve_network_packet(&registry.transport.pkarr, net_pubkey).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!(error = %e, "group poll failed");
                        continue;
                    }
                };
            if dht::destruction::is_destroyed(&packet) {
                registry.schedule_destruction(&network_name, packet);
                break;
            }
            let record = match SignedGroupRecord::from_packet(&packet) {
                Ok(record) => record,
                Err(error) => {
                    tracing::debug!(%error, "invalid group record");
                    continue;
                }
            };
            // Read per tick: the device may have been paired since the poller
            // started.
            let device_cert = crate::identity::load_device_cert().ok().flatten();
            if apply_group_record(&registry, &network_name, &state, &device_cert, &record).await
                == ReconvergeOutcome::Departed
            {
                break;
            }
        }
    })
}

/// Current Unix time in seconds. Reusable-key expiry uses wall-clock time (the
/// same convention as the single-use invite ledger).
pub(crate) use crate::membership::now_secs;

#[cfg(test)]
pub(super) mod tests {
    mod reconverge {
        use super::super::*;
        use iroh::{Endpoint, SecretKey};

        const TEST_ALPN: &[u8] = b"rayfish/revoke-test";

        fn member(identity: EndpointId, is_coordinator: bool) -> Member {
            Member {
                is_coordinator,
                ..Member::for_test(identity)
            }
        }

        fn state_with_members(members: Vec<Member>) -> SharedNetworkState {
            Arc::new(RwLock::new(NetworkState::new(
                GroupBlob {
                    members: MemberList::from(members),
                    name: Some("test-network".to_string()),
                    ..Default::default()
                },
                SecretKey::generate().public(),
                "test-network",
            )))
        }

        async fn connected_pair() -> (Endpoint, Endpoint, Connection, Connection) {
            let server = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![TEST_ALPN.to_vec()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .expect("bind server endpoint");
            let client = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![TEST_ALPN.to_vec()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .expect("bind client endpoint");
            let accept = {
                let server = server.clone();
                tokio::spawn(async move {
                    server
                        .accept()
                        .await
                        .expect("incoming connection")
                        .await
                        .expect("accept connection")
                })
            };
            let client_conn = client
                .connect(server.addr(), TEST_ALPN)
                .await
                .expect("connect client");
            let server_conn = accept.await.expect("accept task");
            (server, client, server_conn, client_conn)
        }

        #[test]
        fn self_unpair_only_when_own_primary_nullifies() {
            let primary = SecretKey::generate(); // our user identity
            let device = SecretKey::generate().public();
            let cert = control::DeviceCert::create(&primary, &device, 0);
            let mut nulls = std::collections::BTreeSet::new();
            nulls.insert(device);

            // Our primary coordinates the network and listed us: self-unpair.
            let roster = MemberList::from(vec![member(primary.public(), true)]);
            assert!(self_is_nullified(&cert, &roster, &nulls));

            // Nullified, but the network is coordinated by someone else (foreign):
            // must NOT trigger a global teardown.
            let foreign = MemberList::from(vec![member(SecretKey::generate().public(), true)]);
            assert!(!self_is_nullified(&cert, &foreign, &nulls));

            // Our primary is present but only as a plain member (not coordinator):
            // not authoritative here.
            let noncoord = MemberList::from(vec![member(primary.public(), false)]);
            assert!(!self_is_nullified(&cert, &noncoord, &nulls));

            // Not nullified at all.
            assert!(!self_is_nullified(
                &cert,
                &roster,
                &std::collections::BTreeSet::new()
            ));
        }

        /// Time is paused only once the connection is up: the peer accepts it and
        /// then never answers the request.
        #[tokio::test]
        async fn a_silent_blob_source_is_given_up_on() {
            let bind = || {
                Endpoint::builder(iroh::endpoint::presets::Minimal)
                    .alpns(vec![iroh_blobs::protocol::ALPN.to_vec()])
                    .relay_mode(iroh::RelayMode::Disabled)
            };
            let silent = bind().bind().await.unwrap();
            let lookup = iroh::address_lookup::memory::MemoryLookup::new();
            lookup.add_endpoint_info(silent.addr());
            let client = bind().address_lookup(lookup).bind().await.unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let store = FsStore::load(tmp.path()).await.unwrap();
            let peer = silent.id();
            let held = tokio::spawn(async move {
                let conn = silent.accept().await.unwrap().await.unwrap();
                let request = conn.accept_bi().await.unwrap();
                tokio::time::pause();
                conn.closed().await;
                drop(request);
            });

            let hash = iroh_blobs::Hash::new(b"never served");
            let fetched = fetch_blob_from(&client, &store, peer, hash).await;

            assert!(fetched.unwrap_err().to_string().contains("in time"));
            held.abort();
            client.close().await;
        }

        #[tokio::test]
        async fn roster_removal_closes_the_last_shared_connection() {
            let (server, client, conn, remote) = connected_pair().await;
            let peer_id = conn.remote_id();
            let peer_ip = derive_ipv6(&peer_id);
            let peers = PeerTable::new();
            peers.add(peer_ip, conn, peer_id, "test-network");
            let pruned = Arc::new(DashSet::new());

            prune_departed_peers(
                &peers,
                &peers::DeviceUserMap::new(),
                &pruned,
                &state_with_members(Vec::new()),
                "test-network",
                server.id(),
            );

            assert!(!peers.shares_network_v6(&peer_ip, "test-network"));
            assert!(pruned.contains(&("test-network".to_string(), peer_id)));
            tokio::time::timeout(Duration::from_secs(3), remote.closed())
                .await
                .expect("the revoked connection should close");
            server.close().await;
            client.close().await;
        }

        #[tokio::test]
        async fn roster_removal_keeps_a_connection_authorized_by_another_network() {
            let (server, client, conn, remote) = connected_pair().await;
            let peer_id = conn.remote_id();
            let peer_ip = derive_ipv6(&peer_id);
            let peers = PeerTable::new();
            peers.add(peer_ip, conn.clone(), peer_id, "test-network");
            peers.add(peer_ip, conn, peer_id, "other-network");

            prune_departed_peers(
                &peers,
                &peers::DeviceUserMap::new(),
                &Arc::new(DashSet::new()),
                &state_with_members(Vec::new()),
                "test-network",
                server.id(),
            );

            assert!(!peers.shares_network_v6(&peer_ip, "test-network"));
            assert!(peers.shares_network_v6(&peer_ip, "other-network"));
            assert!(
                tokio::time::timeout(Duration::from_millis(100), remote.closed())
                    .await
                    .is_err(),
                "a connection still authorized on another network must remain open"
            );
            server.close().await;
            client.close().await;
        }
    }

    // `pub(super)`: the accept tests drive the fast path through its fixture.
    pub(in crate::daemon::mesh) mod apply {
        //! The shared apply routine, run on a real headless daemon that holds a network
        //! as a plain member or as one of its coordinators. The blob fetch needs a
        //! serving peer, so most member tests hand a verified blob straight to
        //! `commit_group_blob`, the half of the routine every source of records goes
        //! through after the fetch. The coordinator tests run a second coordinator that
        //! serves its blob.

        use iroh::SecretKey;
        use iroh::protocol::Router;
        use iroh_dns::pkarr::SignedPacket;

        use super::super::*;
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        pub(in crate::daemon::mesh) const NETWORK: &str = "home";

        /// A daemon that holds `NETWORK` as a plain member, warm-resumed from a saved
        /// config and a stored verified blob the way a restart brings a member back. It
        /// has no network key, so it runs no publisher, pruner or coordinator handler,
        /// and nothing serves a record for the network, so its group poller changes
        /// nothing a test sets. Holds the config lock and the config directory for as
        /// long as it lives.
        pub(in crate::daemon::mesh) struct MemberFixture {
            pub(in crate::daemon::mesh) daemon: Arc<Daemon>,
            pub(in crate::daemon::mesh) state: SharedNetworkState,
            /// The network key, kept so a test can sign records for the network.
            pub(in crate::daemon::mesh) key: SecretKey,
            _relay: Relay,
            _env: config::TestConfigDir,
        }

        /// A signed record naming `hash`, with no seeds.
        fn rec(hash: blake3::Hash, timestamp: u64) -> SignedGroupRecord {
            SignedGroupRecord {
                hash,
                seeds: Vec::new(),
                timestamp,
                packet: None,
            }
        }

        impl MemberFixture {
            #[allow(clippy::await_holding_lock)]
            pub(in crate::daemon::mesh) async fn start() -> Self {
                let env = config::TestConfigDir::new();
                let relay = Relay::start().await;
                relay.configure();
                let daemon = build_headless(false).await.expect("headless daemon");
                let key = SecretKey::generate();
                let me = daemon.registry.transport.identity.local_identity();
                let bytes = crate::membership::canonical_group_bytes(&GroupBlob {
                    members: MemberList::from(vec![Member {
                        identity: me,
                        hostname: Some("test-node".to_string()),
                        ..laptop(me)
                    }]),
                    name: Some(NETWORK.to_string()),
                    ..Default::default()
                });
                let hash = blake3::hash(&bytes);
                daemon
                    .transport
                    .blob_store
                    .blobs()
                    .add_slice(&bytes)
                    .await
                    .expect("store the member's blob");
                let saved = config::NetworkConfig {
                    network_public_key: Some(key.public()),
                    last_group_hash: Some(hash),
                    last_group_hash_published: true,
                    my_hostname: Some("test-node".to_string()),
                    ..config::empty_network_config(NETWORK)
                };
                config::save_network(&saved).expect("save the member network");
                assert!(
                    daemon
                        .registry
                        .warm_resume_member_network(&saved, key.public())
                        .await
                        .expect("warm-resume the member network"),
                    "the member network resumes from its stored blob"
                );
                let state = {
                    let handle = daemon
                        .registry
                        .networks
                        .get(NETWORK)
                        .expect("network is live");
                    assert_eq!(handle.role, NetworkRole::Member);
                    Arc::clone(&handle.state)
                };
                Self {
                    daemon,
                    state,
                    key,
                    _relay: relay,
                    _env: env,
                }
            }

            pub(in crate::daemon::mesh) fn registry(&self) -> Arc<NetworkRegistry> {
                Arc::clone(&self.daemon.registry)
            }

            /// The live roster with `edit` applied, as the verified blob a coordinator
            /// would publish, stored locally the way `fetch_verified_blob` leaves it.
            async fn blob_with(
                &self,
                edit: impl FnOnce(&mut MemberList),
            ) -> (crate::membership::GroupBlob, blake3::Hash) {
                let bytes = {
                    let s = self.state.read().unwrap();
                    let mut members = s.group.members.clone();
                    edit(&mut members);
                    crate::membership::canonical_group_bytes(&GroupBlob {
                        members: members.clone(),
                        approved: s.group.approved.clone(),
                        suggested_firewall: s.group.suggested_firewall.clone(),
                        name: s.group.name.clone(),
                        reusable_keys: s.group.reusable_keys.clone(),
                        nullifiers: s.group.nullifiers.clone(),
                    })
                };
                self.registry()
                    .transport
                    .blob_store
                    .blobs()
                    .add_slice(&bytes)
                    .await
                    .expect("store the blob");
                let blob =
                    crate::membership::decode_group_blob(&bytes).expect("a canonical blob decodes");
                (blob, blake3::hash(&bytes))
            }

            /// Apply `record` through the same path the poller and the fast path share.
            async fn apply(&self, record: &SignedGroupRecord) -> ReconvergeOutcome {
                apply_group_record(&self.registry(), NETWORK, &self.state, &None, record).await
            }

            /// Commit the fetched `blob` for `record` against the current generation.
            async fn commit(
                &self,
                record: &SignedGroupRecord,
                blob: crate::membership::GroupBlob,
            ) -> ReconvergeOutcome {
                commit_group_blob(
                    &self.registry(),
                    NETWORK,
                    &self.state,
                    &None,
                    record,
                    self.generation(),
                    blob,
                )
                .await
            }

            /// A record for `hash` authored after the last one applied.
            fn newer_record(&self, hash: blake3::Hash) -> SignedGroupRecord {
                let floor = self.state.read().unwrap().last_record_timestamp;
                SignedGroupRecord {
                    hash,
                    seeds: Vec::new(),
                    timestamp: floor.map_or(1, |f| f + 1),
                    packet: None,
                }
            }

            fn generation(&self) -> blake3::Hash {
                current_group_hash(&self.state.read().unwrap())
            }

            /// Stop the network and bring it back from its saved config, as a daemon
            /// restart, a standby activation or a mobile re-enable rebuilds it.
            async fn restart(&mut self) {
                let registry = self.registry();
                assert!(registry.teardown_network_runtime(NETWORK).await);
                let saved = config::load_network(NETWORK)
                    .unwrap()
                    .expect("stopping keeps the network saved");
                assert!(
                    registry
                        .warm_resume_member_network(&saved, self.key.public())
                        .await
                        .expect("warm-resume the member network"),
                    "the member network resumes from its saved config"
                );
                self.state = Arc::clone(
                    &registry
                        .networks
                        .get(NETWORK)
                        .expect("network is live")
                        .state,
                );
            }

            pub(in crate::daemon::mesh) async fn finish(self) {
                self.daemon.shutdown_and_close().await;
            }
        }

        fn laptop(identity: EndpointId) -> Member {
            Member {
                hostname: Some("laptop".to_string()),
                ..Member::for_test(identity)
            }
        }

        /// A member learned from a record gets its `.ray` name and its lazy-dial route
        /// whichever path delivered the record. The poller and the fast path skipped
        /// both, and a later trigger saw "already converged" and never repaired it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn applying_a_record_publishes_dns_and_routes() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let peer = SecretKey::generate().public();
            let (blob, hash) = fx.blob_with(|m| m.add(laptop(peer))).await;
            let record = fx.newer_record(hash);

            let outcome = fx.commit(&record, blob).await;

            assert_eq!(outcome, ReconvergeOutcome::Applied);
            let v6 = derive_ipv6(&peer);
            assert_eq!(
                registry
                    .dns
                    .hostname_table
                    .read()
                    .await
                    .get(NETWORK)
                    .and_then(|hosts| hosts.get("laptop"))
                    .copied(),
                Some(v6)
            );
            assert!(registry.route_map.resolve_v6(&v6).is_some());
            assert_eq!(
                fx.state.read().unwrap().last_record_timestamp,
                Some(record.timestamp)
            );
            fx.finish().await;
        }

        /// A record older than the last one applied is refused before anything is
        /// fetched. The poller had no floor, so a relay serving an old copy rolled the
        /// roster back.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn an_older_record_is_refused_on_every_path() {
            let fx = MemberFixture::start().await;
            fx.state.write().unwrap().last_record_timestamp = Some(1_000);
            let before = fx.generation();
            let (_, hash) = fx
                .blob_with(|m| m.add(laptop(SecretKey::generate().public())))
                .await;
            let record = SignedGroupRecord {
                hash,
                seeds: Vec::new(),
                timestamp: 500,
                packet: None,
            };

            let outcome = fx.apply(&record).await;

            assert_eq!(outcome, ReconvergeOutcome::Stale);
            assert_eq!(fx.generation(), before);
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, Some(1_000));
            fx.finish().await;
        }

        /// A blob that no longer lists this node is our removal, not a roster to adopt,
        /// whichever path fetched it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_blob_without_us_departs_instead_of_adopting() {
            let fx = MemberFixture::start().await;
            let me = fx.daemon.transport.endpoint.id();
            let coordinator = SecretKey::generate().public();
            let (blob, hash) = fx
                .blob_with(|m| {
                    m.remove(&me);
                    m.add(Member {
                        is_coordinator: true,
                        ..laptop(coordinator)
                    });
                })
                .await;
            let record = fx.newer_record(hash);

            let outcome = fx.commit(&record, blob).await;

            assert_eq!(outcome, ReconvergeOutcome::Departed);
            assert_ne!(fx.state.read().unwrap().converged_hash, Some(hash));
            fx.finish().await;
        }

        /// A renewal of the record we already hold fetches nothing but raises the replay
        /// floor, so an older record for a different roster is refused afterwards.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn renewing_the_current_record_raises_the_floor() {
            let fx = MemberFixture::start().await;
            let current = fx.generation();
            {
                let mut s = fx.state.write().unwrap();
                s.converged_hash = Some(current);
                s.last_record_timestamp = Some(10);
            }
            let renewal = rec(current, 50);
            let outcome = fx.apply(&renewal).await;
            assert_eq!(outcome, ReconvergeOutcome::Current);
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, Some(50));

            let (_, other) = fx
                .blob_with(|m| m.add(laptop(SecretKey::generate().public())))
                .await;
            let older = rec(other, 30);
            let outcome = fx.apply(&older).await;
            assert_eq!(outcome, ReconvergeOutcome::Stale);
            assert_eq!(fx.generation(), current);
            fx.finish().await;
        }

        /// A resumed member starts with no floor, and the first record naming the blob
        /// it holds sets one. Without that, a kicked member could replay an older record
        /// for another roster over the mesh and roll the network back.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn the_first_current_record_sets_the_floor_of_a_resumed_member() {
            let fx = MemberFixture::start().await;
            let current = fx.generation();
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, None);
            let renewal = rec(current, 5);
            let outcome = fx.apply(&renewal).await;
            assert_eq!(outcome, ReconvergeOutcome::Current);
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, Some(5));

            let (_, other) = fx
                .blob_with(|m| m.add(laptop(SecretKey::generate().public())))
                .await;
            let older = rec(other, 1);
            let outcome = fx.apply(&older).await;
            assert_eq!(outcome, ReconvergeOutcome::Stale);
            assert_eq!(fx.generation(), current);
            fx.finish().await;
        }

        /// The member reconverge worker judges the record with the certificate the
        /// device holds when it runs. It kept the one it started with, so a device
        /// paired after that never noticed its primary nullifying it on this path.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn the_reconverge_worker_follows_a_later_pairing() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let device = registry.transport.endpoint.id();
            let primary = SecretKey::generate();
            // A network of its own, so the fixture's poller never sees its record.
            let key = SecretKey::generate();
            let mut group = fx.state.read().unwrap().group.clone();
            group.members.add(Member {
                is_coordinator: true,
                ..laptop(primary.public())
            });
            group.nullifiers.insert(device);
            let mut held = NetworkState::new(group, key.public(), NETWORK);
            held.refresh_snapshot();
            let hash = held.converged_hash.expect("a refreshed state has a hash");
            let record = dht::encode_network_record(&key, &hash, &[]).expect("sign the record");
            dht::publish_record(&registry.transport.pkarr, &record)
                .await
                .expect("publish the record");
            let notify = Arc::new(tokio::sync::Notify::new());
            let cancel = CancellationToken::new();
            let worker = spawn_reconverge_worker(
                Arc::clone(&notify),
                cancel.clone(),
                Arc::new(RwLock::new(held)),
                NETWORK.to_string(),
                Arc::clone(&registry),
                key.public(),
            );

            let cert = control::DeviceCert::create(&primary, &device, 1);
            crate::identity::store_device_cert(&cert).expect("pair the device");
            notify.notify_one();

            tokio::time::timeout(Duration::from_secs(10), async {
                while crate::identity::load_device_cert()
                    .expect("read the device cert")
                    .is_some()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the nullified device unpairs itself");
            cancel.cancel();
            worker.await.expect("the worker ends with its token");
            fx.finish().await;
        }

        /// An older signed record that drops this node changes nothing: membership and
        /// the saved network survive, whether it is refused before the fetch or after.
        /// A newer one is our removal and forgets the saved network.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn an_older_removal_keeps_membership_and_the_saved_network() {
            let fx = MemberFixture::start().await;
            let me = fx.daemon.transport.endpoint.id();
            fx.state.write().unwrap().last_record_timestamp = Some(20);
            let (blob, hash) = fx
                .blob_with(|m| {
                    m.remove(&me);
                })
                .await;
            let older = SignedGroupRecord {
                hash,
                seeds: Vec::new(),
                timestamp: 19,
                packet: None,
            };

            let outcome = fx.apply(&older).await;
            assert_eq!(outcome, ReconvergeOutcome::Stale);
            let outcome = fx.commit(&older, blob.clone()).await;
            assert_eq!(outcome, ReconvergeOutcome::Superseded);
            assert!(fx.state.read().unwrap().group.members.is_member(&me));
            assert!(config::load_network(NETWORK).unwrap().is_some());
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, Some(20));

            let newer = SignedGroupRecord {
                timestamp: 21,
                ..older
            };
            let outcome = fx.commit(&newer, blob).await;
            assert_eq!(outcome, ReconvergeOutcome::Departed);
            tokio::time::timeout(Duration::from_secs(3), async {
                while config::load_network(NETWORK).unwrap().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the confirmed removal deletes the saved network");
            fx.finish().await;
        }

        /// A restart rebuilds the network from its saved config, replay floor
        /// included. The floor was kept in memory only, so after a restart any old
        /// record read as newer, and one from before this node joined, which anyone
        /// holding the network id can hand over the mesh, deleted the saved network.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_restart_keeps_refusing_an_old_record_that_drops_us() {
            let mut fx = MemberFixture::start().await;
            let me = fx.daemon.transport.endpoint.id();
            let (without_us, old_hash) = fx
                .blob_with(|m| {
                    m.remove(&me);
                })
                .await;
            let old = rec(old_hash, 10);
            let (current_blob, current_hash) = fx
                .blob_with(|m| m.add(laptop(SecretKey::generate().public())))
                .await;
            let current = rec(current_hash, 20);
            let outcome = fx.commit(&current, current_blob).await;
            assert_eq!(outcome, ReconvergeOutcome::Applied);

            fx.restart().await;

            assert_eq!(fx.state.read().unwrap().last_record_timestamp, Some(20));
            let outcome = fx.apply(&old).await;
            assert_eq!(outcome, ReconvergeOutcome::Stale);
            let outcome = fx.commit(&old, without_us).await;
            assert_eq!(outcome, ReconvergeOutcome::Superseded);
            assert!(fx.state.read().unwrap().group.members.is_member(&me));
            assert!(config::load_network(NETWORK).unwrap().is_some());
            fx.finish().await;
        }

        /// With no floor yet, as on the first start of a config from an older build,
        /// a record handed over the mesh cannot remove this node. The same record
        /// resolved from the relay still can.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_mesh_record_cannot_remove_us_before_any_floor() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let server = BlobServer::start(&fx.daemon).await;
            let me = registry.transport.endpoint.id();
            assert_eq!(fx.state.read().unwrap().last_record_timestamp, None);
            let without_us = {
                let mut group = fx.state.read().unwrap().group.clone();
                group.members.remove(&me);
                group
            };
            let record = SignedGroupRecord {
                hash: server.serve(&without_us).await,
                seeds: vec![server.id()],
                timestamp: 10,
                packet: None,
            };

            let outcome = apply_group_record_from(
                &registry,
                NETWORK,
                &fx.state,
                &None,
                &record,
                RecordSource::Mesh,
            )
            .await;
            assert_eq!(outcome, ReconvergeOutcome::Unconfirmed);
            assert!(fx.state.read().unwrap().group.members.is_member(&me));
            assert!(config::load_network(NETWORK).unwrap().is_some());

            let outcome = fx.apply(&record).await;
            assert_eq!(outcome, ReconvergeOutcome::Departed);
            tokio::time::timeout(Duration::from_secs(3), async {
                while config::load_network(NETWORK).unwrap().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the relay-resolved removal deletes the saved network");
            server.finish().await;
            fx.finish().await;
        }

        /// A coordinator's kick is confirmed only by a record newer than the last one
        /// applied. A stale copy from before this node joined does not list it either,
        /// and taking that as the removal let the kick message alone delete the saved
        /// network.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_kick_is_confirmed_only_by_a_newer_record() {
            let fx = MemberFixture::start().await;
            let registry = fx.registry();
            let server = BlobServer::start(&fx.daemon).await;
            let me = registry.transport.endpoint.id();
            let without_us = {
                let mut group = fx.state.read().unwrap().group.clone();
                group.members.remove(&me);
                group
            };
            let hash = server.serve(&without_us).await;
            let packet = dht::encode_network_record(&fx.key, &hash, &[server.id()])
                .expect("sign the record");
            let ts = packet.timestamp().as_micros();
            // Set before the record is published, so the fixture's poller cannot
            // apply it either.
            fx.state.write().unwrap().last_record_timestamp = Some(ts + 1);
            dht::publish_record(&registry.transport.pkarr, &packet)
                .await
                .expect("publish the record");

            registry.confirm_kick_and_leave(NETWORK).await;
            assert!(registry.networks.contains_key(NETWORK));
            assert!(config::load_network(NETWORK).unwrap().is_some());

            fx.state.write().unwrap().last_record_timestamp = Some(ts - 1);
            registry.confirm_kick_and_leave(NETWORK).await;
            assert!(!registry.networks.contains_key(NETWORK));
            assert!(config::load_network(NETWORK).unwrap().is_none());
            server.finish().await;
            fx.finish().await;
        }

        /// A peer that only serves blobs, reachable from the fixture's daemon.
        struct BlobServer {
            router: Router,
            store: FsStore,
            _dir: tempfile::TempDir,
        }

        impl BlobServer {
            async fn start(daemon: &Daemon) -> Self {
                let dir = tempfile::tempdir().expect("temporary blob directory");
                let store = FsStore::load(dir.path()).await.expect("blob server store");
                let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
                    .relay_mode(iroh::RelayMode::Disabled)
                    .clear_ip_transports()
                    .bind_addr((Ipv4Addr::LOCALHOST, 0))
                    .expect("loopback address")
                    .bind()
                    .await
                    .expect("blob server endpoint");
                daemon
                    .transport
                    .warm_lookup
                    .add_endpoint_info(endpoint.addr());
                let router = Router::builder(endpoint)
                    .accept(iroh_blobs::protocol::ALPN, BlobsProtocol::new(&store, None))
                    .spawn();
                Self {
                    router,
                    store,
                    _dir: dir,
                }
            }

            fn id(&self) -> EndpointId {
                self.router.endpoint().id()
            }

            /// Store `group` where only this peer can serve it.
            async fn serve(&self, group: &GroupBlob) -> blake3::Hash {
                let bytes = crate::membership::canonical_group_bytes(group);
                self.store
                    .blobs()
                    .add_slice(&bytes)
                    .await
                    .expect("store the blob");
                blake3::hash(&bytes)
            }

            async fn finish(self) {
                self.router.shutdown().await.expect("stop the blob server");
            }
        }

        /// A daemon that created `NETWORK` and so coordinates it, next to a second
        /// coordinator of the same network that only serves blobs. Holds the config lock
        /// and the config directory for as long as it lives.
        struct CoordinatorFixture {
            daemon: Arc<Daemon>,
            state: SharedNetworkState,
            key: SecretKey,
            second: BlobServer,
            _relay: Relay,
            _env: config::TestConfigDir,
        }

        impl CoordinatorFixture {
            #[allow(clippy::await_holding_lock)]
            async fn start() -> Self {
                let env = config::TestConfigDir::new();
                let relay = Relay::start().await;
                relay.configure();
                let daemon = build_headless(false).await.expect("headless daemon");
                let net = create(&daemon, NETWORK).await;
                let key = net
                    .network_secret_key
                    .expect("a created network holds its key");
                let state = Arc::clone(&daemon.registry.networks.get(NETWORK).expect("live").state);
                let second = BlobServer::start(&daemon).await;
                Self {
                    daemon,
                    state,
                    key,
                    second,
                    _relay: relay,
                    _env: env,
                }
            }

            /// The edit the second coordinator authors: the live roster plus itself as
            /// a coordinator, stored where only the second coordinator can serve it.
            async fn second_coordinators_edit(&self) -> blake3::Hash {
                let group = {
                    let mut group = self.state.read().unwrap().group.clone();
                    group.members.add(Member {
                        is_coordinator: true,
                        ..laptop(self.second.id())
                    });
                    group
                };
                self.second.serve(&group).await
            }

            fn signed_by_second(&self, hash: blake3::Hash) -> SignedPacket {
                dht::encode_network_record(&self.key, &hash, &[self.second.id()])
                    .expect("sign the second coordinator's record")
            }

            async fn finish(self) {
                self.second.finish().await;
                self.daemon.shutdown_and_close().await;
            }
        }

        /// A coordinator learns an edit another coordinator published from its own
        /// group poller, with no `MemberSync` or `BlobUpdated` to prompt it. Created
        /// and restored coordinators ran no poller, so they missed such an edit until
        /// a trigger happened to reach them.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_polls_an_edit_another_coordinator_published() {
            let fx = CoordinatorFixture::start().await;
            let edit = fx.second_coordinators_edit().await;
            let record = fx.signed_by_second(edit);
            dht::publish_record(&fx.daemon.registry.transport.pkarr, &record)
                .await
                .expect("the second coordinator publishes");

            let converged = tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    if fx.state.read().unwrap().converged_hash == Some(edit) {
                        break;
                    }
                    // Cut the poll interval short; the poller does the resolve.
                    fx.daemon.registry.poll_nudge.notify_waiters();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(converged.is_ok(), "the poller never applied the edit");
            assert!(
                fx.state
                    .read()
                    .unwrap()
                    .group
                    .members
                    .is_member(&fx.second.id())
            );
            fx.finish().await;
        }

        /// A record signed before this coordinator's own latest publish is stale, even
        /// though it names a blob this node does not hold and can fetch. A coordinator
        /// kept no floor, so once it polled its own record, a relay serving an older
        /// copy would roll back its edit and the publisher would sign the rollback.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_refuses_a_record_older_than_its_own_publish() {
            let fx = CoordinatorFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            let edit = fx.second_coordinators_edit().await;
            let stale = fx.signed_by_second(edit);
            let own = fx
                .state
                .read()
                .unwrap()
                .converged_hash
                .expect("a created network has a converged hash");
            assert!(
                registry
                    .publish_group_hash(NETWORK, &fx.key, own, &fx.state)
                    .await
                    .is_some(),
                "the coordinator republishes after the stale record was signed"
            );

            let record = SignedGroupRecord {
                hash: edit,
                seeds: vec![fx.second.id()],
                timestamp: stale.timestamp().as_micros(),
                packet: None,
            };
            let outcome = apply_group_record(&registry, NETWORK, &fx.state, &None, &record).await;

            assert_eq!(outcome, ReconvergeOutcome::Stale);
            assert_eq!(fx.state.read().unwrap().converged_hash, Some(own));
            fx.finish().await;
        }

        /// The record a coordinator hands a reconnecting member is the one it last
        /// published, timestamp included. It used to sign a fresh one, which outranks
        /// a newer edit another coordinator published that this one has not applied
        /// yet: the member took the older roster and then refused the edit as stale.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_hands_out_the_record_it_published() {
            let fx = CoordinatorFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            let own = fx
                .state
                .read()
                .unwrap()
                .converged_hash
                .expect("a created network has a converged hash");
            let published = registry
                .publish_group_hash(NETWORK, &fx.key, own, &fx.state)
                .await
                .expect("the coordinator publishes its roster");
            let edit = fx.signed_by_second(fx.second_coordinators_edit().await);

            let handed = registry
                .current_signed_record(NETWORK)
                .await
                .expect("a coordinator holds a published record");

            let packet = dht::verify_network_record(&handed.packet, fx.key.public())
                .expect("the handed record verifies");
            assert!(
                packet.timestamp() < edit.timestamp(),
                "the handed record outranks the other coordinator's newer edit"
            );
            assert!(handed.packet == published);
            fx.finish().await;
        }

        /// A coordinator whose floor moved past its own record, because another
        /// coordinator published the same roster later, hands out nothing: a member
        /// holding that later record would refuse its older copy on every reconnect.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_withholds_a_record_older_than_its_floor() {
            let fx = CoordinatorFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            let own = fx
                .state
                .read()
                .unwrap()
                .converged_hash
                .expect("a created network has a converged hash");
            let published = registry
                .publish_group_hash(NETWORK, &fx.key, own, &fx.state)
                .await
                .expect("the coordinator publishes its roster");
            let published_ts = dht::verify_network_record(&published, fx.key.public())
                .expect("the published record verifies")
                .timestamp()
                .as_micros();
            assert!(registry.current_signed_record(NETWORK).await.is_some());

            fx.state.write().unwrap().last_record_timestamp = Some(published_ts + 1);
            assert!(registry.current_signed_record(NETWORK).await.is_none());
            fx.finish().await;
        }

        /// Two coordinators renew the same roster in turn. Once the other one renews
        /// last, its record is the one to hand out: with nothing to hand out, a direct
        /// link refused its own peer until this node's next renewal.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_hands_out_another_coordinators_later_renewal() {
            let fx = CoordinatorFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            let own = fx
                .state
                .read()
                .unwrap()
                .converged_hash
                .expect("a created network has a converged hash");
            let published = registry
                .publish_group_hash(NETWORK, &fx.key, own, &fx.state)
                .await
                .expect("the coordinator publishes its roster");
            let renewal = fx.signed_by_second(own);
            let published = dht::verify_network_record(&published, fx.key.public())
                .expect("the published record verifies");
            assert!(renewal.timestamp() > published.timestamp());

            let outcome = apply_group_record(
                &registry,
                NETWORK,
                &fx.state,
                &None,
                &SignedGroupRecord::from_packet(&renewal).expect("the renewal decodes"),
            )
            .await;

            assert_eq!(outcome, ReconvergeOutcome::Current);
            let handed = registry
                .current_signed_record(NETWORK)
                .await
                .expect("a coordinator holds the latest record for its roster");
            assert_eq!(handed.packet, renewal.as_bytes());
            fx.finish().await;
        }

        /// An edit adopted from another coordinator comes with the record that signed
        /// it, so there is no gap until this node publishes the new roster itself.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[allow(clippy::await_holding_lock)]
        async fn a_coordinator_hands_out_the_record_of_an_edit_it_adopted() {
            let fx = CoordinatorFixture::start().await;
            let registry = Arc::clone(&fx.daemon.registry);
            let hash = fx.second_coordinators_edit().await;
            let edit = fx.signed_by_second(hash);
            let floor = fx.state.read().unwrap().last_record_timestamp;
            assert!(record_is_newer(edit.timestamp().as_micros(), floor));

            let outcome = apply_group_record(
                &registry,
                NETWORK,
                &fx.state,
                &None,
                &SignedGroupRecord::from_packet(&edit).expect("the edit decodes"),
            )
            .await;

            assert_eq!(outcome, ReconvergeOutcome::Applied);
            let handed = registry
                .current_signed_record(NETWORK)
                .await
                .expect("a coordinator holds the record of the roster it adopted");
            assert_eq!(handed.hash, hash);
            assert_eq!(handed.packet, edit.as_bytes());
            fx.finish().await;
        }
    }
}
