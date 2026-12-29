//! The member list, the approved list and the published hash of a network
//! change under one lock.

use super::*;

/// Project a roster's `Member`s into the persistable `config::MemberEntry` form
/// (drops the runtime-only `user_identity`/`device_cert`/`collision_index`).
pub(crate) fn to_member_entries<'a>(
    members: impl IntoIterator<Item = &'a Member>,
) -> Vec<config::MemberEntry> {
    members
        .into_iter()
        .map(|m| config::MemberEntry {
            identity: m.identity,
            is_coordinator: m.is_coordinator,
            hostname: m.hostname.clone(),
        })
        .collect()
}

/// Project approved entries into the persistable `config::ApprovedConfigEntry`.
pub(crate) fn to_approved_entries<'a>(
    approved: impl IntoIterator<Item = &'a ApprovedEntry>,
) -> Vec<config::ApprovedConfigEntry> {
    approved
        .into_iter()
        .map(|a| config::ApprovedConfigEntry {
            identity: a.identity,
            hostname: a.hostname.clone(),
        })
        .collect()
}

#[derive(Clone)]
pub(super) struct GroupSnapshot {
    pub(super) hash: blake3::Hash,
    pub(super) msgpack_bytes: Vec<u8>,
}

/// A per-network state cell shared (read-mostly) across the accept handlers,
/// publisher, poller, and cleanup tasks for that network.
pub(crate) type SharedNetworkState = Arc<RwLock<NetworkState>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingSnapshotDurability {
    pub(super) hash: blake3::Hash,
    /// Whether the exact generation came from a verified published record.
    pub(super) published: bool,
}

pub(crate) struct NetworkState {
    /// What the signed group blob carries, exactly as this node would publish
    /// it: [`Self::refresh_snapshot`] encodes it as is.
    ///
    /// On a coordinator it is what it publishes; on a member it is what it last
    /// adopted from a verified blob. In it:
    /// - `name` is the network's own name, which a local join alias must not
    ///   replace, because a later promotion may make this node a publisher.
    /// - `suggested_firewall` holds the coordinator's suggested rules (keyed by
    ///   subject hostname, `*` for every node); a member materializes rules from
    ///   it.
    /// - `reusable_keys` are the join keys (keyed by hex `blake3(secret)`) that
    ///   any network-key holder validates redemptions against, reloaded on every
    ///   reconverge so any admin can admit and revocation propagates.
    /// - `nullifiers` are device keys nullified on this network (`ray unpair`).
    ///   A coordinator seeds them from its persisted `revoked_devices` and drops
    ///   nullified devices from `members`; a member adopts them on reconverge.
    ///   Admission, `MeshHello` and prune reject a cert whose device is listed.
    pub(super) group: GroupBlob,
    pub(super) snapshot: Option<GroupSnapshot>,
    /// Serializes durable snapshot-pointer updates with DHT publication for this
    /// network. Clone the Arc under the state read lock, then await it separately.
    pub(super) snapshot_commit: Arc<AsyncMutex<()>>,
    /// Terminal even if an older snapshot commit is still in flight.
    pub(super) destroyed: bool,
    /// The hash of the signed record this state is converged on, which is not
    /// always the hash of [`Self::snapshot`].
    ///
    /// The snapshot is *our* encoding of the group, and on a coordinator that is
    /// exactly what it publishes, so the two agree. On a member they need not:
    /// applying a fetched blob re-encodes it from local state, and a publisher on
    /// a build whose `Member` has a different field set (or the map encoding that
    /// preceded the compact one, which rmp-serde still reads) produces bytes ours
    /// cannot reproduce. Comparing the record against the snapshot hash then says
    /// "a different blob" forever: every poll refetches and reapplies, and the
    /// steady-state work on the converged branch (the self-nullify check, a
    /// pending rename, the exit-offer sync) never runs at all.
    ///
    /// So convergence is tracked as what we last accepted, and the snapshot stays
    /// what we would publish.
    pub(super) converged_hash: Option<blake3::Hash>,
    /// The current generation's config rename may have landed but its durability
    /// barrier failed. No generation can be published or welcomed until an exact
    /// retry succeeds; durably persisting a newer current generation supersedes
    /// and clears an older ambiguity.
    pub(super) unconfirmed_durable_hash: Option<PendingSnapshotDurability>,
    pub(super) network_secret_key: Option<SecretKey>,
    pub(super) network_public_key: EndpointId,
    /// Local config/runtime alias used to index this network on this device.
    pub(super) network_name: String,
    /// Access mode (open auto-admits; restricted gates unknown joiners). Only the
    /// coordinator's accept path consults this; members default to `Restricted`.
    pub(super) mode: GroupMode,
    /// Author timestamp (microseconds since the epoch) of the most recent signed
    /// pkarr record applied to this state, and the floor every later one has to
    /// clear.
    ///
    /// A signature proves who wrote a record, never when: an old record for this
    /// network stays valid forever and its hash differs from the current one, so
    /// hash inequality alone reads a rollback as a change and applies it. That
    /// re-seats kicked members, restores devices the blob nullified, and reverts
    /// the suggested firewall, and the record it takes is one the DHT served
    /// publicly to anyone holding the room id. The timestamp lives inside the
    /// signed bytes (`SignedPacket::timestamp`), so it cannot be edited to clear
    /// the floor, and ordering on it is what pkarr relays themselves do.
    ///
    /// Saved with the network (`NetworkConfig::last_record_timestamp`) whenever
    /// it rises and seeded from there when a state is rebuilt from config. A
    /// restart that started open would take any old record anyone replays over
    /// the mesh, and one from before we joined does not list us, so it deletes
    /// the network. `None` remains for a network that never had a record set it
    /// (a config from an older build, a legacy join); there a mesh record cannot
    /// remove us, only a relay-resolved one can.
    pub(super) last_record_timestamp: Option<u64>,
    /// The latest record this node published or applied, as signed, whichever
    /// coordinator signed it. A coordinator hands it to a reconnecting member
    /// rather than signing a fresh one: a fresh timestamp would outrank a newer
    /// edit another coordinator published that this one has not applied yet, and
    /// the member would then refuse that edit as stale. Set through
    /// [`Self::retain_record`].
    pub(super) latest_record: Option<SignedPacket>,
    /// Materialized suggested rules awaiting manual `ray firewall accept` on a
    /// node that did not opt into `--auto-accept-firewall`. Empty when
    /// auto-accepting.
    pub(super) pending_suggestions: Vec<firewall::FirewallRule>,
    /// Join requests and undelivered denials on a closed network (coordinator
    /// only, in-memory, never persisted or published).
    pub(super) pending: HashMap<EndpointId, PendingJoin>,
}

/// A join request and its undelivered operator decision on a closed network.
pub(crate) struct PendingJoin {
    pub(crate) denied: bool,
    pub(crate) hostname: Option<String>,
    pub(crate) device_cert: Option<control::DeviceCert>,
    pub(crate) requested_at: Instant,
}

impl NetworkState {
    /// A restricted-mode state with no snapshot, secret key or pending work.
    /// Callers override fields with struct update syntax and call
    /// `refresh_snapshot` when they need a published generation.
    pub(crate) fn new(group: GroupBlob, network_public_key: EndpointId, name: &str) -> Self {
        Self {
            group,
            snapshot: None,
            snapshot_commit: Arc::new(AsyncMutex::new(())),
            destroyed: false,
            converged_hash: None,
            unconfirmed_durable_hash: None,
            network_secret_key: None,
            network_public_key,
            network_name: name.to_string(),
            mode: GroupMode::Restricted,
            pending_suggestions: Vec::new(),
            pending: HashMap::new(),
            last_record_timestamp: None,
            latest_record: None,
        }
    }

    /// Snapshot the current member roster as an owned `Vec` (the members map is
    /// the single source of truth; callers take a copy to release the lock).
    pub(crate) fn roster(&self) -> MemberList {
        self.group.members.clone()
    }

    /// Snapshot the current approved-but-not-yet-joined entries as an owned `Vec`.
    pub(super) fn approved_snapshot(&self) -> ApprovedList {
        self.group.approved.clone()
    }

    /// Hostnames currently claimed by other members (excluding `except`), used to
    /// resolve a rename/join collision against the roster.
    pub(super) fn taken_hostnames(&self, except: EndpointId) -> Vec<String> {
        self.group
            .members
            .iter()
            .filter(|m| m.identity != except)
            .filter_map(|m| m.hostname.clone())
            .collect()
    }

    pub(super) fn refresh_snapshot(&mut self) {
        self.pending.retain(|identity, _| {
            !self.group.members.is_member(identity) && !self.group.approved.is_approved(identity)
        });
        let bytes = canonical_group_bytes(&self.group);
        let hash = blake3::hash(&bytes);
        self.snapshot = Some(GroupSnapshot {
            hash,
            msgpack_bytes: bytes,
        });
        // Our own encoding is by definition what we are converged on. An apply
        // from a fetched blob overwrites this with the record's hash right after,
        // since that is the one the network agreed on.
        self.converged_hash = Some(hash);
    }

    /// Whether a signed record naming `signed` is one this state has not applied.
    ///
    /// The single answer to "do we need to reconverge", for the group poller and
    /// the trigger-driven path alike. It exists as a method because those two open
    /// -coded the same comparison against different fields and drifted: one moved
    /// to [`Self::converged_hash`] and the other kept reading the snapshot's,
    /// which is our own re-encoding and need not equal what the publisher wrote.
    /// A member whose bytes differ then treats every poll as a change, forever.
    ///
    /// The network-key-signed pkarr record is the sole authority: `signed` is the
    /// hash it commits to. Peer control messages (`MemberSync`, `BlobUpdated`) are
    /// payload-free triggers, so no peer-supplied value is ever fetched or applied.
    pub(crate) fn needs_reconverge(&self, signed: blake3::Hash) -> bool {
        self.converged_hash != Some(signed)
    }

    /// Keep `packet`, a verified record this state published or applied, to hand
    /// on, unless one at least as new is already held.
    pub(crate) fn retain_record(&mut self, packet: &SignedPacket) {
        if self
            .latest_record
            .as_ref()
            .is_none_or(|held| held.timestamp() < packet.timestamp())
        {
            self.latest_record = Some(packet.clone());
        }
    }
}

/// Runtime state for one active network. Created when a network is joined,
/// created, or reconnected; dropped (after `cancel`ling and awaiting `tasks`)
/// when the network is left, nuked or renamed. Standby keeps it.
pub struct NetworkHandle {
    pub(super) name: String,
    pub(super) network_key: EndpointId,
    pub(super) role: NetworkRole,
    pub(super) state: SharedNetworkState,
    /// DHT republish trigger; `Some` only on the coordinator (the sole publisher).
    /// Lets `set_hostname` re-publish the group blob on a coordinator self-rename.
    pub(super) dht_notify: Option<Arc<Notify>>,
    /// Child of the daemon `shutdown_token`. Cancelling it stops this network's
    /// background tasks (reconnect loop, group poller, publisher, peer readers)
    /// without affecting the rest of the daemon.
    pub(super) cancel: CancellationToken,
    /// Background tasks owned by this network, awaited on teardown.
    pub(super) tasks: Vec<JoinHandle<()>>,
    /// Serializes invite-ledger reads/writes (mint, redeem, revoke) so concurrent
    /// joins can't double-burn a single-use invite (TOCTOU on the toml file).
    /// Shared with this network's [`CoordinatorAcceptState`].
    pub(super) invite_lock: Arc<AsyncMutex<()>>,
    /// Set when this network's signed record advertises a mesh protocol version
    /// this build does not speak. The handle exists because the roster blob is
    /// not version-gated and registers fine; every dial on it is refused by the
    /// versioned ALPN, so the flag is what stops `ray status` from showing the
    /// network as healthy. Cleared by construction: the restore loop replaces
    /// the whole handle once the coordinator republishes at a version we speak.
    pub(super) incompatible: Option<MeshVersionMismatch>,
}

/// Map key-holding status to a [`NetworkRole`].
///
/// A node that holds the per-network secret key (original coordinator or one
/// promoted via `ray admin add`) runs as `Coordinator`; all other nodes run
/// as `Member`.
pub(super) fn role_for_key_holder(holds_network_key: bool) -> NetworkRole {
    if holds_network_key {
        NetworkRole::Coordinator
    } else {
        NetworkRole::Member
    }
}

/// Whether an `AdminGrant`'s key is genuinely this network's key.
///
/// Self-authenticating admission of the granted key: we adopt it only if its
/// public half equals the network pubkey. An attacker who does not already hold
/// the real secret cannot forge a key that passes, so a forged `AdminGrant`
/// from a non-coordinator member is rejected without any roster lookup (and so
/// without depending on reconverge timing for the granter's `is_coordinator`
/// flag, which a sender-identity check would).
pub(super) fn admin_grant_key_valid(secret_key: [u8; 32], net_pubkey: EndpointId) -> bool {
    SecretKey::from(secret_key).public() == net_pubkey
}

#[cfg(test)]
mod tests {
    mod network_state {
        use super::super::*;
        use crate::config::TestConfigDir;
        use crate::daemon::testing::{make_network_state, seated};

        #[test]
        fn local_network_alias_never_rewrites_the_signed_group_name() {
            let state = make_network_state();
            let bytes = {
                let mut state = state.write().unwrap();
                state.network_name = "my-local-alias".to_string();
                state.group.name = Some("signed-network-name".to_string());
                state.refresh_snapshot();
                state.snapshot.as_ref().unwrap().msgpack_bytes.clone()
            };

            let blob = crate::membership::decode_group_blob(&bytes).unwrap();
            assert_eq!(blob.name.as_deref(), Some("signed-network-name"));
        }

        #[test]
        fn roster_refresh_clears_requests_approved_by_another_coordinator() {
            let state = make_network_state();
            let mut state = state.write().unwrap();
            let approved = SecretKey::from_bytes(&[41; 32]).public();
            let joined = SecretKey::from_bytes(&[42; 32]).public();
            let waiting = SecretKey::from_bytes(&[43; 32]).public();
            for identity in [approved, joined, waiting] {
                state.pending.insert(
                    identity,
                    PendingJoin {
                        denied: false,
                        hostname: None,
                        device_cert: None,
                        requested_at: Instant::now(),
                    },
                );
            }
            state
                .group
                .approved
                .approve(ApprovedEntry::for_test(approved));
            state.group.members.add(seated(joined));
            state.refresh_snapshot();
            assert_eq!(state.pending.len(), 1);
            assert!(state.pending.contains_key(&waiting));
        }

        /// Convergence is tracked as the hash we accepted, not the hash of our own
        /// re-encoding, and the two differ whenever the publisher writes bytes we
        /// would not.
        ///
        /// The case that produces it is an upgrade: rmp-serde reads a struct from a
        /// map as well as an array, so a node on this build converges fine from a
        /// coordinator still writing the old named blob, and then re-encodes it
        /// compactly. Comparing the record against the snapshot hash there says "a
        /// different blob" on every poll forever, which refetches, reapplies, and
        /// skips the converged branch's steady-state work (self-nullify check,
        /// pending rename, exit-offer sync) for as long as the skew lasts.
        #[test]
        fn convergence_is_tracked_as_the_hash_we_accepted() {
            let state = make_network_state();
            let mut s = state.write().unwrap();
            let member_id = SecretKey::from_bytes(&[9u8; 32]).public();
            s.group.members = MemberList::from(vec![seated(member_id)]);
            s.refresh_snapshot();

            // The mismatch this exists for needs no version skew: `network_name` is
            // hashed into the blob and is a *local* string, so a member that joined
            // with `ray join <code> --name <alias>` re-encodes a name the coordinator
            // never published and can never match its record.
            let published = canonical_group_bytes(&GroupBlob {
                members: s.group.members.clone(),
                approved: s.group.approved.clone(),
                suggested_firewall: s.group.suggested_firewall.clone(),
                name: Some("what the coordinator published".into()),
                reusable_keys: s.group.reusable_keys.clone(),
                nullifiers: s.group.nullifiers.clone(),
            });
            assert_ne!(
                blake3::hash(&published),
                s.snapshot.as_ref().unwrap().hash,
                "a local alias alone puts our re-encoding out of step with the record"
            );

            // Our own encoding is what we are converged on, so a coordinator (which
            // publishes exactly these bytes) sees the two agree.
            let ours = s.snapshot.as_ref().unwrap().hash;
            assert_eq!(s.converged_hash, Some(ours));

            // Applying a record whose bytes we cannot reproduce: the snapshot stays
            // what we would publish, and convergence follows the record.
            let published = blake3::hash(b"the publisher's bytes, not ours");
            s.converged_hash = Some(published);
            assert_eq!(
                s.snapshot.as_ref().unwrap().hash,
                ours,
                "the snapshot is still our own encoding, which is what we would publish"
            );

            // The decision every caller actually makes. This is the assertion that
            // fails if `needs_reconverge` reads the snapshot: polling the record we
            // just applied has to read as converged, or the poller refetches and
            // reapplies the whole roster on every tick for as long as the two
            // encodings differ.
            assert!(
                !s.needs_reconverge(published),
                "the record we applied is not a change"
            );
            assert!(
                s.needs_reconverge(blake3::hash(b"a genuinely newer blob")),
                "a record we have not applied still is one"
            );
        }

        /// A hostname that cannot be saved is reported, and the running network
        /// keeps its old name instead of drifting from the saved config.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn set_hostname_reports_a_failed_save() {
            let env = TestConfigDir::new();
            let daemon = build_headless(false).await.unwrap();
            let state = make_network_state();
            let me = daemon.transport.endpoint.id();
            state.write().unwrap().group.members.add(seated(me));
            let network_key = state.read().unwrap().network_public_key;
            daemon.registry.networks.insert(
                "test-net".into(),
                NetworkHandle {
                    name: "test-net".into(),
                    network_key,
                    role: NetworkRole::Member,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            // A directory where the network's file belongs makes the save fail.
            std::fs::create_dir_all(env.dir.path().join("networks/test-net.toml")).unwrap();
            let before = state
                .read()
                .unwrap()
                .group
                .members
                .get(&me)
                .unwrap()
                .hostname
                .clone();
            let reply = daemon.set_hostname("test-net", "renamed").await;
            assert!(reply.is_err(), "{reply:?}");
            assert_eq!(
                state
                    .read()
                    .unwrap()
                    .group
                    .members
                    .get(&me)
                    .unwrap()
                    .hostname,
                before
            );
            daemon.registry.networks.remove("test-net");
            daemon.shutdown_and_close().await;
        }

        #[test]
        fn holds_key_implies_coordinator_role() {
            assert_eq!(role_for_key_holder(true), NetworkRole::Coordinator);
            assert_eq!(role_for_key_holder(false), NetworkRole::Member);
        }
    }

    mod admin_grant {
        use super::super::*;

        #[test]
        fn admin_grant_key_accepted_only_when_public_matches_network() {
            // The real network key: its public half is the network pubkey.
            let net_secret = SecretKey::from({
                let mut b = [0u8; 32];
                b[0] = 42;
                b
            });
            let net_pubkey = net_secret.public();

            // A genuine grant carries the real secret → accepted.
            assert!(admin_grant_key_valid(net_secret.to_bytes(), net_pubkey));

            // A forged grant carries an attacker-chosen key whose public half does
            // not match the network pubkey → rejected (no roster lookup needed).
            let forged = SecretKey::from({
                let mut b = [0u8; 32];
                b[0] = 7;
                b
            });
            assert!(!admin_grant_key_valid(forged.to_bytes(), net_pubkey));
        }
    }
}
