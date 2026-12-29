//! The shared apply routine, run on a real headless daemon that holds a network
//! as a plain member or as one of its coordinators. The blob fetch needs a
//! serving peer, so most member tests hand a verified blob straight to
//! `commit_group_blob`, the half of the routine every source of records goes
//! through after the fetch. The coordinator tests run a second coordinator that
//! serves its blob.

use iroh::SecretKey;
use iroh::protocol::Router;
use iroh_dns::pkarr::SignedPacket;

use super::*;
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
        config::save_network(&config::NetworkConfig {
            network_public_key: Some(key.public()),
            last_group_hash: Some(hash),
            last_group_hash_published: true,
            my_hostname: Some("test-node".to_string()),
            ..config::empty_network_config(NETWORK)
        })
        .expect("save the member network");
        let saved = SavedMemberNetwork {
            name: NETWORK.to_string(),
            net_pubkey: key.public().to_string(),
            persisted_hostname: Some("test-node".to_string()),
            auto_accept_firewall: false,
            auto_accept_files: false,
            cached_hash: Some(hash),
            cached_is_published: true,
        };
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
        let blob = crate::membership::decode_group_blob(&bytes).expect("a canonical blob decodes");
        (blob, blake3::hash(&bytes))
    }

    /// Apply `record` through the same path the poller and the fast path share.
    async fn apply(&self, record: &SignedGroupRecord) -> ReconvergeOutcome {
        apply_group_record(
            &self.daemon.transport.endpoint,
            &self.registry(),
            NETWORK,
            &self.state,
            &None,
            record,
        )
        .await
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
        let net = config::load_network(NETWORK)
            .unwrap()
            .expect("stopping keeps the network saved");
        let saved = SavedMemberNetwork {
            name: NETWORK.to_string(),
            net_pubkey: self.key.public().to_string(),
            persisted_hostname: net.my_hostname,
            auto_accept_firewall: net.auto_accept_firewall,
            auto_accept_files: net.auto_accept_files,
            cached_hash: net.last_group_hash,
            cached_is_published: net.last_group_hash_published,
        };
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
    let mut held = NetworkState::for_test(group, key.public(), NETWORK);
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
        registry.transport.endpoint.clone(),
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
        &fx.daemon.transport.endpoint,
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
    let packet =
        dht::encode_network_record(&fx.key, &hash, &[server.id()]).expect("sign the record");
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
    let outcome = apply_group_record(
        &fx.daemon.transport.endpoint,
        &registry,
        NETWORK,
        &fx.state,
        &None,
        &record,
    )
    .await;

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
        &fx.daemon.transport.endpoint,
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
        &fx.daemon.transport.endpoint,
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
