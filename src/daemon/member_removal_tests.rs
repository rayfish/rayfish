//! Removal of roster entries: leave, disconnect and kick.

use std::time::Duration;

use super::accept_handler_tests::{hold_network, loopback_endpoint_on, registry_on, test_registry};
use super::*;
use crate::config::TestConfigDir;
use crate::membership::test_id as id;

/// A coordinated `home` network seating a primary and its paired device.
fn paired_network(
    registry: &NetworkRegistry,
    primary: EndpointId,
    device: EndpointId,
) -> SharedNetworkState {
    registry.device_user_map.insert(device, primary);
    let mut paired = Member::for_test(device);
    paired.user_identity = Some(primary);
    hold_network(
        registry,
        "home",
        NetworkRole::Coordinator,
        vec![Member::for_test(primary), paired],
        vec![],
    )
}

/// Feed the supervisor one disconnect for `device`, holding a live connection.
async fn disconnect(
    registry: &Arc<NetworkRegistry>,
    local: &Endpoint,
    device: &Endpoint,
    reason: forward::CloseReason,
) {
    let alpn = transport::mesh_alpn();
    let (conn, _remote) = tokio::join!(local.connect(device.addr(), &alpn), async {
        device.accept().await.unwrap().await.unwrap()
    });
    let conn = conn.unwrap();
    let ipv6 = derive_ipv6(&device.id());
    registry.peers.add(ipv6, conn.clone(), device.id(), "home");
    let (tx, rx) = mpsc::channel(1);
    tx.send(forward::DisconnectEvent {
        endpoint_id: device.id(),
        ipv6,
        reason,
        conn_stable_id: Some(conn.stable_id()),
    })
    .await
    .unwrap();
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(10),
        Arc::clone(registry).run_connection_supervisor(rx, CancellationToken::new()),
    )
    .await
    .unwrap();
}

async fn mesh_endpoint() -> Endpoint {
    loopback_endpoint_on(Default::default(), vec![transport::mesh_alpn()]).await
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn leave_from_a_paired_device_removes_the_device() {
    let env = TestConfigDir::new();
    let (_endpoint, registry) = test_registry(env.dir.path()).await;
    let (primary, device) = (id(1), id(2));
    let state = paired_network(&registry, primary, device);

    registry.handle_member_leave("home", device).await;

    let state = state.read().unwrap();
    assert!(!state.group.members.is_member(&device));
    assert!(state.group.members.get(&primary).is_some());
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn leave_close_from_a_paired_device_removes_the_device() {
    let env = TestConfigDir::new();
    let (local, registry) = test_registry(env.dir.path()).await;
    let device = mesh_endpoint().await;
    let primary = id(1);
    let state = paired_network(&registry, primary, device.id());

    disconnect(&registry, &local, &device, forward::CloseReason::Left).await;

    let state = state.read().unwrap();
    assert!(state.group.members.get(&device.id()).is_none());
    assert!(state.group.members.get(&primary).is_some());
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn dropped_paired_device_is_aged_from_its_own_disconnect() {
    let env = TestConfigDir::new();
    let (local, registry) = test_registry(env.dir.path()).await;
    let device = mesh_endpoint().await;
    let primary = id(1);
    let state = paired_network(&registry, primary, device.id());
    // Keep the reconnect loop the drop starts from running.
    registry.shutdown_token.cancel();

    disconnect(&registry, &local, &device, forward::CloseReason::Transient).await;

    let state = state.read().unwrap();
    let last_seen = |id| state.group.members.get(&id).unwrap().last_seen;
    assert!(last_seen(device.id()).is_some());
    assert_eq!(last_seen(primary), None);
}

/// Dial `remote` on `home`, which answers the hello and finishes, as the member
/// handler of a removed peer does.
async fn dial_answering(registry: &Arc<NetworkRegistry>, remote: &Endpoint) -> bool {
    let network_key = registry.networks.get("home").unwrap().network_key;
    let target = DialTarget {
        network: "home".into(),
        network_key,
    };
    let (connected, _conn) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            registry.dial_peer_once(remote.id(), std::slice::from_ref(&target)),
            async {
                let conn = remote.accept().await.unwrap().await.unwrap();
                let (send, mut recv) = conn.accept_bi().await.unwrap();
                control::recv_frame(&mut recv).await.unwrap();
                drop(send);
                conn
            }
        )
    })
    .await
    .unwrap();
    connected
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn dial_does_not_route_a_peer_the_roster_dropped() {
    let env = TestConfigDir::new();
    let lookup = iroh::address_lookup::memory::MemoryLookup::new();
    let local = loopback_endpoint_on(lookup.clone(), vec![transport::mesh_alpn()]).await;
    let registry = registry_on(&local, env.dir.path()).await;
    let remote = mesh_endpoint().await;
    lookup.add_endpoint_info(remote.addr());
    hold_network(&registry, "home", NetworkRole::Coordinator, vec![], vec![]);

    assert!(!dial_answering(&registry, &remote).await);
    assert!(
        registry
            .peers
            .conn_for_ip(&derive_ipv6(&remote.id()))
            .is_none()
    );
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn reconnect_drops_only_networks_whose_roster_dropped_the_peer() {
    let env = TestConfigDir::new();
    let (_endpoint, registry) = test_registry(env.dir.path()).await;
    let (peer, user) = (id(1), id(2));
    registry.device_user_map.insert(peer, user);
    let role = || NetworkRole::Coordinator;
    hold_network(
        &registry,
        "seated",
        role(),
        vec![Member::for_test(peer)],
        vec![],
    );
    hold_network(
        &registry,
        "approved",
        role(),
        vec![],
        vec![ApprovedEntry::for_test(peer)],
    );
    hold_network(
        &registry,
        "by-user",
        role(),
        vec![Member::for_test(user)],
        vec![],
    );
    hold_network(&registry, "removed", role(), vec![], vec![]);

    let mut nets: Vec<SmolStr> = ["seated", "approved", "by-user", "removed", "not-live-yet"]
        .map(SmolStr::new)
        .to_vec();
    registry.retain_listed_networks(peer, &mut nets);

    assert_eq!(nets, ["seated", "approved", "by-user", "not-live-yet"]);
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn kick_drops_the_route_of_an_offline_member() {
    let env = TestConfigDir::new();
    let (_endpoint, registry) = test_registry(env.dir.path()).await;
    let peer = id(1);
    let state = hold_network(
        &registry,
        "home",
        NetworkRole::Coordinator,
        vec![Member::for_test(peer)],
        vec![],
    );
    registry.seed_route_map("home", &state.read().unwrap().roster());
    let target = IpAddr::V6(derive_ipv6(&peer));
    assert!(registry.resolve_route(target).is_some());

    remove_member_roster_only(&registry, "home", &state, peer).await;
    finalize_removal(&registry, "home", &state, &None, &[peer]).await;

    assert!(registry.resolve_route(target).is_none());
}

/// Coordinate `home` with `other` as a second, connected coordinator. Returns
/// `other`'s end of the connection.
async fn coordinate_with(
    registry: &NetworkRegistry,
    local: &Endpoint,
    other: &Endpoint,
) -> iroh::endpoint::Connection {
    let mut coordinator = Member::for_test(other.id());
    coordinator.is_coordinator = true;
    let state = hold_network(
        registry,
        "home",
        NetworkRole::Coordinator,
        vec![coordinator],
        vec![],
    );
    state.write().unwrap().network_secret_key = Some(SecretKey::from_bytes(&[1; 32]));
    let alpn = transport::mesh_alpn();
    let (conn, remote) = tokio::join!(local.connect(other.addr(), &alpn), async {
        other.accept().await.unwrap().await.unwrap()
    });
    let ip = derive_ipv6(&other.id());
    registry.peers.add(ip, conn.unwrap(), other.id(), "home");
    remote
}

/// The next control message on `conn` that carries invite state.
async fn invite_gossip(conn: &iroh::endpoint::Connection) -> ControlMsg {
    loop {
        let (_send, mut recv) = tokio::time::timeout(Duration::from_secs(10), conn.accept_bi())
            .await
            .unwrap()
            .unwrap();
        let control::FrameRead::Frame(frame) = control::recv_frame(&mut recv).await.unwrap() else {
            continue;
        };
        if matches!(
            frame.msg,
            ControlMsg::InviteShare { .. } | ControlMsg::InviteUsed { .. }
        ) {
            return frame.msg;
        }
    }
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn revoked_invite_is_burned_on_the_other_coordinator() {
    let env = TestConfigDir::new();
    let (local, registry) = test_registry(env.dir.path()).await;
    let other = mesh_endpoint().await;
    let coordinator_id = other.id();
    let remote = coordinate_with(&registry, &local, &other).await;

    let invite = registry
        .invite_create("home", 3600, None, false)
        .await
        .unwrap();
    // The other coordinator's ledger, under its own name in the same directory.
    let mut ledger = crate::invite::InviteStore::load("other-ledger").unwrap();
    let ControlMsg::InviteShare {
        id,
        secret_hash,
        expires,
    } = invite_gossip(&remote).await
    else {
        panic!("expected InviteShare");
    };
    let hash = String::from_utf8(secret_hash).unwrap();
    ledger.record_shared(id, hash, expires).unwrap();

    let IpcMessage::Ok { message } = registry.invite_revoke("home", &invite.id).await else {
        panic!("revoke failed");
    };
    assert!(message.contains("offline"), "{message}");
    let ControlMsg::InviteUsed { secret_hash } = invite_gossip(&remote).await else {
        panic!("expected InviteUsed");
    };
    ledger
        .burn_by_hash(&String::from_utf8(secret_hash).unwrap())
        .unwrap();
    let secret = crate::invite::decode_invite_code(&invite.code)
        .unwrap()
        .secret;
    assert!(ledger.redeem(&secret, coordinator_id).is_err());
}

/// The share carries no hostname, so another coordinator would let the holder
/// pick any name.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn hostname_bound_invite_is_not_shared() {
    let env = TestConfigDir::new();
    let (local, registry) = test_registry(env.dir.path()).await;
    let other = mesh_endpoint().await;
    let remote = coordinate_with(&registry, &local, &other).await;

    let bound = registry
        .invite_create("home", 3600, Some("db".into()), false)
        .await
        .unwrap();
    let plain = registry
        .invite_create("home", 3600, None, false)
        .await
        .unwrap();

    let ControlMsg::InviteShare { id, .. } = invite_gossip(&remote).await else {
        panic!("expected InviteShare");
    };
    assert_ne!(id, bound.id);
    assert_eq!(id, plain.id);
}
