//! Removal of roster entries: leave, disconnect and kick.

use std::time::Duration;

use super::accept_handler_tests::{hold_network, loopback_endpoint_on, test_registry};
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
    let (conn, _remote) = tokio::join!(
        local.connect(device.addr(), &alpn),
        async { device.accept().await.unwrap().await.unwrap() }
    );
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
