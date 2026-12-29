//! Fixtures for tests that need a daemon's shared state. Every registry,
//! endpoint and network here is loopback-only and lives in a temporary folder,
//! so a test never reaches the network or the host's configuration.

use std::sync::Arc;

use super::*;

// Build a minimal NetworkState for use in test AcceptHandler construction.
pub(crate) fn make_network_state() -> SharedNetworkState {
    let net_secret = SecretKey::from_bytes(&[1u8; 32]);
    let net_pub = net_secret.public();
    Arc::new(RwLock::new(NetworkState::new(
        GroupBlob {
            name: Some("test-net".to_string()),
            ..Default::default()
        },
        net_pub,
        "test-net",
    )))
}

pub(crate) fn seated(id: EndpointId) -> Member {
    Member::for_test(id)
}

/// Throwaway [`NetworkRegistry`] for accept-handler tests: empty networks map
/// and dummy foundation handles, none of which the constructed handlers touch.
pub(crate) fn sample_registry(
    endpoint: Endpoint,
    identity: IrohIdentityProvider,
    blob_store: FsStore,
) -> Arc<NetworkRegistry> {
    use crate::endpoint_hints::WarmLookup;

    let transport = Arc::new(
        Transport::new(
            endpoint,
            identity,
            blob_store,
            Arc::new(ForwardMetrics::default()),
            TransportBootstrap {
                lan_peers: Arc::new(LanPeers::new()),
                warm_lookup: WarmLookup::default(),
                pkarr_relay_url: dht::pkarr_relay_url(&config::ServerOverride::default()),
                mainline: None,
            },
        )
        .expect("test endpoint is open"),
    );
    let hostname_table = dns::new_hostname_table();
    let reverse_table = dns::new_reverse_table();
    let dns_resolver = Arc::new(crate::dns::resolver::Resolver::new(
        Arc::clone(&hostname_table),
        Arc::clone(&reverse_table),
    ));
    let dns = Arc::new(DnsService::new(
        hostname_table,
        reverse_table,
        dns_resolver,
        // No OS-DNS configuration runs in these tests, so the address the
        // macOS backend would publish is never read.
        std::net::Ipv6Addr::UNSPECIFIED,
    ));
    let (disconnect_tx, _disconnect_rx) = mpsc::channel::<forward::DisconnectEvent>(1);
    let (placeholder_tx, _placeholder_rx) = mpsc::channel::<Bytes>(1);
    Arc::new(NetworkRegistry::new(RegistryHandles {
        transport,
        peers: PeerTable::new(),
        conn: Arc::new(ConnectionManager::new()),
        dns,
        tun_name: Arc::new(arc_swap::ArcSwap::from_pointee(String::from("test"))),
        device_cert: None,
        shutdown_token: CancellationToken::new(),
        firewall: SharedFirewall::new(firewall::FirewallConfig::default()),
        device_user_map: peers::DeviceUserMap::new(),
        tun_tx: Arc::new(arc_swap::ArcSwap::from_pointee(placeholder_tx)),
        disconnect_tx,
        on_demand: false,
        idle_timeout: Duration::from_secs(config::DEFAULT_IDLE_TIMEOUT_SECS),
    }))
}

/// A throwaway bound endpoint for constructing a `MemberAcceptState` in tests
/// (the handler is only inspected for its variant, never driven).
pub(crate) async fn sample_test_endpoint() -> Endpoint {
    loopback_endpoint_on(
        iroh::address_lookup::memory::MemoryLookup::new(),
        Vec::new(),
    )
    .await
}

pub(crate) fn roster_member(identity: EndpointId, user: Option<EndpointId>) -> Member {
    Member {
        user_identity: user,
        ..Member::for_test(identity)
    }
}

/// Register a member-role network holding `members` and `approved`.
pub(crate) fn hold_network(
    registry: &NetworkRegistry,
    name: &str,
    role: NetworkRole,
    members: Vec<Member>,
    approved: Vec<ApprovedEntry>,
) -> SharedNetworkState {
    let state = make_network_state();
    {
        let mut state = state.write().unwrap();
        for member in members {
            state.group.members.add(member);
        }
        for entry in approved {
            state.group.approved.approve(entry);
        }
    }
    let network_key = state.read().unwrap().network_public_key;
    registry.networks.insert(
        name.to_string(),
        NetworkHandle {
            name: name.to_string(),
            network_key,
            role,
            state: Arc::clone(&state),
            dht_notify: None,
            cancel: CancellationToken::new(),
            tasks: vec![],
            invite_lock: Arc::new(AsyncMutex::new(())),
            incompatible: None,
        },
    );
    state
}

pub(crate) async fn test_registry(dir: &std::path::Path) -> (Endpoint, Arc<NetworkRegistry>) {
    let endpoint = sample_test_endpoint().await;
    let registry = registry_on(&endpoint, &dir.join("blobs")).await;
    (endpoint, registry)
}

/// A registry over `endpoint`, its blob store at `blobs`.
pub(crate) async fn registry_on(
    endpoint: &Endpoint,
    blobs: &std::path::Path,
) -> Arc<NetworkRegistry> {
    let store = FsStore::load(blobs).await.unwrap();
    sample_registry(
        endpoint.clone(),
        IrohIdentityProvider::new(endpoint.id()),
        store,
    )
}

pub(crate) fn sample_net() -> ipc::NetworkName {
    ipc::NetworkName::new("sample-net".into())
}

pub(crate) async fn invitations_of(connect: &ConnectService) -> Vec<ipc::InvitationInfo> {
    match connect.list_invitations().await {
        Ok(invitations) => invitations,
        Err(e) => panic!("expected invitations, got {e}"),
    }
}

pub(crate) fn invite_from(coordinator: EndpointId) -> crate::invite::InviteCode {
    let network = SecretKey::from_bytes(&[30u8; 32]).public();
    crate::invite::InviteCode::encode(&network, &coordinator, &[7; 16])
}

/// A loopback-only endpoint on the connect and invite ALPNs, found through
/// `lookup`.
pub(crate) async fn loopback_endpoint(
    lookup: iroh::address_lookup::memory::MemoryLookup,
) -> Endpoint {
    loopback_endpoint_on(
        lookup,
        vec![
            transport::CONNECT_ALPN.to_vec(),
            transport::INVITE_ALPN.to_vec(),
        ],
    )
    .await
}

pub(crate) async fn loopback_endpoint_on(
    lookup: iroh::address_lookup::memory::MemoryLookup,
    alpns: Vec<Vec<u8>>,
) -> Endpoint {
    Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(alpns)
        .address_lookup(lookup)
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .bind()
        .await
        .unwrap()
}

pub(crate) async fn receiving_service(dir: &std::path::Path) -> (Endpoint, Arc<ConnectService>) {
    let endpoint = loopback_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
    let registry = registry_on(&endpoint, &dir.join("receiver-blobs")).await;
    let connect = Arc::new(ConnectService::new(registry));
    (endpoint, connect)
}

/// One network the coordinator in [`serve_coordinator`] accepts frames for.
pub(crate) struct ServedNetwork {
    pub(crate) key: EndpointId,
    pub(crate) name: &'static str,
    pub(crate) state: SharedNetworkState,
}

/// Accept one mesh connection on `coord_ep` and drive its demux, with a
/// coordinator handler for each of `networks` backed by `registry`.
pub(crate) fn serve_coordinator(
    coord_ep: &Endpoint,
    registry: &Arc<NetworkRegistry>,
    networks: Vec<ServedNetwork>,
) -> tokio::task::JoinHandle<()> {
    let connmgr = Arc::new(ConnectionManager::new());
    connmgr.set_mesh_dispatch(MeshDispatch {
        registry: Arc::downgrade(registry),
        token: CancellationToken::new(),
        on_peer_connected: Arc::new(|_| {}),
    });
    for network in networks {
        connmgr.register(
            network.key,
            AcceptHandler::Coordinator(Arc::new(CoordinatorAcceptState {
                registry: Arc::clone(registry),
                network_name: network.name.to_string(),
                state: network.state,
                dht_notify: None,
                invite_lock: Arc::new(AsyncMutex::new(())),
            })),
        );
    }
    let coord_ep = coord_ep.clone();
    tokio::spawn(async move {
        let conn = coord_ep
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("accept connection");
        connmgr.drive_mesh_connection(conn, false).await;
    })
}
