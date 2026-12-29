//! Destruction is terminal for a network key. Save the proof before forgetting
//! membership, stop roster publication under its commit lock, then notify peers.

use futures::{StreamExt, stream};
use iroh_dns::pkarr::SignedPacket;

use super::super::*;
use crate::dht::destruction;

impl NetworkRegistry {
    pub(crate) async fn forget_destroyed_key(&self, packet: &SignedPacket) -> Result<()> {
        config::destruction::save(packet, None)?;
        config::remove_pending_join(&packet.public_key().to_string())?;
        for net in config::load()?.networks {
            if net.key() == Some(packet.public_key()) {
                self.destroy_network(&net.name, packet.clone()).await?;
            }
        }
        Ok(())
    }

    pub(crate) fn schedule_destruction(self: &Arc<Self>, name: &str, packet: SignedPacket) {
        let registry = Arc::clone(self);
        let name = name.to_owned();
        tokio::spawn(async move {
            if let Err(error) = registry.destroy_network(&name, packet).await {
                tracing::warn!(network = %name, %error, "failed to finish network destruction");
            }
        });
    }

    pub(crate) async fn destroy_network(&self, name: &str, packet: SignedPacket) -> Result<()> {
        anyhow::ensure!(
            destruction::is_destroyed(&packet),
            "not a destruction record"
        );
        // Until the network is gone, under [`Self::revocation_lock`]: a pairing
        // that lifts a revocation skips a network that no longer holds its key,
        // yet shares it with the device while it is saved, and its record still
        // nullifies the device until the destruction is published.
        let revoking = self.revocation_lock.lock().await;
        let network = packet.public_key();
        let state = self.networks.get(name).map(|h| Arc::clone(&h.state));
        let commit = match &state {
            Some(state) => Some(Arc::clone(
                &state
                    .read()
                    .map_err(|_| anyhow::anyhow!("network state lock poisoned"))?
                    .snapshot_commit,
            )),
            None => None,
        };
        let guard = match &commit {
            Some(commit) => Some(commit.lock().await),
            None => None,
        };
        let saved = config::load_network(name)?;
        let live_key = if let Some(state) = &state {
            let s = state
                .read()
                .map_err(|_| anyhow::anyhow!("network state lock poisoned"))?;
            anyhow::ensure!(
                s.network_public_key == network,
                "destruction is for a different network"
            );
            if s.destroyed {
                return Ok(());
            }
            s.network_secret_key.clone()
        } else if let Some(saved) = &saved {
            anyhow::ensure!(
                saved.key() == Some(network),
                "destruction is for a different network"
            );
            None
        } else {
            return Ok(());
        };
        let key = live_key.or_else(|| saved.as_ref().and_then(|s| s.network_secret_key.clone()));
        config::destruction::save(&packet, key.as_ref())?;
        if let Some(state) = &state {
            let mut s = state
                .write()
                .map_err(|_| anyhow::anyhow!("network state lock poisoned"))?;
            s.destroyed = true;
            s.network_secret_key = None;
        }
        drop(guard);

        // Notify every connected peer before closing any links. Wait for stream
        // delivery; enqueueing a FIN alone does not survive connection teardown.
        let mut targets = Vec::new();
        if key.is_some() {
            targets.extend(
                self.peers
                    .peers_for_network_with_conn(name)
                    .into_iter()
                    .map(|(id, _, conn)| (id, Some(conn))),
            );
            if let Some(state) = &state {
                for member in state
                    .read()
                    .map_err(|_| anyhow::anyhow!("network state lock poisoned"))?
                    .group
                    .members
                    .iter()
                {
                    if member.identity != self.transport.endpoint.id()
                        && !targets.iter().any(|(id, _)| *id == member.identity)
                    {
                        targets.push((member.identity, None));
                    }
                }
            }
        }
        let msg = ControlMsg::SignedRecord {
            packet: packet.as_bytes().to_vec(),
        };
        stream::iter(targets)
            .for_each_concurrent(16, |(id, conn)| {
                let msg = &msg;
                async move {
                    let delivered = tokio::time::timeout(Duration::from_secs(10), async {
                        let dialed = conn.is_none();
                        let conn = match conn {
                            Some(conn) => conn,
                            None => {
                                transport::connect_to_peer_with_alpn(
                                    &self.transport.endpoint,
                                    id,
                                    &transport::mesh_alpn(),
                                )
                                .await?
                            }
                        };
                        let (mut send, _) = conn.open_bi().await?;
                        control::send_msg(&mut send, Some(network), msg).await?;
                        let _ = send.stopped().await?;
                        if dialed {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(1), conn.closed()).await;
                        }
                        anyhow::Ok(())
                    })
                    .await;
                    if !matches!(delivered, Ok(Ok(()))) {
                        tracing::debug!(
                            "destruction delivery missed; peer will discover the signed record"
                        );
                    }
                }
            })
            .await;

        // Keep the durable proof even when discovery is temporarily unavailable.
        // The daemon-wide publisher retries after membership has been removed.
        let removal = config::delete_network(name);
        let pending_removal = config::remove_pending_join(&network.to_string());
        self.teardown_network_runtime(name).await;
        self.drop_suggested_rules(name);
        drop(revoking);
        let publication = async {
            let client = &self.transport.pkarr;
            if let Some(key) = &key {
                destruction::publish(client, &destruction::encode_index(key, &packet)?).await?;
            }
            destruction::publish(client, &packet).await
        }
        .await;
        removal?;
        pending_removal?;
        publication.context(
            "network removed locally; destruction publication failed and will be retried",
        )?;
        tracing::info!(network = %name, "destroyed network");
        Ok(())
    }

    /// Local proofs survive restart. Key holders also consult the independent
    /// deletion record before restoring even when their roster cache is intact.
    pub(crate) async fn check_destruction(
        &self,
        name: &str,
        network: EndpointId,
        key: Option<&SecretKey>,
    ) -> Result<()> {
        let mut packet = config::destruction::load(network)?;
        if packet.is_none()
            && let Some(key) = key
        {
            let client = &self.transport.pkarr;
            packet =
                destruction::resolve(client, destruction::discovery_key(key).public(), network)
                    .await?;
        }
        if let Some(packet) = packet {
            self.destroy_network(name, packet).await?;
            anyhow::bail!("network has been destroyed");
        }
        Ok(())
    }

    pub(crate) async fn republish_destructions(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs((dht::RECORD_TTL / 2) as u64));
        loop {
            tokio::select! {
                _ = self.shutdown_token.cancelled() => return,
                _ = tick.tick() => {},
            }
            let result = async {
                let client = &self.transport.pkarr;
                for packet in config::destruction::all()? {
                    tokio::select! {
                        _ = self.shutdown_token.cancelled() => return Ok(()),
                        result = destruction::publish(client, &packet) => {
                            if let Err(error) = result {
                                tracing::debug!(%error, "will retry destruction record");
                            }
                        }
                    }
                }
                anyhow::Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "will retry destruction publication");
            }
        }
    }
}

// `pub(super)`: the unpair tests share its local discovery relay.
#[cfg(test)]
pub(super) mod tests {
    use iroh::{RelayMode, endpoint::presets};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;
    use url::Url;

    use super::*;

    /// A loopback-only endpoint with no relay, optionally under a fixed `key`, as
    /// the remote end of a dial.
    pub(in crate::daemon::mesh) async fn loopback_peer(
        key: Option<SecretKey>,
        alpns: Vec<Vec<u8>>,
    ) -> Endpoint {
        let mut builder = Endpoint::builder(presets::N0);
        if let Some(key) = key {
            builder = builder.secret_key(key);
        }
        builder
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .alpns(alpns)
            .bind()
            .await
            .unwrap()
    }

    /// Add a member to `state`'s roster, cloned from its first entry (the
    /// creator) with the given identity, role and hostname.
    fn add_member(
        state: &mut NetworkState,
        identity: EndpointId,
        is_coordinator: bool,
        hostname: &str,
    ) {
        let template = state.group.members.iter().next().unwrap().clone();
        state.group.members.add(Member {
            identity,
            is_coordinator,
            hostname: Some(hostname.to_string()),
            ..template
        });
    }

    /// A local discovery relay. Requests go through the real pkarr client and its
    /// signature verification; no production discovery service is used. Shared
    /// with the unpair tests.
    pub(in crate::daemon::mesh) struct Relay {
        pub(in crate::daemon::mesh) url: Url,
        records: Arc<RwLock<HashMap<String, Vec<u8>>>>,
        pub(in crate::daemon::mesh) fail: Arc<AtomicBool>,
        /// While true, a publish is received but gets no answer.
        pub(in crate::daemon::mesh) hold_publishes: watch::Sender<bool>,
        task: JoinHandle<()>,
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Relay {
        pub(in crate::daemon::mesh) async fn start() -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let records = Arc::new(RwLock::new(HashMap::new()));
            let fail = Arc::new(AtomicBool::new(false));
            let (hold_publishes, held) = watch::channel(false);
            let task = {
                let records = Arc::clone(&records);
                let fail = Arc::clone(&fail);
                tokio::spawn(async move {
                    loop {
                        let (stream, _) = listener.accept().await.unwrap();
                        let records = Arc::clone(&records);
                        let fail = Arc::clone(&fail);
                        let held = held.clone();
                        // A client can give up on a held publish and hang up.
                        tokio::spawn(async move { drop(serve(stream, records, fail, held).await) });
                    }
                })
            };
            Self {
                url,
                records,
                fail,
                hold_publishes,
                task,
            }
        }

        pub(in crate::daemon::mesh) fn configure(&self) {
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

        fn insert(&self, packet: &SignedPacket) {
            self.records.write().unwrap().insert(
                format!("/{}", packet.public_key().to_z32()),
                packet.to_relay_payload().to_vec(),
            );
        }
    }

    async fn serve(
        mut stream: TcpStream,
        records: Arc<RwLock<HashMap<String, Vec<u8>>>>,
        fail: Arc<AtomicBool>,
        mut held: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut request = Vec::new();
        let end = loop {
            let mut chunk = [0; 4096];
            let count = stream.read(&mut chunk).await?;
            anyhow::ensure!(
                count > 0 && request.len() < 16384,
                "incomplete test request"
            );
            request.extend_from_slice(&chunk[..count]);
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let header = String::from_utf8(request[..end].to_vec())?;
        let mut line = header.lines().next().unwrap().split_whitespace();
        let method = line.next().unwrap();
        let path = line.next().unwrap();
        let length = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        if request.len() < end + length {
            let present = request.len();
            request.resize(end + length, 0);
            stream.read_exact(&mut request[present..]).await?;
        }
        if method == "PUT" {
            held.wait_for(|held| !held).await?;
        }
        let mut status = "200 OK";
        let mut body = Vec::new();
        if fail.load(Ordering::Relaxed) {
            status = "503 Service Unavailable";
        } else if method == "PUT" {
            records
                .write()
                .unwrap()
                .insert(path.to_string(), request[end..end + length].to_vec());
        } else if let Some(record) = records.read().unwrap().get(path) {
            body = record.clone();
        } else {
            status = "404 Not Found";
        }
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&body).await?;
        Ok(())
    }

    pub(in crate::daemon::mesh) async fn create(
        daemon: &Daemon,
        name: &str,
    ) -> config::NetworkConfig {
        let result = daemon
            .create_network(
                GroupMode::Restricted,
                Some(name.to_string()),
                Some("test-node".to_string()),
            )
            .await;
        assert!(result.is_ok(), "{result:?}");
        config::load_network(name).unwrap().unwrap()
    }

    /// `ray rename` brings a live network back under its new name, with its saved
    /// config and the firewall rules that name it (#36). Its links close with the
    /// idle code: on the leave code a coordinator would prune us.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn rename_restarts_a_live_network_under_its_new_name() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let peer = loopback_peer(None, vec![transport::mesh_alpn()]).await;
        daemon.transport.warm_lookup.add_endpoint_info(peer.addr());
        let net = create(&daemon, "home").await;
        let net_pubkey = net.network_secret_key.unwrap().public();
        let roster = {
            let handle = daemon.registry.networks.get("home").unwrap();
            let mut state = handle.state.write().unwrap();
            add_member(&mut state, peer.id(), false, "laptop");
            state.roster()
        };
        daemon.registry.sync_routes("home", &roster);
        // The peer's end: complete each `MeshHello`, then report how its link closed.
        let (closed_tx, mut closed) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn({
            let peer = peer.clone();
            async move {
                while let Some(incoming) = peer.accept().await {
                    let Ok(conn) = incoming.await else {
                        continue;
                    };
                    let closed_tx = closed_tx.clone();
                    tokio::spawn(async move {
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            if let Ok(control::FrameRead::Frame(frame)) =
                                control::recv_frame(&mut recv).await
                                && matches!(frame.msg, ControlMsg::MeshHello { .. })
                            {
                                let _ = send.finish();
                            }
                        }
                        let _ = closed_tx.send(conn.close_reason());
                    });
                }
            }
        });
        let target = daemon
            .registry
            .resolve_route(IpAddr::V6(derive_ipv6(&peer.id())))
            .unwrap();
        assert!(daemon.registry.dial_target(&target).await);
        let scoped = firewall::FirewallRule {
            direction: firewall::Direction::In,
            action: firewall::Action::Deny,
            protocol: firewall::Protocol::Tcp,
            port: Some(firewall::PortRange { start: 22, end: 22 }),
            peer: firewall::PeerFilter::Any,
            network: Some("home".to_string()),
            origin: firewall::RuleOrigin::Local,
        };
        let mut rules = (*daemon.registry.firewall.get_config()).clone();
        rules.rules.push(scoped);
        daemon.registry.firewall.update(rules);

        let result = daemon.registry.rename_network("home", "lab").await;
        assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
        let reason = tokio::time::timeout(Duration::from_secs(5), closed.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                &reason,
                Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
                    if close.error_code == VarInt::from_u32(forward::IDLE_CODE)
            ),
            "{reason:?}"
        );
        assert!(config::load_network("home").unwrap().is_none());
        let saved = config::load_network("lab").unwrap().unwrap();
        assert_eq!(saved.network_public_key, Some(net_pubkey));
        assert!(!daemon.registry.networks.contains_key("home"));
        assert_eq!(
            daemon.registry.networks.get("lab").map(|h| h.network_key),
            Some(net_pubkey)
        );
        let scoped_to = |rules: &[firewall::FirewallRule]| {
            rules
                .iter()
                .filter_map(|r| r.network.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            scoped_to(&daemon.registry.firewall.get_config().rules),
            ["lab"]
        );
        assert_eq!(
            scoped_to(&firewall::load_firewall().unwrap().rules),
            ["lab"]
        );
        peer.close().await;
        daemon.shutdown_and_close().await;
    }

    /// What restarting a network does not rebuild moves to its new name: the exit
    /// policy a gateway forwards by, a full tunnel's exit selection, the SSH
    /// allow-lists, the peers pruned from the network, and its invite ledger, so an
    /// invite handed out before the rename is still redeemed after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn rename_moves_live_state_filed_under_the_name() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;
        let user = SecretKey::generate().public();
        config::update_network("home", |net| {
            net.exit_allow = vec!["*".to_string()];
            net.ssh_allow = vec![config::SshRule {
                peer: "*".to_string(),
                users: Vec::new(),
            }];
            Ok(())
        })
        .unwrap()
        .unwrap();
        // As `ray up` loads them, then a full tunnel through a peer on the network.
        assert!(
            daemon
                .registry
                .reload_exit_state()
                .expect("exit state reloads from the config just written")
                .is_none()
        );
        #[cfg(feature = "desktop")]
        daemon.rebuild_ssh_authz();
        daemon
            .registry
            .exit_client
            .set(Some(crate::exit_node::ExitSelection {
                peer_user: user,
                ipv6: derive_ipv6(&user),
                network: "home".into(),
                carries: crate::membership::ExitFamilies::V6,
            }));
        daemon
            .registry
            .pruned_peers
            .insert(("home".to_string(), user));
        assert!(daemon.registry.exit_server.allows("home", &user));
        let code = daemon
            .invite_create("home", 3600, None, false)
            .await
            .unwrap()
            .code;

        let rename = IpcMessage::RenameNetwork {
            network: "home".to_string(),
            new_name: "lab".to_string(),
        };
        let result = daemon
            .handle_authorized_request(rename, None, Vec::new())
            .await;
        assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
        assert!(daemon.registry.exit_server.allows("lab", &user));
        assert!(!daemon.registry.exit_server.allows("home", &user));
        assert_eq!(
            daemon
                .registry
                .exit_client
                .selection()
                .map(|s| s.network.clone()),
            Some("lab".into())
        );
        #[cfg(feature = "desktop")]
        {
            let authz = daemon.ssh_authz.load();
            assert!(authz.contains_key("lab"));
            assert!(!authz.contains_key("home"));
        }
        assert!(
            daemon
                .registry
                .pruned_peers
                .contains(&("lab".to_string(), user))
        );
        assert!(
            !daemon
                .registry
                .pruned_peers
                .contains(&("home".to_string(), user))
        );
        // A joiner's invite is redeemed from the ledger under the network's name.
        assert!(!crate::invite::invite_path("home").unwrap().exists());
        let secret = crate::invite::decode_invite_code(&code).unwrap().secret;
        crate::invite::InviteStore::load("lab")
            .unwrap()
            .redeem(&secret, SecretKey::generate().public())
            .unwrap();
        daemon.shutdown_and_close().await;
    }

    /// A crash between moving a network's file and rewriting the name inside it
    /// leaves the network listed under a name that cannot load it. The next start
    /// finishes the rename from its saved intent before restoring anything, firewall
    /// rules included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn a_restart_finishes_an_interrupted_rename() {
        let _env = config::TestConfigDir::new();
        let dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let net_pubkey = create(&daemon, "home")
            .await
            .network_secret_key
            .unwrap()
            .public();
        let mut rules = firewall::load_firewall().unwrap();
        rules.rules.push(firewall::FirewallRule {
            direction: firewall::Direction::In,
            action: firewall::Action::Deny,
            protocol: firewall::Protocol::Tcp,
            port: Some(firewall::PortRange { start: 22, end: 22 }),
            peer: firewall::PeerFilter::Any,
            network: Some("home".to_string()),
            origin: firewall::RuleOrigin::Local,
        });
        firewall::save_firewall(&rules).unwrap();
        daemon.shutdown_and_close().await;

        // The intent saved and the file moved, but the old name still inside it and
        // the firewall rules not yet renamed.
        let moved = config::rename_network("home", "lab").unwrap().unwrap();
        let unrewritten = config::NetworkConfig {
            name: "home".to_string(),
            ..moved
        };
        std::fs::write(
            dir.path().join("networks").join("lab.toml"),
            ::toml::to_string_pretty(&unrewritten).unwrap(),
        )
        .unwrap();
        assert_eq!(config::load().unwrap().networks[0].name, "home");
        assert!(config::load_network("home").unwrap().is_none());

        let daemon = build_headless(false).await.unwrap();
        assert_eq!(
            daemon.registry.networks.get("lab").map(|h| h.network_key),
            Some(net_pubkey)
        );
        assert!(!daemon.registry.networks.contains_key("home"));
        assert!(config::rename_intent().unwrap().is_none());
        assert_eq!(config::load_network("lab").unwrap().unwrap().name, "lab");
        assert_eq!(config::load().unwrap().networks.len(), 1);
        let scoped_to = |rules: &[firewall::FirewallRule]| {
            rules
                .iter()
                .filter_map(|r| r.network.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            scoped_to(&daemon.registry.firewall.get_config().rules),
            ["lab"]
        );
        assert_eq!(
            scoped_to(&firewall::load_firewall().unwrap().rules),
            ["lab"]
        );
        daemon.shutdown_and_close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn last_coordinator_nuke_delivers_proof_and_preserves_shared_links() {
        let mut env = config::TestConfigDir::new();
        let _dir = &env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let net = create(&daemon, "doomed").await;
        create(&daemon, "survivor").await;
        let key = net.network_secret_key.as_ref().unwrap();
        let client = dht::create_pkarr_client(&daemon.transport.endpoint, &relay.url).unwrap();
        // A real 404 is absence; a relay outage must not authorize republishing.
        assert!(
            destruction::resolve(
                &client,
                destruction::discovery_key(key).public(),
                key.public()
            )
            .await
            .unwrap()
            .is_none()
        );
        relay.fail.store(true, Ordering::Relaxed);
        assert!(
            destruction::resolve(
                &client,
                destruction::discovery_key(key).public(),
                key.public()
            )
            .await
            .is_err()
        );
        relay.fail.store(false, Ordering::Relaxed);

        let alpn = transport::mesh_alpn();
        let peer = loopback_peer(None, vec![alpn.clone()]).await;
        let (outbound, inbound) = tokio::join!(
            daemon.transport.endpoint.connect(peer.addr(), &alpn),
            async { peer.accept().await.unwrap().await.unwrap() },
        );
        let conn = outbound.unwrap();
        let ip = derive_ipv6(&peer.id());
        daemon
            .registry
            .peers
            .add(ip, conn.clone(), peer.id(), "doomed");
        daemon
            .registry
            .peers
            .add(ip, conn.clone(), peer.id(), "survivor");
        let state = Arc::clone(&daemon.registry.networks.get("doomed").unwrap().state);
        {
            let mut state = state.write().unwrap();
            add_member(&mut state, peer.id(), false, "member-node");
        }
        assert!(matches!(
            daemon.registry.nuke_network("doomed", false).await,
            IpcMessage::Error { .. }
        ));
        let receive = async {
            let (_, mut recv) = inbound.accept_bi().await.unwrap();
            let message = control::recv_msg(&mut recv).await.unwrap();
            let ControlMsg::SignedRecord { packet } = message else {
                panic!("expected signed destruction")
            };
            let proof = dht::verify_network_record(&packet, key.public()).unwrap();
            assert!(destruction::is_destroyed(&proof));
        };
        let (result, ()) = tokio::join!(daemon.registry.nuke_network("doomed", true), receive);
        assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
        assert!(!daemon.registry.networks.contains_key("doomed"));
        assert!(config::load_network("doomed").unwrap().is_none());
        assert!(state.read().unwrap().destroyed);
        assert!(!commit_current_snapshot(&state, &daemon.transport.blob_store, &None).await);
        assert!(config::save_network(&net).is_err());
        assert!(daemon.registry.networks.contains_key("survivor"));
        assert!(daemon.registry.peers.shares_network_v6(&ip, "survivor"));
        assert!(!daemon.registry.peers.shares_network_v6(&ip, "doomed"));
        assert!(conn.close_reason().is_none());

        // A delayed roster write cannot erase the independent deletion record.
        let stale = dht::encode_network_record(key, &net.last_group_hash.unwrap(), &[]).unwrap();
        relay.insert(&stale);
        assert!(destruction::is_destroyed(
            &dht::resolve_network_packet(&client, key.public())
                .await
                .unwrap()
        ));
        daemon.shutdown_and_close().await;
        peer.close().await;
        drop(daemon);

        // A former coordinator has stale config and missed the broadcast.
        env.switch_to_fresh_dir();
        relay.configure();
        config::save_network(&net).unwrap();
        let restored = build_headless(false).await.unwrap();
        assert!(!restored.registry.networks.contains_key("doomed"));
        assert!(config::load_network("doomed").unwrap().is_none());
        assert!(config::destruction::load(key.public()).unwrap().is_some());
        restored.shutdown_and_close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn nuke_leaves_network_to_remaining_coordinator_even_when_offline() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let alpn = transport::mesh_alpn();
        let peer = loopback_peer(None, vec![alpn.clone()]).await;
        let (outbound, inbound) = tokio::join!(
            daemon.transport.endpoint.connect(peer.addr(), &alpn),
            async { peer.accept().await.unwrap().await.unwrap() },
        );
        let conn = outbound.unwrap();
        let ip = derive_ipv6(&peer.id());
        create(&daemon, "survivor").await;
        daemon
            .registry
            .peers
            .add(ip, conn.clone(), peer.id(), "survivor");
        let client = dht::create_pkarr_client(&daemon.transport.endpoint, &relay.url).unwrap();

        for connected in [true, false] {
            let name = if connected {
                "online-owner"
            } else {
                "offline-owner"
            };
            let net = create(&daemon, name).await;
            let key = net.network_secret_key.as_ref().unwrap();
            let state = Arc::clone(&daemon.registry.networks.get(name).unwrap().state);
            {
                let mut state = state.write().unwrap();
                add_member(&mut state, peer.id(), true, "other-coordinator");
            }
            if connected {
                daemon.registry.peers.add(ip, conn.clone(), peer.id(), name);
            }
            assert!(matches!(
                daemon.registry.nuke_network(name, false).await,
                IpcMessage::Error { .. }
            ));
            if !connected {
                relay.fail.store(true, Ordering::Relaxed);
                assert!(matches!(
                    daemon.registry.nuke_network(name, true).await,
                    IpcMessage::Error { .. }
                ));
                assert!(daemon.registry.networks.contains_key(name));
                assert!(config::load_network(name).unwrap().is_some());
                relay.fail.store(false, Ordering::Relaxed);
            }
            let receive = async {
                if connected {
                    let (_, mut recv) = inbound.accept_bi().await.unwrap();
                    assert!(matches!(
                        control::recv_msg(&mut recv).await.unwrap(),
                        ControlMsg::LeaveNetwork
                    ));
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::join!(daemon.registry.nuke_network(name, true), receive)
            })
            .await
            .unwrap();
            assert!(matches!(result, IpcMessage::Ok { .. }), "{result:?}");
            assert!(!daemon.registry.networks.contains_key(name));
            assert!(config::load_network(name).unwrap().is_none());
            assert!(!state.read().unwrap().destroyed);
            assert!(config::destruction::load(key.public()).unwrap().is_none());
            assert!(
                destruction::resolve(
                    &client,
                    destruction::discovery_key(key).public(),
                    key.public(),
                )
                .await
                .unwrap()
                .is_none()
            );
            assert!(!destruction::is_destroyed(
                &dht::resolve_network_packet(&client, key.public())
                    .await
                    .unwrap()
            ));
            let record = dht::resolve_network_packet(&client, key.public())
                .await
                .unwrap();
            let (hash, seeds) = dht::decode_network_record(&record).unwrap();
            assert!(seeds.contains(&peer.id()));
            assert!(seeds.contains(&daemon.transport.endpoint.id()));
            let bytes = daemon
                .transport
                .blob_store
                .blobs()
                .get_bytes(iroh_blobs::Hash::from_bytes(*hash.as_bytes()))
                .await
                .unwrap();
            let roster = verify_group_blob(&bytes, &hash).unwrap();
            assert!(
                roster
                    .members
                    .iter()
                    .any(|member| member.identity == peer.id())
            );
            assert!(
                !roster
                    .members
                    .iter()
                    .any(|member| member.identity == daemon.transport.endpoint.id())
            );
            assert!(conn.close_reason().is_none());
            // The remaining coordinator can still persist and publish this key.
            config::save_network(&net).unwrap();
            let record =
                dht::encode_network_record(key, &net.last_group_hash.unwrap(), &[]).unwrap();
            destruction::publish(&client, &record).await.unwrap();
            assert!(!destruction::is_destroyed(
                &dht::resolve_network_packet(&client, key.public())
                    .await
                    .unwrap()
            ));
            config::delete_network(name).unwrap();
        }
        daemon.shutdown_and_close().await;
        peer.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn both_roles_accept_network_signed_proof_with_stale_roster() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        for role in [NetworkRole::Coordinator, NetworkRole::Member] {
            let net = create(&daemon, "doomed").await;
            let key = net.network_secret_key.as_ref().unwrap();
            let coordinator = SecretKey::from([90; 32]).public();
            let member = SecretKey::from([91; 32]).public();
            let stranger = SecretKey::from([92; 32]);
            {
                let handle = daemon.registry.networks.get("doomed").unwrap();
                let mut state = handle.state.write().unwrap();
                let template = state.group.members.iter().next().unwrap().clone();
                for (identity, is_coordinator) in [(coordinator, true), (member, false)] {
                    state.group.members.add(Member {
                        identity,
                        is_coordinator,
                        hostname: None,
                        ..template.clone()
                    });
                }
            }
            let handler = if role == NetworkRole::Coordinator {
                daemon.registry.conn.handler_for(&key.public()).unwrap()
            } else {
                let handle = daemon.registry.networks.get("doomed").unwrap();
                handle.state.write().unwrap().network_secret_key = None;
                config::update_network("doomed", |net| {
                    net.network_secret_key = None;
                    Ok(())
                })
                .unwrap();
                AcceptHandler::Member(Arc::new(MemberAcceptState {
                    network_name: "doomed".to_string(),
                    state: Arc::clone(&handle.state),
                    net_pubkey: key.public(),
                    my_identity: daemon.transport.endpoint.id(),
                    registry: Arc::clone(&daemon.registry),
                    invite_lock: Arc::clone(&handle.invite_lock),
                    reconverge_notify: Arc::new(Notify::new()),
                }))
            };
            let wrong = destruction::encode(&stranger).unwrap();
            assert!(!handler.handle_common(
                coordinator,
                &ControlMsg::SignedRecord {
                    packet: wrong.as_bytes().to_vec()
                }
            ));
            assert!(daemon.registry.networks.contains_key("doomed"));
            let proof = destruction::encode(key).unwrap();
            let handle = daemon.registry.networks.get("doomed").unwrap();
            handle
                .state
                .write()
                .unwrap()
                .group
                .members
                .remove(&coordinator);
            drop(handle);
            assert!(handler.handle_common(
                coordinator,
                &ControlMsg::SignedRecord {
                    packet: proof.as_bytes().to_vec()
                }
            ));
            tokio::time::timeout(Duration::from_secs(30), async {
                while daemon.registry.networks.contains_key("doomed") {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert!(config::load_network("doomed").unwrap().is_none());
            assert!(config::destruction::load(key.public()).unwrap().is_some());
        }
        let net = create(&daemon, "unavailable").await;
        relay.fail.store(true, Ordering::Relaxed);
        let result = daemon.registry.nuke_network("unavailable", false).await;
        assert!(matches!(result, IpcMessage::Error { .. }));
        assert!(config::load_network("unavailable").unwrap().is_none());
        assert!(
            config::destruction::load(net.network_public_key.unwrap())
                .unwrap()
                .is_some()
        );
        daemon.shutdown_and_close().await;
        drop(daemon);
        relay.fail.store(false, Ordering::Relaxed);
        let restarted = build_headless(false).await.unwrap();
        let client = dht::create_pkarr_client(&restarted.transport.endpoint, &relay.url).unwrap();
        let key = net.network_secret_key.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if destruction::resolve(
                    &client,
                    destruction::discovery_key(key).public(),
                    key.public(),
                )
                .await
                .unwrap()
                .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!restarted.registry.networks.contains_key("unavailable"));
        restarted.shutdown_and_close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn member_poller_learns_destruction_without_a_broadcast() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let net = create(&daemon, "missed-notice").await;
        let key = net.network_secret_key.as_ref().unwrap();
        let proof = destruction::encode(key).unwrap();
        relay.insert(&proof);
        config::update_network("missed-notice", |net| {
            net.network_secret_key = None;
            Ok(())
        })
        .unwrap();
        {
            let mut handle = daemon.registry.networks.get_mut("missed-notice").unwrap();
            handle.role = NetworkRole::Member;
            handle.state.write().unwrap().network_secret_key = None;
            let poller = spawn_group_poller(
                key.public(),
                Arc::clone(&handle.state),
                Arc::clone(&daemon.registry),
                "missed-notice".to_string(),
                handle.cancel.clone(),
            );
            handle.tasks.push(poller);
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while daemon.registry.networks.contains_key("missed-notice") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(config::load_network("missed-notice").unwrap().is_none());
        assert!(config::destruction::load(key.public()).unwrap().is_some());
        daemon.shutdown_and_close().await;
    }

    /// A member whose link to its coordinator has idle-closed still gets its leave
    /// there (#129). The coordinator is dialed even though the last dial to it
    /// failed, and has the message before the member tears the network down.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn leave_dials_a_coordinator_with_no_live_link() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let coordinator = loopback_peer(None, vec![transport::mesh_alpn()]).await;
        daemon
            .transport
            .warm_lookup
            .add_endpoint_info(coordinator.addr());

        let net = create(&daemon, "home").await;
        let net_pubkey = net.network_secret_key.as_ref().unwrap().public();
        let roster = {
            let mut handle = daemon.registry.networks.get_mut("home").unwrap();
            handle.role = NetworkRole::Member;
            let mut state = handle.state.write().unwrap();
            state.network_secret_key = None;
            add_member(&mut state, coordinator.id(), true, "laptop");
            state.roster()
        };
        daemon.registry.sync_routes("home", &roster);
        // No live link, and a recent failed dial: a `MemberSync` would skip it.
        daemon.registry.reachability.note_fail(coordinator.id());
        assert!(
            daemon
                .registry
                .peers
                .conn_for_ip(&derive_ipv6(&coordinator.id()))
                .is_none()
        );

        // The coordinator's end: complete each `MeshHello`, then report the network
        // a `LeaveNetwork` names. The link is returned to stay open until the leave
        // has finished.
        let receive = async {
            let conn = coordinator.accept().await.unwrap().await.unwrap();
            loop {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let control::FrameRead::Frame(frame) =
                    control::recv_frame(&mut recv).await.unwrap()
                else {
                    continue;
                };
                match frame.msg {
                    ControlMsg::MeshHello { .. } => send.finish().unwrap(),
                    ControlMsg::LeaveNetwork => return (frame.net, conn),
                    _ => {}
                }
            }
        };
        let (result, (left, _link)) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(daemon.registry.leave_network("home"), receive)
        })
        .await
        .unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(left, Some(net_pubkey));
        assert!(!daemon.registry.networks.contains_key("home"));
        assert!(config::load_network("home").unwrap().is_none());
        coordinator.close().await;
        daemon.shutdown_and_close().await;
    }

    /// A restarted coordinator serves its network before its record is published
    /// again. Publishing can take seconds, and until the network is live every
    /// member that dials in is told that it is not active.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn a_restarted_coordinator_is_live_before_its_record_is_published() {
        let _env = config::TestConfigDir::new();
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        let key = create(&daemon, "home").await.network_secret_key.unwrap();
        daemon.shutdown_and_close().await;

        let record = format!("/{}", key.public().to_z32());
        relay.records.write().unwrap().remove(&record);
        relay.hold_publishes.send_replace(true);
        let restarted = tokio::time::timeout(Duration::from_secs(10), build_headless(false))
            .await
            .expect("the restore must not wait for the publish")
            .unwrap();
        assert!(restarted.registry.networks.contains_key("home"));

        relay.hold_publishes.send_replace(false);
        tokio::time::timeout(Duration::from_secs(10), async {
            while !relay.records.read().unwrap().contains_key(&record) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the network's publisher publishes the record");
        restarted.shutdown_and_close().await;
    }
}
