//! One daemon holds the endpoint, the networks and the TUN tasks, and standby
//! never stops the process.

use super::*;

/// Legacy name for [`Daemon`], kept so embedders (`ray-mobile`) that were
/// written against `DaemonState` compile unchanged after the daemon refactor.
pub type DaemonState = Daemon;

/// Handles for the packet-forwarding tasks a [`Daemon::attach_tun`] call
/// spawns (the TUN writer and the `MeshForwarder::run` reader loop), plus a dedicated
/// cancellation token so the data plane can be stopped independently of a full
/// daemon shutdown (used by [`Daemon::detach_tun`] / `ray-mobile`'s `down`).
pub(super) struct TunTasks {
    /// Cancels the `MeshForwarder::run` reader loop without touching `shutdown_token`.
    pub(super) cancel: CancellationToken,
    /// The TUN writer task (`spawn_tun_writer`).
    pub(super) writer: JoinHandle<()>,
    /// The `MeshForwarder::run` reader loop task.
    pub(super) mesh: JoinHandle<()>,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub(super) idle_transport: JoinHandle<()>,
}

impl TunTasks {
    /// Cancel the reader loop and abort every data-plane task.
    pub(super) fn stop(self) {
        self.cancel.cancel();
        self.writer.abort();
        self.mesh.abort();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        self.idle_transport.abort();
    }
}

/// Shared, always-on daemon state. Cloned (via `Arc`) into every IPC handler
/// and background task. Holds both the infrastructure that lives for the whole
/// process and the handles for the currently-active networks. See the
/// module-level docs for the two-lifecycle model.
pub struct Daemon {
    /// Recent RTT samples per peer, shared by successive status requests.
    pub(super) connection_history: Mutex<mesh::diagnostics::ConnectionHistory>,
    /// The process-lifetime foundation (endpoint, identity, blob store, metrics),
    /// grouped so extracted services can depend on `Arc<Transport>`
    /// instead of the whole daemon.
    pub(super) transport: Arc<Transport>,
    /// When the daemon process started, used for uptime in diagnostics.
    pub(super) start: Instant,
    /// The network-owning service. Owns the `networks` map, `peers`, `firewall`,
    /// `device_user_map`, `pruned_peers`, the DNS service, the TUN name and
    /// writer cell, and the shutdown token; Daemon reaches all of them
    /// through `self.registry` rather than keeping its own copies. The
    /// daemon delegates coordinator registration / promotion to it, and hands
    /// clones to services (FileService) and control readers (MemberAcceptState)
    /// so they call it directly instead of signalling the daemon over a channel.
    pub(super) registry: Arc<NetworkRegistry>,
    pub(super) paired_network_joins: Arc<DashSet<EndpointId>>,
    pub(super) protocol_router: Arc<ProtocolRouter>,
    pub(super) mdns: Arc<MdnsDiscovery>,
    /// Whether this node opted into automatic stable updates
    /// (`ray config set auto-update on` / `ray install --auto-update`). Read at
    /// startup; when set, `run_daemon` spawns the periodic update task. Echoed
    /// back in `ray status`.
    pub(super) auto_update: bool,
    #[cfg(target_os = "linux")]
    pub(super) linux_mesh_offload: bool,
    /// Handles for the packet-forwarding tasks spawned by
    /// [`Daemon::attach_tun`], kept so a future `down()`/detach can stop them.
    pub(super) tun_tasks: Mutex<Option<TunTasks>>,
    /// NetworkExtension owns routes and DNS for an externally attached macOS TUN.
    #[cfg(target_os = "macos")]
    pub(super) external_exit_tun: AtomicBool,
    #[cfg(target_os = "macos")]
    pub(super) external_exit_staging: AtomicBool,
    /// Set when the data plane fails in a way only a restart repairs.
    pub(crate) fatal: Arc<FatalExit>,
    /// Serializes exit-node reconciles. `apply_exit_node` runs from the IPC
    /// dispatcher, `activate()`, and the reconverge reapply listener, each on its
    /// own task, and the kernel enable underneath is check-then-write (the sysctl
    /// snapshot, the pf enable token): two interleaved runs can snapshot each
    /// other's intermediate state, after which teardown "restores" forwarding to
    /// on. One reconcile at a time. Tokio's mutex because the critical section
    /// awaits (blocking-pool `ip`/`nft`/`pfctl` children, offer broadcasts). Also
    /// serializes the Linux Tailscale path exclusion with standby cleanup.
    pub(crate) exit_reconcile: AsyncMutex<()>,
    /// Prometheus metrics-server guard. Owned so it lives for the daemon's whole
    /// lifetime (dropping it stops the export); `None` if the server failed to bind.
    pub(super) _metrics_server: Option<MetricsServer>,
    /// The iroh protocol [`Router`](iroh::protocol::Router): owns the endpoint
    /// accept loop and dispatches each inbound connection by ALPN to its handler.
    /// Owned for the daemon's whole lifetime (it aborts on drop); `run_daemon`
    /// (desktop) and [`Daemon::shutdown_and_close`] (embedders) `shutdown()` it
    /// on exit, which drains the protocol handlers (releasing the blob store's
    /// redb lock) and closes the endpoint.
    pub(super) router: iroh::protocol::Router,
    /// File-transfer + pairing state and ALPN accept arms (see [`FileService`]).
    /// Shared with [`ProtocolRouter`], which runs the accept arms.
    pub(super) files: Arc<FileService>,
    /// In-flight file transfers, both directions, for progress reporting. Shared
    /// with [`FileService`] (receive side) and the send-side provider event pump.
    pub(super) transfers: Arc<transfers::TransferRegistry>,
    /// `ray connect` state + ALPN accept arm (see [`ConnectService`]). Shared with
    /// [`ProtocolRouter`], which runs the accept arm.
    pub(super) connect: Arc<ConnectService>,
    /// Delegated machine enrollment and direct management protocol.
    pub(super) management: Arc<ManagementService>,
    /// Whether the VPN is currently active (TUN up, networks connected) or on
    /// standby. Toggled by the `Up`/`Down` IPC commands.
    pub(super) active: Arc<AtomicBool>,
    /// Up and Down must not race data plane setup against standby cleanup.
    pub(super) data_plane_lifecycle: AsyncMutex<()>,
    /// Live per-network SSH allow lists for the embedded mesh SSH server. Swapped
    /// atomically on `ray firewall ssh allow/deny`, so a running listener picks up
    /// changes without restart. See [`crate::ssh`]. Desktop-only: the embedded
    /// mesh SSH server isn't part of the Android build.
    #[cfg(feature = "desktop")]
    pub(super) ssh_authz: crate::ssh::SshAuthz,
    /// Cancellation token for the running SSH listeners (`None` when off / on
    /// standby). Set by [`Daemon::start_ssh`], cleared by `stop_ssh`, and read
    /// by the periodic host-firewall check, all desktop-only, so the field does
    /// not exist on an Android build at all.
    #[cfg(feature = "desktop")]
    pub(super) ssh_token: Mutex<Option<CancellationToken>>,
    /// Only an OS-owned macOS tunnel delegates SSH to the app's launchd helper.
    #[cfg(all(target_os = "macos", feature = "desktop"))]
    pub(super) app_ssh_helper: AtomicBool,
    /// The running IPv4 listener bridge (`None` when off / on standby). Same
    /// shape and same reason as `ssh_token`: it binds the mesh address, so it
    /// lives and dies with the data plane. See [`crate::v4bridge`].
    #[cfg(feature = "desktop")]
    pub(super) v4_bridge: Mutex<Option<RunningV4Bridge>>,
    /// Stops the watcher that restores the TUN's link, address and route while
    /// the data plane is up (see `tun::spawn_repair_watcher`).
    #[cfg(target_os = "linux")]
    pub(super) tun_watch_token: Mutex<Option<CancellationToken>>,
}

/// A started IPv4 listener bridge, as [`Daemon`] holds it.
#[cfg(feature = "desktop")]
pub(super) struct RunningV4Bridge {
    /// Cancelling it stops the bridge and every listener it opened.
    pub(super) token: CancellationToken,
    /// What it is bridging, or `None` when the macOS app's launchd helper runs
    /// it in another process.
    pub(super) state: Option<Arc<crate::v4bridge::V4BridgeState>>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.mdns.abort();
    }
}

impl Daemon {
    /// The device cert to present when joining, preferring the on-disk copy so a
    /// join issued right after pairing (same process, no restart) carries the
    /// freshly stored cert rather than the value loaded at startup.
    pub fn current_device_cert(&self) -> Option<control::DeviceCert> {
        // Same cert the registry was built with; see
        // `NetworkRegistry::current_device_cert` for why the on-disk copy wins.
        self.registry.current_device_cert()
    }

    /// Coalesced invalidations for incoming offers and transfer status. Subscribe
    /// before reading a snapshot; the receiver does not keep this daemon alive.
    pub fn subscribe_file_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.transfers.subscribe()
    }

    /// In-flight file transfers, both directions, for progress reporting. Cheap:
    /// clones a small vec. Safe to poll.
    pub fn list_transfers(&self) -> Vec<transfers::TransferInfo> {
        self.transfers.list()
    }

    /// Gracefully take the whole node offline: cancel the daemon-wide shutdown
    /// token (stopping every network run loop, the accept loop, and the
    /// data-plane forward tasks) and then close the iroh endpoint so all QUIC
    /// connections terminate cleanly and peers see us drop immediately, rather
    /// than lingering until an idle timeout. Awaiting the close matters for
    /// embedders (mobile) that rebuild a fresh daemon on re-enable: without it
    /// the old endpoint's connections outlive `stop`, so a coordinator keeps the
    /// stale session while the rebuilt endpoint (same node key) comes up and the
    /// device shows offline until the race clears.
    ///
    /// Shutting the protocol router down is what releases the blob store,
    /// and it is not optional for an embedder either: `Router::shutdown` is the
    /// only thing that drives `BlobsProtocol::shutdown` -> `Store::shutdown`,
    /// which is what drops the store's redb `Database` and with it the exclusive
    /// file lock on `blobs/blobs.db`. Without it the lock outlives this call, and
    /// a second open does not fail, it waits: the next `build_headless` in the
    /// same process then blocks until whatever eventually drops the old store
    /// does, if anything does, which on mobile is how a disabled node never comes
    /// back. Close the endpoint concurrently so connection termination does not
    /// wait for the store to flush. Both must finish before this call returns.
    ///
    /// After this the `Daemon` is spent; build a new one to come back online.
    pub async fn shutdown_and_close(&self) {
        let started = Instant::now();
        let tun_attached = self.tun_tasks.lock().unwrap().is_some();
        tracing::info!(tun_attached, "shutdown: cancelling token, closing endpoint");
        self.registry.shutdown_token.cancel();
        self.mdns.stop().await;
        self.management.stop_announcements().await;
        // The DNS background tasks run on bare `tokio::spawn`s that observe their
        // own tokens, not `shutdown_token`, so cancelling the token above does not
        // reach them. They also hold an `Arc<DnsService>`, which on an embedder
        // that rebuilds a daemon in the same process keeps the whole dead service
        // alive; see `DnsService::shutdown_background`.
        self.registry.dns.shutdown_background();
        // Accept handlers hold the registry, which owns the manager they are
        // registered on; drop them so the registry can go with the daemon.
        self.registry.conn.unregister_all();
        let (router_result, ()) =
            tokio::join!(self.router.shutdown(), self.transport.endpoint.close(),);
        if let Err(error) = router_result {
            tracing::warn!(%error, "shutdown: protocol router failed");
        }
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            "shutdown: router stopped, blob store released, endpoint closed"
        );
    }

    #[cfg(all(target_os = "linux", feature = "desktop"))]
    pub(crate) async fn rootless_resolve(&self, name: &str) -> Option<Ipv6Addr> {
        self.registry
            .resolve_peer_name(name.trim_end_matches('.'))
            .await
            .map(|id| derive_ipv6(&id))
    }

    #[cfg(all(target_os = "linux", feature = "desktop"))]
    pub(crate) fn rootless_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Part of the embedding API (used by `ray-mobile`): the host OS observed a
    /// network change (Wi-Fi/cellular switch, roam, airplane mode). On desktop,
    /// netwatch sees route changes itself; on Android its route monitor is a
    /// stub (apps cannot subscribe to netlink route updates), so without this
    /// forward the endpoint sits on dead sockets until something else rebuilds
    /// them. iroh rebinds and re-probes its paths in response.
    pub async fn network_changed(&self) {
        // An idle phone is outgoing-only. Waking the transport rebinds anyway,
        // so a roam while idle costs nothing until the phone sends something.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if self.transport.is_suspended() {
            tracing::debug!("host reported a network change while idle; deferring rebind");
            return;
        }
        tracing::info!("host reported a network change; rebinding endpoint");
        self.transport.endpoint.network_change().await;
        // Re-resolve every network's signed record too. Anything a coordinator
        // tried to push while we were between networks was delivered to an
        // address that had stopped working, and a battery-powered node would
        // otherwise carry that gap until its next long-interval tick. This is
        // also the cheapest moment to ask: the radio is already up for the
        // rebind.
        self.registry.poll_nudge.notify_waiters();
    }

    /// Attach a packet interface to a headless [`DaemonState`] and start the data
    /// plane's forwarding tasks: the TUN writer (`spawn_tun_writer`) and the mesh
    /// forwarding loop (`MeshForwarder::run`, reading `reader` and using the state's
    /// peers/firewall/stats/resolver).
    ///
    /// A fresh `tun_tx`/`tun_rx` channel is created on every call: the new
    /// receiver feeds the writer, and the new sender is stored in the `tun_tx`
    /// cell so incoming send-sites (peer readers, DNS injection) resolve the live
    /// writer via `tun_tx.load()`. This makes re-attach work: after a
    /// [`detach_tun`] the next `attach_tun` swaps in a new sender and a new writer,
    /// so forwarding resumes. This is the exact VPN off/on toggle path on Android.
    ///
    /// This is the embedding API (used by `ray-mobile` and future embedders) and
    /// is also how `run_daemon` wires the desktop OS TUN device. The forwarding
    /// loop runs under a child of `shutdown_token`, and its handles are stored so a
    /// later `down()`/detach can stop the data plane without tearing down the whole
    /// daemon. Desktop attaches exactly once, so the cell is never swapped there.
    pub async fn attach_tun<R: crate::tun::TunRead, W: crate::tun::TunWrite>(
        self: &Arc<Self>,
        reader: R,
        writer: W,
    ) {
        self.registry.peers.set_local_mtu(writer.mtu());
        // Fresh channel per attach. The previous writer (if any) was torn down by
        // `detach_tun`, which dropped the old receiver; swapping in the new sender
        // reconnects every incoming send-site to this writer.
        let (new_tx, new_rx) = mpsc::channel::<Bytes>(256);
        self.registry.tun_tx.store(Arc::new(new_tx.clone()));

        // A dedicated child token so the data plane can be stopped independently
        // of a full daemon shutdown; it still cancels when `shutdown_token` does.
        let cancel = self.registry.shutdown_token.child_token();
        let writer_handle = forward::spawn_tun_writer(
            writer,
            new_rx,
            Arc::clone(&self.active),
            Arc::clone(&self.transport.stats),
        );
        let mesh_handle = {
            let peers = self.registry.peers.clone();
            let firewall = self.registry.firewall.clone();
            let cancel = cancel.clone();
            let stats = Arc::clone(&self.transport.stats);
            let resolver = Arc::clone(&self.registry.dns.resolver);
            // The registry is the forwarding loop's on-demand dial mechanism: when a
            // packet has no live route, the loop asks it to dial the roster member.
            // Present on every node so any peer stays reachable-on-demand after a link
            // idle-closes.
            let dialer = Some(Arc::clone(&self.registry));
            let local_ipv6 = self.transport.identity.local_ipv6();
            let active = Arc::clone(&self.active);
            let fatal = Arc::clone(&self.fatal);
            let shutdown = self.registry.shutdown_token.clone();
            tokio::spawn(async move {
                if let Err(e) = (forward::MeshForwarder {
                    tun: reader,
                    active,
                    local_ipv6,
                    peers,
                    firewall,
                    token: cancel,
                    stats,
                    resolver,
                    tun_tx: new_tx,
                    dialer,
                })
                .run()
                .await
                {
                    let reason = format!("TUN read loop stopped: {e:#}");
                    if fatal.trigger(&shutdown, reason) {
                        tracing::error!(error = %e, "TUN read loop stopped; exiting so the service manager restarts the daemon");
                    } else {
                        tracing::warn!(error = %e, "mesh forwarding loop exited with error");
                    }
                }
            })
        };

        // Self-healing: if `attach_tun` is called twice without an intervening
        // `detach_tun`, stop the previous data plane before installing the new
        // one. `JoinHandle::drop` detaches rather than aborts, so without this
        // the old writer + `MeshForwarder::run` loop would keep running forever on the old
        // fds (a leak of two live mesh loops). On the normal detach->attach path
        // `detach_tun` already took the old tasks, so `replace` returns `None`.
        let new_tasks = TunTasks {
            cancel,
            writer: writer_handle,
            mesh: mesh_handle,
            #[cfg(any(target_os = "android", target_os = "ios"))]
            idle_transport: idle_transport::spawn(
                Arc::clone(&self.registry),
                self.registry.shutdown_token.child_token(),
            ),
        };
        let old = self.tun_tasks.lock().unwrap().replace(new_tasks);
        if let Some(old) = old {
            old.stop();
        }
        // Connections survive mobile VPN toggles; refresh the receive limit for
        // already-connected peers as well as announcing it on future connects.
        let peers = self.registry.peers.clone();
        for (ip, conn) in peers.all_connections() {
            let peers = peers.clone();
            let token = self.registry.shutdown_token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = token.cancelled() => {},
                    _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        announce_network_handles(&peers, &conn, ip),
                    ) => {},
                }
            });
        }
    }

    /// Start forwarding through an interface whose link, routes, and DNS are
    /// already configured by the embedder (for example, NetworkExtension).
    /// Unlike `activate`, this does not change the host network configuration.
    /// Stop it with `detach_tun` before the embedder removes the interface.
    pub async fn attach_external_tun<R: TunRead, W: TunWrite>(
        self: &Arc<Self>,
        reader: R,
        writer: W,
    ) {
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        self.app_ssh_helper.store(true, Ordering::SeqCst);
        self.attach_tun(reader, writer).await;
        self.active.store(true, Ordering::SeqCst);
        #[cfg(feature = "desktop")]
        {
            let settings = config::load();
            if settings.as_ref().is_ok_and(|settings| settings.ssh_enabled) {
                self.start_ssh();
            }
            if settings.map_or(true, |settings| settings.v4_bridge) {
                self.start_v4_bridge();
            }
        }
        self.registry.poll_nudge.notify_waiters();
    }

    /// Part of the embedding API (used by `ray-mobile`'s `down`): stop the
    /// packet-forwarding data plane started by [`attach_tun`] (the TUN writer and
    /// the `MeshForwarder::run` reader loop) WITHOUT tearing down the control plane. The
    /// iroh endpoint and every network connection stay live, so the node remains
    /// reachable to peers and keeps receiving roster/blob updates; only local
    /// packet forwarding over the attached interface stops. Cancelling the loop's
    /// child token and aborting the tasks drops the reader/writer, closing the
    /// underlying fds. Idempotent: a no-op if no interface is attached.
    pub fn detach_tun(&self) {
        #[cfg(feature = "desktop")]
        {
            self.stop_ssh();
            self.stop_v4_bridge();
        }
        self.active
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(tasks) = self.tun_tasks.lock().unwrap().take() {
            tracing::info!("detach_tun: aborting TUN writer + mesh forwarding tasks");
            tasks.stop();
        } else {
            tracing::debug!("detach_tun: no TUN attached");
        }
    }

    /// Point the Magic DNS resolver at the given upstream servers so non-`.ray`
    /// queries are forwarded there instead of refused. The desktop path captures
    /// upstreams from the system resolver config; Android has none to capture, so
    /// the platform reads the underlying network's DNS servers and passes them in.
    pub fn set_dns_upstreams(&self, servers: Vec<Ipv4Addr>) {
        self.registry.dns.resolver.set_upstreams(servers);
    }

    /// Point the Magic DNS resolver at explicit `ip:port` upstreams. Android uses
    /// this to target a loopback `DnsResolver.rawQuery` proxy so non-`.ray`
    /// lookups honor the system Private DNS (DoT/DoH) rather than being forwarded
    /// as cleartext UDP on port 53.
    pub fn set_dns_upstream_addrs(&self, servers: Vec<SocketAddr>) {
        self.registry.dns.resolver.set_upstream_addrs(servers);
    }

    // -----------------------------------------------------------------------
    // Hostname
    // -----------------------------------------------------------------------

    /// Set this node's hostname on `network` and tell its peers.
    pub async fn set_hostname(&self, network: &str, hostname: &str) -> OpResult<Done> {
        use crate::hostname;

        if !hostname::is_valid_hostname(hostname) {
            return Err(OpError::msg(
                "invalid hostname (lowercase ASCII, 1-63 chars)",
            ));
        }

        let (is_coord, state, dht_notify) = match self.registry.networks.get(network) {
            Some(h) => (
                h.role.is_coordinator(),
                Arc::clone(&h.state),
                h.dht_notify.clone(),
            ),
            None => {
                return Err(OpError::msg(format!("network '{network}' not found")));
            }
        };

        let my_identity = self.transport.endpoint.id();

        // The coordinator is authoritative, so it resolves collisions against the
        // roster up front. A member applies its requested name optimistically and
        // lets the coordinator correct it via the authoritative MemberSync.
        let new_hostname = if is_coord {
            let taken = state.read().unwrap().taken_hostnames(my_identity);
            let taken_refs: Vec<&str> = taken.iter().map(|s| s.as_str()).collect();
            hostname::resolve_collision(hostname, &taken_refs)
        } else {
            hostname.to_string()
        };

        // Persist to config first, so a failed save changes nothing. A member
        // also records the rename as a durable pending intent so it keeps
        // being delivered to a coordinator across reconnects/restarts until the
        // signed blob confirms it; a coordinator publishes authoritatively, so
        // it clears any pending intent.
        if let Err(error) = config::update_network(network, |net| {
            net.my_hostname = Some(new_hostname.clone());
            net.pending_hostname = if is_coord {
                None
            } else {
                Some(new_hostname.clone())
            };
            Ok(())
        }) {
            return Err(OpError::msg(format!("could not save hostname: {error:#}")));
        }

        // Update our own member entry.
        if let Ok(mut s) = state.write()
            && let Some(me) = s.group.members.get_mut(&my_identity)
        {
            me.hostname = Some(new_hostname.clone());
        }

        // Update DNS table: remove old entry for our IP, insert new one.
        self.registry
            .dns
            .remove_by_ip(
                network,
                derive_ipv6(&self.transport.identity.local_identity()),
            )
            .await;
        dns::update_hostname(
            &self.registry.dns.hostname_table,
            &self.registry.dns.reverse_table,
            network,
            &new_hostname,
            derive_ipv6(&self.transport.identity.local_identity()),
        )
        .await;

        // Deliver the rename to connected peers via `MeshHello`, regardless of
        // role. Coordinators act on it (`handle_member_hello` applies the rename
        // and republishes the signed record); plain members ignore the claim and
        // pick the name up from that record. A peer coordinator does not act on
        // a `MemberSync`/`BlobUpdated` trigger, so this is how it learns a
        // self-rename without waiting for its group poller.
        self.announce_rename_to_peers(network, my_identity, &new_hostname)
            .await;
        if is_coord {
            // Authoritative: republish the signed blob so members reconverge from
            // the record, and broadcast a `MemberSync` trigger to nudge them.
            tracing::info!(
                network = %network,
                hostname = %new_hostname,
                "coordinator renamed self; republishing blob + broadcasting MemberSync"
            );
            update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await;
            let net_pubkey = state.read().unwrap().network_public_key;
            broadcast_member_sync(&self.registry, net_pubkey, network, None).await;
        }

        let dns_name = format!("{}.{}.{}", new_hostname, network, crate::DNS_DOMAIN);
        Ok(Done(format!("hostname set to {new_hostname} ({dns_name})")))
    }

    /// Fast-path a member's rename to its connected peers via `MeshHello` (only
    /// the coordinator's continuous control reader acts on it, resolving
    /// collisions and broadcasting the authoritative `MemberSync`). The durable
    /// `pending_hostname` intent + reconverge drain backstop the rest.
    pub(super) async fn announce_rename_to_peers(
        &self,
        network: &str,
        my_identity: EndpointId,
        new_hostname: &str,
    ) {
        let peers = self.registry.peers.peers_for_network_with_conn(network);
        let net_pubkey = self.registry.networks.get(network).map(|h| h.network_key);
        tracing::info!(
            network = %network,
            hostname = %new_hostname,
            connected_peers = peers.len(),
            "member rename queued as pending intent; sending MeshHello to connected peers"
        );
        let mut sent = 0usize;
        for (_peer_id, _peer_ip, conn) in &peers {
            if let Ok((mut send, _recv)) = conn.open_bi().await {
                let msg = ControlMsg::MeshHello {
                    identity: my_identity,
                    hostname: Some(new_hostname.to_string()),
                    device_cert: self.current_device_cert(),
                };
                if control::send_msg(&mut send, net_pubkey, &msg).await.is_ok() {
                    sent += 1;
                }
            }
        }
        tracing::debug!(
            network = %network,
            hostname = %new_hostname,
            sent,
            connected_peers = peers.len(),
            "fast-path rename MeshHello delivered; drain backstop covers the rest"
        );
    }
}

impl Daemon {
    /// Create a local network group/folder.
    pub fn create_network_group(&self, name: &str) -> OpResult<Done> {
        let group = config::create_network_group(name).map_err(|e| OpError::msg(format!("{e}")))?;
        Ok(Done(format!("group '{}' created", group.name)))
    }

    /// Rename a local network group/folder and update its assigned networks.
    pub fn rename_network_group(&self, name: &str, new_name: &str) -> OpResult<Done> {
        let group = config::rename_network_group(name, new_name)
            .map_err(|e| OpError::msg(format!("{e}")))?;
        Ok(Done(format!(
            "group '{}' renamed to '{}'",
            name.trim(),
            group.name
        )))
    }

    /// Delete a local network group/folder, leaving its networks ungrouped.
    pub fn delete_network_group(&self, name: &str) -> OpResult<Done> {
        let unassigned =
            config::delete_network_group(name).map_err(|e| OpError::msg(format!("{e}")))?;
        let trimmed = name.trim();
        let message = match unassigned {
            0 => format!("group '{trimmed}' deleted"),
            1 => format!("group '{trimmed}' deleted (1 network ungrouped)"),
            n => format!("group '{trimmed}' deleted ({n} networks ungrouped)"),
        };
        Ok(Done(message))
    }

    /// List local network groups in display order (sorted by `created_at`).
    pub fn list_network_groups(&self) -> OpResult<Vec<ipc::NetworkGroup>> {
        config::list_network_groups().map_err(|e| OpError::msg(format!("{e}")))
    }

    /// Assign a network to a local group (auto-creating the group if needed),
    /// or remove it from its group when `group` is `None` or empty.
    pub fn assign_network_group(&self, network: &str, group: Option<&str>) -> OpResult<Done> {
        let assigned = config::assign_network_group(network, group)
            .map_err(|e| OpError::msg(format!("{e}")))?;
        let message = match assigned.as_deref() {
            Some(g) => format!("network '{network}' assigned to group '{g}'"),
            None => format!("network '{network}' removed from its group"),
        };
        Ok(Done(message))
    }
}
