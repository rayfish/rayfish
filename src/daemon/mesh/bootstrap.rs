//! Daemon process bootstrap and the IPC server. Moved out of `daemon/mod.rs`.
//!
//! `run_daemon` is the process entry point (called by the `ray daemon`
//! command): it builds the shared [`Daemon`], reconnects saved networks,
//! and runs the IPC accept loop until shutdown. `build_daemon` wires the endpoint
//! / TUN / protocol router / metrics; `serve_ipc` + `handle_ipc_client` answer
//! `ray` CLI requests over the Unix socket. These live in a `mesh/` submodule
//! (a descendant of `daemon`) so they can still construct `Daemon` and reach
//! its private fields without widening visibility.

#[cfg(unix)]
use std::fs::File;
use std::sync::Mutex;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(any(unix, windows))]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::codec::Framed;
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;

use iroh_blobs::provider::events::{
    ConnectMode, EventMask, EventSender, ProviderMessage, RequestMode, RequestUpdate,
};

use super::super::*;
use super::diagnostics::Hangup;
#[cfg(unix)]
use crate::listener::AcceptBackoff;
#[cfg(windows)]
use crate::windows_security::identity as windows_identity;

/// How often the blob store sweeps untagged blobs. This is reclaim latency, not
/// correctness: a finished transfer's bytes linger at most this long after its
/// tag goes away. Kept coarse because a sweep walks the whole store, and on a
/// phone that is a wakeup nobody asked for.
const BLOB_GC_INTERVAL: Duration = Duration::from_secs(600);

pub async fn run_daemon(token: CancellationToken, stats: Arc<ForwardMetrics>) -> Result<()> {
    #[cfg(target_os = "linux")]
    crate::rlimit::raise_nofile_limit();

    // Claim the process-wide IPC endpoint before constructing anything that
    // changes host state. In particular, a second daemon must fail before it
    // creates a TUN, installs routes, or rewrites DNS. The Unix binder probes a
    // live socket instead of unlinking it; Windows' first pipe instance is the
    // equivalent exclusive claim.
    #[cfg(unix)]
    let ipc = bind_ipc_socket(&ipc::socket_path()).await?;
    #[cfg(windows)]
    let ipc = claim_daemon_pipe()?;

    // Repair a leftover `/etc/resolv.conf` before anything reads it. A hard kill
    // or reboot leaves ours in place (nameserver = our own Magic DNS), and the
    // endpoint's DNS resolver snapshots the file once at construction, so
    // building first would point every pkarr lookup at a resolver that has no
    // upstreams until `activate` configures them. `DnsService::configure` calls
    // this again later; it is idempotent (the backup is consumed here).
    crate::dns::config::restore_stale_backups();

    // Build the always-on infrastructure without a packet interface, then attach
    // the desktop OS TUN device below. The headless builder is the same one
    // `build_headless()` exposes to embedders (mobile), so both paths share
    // identical construction.
    // Desktop honors the persisted `on_demand` config (default off); the mobile
    // embedder forces it on via `build_headless`.
    let daemon = build_daemon(token.clone(), stats, None).await?;

    // Attach the real OS TUN device: create it, record its name, and spawn the
    // writer + `MeshForwarder::run` forwarding loop. On Android the packet interface is a
    // `VpnService` fd attached later by `ray-mobile` via `attach_tun`, and on iOS
    // the NetworkExtension utun, so this is skipped there.
    #[cfg(not(embedded_tun))]
    {
        let my_ipv6 = derive_ipv6(&daemon.transport.identity.local_identity());
        #[cfg(target_os = "linux")]
        let device = tun::create_with_offload(my_ipv6, daemon.linux_mesh_offload);
        #[cfg(not(target_os = "linux"))]
        let device = tun::create(my_ipv6);
        let (tun_reader, tun_writer, tun_name) =
            device.await.context("failed to create TUN device")?;
        daemon.registry.tun_name.store(Arc::new(tun_name));
        daemon.fatal.arm();
        daemon.attach_tun(tun_reader, tun_writer).await;
    }

    // Connect the control plane (mesh connections) once, for the daemon's
    // whole lifetime, then bring the data plane up. `ray up`/`ray down` toggle
    // only the data plane after this; connections persist across `down` so the
    // node stays online to peers.
    daemon.registry.connect_all_networks().await;
    tokio::spawn(Arc::clone(&daemon.registry).run_restore_supervisor());
    daemon.connect.resume_outgoing_connects();
    daemon.spawn_exit_reapply_listener();
    daemon.spawn_exit_kernel_watch();
    #[cfg(target_os = "linux")]
    spawn_resume_watch(Arc::clone(&daemon));
    // A failed activation returns its reason to whoever asked, and at service
    // start that is nobody: log it here, or a daemon that never got its data
    // plane up says nothing about why in `ray logs`. (Warnings from a partial
    // activation are logged by `activate` itself, for the same reason.)
    if let IpcMessage::Error { message } = daemon.activate(None).await {
        tracing::error!("data plane did not start: {message}");
    }

    // Opt-in automatic updates: a single daemon-wide task that periodically
    // checks for a newer stable release and swaps + restarts onto it. Desktop-only
    // (the self-replacing updater is not built into the Android lib).
    #[cfg(feature = "desktop")]
    if daemon.auto_update {
        spawn_auto_update(daemon.registry.shutdown_token.clone());
    }

    let result = serve_ipc(&daemon, token, ipc).await;

    // Close connections while protocol handlers flush their persistent state.
    daemon.shutdown_and_close().await;

    // A data-plane failure cancelled the token: exit non-zero so the service
    // manager brings up a fresh daemon with a new TUN.
    if let Some(reason) = daemon.fatal.take() {
        return Err(anyhow::anyhow!(reason));
    }
    result
}

/// Run a private userspace instance without touching host network configuration.
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub async fn run_rootless(
    options: crate::rootless::Options,
    token: CancellationToken,
) -> Result<()> {
    use crate::instance::{ensure_private_dir, user_instance};
    use crate::rootless::{proxy::Proxy, stack};
    let instance = user_instance().context("rootless instance was not selected")?;
    ensure_private_dir(&instance.directory, instance.owner_uid)?;
    ensure_private_dir(&instance.runtime, instance.owner_uid)?;
    ensure_private_dir(&crate::logs::directory::log_dir(), instance.owner_uid)?;
    let socket = bind_ipc_socket(&ipc::socket_path()).await?;
    let proxy = Proxy::bind(options, instance).await?;
    let daemon = build_daemon(token.clone(), Arc::new(ForwardMetrics::default()), None).await?;
    let result = async {
        let mut network = stack::new(
            daemon.transport.identity.local_ipv6(),
            &proxy.ports(),
            Arc::clone(&daemon.active),
        )?;
        daemon.fatal.arm();
        daemon.attach_tun(network.reader, network.writer).await;
        daemon.registry.connect_all_networks().await;
        // This supervisor is owned by the shutdown token and the registry.
        let restore = tokio::spawn(Arc::clone(&daemon.registry).run_restore_supervisor());
        daemon.connect.resume_outgoing_connects();
        if let IpcMessage::Error { message } = daemon.activate(None).await {
            restore.abort();
            anyhow::bail!("{message}");
        }
        let result = async {
            proxy.print_instructions(instance).await?;
            tracing::info!("rootless userspace networking ready");
            tokio::select! {
                result = network.driver.run(token.clone()) => result,
                result = proxy.run(Arc::clone(&daemon), network.stack, network.listeners, token.clone()) => result,
                result = accept_ipc(socket, &daemon, token.clone(), IpcHost::Rootless { owner_uid: instance.owner_uid }) => result,
            }
        }.await;
        daemon.detach_tun();
        token.cancel();
        restore.abort();
        match restore.await {
            Ok(()) => {},
            Err(error) if error.is_cancelled() => {},
            Err(error) => tracing::warn!(%error, "rootless restore supervisor failed"),
        }
        result
    }.await;
    daemon.detach_tun();
    daemon.shutdown_and_close().await;
    if let Some(reason) = daemon.fatal.take() {
        anyhow::bail!("{reason}");
    }
    result
}

/// Construct all always-on daemon infrastructure: identity, iroh endpoint, blob
/// store, TUN device, forwarding loop, DNS resolver, mDNS discovery, protocol
/// router, and metrics server. Returns the shared [`Daemon`] (still on
/// standby, so the caller is expected to run [`Daemon::activate`]) and the
/// metrics-server guard, which must outlive the process.
/// The ALPNs the endpoint advertises at boot: supported mesh versions plus the
/// network-independent blobs / file-transfer / pairing / connect ALPNs. A
/// freshly-started daemon with no active network must still accept `ray pair` /
/// `ray send` / `ray connect`, otherwise the initial handshake fails with "peer
/// doesn't support any known protocol" until the first create/join triggers
/// `refresh_alpns()`.
fn initial_alpns() -> Vec<Vec<u8>> {
    // Each mesh version carries every network, so this set is independent of
    // the saved networks.
    let mut alpns = transport::mesh_alpns();
    alpns.extend([
        iroh_blobs::protocol::ALPN.to_vec(),
        transport::FILES_ALPN.to_vec(),
        PAIR_ALPN.to_vec(),
        PAIR_V2_ALPN.to_vec(),
        transport::CONNECT_ALPN.to_vec(),
        transport::INVITE_ALPN.to_vec(),
        crate::management::ALPN.to_vec(),
        crate::management::V2_ALPN.to_vec(),
        crate::management::LEGACY_ALPN.to_vec(),
    ]);
    alpns
}

/// Construct a headless [`Daemon`] for an embedder (used by `ray-mobile`
/// and future embedders). Builds the same infrastructure as `run_daemon` minus
/// the OS TUN device and the Unix-socket IPC server: the caller supplies a
/// packet interface via [`Daemon::attach_tun`]. The returned daemon is on
/// standby (no data plane), with its saved networks' control plane connected.
pub async fn build_headless(on_demand: bool) -> Result<Arc<Daemon>> {
    let token = CancellationToken::new();
    let stats = Arc::new(ForwardMetrics::default());
    let daemon = build_daemon(token, stats, Some(on_demand)).await?;
    // Bring the saved networks' control plane up, matching `run_daemon`.
    daemon.registry.connect_all_networks().await;
    tokio::spawn(Arc::clone(&daemon.registry).run_restore_supervisor());
    daemon.connect.resume_outgoing_connects();
    daemon.spawn_exit_reapply_listener();
    daemon.spawn_exit_kernel_watch();
    // Control readers and the join path now run their network ops (promotion,
    // self-unpair) directly via NetworkRegistry, so a headless embedder needs no
    // hand-off drain loop.
    Ok(daemon)
}

/// Build all always-on daemon infrastructure WITHOUT a packet interface or the
/// Unix-socket IPC server. The returned [`Daemon`] is on standby (no data
/// plane); attach a TUN with [`Daemon::attach_tun`], connect saved networks,
/// then bring the data plane up with [`Daemon::activate`]. The promotion
/// receiver and metrics-server guard are stashed on the state for the caller.
///
/// Shared by [`run_daemon`] (desktop) and [`build_headless`] (embedders).
///
/// `on_demand` is the embedder's own choice; `None` takes the config value, as
/// the desktop daemon does. The config file is not the embedder's source of
/// truth: on Android the user's choice lives in the app's own preferences and
/// the config directory is app-private, so the value has to arrive as an
/// argument at construction time.
///
/// The endpoint is built long before the rest of the infrastructure, so every
/// `?` after that point would drop a live endpoint (iroh logs "Endpoint dropped
/// without calling `Endpoint::close`. Aborting ungracefully."). That is only
/// noise for the desktop binary, which exits anyway, but an embedder retries:
/// `Node::start` is called again on every enable, so a failing build would stack
/// one abandoned endpoint per attempt for the life of the process. Close it here
/// instead, on the way out.
async fn build_daemon(
    token: CancellationToken,
    stats: Arc<ForwardMetrics>,
    on_demand: Option<bool>,
) -> Result<Arc<Daemon>> {
    let mut endpoint = None;
    let result = build_daemon_inner(token, stats, on_demand, &mut endpoint).await;
    if result.is_err()
        && let Some(ep) = endpoint
    {
        tracing::warn!("daemon build failed; closing the endpoint it had already created");
        ep.close().await;
    }
    result
}

/// The body of [`build_daemon`]. `endpoint_out` is filled the moment the iroh
/// endpoint exists, so the caller can close it if any later step fails.
async fn build_daemon_inner(
    token: CancellationToken,
    stats: Arc<ForwardMetrics>,
    on_demand: Option<bool>,
    endpoint_out: &mut Option<Endpoint>,
) -> Result<Arc<Daemon>> {
    // Relocate a pre-/etc config tree into /etc/rayfish (Linux upgrade path)
    // before anything reads identity or config. No-op on macOS / once migrated.
    config::migrate_location();
    // Then finish a `ray rename` a crash interrupted, before anything reads the
    // saved networks or the firewall rules by name.
    finish_interrupted_rename();

    // --- Identity (persistent transport key + optional device certificate) ---
    let key = identity::load_or_create()?;
    let public_key = key.public();
    // Before the device cert is read or any network restored, so that an unpair
    // a restart interrupted leaves neither behind.
    super::unpairing::finish_interrupted_unpair();
    let device_cert = identity::load_device_cert()?;
    if let Some(ref cert) = device_cert {
        tracing::info!(user = %cert.user_identity.fmt_short(), "loaded device certificate");
    }
    let identity = IrohIdentityProvider::new(public_key);
    let my_ip = identity.local_ipv6();
    // Register our mesh address for the userspace SSH port NAT (configured port
    // <-> the embedded server's listen port). Stays inactive until `ssh on`.
    forward::init_ssh_nat(my_ip);

    // --- iroh endpoint (one ALPN per saved network + the blobs ALPN) ---
    let app_config = tokio::task::spawn_blocking(crate::endpoint_hints::load_for_startup)
        .await
        .context("endpoint hint cleanup task failed")??;
    // On-demand mode: the platform (mobile embedder) may force it; otherwise honor
    // config (on by default). Computed here so it can thread into the registry.
    let on_demand = on_demand.unwrap_or(app_config.on_demand);
    // Resolve the pkarr relay once for this daemon. It travels with the
    // transport foundation so an embedded stop/start cannot inherit a prior
    // daemon's discovery-DNS configuration.
    let pkarr_relay_url = dht::pkarr_relay_url(&app_config.discovery_dns);
    let alpns = initial_alpns();
    let use_tor = app_config
        .networks
        .iter()
        .any(|net| net.transport.as_ref().is_some_and(|t| t.is_tor()));
    let (ep, warm_lookup, mainline) =
        transport::create_endpoint_with_discovery(key.clone(), alpns, use_tor, &app_config).await?;
    *endpoint_out = Some(ep.clone());
    stats
        .mesh_quic_segmentation_offload_enabled
        .set(i64::from(app_config.mesh_quic_offload_enabled()));

    // Built before the blob store below, because the provider event pump that
    // feeds it (a bit further down, once `blobs_proto` exists) needs the
    // registry to already be there to hand transfer updates to.
    let transfers = Arc::new(transfers::TransferRegistry::new());

    // --- Content-addressed blob store (membership/file transfer) ---
    let blobs_dir = config::blobs_dir()?;
    // GC is what actually frees a transfer's bytes: `Blobs::delete` is private
    // ("users should rely only on garbage collection"), so dropping a tag only
    // marks the blob collectable and this periodic sweep is what reclaims it.
    // Without it the store grew forever, keeping every file ever sent next to the
    // original and every file ever received next to the copy in Downloads.
    //
    // Membership snapshots share this store but are added with a permanent tag,
    // so a sweep never touches them; only untagged transfer blobs are collected.
    let mut blob_opts = iroh_blobs::store::fs::options::Options::new(&blobs_dir);
    blob_opts.gc = Some(iroh_blobs::store::GcConfig {
        interval: BLOB_GC_INTERVAL,
        add_protected: None,
    });
    let blob_store = FsStore::load_with_opts(blobs_dir.join("blobs.db"), blob_opts)
        .await
        .context("failed to open blob store")?;
    // Provider events tell us when a peer actually reads a blob out of our store,
    // which is the only signal a sender gets that its file arrived: `send_file`
    // returns when the *offer* lands, not when the bytes move. `NotifyLog` gives
    // us per-request transfer events with no interception; `get` is the only
    // request-mode field this crate version actually reads, so it gates
    // notifications for all four request kinds (get, get_many, push, observe),
    // not just get. What this actually guarantees: our pump body below never
    // awaits anything except `recv` (each request's update stream is drained by
    // a task spawned immediately), and transfer progress is sent with `try_send`
    // and dropped rather than blocking, so a slow pump cannot itself stall the
    // provider. It does not mean the provider can never block on us:
    // `client_connected` and `notify_streaming` do await on this channel (64
    // slots), so a wedged pump would still backpressure connection setup.
    // `connected: Notify` (also non-intercepting) is the only way to learn *who*
    // is pulling: a `GetRequestReceivedNotify` carries a connection id, not a
    // peer id, so without this we could only match on hash, which can't tell two
    // recipients of the same file apart.
    let (blob_events, mut blob_event_rx) = EventSender::channel(
        64,
        EventMask {
            connected: ConnectMode::Notify,
            get: RequestMode::NotifyLog,
            ..EventMask::DEFAULT
        },
    );
    let blobs_proto = BlobsProtocol::new(&blob_store, Some(blob_events));

    // A completed pull is also the sender's cue to release its copy of the blob,
    // but `FileService` does not exist yet at this point in the wiring and the
    // service graph stays acyclic, so the pump reports completions over a channel
    // that a drain task hands to `FileService` once it has been built.
    let (send_done_tx, mut send_done_rx) =
        tokio::sync::mpsc::channel::<(iroh_blobs::Hash, EndpointId)>(64);

    // Pump provider events into the transfer registry. Roster (group blob) fetches
    // ride the same blobs ALPN, so events for hashes we never registered as an
    // outgoing file send are dropped by the registry regardless of who pulled them.
    {
        let transfers = Arc::clone(&transfers);
        let token = token.clone();
        let send_done_tx = send_done_tx.clone();
        tokio::spawn(async move {
            // Connection id -> resolved peer, built from `ClientConnected` and
            // pruned on `ConnectionClosed`. Only ever touched from this single
            // task, so a plain map needs no lock.
            let mut connections: HashMap<u64, EndpointId> = HashMap::new();
            loop {
                let msg = tokio::select! {
                    _ = token.cancelled() => break,
                    msg = blob_event_rx.recv() => match msg {
                        Some(msg) => msg,
                        None => break,
                    },
                };
                match msg {
                    ProviderMessage::ClientConnectedNotify(msg) => {
                        if let Some(endpoint_id) = msg.inner.endpoint_id {
                            connections.insert(msg.inner.connection_id, endpoint_id);
                        }
                    }
                    ProviderMessage::ConnectionClosed(msg) => {
                        connections.remove(&msg.inner.connection_id);
                    }
                    // Only the notify variant arrives under `NotifyLog`, and only for
                    // get requests: everything else in the mask is off.
                    ProviderMessage::GetRequestReceivedNotify(msg) => {
                        let hash = msg.inner.request.hash;
                        let connection_id = msg.inner.connection_id;
                        // Resolved now, synchronously, while still on the single task
                        // that owns `connections`; the request-tracking task below
                        // only needs the already-resolved value.
                        let peer = connections.get(&connection_id).copied();
                        let transfers = Arc::clone(&transfers);
                        let mut updates = msg.rx;
                        let send_done_tx = send_done_tx.clone();
                        tokio::spawn(async move {
                            let Some(peer) = peer else {
                                // No resolved peer for this connection (a roster
                                // fetch, or a connection whose `ClientConnected` we
                                // missed): drain without matching, so we never fall
                                // back to hash-only matching and never stall the
                                // provider by leaving its update channel unread.
                                // Warn, not debug: every drop here is a pull whose
                                // transfer can never be marked finished and whose
                                // blob is never reclaimed, so the sender is left
                                // showing "waiting to accept" forever. If this is
                                // firing for real file transfers it is a bug, not
                                // noise.
                                tracing::warn!(
                                    connection_id,
                                    %hash,
                                    "provider event with no resolved peer; dropping"
                                );
                                while let Ok(Some(_)) = updates.recv().await {}
                                return;
                            };
                            while let Ok(Some(update)) = updates.recv().await {
                                match update {
                                    RequestUpdate::Started(_) => {
                                        transfers.provider_started(hash, peer)
                                    }
                                    RequestUpdate::Progress(p) => {
                                        transfers.provider_progress(hash, peer, p.end_offset)
                                    }
                                    RequestUpdate::Completed(_) => {
                                        // Once per transfer, and the only signal a
                                        // sender gets that its file actually landed:
                                        // worth an info line on both ends.
                                        tracing::info!(
                                            peer = %peer.fmt_short(),
                                            %hash,
                                            "peer finished pulling a blob from us"
                                        );
                                        transfers.provider_finished(hash, peer, true);
                                        // Full pull: the receiver has the bytes, so
                                        // our copy can go. Dropped rather than
                                        // awaited so a wedged drain cannot stall
                                        // the provider's update stream.
                                        let _ = send_done_tx.try_send((hash, peer));
                                    }
                                    RequestUpdate::Aborted(_) => {
                                        transfers.provider_finished(hash, peer, false)
                                    }
                                }
                            }
                        });
                    }
                    // Not something we track (Rayfish only issues single-blob
                    // Gets today), but `get: RequestMode::NotifyLog` above gates
                    // all four request kinds in this crate version, not just
                    // Get, so these three CAN arrive (e.g. from a future
                    // get_many/HashSeq fetch). Each carries an `rx` update
                    // channel the provider writes progress into; if we drop it
                    // unread, the provider's `transfer_progress` gets
                    // `SendError::ReceiverClosed` and aborts the request. Drain
                    // it to completion and discard, same as the Get arm, but
                    // without touching the registry.
                    ProviderMessage::GetManyRequestReceivedNotify(msg) => {
                        let mut updates = msg.rx;
                        tokio::spawn(
                            async move { while let Ok(Some(_)) = updates.recv().await {} },
                        );
                    }
                    ProviderMessage::PushRequestReceivedNotify(msg) => {
                        let mut updates = msg.rx;
                        tokio::spawn(
                            async move { while let Ok(Some(_)) = updates.recv().await {} },
                        );
                    }
                    ProviderMessage::ObserveRequestReceivedNotify(msg) => {
                        let mut updates = msg.rx;
                        tokio::spawn(
                            async move { while let Ok(Some(_)) = updates.recv().await {} },
                        );
                    }
                    _ => {}
                }
            }
        });
    }

    // --- Packet interface: deferred to `attach_tun` ---
    // No OS TUN device or forwarding loop is created here. On desktop `run_daemon`
    // creates the real device and calls `attach_tun`; on embedders (mobile) the
    // `VpnService` fd is attached the same way. `tun_name` starts as a placeholder
    // and is overwritten when a real interface is attached.
    // Shared with NetworkRegistry (for the leave/teardown DNS search-domain
    // refresh); run_daemon overwrites the string in place once the real TUN is up.
    let tun_name = Arc::new(arc_swap::ArcSwap::from_pointee(String::from("rayfish")));
    // Append-only audit log of peer connect/disconnect events. If it can't be
    // opened (e.g. unwritable config dir) the daemon still runs without auditing.
    let peers = match audit::AuditLog::open() {
        Ok(log) => PeerTable::with_audit(Arc::new(log)),
        Err(e) => {
            tracing::warn!(error = %e, "failed to open audit log; peer events will not be audited");
            PeerTable::new()
        }
    };
    let peers = peers.with_engine(app_config.quic_engine);
    let mut fw_config = firewall::load_firewall().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "failed to load firewall config, using defaults");
        firewall::FirewallConfig::default()
    });
    // An identity restore and an interrupted unpair delete networks without a
    // live firewall. A config that cannot be read is not a deleted one.
    if fw_config.drop_suggestions_of(|net| matches!(config::load_network(net), Ok(None)))
        && let Err(e) = firewall::save_firewall(&fw_config)
    {
        tracing::warn!(error = %e, "failed to persist firewall config");
    }
    let shared_firewall = SharedFirewall::new(fw_config);
    shared_firewall.clone().spawn_evictor(token.clone());
    let active = Arc::new(AtomicBool::new(false));
    // Placeholder sender whose receiver is dropped immediately: no real channel
    // exists until `attach_tun` creates one and swaps it in. `attach_tun`
    // (desktop: once at boot; mobile: on each `up()`) recreates the channel, spawns
    // the TUN writer + `MeshForwarder::run` forwarding loop, and stores the live sender here.
    let tun_tx = {
        let (placeholder_tx, _placeholder_rx) = mpsc::channel::<Bytes>(1);
        Arc::new(arc_swap::ArcSwap::from_pointee(placeholder_tx))
    };
    let device_user_map = peers::DeviceUserMap::new();

    // --- Magic DNS resolver + optional mDNS local discovery ---
    let hostname_table = dns::new_hostname_table();
    let reverse_table = dns::new_reverse_table();
    let dns_resolver = std::sync::Arc::new(crate::dns::resolver::Resolver::new(
        Arc::clone(&hostname_table),
        Arc::clone(&reverse_table),
    ));
    dns_resolver.set_short_names(app_config.dns_mode.short_names());
    // Built here (not in the struct literal) so NetworkRegistry can share it for
    // the leave/teardown DNS cleanup.
    let dns = Arc::new(DnsService::new(
        hostname_table,
        reverse_table,
        Arc::clone(&dns_resolver),
        derive_ipv6(&identity.local_identity()),
    ));
    // Stays empty when mDNS is off, so `ray mdns scan` reports nothing rather
    // than stale sightings from a previous run.
    let lan_peers = Arc::new(LanPeers::new());
    // Set while a phone is idle and outgoing-only; mDNS skips its windows then.
    let suspended = Arc::new(AtomicBool::new(false));
    let mdns = MdnsDiscovery::new(&ep, Arc::clone(&lan_peers), Arc::clone(&suspended))?;
    if app_config.mdns_enabled {
        if let Err(error) = mdns.start().await {
            tracing::warn!(%error, "failed to start mDNS discovery");
        }
    } else {
        tracing::info!("mDNS discovery disabled");
    }

    // --- Protocol router + the shared Daemon ---
    // Group the foundation handles so extracted services can depend on
    // `Arc<Transport>`. Clones here are cheap (all fields are `Arc`-backed); the
    // loose `Daemon` fields below still hold the originals until the daemon
    // god object is dissolved.
    let transport = Arc::new(Transport::new(
        ep.clone(),
        identity.clone(),
        blob_store.clone(),
        Arc::clone(&stats),
        TransportBootstrap {
            lan_peers,
            warm_lookup,
            pkarr_relay_url,
            mainline,
            #[cfg(any(target_os = "android", target_os = "ios"))]
            suspended,
            #[cfg(any(target_os = "android", target_os = "ios"))]
            relay_map: transport::configured_relay_map(&app_config.relay)?,
        },
    )?);
    // The per-peer connection driver is built once here and shared by the
    // ProtocolRouter (which delegates the mesh ALPN to it) and the
    // NetworkRegistry (which re-registers a network's handler on promotion).
    let conn = Arc::new(ConnectionManager::new());
    // Daemon-wide disconnect channel: every per-connection data reader reports
    // peer drops here, drained by the single connection supervisor. Built here
    // (before the registry) so the supervisor can own the receiver.
    let (disconnect_tx, disconnect_rx) = mpsc::channel::<forward::DisconnectEvent>(256);
    let registry = Arc::new(NetworkRegistry::new(RegistryHandles {
        transport: Arc::clone(&transport),
        peers: peers.clone(),
        conn: Arc::clone(&conn),
        dns: Arc::clone(&dns),
        tun_name: Arc::clone(&tun_name),
        device_cert: device_cert.clone(),
        shutdown_token: token.clone(),
        firewall: shared_firewall.clone(),
        device_user_map: device_user_map.clone(),
        tun_tx: Arc::clone(&tun_tx),
        disconnect_tx,
        on_demand,
        idle_timeout: app_config.idle_timeout(),
    }));
    // FileService owns file transfer + pairing. It evaluates own-device auto-accept
    // directly (no worker channel) and clears a re-paired device's nullifier by
    // calling NetworkRegistry directly (was the reauth_tx hand-off channel), so it
    // depends on Transport (endpoint + blobs) and NetworkRegistry.
    let files = Arc::new(FileService::new(
        key.clone(),
        Arc::clone(&transport),
        Arc::clone(&registry),
        device_user_map.clone(),
        Arc::clone(&transfers),
    ));
    // Drain completed pulls into the blob reclaim (see the channel above).
    tokio::spawn({
        let files = Arc::clone(&files);
        let token = token.clone();
        async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    msg = send_done_rx.recv() => match msg {
                        Some((hash, peer)) => files.note_send_completed(hash, peer),
                        None => break,
                    },
                }
            }
        }
    });

    let connect = Arc::new(ConnectService::new(Arc::clone(&registry)));
    let management = Arc::new(ManagementService::new(
        Arc::clone(&transport),
        Arc::clone(&registry),
        key.clone(),
    ));
    let protocol_router = Arc::new(ProtocolRouter::new(
        blobs_proto,
        Arc::clone(&files),
        Arc::clone(&connect),
        Arc::clone(&management),
        Arc::clone(&conn),
    ));
    // The registry (re)connect paths drive a dialed connection's demux through the
    // router; install it now that it exists (the registry was built before it).
    registry.set_protocol_router(&protocol_router);
    // Single daemon-wide connection supervisor: consumes every data reader's
    // disconnect and, per dropped identity, prunes departed peers we coordinate and
    // reconnects the rest across all their shared networks. Spawned here (not in
    // `run_daemon`) so embedders built via `build_headless` (mobile) get it too;
    // without it a transient QUIC drop between two mobile peers would never
    // reconnect and the bounded disconnect channel would eventually back up.
    tokio::spawn(Arc::clone(&registry).run_connection_supervisor(disconnect_rx, token.clone()));
    // Drive the unpairs this device saved, and the devices `ray unpair` still
    // has to tell, until the other side confirms. Spawned here, so the mobile
    // embedder gets them too.
    tokio::spawn(Arc::clone(&registry).run_unpair_requests());
    tokio::spawn(Arc::clone(&registry).run_unpair_notices());
    tokio::spawn(Arc::clone(&registry).run_pending_admin_grants());

    // Idle teardown is per-connection now: each `MeshConnection` closes itself when
    // it goes idle (see its run loop), gated on `on_demand` + the peer advertising
    // support. No separate reaper task.

    // Install the daemon-wide mesh dispatch context and spawn the protocol Router
    // *before* building the Daemon. The dispatch holds the registry, and the Router only needs the services
    // (registry/files/connect/blobs), not the Daemon struct, so ordering it here
    // lets `router` be a plain owned field instead of a set-after-construction
    // `Option`. Dispatch must be installed before the accept loop starts handing
    // out connections, hence the order.
    protocol_router.set_mesh_dispatch(MeshDispatch {
        registry: Arc::downgrade(&registry),
        token: token.clone(),
        on_peer_connected: {
            // Deliver queued `ray send` offers the moment their peer connects.
            // Weak, as the dispatch is: the registry owns it.
            let files = Arc::downgrade(&files);
            let registry = Arc::downgrade(&registry);
            Arc::new(move |peer| {
                let (Some(files), Some(registry)) = (files.upgrade(), registry.upgrade()) else {
                    return;
                };
                if registry
                    .current_device_cert()
                    .is_some_and(|cert| cert.user_identity == peer)
                {
                    registry.poll_nudge.notify_waiters();
                }
                if let Ok(config) = config::load() {
                    if config
                        .pending_unpairs
                        .iter()
                        .any(|entry| entry.cert.user_identity == peer)
                    {
                        registry.unpair_nudge.notify_one();
                    }
                    if config
                        .pending_unpair_notices
                        .iter()
                        .any(|entry| entry.device == peer)
                    {
                        registry.notice_nudge.notify_one();
                    }
                }
                tokio::spawn(async move { files.flush_outbox_for(peer).await });
            })
        },
    });
    // Slow safety net for offers whose delivery failed transiently while the
    // peer connection stayed up (the connect hook won't refire until the peer
    // reconnects). `outbox_peers` only yields currently connected peers, so
    // this never dials into the void.
    tokio::spawn({
        let files = Arc::clone(&files);
        let token = token.clone();
        async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(file_service::OUTBOX_SWEEP_INTERVAL) => {}
                }
                for peer in files.outbox_peers() {
                    let files = Arc::clone(&files);
                    tokio::spawn(async move { files.flush_outbox_for(peer).await });
                }
            }
        }
    });
    // The Router owns the endpoint accept loop and dispatches by ALPN. It aborts on
    // drop, so the Daemon owns it for the process lifetime and shuts it down on exit.
    let router = protocol_router.build_router(transport.endpoint.clone());
    // The router sorts its ALPN map. Restore our preference order so peers that
    // offer several management or pairing versions negotiate the newest one.
    transport.endpoint.set_alpns(initial_alpns());
    management.start_announcements(token.clone());

    // Prometheus metrics server. Its guard is kept alive by the Daemon (dropping it
    // stops the export); built here from the local handles so it can be a plain
    // owned field. `None` if it failed to bind.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let metrics_server = if crate::instance::is_rootless() {
        None
    } else {
        spawn_metrics_server(
            Arc::clone(&stats),
            peers.clone(),
            &transport.endpoint,
            token.clone(),
        )
        .await
    };
    // A phone has no Prometheus scraper and no way to reach one, and the server
    // brings a 60s per-peer sampling loop with it (`PeerMetrics::spawn_collector`):
    // a wakeup a minute, forever, for an endpoint nobody reads.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let metrics_server: Option<MetricsServer> = None;

    let auto_update = app_config.auto_update;
    let daemon = Arc::new(Daemon {
        transport,
        registry,
        connection_history: Mutex::new(Default::default()),
        paired_network_joins: Arc::new(DashSet::new()),
        start: Instant::now(),
        protocol_router: Arc::clone(&protocol_router),
        mdns,
        auto_update,
        #[cfg(target_os = "linux")]
        linux_mesh_offload: app_config.mesh_offload,
        tun_tasks: Mutex::new(None),
        #[cfg(target_os = "macos")]
        external_exit_tun: AtomicBool::new(false),
        #[cfg(target_os = "macos")]
        external_exit_staging: AtomicBool::new(false),
        fatal: Arc::default(),
        exit_reconcile: AsyncMutex::new(()),
        _metrics_server: metrics_server,
        router,
        files,
        transfers,
        connect,
        management,
        active: Arc::clone(&active),
        data_plane_lifecycle: AsyncMutex::new(()),
        #[cfg(feature = "desktop")]
        ssh_authz: crate::ssh::new_authz(),
        #[cfg(feature = "desktop")]
        ssh_token: Mutex::new(None),
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        app_ssh_helper: AtomicBool::new(false),
        #[cfg(feature = "desktop")]
        v4_bridge: Mutex::new(None),
        #[cfg(target_os = "linux")]
        tun_watch_token: Mutex::new(None),
    });
    daemon.management.bind_daemon(&daemon);
    daemon.connect.start_invite_delivery(token.clone());
    tokio::spawn(Arc::clone(&daemon.registry).republish_destructions());

    tokio::spawn(Arc::clone(&daemon).run_paired_network_sync());

    // File auto-accept is evaluated inline by `FileService::accept_file_offer`
    // (no worker channel), so nothing to spawn here.

    // Receives that were running when the daemon stopped pick up where they
    // were. Not on Android: the app saves into a staging directory and moves
    // the file to Downloads after its own accept call returns, so a receive
    // finished without it would never reach Downloads. There the offer comes
    // back to the queue, as before.
    #[cfg(not(target_os = "android"))]
    daemon.files.resume_accepted_receives();

    // Device-cert revocation is now carried per-network in the signed blob's
    // nullifier set (`ray unpair`); no separate pkarr record or background
    // publisher/poller is needed. Coordinated networks seed their nullifiers from
    // the persisted `revoked_devices` set at seal time (see `seal_and_publish`).

    tracing::info!(ip = %my_ip, id = %daemon.transport.endpoint.id().fmt_short(), "daemon started");
    Ok(daemon)
}

/// Register rayfish counters, per-peer gauges, and iroh endpoint metrics, then
/// start the Prometheus HTTP endpoint on `127.0.0.1:9090`. The returned guard
/// must be kept alive for the process lifetime; `None` means metrics export is
/// disabled. Not built on Android or iOS: see the call site.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn spawn_metrics_server(
    stats: Arc<ForwardMetrics>,
    peers: PeerTable,
    endpoint: &Endpoint,
    token: CancellationToken,
) -> Option<iroh_metrics::service::MetricsServer> {
    let mut registry = iroh_metrics::Registry::default();
    registry.register(stats);
    let peer_metrics = Arc::new(crate::stats::PeerMetrics::default());
    let registered_peer_metrics = Arc::clone(&peer_metrics);
    registry.register(registered_peer_metrics);
    peer_metrics.spawn_collector(peers, token);
    registry.register_all(endpoint.metrics());

    // Loopback, not `0.0.0.0`. These counters name every peer by mesh IP along
    // with its RTT and traffic volumes, which is a map of who this node talks to
    // and when: not something to serve to whatever else is on the cafe Wi-Fi.
    // Local scraping (the usual case) is unaffected; remote scraping should go
    // over the mesh rather than the LAN.
    let metrics_addr: SocketAddr = (Ipv4Addr::LOCALHOST, 9090).into();
    match iroh_metrics::service::MetricsServer::spawn(metrics_addr, Arc::new(registry)).await {
        Ok(server) => {
            tracing::info!(addr = %server.local_addr(), "metrics server started");
            Some(server)
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to start metrics server (Prometheus export disabled)");
            None
        }
    }
}

/// Serve client requests on the IPC socket claimed at the start of
/// [`run_daemon`] until the daemon-wide `token` is cancelled. On shutdown, put
/// the VPN on standby (revert DNS, drop connections, bring the TUN down) and
/// remove the socket file. Each request is handled on its own task so a slow
/// client can't block the accept loop.
#[cfg(unix)]
async fn serve_ipc(
    daemon: &Arc<Daemon>,
    token: CancellationToken,
    socket: IpcSocket,
) -> Result<()> {
    let result = accept_ipc(socket, daemon, token, IpcHost::Daemon).await;
    daemon.deactivate_for_shutdown().await;
    result
}

/// Serve the standard CLI protocol for an OS-owned packet tunnel.
/// Bind before returning so startup failures reach the host. The task exits and
/// removes its socket when `shutdown_and_close` cancels the node's token.
#[cfg(unix)]
pub async fn start_embedded_ipc(daemon: &Arc<Daemon>, owner_uid: u32) -> Result<JoinHandle<()>> {
    let socket = bind_ipc_socket(&ipc::socket_path()).await?;
    let daemon = Arc::clone(daemon);
    Ok(tokio::spawn(async move {
        if let Err(error) = accept_ipc(
            socket,
            &daemon,
            daemon.registry.shutdown_token.clone(),
            IpcHost::PacketTunnel { owner_uid },
        )
        .await
        {
            tracing::warn!(%error, "packet tunnel IPC stopped");
        }
    }))
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum IpcHost {
    Daemon,
    PacketTunnel {
        owner_uid: u32,
    },
    #[cfg(all(target_os = "linux", feature = "desktop"))]
    Rootless {
        owner_uid: u32,
    },
}

#[cfg(unix)]
impl IpcHost {
    fn check_authorized(self, req: &IpcMessage, peer: Option<&PeerIdentity>) -> Option<IpcMessage> {
        // Only the Windows pipe handler builds these, after staging the bytes
        // itself. From a client, `SendFileStaged` is a path send that skips the
        // root-only rule below.
        if is_internal_file_frame(req) {
            return Some(ipc_err(INTERNAL_FILE_FRAME));
        }
        #[cfg(all(target_os = "linux", feature = "desktop"))]
        if let Self::Rootless { owner_uid } = self {
            return authorize_rootless(owner_uid, peer);
        }
        let Self::PacketTunnel { owner_uid } = self else {
            return Daemon::check_authorized(req, peer);
        };
        if Daemon::is_open_read(req) {
            return None;
        }
        if matches!(req, IpcMessage::SetOperator { .. }) {
            return Some(ipc_err(
                "The Rayfish app manages access to its packet tunnel; no operator setting is needed",
            ));
        }
        let uid = peer.map(|peer| match peer {
            PeerIdentity::Unix { uid, .. } => *uid,
        });
        if uid == Some(0) {
            return None;
        }
        // The extension reads as root, so a path send stays root's here too.
        if matches!(req, IpcMessage::SendFile { .. }) {
            return Some(ipc_err(crate::daemon::ipc_dispatch::ROOT_ONLY_PATH_SEND));
        }
        // The extension writes as root, so the same settings stay root's here.
        if Daemon::is_root_only_setting(req) {
            return Some(ipc_err(
                crate::daemon::ipc_dispatch::ROOT_ONLY_DOWNLOAD_SETTING,
            ));
        }
        if uid == Some(owner_uid) {
            return None;
        }
        Some(ipc_err(
            "permission denied: run ray as the macOS user who connected the Rayfish app",
        ))
    }
}

#[cfg(all(target_os = "linux", feature = "desktop"))]
fn authorize_rootless(owner_uid: u32, peer: Option<&PeerIdentity>) -> Option<IpcMessage> {
    if peer.is_some_and(
        |peer| matches!(peer, PeerIdentity::Unix { uid, .. } if *uid == owner_uid || *uid == 0),
    ) {
        None
    } else {
        Some(ipc_err(
            "permission denied: this rootless instance belongs to another user",
        ))
    }
}

#[cfg(unix)]
struct IpcSocket {
    listener: UnixListener,
    path: PathBuf,
    inode: u64,
    /// The daemon lock, held for as long as the socket is served. Declared
    /// last so it is released only after `Drop` has removed the socket file.
    _lock: DaemonLock,
}

#[cfg(unix)]
impl Drop for IpcSocket {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// An exclusive `flock` on the lock file beside the IPC socket.
///
/// Probing the socket alone cannot tell two daemons starting together apart:
/// both see a dead or missing socket, and the slower one unlinks the socket the
/// faster one just bound. The lock serializes them. The file itself is never
/// removed; shutdown explicitly unlocks it, and a crash releases it once all
/// descriptors (including any inherited by subprocesses) are closed.
#[cfg(unix)]
pub(crate) struct DaemonLock {
    file: File,
}

#[cfg(unix)]
impl Drop for DaemonLock {
    fn drop(&mut self) {
        // CLOEXEC only closes inherited descriptors at exec. A concurrent fork
        // can keep one alive beyond our close, so release the shared lock now.
        if let Err(error) = self.file.unlock() {
            tracing::warn!(%error, "failed to release daemon lock");
        }
    }
}

#[cfg(unix)]
pub(crate) fn daemon_lock_path(socket: &Path) -> PathBuf {
    socket.with_extension("lock")
}

#[cfg(unix)]
impl DaemonLock {
    /// Take the lock, or `None` when another live process holds it.
    pub(crate) fn try_acquire(socket: &Path) -> Result<Option<Self>> {
        use std::fs::{OpenOptions, TryLockError};
        use std::os::unix::fs::OpenOptionsExt;

        let path = daemon_lock_path(socket);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => {
                Err(error).with_context(|| format!("failed to lock {}", path.display()))
            }
        }
    }
}

/// What `ray daemon --cleanup` did.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcome {
    Cleaned,
    /// A daemon holds the lock, so its state is live and was left alone.
    DaemonRunning,
}

/// Undo the host changes a daemon can leave behind when it dies without its
/// own teardown (SIGKILL, OOM, a stop timeout): the direct-mode resolv.conf
/// and NetworkManager drop-in, exit-node forwarding and NAT, and the client
/// full-tunnel rules. It runs the panic hook's
/// [`restore_host_state`](crate::daemon::restore_host_state), from the service
/// manager after the daemon has exited.
///
/// Skipped while a daemon holds the lock: a service start that failed because
/// a hand-started `ray daemon` already owns the socket must not tear that
/// daemon's routing and DNS down.
#[cfg(unix)]
pub fn cleanup_after_exit() -> Result<CleanupOutcome> {
    let socket = ipc::socket_path();
    prepare_ipc_directory(&socket)?;
    let Some(_lock) = DaemonLock::try_acquire(&socket)? else {
        return Ok(CleanupOutcome::DaemonRunning);
    };
    crate::daemon::restore_host_state();
    Ok(CleanupOutcome::Cleaned)
}

/// Make sure the IPC socket's directory exists and, for the system daemon's
/// own runtime directory, that local users can reach the socket inside it.
///
/// The socket is opened to every local user (0666) and each request is
/// authorized by peer credentials (see `set_socket_permissions`), so the
/// directory holding it only needs to be traversable. `create_dir_all`
/// inherits the process umask, though: a systemd unit hardened with
/// `UMask=0077` leaves `/var/run/rayfish` at 0700 and locks every
/// unprivileged `ray` CLI (and the configured operator) out of a socket that
/// is meant to be reachable. The mode is set explicitly, as the socket's 0666
/// already is; only the system daemon's own runtime directory is touched.
///
/// 0755 is the intended mode for that directory on every start, not just the
/// first one: a directory an earlier start (or an administrator) left at
/// another mode is opened too. Reachability is not an access-control layer;
/// the daemon restricts access with the operator grant.
#[cfg(unix)]
fn prepare_ipc_directory(socket: &Path) -> Result<()> {
    prepare_ipc_directory_in(socket, system_ipc_dir())
}

/// The system daemon's runtime directory, the only directory
/// [`prepare_ipc_directory`] opens. `None` where the socket lives directly in
/// `/var/run` (macOS) and its parent is never ours to change.
#[cfg(unix)]
fn system_ipc_dir() -> Option<&'static Path> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        Some(Path::new("/var/run/rayfish"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        None
    }
}

/// [`prepare_ipc_directory`] with the system directory as an argument, so
/// tests exercise the comparison that decides whether to open the directory.
#[cfg(unix)]
fn prepare_ipc_directory_in(socket: &Path, system_dir: Option<&Path>) -> Result<()> {
    let Some(parent) = socket.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(parent)?;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(system_dir) = system_dir {
        // Rootless instances stay private (0700).
        if !crate::instance::is_rootless() && parent == system_dir {
            open_ipc_dir_to_local_users(parent);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    let _ = system_dir;
    Ok(())
}

/// Set the system daemon's IPC directory to 0755: the mode it gets from a
/// default umask, and the mode its 0666 socket needs to be reachable.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn open_ipc_dir_to_local_users(parent: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(error) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)) {
        tracing::warn!(dir = %parent.display(), %error, "could not open IPC socket directory to local users");
    }
}

#[cfg(unix)]
async fn bind_ipc_socket(path: &Path) -> Result<IpcSocket> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    prepare_ipc_directory(path)?;
    let lock =
        DaemonLock::try_acquire(path)?.context("another rayfish daemon is already running")?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(metadata.file_type().is_socket(), "IPC path is not a socket");
        match UnixStream::connect(path).await {
            Ok(_) => anyhow::bail!("another Rayfish instance is already listening"),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let listener = UnixListener::bind(path).context("failed to bind IPC socket")?;
    let inode = std::fs::symlink_metadata(path)?.ino();
    if crate::instance::is_rootless() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    } else {
        set_socket_permissions(path);
    }
    tracing::info!(path = %path.display(), "IPC socket listening");
    Ok(IpcSocket {
        listener,
        path: path.to_path_buf(),
        inode,
        _lock: lock,
    })
}

/// Most IPC connections served at once. The socket is open to every local
/// user, and each connection costs a task, a descriptor, a request buffer of up
/// to a frame and any descriptors it carries, so an unbounded count lets one
/// user exhaust the daemon's fd table. Past the cap the daemon stops accepting
/// and new clients wait in the listen backlog (on Windows, on the pipe
/// instances that are not being served yet).
#[cfg(any(unix, windows))]
const MAX_IPC_CLIENTS: usize = 64;

/// How many `ray logs` streams may run at once. A stream gives its client slot
/// back, since `--follow` can run for days, so it needs a cap of its own.
#[cfg(any(unix, windows))]
const MAX_LOG_STREAMS: usize = 8;

/// How long a client gets to deliver its request, and the daemon to deliver a
/// single-frame reply. Bounds how long a client that connects and then stalls
/// can hold one of the [`MAX_IPC_CLIENTS`] slots. The `ray logs` stream is not
/// covered: it runs after the request, gives its slot back first, holds one of
/// the [`MAX_LOG_STREAMS`] slots instead and times out each frame on its own.
#[cfg(any(unix, windows))]
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(unix)]
async fn accept_ipc(
    socket: IpcSocket,
    daemon: &Arc<Daemon>,
    token: CancellationToken,
    host: IpcHost,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_IPC_CLIENTS));
    let log_streams = Arc::new(Semaphore::new(MAX_LOG_STREAMS));
    let mut backoff = AcceptBackoff::new();
    loop {
        let permit = tokio::select! {
            _ = token.cancelled() => {
                return Ok(());
            }
            permit = Arc::clone(&slots).acquire_owned() => permit?,
        };
        tokio::select! {
            _ = token.cancelled() => {
                return Ok(());
            }
            result = socket.listener.accept() => match result {
                Ok((stream, _)) => {
                    backoff.reset();
                    let daemon = Arc::clone(daemon);
                    let slots = IpcSlots {
                        client: permit,
                        log_streams: Arc::clone(&log_streams),
                    };
                    tokio::spawn(async move {
                        if let Err(e) = handle_ipc_client(stream, &daemon, host, slots).await {
                            tracing::debug!(error = %e, "IPC client error");
                        }
                    });
                }
                Err(e) => tokio::select! {
                    _ = token.cancelled() => return Ok(()),
                    _ = backoff.wait(&e, "IPC") => {}
                },
            }
        }
    }
}

/// Make the IPC socket connectable by any local user. Authority is not granted
/// by reaching the socket: every mutating request is authorized per-connection
/// in `check_authorized` via `SO_PEERCRED` (root or the configured operator
/// UID), Tailscale's model, so the file mode only has to permit the connect().
#[cfg(unix)]
fn set_socket_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
    tracing::info!("IPC socket mode 0666 (per-request authorization via peer creds)");
}

/// Cap on an error reply that quotes the request back. Comfortably fits the
/// longest real one (the unknown-key error names every valid key, ~300 bytes)
/// and any socket buffer, so the write completes even if nobody reads.
const MAX_DECODE_ERROR_LEN: usize = 512;

/// Truncate on a char boundary, marking that it happened.
fn truncate(s: &str) -> String {
    if s.len() <= MAX_DECODE_ERROR_LEN {
        return s.to_string();
    }
    let end = s.floor_char_boundary(MAX_DECODE_ERROR_LEN);
    format!("{}... (truncated)", &s[..end])
}

/// What an IPC connection holds against the daemon's caps.
#[cfg(any(unix, windows))]
struct IpcSlots {
    /// One of the [`MAX_IPC_CLIENTS`] slots, held until the reply is sent.
    client: OwnedSemaphorePermit,
    /// Where a `ray logs` stream takes its slot once it gives `client` back.
    log_streams: Arc<Semaphore>,
}

/// Trade a connection's client slot for a log stream slot: a follow stream can
/// run for days, so it must not hold a client slot. `None` means the client was
/// told why its stream was refused, with `denied` or because all slots are taken.
#[cfg(any(unix, windows))]
async fn claim_log_stream<S: Hangup>(
    framed: &mut Framed<S, ipc::MsgpackCodec<IpcMessage>>,
    slots: IpcSlots,
    denied: Option<IpcMessage>,
) -> Option<OwnedSemaphorePermit> {
    drop(slots.client);
    let refusal = match denied {
        Some(denied) => denied,
        None => match slots.log_streams.try_acquire_owned() {
            Ok(slot) => return Some(slot),
            Err(_) => ipc_err(format!(
                "too many log streams open (at most {MAX_LOG_STREAMS}); close one and retry"
            )),
        },
    };
    let _ = tokio::time::timeout(IPC_IO_TIMEOUT, ipc::send(framed, refusal)).await;
    None
}

#[cfg(unix)]
async fn handle_ipc_client(
    stream: UnixStream,
    daemon: &Arc<Daemon>,
    host: IpcHost,
    slots: IpcSlots,
) -> Result<()> {
    let peer_cred = stream.peer_cred().ok().map(|c| PeerIdentity::Unix {
        uid: c.uid(),
        gid: c.gid(),
    });
    // The request is read fd-aware: `SendFileFd` arrives with the file as
    // SCM_RIGHTS ancillary data, which a plain framed read would drop.
    let received = tokio::time::timeout(IPC_IO_TIMEOUT, ipc::recv_with_fds(&stream))
        .await
        .context("timed out waiting for the IPC request")?;
    let (req, fds) = match received {
        Ok(v) => v,
        // A request this build cannot decode (a settings key it does not know, a
        // variant from a newer `ray`) gets the reason back rather than a bare
        // hangup, which the client can only report as "connection closed". The
        // send is best-effort: the common cause is a client that has already
        // gone away.
        //
        // The reason is truncated once, before it reaches either sink, because
        // it quotes the request: an unknown key is reported as `unknown config
        // key: <what the client sent>`, and a frame may carry a megabyte of it.
        // Unbounded, any local user (the socket is 0666 by design) could size
        // the reply and then never read it, parking a task and an fd on a write
        // that cannot complete, and could flood the rolling log `ray report`
        // bundles. This bounds the one reply attacker-sized input can generate;
        // it is not a general cap on how long a client can hold a task.
        Err(e) => {
            let msg = truncate(&format!("{e:#}"));
            tracing::debug!(error = %msg, "undecodable IPC request");
            let mut framed = ipc::framed(stream);
            let _ =
                tokio::time::timeout(IPC_IO_TIMEOUT, ipc::send(&mut framed, ipc_err(msg))).await;
            return Ok(());
        }
    };
    // `Logs` is the one request whose answer is a run of frames rather than a
    // single message (a day of debug logs does not fit the frame cap, and
    // `--follow` never ends), so it takes the stream instead of going through
    // `handle_request`. Authorization is still the same check: it sits in the
    // open read tier, alongside `Status` and `Report`.
    if let IpcMessage::Logs { since, follow } = &req {
        let (since, follow) = (*since, *follow);
        let mut framed = ipc::framed(stream);
        let denied = host.check_authorized(&req, peer_cred.as_ref());
        let Some(_stream_slot) = claim_log_stream(&mut framed, slots, denied).await else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        if matches!(host, IpcHost::PacketTunnel { .. }) {
            return super::diagnostics::stream_app_logs(
                &mut framed,
                since,
                follow,
                &daemon.registry.shutdown_token,
            )
            .await;
        }
        return super::diagnostics::stream_logs(
            &crate::logs::directory::log_dir(),
            &mut framed,
            since,
            follow,
            &daemon.registry.shutdown_token,
        )
        .await;
    }

    // NetworkExtension owns the interface and its lifetime. Desktop lifecycle
    // handlers would change routes/DNS outside that session.
    let resp = if let Some(denied) = host.check_authorized(&req, peer_cred.as_ref()) {
        denied
    } else if matches!(host, IpcHost::PacketTunnel { .. })
        && matches!(
            req,
            IpcMessage::Up { .. } | IpcMessage::Down | IpcMessage::Shutdown
        )
    {
        ipc_err("Use the Rayfish app to connect, disconnect, or quit this packet tunnel")
    } else {
        match host {
            IpcHost::Daemon => daemon.handle_request(req, peer_cred, fds).await,
            IpcHost::PacketTunnel { .. } => {
                daemon.handle_authorized_request(req, peer_cred, fds).await
            }
            #[cfg(all(target_os = "linux", feature = "desktop"))]
            IpcHost::Rootless { .. } => daemon.handle_authorized_request(req, peer_cred, fds).await,
        }
    };
    let mut framed = ipc::framed(stream);
    tokio::time::timeout(IPC_IO_TIMEOUT, ipc::send(&mut framed, resp))
        .await
        .context("timed out sending the IPC response")??;
    Ok(())
}

#[cfg(windows)]
async fn serve_ipc(daemon: &Arc<Daemon>, token: CancellationToken, ipc: DaemonPipe) -> Result<()> {
    let pipe_name = ipc.name;
    let staging_dir = prepare_ipc_upload_dir()?;
    sweep_ipc_upload_orphans(&staging_dir);
    let mut server = ipc.server;
    let mut standby = create_named_pipe(&pipe_name, false)?;
    tracing::info!(pipe = %pipe_name, "IPC named pipe listening");
    let client_slots = Arc::new(Semaphore::new(MAX_IPC_CLIENTS));
    let log_streams = Arc::new(Semaphore::new(MAX_LOG_STREAMS));
    loop {
        let permit = tokio::select! {
            _ = token.cancelled() => {
                daemon.deactivate_for_shutdown().await;
                return Ok(());
            }
            permit = Arc::clone(&client_slots).acquire_owned() => permit?,
        };
        let slots = IpcSlots {
            client: permit,
            log_streams: Arc::clone(&log_streams),
        };
        tokio::select! {
            _ = token.cancelled() => {
                daemon.deactivate_for_shutdown().await;
                return Ok(());
            }
            result = server.connect() => {
                if let Err(error) = result {
                    tracing::warn!(error = %error, "IPC named pipe accept failed; recovering listener");
                    match recreate_named_pipe(&pipe_name, &token).await {
                        Some(replacement) => server = replacement,
                        None => {
                            daemon.deactivate_for_shutdown().await;
                            return Ok(());
                        }
                    }
                    continue;
                }
                let client = server;
                let client_daemon = daemon.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_ipc_client(client, &client_daemon, slots).await {
                        tracing::debug!(error = %e, "IPC client error");
                    }
                });
                match recreate_named_pipe(&pipe_name, &token).await {
                    Some(replacement) => server = replacement,
                    None => {
                        daemon.deactivate_for_shutdown().await;
                        return Ok(());
                    }
                }
            }
            result = standby.connect() => {
                if let Err(error) = result {
                    tracing::warn!(error = %error, "standby IPC named pipe accept failed; recovering listener");
                    match recreate_named_pipe(&pipe_name, &token).await {
                        Some(replacement) => standby = replacement,
                        None => {
                            daemon.deactivate_for_shutdown().await;
                            return Ok(());
                        }
                    }
                    continue;
                }
                let client = standby;
                let client_daemon = daemon.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_ipc_client(client, &client_daemon, slots).await {
                        tracing::debug!(error = %e, "IPC client error");
                    }
                });
                match recreate_named_pipe(&pipe_name, &token).await {
                    Some(replacement) => standby = replacement,
                    None => {
                        daemon.deactivate_for_shutdown().await;
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
struct DaemonPipe {
    name: String,
    server: NamedPipeServer,
}

/// Claim the named pipe before the daemon constructs its Wintun adapter. The
/// first-instance flag makes this the Windows equivalent of the exclusive Unix
/// socket claim above.
#[cfg(windows)]
fn claim_daemon_pipe() -> Result<DaemonPipe> {
    let name = ipc::socket_path().to_string_lossy().into_owned();
    let server = create_named_pipe(&name, true)
        .context("could not claim the Rayfish IPC pipe; another instance may already be running")?;
    Ok(DaemonPipe { name, server })
}

#[cfg(windows)]
const IPC_UPLOAD_PREFIX: &str = "rayfish-ipc-upload-";
#[cfg(windows)]
const IPC_UPLOAD_SUFFIX: &str = ".part";
#[cfg(windows)]
const IPC_MAX_TRANSFER: u64 = 4 * 1024 * 1024 * 1024;

#[cfg(windows)]
fn prepare_ipc_upload_dir() -> Result<PathBuf> {
    let dir = crate::config::config_dir()?.join("ipc-upload");
    crate::windows_security::ensure_protected_dir(&dir)?;
    Ok(dir)
}

#[cfg(windows)]
fn is_ipc_upload_temp_name(name: &str) -> bool {
    name.starts_with(IPC_UPLOAD_PREFIX) && name.ends_with(IPC_UPLOAD_SUFFIX)
}

const INTERNAL_FILE_FRAME: &str =
    "internal file-transfer frame is not accepted at the IPC boundary";

fn is_internal_file_frame(message: &IpcMessage) -> bool {
    matches!(
        message,
        IpcMessage::SendFileStaged { .. } | IpcMessage::SendFileChunk { .. }
    )
}

/// Reclaim `.part` files left by an upload the daemon died in the middle of.
///
/// Infallible on purpose. Every failure here is per-entry and survivable: a
/// leftover whose handle is still held (an AV scanner mid-scan is the usual
/// one), or a reparse point we refuse to follow. This runs on the startup path,
/// so returning an error would take the daemon down before it ever listens, and
/// the service's restart actions would turn that into a restart loop SCM gives
/// up on after three attempts, leaving the VPN down with no obvious cause. An
/// orphan surviving one boot costs nothing; the next sweep gets it.
#[cfg(windows)]
fn sweep_ipc_upload_orphans(dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                dir = %dir.display(),
                %error,
                "could not enumerate the IPC upload staging directory; skipping the orphan sweep"
            );
            return;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !is_ipc_upload_temp_name(name) {
            continue;
        }
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        // FILE_ATTRIBUTE_REPARSE_POINT. Something planted a link where only our
        // own staging files belong, so leave it alone and say so.
        if metadata.file_attributes() & 0x400 != 0 {
            tracing::warn!(
                path = %path.display(),
                "refusing to sweep a reparse point in the IPC upload staging directory"
            );
            continue;
        }
        if metadata.is_file()
            && let Err(error) = std::fs::remove_file(&path)
        {
            tracing::warn!(path = %path.display(), %error, "could not remove an orphaned IPC upload");
        }
    }
}

#[cfg(windows)]
fn create_named_pipe(name: &str, first: bool) -> Result<NamedPipeServer> {
    let operator = crate::config::operator_sid()?;
    let mut descriptor = crate::windows_security::pipe_descriptor(operator.as_deref())?;
    let mut attributes = descriptor.attributes();
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first);
    unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
        )
    }
    .context("create protected IPC named pipe")
}

#[cfg(windows)]
struct IdentifiedRequest {
    message: IpcMessage,
    peer: PeerIdentity,
}

#[cfg(windows)]
async fn read_windows_request(
    framed: &mut Framed<NamedPipeServer, ipc::MsgpackCodec<IpcMessage>>,
) -> Result<IdentifiedRequest> {
    let message = tokio::time::timeout(IPC_IO_TIMEOUT, ipc::recv(framed))
        .await
        .context("timed out waiting for the IPC request")??;
    // ImpersonateNamedPipeClient uses the last message read from the pipe.
    // Capture the identity only after that read, and revert synchronously
    // inside this call before the handler awaits any authorized work.
    let identity =
        windows_identity::named_pipe_client_identity(framed.get_ref().as_raw_handle() as HANDLE)?;
    let peer = PeerIdentity::Windows {
        sid: identity.sid,
        is_local_system: identity.is_local_system,
        is_elevated_admin: identity.is_elevated_admin,
        token: Some(Arc::new(identity.token)),
    };
    Ok(IdentifiedRequest { message, peer })
}

#[cfg(windows)]
async fn handle_ipc_client(
    stream: NamedPipeServer,
    daemon: &Arc<Daemon>,
    slots: IpcSlots,
) -> Result<()> {
    let mut framed = ipc::framed(stream);
    // Decode and identity errors get a bounded reply instead of looking like
    // a dead daemon to the client. No unidentified request reaches dispatch.
    let IdentifiedRequest { message: req, peer } = match read_windows_request(&mut framed).await {
        Ok(request) => request,
        Err(e) => {
            let msg = truncate(&format!("{e:#}"));
            tracing::debug!(error = %msg, "rejected IPC request");
            let _ =
                tokio::time::timeout(IPC_IO_TIMEOUT, ipc::send(&mut framed, ipc_err(msg))).await;
            return Ok(());
        }
    };
    let peer = Some(peer);
    if is_internal_file_frame(&req) {
        return send_windows_reply(&mut framed, ipc_err(INTERNAL_FILE_FRAME)).await;
    }
    // `Logs` answers with a run of frames rather than one message, so it keeps
    // the connection instead of going through `handle_request`. Same open-read
    // authorization tier as `Status` and `Report`, and the same handler the Unix
    // path uses.
    if let IpcMessage::Logs { since, follow } = &req {
        let (since, follow) = (*since, *follow);
        let denied = Daemon::check_authorized(&req, peer.as_ref());
        let Some(_stream_slot) = claim_log_stream(&mut framed, slots, denied).await else {
            return Ok(());
        };
        return super::diagnostics::stream_logs(
            &crate::logs::directory::log_dir(),
            &mut framed,
            since,
            follow,
            &daemon.registry.shutdown_token,
        )
        .await;
    }
    if matches!(req, ipc::IpcMessage::SendFileBegin { .. })
        && let Some(error) = Daemon::check_authorized(&req, peer.as_ref())
    {
        return send_windows_reply(&mut framed, error).await;
    }
    let resp = if let ipc::IpcMessage::SendFileBegin {
        filename,
        peer: target,
        size: _declared_size,
    } = req
    {
        const CHUNK: usize = 256 * 1024;
        let result: Result<IpcMessage> = async {
            anyhow::ensure!(
                !filename.is_empty() && filename.len() <= 255,
                "invalid file name"
            );
            let staging_dir = prepare_ipc_upload_dir()?;
            let staged = tempfile::Builder::new()
                .prefix(IPC_UPLOAD_PREFIX)
                .suffix(IPC_UPLOAD_SUFFIX)
                .tempfile_in(&staging_dir)?;
            crate::windows_security::protect_file(staged.path())?;
            let temp = staged.path().to_path_buf();
            let mut output = tokio::fs::File::from_std(staged.reopen()?);
            let mut received = 0u64;
            let response = loop {
                match tokio::time::timeout(Duration::from_secs(30), ipc::recv(&mut framed))
                    .await
                    .context("timed out waiting for in-band file chunk")??
                {
                    ipc::IpcMessage::SendFileChunk { data, done } => {
                        anyhow::ensure!(data.len() <= CHUNK, "in-band file chunk exceeds 256 KiB");
                        anyhow::ensure!(done || !data.is_empty(), "empty non-final file chunk");
                        received = received
                            .checked_add(data.len() as u64)
                            .context("in-band file size overflow")?;
                        anyhow::ensure!(
                            received <= IPC_MAX_TRANSFER,
                            "in-band file exceeds 4 GiB limit"
                        );
                        tokio::io::AsyncWriteExt::write_all(&mut output, &data).await?;
                        if done {
                            tokio::io::AsyncWriteExt::flush(&mut output).await?;
                            drop(output);
                            break daemon
                                .handle_request(
                                    ipc::IpcMessage::SendFileStaged {
                                        path: temp.to_string_lossy().into_owned(),
                                        filename,
                                        peer: target,
                                    },
                                    peer.clone(),
                                    Vec::new(),
                                )
                                .await;
                        }
                    }
                    other => anyhow::bail!("unexpected in-band file frame: {other:?}"),
                }
            };
            drop(staged);
            Ok(response)
        }
        .await;
        match result {
            Ok(response) => response,
            Err(error) => ipc_err(format!("in-band file upload failed: {error:#}")),
        }
    } else {
        daemon.handle_request(req, peer, Vec::new()).await
    };
    send_windows_reply(&mut framed, resp).await
}

/// Send a single-frame reply within [`IPC_IO_TIMEOUT`], as the Unix path does,
/// so a client that never reads cannot park the task and its slot.
#[cfg(windows)]
async fn send_windows_reply(
    framed: &mut Framed<NamedPipeServer, ipc::MsgpackCodec<IpcMessage>>,
    reply: IpcMessage,
) -> Result<()> {
    tokio::time::timeout(IPC_IO_TIMEOUT, ipc::send(framed, reply))
        .await
        .context("timed out sending the IPC response")?
}

/// First auto-update check runs ~5 min after boot (jittered), then every 6h.
#[cfg(feature = "desktop")]
const AUTO_UPDATE_INITIAL_DELAY: Duration = Duration::from_secs(300);
#[cfg(feature = "desktop")]
const AUTO_UPDATE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Restart-loop guard: refuse a repeat of the same target inside this window.
#[cfg(feature = "desktop")]
const AUTO_UPDATE_BACKOFF_SECS: i64 = 24 * 60 * 60;

/// How often the resume watch compares clocks.
#[cfg(target_os = "linux")]
const RESUME_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Time the system clock may run ahead of the monotonic one between two checks
/// before the gap counts as a suspend. Well above scheduling jitter, well below
/// any sleep worth reacting to.
#[cfg(target_os = "linux")]
const SUSPEND_THRESHOLD: Duration = Duration::from_secs(10);

/// Whether the host was suspended between two checks. `CLOCK_BOOTTIME` keeps
/// counting through suspend and `CLOCK_MONOTONIC` (tokio's `Instant`) does not,
/// so the difference between their deltas is the time spent asleep.
#[cfg(target_os = "linux")]
fn slept_between(boot_elapsed: Duration, monotonic_elapsed: Duration) -> bool {
    boot_elapsed.saturating_sub(monotonic_elapsed) >= SUSPEND_THRESHOLD
}

#[cfg(target_os = "linux")]
fn boottime() -> Option<Duration> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one timespec into memory we own.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return None;
    }
    Some(Duration::new(
        u64::try_from(now.tv_sec).ok()?,
        u32::try_from(now.tv_nsec).ok()?,
    ))
}

/// Rebind after a suspend. netwatch looks for time jumps with `Instant`, which
/// on Linux is `CLOCK_MONOTONIC` and stops during suspend, so it never sees
/// one. A laptop that resumes on the same network then keeps its stale sockets
/// and relay connection until a route change or timeout. Comparing against
/// `CLOCK_BOOTTIME` catches it and takes the same path as a host-reported
/// network change.
#[cfg(target_os = "linux")]
fn spawn_resume_watch(daemon: Arc<Daemon>) {
    tokio::spawn(async move {
        let token = daemon.registry.shutdown_token.clone();
        let Some(mut last_boot) = boottime() else {
            return;
        };
        let mut last_monotonic = tokio::time::Instant::now();
        let mut ticks = tokio::time::interval(RESUME_CHECK_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = token.cancelled() => return,
                _ = ticks.tick() => {}
            }
            let Some(boot) = boottime() else {
                continue;
            };
            let monotonic = tokio::time::Instant::now();
            let boot_elapsed = boot.saturating_sub(last_boot);
            let monotonic_elapsed = monotonic.duration_since(last_monotonic);
            last_boot = boot;
            last_monotonic = monotonic;
            if slept_between(boot_elapsed, monotonic_elapsed) {
                tracing::info!(
                    asleep_secs = boot_elapsed.saturating_sub(monotonic_elapsed).as_secs(),
                    "host resumed from suspend; rebinding endpoint"
                );
                daemon.network_changed().await;
            }
        }
    });
}

/// Opt-in automatic updates: a single daemon-wide task that periodically checks
/// GitHub for a newer stable release and, when found, swaps the binary and
/// restarts the service onto it. All errors are logged and swallowed so the task
/// never crashes the daemon.
#[cfg(feature = "desktop")]
fn spawn_auto_update(token: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Jitter each tick so a fleet upgraded together doesn't hit the GitHub
        // API in lockstep (anonymous limit is 60/hr per IP).
        let first = AUTO_UPDATE_INITIAL_DELAY + Duration::from_secs(rand::random::<u64>() % 300);
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(first) => {}
        }
        loop {
            if let Err(e) = auto_update_once(&token).await {
                tracing::warn!(error = %e, "auto-update check failed");
            }
            let next = AUTO_UPDATE_INTERVAL + Duration::from_secs(rand::random::<u64>() % 300);
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tokio::time::sleep(next) => {}
            }
        }
    })
}

/// One auto-update cycle: check for a newer stable release and, if found and not
/// backed off, swap the binary and trigger a self-restart. `Ok(())` means nothing
/// needed doing (or the swap+restart was scheduled, the daemon is torn down and
/// relaunched onto the new binary shortly after).
#[cfg(feature = "desktop")]
async fn auto_update_once(shutdown: &CancellationToken) -> Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    let asset = crate::update::release_asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let client = crate::update::build_http_client()?;
    let token = crate::update::github_token();

    let release = crate::update::resolve_stable_release(&client, &token).await?;
    let tag = release.tag_name.clone();
    let latest = crate::update::normalize_version(&tag).to_string();
    if !crate::update::version_is_newer(&latest, current) {
        tracing::debug!(current, latest = %latest, "auto-update: already on latest stable");
        return Ok(());
    }

    // Restart-loop guard: refuse a repeat of the same target inside the backoff
    // window so a bad build that keeps mis-reporting its version can't tight-loop
    // download + restart.
    let cfg = config::load()?;
    let now = crate::membership::now_secs() as i64;
    if !crate::update::should_attempt_target(
        &tag,
        cfg.auto_update_last_target.as_deref(),
        cfg.auto_update_last_attempt,
        now,
        AUTO_UPDATE_BACKOFF_SECS,
    ) {
        tracing::warn!(target = %tag, "auto-update: recently attempted this target, backing off");
        return Ok(());
    }

    // Record the attempt *before* swapping so a crash mid-swap still counts
    // against the backoff; it survives the restart via settings.toml.
    let attempted = tag.clone();
    if let Err(e) = config::update_settings(|cfg| {
        cfg.auto_update_last_target = Some(attempted);
        cfg.auto_update_last_attempt = Some(now);
        Ok(())
    }) {
        tracing::warn!(error = %e, "auto-update: failed to persist attempt marker");
    }

    tracing::info!(current, target = %tag, "auto-update: found newer stable release, swapping");
    let expected = crate::update::fetch_checksum(&client, &tag, &asset).await?;
    let bin_url = crate::update::asset_download_url(&tag, &asset);
    #[cfg(windows)]
    {
        let msi = crate::update::download_msi_to_temp(&client, &bin_url, &expected, &asset).await?;
        let identity = crate::update::fetch_version_manifest(&client, &tag, &asset).await?;
        crate::update::schedule_msi_update(&msi, &identity, &expected)?;
        tracing::info!(target = %identity, path = %msi.display(), "auto-update: detached Windows MSI installation scheduled");
        shutdown.cancel();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = shutdown;
        crate::update::download_and_swap(&client, &bin_url, &expected, &asset).await?;

        tracing::info!(target = %tag, "auto-update: binary swapped, restarting service onto it");
        crate::update::trigger_detached_restart();
        Ok(())
    }
}

#[cfg(windows)]
async fn recreate_named_pipe(name: &str, token: &CancellationToken) -> Option<NamedPipeServer> {
    loop {
        match create_named_pipe(name, false) {
            Ok(pipe) => return Some(pipe),
            Err(error) => {
                tracing::warn!(error = %error, "failed to recreate IPC named pipe; retrying");
                tokio::select! {
                    _ = token.cancelled() => return None,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_suspend_is_the_gap_between_boottime_and_monotonic() {
        let secs = Duration::from_secs;
        assert!(!slept_between(secs(5), secs(5)));
        // Scheduling delay moves both clocks together.
        assert!(!slept_between(secs(9), secs(9)));
        assert!(!slept_between(secs(14), secs(5)));
        assert!(slept_between(secs(3605), secs(5)));
        // A clock that reads behind never counts.
        assert!(!slept_between(secs(1), secs(5)));
    }

    /// The decode-error reply quotes the request, and a frame may carry up to
    /// `MAX_FRAME_LEN` of it. Bounding the reply is what keeps a client that
    /// sends a megabyte key and then never reads from parking a daemon task on
    /// a write that cannot finish.
    #[test]
    fn a_decode_error_reply_is_bounded_however_long_the_request_was() {
        let huge = format!("unknown config key: {}", "A".repeat(900_000));
        let out = truncate(&huge);
        assert!(out.len() < MAX_DECODE_ERROR_LEN + 32, "{}", out.len());
        assert!(out.ends_with("... (truncated)"), "{out}");
        // The useful prefix survives: the reader still learns what went wrong.
        assert!(out.starts_with("unknown config key: AAA"), "{out}");
    }

    /// A real error is well under the cap and must come through untouched.
    #[test]
    fn a_normal_error_is_not_truncated() {
        let msg = format!(
            "decode IPC message: {}",
            "unknown config key: bogus (mdns, relay, discovery-dns, dns-upstreams, \
             auto-update, on-demand, ssh, download-dir, download-user, firewall.enabled, \
             firewall.reject, firewall.default-in, net.auto-accept-firewall, \
             net.auto-accept-files, net.ephemeral-ttl)"
        );
        assert!(msg.len() < MAX_DECODE_ERROR_LEN, "{}", msg.len());
        assert_eq!(truncate(&msg), msg);
    }

    /// Truncation lands on a char boundary: a multi-byte char straddling the cap
    /// would panic the slice.
    #[test]
    fn truncation_never_splits_a_multibyte_char() {
        // 3 bytes per char, and the cap is not a multiple of 3, so the cut
        // lands mid-char and the backtrack has to run. A 2-byte char would
        // leave byte 512 already on a boundary and test nothing.
        assert_ne!(MAX_DECODE_ERROR_LEN % 3, 0);
        let s = "€".repeat(MAX_DECODE_ERROR_LEN);
        let out = truncate(&s);
        assert!(out.ends_with("... (truncated)"), "{out}");
        let kept = out.strip_suffix("... (truncated)").unwrap();
        assert_eq!(kept.len(), MAX_DECODE_ERROR_LEN - MAX_DECODE_ERROR_LEN % 3);
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    mod ipc_dir {
        use super::super::*;

        fn mode(path: &Path) -> u32 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        fn hardened_dir(path: &Path) {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }

        /// A unit hardened with `UMask=0077` leaves the runtime directory 0700 on
        /// the first start; the next start must open it so unprivileged `ray`
        /// clients can reach the 0666 socket inside.
        #[test]
        fn ipc_socket_directory_is_traversable_after_a_hardened_umask() {
            let temp = tempfile::tempdir().unwrap();
            let system_dir = temp.path().join("rayfish");
            hardened_dir(&system_dir);
            prepare_ipc_directory_in(&system_dir.join("rayfish.sock"), Some(&system_dir)).unwrap();
            assert_eq!(mode(&system_dir), 0o755);
        }

        /// Only the system daemon's own runtime directory is opened; any other
        /// parent (tests, a custom socket path, `/var/run` itself) keeps its mode.
        #[test]
        fn other_ipc_directories_keep_their_mode() {
            let temp = tempfile::tempdir().unwrap();
            let system_dir = temp.path().join("rayfish");
            let dir = temp.path().join("private");
            hardened_dir(&system_dir);
            hardened_dir(&dir);
            prepare_ipc_directory_in(&dir.join("rayfish.sock"), Some(&system_dir)).unwrap();
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&system_dir), 0o700);
        }
    }

    #[cfg(unix)]
    mod embedded_ipc {
        use super::super::*;
        use socket2::{Domain, SockAddr, Socket, Type};

        /// Counts accept failures, and stops a loop that spins on them.
        #[derive(Clone)]
        struct Failures {
            count: Arc<std::sync::atomic::AtomicUsize>,
            stop: CancellationToken,
        }

        impl std::io::Write for Failures {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if String::from_utf8_lossy(bytes).contains("accept")
                    && self.count.fetch_add(1, Ordering::SeqCst) > 200
                {
                    self.stop.cancel();
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// A process out of descriptors fails every accept while the client stays
        /// queued, so an immediate retry spins.
        #[tokio::test]
        #[allow(clippy::await_holding_lock)]
        async fn ipc_accept_errors_are_retried_with_a_pause() {
            let _env = config::TestConfigDir::new();
            let dir = tempfile::tempdir().unwrap();
            let daemon = build_headless(false).await.unwrap();
            let mut socket = bind_ipc_socket(&dir.path().join("ray.sock")).await.unwrap();
            // A readable socket that does not listen, so every accept fails.
            let (end, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
            std::io::Write::write_all(&mut peer, b"x").unwrap();
            end.set_nonblocking(true).unwrap();
            let end = std::os::fd::OwnedFd::from(end);
            socket.listener = UnixListener::from_std(end.into()).unwrap();
            let token = CancellationToken::new();
            let failures = Failures {
                count: Default::default(),
                stop: token.clone(),
            };
            let writer = failures.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter("rayfish=warn")
                .with_writer(move || writer.clone())
                .finish();
            let _guard = tracing::subscriber::set_default(subscriber);

            tokio::time::pause();
            let server = {
                let daemon = Arc::clone(&daemon);
                let token = token.clone();
                tokio::spawn(
                    async move { accept_ipc(socket, &daemon, token, IpcHost::Daemon).await },
                )
            };
            tokio::time::sleep(Duration::from_secs(10)).await;
            token.cancel();
            server.await.unwrap().unwrap();
            tokio::time::resume();

            let count = failures.count.load(Ordering::SeqCst);
            assert!((2..30).contains(&count), "{count} accept attempts");
            daemon.shutdown_and_close().await;
        }

        #[cfg(all(target_os = "linux", feature = "desktop"))]
        #[test]
        fn rootless_ipc_restricts_reads_and_writes_to_the_owner_and_root() {
            let host = IpcHost::Rootless { owner_uid: 1001 };
            for request in [
                IpcMessage::Status,
                IpcMessage::Logs {
                    since: None,
                    follow: false,
                },
                IpcMessage::Up { hostname: None },
            ] {
                for uid in [0, 1001] {
                    assert!(
                        host.check_authorized(
                            &request,
                            Some(&PeerIdentity::Unix { uid, gid: uid })
                        )
                        .is_none()
                    );
                }
                assert!(
                    host.check_authorized(
                        &request,
                        Some(&PeerIdentity::Unix {
                            uid: 1002,
                            gid: 1002
                        })
                    )
                    .is_some()
                );
                assert!(host.check_authorized(&request, None).is_some());
            }
        }

        #[test]
        fn packet_tunnel_uses_session_owner_not_daemon_operator() {
            let host = IpcHost::PacketTunnel { owner_uid: 501 };
            let owner = PeerIdentity::Unix { uid: 501, gid: 20 };
            let other = PeerIdentity::Unix { uid: 502, gid: 20 };
            let root = PeerIdentity::Unix { uid: 0, gid: 0 };
            for request in [
                IpcMessage::ApproveConnection { id: "30f07".into() },
                IpcMessage::ConfigSet {
                    key: NodeKey::Global(GlobalKey::Ssh),
                    value: "on".into(),
                    replace: false,
                },
            ] {
                assert!(host.check_authorized(&request, Some(&owner)).is_none());
                assert!(host.check_authorized(&request, Some(&root)).is_none());
                assert!(host.check_authorized(&request, Some(&other)).is_some());
                assert!(host.check_authorized(&request, None).is_some());
            }
            assert!(
                host.check_authorized(&IpcMessage::Status, Some(&other))
                    .is_none()
            );
            assert!(
                host.check_authorized(&IpcMessage::SetOperator { uid: 502 }, Some(&root))
                    .is_some()
            );
        }

        /// `SendFileStaged` names a path just like `SendFile`, so a client must not
        /// reach it on any host, and a path send stays root's on every host.
        #[test]
        fn path_sends_are_root_only_on_every_unix_host() {
            let staged = IpcMessage::SendFileStaged {
                path: "/etc/shadow".into(),
                filename: "x".into(),
                peer: "peer".into(),
            };
            let by_path = IpcMessage::SendFile {
                path: "/etc/shadow".into(),
                peer: "peer".into(),
            };
            let root = PeerIdentity::Unix { uid: 0, gid: 0 };
            let owner = PeerIdentity::Unix { uid: 501, gid: 20 };
            // Only Linux desktop builds have a third host to add.
            #[cfg_attr(not(all(target_os = "linux", feature = "desktop")), allow(unused_mut))]
            let mut hosts = vec![IpcHost::Daemon, IpcHost::PacketTunnel { owner_uid: 501 }];
            #[cfg(all(target_os = "linux", feature = "desktop"))]
            hosts.push(IpcHost::Rootless { owner_uid: 501 });
            for host in hosts {
                for caller in [&root, &owner] {
                    assert!(host.check_authorized(&staged, Some(caller)).is_some());
                }
            }
            let tunnel = IpcHost::PacketTunnel { owner_uid: 501 };
            assert!(tunnel.check_authorized(&by_path, Some(&owner)).is_some());
            assert!(tunnel.check_authorized(&by_path, Some(&root)).is_none());
        }

        #[test]
        fn daemon_lock_releases_while_an_inherited_descriptor_is_open() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ray.sock");
            let lock = DaemonLock::try_acquire(&path).unwrap().unwrap();
            // A duplicate shares the lock just like a descriptor inherited by fork.
            let inherited = lock.file.try_clone().unwrap();
            assert!(DaemonLock::try_acquire(&path).unwrap().is_none());
            drop(lock);
            let replacement = DaemonLock::try_acquire(&path).unwrap();
            assert!(replacement.is_some());
            drop(inherited);
            assert!(DaemonLock::try_acquire(&path).unwrap().is_none());
        }

        #[tokio::test]
        async fn socket_ownership_and_cleanup() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ray.sock");
            let socket = bind_ipc_socket(&path).await.unwrap();
            assert!(bind_ipc_socket(&path).await.is_err());
            assert!(UnixStream::connect(&path).await.is_ok());
            drop(socket);
            assert!(!path.exists());

            // Leave a stale socket path without opening a listener that a concurrent
            // subprocess could inherit between fork and exec.
            let stale = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            stale.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            drop(stale);
            let socket = bind_ipc_socket(&path).await.unwrap();
            drop(socket);
            assert!(!path.exists());

            std::fs::write(&path, b"keep").unwrap();
            assert!(bind_ipc_socket(&path).await.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        }

        #[tokio::test]
        async fn socket_cleanup_preserves_a_replacement() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ray.sock");
            let socket = bind_ipc_socket(&path).await.unwrap();
            std::fs::remove_file(&path).unwrap();
            // A second daemon is refused by the lock even with the socket gone.
            let error = bind_ipc_socket(&path).await.err().unwrap();
            assert!(format!("{error:#}").contains("another rayfish daemon"));
            // Whatever took the path since is not ours to remove.
            let replacement = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            replacement.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            drop(socket);
            assert!(path.exists());
            drop(replacement);
            // The lock went with the first socket, so a new daemon can start.
            std::fs::remove_file(&path).unwrap();
            assert!(bind_ipc_socket(&path).await.is_ok());
        }

        // The shared test lock protects process-wide environment for the whole node lifetime.
        #[allow(clippy::await_holding_lock)]
        #[tokio::test]
        async fn cli_reads_embedded_status_and_leaves_tunnel_lifecycle_to_host() {
            let env = config::TestConfigDir::new();
            let dir = &env.dir;
            let daemon = tokio::time::timeout(Duration::from_secs(30), build_headless(true))
                .await
                .unwrap()
                .unwrap();
            let path = dir.path().join("ray.sock");
            let socket = bind_ipc_socket(&path).await.unwrap();
            let server_daemon = Arc::clone(&daemon);
            let task = tokio::spawn(async move {
                accept_ipc(
                    socket,
                    &server_daemon,
                    server_daemon.registry.shutdown_token.clone(),
                    IpcHost::PacketTunnel {
                        owner_uid: unsafe { libc::geteuid() },
                    },
                )
                .await
            });

            async fn request(path: &Path, message: IpcMessage) -> IpcMessage {
                let mut stream = ipc::framed(UnixStream::connect(path).await.unwrap());
                ipc::send(&mut stream, message).await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), ipc::recv(&mut stream))
                    .await
                    .unwrap()
                    .unwrap()
            }

            let (first, second) = tokio::join!(
                request(&path, IpcMessage::Status),
                request(&path, IpcMessage::Status)
            );
            for response in [first, second] {
                assert!(matches!(
                    response,
                    IpcMessage::StatusResponse(NodeStatus { .. })
                ));
            }
            assert_eq!(config::load().unwrap().operator_uid, None);
            let response = request(
                &path,
                IpcMessage::ConfigSet {
                    key: NodeKey::Global(GlobalKey::Ssh),
                    value: "off".into(),
                    replace: false,
                },
            )
            .await;
            assert!(matches!(response, IpcMessage::Ok { .. }));
            let response = request(
                &path,
                IpcMessage::ApproveConnection {
                    id: "missing".into(),
                },
            )
            .await;
            assert!(
                matches!(response, IpcMessage::Error { message } if !message.contains("permission denied"))
            );
            for message in [
                IpcMessage::Up { hostname: None },
                IpcMessage::Down,
                IpcMessage::Shutdown,
            ] {
                let response = request(&path, message).await;
                assert!(
                    matches!(response, IpcMessage::Error { message } if message.contains("Rayfish app"))
                );
                assert!(!daemon.registry.shutdown_token.is_cancelled());
            }
            daemon.shutdown_and_close().await;
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(!path.exists());
        }
    }

    #[cfg(windows)]
    mod windows_ipc {
        use std::process;

        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

        use super::super::{
            IpcMessage, PeerIdentity, ipc, is_internal_file_frame, is_ipc_upload_temp_name,
            read_windows_request, windows_identity,
        };

        #[test]
        fn only_rayfish_partial_upload_names_are_sweep_candidates() {
            assert!(is_ipc_upload_temp_name("rayfish-ipc-upload-a.part"));
            assert!(!is_ipc_upload_temp_name("rayfish-ipc-upload-a"));
            assert!(!is_ipc_upload_temp_name("unrelated.part"));
        }

        #[test]
        fn staged_and_chunk_frames_are_internal_only() {
            assert!(is_internal_file_frame(&IpcMessage::SendFileStaged {
                path: "x".into(),
                filename: "x".into(),
                peer: "p".into(),
            }));
            assert!(is_internal_file_frame(&IpcMessage::SendFileChunk {
                data: vec![1],
                done: false,
            }));
            assert!(!is_internal_file_frame(&IpcMessage::Status));
        }

        #[tokio::test]
        async fn reads_the_request_before_identifying_its_named_pipe_client() {
            let name = format!(r"\\.\pipe\rayfish-test-auth-order-{}", process::id());
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)
                .unwrap();
            // Keep Tokio's default identification-only client token; the server
            // needs to query identity, not perform work as the client.
            let client = ClientOptions::new().open(&name).unwrap();
            server.connect().await.unwrap();
            let expected_sid = windows_identity::current_user_sid().unwrap();
            let expected_admin = windows_identity::is_current_process_elevated_admin();
            let mut server = ipc::framed(server);
            let receive = read_windows_request(&mut server);
            tokio::pin!(receive);
            assert!(futures::poll!(receive.as_mut()).is_pending());
            let mut client = ipc::framed(client);
            ipc::send(&mut client, IpcMessage::Status).await.unwrap();
            let received = receive.await.unwrap();
            assert!(matches!(received.message, IpcMessage::Status));
            let PeerIdentity::Windows {
                sid,
                is_local_system,
                is_elevated_admin,
                token,
            } = received.peer;
            assert!(token.is_some(), "the request must carry the client's token");
            assert!(
                sid == expected_sid,
                "The request did not preserve the client's SID."
            );
            assert_eq!(is_local_system, expected_sid == "S-1-5-18");
            assert_eq!(is_elevated_admin, expected_admin);
        }
    }
}
