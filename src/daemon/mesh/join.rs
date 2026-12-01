//! Mesh join handshake and reconnect loop. Moved out of `daemon/mod.rs` to keep
//! the core module focused on type definitions and process wiring.
//!
//! `join_mesh_shared` runs one coordinator handshake (fresh join sends
//! `JoinRequest` first; reconnect/restore lets the coordinator speak first) and,
//! on admission, registers the peer and starts its data-plane reader.
//! `spawn_reconnect_loop` keeps a member's connection alive with backoff.

use super::super::*;

/// An explicit refusal is terminal, unlike a failed connection or pending approval.
#[derive(Debug, thiserror::Error)]
#[error("coordinator denied joining to {network}: {reason}")]
pub(crate) struct JoinDenied {
    pub(crate) network: String,
    reason: String,
}

/// Result of the initial join handshake against the coordinator.
pub(crate) enum JoinResult {
    /// Admitted (open network, valid invite, or pre-approved): live network state.
    Joined {
        state: SharedNetworkState,
        /// Exact signed admission hash, including ordinary member admissions.
        direct_exact_hash: Option<blake3::Hash>,
        /// Publication provenance for that exact signed hash.
        direct_hash_published: Option<bool>,
        /// The worker behind the member accept handler this join registered.
        reconverge_worker: JoinHandle<()>,
    },
    /// Queued for live approval on a closed network; the caller should retry.
    Pending,
}

/// Outcome of one `join_network_inner` attempt.
pub(crate) enum TryJoin {
    Joined(JoinedNetwork),
    Pending,
}

struct AdmissionRecord {
    hash: blake3::Hash,
    seeds: Vec<EndpointId>,
    timestamp: u64,
    published: bool,
}

/// An exact signed admission, optionally granting the network key to a direct
/// co-coordinator. A signed record alone never grants coordinator authority.
struct Admission {
    key: Option<[u8; 32]>,
    record: AdmissionRecord,
}

fn verify_admission(
    direct_key: Option<[u8; 32]>,
    direct_record: Option<Vec<u8>>,
    direct_record_published: bool,
    net_pubkey: EndpointId,
) -> Result<Option<Admission>> {
    if let Some(key) = direct_key {
        anyhow::ensure!(
            admin_grant_key_valid(key, net_pubkey),
            "direct-network key in Welcome does not match network public key"
        );
    }
    let Some(bytes) = direct_record else {
        anyhow::ensure!(
            direct_key.is_none(),
            "direct-network Welcome omitted its signed admission record"
        );
        return Ok(None);
    };
    let packet = dht::verify_network_record(&bytes, net_pubkey)
        .context("verify network admission record")?;
    let (hash, seeds) =
        dht::decode_network_record(&packet).context("decode network admission record")?;
    Ok(Some(Admission {
        key: direct_key,
        record: AdmissionRecord {
            hash,
            seeds,
            timestamp: packet.timestamp().as_micros(),
            published: direct_record_published,
        },
    }))
}

/// Result of [`perform_join_handshake`]: the admitted roster, or a closed-network
/// queue signal the caller turns into [`JoinResult::Pending`].
enum HandshakeOutcome {
    Admitted {
        /// Complete verified blob state. Welcome may replace its roster slots,
        /// but every signed field travels together so a later promotion cannot
        /// publish a lossy projection.
        blob: Box<crate::membership::GroupBlob>,
        /// The signed admission record, optionally including the verified
        /// network key when this admission grants coordinator authority.
        direct: Option<Admission>,
        /// Author timestamp of the signed record this roster came from, when it
        /// came from one. Seeds `NetworkState::last_record_timestamp` so the
        /// replay floor is set from the first roster the node adopts rather than
        /// starting open. `None` when the roster came from persisted config.
        record_ts: Option<u64>,
    },
    Pending,
}

/// By-value parameters for one [`join_mesh_shared`] handshake, grouped so the
/// function's argument list stays manageable. These are all decided once, at the
/// call site, per join: the joiner's chosen hostname and cert, the invite secret
/// it presents, the blob-derived `suggested_firewall`/`reusable_keys` it
/// inherits, its firewall consent, and whether this is a fresh join or a
/// reconnect.
pub(crate) struct JoinParams {
    pub(crate) my_hostname: Option<String>,
    pub(crate) net_pubkey: EndpointId,
    pub(crate) device_cert: Option<control::DeviceCert>,
    pub(crate) invite_secret: Option<Vec<u8>>,
    /// Complete verified blob fetched before dialing. It is the reconnect
    /// fallback and seeds every signed field; the lossy config projection must
    /// never become live state that a later promotion could publish.
    pub(crate) group_blob: crate::membership::GroupBlob,
    /// Consent: auto-install suggested rules without a manual review queue.
    pub(crate) auto_accept_firewall: bool,
    /// Seed for per-network auto-accept of file offers from own devices
    /// (`--auto-accept-files`). Persisted config wins on reconnect/restore; this
    /// is only the first-join seed.
    pub(crate) auto_accept_files: bool,
    /// Fresh join (send `JoinRequest` first) vs reconnect/restore (coordinator
    /// speaks first).
    pub(crate) initial: bool,
    /// Present when the connection came from a dial that is not registered yet.
    /// Held until this join registers it, so other joins to the same peer keep
    /// finding and reusing it (see [`MeshDialer`]).
    pub(crate) dial_claim: Option<DialClaim>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn join_mesh_shared(
    initial_conn: Connection,
    ep: &Endpoint,
    network_name: &str,
    registry: Arc<NetworkRegistry>,
    params: JoinParams,
    token: CancellationToken,
    // Guards the single-use invite ledger. Shared with the NetworkHandle so the
    // member accept handler's `InviteShare`/`InviteUsed` handling (a co-coordinator
    // learning of invites it didn't mint) is serialized with mint/redeem.
    invite_lock: Arc<AsyncMutex<()>>,
    // The router this network's member accept handler is registered in, and whose
    // per-connection demux dispatches control frames (incl. ping/pong).
    protocol_router: Arc<ProtocolRouter>,
) -> Result<JoinResult> {
    let JoinParams {
        my_hostname,
        net_pubkey,
        device_cert,
        invite_secret,
        group_blob,
        auto_accept_firewall,
        auto_accept_files,
        initial,
        dial_claim,
    } = params;
    let my_identity = registry.transport.identity.local_identity();
    let join_certificate_issuer = if initial
        && invite_secret.is_none()
        && !group_blob
            .members
            .iter()
            .any(|member| member.identity == my_identity)
    {
        device_cert.as_ref().map(|cert| cert.user_identity)
    } else {
        None
    };

    let (mut admitted_blob, direct, mut record_ts) = match perform_join_handshake(
        &initial_conn,
        ep,
        &registry.transport.pkarr,
        network_name,
        &registry.transport.blob_store,
        &registry.peers,
        net_pubkey,
        my_identity,
        initial,
        invite_secret,
        &my_hostname,
        &device_cert,
        &group_blob,
    )
    .await?
    {
        HandshakeOutcome::Admitted {
            blob,
            direct,
            record_ts,
        } => (*blob, direct, record_ts),
        HandshakeOutcome::Pending => return Ok(JoinResult::Pending),
    };

    // Fetch the exact signed admission rather than racing a fresh DHT resolve
    // that could return its pre-admission predecessor. Only a validated key
    // grant makes this node a coordinator.
    let direct_key = direct
        .as_ref()
        .and_then(|admission| admission.key.map(SecretKey::from));
    let (exact_group_hash, exact_hash_published) = if let Some(Admission { record, .. }) = direct {
        let data = fetch_verified_blob(
            ep,
            &registry.transport.blob_store,
            &registry.peers,
            record.hash,
            network_name,
            &record.seeds,
        )
        .await
        .context("fetch signed admission roster")?;
        anyhow::ensure!(
            data.members
                .iter()
                .any(|member| member.identity == my_identity
                    && (direct_key.is_none() || member.is_coordinator)),
            "signed network roster does not contain this node's admission"
        );
        admitted_blob = data;
        record_ts = Some(record.timestamp);
        (Some(record.hash), Some(record.published))
    } else {
        (None, None)
    };
    persist_join_config(
        network_name,
        &admitted_blob.members,
        &admitted_blob.approved,
        my_identity,
        net_pubkey,
        &my_hostname,
        auto_accept_firewall,
        auto_accept_files,
        initial,
        join_certificate_issuer,
    )?;

    let remote_id = initial_conn.remote_id();

    // The live state takes the blob; dialing the roster below still needs it.
    let members = admitted_blob.members.clone();
    let live_state = build_member_state(
        admitted_blob,
        net_pubkey,
        network_name,
        &registry.transport.blob_store,
        direct_key.as_ref(),
        record_ts,
        exact_group_hash,
    )
    .await;

    // Reconverge worker: `MemberSync`/`BlobUpdated` triggers fan into this single
    // debounced task. The notify is shared with the member accept handler below.
    let reconverge_notify = Arc::new(tokio::sync::Notify::new());
    let reconverge_task = spawn_reconverge_worker(
        Arc::clone(&reconverge_notify),
        token.clone(),
        Arc::clone(&live_state),
        network_name.to_string(),
        registry.clone(),
        ep.clone(),
        net_pubkey,
    );

    // Register this network's member accept handler so the per-connection demux
    // dispatches coordinator broadcasts + other members' hellos to it. A node that
    // already holds the network key is overwritten with a coordinator handler by
    // `install_network`.
    protocol_router.register(
        net_pubkey,
        AcceptHandler::Member(Arc::new(MemberAcceptState {
            network_name: network_name.to_string(),
            state: Arc::clone(&live_state),
            net_pubkey,
            my_identity,
            endpoint: ep.clone(),
            registry: Arc::clone(&registry),
            invite_lock: Arc::clone(&invite_lock),
            reconverge_notify: Arc::clone(&reconverge_notify),
        })),
    );

    // Register the coordinator connection + drive its control demux, then dial the
    // rest of the roster the same way (one connection per peer identity).
    crate::spawn_path_logger(initial_conn.clone(), remote_id.fmt_short().to_string());
    register_dialed_peer(
        &registry,
        &protocol_router,
        initial_conn,
        remote_id,
        network_name,
    )
    .await;
    drop(dial_claim);
    if let Err(error) = connect_to_roster_peers(
        &members,
        network_name,
        net_pubkey,
        my_identity,
        remote_id,
        &device_cert,
        &registry,
        &protocol_router,
    )
    .await
    {
        // No network will own this state, so its worker must not keep
        // reconverging it.
        reconverge_task.abort();
        return Err(error);
    }

    Ok(JoinResult::Joined {
        state: live_state,
        direct_exact_hash: exact_group_hash,
        direct_hash_published: exact_hash_published,
        reconverge_worker: reconverge_task,
    })
}

/// Register a peer we dialed: add its route, drive the control demux for the new
/// connection (which owns the data reader), and announce our handle table so it
/// can decode our tagged datagrams. Shared by the coordinator connection and each
/// roster peer.
pub(crate) async fn register_dialed_peer(
    registry: &Arc<NetworkRegistry>,
    router: &Arc<ProtocolRouter>,
    conn: Connection,
    peer_id: EndpointId,
    network_name: &str,
) {
    let conn_changed = registry.register_peer_conn(&conn, peer_id, network_name);
    if conn_changed {
        let router = Arc::clone(router);
        let dconn = conn.clone();
        tokio::spawn(async move { router.drive_mesh_connection(dconn, true).await });
    }
    announce_network_handles(&registry.peers, &conn, derive_ipv6(&peer_id)).await;
}

/// Persist this network's membership to config after a successful handshake.
/// Preserves the `direct` flag and any queued `pending_hostname` rename intent
/// from the existing config (the freshly fetched blob won't carry the rename yet,
/// so keeping it alive lets the drain re-send until a coordinator confirms it).
#[allow(clippy::too_many_arguments)]
fn persist_join_config(
    network_name: &str,
    members: &MemberList,
    approved: &ApprovedList,
    my_identity: EndpointId,
    net_pubkey: EndpointId,
    my_hostname: &Option<String>,
    auto_accept_firewall: bool,
    auto_accept_files: bool,
    initial: bool,
    join_certificate_issuer: Option<EndpointId>,
) -> Result<()> {
    let persisted_hostname = members
        .iter()
        .find(|m| m.identity == my_identity)
        .and_then(|m| m.hostname.clone())
        .or(my_hostname.clone());
    // Reconnects replace only data learned from the join. Node-local policy is
    // updated against the latest saved config so an unrelated concurrent write
    // cannot be lost; a fresh join inserts these defaults atomically.
    let member_entries = to_member_entries(members.iter());
    let approved_entries = to_approved_entries(approved.iter());
    let initial_config = config::NetworkConfig {
        name: network_name.to_string(),
        group_mode: GroupMode::Restricted,
        my_hostname: persisted_hostname.clone(),
        members: member_entries.clone(),
        approved: approved_entries.clone(),
        network_secret_key: None,
        network_public_key: Some(net_pubkey),
        join_certificate_issuer,
        auto_accept_firewall,
        auto_accept_files,
        created_at: Some(config::now_unix_secs()),
        ..Default::default()
    };
    let update = |net: &mut config::NetworkConfig| {
        net.group_mode = GroupMode::Restricted;
        // A rename requested while the handshake was in flight is newer than
        // the roster projection we just received.
        if net.pending_hostname.is_none() {
            net.my_hostname = persisted_hostname;
        }
        net.members = member_entries;
        net.approved = approved_entries;
        if initial {
            // Coordinator authority is persisted only during finalization, in the
            // same transaction as the exact complete recovery hash it governs.
            net.network_secret_key = None;
        }
        // A floor saved for another network under this name orders nothing here.
        if net.network_public_key != Some(net_pubkey) {
            net.last_record_timestamp = None;
        }
        net.network_public_key = Some(net_pubkey);
        if initial {
            net.auto_accept_firewall = auto_accept_firewall;
            net.auto_accept_files |= auto_accept_files;
            if net.created_at.is_none() {
                net.created_at = Some(config::now_unix_secs());
            }
        }
        Ok(())
    };
    if initial {
        config::update_network_or_insert(network_name, initial_config, update)?;
    } else {
        let updated = config::update_network(network_name, update)?;
        anyhow::ensure!(
            updated.is_some(),
            "network config was deleted while reconnecting"
        );
    }
    Ok(())
}

/// Build the in-memory `NetworkState` cell for a joined member from the admitted
/// blob, refresh its snapshot, and seed the local blob store with those bytes.
async fn build_member_state(
    group: GroupBlob,
    net_pubkey: EndpointId,
    network_name: &str,
    blob_store: &FsStore,
    // Present when we joined a `direct` network as a co-coordinator: seed the live
    // state with the network key so `finalize_join` registers us as a coordinator
    // (starts a publisher, admits future peers). `None` for a plain member.
    direct_key: Option<&SecretKey>,
    // Replay floor seeded from the record this roster came out of, if any.
    record_ts: Option<u64>,
    // Exact hash of the complete signed generation adopted by a direct joiner.
    // Its locally re-encoded snapshot may differ, so convergence tracks this.
    exact_group_hash: Option<blake3::Hash>,
) -> SharedNetworkState {
    let mut ns = NetworkState {
        group,
        snapshot: None,
        snapshot_commit: Arc::new(AsyncMutex::new(())),
        destroyed: false,
        converged_hash: None,
        unconfirmed_durable_hash: None,
        network_secret_key: direct_key.cloned(),
        network_public_key: net_pubkey,
        network_name: Some(network_name.to_string()),
        mode: GroupMode::Restricted,
        pending_suggestions: Vec::new(),
        pending: HashMap::new(),
        // A reconnect whose roster came from config has no record of its own,
        // and even one that does may be older than the floor saved last run.
        last_record_timestamp: record_ts.max(saved_record_floor(network_name, net_pubkey)),
        last_published_record: None,
    };
    ns.refresh_snapshot();
    if let Some(hash) = exact_group_hash {
        ns.converged_hash = Some(hash);
    }
    if let Some(snap) = &ns.snapshot {
        let _ = blob_store.blobs().add_slice(&snap.msgpack_bytes).await;
    }
    Arc::new(std::sync::RwLock::new(ns))
}

/// Finish a roster peer's hello exchange before registering its local route.
/// An already-seated member closes the reply stream without a body, while a
/// peer that still knows us as approved sends a Welcome before registering us.
/// Dropping the receive half early stops that Welcome and leaves the two ends
/// disagreeing about whether the connection carries this network. Consume the
/// optional reply through FIN, without applying its unsigned roster contents.
pub(crate) async fn send_mesh_hello(
    conn: &Connection,
    network_key: EndpointId,
    network_name: &str,
    hello: &ControlMsg,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut send, mut recv) = conn.open_bi().await?;
        control::send_msg(&mut send, Some(network_key), hello).await?;
        // Same maximum body size as the framed control reader, plus its prefix.
        let reply = recv
            .read_to_end(65_536 + 4)
            .await
            .context("read mesh hello reply")?;
        if reply.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(reply.len() >= 4, "incomplete mesh hello reply");
        let length = u32::from_be_bytes(reply[..4].try_into().context("mesh hello reply length")?);
        anyhow::ensure!(
            usize::try_from(length)? == reply.len() - 4,
            "invalid mesh hello reply length"
        );
        let frame: control::ControlFrame =
            rmp_serde::from_slice(&reply[4..]).context("decode mesh hello reply")?;
        anyhow::ensure!(
            frame.net == Some(network_key),
            "mesh hello reply names a different network"
        );
        match frame.msg {
            ControlMsg::Welcome { .. } => Ok(()),
            ControlMsg::JoinDenied { reason } => Err(JoinDenied {
                network: network_name.to_string(),
                reason,
            }
            .into()),
            ControlMsg::JoinUnavailable { reason } => {
                anyhow::bail!("cannot join network '{network_name}': {reason}")
            }
            ControlMsg::JoinPending => anyhow::bail!(
                "network '{network_name}' is not ready to accept this connection; retrying"
            ),
            _ => anyhow::bail!("unexpected mesh hello reply"),
        }
    })
    .await
    .context("timeout awaiting mesh hello completion")?
}

/// Dial every other roster member (skipping ourselves and the already-connected
/// coordinator), send each a `MeshHello` over the single mesh ALPN, and register
/// it as a peer (route + data reader + control demux). A member that's offline is
/// logged and skipped, as is a peer whose hello exchange fails.
#[allow(clippy::too_many_arguments)]
async fn connect_to_roster_peers(
    members: &MemberList,
    network_name: &str,
    net_pubkey: EndpointId,
    my_identity: EndpointId,
    skip_id: EndpointId,
    device_cert: &Option<control::DeviceCert>,
    registry: &Arc<NetworkRegistry>,
    router: &Arc<ProtocolRouter>,
) -> Result<()> {
    for member in members {
        if member.identity == my_identity || member.identity == skip_id {
            continue;
        }
        // Another network may be establishing this same peer right now; its
        // dial is shared rather than repeated, and this hello rides it.
        match registry.connect_mesh_peer(member.identity).await {
            Ok(DialedPeer { conn, claim }) => {
                if let Err(error) = send_mesh_hello(
                    &conn,
                    net_pubkey,
                    network_name,
                    &ControlMsg::MeshHello {
                        identity: my_identity,
                        hostname: outgoing_hostname(network_name),
                        device_cert: device_cert.clone(),
                    },
                )
                .await
                {
                    tracing::warn!(peer = %member.identity.fmt_short(), error = %error, "mesh peer hello did not complete");
                    continue;
                }
                register_dialed_peer(registry, router, conn, member.identity, network_name).await;
                drop(claim);
                tracing::info!(peer_ip = %derive_ipv6(&member.identity), "connected to mesh peer");
            }
            Err(e) => {
                tracing::warn!(peer_ip = %derive_ipv6(&member.identity), error = %e, "mesh peer unavailable");
            }
        }
    }
    Ok(())
}

/// Run one coordinator handshake. Both paths are member-speaks-first now (the
/// coordinator side is a passive demux that only replies to streams we open). A
/// fresh join (`initial`) opens a stream, sends a `JoinRequest` (invite secret +
/// hostname), and reads the verdict on the same stream. A reconnect/restore sends
/// a `MeshHello` to re-announce itself, then reconverges the roster from the
/// network-key-signed pkarr record, falling back to the already-verified complete
/// blob supplied by the restore path. Returns the admitted roster, or `Pending`
/// on a closed network.
#[allow(clippy::too_many_arguments)]
async fn perform_join_handshake(
    initial_conn: &Connection,
    ep: &Endpoint,
    pkarr: &PkarrClient,
    network_name: &str,
    blob_store: &FsStore,
    peers: &PeerTable,
    net_pubkey: EndpointId,
    my_identity: EndpointId,
    initial: bool,
    invite_secret: Option<Vec<u8>>,
    my_hostname: &Option<String>,
    device_cert: &Option<control::DeviceCert>,
    fallback_blob: &crate::membership::GroupBlob,
) -> Result<HandshakeOutcome> {
    if initial {
        let (mut send, mut recv) = initial_conn
            .open_bi()
            .await
            .context("open join control stream")?;
        control::send_msg(
            &mut send,
            Some(net_pubkey),
            &ControlMsg::JoinRequest {
                invite_secret,
                hostname: my_hostname.clone(),
                device_cert: device_cert.clone(),
            },
        )
        .await
        .context("send join request")?;
        let msg = tokio::time::timeout(Duration::from_secs(30), control::recv_msg(&mut recv))
            .await
            .context("timeout awaiting join response")??;
        drop(recv);
        match msg {
            ControlMsg::Welcome {
                members,
                approved,
                direct_key,
                direct_record,
                direct_record_published,
            } => {
                tracing::info!(network = %network_name, "welcomed to network");
                let direct = verify_admission(
                    direct_key,
                    direct_record,
                    direct_record_published,
                    net_pubkey,
                )?;
                let mut blob = fallback_blob.clone();
                blob.members = members;
                blob.approved = approved;
                Ok(HandshakeOutcome::Admitted {
                    blob: Box::new(blob),
                    direct,
                    // The signed admission seeds its floor after blob fetch.
                    // Legacy Welcome messages have no signed replay boundary.
                    record_ts: None,
                })
            }
            ControlMsg::JoinUnavailable { reason } => {
                anyhow::bail!("cannot join network '{network_name}': {reason}")
            }
            ControlMsg::JoinPending => {
                tracing::info!(network = %network_name, "join pending operator approval");
                Ok(HandshakeOutcome::Pending)
            }
            ControlMsg::JoinDenied { reason } => Err(JoinDenied {
                network: network_name.to_string(),
                reason,
            }
            .into()),
            _ => anyhow::bail!("unexpected join response"),
        }
    } else {
        // Reconnect/restore: re-announce ourselves so the coordinator's demux
        // re-registers our route, then fetch the authoritative roster from the
        // signed pkarr record.
        let (mut send, mut recv) = initial_conn
            .open_bi()
            .await
            .context("open reconnect control stream")?;
        control::send_msg(
            &mut send,
            Some(net_pubkey),
            &ControlMsg::MeshHello {
                identity: my_identity,
                hostname: outgoing_hostname(network_name),
                device_cert: device_cert.clone(),
            },
        )
        .await
        .context("send reconnect hello")?;
        let response = tokio::time::timeout(Duration::from_secs(30), control::recv_msg(&mut recv))
            .await
            .context("timeout awaiting reconnect response")??;
        drop(recv);
        let (welcome_members, welcome_approved, direct) = match response {
            ControlMsg::Welcome {
                members,
                approved,
                direct_key,
                direct_record,
                direct_record_published,
            } => {
                let direct = verify_admission(
                    direct_key,
                    direct_record,
                    direct_record_published,
                    net_pubkey,
                )?;
                (members, approved, direct)
            }
            ControlMsg::JoinDenied { reason } => {
                return Err(JoinDenied {
                    network: network_name.to_string(),
                    reason,
                }
                .into());
            }
            ControlMsg::JoinUnavailable { reason } => {
                anyhow::bail!("cannot join network '{network_name}': {reason}")
            }
            ControlMsg::JoinPending => anyhow::bail!(
                "network '{network_name}' is not ready to accept this connection; retrying"
            ),
            _ => anyhow::bail!("unexpected reconnect hello reply"),
        };
        anyhow::ensure!(
            direct
                .as_ref()
                .is_some_and(|admission| admission.key.is_some())
                || !fallback_blob
                    .members
                    .iter()
                    .any(|member| member.identity == my_identity && member.is_coordinator),
            "coordinator authority is temporarily unavailable; retrying exact key grant"
        );
        if direct.is_some() {
            let mut blob = fallback_blob.clone();
            blob.members = welcome_members;
            blob.approved = welcome_approved;
            return Ok(HandshakeOutcome::Admitted {
                blob: Box::new(blob),
                direct,
                record_ts: None,
            });
        }
        tracing::info!(network = %network_name, "reconnected; reconverging roster from signed record");
        // Seed the replay floor from the record this roster came out of. If a
        // second resolve/fetch fails, retain the complete blob already verified
        // by `join_network_inner`; the config roster is a lossy display cache and
        // must never become publishable after a later promotion.
        let (blob, record_ts) = match resolve_signed(pkarr, net_pubkey).await {
            Some((signed, seeds, ts)) => {
                match fetch_verified_blob(ep, blob_store, peers, signed, network_name, &seeds).await
                {
                    Some(data) => (data, Some(ts)),
                    None => (fallback_blob.clone(), None),
                }
            }
            None => (fallback_blob.clone(), None),
        };
        // Reconnect/restore: a co-coordinator's key is restored from config on the
        // cold path, never re-granted here.
        Ok(HandshakeOutcome::Admitted {
            blob: Box::new(blob),
            direct: None,
            record_ts,
        })
    }
}

/// Debounced reconverge worker for a joined member. `MemberSync`/`BlobUpdated`
/// triggers (and a 30s backstop tick while a rename is outstanding) fan into this
/// single task instead of each driving a reconverge inline: a burst of triggers
/// collapses into one pkarr resolve + reconverge, and a slow reconverge never
/// blocks the control listener's accept loop. The network-key-signed record stays
/// the source of truth, so converging once per burst suffices.
///
/// Every live member network needs exactly one, wired to its member accept
/// handler's notify: [`join_mesh_shared`] starts it for a handshake, and
/// `finalize_join` for a network registered without one (warm resume, a
/// restore whose coordinator was unreachable). It ends with `token`.
pub(crate) fn spawn_reconverge_worker(
    notify: Arc<tokio::sync::Notify>,
    token: CancellationToken,
    live_state: SharedNetworkState,
    network_name: String,
    registry_w: Arc<NetworkRegistry>,
    endpoint_w: Endpoint,
    net_pubkey_w: EndpointId,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Backstop tick so a queued rename is retried even on a quiet
        // network that sends no `MemberSync`/`BlobUpdated` triggers. It does
        // a reconverge only while a rename is outstanding, so steady state
        // stays trigger-driven (no extra pkarr traffic).
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = token.cancelled() => return,
                _ = notify.notified() => {}
                _ = tick.tick() => {
                    // Only outstanding deliveries want the periodic wake: a
                    // pending rename, or an exit offer the signed roster does
                    // not reflect yet (its delivery missed every coordinator).
                    // Otherwise idle until the next real trigger.
                    if !has_pending_hostname(&network_name)
                        && !registry_w.exit_offer_out_of_sync(&network_name)
                    {
                        continue;
                    }
                    tracing::debug!(
                        network = %network_name,
                        "backstop tick: pending rename or exit offer outstanding, reconverging to retry delivery"
                    );
                }
            }
            // Debounce: absorb a burst of triggers into a single reconverge.
            // A trigger that arrives during the sleep or the reconverge is
            // retained by `Notify` and handled on the next iteration.
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
            }
            // Read per run, as the poller does: the device may have been
            // paired or unpaired since this worker started.
            let device_cert = registry_w.current_device_cert();
            reconverge_and_apply(
                &endpoint_w,
                &registry_w,
                net_pubkey_w,
                &network_name,
                &live_state,
                &device_cert,
            )
            .await;
        }
    })
}

#[cfg(test)]
mod mesh_hello_reply_tests {
    use super::*;
    use iroh::RelayMode;
    use iroh::endpoint::{SendStream, presets};
    use iroh_dns::pkarr::SignedPacket;

    use crate::daemon::mesh::destruction::tests::ConfigDir;

    fn record_at(packet: &SignedPacket, key: &SecretKey, timestamp: u64) -> SignedPacket {
        let dns = &packet.as_bytes()[104..];
        let mut signable = format!("3:seqi{timestamp}e1:v{}:", dns.len()).into_bytes();
        signable.extend_from_slice(dns);
        let mut bytes = key.public().as_bytes().to_vec();
        bytes.extend_from_slice(&key.sign(&signable).to_bytes());
        bytes.extend_from_slice(&timestamp.to_be_bytes());
        bytes.extend_from_slice(dns);
        SignedPacket::from_bytes(&bytes).unwrap()
    }

    #[tokio::test]
    async fn signed_member_welcome_protects_the_first_roster_poll() {
        signed_member_welcome_preserves_membership(true).await;
    }

    #[tokio::test]
    async fn signed_reconnect_welcome_protects_the_restored_roster() {
        signed_member_welcome_preserves_membership(false).await;
    }

    #[allow(clippy::await_holding_lock)] // serializes the process-wide config override
    async fn signed_member_welcome_preserves_membership(initial: bool) {
        let _lock = config::CONFIG_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let directory = tempfile::tempdir().unwrap();
        let _env = ConfigDir::set(directory.path());
        let daemon = build_headless(false).await.unwrap();
        let server = Endpoint::builder(presets::N0)
            .alpns(vec![transport::mesh_alpn()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let provider = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        daemon
            .transport
            .warm_lookup
            .add_endpoint_info(provider.addr());
        let provider_id = provider.id();
        let router = iroh::protocol::Router::builder(provider)
            .accept(
                iroh_blobs::protocol::ALPN,
                BlobsProtocol::new(&daemon.transport.blob_store, None),
            )
            .spawn();
        let key = SecretKey::generate();
        let me = daemon.transport.endpoint.id();
        let coordinator = Member {
            identity: server.id(),
            is_coordinator: true,
            hostname: Some("coordinator".into()),
            user_identity: None,
            device_cert: None,
            last_seen: None,
            exit_node: false,
            exit_families: ExitFamilies::Unknown,
        };
        let fallback = crate::membership::GroupBlob {
            members: MemberList::from(vec![coordinator.clone()]),
            approved: ApprovedList::new(),
            suggested_firewall: SuggestedFirewall::default(),
            name: Some("test-network".into()),
            reusable_keys: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
        };
        let mut admitted = fallback.clone();
        admitted.members.add(Member {
            identity: me,
            is_coordinator: false,
            hostname: Some("workstation".into()),
            ..coordinator
        });
        let bytes = crate::membership::canonical_group_bytes(&admitted);
        daemon
            .transport
            .blob_store
            .blobs()
            .add_slice(&bytes)
            .await
            .unwrap();
        let admitted_hash = blake3::hash(&bytes);
        let packet = record_at(
            &dht::encode_network_record(&key, &admitted_hash, &[provider_id]).unwrap(),
            &key,
            100,
        );
        let admitted_timestamp = packet.timestamp().as_micros();
        let network_key = key.public();
        if !initial {
            config::save_network(&config::NetworkConfig {
                network_public_key: Some(network_key),
                ..config::empty_network_config("test-network")
            })
            .unwrap();
        }
        let accepting = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let request = control::recv_msg(&mut recv).await.unwrap();
                assert!(if initial {
                    matches!(request, ControlMsg::JoinRequest { .. })
                } else {
                    matches!(request, ControlMsg::MeshHello { .. })
                });
                control::send_msg(
                    &mut send,
                    Some(network_key),
                    &ControlMsg::Welcome {
                        members: admitted.members,
                        approved: ApprovedList::new(),
                        direct_key: None,
                        direct_record: Some(packet.as_bytes().to_vec()),
                        direct_record_published: true,
                    },
                )
                .await
                .unwrap();
                conn
            }
        });
        let outgoing = daemon
            .transport
            .endpoint
            .connect(server.addr(), &transport::mesh_alpn())
            .await
            .unwrap();
        let token = daemon.registry.shutdown_token.child_token();
        let result = join_mesh_shared(
            outgoing,
            &daemon.transport.endpoint,
            "test-network",
            Arc::clone(&daemon.registry),
            JoinParams {
                my_hostname: Some("workstation".into()),
                net_pubkey: network_key,
                device_cert: None,
                invite_secret: None,
                group_blob: fallback.clone(),
                auto_accept_firewall: false,
                auto_accept_files: false,
                initial,
                dial_claim: None,
            },
            token.clone(),
            Arc::new(AsyncMutex::new(())),
            Arc::clone(&daemon.protocol_router),
        )
        .await
        .unwrap();
        let _coordinator_connection = accepting.await.unwrap();
        let JoinResult::Joined {
            state,
            direct_exact_hash,
            ..
        } = result
        else {
            panic!("expected admitted membership")
        };
        assert_eq!(direct_exact_hash, Some(admitted_hash));
        assert_eq!(
            state.read().unwrap().last_record_timestamp,
            Some(admitted_timestamp)
        );
        assert!(state.read().unwrap().network_secret_key.is_none());
        assert!(state.read().unwrap().group.members.is_member(&me));
        let old_bytes = crate::membership::canonical_group_bytes(&fallback);
        daemon
            .transport
            .blob_store
            .blobs()
            .add_slice(&old_bytes)
            .await
            .unwrap();
        assert_eq!(
            apply_group_record(
                &daemon.transport.endpoint,
                &daemon.registry,
                "test-network",
                &state,
                &None,
                &SignedGroupRecord {
                    hash: blake3::hash(&old_bytes),
                    seeds: vec![provider_id],
                    timestamp: admitted_timestamp.checked_sub(1).unwrap(),
                },
            )
            .await,
            ReconvergeOutcome::Stale
        );
        assert!(state.read().unwrap().group.members.is_member(&me));
        assert!(config::load_network("test-network").unwrap().is_some());

        let handler = MemberAcceptState {
            network_name: "test-network".into(),
            state: Arc::clone(&state),
            net_pubkey: network_key,
            my_identity: me,
            endpoint: daemon.transport.endpoint.clone(),
            registry: Arc::clone(&daemon.registry),
            invite_lock: Arc::new(AsyncMutex::new(())),
            reconverge_notify: Arc::new(tokio::sync::Notify::new()),
        };
        let renewed = record_at(
            &dht::encode_network_record(&key, &admitted_hash, &[provider_id]).unwrap(),
            &key,
            300,
        );
        handler.apply_signed_record(renewed.as_bytes()).await;
        let replay = record_at(
            &dht::encode_network_record(&key, &blake3::hash(&old_bytes), &[provider_id]).unwrap(),
            &key,
            200,
        );
        handler.apply_signed_record(replay.as_bytes()).await;
        assert_eq!(state.read().unwrap().last_record_timestamp, Some(300));
        assert!(state.read().unwrap().group.members.is_member(&me));
        assert!(config::load_network("test-network").unwrap().is_some());
        token.cancel();
        router.shutdown().await.unwrap();
        server.close().await;
        daemon.shutdown_and_close().await;
    }

    async fn connected_pair() -> (Endpoint, Endpoint, Connection, Connection) {
        let alpn = transport::mesh_alpn();
        let server = Endpoint::builder(presets::N0)
            .alpns(vec![alpn.clone()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let client = Endpoint::builder(presets::N0)
            .alpns(vec![alpn.clone()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let accepting = {
            let server = server.clone();
            tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() })
        };
        let outgoing = client.connect(server.addr(), &alpn).await.unwrap();
        let incoming = accepting.await.unwrap();
        (server, client, incoming, outgoing)
    }

    async fn receive_hello(conn: &Connection, network_key: EndpointId) -> SendStream {
        let (send, mut recv) = conn.accept_bi().await.unwrap();
        let control::FrameRead::Frame(frame) = control::recv_frame(&mut recv).await.unwrap() else {
            panic!("expected a known hello frame");
        };
        assert_eq!(frame.net, Some(network_key));
        assert!(matches!(frame.msg, ControlMsg::MeshHello { .. }));
        send
    }

    fn hello(identity: EndpointId) -> ControlMsg {
        ControlMsg::MeshHello {
            identity,
            hostname: None,
            device_cert: None,
        }
    }

    #[tokio::test]
    async fn approved_member_welcome_is_delivered_before_registering_the_route() {
        let (server, client, incoming, outgoing) = connected_pair().await;
        let network_key = SecretKey::generate().public();
        let client_id = client.id();
        let peers = PeerTable::new();
        let registered = peers.clone();
        let replying = tokio::spawn(async move {
            let mut send = receive_hello(&incoming, network_key).await;
            // Admission can persist a roster before replying. The receive half
            // must survive this delay instead of stopping the eventual Welcome.
            tokio::time::sleep(Duration::from_millis(100)).await;
            control::send_msg(
                &mut send,
                Some(network_key),
                &ControlMsg::Welcome {
                    members: Default::default(),
                    approved: Default::default(),
                    direct_key: None,
                    direct_record: None,
                    direct_record_published: false,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), send.stopped())
                    .await
                    .unwrap()
                    .unwrap(),
                None,
                "the hello reader must consume the reply through FIN"
            );
            registered.add(derive_ipv6(&client_id), incoming, client_id, "mesh");
        });
        send_mesh_hello(&outgoing, network_key, "test-net", &hello(client_id))
            .await
            .unwrap();
        replying.await.unwrap();
        assert!(peers.conn_for_ip(&derive_ipv6(&client_id)).is_some());
        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn known_member_without_a_welcome_completes_the_hello() {
        let (server, client, incoming, outgoing) = connected_pair().await;
        let network_key = SecretKey::generate().public();
        let replying = tokio::spawn(async move {
            let send = receive_hello(&incoming, network_key).await;
            // The known-member handler sends no body; dropping its SendStream
            // finishes that half, which is a valid completion of the hello.
            drop(send);
            incoming
        });
        send_mesh_hello(&outgoing, network_key, "test-net", &hello(client.id()))
            .await
            .unwrap();
        let _incoming = replying.await.unwrap();
        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn hello_refusal_and_pending_are_not_successful_registration() {
        for response in [
            ControlMsg::JoinDenied {
                reason: "device certificate has been revoked".to_string(),
            },
            ControlMsg::JoinPending,
            ControlMsg::JoinUnavailable {
                reason: "network is not active on this peer".to_string(),
            },
        ] {
            let (server, client, incoming, outgoing) = connected_pair().await;
            let network_key = SecretKey::generate().public();
            let denied = matches!(response, ControlMsg::JoinDenied { .. });
            let replying = tokio::spawn(async move {
                let mut send = receive_hello(&incoming, network_key).await;
                control::send_msg(&mut send, Some(network_key), &response)
                    .await
                    .unwrap();
                send.stopped().await.unwrap();
                incoming
            });
            let error = send_mesh_hello(&outgoing, network_key, "test-net", &hello(client.id()))
                .await
                .unwrap_err();
            assert_eq!(error.is::<JoinDenied>(), denied);
            if denied {
                assert_eq!(
                    error.to_string(),
                    "coordinator denied joining to test-net: device certificate has been revoked"
                );
            } else {
                assert!(error.to_string().contains("network 'test-net'"));
            }
            let _incoming = replying.await.unwrap();
            client.close().await;
            server.close().await;
        }
    }

    #[tokio::test]
    async fn reset_reply_does_not_complete_the_hello() {
        let (server, client, incoming, outgoing) = connected_pair().await;
        let network_key = SecretKey::generate().public();
        let replying = tokio::spawn(async move {
            let mut send = receive_hello(&incoming, network_key).await;
            send.reset(VarInt::from_u32(42)).unwrap();
            incoming
        });
        assert!(
            send_mesh_hello(&outgoing, network_key, "test-net", &hello(client.id()))
                .await
                .is_err()
        );
        let _incoming = replying.await.unwrap();
        client.close().await;
        server.close().await;
    }
}

#[cfg(test)]
mod persist_config_tests {
    use super::*;
    use crate::config::{self, CONFIG_ENV_LOCK, MemberEntry, NetworkConfig};
    use crate::membership::Member;
    use iroh::SecretKey;
    use std::collections::BTreeMap;

    fn id(seed: u8) -> EndpointId {
        let mut b = [0u8; 32];
        b[0] = seed;
        SecretKey::from(b).public()
    }

    fn member(seed: u8, coordinator: bool) -> Member {
        Member {
            identity: id(seed),
            is_coordinator: coordinator,
            hostname: None,
            user_identity: None,
            device_cert: None,
            last_seen: None,
            exit_node: false,
            exit_families: ExitFamilies::Unknown,
        }
    }

    #[test]
    fn direct_grant_is_bound_to_its_signed_exact_hash() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"exact admitted group");
        let packet = dht::encode_network_record(&key, &hash, &[id(3)])
            .unwrap()
            .as_bytes()
            .to_vec();

        let Admission {
            key: granted,
            record,
        } = verify_admission(Some(key.to_bytes()), Some(packet), true, key.public())
            .unwrap()
            .expect("a key with its record is a direct admission");

        assert_eq!(granted, Some(key.to_bytes()));
        assert_eq!(record.hash, hash);
        assert_eq!(record.seeds, vec![id(3)]);
        assert!(record.published);
    }

    #[test]
    fn direct_grant_without_a_signed_record_is_rejected() {
        let key = SecretKey::generate();
        assert!(verify_admission(Some(key.to_bytes()), None, false, key.public()).is_err());
    }

    #[test]
    fn legacy_welcome_without_a_record_still_has_no_coordinator_grant() {
        let key = SecretKey::generate();
        assert!(
            verify_admission(None, None, false, key.public())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn ordinary_admission_rejects_a_record_signed_by_another_network() {
        let key = SecretKey::generate();
        let foreign_key = SecretKey::generate();
        let record =
            dht::encode_network_record(&foreign_key, &blake3::hash(b"roster"), &[]).unwrap();
        assert!(
            verify_admission(None, Some(record.as_bytes().to_vec()), true, key.public()).is_err()
        );
    }

    /// Regression: a member daemon reconnecting must not erase the node-local
    /// exit-node policy. `persist_join_config` rewrites the network config from
    /// the freshly fetched blob roster, which does not carry `exit_allow` /
    /// `exit_node_use`; before the fix it wrote empty values, so every restart
    /// silently withdrew the gateway's offer and dropped the client's selection.
    #[test]
    fn reconnect_preserves_local_exit_node_policy() {
        let _lock = CONFIG_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let prev = std::env::var_os("RAYFISH_CONFIG_DIR");
        unsafe { std::env::set_var("RAYFISH_CONFIG_DIR", tmp.path()) };

        let net_pubkey = id(1);
        let me = id(2);

        // Pre-existing config: this node offers an exit (`*`) and routes its own
        // traffic through a chosen peer. This is the state a restart must keep.
        let exit_peer = id(3).to_string();
        let admin_key = SecretKey::generate();
        let cached_hash = blake3::hash(b"complete signed roster");
        config::save_network(&NetworkConfig {
            name: "homelab".to_string(),
            group_mode: GroupMode::Restricted,
            my_hostname: Some("new-name".to_string()),
            pending_hostname: Some("new-name".to_string()),
            members: vec![MemberEntry {
                identity: me,
                is_coordinator: false,
                hostname: Some("umbrel".to_string()),
            }],
            approved: vec![],
            network_secret_key: Some(admin_key.clone()),
            network_public_key: Some(net_pubkey),
            join_certificate_issuer: None,
            independent_paired_devices: vec![],
            last_group_hash: Some(cached_hash),
            last_group_hash_published: true,
            last_record_timestamp: None,
            transport: None,
            auto_accept_firewall: true,
            auto_accept_files: true,
            admins: vec![],
            pending_admins: vec![],
            direct: false,
            direct_peer: None,
            ssh_allow: vec![],
            managed_ssh_allow: vec![],
            aliases: BTreeMap::new(),
            ephemeral_ttl_secs: None,
            exit_allow: vec!["*".to_string()],
            exit_node_use: Some(exit_peer.clone()),
            group: None,
            created_at: None,
        })
        .unwrap();

        // Reconnect: re-persist from a blob roster that carries no exit policy.
        let roster = MemberList::from(vec![member(2, false), member(4, true)]);
        persist_join_config(
            "homelab",
            &roster,
            &ApprovedList::new(),
            me,
            net_pubkey,
            &Some("umbrel".to_string()),
            false,
            false,
            false,
            None,
        )
        .unwrap();

        let after = config::load_network("homelab").unwrap().unwrap();
        assert_eq!(
            after.exit_allow,
            vec!["*".to_string()],
            "exit allow-list must survive a reconnect"
        );
        assert_eq!(
            after.exit_node_use,
            Some(exit_peer),
            "selected exit peer must survive a reconnect"
        );
        assert_eq!(
            after.last_group_hash,
            Some(cached_hash),
            "the last complete roster hash must survive a partial reconnect write"
        );
        assert!(after.auto_accept_firewall);
        assert!(after.auto_accept_files);
        assert_eq!(
            after.network_secret_key.as_ref().map(SecretKey::to_bytes),
            Some(admin_key.to_bytes()),
            "a reconnect without a direct key must not demote a saved co-coordinator"
        );
        assert_eq!(after.my_hostname.as_deref(), Some("new-name"));
        assert_eq!(after.pending_hostname.as_deref(), Some("new-name"));

        persist_join_config(
            "homelab",
            &MemberList::from(vec![member(2, false), member(4, true)]),
            &ApprovedList::new(),
            me,
            net_pubkey,
            &Some("umbrel".to_string()),
            false,
            false,
            true,
            None,
        )
        .unwrap();
        let after_fresh_join = config::load_network("homelab").unwrap().unwrap();
        assert!(
            !after_fresh_join.auto_accept_firewall,
            "a fresh join's firewall-consent flag must replace a saved value"
        );
        assert!(
            after_fresh_join.auto_accept_files,
            "a fresh join must not turn off an existing file-auto-accept opt-in"
        );
        assert!(
            after_fresh_join.network_secret_key.is_none(),
            "a fresh member join must clear a stale coordinator key"
        );
        assert_eq!(after_fresh_join.join_certificate_issuer, None);

        let primary = id(5);
        persist_join_config(
            "paired",
            &MemberList::from(vec![member(2, false), member(4, true)]),
            &ApprovedList::new(),
            me,
            net_pubkey,
            &Some("device".to_string()),
            false,
            false,
            true,
            Some(primary),
        )
        .unwrap();
        persist_join_config(
            "paired",
            &MemberList::from(vec![member(2, false), member(4, true)]),
            &ApprovedList::new(),
            me,
            net_pubkey,
            &Some("device".to_string()),
            false,
            false,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            config::load_network("paired")
                .unwrap()
                .unwrap()
                .join_certificate_issuer,
            Some(primary)
        );

        unsafe {
            match prev {
                Some(v) => std::env::set_var("RAYFISH_CONFIG_DIR", v),
                None => std::env::remove_var("RAYFISH_CONFIG_DIR"),
            }
        }
    }

    #[test]
    fn reconnect_does_not_recreate_a_deleted_network_config() {
        let _lock = CONFIG_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let prev = std::env::var_os("RAYFISH_CONFIG_DIR");
        unsafe { std::env::set_var("RAYFISH_CONFIG_DIR", tmp.path()) };

        let net_pubkey = id(1);
        let me = id(2);
        let result = persist_join_config(
            "homelab",
            &MemberList::from(vec![member(2, false), member(4, true)]),
            &ApprovedList::new(),
            me,
            net_pubkey,
            &Some("umbrel".to_string()),
            false,
            false,
            false,
            None,
        );

        assert!(result.is_err());
        assert!(config::load_network("homelab").unwrap().is_none());

        unsafe {
            match prev {
                Some(v) => std::env::set_var("RAYFISH_CONFIG_DIR", v),
                None => std::env::remove_var("RAYFISH_CONFIG_DIR"),
            }
        }
    }
}
