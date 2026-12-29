//! After a link failure, a peer is dialed again with backoff until it answers
//! or no live shared network lists it.
//!
//! The daemon-wide connection supervisor (dead-peer prune + reconnect) and the
//! invite-gossip send helper. Under one mesh connection per identity, a dropped
//! connection tears the peer down across every shared network at once, so
//! teardown/reconnect is node-wide rather than per-network.

use super::super::*;

struct NetworkToNullify {
    name: String,
    state: SharedNetworkState,
    dht_notify: Option<Arc<Notify>>,
    independent: bool,
}

/// Drop `target`'s certificate from the roster: the whole entry when it joined
/// with the certificate, only the binding when it was a member before pairing.
/// Returns whether the roster changed.
fn revoke_certificate_from_roster(
    members: &mut MemberList,
    target: EndpointId,
    independent: bool,
) -> bool {
    if independent {
        members.get_mut(&target).is_some_and(|member| {
            let user = member.user_identity.take();
            let cert = member.device_cert.take();
            user.is_some() || cert.is_some()
        })
    } else {
        members.remove(&target).is_some()
    }
}

impl NetworkRegistry {
    /// Single daemon-wide loop consuming every [`MeshConnection`]'s disconnect
    /// report. For each dropped identity it removes the peer from the table, prunes
    /// it from every network we coordinate on a deliberate leave, and otherwise
    /// reconnects it across all its shared networks.
    pub(crate) async fn run_connection_supervisor(
        self: Arc<Self>,
        mut disconnect_rx: mpsc::Receiver<forward::DisconnectEvent>,
        token: CancellationToken,
    ) {
        loop {
            let ev = tokio::select! {
                _ = token.cancelled() => return,
                ev = disconnect_rx.recv() => match ev {
                    Some(ev) => ev,
                    None => return,
                },
            };
            Arc::clone(&self).handle_disconnect(ev).await;
        }
    }

    async fn handle_disconnect(self: Arc<Self>, ev: forward::DisconnectEvent) {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if self.transport.is_suspended() {
            // Android's idle suspension deliberately closes links. Keep the
            // roster/route state intact so the next TUN packet can wake and
            // lazy-dial without treating this as a real peer failure.
            return;
        }
        // Compare and remove under one peer-table lock. A separate current-ID
        // check and remove could delete a winner installed between the two.
        let Some(nets) = self.peers.remove_connection(&ev.ipv6, ev.conn_stable_id) else {
            tracing::debug!(peer = %ev.endpoint_id.fmt_short(), ip = %ev.ipv6, "ignoring stale disconnect; peer already reconnected");
            return;
        };

        // One connection carried every network, so the drop removes the peer
        // everywhere at once.
        tracing::info!(peer = %ev.endpoint_id.fmt_short(), ip = %ev.ipv6, reason = ?ev.reason, "peer connection dropped");

        if ev.reason.prunes_member() {
            // Deliberate `ray leave` (graceful close with the leave code): prune
            // the member from every network we coordinate. Nobody reconnects it.
            for net in &nets {
                self.prune_member_on_leave(net, &ev).await;
            }
            return;
        }

        if matches!(ev.reason, forward::CloseReason::Idle) {
            // The peer let an idle connection go (on-demand teardown). Never
            // reconnect on any node; the link comes back lazily on the next packet.
            return;
        }

        if matches!(ev.reason, forward::CloseReason::Kicked) {
            // A kick-coded close is transport teardown, not authority: we never
            // evict the peer or leave a network on the close code. Membership is the
            // signed roster's call, and the authoritative kick is the in-band,
            // network-scoped `KickedFromNetwork` message, which drives a
            // signed-record-confirmed leave. Here we only decide whether to
            // reconnect: on a network we coordinate the kick is bogus (a member
            // cannot evict the coordinator, e.g. a flapping link's mutual prune), so
            // reconnect to heal; on one where we are a plain member we may have been
            // kicked, so we don't reconnect (avoid churning the coordinator's pending
            // queue) and let the in-band message plus reconverge settle it.
            let reconnect_nets: Vec<SmolStr> = nets
                .iter()
                .filter(|net| {
                    self.networks
                        .get(net.as_str())
                        .is_some_and(|h| h.role.is_coordinator())
                })
                .cloned()
                .collect();
            // A non-idle drop reconnects to heal even on on-demand nodes: we
            // eager-connect the roster, and only an explicit idle close (handled
            // above) is allowed to leave a peer disconnected. The idle timer will
            // close the healed link again if it stays quiet.
            if !reconnect_nets.is_empty() {
                Arc::clone(&self).spawn_reconnect(ev.endpoint_id, reconnect_nets);
            }
            return;
        }

        // A registered successor was preserved by remove_connection above. If
        // Replaced removed the current route, the promised successor has not
        // arrived. Retry it like a transient failure; dial_peer_once reuses a
        // successor that registers during backoff instead of opening a duplicate.
        //
        // Lost route: stamp `last_seen` on each network we coordinate so the
        // ephemeral pruner ages the member from when it actually went offline
        // (not its admit time), then reconnect across every shared network,
        // skipping any we just pruned this peer from (one-shot via pruned_peers).
        // Reconnect runs on every node, on-demand included: a transient drop is a
        // real link failure, not an idle teardown (which is handled above and never
        // reconnects), so we heal it and let the idle timer close it again if quiet.
        let now = crate::membership::now_secs();
        for net in &nets {
            if let Some(h) = self.networks.get(net.as_str())
                && h.role.is_coordinator()
                && let Some(m) = h
                    .state
                    .write()
                    .unwrap()
                    .group
                    .members
                    .get_mut(&ev.endpoint_id)
            {
                m.last_seen = Some(now);
            }
        }

        self.spawn_reconnect(ev.endpoint_id, nets);
    }

    /// Confirm a coordinator's `ControlMsg::KickedFromNetwork` against `network`'s
    /// signed record and leave the network (runtime teardown + local config removal,
    /// so a re-invite is needed to return) only if the record no longer lists us.
    /// Never leaves on the message alone: the network-key-signed blob is the sole
    /// authority, so a stale or spurious kick cannot evict us. Reached from the
    /// member frame handler; a coordinator's handler ignores the message, so a node
    /// can never be made to leave a network it coordinates.
    pub(crate) async fn confirm_kick_and_leave(&self, network: &str) {
        let Some((net_pubkey, state)) = self
            .networks
            .get(network)
            .map(|h| (h.network_key, Arc::clone(&h.state)))
        else {
            return; // no longer active locally; nothing to settle
        };
        let my_id = self.transport.endpoint.id();
        // Resolve + fetch the current signed blob and leave only on a positive
        // confirmation that it no longer lists us; on any failure (can't
        // resolve/fetch) we stay, never leaving on uncertainty.
        let removed = match resolve_signed(&self.transport.pkarr, net_pubkey).await {
            // Only a record newer than the last one applied can confirm the
            // kick. A stale copy, say one from before we joined, does not list
            // us either, and with it any coordinator's kick message would be
            // enough to delete the network here.
            Some(record)
                if record_is_newer(
                    record.timestamp,
                    state.read().unwrap().last_record_timestamp,
                ) =>
            {
                fetch_verified_blob(self, network, record.hash, &record.seeds)
                    .await
                    .is_some_and(|data| {
                        !data.members.is_member(&my_id) && !data.approved.is_approved(&my_id)
                    })
            }
            Some(_) => {
                tracing::debug!(network = %network, "kick not confirmed: the signed record is no newer than the last applied");
                false
            }
            None => false,
        };
        if removed {
            tracing::info!(network = %network, "coordinator kicked us and the signed record confirms removal; leaving network");
            self.remove_kicked_network(network).await;
        }
    }

    /// Coordinator-authoritative prune of a member that left `network`: drop it
    /// from the roster + DNS, republish the signed blob, and broadcast a
    /// `MemberSync` trigger. A no-op on a network we don't coordinate.
    async fn prune_member_on_leave(self: &Arc<Self>, network: &str, ev: &forward::DisconnectEvent) {
        let (state, net_pubkey, dht_notify) = {
            let Some(h) = self.networks.get(network) else {
                return;
            };
            if !h.role.is_coordinator() {
                return;
            }
            (Arc::clone(&h.state), h.network_key, h.dht_notify.clone())
        };
        // Roster entries are keyed by device. Resolving to the user identity
        // would remove the primary when a paired device leaves.
        let member_id = ev.endpoint_id;
        let snapshot_commit = Arc::clone(&state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        state.write().unwrap().group.members.remove(&member_id);
        commit_current_snapshot(&state, &self.transport.blob_store, &dht_notify).await;
        drop(commit_guard);
        self.dns.remove_by_ip(network, ev.ipv6).await;
        broadcast_member_sync(self, net_pubkey, network, None).await;
        tracing::info!(peer = %member_id.fmt_short(), network, "pruned member after leave");
    }

    /// Handle a member's deliberate in-band departure from one shared network
    /// (`ControlMsg::LeaveNetwork`, `ray leave`). Drops it from this network's
    /// routing, closing the shared connection only if this was the last network the
    /// two peers had in common (so a multi-network link stays up on the rest). If we
    /// coordinate the network, also prune it from the roster + `.ray` DNS, republish
    /// the signed blob, and broadcast a `MemberSync` trigger; a plain member takes
    /// no roster action and learns of the departure from the coordinator's republish
    /// on its next reconverge. Mirrors [`prune_member_on_leave`], keyed by the
    /// connection's remote id instead of a `DisconnectEvent`.
    pub(crate) async fn handle_member_leave(self: &Arc<Self>, network: &str, peer_id: EndpointId) {
        // Capture the leaver's mesh IP before removal (needed for the DNS prune);
        // the by-id lookup is gone once this was its last shared network.
        let leaver_ip = self.peers.ipv6_for_id(&peer_id);
        if let Some(conn) = self
            .peers
            .remove_peer_from_network(&derive_ipv6(&peer_id), network)
        {
            conn.close(VarInt::from_u32(forward::LEAVE_CODE), b"leave");
        }

        let (state, net_pubkey, dht_notify) = {
            let Some(h) = self.networks.get(network) else {
                return;
            };
            if !h.role.is_coordinator() {
                return;
            }
            (Arc::clone(&h.state), h.network_key, h.dht_notify.clone())
        };
        let snapshot_commit = Arc::clone(&state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        // Nothing to prune means nothing to announce. The tail of this function
        // is a signature, a DHT publish, and a `MemberSync` to every roster
        // member (each of which answers with a reconverge: a pkarr resolve plus a
        // blob fetch). Running it for a peer that was never on the roster turned
        // one unauthenticated frame into mesh-wide work, since a control frame
        // reaches this handler on the strength of the network id alone and the
        // network id is public.
        if state
            .write()
            .unwrap()
            .group
            .members
            .remove(&peer_id)
            .is_none()
        {
            tracing::debug!(peer = %peer_id.fmt_short(), network, "leave from a peer the roster does not list; ignoring");
            return;
        }
        commit_current_snapshot(&state, &self.transport.blob_store, &dht_notify).await;
        drop(commit_guard);
        if let Some(ip) = leaver_ip {
            self.dns.remove_by_ip(network, ip).await;
        }
        broadcast_member_sync(self, net_pubkey, network, None).await;
        tracing::info!(peer = %peer_id.fmt_short(), network, "pruned member after in-band leave");
    }

    /// Nullify a paired secondary device (see [`Self::revoke_device_locked`])
    /// once the rosters confirm it is one: for `ray unpair <device>`, and for the
    /// legacy `ControlMsg::RequestUnpair` of a device too old to send
    /// `PairMsg::UnpairRequest`. Returns the device's display name, or an error
    /// string if `target` is not one of our paired devices, so a stranger's
    /// request is rejected. `notify` saves, with the revocation, that the device
    /// has yet to be told, naming its latest pairing (`pending_unpair_notices`).
    pub(crate) async fn nullify_device(
        self: &Arc<Self>,
        target: EndpointId,
        notify: bool,
    ) -> Result<String, String> {
        let own_user = self.transport.endpoint.id();
        let mut display = target.fmt_short().to_string();
        let mut is_paired = false;
        for entry in self.networks.iter() {
            let s = entry.value().state.read().unwrap();
            if let Some(m) = s.group.members.get(&target)
                && m.user_identity == Some(own_user)
            {
                is_paired = true;
                if let Some(h) = &m.hostname {
                    display = h.clone();
                }
            }
        }
        if !is_paired {
            return Err(format!(
                "'{}' is not one of your paired devices (see `ray pair list`)",
                target.fmt_short()
            ));
        }
        let _revoking = self.revocation_lock.lock().await;
        self.revoke_device_locked(target, |cfg| {
            if notify {
                super::unpairing::save_unpair_notice(cfg, target);
            }
        })
        .await?;
        Ok(display)
    }

    /// Revoke `target`'s device certificate. Its key is saved in
    /// `revoked_devices` first, the durable nullifier seed that survives a
    /// restart, in the same write as whatever `also` changes. Then, on every
    /// network we coordinate, the key joins the signed blob's nullifier set, the
    /// certificate-joined roster entries go, and the network is republished and
    /// its links to the device severed. Only a network-key holder writes
    /// nullifiers, so a network we don't coordinate is left alone.
    ///
    /// The caller has established that `target` is our paired device: from the
    /// rosters, or from the certificate in a `PairMsg::UnpairRequest`, which can
    /// arrive after the device has left them. Safe to repeat: a network that
    /// already nullifies the device is not republished. The caller holds
    /// [`Self::revocation_lock`], which keeps a re-authorization of the device
    /// from running in the middle.
    pub(crate) async fn revoke_device_locked(
        self: &Arc<Self>,
        target: EndpointId,
        also: impl FnOnce(&mut config::AppConfig),
    ) -> Result<(), String> {
        // Snapshot each coordinated network's handles (cloning the Arc state) so
        // the DashMap guards drop before any await.
        let mut nets = Vec::new();
        for entry in self.networks.iter() {
            if entry.state.read().unwrap().network_secret_key.is_none() {
                continue;
            }
            let name = entry.key().clone();
            let state = Arc::clone(&entry.value().state);
            let dht_notify = entry.value().dht_notify.clone();
            drop(entry);
            let independent = config::load_network(&name)
                .map_err(|error| format!("could not read network '{name}': {error}"))?
                .is_some_and(|net| net.independent_paired_devices.contains(&target));
            nets.push(NetworkToNullify {
                name,
                state,
                dht_notify,
                independent,
            });
        }

        // Persist the nullifier seed so it survives a restart and is unioned into
        // every coordinated network's blob at seal time.
        let hex = target.to_string();
        if let Err(e) = config::update_settings(|cfg| {
            if !cfg.revoked_devices.contains(&hex) {
                cfg.revoked_devices.push(hex);
            }
            also(cfg);
            Ok(())
        }) {
            return Err(format!("failed to persist nullifier: {e}"));
        }
        self.device_user_map.remove(&target);

        // Nullify on every network we coordinate (add to the signed blob's
        // nullifier set + drop it from the roster), republish, and sever links.
        for net in nets {
            let changed = {
                let mut state = net.state.write().unwrap();
                let nullified = state.group.nullifiers.insert(target);
                let revoked = revoke_certificate_from_roster(
                    &mut state.group.members,
                    target,
                    net.independent,
                );
                let unapproved = state.group.approved.remove(&target).is_some();
                nullified || revoked || unapproved
            };
            if !changed {
                continue;
            }
            if !net.independent {
                self.dns.remove_by_ip(&net.name, derive_ipv6(&target)).await;
            }
            update_snapshot_and_publish(&net.state, &self.transport.blob_store, &net.dht_notify)
                .await;
            let net_pubkey = net.state.read().unwrap().network_public_key;
            broadcast_member_sync(self, net_pubkey, &net.name, None).await;
            if net.independent {
                continue;
            }
            for (pid, ip, _conn) in self.peers.peers_for_network_with_conn(&net.name) {
                if pid == target
                    && let Some(last_conn) =
                        revoke_peer_network(&self.peers, &self.pruned_peers, &net.name, pid, ip)
                {
                    last_conn.close(VarInt::from_u32(forward::KICK_CODE), b"unpaired");
                }
            }
        }

        tracing::info!(device = %target.fmt_short(), "nullified device");
        Ok(())
    }

    /// Dial a peer once (no backoff) over the mesh ALPN, send `MeshHello` on every
    /// `target` network, register its route, and if the connection is newly stored
    /// drive its control demux + announce handles. `targets` is one [`DialTarget`]
    /// per shared network. Returns whether a live connection was established. Shared
    /// by the reconnect loop and the on-demand lazy dialer.
    pub(crate) async fn dial_peer_once(
        self: &Arc<Self>,
        peer_id: EndpointId,
        targets: &[DialTarget],
    ) -> bool {
        self.dial_peer_with_timeout(peer_id, targets, MESH_DIAL_TIMEOUT)
            .await
    }

    pub(crate) async fn dial_peer_with_timeout(
        self: &Arc<Self>,
        peer_id: EndpointId,
        targets: &[DialTarget],
        timeout: Duration,
    ) -> bool {
        if tokio::time::timeout(timeout, self.dial_peer_once_inner(peer_id, targets))
            .await
            .is_err()
        {
            tracing::debug!(peer = %peer_id.fmt_short(), ?timeout, "mesh dial timed out");
        }
        // A later hello can time out after an earlier route is already usable.
        // A concurrent accept can also win while our own dial fails.
        let ip = derive_ipv6(&peer_id);
        let connected = self
            .peers
            .conn_for_ip(&ip)
            .is_some_and(|conn| conn.close_reason().is_none());
        if connected {
            self.reachability.note_ok(peer_id);
        } else {
            self.reachability.note_fail(peer_id);
        }
        connected
            && targets
                .iter()
                .any(|t| self.peers.shares_network_v6(&ip, &t.network))
    }

    async fn dial_peer_once_inner(self: &Arc<Self>, peer_id: EndpointId, targets: &[DialTarget]) {
        // Derived rather than passed: every caller had it from the same identity,
        // and a parameter that can only ever hold one value is a parameter that
        // can be handed the wrong one.
        let peer_ip = derive_ipv6(&peer_id);
        let my_identity = self.transport.identity.local_identity();
        let device_cert = self.current_device_cert();
        // An accept or another network's dial may already have established the
        // peer, or be dialing it now. Reuse that connection and send the
        // remaining network hellos on it. The claim keeps a fresh connection
        // findable by other dialers until it is registered below.
        let (conn, _claim) = match self.connect_mesh_peer(peer_id).await {
            Ok(DialedPeer { conn, claim }) => (conn, claim),
            Err(e) => {
                // Flag an incompatible-version peer (ALPN gate) so `ray status`
                // shows it instead of plain offline; a different failure can't be
                // attributed to the version, so clear any prior flag. Success clears
                // it in `PeerTable::add`.
                let error = format!("{e:#}");
                if transport::is_alpn_mismatch(&error) {
                    self.peers.mark_incompatible(peer_id);
                } else {
                    self.peers.clear_incompatible(&peer_id);
                }
                // Another endpoint answered at an address we hold for this
                // peer. Forget it so the next dial can reach the peer by relay;
                // until iroh drops its own copy of the path (within a minute of
                // the last dial) the dials keep failing the same way. Logged at
                // warn because it is not the peer being offline, which is the
                // ordinary failure and stays at debug.
                if transport::is_wrong_peer(&error) {
                    self.forget_direct_hints(peer_id).await;
                    tracing::warn!(peer = %peer_id.fmt_short(), %error, "dial reached a different endpoint; forgot the peer's direct addresses");
                } else {
                    tracing::debug!(peer = %peer_id.fmt_short(), %error, "dial attempt failed");
                }
                return;
            }
        };
        // Establish each shared network over the one connection. Start a fresh
        // connection's driver as soon as its first route is registered: a later
        // hello may time out, but already-established networks must stay usable.
        for t in targets {
            let hello = ControlMsg::MeshHello {
                identity: my_identity,
                hostname: outgoing_hostname(&t.network),
                device_cert: device_cert.clone(),
            };
            if let Err(error) = send_mesh_hello(&conn, t.network_key, &t.network, &hello).await {
                tracing::warn!(peer = %peer_id.fmt_short(), network = %t.network, %error, "mesh hello failed");
                continue;
            }
            // A kicked peer still answers a hello, so the roster decides
            // whether it gets a route.
            if !self.roster_lists(&t.network, peer_id) {
                continue;
            }
            let conn_changed = self.register_peer_conn(&conn, peer_id, &t.network);
            if conn_changed
                && self
                    .peers
                    .conn_for_ip(&peer_ip)
                    .is_some_and(|selected| selected.stable_id() == conn.stable_id())
            {
                tracing::info!(peer = %peer_id.fmt_short(), ip = %peer_ip, "dialed peer");
                if let Some(router) = self.protocol_router() {
                    tokio::spawn(router.drive_mesh_connection(conn.clone(), true));
                }
            }
            announce_network_handles(&self.peers, &conn, peer_ip).await;
        }
        // Registration may have kept a different, globally preferred connection.
        // Success means a live selected connection exists, not that this dial won.
        let Some(selected) = self
            .peers
            .conn_for_ip(&peer_ip)
            .filter(|c| c.close_reason().is_none())
        else {
            return;
        };
        announce_network_handles(&self.peers, &selected, peer_ip).await;
    }

    /// Whether `network`'s live roster lists `peer`, itself or through its user
    /// identity, as a member or approved. A network with no handle counts as
    /// listed: cold restore schedules a dial before it inserts the handle.
    pub(crate) fn roster_lists(&self, network: &str, peer: EndpointId) -> bool {
        let Some(handle) = self.networks.get(network) else {
            return true;
        };
        let user = self.device_user_map.resolve(&peer);
        let state = handle.state.read().unwrap();
        [peer, user]
            .iter()
            .any(|id| state.group.members.is_member(id) || state.group.approved.is_approved(id))
    }

    /// Drop the networks whose roster no longer lists `peer`, so a removal made
    /// while a reconnect is pending ends it.
    pub(crate) fn retain_listed_networks(&self, peer: EndpointId, nets: &mut Vec<SmolStr>) {
        nets.retain(|net| {
            let listed = self.roster_lists(net, peer);
            if !listed {
                tracing::info!(peer = %peer.fmt_short(), network = %net, "peer removed from roster, not reconnecting");
            }
            listed
        });
    }

    /// Reconnect a dropped peer with one dial that re-establishes every network we
    /// still share with it. Backs off exponentially; on success re-registers the
    /// peer per network and drives the new connection's control demux. Also used
    /// by cold restore (coordinator offline at boot) to dial members from the
    /// verified blob before any live connection exists.
    pub(crate) fn spawn_reconnect(self: Arc<Self>, peer_id: EndpointId, nets: Vec<SmolStr>) {
        // Networks to re-handshake: those we haven't pruned this peer from
        // (kick/departure records a one-shot suppression here).
        // Consume the one-shot prune suppression exactly once, here, so a later
        // dial iteration can't re-include a net we deliberately dropped.
        let mut candidate_nets: Vec<SmolStr> = nets
            .into_iter()
            .filter(|net| {
                let pruned = self
                    .pruned_peers
                    .remove(&(net.to_string(), peer_id))
                    .is_some();
                if pruned {
                    tracing::info!(peer = %peer_id.fmt_short(), network = %net, "peer removed from roster, not reconnecting");
                }
                !pruned
            })
            .collect();
        if candidate_nets.is_empty() {
            return;
        }

        let this = Arc::clone(&self);
        let token = self.shutdown_token.clone();
        use tracing::Instrument as _;
        let span = tracing::info_span!("reconnect", peer = %peer_id.fmt_short());
        tokio::spawn(
            async move {
                let mut backoff = BACKOFF_INITIAL;
                // Bounds how long we keep waiting for a network handle that never
                // registers (e.g. the network was left mid-reconnect).
                let mut empty_tries = 0u32;
                loop {
                    if token.is_cancelled() {
                        return;
                    }
                    tokio::select! {
                        _ = token.cancelled() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);

                    this.retain_listed_networks(peer_id, &mut candidate_nets);
                    if candidate_nets.is_empty() {
                        return;
                    }

                    // Re-resolve the live network handles each iteration: on cold
                    // restore the `NetworkHandle` is inserted just after the dial
                    // was scheduled, so it may be absent on the first pass.
                    let targets: Vec<DialTarget> = candidate_nets
                        .iter()
                        .filter_map(|net| {
                            this.networks.get(net.as_str()).map(|h| DialTarget {
                                network: net.to_string(),
                                network_key: h.network_key,
                            })
                        })
                        .collect();
                    if targets.is_empty() {
                        empty_tries += 1;
                        if empty_tries > 6 {
                            return;
                        }
                        continue;
                    }

                    if this.dial_peer_once(peer_id, &targets).await {
                        return;
                    }
                    // Dial failed; back off and retry.
                }
            }
            .instrument(span),
        );
    }
}

/// How long one coordinator has to take a gossiped message.
const GOSSIP_TIMEOUT: Duration = Duration::from_secs(5);

/// Send `msg` to each coordinator peer (per [`gossip_targets`]) that has a live
/// connection on `network`. Best-effort: a target without a live connection is
/// skipped (it will reconverge invite state from a future share/redeem or, for
/// reusable keys, the signed blob). Never carries the raw secret, only its hash.
pub(crate) async fn gossip_to_coordinators(
    peers: &PeerTable,
    network: &str,
    net_pubkey: EndpointId,
    members: &MemberList,
    me: EndpointId,
    msg: &ControlMsg,
) {
    let targets = gossip_targets(members, me);
    if targets.is_empty() {
        return;
    }
    for (eid, _ip, conn) in peers.peers_for_network_with_conn(network) {
        if !targets.contains(&eid) {
            continue;
        }
        // Bounded: a command such as `ray invite revoke` waits for this.
        let _ = tokio::time::timeout(GOSSIP_TIMEOUT, async {
            let (mut send, _) = conn.open_bi().await?;
            control::send_msg(&mut send, Some(net_pubkey), msg).await
        })
        .await;
    }
}

/// Whether `peer` is a coordinator in our verified roster. Invite-gossip arms
/// (`InviteShare`/`InviteUsed`) act only on messages from a coordinator peer, so
/// a non-coordinator member can't inject or burn invite state.
pub(crate) fn sender_is_coordinator(state: &SharedNetworkState, peer: EndpointId) -> bool {
    state
        .read()
        .unwrap()
        .group
        .members
        .get(&peer)
        .is_some_and(|m| m.is_coordinator)
}

/// Pure prune decision for one member under the ephemeral policy. Never prunes
/// a coordinator, self, a currently-connected peer, or one with no `last_seen`.
/// Otherwise prunes once the offline window exceeds the TTL. `saturating_sub`
/// guards a clock that moved backwards.
pub(crate) fn should_prune(
    m: &Member,
    connected: bool,
    is_self: bool,
    ttl_secs: u64,
    now: u64,
) -> bool {
    if m.is_coordinator || is_self || connected {
        return false;
    }
    m.last_seen
        .is_some_and(|t| now.saturating_sub(t) > ttl_secs)
}
/// Interval between stale-member sweeps. Well under the 1-hour TTL floor so a
/// member that crosses the threshold is evicted within one interval.
const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Remove one identity from the roster + approved list and drop its DNS
/// entries. Does NOT publish or broadcast; the caller batches that via
/// [`finalize_removal`] so several removals collapse into one publish. Shared by
/// the manual kick handler and the ephemeral pruner.
pub(crate) async fn remove_member_roster_only(
    registry: &Arc<NetworkRegistry>,
    network: &str,
    state: &SharedNetworkState,
    member_id: EndpointId,
) {
    {
        let mut s = state.write().unwrap();
        s.group.members.remove(&member_id);
        s.group.approved.remove(&member_id);
    }
    registry
        .dns
        .remove_by_ip(network, derive_ipv6(&member_id))
        .await;
}

/// Republish the signed blob, broadcast a payload-free `MemberSync`, and send each
/// removed member a network-scoped `ControlMsg::KickedFromNetwork` so it confirms
/// against the signed record and leaves this network. Call once after one or more
/// [`remove_member_roster_only`] edits. Other members drop removed peers when they
/// reconverge from the freshly published record (`prune_departed_peers`).
pub(crate) async fn finalize_removal(
    registry: &Arc<NetworkRegistry>,
    network: &str,
    state: &SharedNetworkState,
    dht_notify: &Option<Arc<tokio::sync::Notify>>,
    removed_members: &[EndpointId],
) {
    let net_pubkey = state.read().unwrap().network_public_key;
    let mut removed_connections = Vec::new();

    // Revoke local authorization before any publication or broadcast I/O. The
    // roster has already been edited, so new hellos are rejected; removing the
    // route here also stops data on an existing connection immediately.
    for (pid, ip, conn) in registry.peers.peers_for_network_with_conn(network) {
        let resolved = registry.device_user_map.resolve(&pid);
        if removed_members
            .iter()
            .any(|removed| *removed == pid || *removed == resolved)
        {
            let close_after_notice =
                revoke_peer_network(&registry.peers, &registry.pruned_peers, network, pid, ip)
                    .is_some();
            removed_connections.push((conn, close_after_notice));
        }
    }

    // An offline member has no connection to revoke, but the data path could
    // still dial it from its roster route.
    for member in removed_members {
        registry.route_map.remove(network, &derive_ipv6(member));
    }

    update_snapshot_and_publish(state, &registry.transport.blob_store, dht_notify).await;
    broadcast_member_sync(registry, net_pubkey, network, None).await;
    for (conn, close_after_notice) in removed_connections {
        // Authoritative, network-scoped kick: tell the removed member in-band so
        // it can confirm against the signed record and leave just this network (a
        // connection close code cannot name a network). Best-effort; a missed
        // message falls back to reconvergence.
        if let Ok((mut send, _recv)) = conn.open_bi().await {
            let _ = control::send_msg(&mut send, Some(net_pubkey), &ControlMsg::KickedFromNetwork)
                .await;
            let _ = send.finish();
        }
        // A connection shared by another network stays up for that network.
        // Otherwise close the transport; the signed roster remains the removed
        // member's reliable fallback if the best-effort notice loses this race.
        if close_after_notice {
            conn.close(
                VarInt::from_u32(forward::KICK_CODE),
                b"removed from network",
            );
        }
    }
}

/// Coordinator-only: periodically evict members that have been offline longer
/// than the network's `ephemeral_ttl_secs` (off by default). Ticks every
/// [`PRUNE_INTERVAL`] plus once shortly after spawn, reading the TTL fresh from
/// config each tick so `ray ephemeral` takes effect without a restart. Reuses
/// the exact kick teardown, batched into one publish per sweep.
pub(crate) fn spawn_stale_member_pruner(
    registry: Arc<NetworkRegistry>,
    network: String,
    state: SharedNetworkState,
    dht_notify: Option<Arc<tokio::sync::Notify>>,
    token: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let delay = if first {
                std::time::Duration::from_secs(60)
            } else {
                PRUNE_INTERVAL
            };
            first = false;
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            let ttl = match config::load_network(&network) {
                Ok(Some(c)) => c.ephemeral_ttl_secs,
                _ => None,
            };
            let Some(ttl) = ttl else { continue };
            let now = crate::membership::now_secs();
            let me = registry.transport.identity.local_identity();
            let connected: std::collections::HashSet<EndpointId> = registry
                .peers
                .peers_for_network_with_conn(&network)
                .into_iter()
                .map(|(eid, _, _)| eid)
                .collect();
            // Identities alone: the address they are pruned at derives from each
            // one, so carrying it alongside would be two names for the same fact.
            let removed_members: Vec<EndpointId> = {
                let s = state.read().unwrap();
                s.group
                    .members
                    .iter()
                    .filter(|m| {
                        should_prune(
                            m,
                            connected.contains(&m.identity),
                            m.identity == me,
                            ttl,
                            now,
                        )
                    })
                    .map(|m| m.identity)
                    .collect()
            };
            if removed_members.is_empty() {
                continue;
            }
            for id in &removed_members {
                remove_member_roster_only(&registry, &network, &state, *id).await;
                tracing::info!(peer = %id.fmt_short(), network = %network, ttl_secs = ttl, "auto-kicked stale member (ephemeral TTL)");
            }
            finalize_removal(&registry, &network, &state, &dht_notify, &removed_members).await;
        }
    })
}

#[cfg(test)]
mod tests {
    mod prune {
        use super::super::*;

        fn mk(seed: u8, is_coordinator: bool, last_seen: Option<u64>) -> Member {
            let mut key_bytes = [0u8; 32];
            key_bytes[0] = seed;
            let id = SecretKey::from(key_bytes).public();
            Member {
                is_coordinator,
                last_seen,
                ..Member::for_test(id)
            }
        }

        const TTL: u64 = 3600;
        const NOW: u64 = 1_000_000;

        #[test]
        fn never_prunes_coordinator_self_or_connected() {
            // coordinator, even if long offline
            assert!(!should_prune(&mk(1, true, Some(0)), false, false, TTL, NOW));
            // self
            assert!(!should_prune(&mk(2, false, Some(0)), false, true, TTL, NOW));
            // currently connected
            assert!(!should_prune(&mk(3, false, Some(0)), true, false, TTL, NOW));
        }

        #[test]
        fn never_prunes_when_last_seen_none() {
            assert!(!should_prune(&mk(4, false, None), false, false, TTL, NOW));
        }

        #[test]
        fn prunes_only_past_the_ttl_strictly() {
            // exactly at TTL boundary -> not yet (strict `>`)
            assert!(!should_prune(
                &mk(5, false, Some(NOW - TTL)),
                false,
                false,
                TTL,
                NOW
            ));
            // one second past the TTL -> prune
            assert!(should_prune(
                &mk(6, false, Some(NOW - TTL - 1)),
                false,
                false,
                TTL,
                NOW
            ));
        }

        #[test]
        fn backwards_clock_does_not_prune() {
            // last_seen in the "future" (clock went backwards) -> saturating_sub = 0
            assert!(!should_prune(
                &mk(7, false, Some(NOW + 100)),
                false,
                false,
                TTL,
                NOW
            ));
        }
    }

    mod sender_authority {
        use super::super::*;
        use crate::membership::test_id as eid;

        fn member(id: EndpointId, is_coordinator: bool) -> Member {
            Member {
                is_coordinator,
                ..Member::for_test(id)
            }
        }

        fn state_with(members: Vec<Member>) -> SharedNetworkState {
            let mut list = MemberList::new();
            for m in members {
                list.add(m);
            }
            Arc::new(RwLock::new(NetworkState::new(
                GroupBlob {
                    members: list,
                    name: Some("test-net".to_string()),
                    ..Default::default()
                },
                eid(200),
                "test-net",
            )))
        }

        #[test]
        fn revocation_keeps_an_independent_member_without_its_certificate() {
            let primary = SecretKey::generate();
            let device = eid(7);
            let mut member = member(device, false);
            member.user_identity = Some(primary.public());
            member.device_cert = Some(control::DeviceCert::create(&primary, &device, 0));
            let mut members = MemberList::new();
            members.add(member.clone());

            revoke_certificate_from_roster(&mut members, device, true);
            let kept = members.get(&device).unwrap();
            assert_eq!(kept.identity, device);
            assert_eq!(kept.user_identity, None);
            assert_eq!(kept.device_cert, None);

            let mut paired_only = MemberList::new();
            paired_only.add(member);
            revoke_certificate_from_roster(&mut paired_only, device, false);
            assert!(paired_only.get(&device).is_none());
        }

        #[test]
        fn coordinator_member_is_recognized() {
            let coord = eid(1);
            let state = state_with(vec![member(coord, true), member(eid(2), false)]);
            assert!(sender_is_coordinator(&state, coord));
        }

        /// The authority gate: a plain member is not a coordinator, so its
        /// coordinator-only control messages must not be honored.
        #[test]
        fn plain_member_is_not_a_coordinator() {
            let plain = eid(2);
            let state = state_with(vec![member(eid(1), true), member(plain, false)]);
            assert!(!sender_is_coordinator(&state, plain));
        }

        /// A peer absent from the roster has no authority at all, even on a
        /// network whose roster does contain coordinators.
        #[test]
        fn non_member_is_not_a_coordinator() {
            let state = state_with(vec![member(eid(1), true)]);
            assert!(!sender_is_coordinator(&state, eid(9)));
        }

        #[test]
        fn empty_roster_grants_no_authority() {
            let state = state_with(Vec::new());
            assert!(!sender_is_coordinator(&state, eid(1)));
        }

        /// Several co-coordinators (`ray admin add`) each hold authority
        /// independently.
        #[test]
        fn every_co_coordinator_holds_authority() {
            let (a, b, plain) = (eid(1), eid(2), eid(3));
            let state = state_with(vec![member(a, true), member(b, true), member(plain, false)]);
            assert!(sender_is_coordinator(&state, a));
            assert!(sender_is_coordinator(&state, b));
            assert!(!sender_is_coordinator(&state, plain));
        }
    }

    mod member_removal {
        //! Removal of roster entries: leave, disconnect and kick.

        use super::super::*;
        use crate::config::TestConfigDir;
        use crate::daemon::testing::{
            hold_network, loopback_endpoint_on, registry_on, test_registry,
        };
        use crate::membership::test_id as id;
        use std::time::Duration;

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

            let mut nets: Vec<SmolStr> =
                ["seated", "approved", "by-user", "removed", "not-live-yet"]
                    .map(SmolStr::new)
                    .to_vec();
            registry.retain_listed_networks(peer, &mut nets);

            assert_eq!(nets, ["seated", "approved", "by-user", "not-live-yet"]);
        }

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
            registry.sync_routes("home", &state.read().unwrap().roster());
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
                let (_send, mut recv) =
                    tokio::time::timeout(Duration::from_secs(10), conn.accept_bi())
                        .await
                        .unwrap()
                        .unwrap();
                let control::FrameRead::Frame(frame) =
                    control::recv_frame(&mut recv).await.unwrap()
                else {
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

            let IpcMessage::Ok { message } = registry.invite_revoke("home", &invite.id).await
            else {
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
    }

    mod redial {
        use super::super::*;
        use crate::daemon::testing::{loopback_endpoint_on, registry_on, sample_registry};

        #[tokio::test]
        async fn reconnect_reuses_the_selected_connection_and_reports_success() {
            let alpn = transport::mesh_alpn();
            let local = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let remote = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let (conn, remote_conn) = tokio::join!(local.connect(remote.addr(), &alpn), async {
                remote.accept().await.unwrap().await.unwrap()
            },);
            let conn = conn.unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let store = FsStore::load(tmp.path()).await.unwrap();
            let registry =
                sample_registry(local.clone(), IrohIdentityProvider::new(local.id()), store);
            let peer_ip = derive_ipv6(&remote.id());
            registry
                .peers
                .add(peer_ip, conn.clone(), remote.id(), "net-a");
            let targets = ["net-a", "net-b"].map(|network| DialTarget {
                network: network.to_string(),
                network_key: SecretKey::generate().public(),
            });
            // Previously an unchanged connection was reported as failure, so a
            // reconnect loop kept dialing forever. It must also reuse this session
            // when announcing another network instead of opening another connection.
            for _ in 0..2 {
                let (connected, ()) = tokio::join!(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        registry.dial_peer_once(remote.id(), &targets)
                    ),
                    async {
                        for target in &targets {
                            loop {
                                let (send, mut recv) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    remote_conn.accept_bi(),
                                )
                                .await
                                .unwrap()
                                .unwrap();
                                let control::FrameRead::Frame(frame) =
                                    control::recv_frame(&mut recv).await.unwrap()
                                else {
                                    panic!("expected a known control frame");
                                };
                                match frame.msg {
                                    ControlMsg::NetworkHandles { .. } => continue,
                                    ControlMsg::MeshHello { .. } => {
                                        assert_eq!(frame.net, Some(target.network_key));
                                        // A known member finishes its optional reply
                                        // without a body, as the real demux does.
                                        drop(send);
                                        break;
                                    }
                                    other => panic!("expected MeshHello, got {other:?}"),
                                }
                            }
                        }
                    },
                );
                assert!(connected.expect("reuse completes without another dial"));
                assert!(registry.peers.conn_is_current(&peer_ip, conn.stable_id()));
            }
        }

        #[tokio::test]
        async fn refused_hello_delays_traffic_retries_until_recovery() {
            let lookup = iroh::address_lookup::memory::MemoryLookup::new();
            let local = loopback_endpoint_on(lookup.clone(), vec![transport::mesh_alpn()]).await;
            let remote =
                loopback_endpoint_on(Default::default(), vec![transport::mesh_alpn()]).await;
            lookup.add_endpoint_info(remote.addr());
            let tmp = tempfile::tempdir().unwrap();
            let registry = registry_on(&local, tmp.path()).await;
            let target = DialTarget {
                network: "test".into(),
                network_key: SecretKey::generate().public(),
            };
            let id = remote.id();
            let (connected, _conn) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(
                    registry.dial_peer_once(id, std::slice::from_ref(&target)),
                    async {
                        let conn = remote.accept().await.unwrap().await.unwrap();
                        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                        control::recv_frame(&mut recv).await.unwrap();
                        control::send_msg(
                            &mut send,
                            Some(target.network_key),
                            &ControlMsg::JoinPending,
                        )
                        .await
                        .unwrap();
                        conn
                    }
                )
            })
            .await
            .unwrap();
            assert!(!connected);
            let history = &registry.reachability;
            let window = Duration::from_secs(1);
            assert!(history.retry_delay(&id, window).is_some());
            assert!(history.retry_delay(&id, Duration::ZERO).is_none());
            assert!(history.retry_delay(&local.id(), window).is_none());
            history.note_ok(id);
            assert!(history.retry_delay(&id, window).is_none());
        }

        #[tokio::test]
        async fn cancelling_a_second_hello_keeps_the_first_network_connection_driven() {
            let alpn = transport::mesh_alpn();
            let lookup = iroh::address_lookup::memory::MemoryLookup::new();
            let local = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(iroh::RelayMode::Disabled)
                .address_lookup(lookup.clone())
                .bind()
                .await
                .unwrap();
            let remote = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(remote.addr());
            let tmp = tempfile::tempdir().unwrap();
            let store = FsStore::load(tmp.path()).await.unwrap();
            let registry = sample_registry(
                local.clone(),
                IrohIdentityProvider::new(local.id()),
                store.clone(),
            );
            let router = Arc::new(ProtocolRouter::new(
                BlobsProtocol::new(&store, None),
                Arc::new(FileService::new(
                    SecretKey::generate(),
                    Arc::clone(&registry.transport),
                    Arc::clone(&registry),
                    registry.device_user_map.clone(),
                    Arc::new(transfers::TransferRegistry::new()),
                )),
                Arc::new(ConnectService::new(Arc::clone(&registry))),
                Arc::new(ManagementService::new(
                    Arc::clone(&registry.transport),
                    Arc::clone(&registry),
                    SecretKey::generate(),
                )),
                Arc::clone(&registry.conn),
            ));
            router.set_mesh_dispatch(MeshDispatch {
                registry: Arc::downgrade(&registry),
                token: registry.shutdown_token.clone(),
                on_peer_connected: Arc::new(|_| {}),
            });
            registry.set_protocol_router(&router);
            let targets = ["net-a", "net-b"].map(|network| DialTarget {
                network: network.to_string(),
                network_key: SecretKey::generate().public(),
            });
            let remote_id = remote.id();
            let dial = {
                let registry = Arc::clone(&registry);
                let targets = targets.clone();
                tokio::spawn(async move { registry.dial_peer_once(remote_id, &targets).await })
            };
            let (second_hello_tx, second_hello_rx) = tokio::sync::oneshot::channel();
            let accepting = {
                let remote = remote.clone();
                tokio::spawn(async move {
                    let conn = remote.accept().await.unwrap().await.unwrap();
                    for (index, target) in targets.iter().enumerate() {
                        loop {
                            let (send, mut recv) = conn.accept_bi().await.unwrap();
                            let control::FrameRead::Frame(frame) =
                                control::recv_frame(&mut recv).await.unwrap()
                            else {
                                panic!("expected a known control frame");
                            };
                            match frame.msg {
                                ControlMsg::NetworkHandles { .. } => continue,
                                ControlMsg::MeshHello { .. } => {
                                    assert_eq!(frame.net, Some(target.network_key));
                                    if index == 0 {
                                        drop(send);
                                        break;
                                    }
                                    // Keep the second reply unfinished while the
                                    // caller cancels the dial, without sleeping for
                                    // its production deadline.
                                    second_hello_tx.send((conn, send)).unwrap();
                                    return;
                                }
                                other => panic!("expected MeshHello, got {other:?}"),
                            }
                        }
                    }
                })
            };
            let (remote_conn, second_reply) =
                tokio::time::timeout(Duration::from_secs(5), second_hello_rx)
                    .await
                    .expect("the first hello completes and the second starts")
                    .unwrap();
            tokio::time::pause();
            tokio::time::advance(MESH_DIAL_TIMEOUT).await;
            assert!(dial.await.unwrap());
            tokio::time::resume();
            assert!(
                !registry
                    .reachability
                    .is_offline(&remote_id, Duration::from_secs(60))
            );
            accepting.await.unwrap();
            let peer_ip = derive_ipv6(&remote_id);
            assert!(registry.peers.shares_network_v6(&peer_ip, "net-a"));
            assert!(!registry.peers.shares_network_v6(&peer_ip, "net-b"));
            open_and_send(&remote_conn, None, &ControlMsg::Ping { nonce: 7 })
                .await
                .unwrap();
            let nonce = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let (_, mut recv) = remote_conn.accept_bi().await.unwrap();
                    match control::recv_msg(&mut recv).await.unwrap() {
                        ControlMsg::NetworkHandles { .. } => continue,
                        ControlMsg::Pong { nonce } => break nonce,
                        other => panic!("expected Pong from the connection driver, got {other:?}"),
                    }
                }
            })
            .await
            .expect("cancelling the second hello must preserve the first network's driver");
            assert_eq!(nonce, 7);
            drop(second_reply);
            registry.shutdown_token.cancel();
            local.close().await;
            remote.close().await;
            store.shutdown().await.unwrap();
        }
    }

    mod disconnect_recovery {
        use super::super::*;
        use crate::daemon::testing::{make_network_state, sample_registry, seated};
        use iroh::RelayMode;
        use iroh::address_lookup::memory::MemoryLookup;
        use iroh::endpoint::presets;
        use tokio::time::timeout;

        #[derive(Clone, Copy)]
        enum Successor {
            Missing,
            BeforeDisconnect,
            DuringBackoff,
        }

        async fn check_recovery(
            reason: forward::CloseReason,
            successor: Successor,
            expect_dial: bool,
        ) {
            let alpn = transport::mesh_alpn();
            let lookup = MemoryLookup::new();
            let local = Endpoint::builder(presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(RelayMode::Disabled)
                .address_lookup(lookup.clone())
                .bind()
                .await
                .unwrap();
            let remote = Endpoint::builder(presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(remote.addr());
            let (conn, remote_conn) = timeout(Duration::from_secs(5), async {
                tokio::join!(local.connect(remote.addr(), &alpn), async {
                    remote.accept().await.unwrap().await.unwrap()
                })
            })
            .await
            .expect("initial loopback connection completes");
            let conn = conn.unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let store = FsStore::load(tmp.path()).await.unwrap();
            let registry = sample_registry(
                local.clone(),
                IrohIdentityProvider::new(local.id()),
                store.clone(),
            );
            let peer_ip = derive_ipv6(&remote.id());
            registry
                .peers
                .add(peer_ip, conn.clone(), remote.id(), "test-net");
            let state = make_network_state();
            state
                .write()
                .unwrap()
                .group
                .members
                .add(seated(remote.id()));
            registry.networks.insert(
                "test-net".to_string(),
                NetworkHandle {
                    name: "test-net".to_string(),
                    network_key: state.read().unwrap().network_public_key,
                    role: NetworkRole::Member,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            let code = match reason {
                forward::CloseReason::Replaced => forward::REPLACED_CONNECTION_CODE,
                forward::CloseReason::Idle => forward::IDLE_CODE,
                _ => 0,
            };
            remote_conn.close(VarInt::from_u32(code), b"disconnect recovery test");
            timeout(Duration::from_secs(2), conn.closed())
                .await
                .unwrap();

            // Keep both ends of the successor alive through the retry window.
            let register_successor = async {
                let (new_conn, peer_conn) = timeout(Duration::from_secs(5), async {
                    tokio::join!(local.connect(remote.addr(), &alpn), async {
                        remote.accept().await.unwrap().await.unwrap()
                    })
                })
                .await
                .expect("successor connects");
                let new_conn = new_conn.unwrap();
                registry
                    .peers
                    .add(peer_ip, new_conn.clone(), remote.id(), "test-net");
                (new_conn, peer_conn)
            };
            tokio::pin!(register_successor);
            let mut replacement = if matches!(successor, Successor::BeforeDisconnect) {
                Some(register_successor.as_mut().await)
            } else {
                None
            };
            let (tx, rx) = mpsc::channel(1);
            let token = registry.shutdown_token.clone();
            let supervisor =
                tokio::spawn(Arc::clone(&registry).run_connection_supervisor(rx, token));
            tx.send(forward::DisconnectEvent {
                endpoint_id: remote.id(),
                ipv6: peer_ip,
                reason,
                conn_stable_id: Some(conn.stable_id()),
            })
            .await
            .unwrap();
            drop(tx);
            timeout(Duration::from_secs(2), supervisor)
                .await
                .unwrap()
                .unwrap();

            if replacement.is_none() {
                assert!(
                    registry.peers.conn_for_ip(&peer_ip).is_none(),
                    "closed route is removed"
                );
            }
            if matches!(successor, Successor::DuringBackoff) {
                replacement = Some(register_successor.as_mut().await);
            }
            // With no packet traffic, only the supervisor can start this dial.
            // Observe the incoming attempt without accepting it: the test does
            // not need a second protocol router or a real TUN interface.
            let incoming = timeout(Duration::from_secs(3), remote.accept()).await;
            let attempted = matches!(&incoming, Ok(Some(_)));
            if let Ok(Some(incoming)) = incoming {
                incoming.refuse();
            }
            if let Some((new_conn, _)) = &replacement {
                assert!(
                    registry
                        .peers
                        .conn_is_current(&peer_ip, new_conn.stable_id())
                );
                assert!(new_conn.close_reason().is_none(), "successor stays live");
            }
            registry.shutdown_token.cancel();
            local.close().await;
            remote.close().await;
            store.shutdown().await.unwrap();
            assert_eq!(attempted, expect_dial, "recovery after {reason:?}");
        }

        #[tokio::test]
        async fn replaced_without_a_successor_retries() {
            check_recovery(forward::CloseReason::Replaced, Successor::Missing, true).await;
        }

        #[tokio::test]
        async fn transient_disconnect_still_retries() {
            check_recovery(forward::CloseReason::Transient, Successor::Missing, true).await;
        }

        #[tokio::test]
        async fn stale_disconnect_preserves_ready_successor() {
            check_recovery(
                forward::CloseReason::Replaced,
                Successor::BeforeDisconnect,
                false,
            )
            .await;
        }

        #[tokio::test]
        async fn retry_reuses_successor_that_arrives_during_backoff() {
            check_recovery(
                forward::CloseReason::Replaced,
                Successor::DuringBackoff,
                false,
            )
            .await;
        }

        #[tokio::test]
        async fn deliberate_idle_disconnect_does_not_retry() {
            check_recovery(forward::CloseReason::Idle, Successor::Missing, false).await;
        }
    }
}
