//! An incoming `ray connect` request creates a network only after the user
//! approves it, and an outgoing one is retried until it is answered or
//! cancelled.
//!
//! Holds the three connect maps (pending/approved/outgoing) and the
//! `CONNECT_ALPN` and `INVITE_ALPN` accept arm. The `ProtocolRouter` accept loop holds an
//! `Arc<ConnectService>` and delegates to it; `Daemon` holds the same handle
//! for the IPC-side connect commands (`connect`/`connections approve`/…), which
//! mint and join networks over the core registry.

use dashmap::mapref::entry::Entry;
use tokio_util::sync::CancellationToken;

use super::*;

/// Cap on the queue of unapproved incoming `ray connect` requests.
///
/// The dial that fills it is unauthenticated (a stranger needs only our
/// identity) and every entry is keyed by an endpoint id the requester generates, so
/// without a bound the map is memory anyone can allocate on this daemon. Same
/// policy and same size as [`MAX_PENDING_JOINS`](super::mesh::accept_handler::MAX_PENDING_JOINS):
/// at the cap the oldest unanswered request makes way, on the grounds that a
/// request nobody approved in that long is the one least likely to be waited on.
pub(crate) const MAX_PENDING_CONNECTS: usize = 256;

/// How long a dialer past the gate has to send its one message. A stream held
/// open and idle otherwise ties up a handler task indefinitely.
pub(super) const CONNECT_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A pending incoming `ray connect` request, awaiting `ray connect approve`.
/// Keyed by the requester's authenticated transport endpoint id.
#[derive(Clone)]
pub(crate) struct PendingConnect {
    pub(crate) from_endpoint: EndpointId,
    pub(crate) hostname: Option<String>,
    pub(crate) requested_at: Instant,
    /// Not known when it arrived: counts toward the stranger quota.
    pub(crate) stranger: bool,
}

/// Wait, bounded, for the dialer to close after a final reply: dropping the
/// connection sooner can reset the stream before the reply is read.
async fn linger(conn: &Connection) {
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
}

/// Send a final `reply`, then [`linger`] if it went out.
async fn reply_and_linger(
    conn: &Connection,
    send: &mut iroh::endpoint::SendStream,
    reply: &control::ConnectMsg,
) {
    if control::send_framed(send, reply).await.is_ok() {
        linger(conn).await;
    }
}

/// Make room for a connect request from `incoming`: once the requests that
/// `counts` selects reach `cap`, drop the oldest of them and return its id. A
/// no-op (returns `None`) when `incoming` is already queued (a re-dial must not
/// cost anyone their slot) or there is spare capacity. Mirrors
/// `mesh::accept_handler::evict_oldest_pending`, over a `DashMap`.
///
/// The oldest id is bound before the removal so no map reference is alive across
/// it: `DashMap` is sharded and holding one while mutating can deadlock.
pub(crate) fn evict_oldest_connect(
    pending: &DashMap<EndpointId, PendingConnect>,
    incoming: EndpointId,
    cap: usize,
    counts: impl Fn(&PendingConnect) -> bool,
) -> Option<EndpointId> {
    if pending.contains_key(&incoming) || pending.iter().filter(|e| counts(e.value())).count() < cap
    {
        return None;
    }
    let oldest = pending
        .iter()
        .filter(|e| counts(e.value()))
        .min_by_key(|e| e.value().requested_at)
        .map(|e| *e.key())?;
    pending.remove(&oldest);
    tracing::warn!(
        evicted = %oldest.fmt_short(),
        "pending connect-request queue full; evicted oldest request"
    );
    Some(oldest)
}

/// How long an unanswered `ray connect` is retried on the fast backoff
/// (`BACKOFF_INITIAL` doubling to `BACKOFF_MAX`) before it settles to
/// [`CONNECT_RETRY_SLOW`].
const CONNECT_RETRY_FAST_PHASE: Duration = Duration::from_secs(60 * 60);

/// The interval between attempts after the fast phase. A request is never
/// dropped on a timer: it is retried until the peer approves or denies it, or
/// `ray connect cancel` drops it. The peer may be offline for days.
const CONNECT_RETRY_SLOW: Duration = Duration::from_secs(30 * 60);

/// The wait before the next connect attempt, `elapsed` after the loop started.
fn connect_retry_delay(elapsed: Duration, backoff: Duration) -> Duration {
    if elapsed < CONNECT_RETRY_FAST_PHASE {
        backoff
    } else {
        CONNECT_RETRY_SLOW
    }
}

/// A running connect retry loop: how to stop it, and what its last attempt
/// ran into, for `ray connect list`.
struct ConnectRetry {
    /// Tells this loop apart from a later one for the same peer, so a loop
    /// that ends after a cancel and a new `ray connect` does not unregister
    /// its successor.
    id: u64,
    cancel: CancellationToken,
    last_error: Option<String>,
}

/// Marks a peer's connect retry loop as running until the loop ends, however
/// it ends.
struct RetryRunning {
    retries: Arc<DashMap<EndpointId, ConnectRetry>>,
    peer: EndpointId,
    id: u64,
}

impl Drop for RetryRunning {
    fn drop(&mut self) {
        self.retries
            .remove_if(&self.peer, |_, retry| retry.id == self.id);
    }
}

struct ConnectDecision {
    reply: control::ConnectMsg,
    rejection: Option<Instant>,
}

pub(crate) struct ConnectService {
    /// `ray connect` requests received on `CONNECT_ALPN`, awaiting approval.
    /// Keyed by the requester's transport endpoint id.
    pub(crate) pending_connects: DashMap<EndpointId, PendingConnect>,
    /// Approved connect requests: requester endpoint id → (room id, coordinator).
    /// The `CONNECT_ALPN` handler replies `Approved` from here when the requester
    /// re-dials after `ray connect approve`.
    pub(crate) approved_connects: DashMap<EndpointId, (EndpointId, EndpointId)>,
    /// Peer endpoints we have sent an outgoing `ray connect` request to. Used by
    /// the concurrency tie-break: if both peers requested *and* approved each
    /// other, only the higher endpoint id mints, avoiding a duplicate network.
    pub(crate) outgoing_connects: DashSet<EndpointId>,
    /// Peers with a connect retry loop running, so asking again while one
    /// waits for approval does not start a second loop for the same peer.
    connect_retries: Arc<DashMap<EndpointId, ConnectRetry>>,
    next_retry_id: AtomicU64,
    /// Rejected requests remain terminal when a cooperative requester polls.
    rejected_connects: DashMap<EndpointId, Instant>,
    connect_decision_lock: Mutex<()>,
    pub(crate) connection_errors: DashMap<EndpointId, String>,
    /// Foundation handles (endpoint, LAN sightings) for the connect handshake.
    pub(super) transport: Arc<Transport>,
    /// The network-owning service, for minting/joining the 2-peer direct network
    /// once a connect request is approved.
    pub(super) registry: Arc<NetworkRegistry>,
    /// One load-modify-save of the invitation inbox at a time.
    pub(super) inbox_lock: AsyncMutex<()>,
    /// Spans a whole invitation accept or decline.
    pub(super) answer_lock: AsyncMutex<()>,
    /// One invite delivery per recipient at a time.
    pub(super) delivery_locks: DashMap<EndpointId, Arc<AsyncMutex<()>>>,
}

impl ConnectService {
    pub(crate) fn new(registry: Arc<NetworkRegistry>) -> Self {
        let transport = Arc::clone(&registry.transport);
        Self {
            pending_connects: DashMap::new(),
            approved_connects: DashMap::new(),
            outgoing_connects: DashSet::new(),
            connect_retries: Arc::new(DashMap::new()),
            next_retry_id: AtomicU64::new(0),
            rejected_connects: DashMap::new(),
            connect_decision_lock: Mutex::new(()),
            connection_errors: DashMap::new(),
            transport,
            registry,
            inbox_lock: AsyncMutex::new(()),
            answer_lock: AsyncMutex::new(()),
            delivery_locks: DashMap::new(),
        }
    }

    /// Turn a `ray connect` argument into the peer endpoint to dial.
    ///
    /// A LAN sighting (a prefix from `ray mdns scan`) wins. Otherwise the
    /// argument is an identity, dialed directly: iroh's address lookup finds the
    /// endpoint and QUIC proves who answers, so nothing is looked up here.
    ///
    /// The error is the message, not a whole `IpcMessage`: every failure here is
    /// an `ipc_err`, and the one caller is what turns it into a reply.
    pub(crate) fn resolve_connect_target(&self, arg: &str) -> Result<EndpointId, String> {
        let me = self.transport.endpoint.id();
        if let Some(peer) = self.transport.lan_peers.resolve(arg, me) {
            return Ok(peer);
        }
        let peer = arg
            .parse::<EndpointId>()
            .map_err(|e| format!("invalid identity: {e}"))?;
        if peer == me || peer == self.registry.own_identity() {
            return Err("cannot connect to yourself".to_string());
        }
        Ok(peer)
    }

    /// Approve a pending `ray connect` request by hostname or endpoint prefix: mint a
    /// restricted 2-peer network with the requester pre-approved (idempotent if
    /// already linked; defers to the higher endpoint id on a simultaneous
    /// cross-connect). The initiator's connect-retry loop then joins it.
    pub(crate) async fn approve_connection(&self, selector: &str) -> OpResult<Done> {
        let req = self.find_pending(selector).map_err(OpError::msg)?;
        let peer = req.from_endpoint;

        // Idempotency: already linked on a direct network -> reuse it.
        if let Some(name) = self.registry.existing_direct_network_with(&peer) {
            self.pending_connects.remove(&peer);
            return Ok(Done(format!("already connected to this peer on '{name}'")));
        }

        // Concurrency tie-break: if we also initiated a connect to this peer and
        // our endpoint id is the lower one, let the higher-id peer mint the
        // network; our own connect retry loop will join it.
        let we_initiated = self.outgoing_connects.contains(&peer);
        if we_initiated && self.transport.endpoint.id().to_string() < peer.to_string() {
            self.pending_connects.remove(&peer);
            return Ok(Done(
                "connection will be established by the other peer".to_string(),
            ));
        }

        // Decide our own hostname once so the network name (`<me>-<peer>`) and our
        // member hostname on it agree, instead of generating two different names.
        // The peer's name is the whole roster of a 2-peer network, so it is
        // also the only thing our default can collide with, and it will when
        // both ends are called `laptop`.
        let my_host = crate::hostname::default_hostname(
            config::load().ok().and_then(|c| c.default_hostname),
            req.hostname.as_deref().as_slice(),
        );
        let name = self
            .registry
            .direct_network_name(&my_host, req.hostname.as_deref())?;
        match self
            .registry
            .create_network_inner(
                GroupMode::Restricted,
                Some(name),
                Some(my_host),
                true,
                Some((peer, req.hostname.clone())),
            )
            .await
        {
            Ok(CreatedNetwork {
                name, network_key, ..
            }) => {
                self.pending_connects.remove(&peer);
                self.approved_connects
                    .insert(peer, (network_key, self.transport.endpoint.id()));
                // Our own request to them, if any, is answered by this network.
                self.stop_outgoing(peer);
                Ok(Done(format!(
                    "approved — direct connection '{name}' created"
                )))
            }
            Err(e) => op_err(format!("failed to create direct network: {e:#}")),
        }
    }

    /// `ray connect <identity>`: dial that identity over CONNECT_ALPN and send a
    /// request. If approved immediately we join the minted direct network.
    /// Otherwise the request is saved and retried (see
    /// [`spawn_connect_retry`](Self::spawn_connect_retry)) until the peer
    /// answers, also when the peer cannot be reached yet.
    ///
    /// The argument may also be a neighbour from `ray mdns scan`, which works on
    /// a LAN with no internet. Approval is recipient-only either way.
    pub(crate) async fn connect(
        self: &Arc<Self>,
        peer: &str,
        hostname: Option<String>,
    ) -> OpResult<ConnectOutcome> {
        let peer = self.resolve_connect_target(peer).map_err(OpError::msg)?;
        // Without `--hostname` the recipient would only see a hex id. Use the
        // name this machine already answers to, for the request and the join.
        let hostname = hostname.or_else(|| {
            config::load()
                .ok()
                .and_then(|c| c.default_hostname)
                .or_else(crate::hostname::system_hostname)
        });
        self.connection_errors.remove(&peer);
        if let Some(name) = self.registry.existing_direct_network_with(&peer) {
            self.stop_outgoing(peer);
            return Ok(ConnectOutcome::Done(Done(format!(
                "already connected to this peer on '{name}'"
            ))));
        }
        self.outgoing_connects.insert(peer);
        // Saved before the first attempt, so a restart during it still retries.
        if let Err(error) = config::add_outgoing_connect(peer, hostname.clone()) {
            tracing::warn!(%error, "could not save the connect request; it will not survive a restart");
        }
        let short = peer.fmt_short();
        let retrying = format!("retrying until they answer; stop with: ray connect cancel {short}");
        match self.send_connect_request(peer, hostname.clone()).await {
            Ok(control::ConnectMsg::Approved {
                room_id,
                coordinator,
            }) => match self
                .join_direct(room_id, coordinator, hostname.clone())
                .await
            {
                Ok(joined) => {
                    self.stop_outgoing(peer);
                    Ok(ConnectOutcome::Joined(joined))
                }
                Err(error) => {
                    // The approval stands; the retry loop joins once it can.
                    self.spawn_connect_retry(peer, hostname);
                    Err(error)
                }
            },
            Ok(control::ConnectMsg::Pending) => {
                self.spawn_connect_retry(peer, hostname);
                Ok(ConnectOutcome::Done(Done(format!(
                    "connect request sent, waiting for approval ({retrying})"
                ))))
            }
            Ok(control::ConnectMsg::Denied { reason }) => {
                self.stop_outgoing(peer);
                op_err(format!("connection denied: {reason}"))
            }
            Ok(_) => {
                self.stop_outgoing(peer);
                op_err("unexpected response from peer".to_string())
            }
            Err(e) => {
                self.spawn_connect_retry(peer, hostname);
                let message = format!("could not reach peer: {e}");
                self.note_retry_error(peer, message.clone());
                Ok(ConnectOutcome::Done(Done(format!(
                    "{message} ({retrying})"
                ))))
            }
        }
    }

    /// Forget an outgoing request for good: stop its retry loop and drop the
    /// saved copy. Called once the peer answered, a direct network with it
    /// exists, or the user cancelled.
    fn stop_outgoing(&self, peer: EndpointId) {
        if let Some((_, retry)) = self.connect_retries.remove(&peer) {
            retry.cancel.cancel();
        }
        self.outgoing_connects.remove(&peer);
        if let Err(error) = config::remove_outgoing_connect(peer) {
            tracing::warn!(%error, peer = %peer.fmt_short(), "could not drop the saved connect request");
        }
    }

    /// Record what the last attempt of `peer`'s retry loop ran into.
    fn note_retry_error(&self, peer: EndpointId, error: String) {
        if let Some(mut retry) = self.connect_retries.get_mut(&peer) {
            retry.last_error = Some(error);
        }
    }

    /// Restart the retry loops of the requests saved before a restart.
    pub(crate) fn resume_outgoing_connects(self: &Arc<Self>) {
        let saved = match config::load() {
            Ok(cfg) => cfg.outgoing_connects,
            Err(error) => {
                tracing::warn!(%error, "could not load saved connect requests");
                return;
            }
        };
        for entry in saved {
            if self
                .registry
                .existing_direct_network_with(&entry.peer)
                .is_some()
            {
                self.stop_outgoing(entry.peer);
                continue;
            }
            tracing::info!(peer = %entry.peer.fmt_short(), "resuming a saved connect request");
            self.outgoing_connects.insert(entry.peer);
            self.spawn_connect_retry(entry.peer, entry.hostname);
        }
    }

    /// `ray connect cancel <peer>`: stop retrying an outgoing request, matched
    /// by identity or its prefix.
    pub(crate) fn cancel_connect(&self, selector: &str) -> OpResult<Done> {
        let saved = config::load()
            .map(|cfg| cfg.outgoing_connects)
            .unwrap_or_default();
        let mut peers: Vec<EndpointId> = saved.iter().map(|entry| entry.peer).collect();
        peers.extend(self.connect_retries.iter().map(|entry| *entry.key()));
        peers.sort_unstable();
        peers.dedup();
        let matches: Vec<EndpointId> = peers
            .into_iter()
            .filter(|peer| !selector.is_empty() && peer.to_string().starts_with(selector))
            .collect();
        let peer = match matches.as_slice() {
            [peer] => *peer,
            [] => return op_err(format!("no outgoing connect request matches '{selector}'")),
            _ => {
                return op_err(format!(
                    "'{selector}' matches several outgoing requests; use more of the identity"
                ));
            }
        };
        self.stop_outgoing(peer);
        Ok(Done(format!(
            "cancelled the connect request to {}",
            peer.fmt_short()
        )))
    }

    /// Outgoing `ray connect` requests still waiting on the peer.
    pub(crate) fn list_outgoing(&self) -> Vec<ipc::OutgoingConnectInfo> {
        let saved = config::load()
            .map(|cfg| cfg.outgoing_connects)
            .unwrap_or_default();
        let now = config::now_unix_secs().as_secs();
        saved
            .into_iter()
            .map(|entry| ipc::OutgoingConnectInfo {
                short_id: entry.peer.fmt_short().to_string(),
                identity: entry.peer.to_string(),
                waiting_secs: now.saturating_sub(entry.since.as_secs()),
                last_error: self
                    .connect_retries
                    .get(&entry.peer)
                    .and_then(|retry| retry.last_error.clone()),
            })
            .collect()
    }

    /// Send a single connect request to `peer` over `CONNECT_ALPN` and return the
    /// reply.
    pub(crate) async fn send_connect_request(
        &self,
        peer: EndpointId,
        hostname: Option<String>,
    ) -> Result<control::ConnectMsg> {
        tokio::time::timeout(Duration::from_secs(30), async {
            let conn = transport::connect_to_peer_with_alpn(
                &self.transport.endpoint,
                peer,
                transport::CONNECT_ALPN,
            )
            .await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            control::send_framed(
                &mut send,
                &control::ConnectMsg::Request {
                    from_identity: self.registry.own_identity(),
                    from_endpoint: self.transport.endpoint.id(),
                    hostname,
                },
            )
            .await?;
            control::recv_framed::<control::ConnectMsg>(&mut recv).await
        })
        .await
        .context("connect request timed out")?
    }

    /// Join a direct network the remote peer minted for us (flags it `direct` in
    /// config so `ray status` tags it).
    pub(crate) async fn join_direct(
        &self,
        room_id: EndpointId,
        coordinator: EndpointId,
        hostname: Option<String>,
    ) -> OpResult<JoinOutcome> {
        let resp = self
            .registry
            .join_network(
                &room_id.to_string(),
                None,
                hostname,
                None,
                Some(JoinCoordinator::Preferred(coordinator)),
                false,
                false,
                None,
            )
            .await;
        if let Ok(JoinOutcome::Joined(joined)) = &resp {
            let _ = config::update_network(&joined.name, |net| {
                net.direct = true;
                Ok(())
            });
        }
        resp
    }

    /// Retry an outgoing connect request until the peer approves or denies it:
    /// on the fast backoff for [`CONNECT_RETRY_FAST_PHASE`], then every
    /// [`CONNECT_RETRY_SLOW`]. It also ends when a direct network with the peer
    /// appears some other way, on `ray connect cancel`, and at shutdown (the
    /// saved request resumes at the next start).
    ///
    /// One loop per peer: while one runs, a repeated `ray connect` to the same
    /// peer starts nothing and returns `None`.
    pub(crate) fn spawn_connect_retry(
        self: &Arc<Self>,
        peer: EndpointId,
        hostname: Option<String>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let id = self.next_retry_id.fetch_add(1, Ordering::Relaxed);
        let cancel = self.registry.shutdown_token.child_token();
        match self.connect_retries.entry(peer) {
            Entry::Occupied(_) => return None,
            Entry::Vacant(slot) => {
                slot.insert(ConnectRetry {
                    id,
                    cancel: cancel.clone(),
                    last_error: None,
                });
            }
        }
        let me = Arc::clone(self);
        let running = RetryRunning {
            retries: Arc::clone(&self.connect_retries),
            peer,
            id,
        };
        Some(tokio::spawn(async move {
            let _running = running;
            let started = tokio::time::Instant::now();
            let mut backoff = BACKOFF_INITIAL;
            loop {
                let delay = connect_retry_delay(started.elapsed(), backoff);
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(delay) => {}
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                if let Some(name) = me.registry.existing_direct_network_with(&peer) {
                    tracing::info!(peer = %peer.fmt_short(), network = %name, "already linked; connect request done");
                    me.stop_outgoing(peer);
                    return;
                }
                let reply = me.send_connect_request(peer, hostname.clone()).await;
                if cancel.is_cancelled() {
                    return;
                }
                match reply {
                    Ok(control::ConnectMsg::Approved {
                        room_id,
                        coordinator,
                    }) => match me.join_direct(room_id, coordinator, hostname.clone()).await {
                        Ok(_) => {
                            tracing::info!(peer = %peer.fmt_short(), "direct connect join ok");
                            me.connection_errors.remove(&peer);
                            me.stop_outgoing(peer);
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(peer = %peer.fmt_short(), error = %e, "direct connect join failed");
                            me.note_retry_error(peer, format!("approved, but joining failed: {e}"));
                        }
                    },
                    Ok(control::ConnectMsg::Denied { reason }) => {
                        tracing::warn!(reason, peer = %peer.fmt_short(), "connect request denied");
                        me.record_connection_error(peer, format!("connection denied: {reason}"));
                        me.stop_outgoing(peer);
                        return;
                    }
                    Ok(control::ConnectMsg::Pending) => {
                        if let Some(mut retry) = me.connect_retries.get_mut(&peer) {
                            retry.last_error = None;
                        }
                    }
                    Ok(_) => me.note_retry_error(peer, "unexpected response from peer".to_string()),
                    Err(e) => {
                        tracing::debug!(peer = %peer.fmt_short(), error = %e, "connect attempt failed; retrying");
                        me.note_retry_error(peer, format!("could not reach peer: {e}"));
                    }
                }
            }
        }))
    }

    /// List pending incoming `ray connect` requests awaiting approval, the
    /// longest waiting first.
    pub(crate) fn list_connections(&self) -> Vec<ipc::PendingRequestInfo> {
        let now = Instant::now();
        let mut requests: Vec<_> = self
            .pending_connects
            .iter()
            .map(|p| ipc::PendingRequestInfo {
                short_id: p.from_endpoint.fmt_short().to_string(),
                hostname: p.hostname.clone(),
                waiting_secs: now.saturating_duration_since(p.requested_at).as_secs(),
            })
            .collect();
        requests.sort_by(|a, b| {
            b.waiting_secs
                .cmp(&a.waiting_secs)
                .then_with(|| a.short_id.cmp(&b.short_id))
        });
        requests
    }

    /// Forget anything queued from a now-blocked identity, including the
    /// devices a roster binds to a blocked user.
    pub(crate) async fn drop_blocked(&self, blocked: &[EndpointId]) {
        let is_blocked = |remote| {
            inbound::classify(&self.registry, blocked, remote) == inbound::Inbound::Blocked
        };
        self.pending_connects
            .retain(|endpoint, _| !is_blocked(*endpoint));
        self.drop_blocked_invitations(is_blocked).await;
    }

    /// Add `remote` to the block list and forget what it has queued.
    pub(crate) async fn block(&self, remote: EndpointId) -> Result<()> {
        // The same settings arm `ray block` writes through, so there is one
        // rule for adding to the list.
        let cfg = config::update_settings(|cfg| {
            config::config_set(cfg, GlobalKey::Blocked, &remote.to_string(), false)
        })?;
        self.drop_blocked(&cfg.blocked).await;
        Ok(())
    }

    /// Drop a pending request without blocking the requester. The app Reject
    /// buttons use this: they have no way to unblock, so they must not block.
    pub(crate) fn reject_connection(&self, selector: &str) -> OpResult<Done> {
        self.reject_pending_with(selector, || {})
            .map_err(OpError::msg)?;
        Ok(Done(format!("declined connection request '{selector}'")))
    }

    /// `ray connect deny`: drop a pending request by hostname or endpoint
    /// prefix and block the requester, so it cannot simply ask again.
    pub(crate) async fn deny_connection(&self, selector: &str) -> OpResult<Done> {
        let req = self
            .reject_pending_with(selector, || {})
            .map_err(OpError::msg)?;
        let rejection = self
            .rejected_connects
            .get(&req.from_endpoint)
            .map(|entry| *entry.value());
        if let Err(e) = self.block(req.from_endpoint).await {
            return op_err(format!("request dropped, but blocking failed: {e:#}"));
        }
        if let Some(rejection) = rejection {
            self.rejected_connects
                .remove_if(&req.from_endpoint, |_, remembered| *remembered == rejection);
        }
        Ok(Done(format!(
            "denied and blocked {} (undo with: ray unblock {})",
            req.from_endpoint.fmt_short(),
            req.from_endpoint
        )))
    }

    fn connect_reply(
        &self,
        from_endpoint: EndpointId,
        hostname: Option<String>,
        stranger: bool,
    ) -> Result<ConnectDecision, String> {
        // The name is the dialer's claim. It is listed on the terminal and
        // becomes part of a network name, so only a valid one is kept.
        let hostname = hostname.filter(|name| crate::hostname::is_valid_hostname(name));
        let _decision = self
            .connect_decision_lock
            .lock()
            .map_err(|_| "connection decision lock poisoned".to_string())?;
        // Recheck inside the decision lock: a block may have completed after
        // the stream handler passed its gate but before it reached this queue.
        if self.admitted(from_endpoint).is_none() {
            return Ok(ConnectDecision {
                reply: control::ConnectMsg::Denied {
                    reason: "recipient refuses connections from this peer".to_string(),
                },
                rejection: None,
            });
        }
        let already = self
            .approved_connects
            .get(&from_endpoint)
            .map(|r| *r.value())
            .or_else(|| self.coordinated_direct_network_with(from_endpoint));
        let rejection = self
            .rejected_connects
            .get(&from_endpoint)
            .map(|entry| *entry.value());
        let reply = if rejection.is_some() {
            control::ConnectMsg::Denied {
                reason: "operator declined the connection request".to_string(),
            }
        } else if let Some((room_id, coordinator)) = already {
            control::ConnectMsg::Approved {
                room_id,
                coordinator,
            }
        } else {
            if stranger {
                evict_oldest_connect(
                    &self.pending_connects,
                    from_endpoint,
                    inbound::MAX_STRANGER_CONNECTS,
                    |p| p.stranger,
                );
            }
            evict_oldest_connect(
                &self.pending_connects,
                from_endpoint,
                MAX_PENDING_CONNECTS,
                |_| true,
            );
            self.pending_connects.insert(
                from_endpoint,
                PendingConnect {
                    from_endpoint,
                    hostname,
                    requested_at: Instant::now(),
                    stranger,
                },
            );
            tracing::info!(endpoint = %from_endpoint.fmt_short(), "connect request received");
            control::ConnectMsg::Pending
        };
        Ok(ConnectDecision { reply, rejection })
    }

    /// The approval a restart forgot: `approved_connects` lives in memory, but
    /// the direct network this node minted for `peer` is saved. While it
    /// exists, a retry from `peer` is answered with it rather than queued as a
    /// new request that `approve` would then call already connected.
    fn coordinated_direct_network_with(
        &self,
        peer: EndpointId,
    ) -> Option<(EndpointId, EndpointId)> {
        let name = self.registry.existing_direct_network_with(&peer)?;
        let handle = self.registry.networks.get(&name)?;
        handle
            .role
            .is_coordinator()
            .then(|| (handle.network_key, self.transport.endpoint.id()))
    }

    fn reject_pending_with(
        &self,
        selector: &str,
        after_removed: impl FnOnce(),
    ) -> Result<PendingConnect, String> {
        let _decision = self
            .connect_decision_lock
            .lock()
            .map_err(|_| "connection decision lock poisoned".to_string())?;
        let request = self.take_pending(selector)?;
        after_removed();
        self.remember_rejection(request.from_endpoint);
        Ok(request)
    }

    fn record_connection_error(&self, peer: EndpointId, message: String) {
        self.connection_errors.insert(peer, message);
        while self.connection_errors.len() > MAX_PENDING_CONNECTS {
            let evicted = self
                .connection_errors
                .iter()
                .map(|entry| *entry.key())
                .filter(|key| *key != peer)
                .min();
            let Some(evicted) = evicted else { break };
            self.connection_errors.remove(&evicted);
        }
    }

    fn remember_rejection(&self, peer: EndpointId) {
        if self.rejected_connects.len() >= MAX_PENDING_CONNECTS {
            let oldest = self
                .rejected_connects
                .iter()
                .min_by_key(|entry| *entry.value())
                .map(|entry| *entry.key());
            if let Some(oldest) = oldest {
                self.rejected_connects.remove(&oldest);
            }
        }
        self.rejected_connects.insert(peer, Instant::now());
    }

    async fn send_denial(conn: &Connection, reason: &str) {
        if let Ok(Ok((mut send, _recv))) =
            tokio::time::timeout(CONNECT_READ_TIMEOUT, conn.accept_bi()).await
        {
            let reason = reason.to_string();
            reply_and_linger(conn, &mut send, &control::ConnectMsg::Denied { reason }).await;
        }
    }

    /// The dialer's class when the inbound gate admits it right now. An
    /// unreadable settings file must not quietly lift a block, so it refuses
    /// everyone until it is fixed.
    fn admitted(&self, remote: EndpointId) -> Option<inbound::Inbound> {
        let cfg = match config::load_inbound() {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(error = %e, "connect channel closed: settings unreadable");
                return None;
            }
        };
        let class = inbound::classify(&self.registry, &cfg.blocked, remote);
        if !inbound::admits(cfg.inbound, class) {
            tracing::debug!(peer = %remote.fmt_short(), ?class, "connect dial refused");
            return None;
        }
        Some(class)
    }

    /// Remove and return the pending request named by `selector`.
    fn take_pending(&self, selector: &str) -> Result<PendingConnect, String> {
        let req = self.find_pending(selector)?;
        self.pending_connects.remove(&req.from_endpoint);
        Ok(req)
    }

    /// The pending request named by `selector` (hostname or endpoint
    /// prefix), or the error message for a miss. Requests are keyed by
    /// `from_endpoint`, so the returned request's `from_endpoint` is its key.
    fn find_pending(&self, selector: &str) -> Result<PendingConnect, String> {
        let identity = match resolve_named_identity(
            selector,
            self.pending_connects
                .iter()
                .map(|request| (request.from_endpoint, request.hostname.clone())),
        ) {
            Ok(Some(identity)) => identity,
            Ok(None) => {
                return Err(format!(
                    "no pending connection request matching '{selector}'"
                ));
            }
            Err(()) => {
                return Err(format!(
                    "pending connection request '{selector}' is ambiguous"
                ));
            }
        };
        self.pending_connects
            .get(&identity)
            .map(|request| request.value().clone())
            .ok_or_else(|| format!("pending connection request '{selector}' disappeared"))
    }

    /// `CONNECT_ALPN`: handle a `ray connect` friend request. Binds the request
    /// to the dialing identity, replies `Approved` if already accepted
    /// (idempotent), else queues it as `Pending` for `ray connect approve`.
    /// `INVITE_ALPN`: store an invitation offer. Each channel takes only its
    /// own message.
    ///
    /// The inbound gate runs first, on the authenticated `remote_id`: a blocked
    /// or refused dialer receives a terminal denial without queuing its request.
    pub(crate) async fn accept_connect_request(&self, conn: Connection) {
        let remote_id = conn.remote_id();
        if self.admitted(remote_id).is_none() {
            Self::send_denial(&conn, "recipient refuses connections from this peer").await;
            return;
        }
        // One deadline covers opening the stream and reading it: a dialer
        // that never writes would otherwise park `accept_bi` for good.
        let deadline = tokio::time::Instant::now() + CONNECT_READ_TIMEOUT;
        match tokio::time::timeout_at(deadline, conn.accept_bi()).await {
            Ok(Ok((mut send, mut recv))) => {
                let read = tokio::time::timeout_at(
                    deadline,
                    control::recv_framed::<control::ConnectMsg>(&mut recv),
                )
                .await;
                let request = match read {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, peer = %remote_id.fmt_short(), "failed to read connect request");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(peer = %remote_id.fmt_short(), "connect request timed out");
                        return;
                    }
                };
                // Gate again: a block or policy change made while this dialer
                // held its stream open must apply to what it sends.
                let Some(class) = self.admitted(remote_id) else {
                    let reason = "recipient refuses connections from this peer".to_string();
                    let denied = control::ConnectMsg::Denied { reason };
                    reply_and_linger(&conn, &mut send, &denied).await;
                    return;
                };
                let stranger = class == inbound::Inbound::Stranger;
                // Each message has its own channel: offers ride `INVITE_ALPN`
                // and requests `CONNECT_ALPN`.
                let invite_channel = conn.alpn() == transport::INVITE_ALPN;
                if matches!(request, control::ConnectMsg::InviteOffer { .. }) != invite_channel {
                    tracing::debug!(peer = %remote_id.fmt_short(), "connect message on the wrong channel");
                    conn.close(0u32.into(), b"");
                    return;
                }
                if let control::ConnectMsg::InviteOffer { network, code } = request {
                    let reply = match self
                        .receive_offer_result(remote_id, class, network, code)
                        .await
                    {
                        Ok(()) => control::ConnectMsg::Pending,
                        Err(super::invitations::inbox::OfferRefusal::Later(reason)) => {
                            control::ConnectMsg::Deferred { reason }
                        }
                        Err(super::invitations::inbox::OfferRefusal::Denied(reason)) => {
                            control::ConnectMsg::Denied { reason }
                        }
                    };
                    reply_and_linger(&conn, &mut send, &reply).await;
                    return;
                }
                if let control::ConnectMsg::Request {
                    from_identity: _,
                    from_endpoint,
                    hostname,
                } = request
                {
                    // Bind the request to the dialing identity: the
                    // endpoint we pre-approve must be the one that dialed.
                    if from_endpoint != remote_id {
                        tracing::warn!(claimed = %from_endpoint.fmt_short(), actual = %remote_id.fmt_short(), "connect request endpoint mismatch");
                        let _ = control::send_framed(
                            &mut send,
                            &control::ConnectMsg::Denied {
                                reason: "endpoint mismatch".to_string(),
                            },
                        )
                        .await;
                        // Lingers even when the denial could not be sent.
                        linger(&conn).await;
                        return;
                    }
                    let ConnectDecision { reply, rejection } =
                        match self.connect_reply(from_endpoint, hostname, stranger) {
                            Ok(decision) => decision,
                            Err(error) => {
                                tracing::warn!(%error, "could not decide connect request");
                                return;
                            }
                        };
                    if let Err(e) = control::send_framed(&mut send, &reply).await {
                        tracing::warn!(error = %e, peer = %remote_id.fmt_short(), "failed to send connect reply");
                        return;
                    }
                    if let Some(rejection) = rejection {
                        let delivered =
                            tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                        if matches!(delivered, Ok(Ok(None)))
                            || matches!(delivered, Ok(Ok(Some(code))) if code == VarInt::from_u32(0))
                        {
                            self.rejected_connects
                                .remove_if(&remote_id, |_, remembered| *remembered == rejection);
                        }
                    }
                    linger(&conn).await;
                } else {
                    tracing::warn!(peer = %remote_id.fmt_short(), "unexpected connect message type");
                }
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, peer = %remote_id.fmt_short(), "failed to accept bi stream for connect");
            }
            Err(_) => {
                tracing::debug!(peer = %remote_id.fmt_short(), "connect request timed out");
                conn.close(0u32.into(), b"");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::test_id as eid;

    fn queued_at(id: EndpointId, t: Instant) -> PendingConnect {
        PendingConnect {
            from_endpoint: id,
            hostname: None,
            requested_at: t,
            stranger: false,
        }
    }

    #[tokio::test]
    async fn rejection_and_concurrent_poll_make_one_atomic_decision() {
        use std::sync::mpsc;
        use std::thread;

        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let requester = eid(42);
        service
            .pending_connects
            .insert(requester, queued_at(requester, Instant::now()));
        thread::scope(|scope| {
            let (removed_tx, removed_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let rejecting_service = &service;
            let rejecting = scope.spawn(move || {
                rejecting_service.reject_pending_with(&requester.to_string(), || {
                    removed_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
            });
            removed_rx.recv().unwrap();
            assert!(service.pending_connects.is_empty());
            assert!(service.rejected_connects.is_empty());
            assert!(service.connect_decision_lock.try_lock().is_err());
            let polling = scope.spawn(|| service.connect_reply(requester, None, true));
            release_tx.send(()).unwrap();
            rejecting.join().unwrap().unwrap();
            let decision = polling.join().unwrap().unwrap();
            assert!(matches!(decision.reply, control::ConnectMsg::Denied { .. }));
            assert!(service.pending_connects.is_empty());
        });
        endpoint.close().await;
    }

    /// A connect service over a fresh endpoint and config tree in `tmp`.
    async fn test_service(tmp: &std::path::Path) -> (Endpoint, Arc<ConnectService>) {
        config::set_thread_config_dir(tmp.join("config"));
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let store = FsStore::load(tmp.join("blobs")).await.unwrap();
        let registry = crate::daemon::testing::sample_registry(
            endpoint.clone(),
            IrohIdentityProvider::new(endpoint.id()),
            store,
        );
        (endpoint, Arc::new(ConnectService::new(registry)))
    }

    /// The hostname in a request is the dialer's claim. One that is not a
    /// valid name is dropped on arrival.
    #[tokio::test]
    async fn an_invalid_hostname_in_a_request_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        for hostname in ["\u{1f600}".repeat(20), "a\u{1b}[2Jb".to_string()] {
            service.connect_reply(eid(1), Some(hostname), true).unwrap();
            assert_eq!(service.list_connections()[0].hostname, None);
        }
        service
            .connect_reply(eid(1), Some("web".to_string()), true)
            .unwrap();
        assert_eq!(
            service.list_connections()[0].hostname.as_deref(),
            Some("web")
        );
        endpoint.close().await;
    }

    #[tokio::test]
    async fn a_long_peer_hostname_is_not_cut_inside_a_character() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let name = service
            .registry
            .direct_network_name("a", Some(&"\u{1f600}".repeat(20)))
            .unwrap();
        assert!(crate::hostname::is_valid_hostname(&name), "{name}");
        endpoint.close().await;
    }

    /// Asking again while a request waits for approval must not start a second
    /// endless retry loop for the same peer; once the loop ends, a new one can.
    #[tokio::test]
    async fn one_connect_retry_loop_per_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let peer = eid(7);
        let first = service
            .spawn_connect_retry(peer, None)
            .expect("the first request starts a loop");
        assert!(service.spawn_connect_retry(peer, None).is_none());
        let other = service
            .spawn_connect_retry(eid(8), None)
            .expect("another peer gets its own loop");
        service.registry.shutdown_token.cancel();
        first.await.unwrap();
        other.await.unwrap();
        let again = service
            .spawn_connect_retry(peer, None)
            .expect("a finished loop frees its peer");
        again.await.unwrap();
        endpoint.close().await;
    }

    /// The approver restarted after minting the direct network, so its
    /// in-memory approval is gone. The requester's retry still gets the
    /// network instead of waiting forever behind a new pending request.
    #[tokio::test]
    async fn a_retry_after_the_approver_restarts_gets_the_saved_network() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let requester = eid(42);
        config::save_network(&config::NetworkConfig {
            name: "me-them".to_string(),
            direct: true,
            ..Default::default()
        })
        .unwrap();
        let state = crate::daemon::testing::hold_network(
            &service.registry,
            "me-them",
            NetworkRole::Coordinator,
            Vec::new(),
            vec![crate::membership::ApprovedEntry {
                identity: requester,
                hostname: None,
                user_identity: None,
                device_cert: None,
            }],
        );
        let network_key = state.read().unwrap().network_public_key;

        let decision = service.connect_reply(requester, None, false).unwrap();
        assert!(
            matches!(
                decision.reply,
                control::ConnectMsg::Approved { room_id, coordinator }
                    if room_id == network_key && coordinator == endpoint.id()
            ),
            "{:?}",
            decision.reply
        );
        assert!(service.pending_connects.is_empty());
        endpoint.close().await;
    }

    /// A finished delivery does not leave its recipient's lock behind.
    #[tokio::test]
    async fn invite_delivery_locks_are_dropped_when_idle() {
        use crate::daemon::invitations::delivery::Mint;

        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        for seed in 1..=3 {
            // No such network here, so each delivery fails at once.
            let delivered = service
                .deliver_locked("missing", eid(seed), Mint::Never)
                .await;
            assert!(delivered.is_err());
        }
        assert!(service.delivery_locks.is_empty());
        endpoint.close().await;
    }

    #[test]
    fn no_eviction_below_cap() {
        let pending = DashMap::new();
        pending.insert(eid(1), queued_at(eid(1), Instant::now()));
        assert_eq!(evict_oldest_connect(&pending, eid(2), 4, |_| true), None);
        assert_eq!(pending.len(), 1);
    }

    /// The regression. `CONNECT_ALPN` takes a request from anyone holding our
    /// identity, keyed by an endpoint id the requester mints, so an unbounded
    /// queue was memory a stranger could allocate here without limit.
    #[test]
    fn full_queue_evicts_the_oldest() {
        let base = Instant::now();
        let pending = DashMap::new();
        for s in 0..4u8 {
            pending.insert(
                eid(s),
                queued_at(eid(s), base + Duration::from_millis(s as u64)),
            );
        }
        assert_eq!(
            evict_oldest_connect(&pending, eid(99), 4, |_| true),
            Some(eid(0))
        );
        assert_eq!(pending.len(), 3);
        assert!(!pending.contains_key(&eid(0)));
    }

    /// A requester re-dialing (the `Pending` reply tells it to) must not cost
    /// anyone else their slot, or a patient peer could be starved by a polite one.
    #[test]
    fn re_dial_from_a_queued_peer_evicts_nobody() {
        let base = Instant::now();
        let pending = DashMap::new();
        for s in 0..4u8 {
            pending.insert(
                eid(s),
                queued_at(eid(s), base + Duration::from_millis(s as u64)),
            );
        }
        assert_eq!(evict_oldest_connect(&pending, eid(1), 4, |_| true), None);
        assert_eq!(pending.len(), 4);
    }

    /// A request is retried on the fast backoff for an hour, then every 30
    /// minutes, and the schedule has no end.
    #[test]
    fn connect_retry_settles_to_thirty_minutes_and_never_stops() {
        assert_eq!(
            connect_retry_delay(Duration::ZERO, BACKOFF_INITIAL),
            BACKOFF_INITIAL
        );
        assert_eq!(
            connect_retry_delay(Duration::from_secs(59 * 60), BACKOFF_MAX),
            BACKOFF_MAX
        );
        let slow = Duration::from_secs(30 * 60);
        assert_eq!(
            connect_retry_delay(Duration::from_secs(60 * 60), BACKOFF_MAX),
            slow
        );
        assert_eq!(
            connect_retry_delay(Duration::from_secs(30 * 24 * 60 * 60), BACKOFF_MAX),
            slow
        );
    }

    /// `ray connect cancel` ends the loop without a shutdown and forgets the
    /// saved request. A new request afterwards keeps its own loop registered
    /// even though the cancelled one finishes later.
    #[tokio::test]
    async fn cancel_stops_the_retry_and_forgets_the_request() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let peer = eid(7);
        config::add_outgoing_connect(peer, None).unwrap();
        service.outgoing_connects.insert(peer);
        let cancelled = service.spawn_connect_retry(peer, None).unwrap();
        assert_eq!(service.list_outgoing().len(), 1);

        let prefix = peer.to_string()[..10].to_string();
        service.cancel_connect(&prefix).unwrap();
        let again = service.spawn_connect_retry(peer, None).unwrap();
        cancelled.await.unwrap();
        assert!(service.connect_retries.contains_key(&peer));
        assert!(config::load().unwrap().outgoing_connects.is_empty());
        assert!(!service.outgoing_connects.contains(&peer));
        assert!(service.list_outgoing().is_empty());

        service.stop_outgoing(peer);
        again.await.unwrap();
        assert!(service.cancel_connect(&prefix).is_err());
        endpoint.close().await;
    }

    /// Saved requests restart their loops when the daemon starts, and a
    /// shutdown keeps them saved for the next start.
    #[tokio::test]
    async fn saved_requests_resume_and_survive_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let (endpoint, service) = test_service(tmp.path()).await;
        let peer = eid(7);
        config::add_outgoing_connect(peer, Some("desk".into())).unwrap();

        service.resume_outgoing_connects();
        assert!(service.connect_retries.contains_key(&peer));
        assert!(service.outgoing_connects.contains(&peer));

        service.registry.shutdown_token.cancel();
        tokio::time::timeout(Duration::from_secs(5), async {
            while service.connect_retries.contains_key(&peer) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("shutdown ends the loop");
        let saved = config::load().unwrap().outgoing_connects;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].hostname.as_deref(), Some("desk"));
        endpoint.close().await;
    }

    mod connect_request {
        use super::super::*;
        use crate::config::TestConfigDir;
        use crate::daemon::testing::{
            hold_network, invitations_of, invite_from, loopback_endpoint, receiving_service,
            registry_on, roster_member, sample_net, test_registry,
        };

        /// The app Reject buttons have no way to unblock, so they only drop.
        #[tokio::test]
        async fn rejecting_from_an_app_drops_without_blocking() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let connect = ConnectService::new(registry);
            let requester = SecretKey::from_bytes(&[37u8; 32]).public();
            connect.pending_connects.insert(
                requester,
                connect_service::PendingConnect {
                    from_endpoint: requester,
                    hostname: Some("tablet".to_string()),
                    requested_at: Instant::now(),
                    stranger: true,
                },
            );
            let reply = connect.reject_connection("tablet");
            assert!(reply.is_ok(), "{reply:?}");
            assert!(connect.pending_connects.is_empty());
            assert!(config::load().unwrap().blocked.is_empty());
            endpoint.close().await;
        }

        /// `ray block <user>` covers that user's devices for what they already
        /// queued, not only for new dials.
        #[tokio::test]
        async fn blocking_a_user_drops_what_its_devices_queued() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let primary = SecretKey::from_bytes(&[42u8; 32]).public();
            let laptop = SecretKey::from_bytes(&[43u8; 32]).public();
            let other = SecretKey::from_bytes(&[44u8; 32]).public();
            hold_network(
                &registry,
                "sample-net",
                NetworkRole::Member,
                vec![
                    roster_member(laptop, Some(primary)),
                    roster_member(other, None),
                ],
                vec![],
            );
            let connect = ConnectService::new(registry);
            for requester in [laptop, other] {
                connect.pending_connects.insert(
                    requester,
                    connect_service::PendingConnect {
                        from_endpoint: requester,
                        hostname: None,
                        requested_at: Instant::now(),
                        stranger: false,
                    },
                );
                assert!(
                    connect
                        .receive_offer(
                            requester,
                            inbound::Inbound::Known,
                            sample_net(),
                            invite_from(requester)
                        )
                        .await
                );
            }
            connect.block(primary).await.unwrap();
            assert!(!connect.pending_connects.contains_key(&laptop));
            assert!(connect.pending_connects.contains_key(&other));
            let coordinators: Vec<_> = invitations_of(&connect)
                .await
                .into_iter()
                .map(|i| i.coordinator)
                .collect();
            assert_eq!(coordinators, vec![other]);
            endpoint.close().await;
        }

        /// A dialer admitted when it connected, then blocked while it held its
        /// stream open, must not get its request queued.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_block_made_mid_dial_refuses_the_request() {
            use iroh::address_lookup::memory::MemoryLookup;
            let env = TestConfigDir::new();
            let lookup = MemoryLookup::new();
            let receiver = loopback_endpoint(MemoryLookup::new()).await;
            let dialer = loopback_endpoint(lookup.clone()).await;
            lookup.add_endpoint_info(receiver.addr());
            let registry = registry_on(&receiver, &env.dir.path().join("blobs")).await;
            let connect = Arc::new(ConnectService::new(registry));
            let server = tokio::spawn({
                let connect = Arc::clone(&connect);
                let receiver = receiver.clone();
                async move {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    connect.accept_connect_request(conn).await;
                }
            });
            let conn = transport::connect_to_peer_with_alpn(
                &dialer,
                receiver.id(),
                transport::CONNECT_ALPN,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            // Let the handler pass its first gate and wait on the stream.
            tokio::time::sleep(Duration::from_millis(300)).await;
            config::update_settings(|cfg| {
                cfg.blocked = vec![dialer.id()];
                Ok(())
            })
            .unwrap();
            control::send_framed(
                &mut send,
                &control::ConnectMsg::Request {
                    from_identity: dialer.id(),
                    from_endpoint: dialer.id(),
                    hostname: None,
                },
            )
            .await
            .unwrap();
            let reply = control::recv_framed::<control::ConnectMsg>(&mut recv).await;
            server.await.unwrap();
            assert!(
                matches!(reply, Ok(control::ConnectMsg::Denied { .. })),
                "{reply:?}"
            );
            assert!(connect.pending_connects.is_empty());
            receiver.close().await;
            dialer.close().await;
        }

        #[tokio::test]
        async fn a_dialer_that_never_opens_a_stream_is_dropped() {
            use iroh::address_lookup::memory::MemoryLookup;
            let env = TestConfigDir::new();
            let lookup = MemoryLookup::new();
            let receiver = loopback_endpoint(MemoryLookup::new()).await;
            let dialer = loopback_endpoint(lookup.clone()).await;
            lookup.add_endpoint_info(receiver.addr());
            let registry = registry_on(&receiver, &env.dir.path().join("blobs")).await;
            let connect = Arc::new(ConnectService::new(registry));
            let server = tokio::spawn({
                let receiver = receiver.clone();
                async move {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    connect.accept_connect_request(conn).await;
                }
            });
            let _conn = transport::connect_to_peer_with_alpn(
                &dialer,
                receiver.id(),
                transport::CONNECT_ALPN,
            )
            .await
            .unwrap();
            let done = tokio::time::timeout(
                connect_service::CONNECT_READ_TIMEOUT + Duration::from_secs(5),
                server,
            )
            .await;
            assert!(done.is_ok(), "the handler still waits on an idle dialer");
            receiver.close().await;
            dialer.close().await;
        }

        #[tokio::test]
        async fn deny_removes_the_request_and_blocks_the_sender() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let connect = ConnectService::new(registry);
            let requester = SecretKey::from_bytes(&[27u8; 32]).public();
            connect.pending_connects.insert(
                requester,
                connect_service::PendingConnect {
                    from_endpoint: requester,
                    hostname: Some("laptop".to_string()),
                    requested_at: Instant::now(),
                    stranger: true,
                },
            );
            let reply = connect.deny_connection("laptop").await;
            assert!(reply.is_ok(), "{reply:?}");
            assert!(connect.pending_connects.is_empty());
            assert_eq!(config::load().unwrap().blocked, vec![requester]);
            endpoint.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn blocking_uses_the_dialing_endpoint_not_the_claimed_identity() {
            use iroh::address_lookup::memory::MemoryLookup;
            let env = TestConfigDir::new();
            let lookup = MemoryLookup::new();
            let receiver = loopback_endpoint(MemoryLookup::new()).await;
            let blocked = loopback_endpoint(lookup.clone()).await;
            let allowed = loopback_endpoint(lookup.clone()).await;
            lookup.add_endpoint_info(receiver.addr());
            let registry = registry_on(&receiver, &env.dir.path().join("blobs")).await;
            let connect = Arc::new(ConnectService::new(registry));
            config::update_settings(|cfg| {
                cfg.blocked = vec![blocked.id()];
                Ok(())
            })
            .unwrap();
            let server = tokio::spawn({
                let connect = Arc::clone(&connect);
                let receiver = receiver.clone();
                async move {
                    for _ in 0..2 {
                        let conn = receiver.accept().await.unwrap().await.unwrap();
                        connect.accept_connect_request(conn).await;
                    }
                }
            });
            let ask = |from: &Endpoint, claimed: EndpointId| {
                let from = from.clone();
                let to = receiver.id();
                async move {
                    let conn =
                        transport::connect_to_peer_with_alpn(&from, to, transport::CONNECT_ALPN)
                            .await?;
                    let (mut send, mut recv) = conn.open_bi().await?;
                    control::send_framed(
                        &mut send,
                        &control::ConnectMsg::Request {
                            from_identity: claimed,
                            from_endpoint: from.id(),
                            hostname: None,
                        },
                    )
                    .await?;
                    control::recv_framed::<control::ConnectMsg>(&mut recv).await
                }
            };
            // The blocked endpoint receives a refusal, whatever it claims to be.
            let refused = ask(&blocked, allowed.id()).await;
            // A different endpoint claiming the blocked key is judged on itself.
            let admitted = ask(&allowed, blocked.id()).await;
            server.await.unwrap();
            assert!(
                matches!(refused, Ok(control::ConnectMsg::Denied { .. })),
                "{refused:?}"
            );
            assert_eq!(admitted.unwrap(), control::ConnectMsg::Pending);
            assert!(connect.pending_connects.contains_key(&allowed.id()));
            assert!(!connect.pending_connects.contains_key(&blocked.id()));
            for endpoint in [receiver, blocked, allowed] {
                endpoint.close().await;
            }
        }

        #[tokio::test]
        async fn approved_connect_retries_after_join_failure() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let lookup = MemoryLookup::new();
            let dialer = loopback_endpoint(lookup.clone()).await;
            let receiver = loopback_endpoint(MemoryLookup::new()).await;
            lookup.add_endpoint_info(receiver.addr());
            let mut registry = registry_on(&dialer, &env.dir.path().join("blobs")).await;
            let mut transport = (*registry.transport).clone();
            transport.set_pkarr_relay("http://127.0.0.1:1/pkarr".parse().unwrap());
            Arc::get_mut(&mut registry).unwrap().transport = Arc::new(transport);
            let connect = Arc::new(ConnectService::new(registry));
            connect.outgoing_connects.insert(receiver.id());
            connect.spawn_connect_retry(receiver.id(), None);

            let retried = tokio::time::timeout(Duration::from_secs(10), async {
                for attempt in 0..2 {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    assert!(matches!(
                        control::recv_framed::<control::ConnectMsg>(&mut recv)
                            .await
                            .unwrap(),
                        control::ConnectMsg::Request { .. }
                    ));
                    assert!(connect.outgoing_connects.contains(&receiver.id()));
                    let reply = if attempt == 0 {
                        control::ConnectMsg::Approved {
                            room_id: SecretKey::from_bytes(&[26; 32]).public(),
                            coordinator: receiver.id(),
                        }
                    } else {
                        control::ConnectMsg::Denied {
                            reason: "request withdrawn".into(),
                        }
                    };
                    control::send_framed(&mut send, &reply).await.unwrap();
                    conn.closed().await;
                }
            })
            .await;
            connect.registry.shutdown_token.cancel();
            receiver.close().await;
            dialer.close().await;
            assert!(
                retried.is_ok(),
                "an approved request must retry a failed join"
            );
            assert!(
                connect
                    .connection_errors
                    .get(&receiver.id())
                    .is_some_and(|error| error.contains("request withdrawn"))
            );
        }

        /// An offer is only taken on the invite ALPN, a request only on connect.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_offer_on_the_connect_channel_is_refused() {
            let env = TestConfigDir::new();
            let lookup = iroh::address_lookup::memory::MemoryLookup::new();
            let (receiver, inbox) = receiving_service(env.dir.path()).await;
            let dialer = loopback_endpoint(lookup.clone()).await;
            lookup.add_endpoint_info(receiver.addr());
            let server = tokio::spawn({
                let inbox = Arc::clone(&inbox);
                let receiver = receiver.clone();
                async move {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    inbox.accept_connect_request(conn).await;
                }
            });
            let conn = transport::connect_to_peer_with_alpn(
                &dialer,
                receiver.id(),
                transport::CONNECT_ALPN,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            control::send_framed(
                &mut send,
                &control::ConnectMsg::InviteOffer {
                    network: sample_net(),
                    code: invite_from(dialer.id()),
                },
            )
            .await
            .unwrap();
            let reply = control::recv_framed::<control::ConnectMsg>(&mut recv).await;
            server.await.unwrap();
            assert!(reply.is_err(), "{reply:?}");
            assert!(invitations_of(&inbox).await.is_empty());
            receiver.close().await;
            dialer.close().await;
        }

        #[tokio::test]
        async fn connecting_to_yourself_is_refused() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let me = endpoint.id();
            let connect = ConnectService::new(registry);
            assert!(connect.resolve_connect_target(&me.to_string()).is_err());
            let user = SecretKey::from_bytes(&[9u8; 32]);
            crate::identity::store_device_cert(&control::DeviceCert::create(&user, &me, 0))
                .unwrap();
            assert!(
                connect
                    .resolve_connect_target(&user.public().to_string())
                    .is_err()
            );
            let other = SecretKey::from_bytes(&[10u8; 32]).public();
            assert_eq!(
                connect.resolve_connect_target(&other.to_string()),
                Ok(other)
            );
            endpoint.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn protocol_reply_connect_rejection_is_terminal_on_next_poll() {
            for block in [false, true] {
                let env = TestConfigDir::new();
                let lookup = iroh::address_lookup::memory::MemoryLookup::new();
                let receiver =
                    loopback_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
                let requester = loopback_endpoint(lookup.clone()).await;
                lookup.add_endpoint_info(receiver.addr());
                let registry = registry_on(&receiver, &env.dir.path().join("blobs")).await;
                let service = Arc::new(ConnectService::new(registry));
                service.pending_connects.insert(
                    requester.id(),
                    connect_service::PendingConnect {
                        from_endpoint: requester.id(),
                        hostname: Some("tablet".into()),
                        requested_at: Instant::now(),
                        stranger: true,
                    },
                );
                let answer = if block {
                    service.deny_connection("tablet").await
                } else {
                    service.reject_connection("tablet")
                };
                assert!(answer.is_ok(), "{answer:?}");
                let server = tokio::spawn({
                    let service = Arc::clone(&service);
                    let receiver = receiver.clone();
                    async move {
                        let conn = receiver.accept().await.unwrap().await.unwrap();
                        service.accept_connect_request(conn).await;
                    }
                });
                let conn = transport::connect_to_peer_with_alpn(
                    &requester,
                    receiver.id(),
                    transport::CONNECT_ALPN,
                )
                .await
                .unwrap();
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                // A refusal can close its receive stream before the requester writes.
                let _sent = control::send_framed(
                    &mut send,
                    &control::ConnectMsg::Request {
                        from_identity: requester.id(),
                        from_endpoint: requester.id(),
                        hostname: Some("tablet".into()),
                    },
                )
                .await;
                let reply = control::recv_framed::<control::ConnectMsg>(&mut recv)
                    .await
                    .unwrap();
                assert!(
                    matches!(reply, control::ConnectMsg::Denied { .. }),
                    "{reply:?}"
                );
                recv.read_to_end(0).await.unwrap();
                server.await.unwrap();
                conn.close(0u32.into(), b"done");
                assert!(service.pending_connects.is_empty());
                if !block {
                    let next_server = tokio::spawn({
                        let service = Arc::clone(&service);
                        let receiver = receiver.clone();
                        async move {
                            let conn = receiver.accept().await.unwrap().await.unwrap();
                            service.accept_connect_request(conn).await;
                        }
                    });
                    let conn = transport::connect_to_peer_with_alpn(
                        &requester,
                        receiver.id(),
                        transport::CONNECT_ALPN,
                    )
                    .await
                    .unwrap();
                    let (mut send, mut recv) = conn.open_bi().await.unwrap();
                    control::send_framed(
                        &mut send,
                        &control::ConnectMsg::Request {
                            from_identity: requester.id(),
                            from_endpoint: requester.id(),
                            hostname: Some("tablet".into()),
                        },
                    )
                    .await
                    .unwrap();
                    let reply = control::recv_framed::<control::ConnectMsg>(&mut recv)
                        .await
                        .unwrap();
                    assert_eq!(reply, control::ConnectMsg::Pending);
                    conn.close(0u32.into(), b"done");
                    next_server.await.unwrap();
                }
                requester.close().await;
                receiver.close().await;
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn protocol_reply_invalid_invite_reports_refusal() {
            let env = TestConfigDir::new();
            let lookup = iroh::address_lookup::memory::MemoryLookup::new();
            let requester = loopback_endpoint(lookup.clone()).await;
            let (receiver, inbox) = receiving_service(env.dir.path()).await;
            lookup.add_endpoint_info(receiver.addr());
            let server = tokio::spawn({
                let receiver = receiver.clone();
                async move {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    inbox.accept_connect_request(conn).await;
                }
            });
            let conn = transport::connect_to_peer_with_alpn(
                &requester,
                receiver.id(),
                transport::INVITE_ALPN,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            control::send_framed(
                &mut send,
                &control::ConnectMsg::InviteOffer {
                    network: ipc::NetworkName::new("sample-net".into()),
                    code: invite_from(SecretKey::generate().public()),
                },
            )
            .await
            .unwrap();
            let reply = control::recv_framed::<control::ConnectMsg>(&mut recv)
                .await
                .unwrap();
            assert!(
                matches!(reply, control::ConnectMsg::Denied { reason } if reason.contains("coordinator"))
            );
            conn.close(0u32.into(), b"done");
            server.await.unwrap();
            requester.close().await;
            receiver.close().await;
        }
    }
}
