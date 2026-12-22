//! Admin (co-coordinator) handlers for `Daemon`: `admin_add`, `admin_cancel`,
//! `admin_list`, and the background delivery loop for queued grants.
//! Split out of `daemon/mod.rs`.

use super::super::*;

const ADMIN_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(35);
const ADMIN_RETRY_MIN: Duration = Duration::from_secs(30);
const ADMIN_RETRY_MAX: Duration = Duration::from_secs(10 * 60);

/// Holds an in-flight delivery claim for one `(network, identity)` pair and
/// releases it on drop.
struct AdminGrantClaim {
    in_flight: Arc<DashSet<(String, EndpointId)>>,
    key: (String, EndpointId),
}

impl Drop for AdminGrantClaim {
    fn drop(&mut self) {
        self.in_flight.remove(&self.key);
    }
}

fn format_peer_label(name: Option<&str>, identity: EndpointId) -> String {
    match name {
        Some(name) => format!("{name} ({})", identity.fmt_short()),
        None => identity.fmt_short().to_string(),
    }
}

fn alias_for_member(
    aliases: &std::collections::BTreeMap<String, String>,
    identity: EndpointId,
    user_identity: Option<EndpointId>,
) -> Option<String> {
    let dev = identity.to_string();
    let user = user_identity.map(|u| u.to_string());
    aliases
        .iter()
        .find(|(_, target)| {
            target.as_str() == dev || user.as_deref().is_some_and(|u| target.as_str() == u)
        })
        .map(|(alias, _)| alias.clone())
}

fn display_name_for_peer(
    members: &MemberList,
    aliases: &std::collections::BTreeMap<String, String>,
    identity: EndpointId,
) -> Option<String> {
    let member = members.get(&identity);
    let user_id = member.and_then(|m| m.user_identity);
    alias_for_member(aliases, identity, user_id).or_else(|| member.and_then(|m| m.hostname.clone()))
}

fn format_ambiguous_devices(members: &[&Member]) -> String {
    members
        .iter()
        .map(|m| format_peer_label(m.hostname.as_deref(), m.identity))
        .collect::<Vec<_>>()
        .join(", ")
}

impl NetworkRegistry {
    fn claim_admin_grant(&self, network: &str, identity: EndpointId) -> Option<AdminGrantClaim> {
        let key = (network.to_string(), identity);
        self.admin_grant_in_flight
            .insert(key.clone())
            .then(|| AdminGrantClaim {
                in_flight: Arc::clone(&self.admin_grant_in_flight),
                key,
            })
    }

    fn refresh_pending_admin_peer(&self, identity: EndpointId) {
        let still_pending = config::load().ok().is_some_and(|cfg| {
            cfg.networks
                .iter()
                .any(|net| net.pending_admins.contains(&identity))
        });
        if still_pending {
            self.pending_admin_peers.insert(identity);
        } else {
            self.pending_admin_peers.remove(&identity);
        }
    }

    /// Remove any queued admin grants for peers that left or were kicked from
    /// `network`.
    pub(crate) fn drop_pending_admins(&self, network: &str, removed: &[EndpointId]) {
        if removed.is_empty() {
            return;
        }
        let mut changed = false;
        let _ = config::update_network(network, |net| {
            let before = net.pending_admins.len();
            net.pending_admins.retain(|id| !removed.contains(id));
            changed = net.pending_admins.len() != before;
            Ok(())
        });
        if changed {
            for id in removed {
                self.refresh_pending_admin_peer(*id);
            }
        }
    }

    /// Resolve a target peer for `ray admin` within `network`. Accepts a
    /// hostname, qualified `.ray` name, local alias, mesh IPv6, full/short
    /// device id, or paired user id (when it uniquely identifies one device on
    /// this network).
    fn resolve_admin_target(
        &self,
        network: &str,
        peer: &str,
    ) -> std::result::Result<EndpointId, String> {
        let Some(selector) = network_registry::peer_selector_for_network(network, peer) else {
            return Err(format!("could not resolve member '{peer}' on '{network}'"));
        };
        let Some(handle) = self.networks.get(network) else {
            return Err(format!("network '{network}' not active"));
        };
        if selector == "self" {
            return Ok(self.transport.endpoint.id());
        }
        let aliases = config::load_network(network)
            .ok()
            .flatten()
            .map(|net| net.aliases)
            .unwrap_or_default();

        let state = handle.state.read().unwrap();
        let members = &state.group.members;

        let hostname_matches: Vec<EndpointId> = members
            .iter()
            .filter(|m| m.hostname.as_deref() == Some(selector))
            .map(|m| m.identity)
            .collect();
        match hostname_matches.as_slice() {
            [identity] => {
                // Members pick their hostnames, so a name that is also
                // another's alias or id must not decide who gets the key.
                let aliased = aliases
                    .get(selector)
                    .and_then(|id| id.parse::<EndpointId>().ok());
                let names_another = members.iter().any(|m| {
                    m.identity != *identity
                        && (aliased.is_some_and(|id| m.matches_identity(id))
                            || (selector.len() >= MIN_ID_SELECTOR
                                && [Some(m.identity), m.user_identity]
                                    .iter()
                                    .flatten()
                                    .any(|id| id.to_string().starts_with(selector))))
                });
                if names_another {
                    return Err(format!(
                        "'{peer}' is one member's hostname and also names another on '{network}'; specify the full device id"
                    ));
                }
                return Ok(*identity);
            }
            [] => {}
            _ => {
                return Err(format!(
                    "multiple members share hostname '{selector}' on '{network}'; specify a device id"
                ));
            }
        }

        if let Ok(v6) = selector.parse::<Ipv6Addr>()
            && let Some(m) = members.iter().find(|m| derive_ipv6(&m.identity) == v6)
        {
            return Ok(m.identity);
        }

        if let Ok(id) = selector.parse::<EndpointId>() {
            let matched = members.members_matching_identity(id);
            match matched.as_slice() {
                [member] => return Ok(member.identity),
                [] => {}
                many => {
                    return Err(format!(
                        "'{peer}' matches multiple devices on '{network}' ({}); specify a device hostname or id",
                        format_ambiguous_devices(many)
                    ));
                }
            }
        }

        if let Some(aliased) = aliases.get(selector)
            && let Ok(id) = aliased.parse::<EndpointId>()
        {
            let matched = members.members_matching_identity(id);
            return match matched.as_slice() {
                [member] => Ok(member.identity),
                [] => Err(format!(
                    "alias '{selector}' ({}) is not a member of '{network}'",
                    id.fmt_short()
                )),
                many => Err(format!(
                    "alias '{selector}' matches multiple devices on '{network}' ({}); specify a device hostname or id",
                    format_ambiguous_devices(many)
                )),
            };
        }

        if let Some(identity) = members.resolve_peer_prefix(selector) {
            return Ok(identity);
        }

        Err(format!("could not resolve member '{peer}' on '{network}'"))
    }

    fn peer_label_in_network(&self, network: &str, identity: EndpointId) -> String {
        let aliases = config::load_network(network)
            .ok()
            .flatten()
            .map(|net| net.aliases)
            .unwrap_or_default();
        let name = self.networks.get(network).and_then(|handle| {
            let state = handle.state.read().unwrap();
            display_name_for_peer(&state.group.members, &aliases, identity)
        });
        format_peer_label(name.as_deref(), identity)
    }

    /// Coordinator-only: grant the per-network secret key to a member over an
    /// authenticated mesh stream, making it a co-coordinator (can publish /
    /// suggest firewall rules). If the member is currently connected, delivers
    /// immediately; otherwise queues the grant durably and returns right away
    /// so it is delivered asynchronously as soon as a connection is established.
    pub(crate) async fn admin_add(&self, network: &str, peer: &str) -> IpcMessage {
        let (net_pubkey, net_secret_key) = match self.networks.get(network) {
            Some(h) => {
                let Some(key) = h.state.read().unwrap().network_secret_key.clone() else {
                    return ipc_err(
                        "only a coordinator (network key holder) can grant admin".to_string(),
                    );
                };
                (h.network_key, key)
            }
            None => {
                return ipc_err(format!("network '{network}' not active"));
            }
        };

        let identity = match self.resolve_admin_target(network, peer) {
            Ok(id) => id,
            Err(message) => return ipc_err(message),
        };

        if identity == self.transport.endpoint.id() {
            return IpcMessage::Ok {
                message: format!("this device is already a coordinator on '{network}'"),
            };
        }

        let label = self.peer_label_in_network(network, identity);

        let is_roster_coordinator = self.networks.get(network).is_some_and(|h| {
            h.state
                .read()
                .unwrap()
                .group
                .members
                .get(&identity)
                .is_some_and(|m| m.is_coordinator)
        });

        let mut already_admin = false;
        let mut already_queued = false;
        let queued = config::update_network(network, |net| {
            if is_roster_coordinator
                && net.admins.contains(&identity)
                && !net.pending_admins.contains(&identity)
            {
                already_admin = true;
                return Ok(());
            }
            if net.pending_admins.contains(&identity) {
                already_queued = true;
            } else {
                net.pending_admins.push(identity);
            }
            Ok(())
        });
        match queued {
            Ok(Some(_)) => {}
            Ok(None) => return ipc_err(format!("network '{network}' not found")),
            Err(error) => {
                return ipc_err(format!("failed to queue admin grant: {error}"));
            }
        }
        if already_admin {
            return IpcMessage::Ok {
                message: format!("{label} is already an admin on '{network}'"),
            };
        }
        self.pending_admin_peers.insert(identity);

        // If a live mesh connection to this peer on `network` already exists,
        // deliver now; otherwise wake the background worker to dial/wait for
        // reconnection and return immediately.
        let live_conn = self
            .peers
            .peers_for_network_with_conn(network)
            .into_iter()
            .find(|(id, _, _)| *id == identity)
            .map(|(_, _, c)| c);

        if let Some(conn) = live_conn {
            let Some(_claim) = self.claim_admin_grant(network, identity) else {
                return IpcMessage::Ok {
                    message: format!(
                        "admin grant for {label} on '{network}' is already in progress"
                    ),
                };
            };
            match send_admin_grant(&conn, net_pubkey, net_secret_key.to_bytes()).await {
                Ok(()) => return self.record_admin_grant(network, identity).await,
                Err(error) => {
                    tracing::warn!(
                        network = %network,
                        peer = %identity.fmt_short(),
                        error = %format!("{error:#}"),
                        "immediate admin grant failed; keeping queued for delivery on reconnect"
                    );
                }
            }
        }

        self.admin_grant_nudge.notify_one();
        let message = if already_queued {
            format!(
                "admin grant for {label} on '{network}' is already queued (will deliver when connected)"
            )
        } else {
            format!("queued admin grant for {label} on '{network}' (will deliver when connected)")
        };
        IpcMessage::Ok { message }
    }

    /// Coordinator-only: cancel a queued admin grant before it is delivered.
    pub(crate) fn admin_cancel(&self, network: &str, peer: &str) -> IpcMessage {
        match self.networks.get(network) {
            Some(h) if h.state.read().unwrap().network_secret_key.is_some() => {}
            Some(_) => {
                return ipc_err(
                    "only a coordinator (network key holder) can cancel a queued admin grant",
                );
            }
            None => return ipc_err(format!("network '{network}' not active")),
        }

        let net_cfg = match config::load_network(network) {
            Ok(Some(net)) => net,
            Ok(None) => return ipc_err(format!("network '{network}' not found")),
            Err(error) => return ipc_err(format!("failed to load network config: {error}")),
        };

        let identity = match self.resolve_admin_target(network, peer) {
            Ok(id) => id,
            Err(err) => {
                // Allow cancelling by full id, local alias, or unique short prefix
                // even if the peer is no longer on the roster.
                let selector =
                    network_registry::peer_selector_for_network(network, peer).unwrap_or(peer);
                let alias_id = net_cfg
                    .aliases
                    .get(selector)
                    .and_then(|id| id.parse::<EndpointId>().ok());
                let direct_id = selector.parse::<EndpointId>().ok().or(alias_id);
                let matched: Vec<EndpointId> = net_cfg
                    .pending_admins
                    .iter()
                    .copied()
                    .filter(|pending| match direct_id {
                        Some(id) => *pending == id,
                        None => pending.to_string().starts_with(selector),
                    })
                    .collect();
                match matched.as_slice() {
                    [id] => *id,
                    _ => return ipc_err(err),
                }
            }
        };

        let label = self.peer_label_in_network(network, identity);
        let mut removed = false;
        let mut already_delivered = false;
        match config::update_network(network, |net| {
            let before = net.pending_admins.len();
            net.pending_admins.retain(|id| *id != identity);
            removed = net.pending_admins.len() != before;
            already_delivered = net.admins.contains(&identity);
            Ok(())
        }) {
            Ok(Some(_)) => {}
            Ok(None) => return ipc_err(format!("network '{network}' not found")),
            Err(error) => return ipc_err(format!("failed to update network config: {error}")),
        }

        if removed {
            self.refresh_pending_admin_peer(identity);
            IpcMessage::Ok {
                message: format!("cancelled queued admin grant for {label} on '{network}'"),
            }
        } else if already_delivered {
            ipc_err(format!(
                "{label} has already been granted the network key on '{network}' (cannot be cancelled)"
            ))
        } else {
            ipc_err(format!("no queued admin grant for {label} on '{network}'"))
        }
    }

    /// Persist a grant the peer has already saved: mark it coordinator in the
    /// roster, record it in `net.admins`, clear it from `net.pending_admins`,
    /// and store/publish the updated group blob.
    async fn commit_admin_grant_state(
        &self,
        network: &str,
        identity: EndpointId,
    ) -> std::result::Result<(), String> {
        // Publish the grantee as a coordinator in the signed group blob so
        // joiners can discover co-coordinators to dial.
        {
            let Some(handle) = self.networks.get(network) else {
                return Err(format!("network '{network}' not active"));
            };
            let mut s = handle.state.write().unwrap();
            crate::membership::mark_coordinator(&mut s.group.members, &identity);
            s.refresh_snapshot();
        }

        // Record the grant locally (coordinator's record; not verifiable) and
        // clear any queued entry for this peer.
        let saved = config::update_network(network, |net| {
            if !net.admins.contains(&identity) {
                net.admins.push(identity);
            }
            net.pending_admins.retain(|id| *id != identity);
            Ok(())
        });
        match saved {
            Ok(Some(_)) => {
                self.refresh_pending_admin_peer(identity);
            }
            Ok(None) => {
                return Err(
                    "peer saved the network key, but the local network config was deleted"
                        .to_string(),
                );
            }
            Err(error) => {
                return Err(format!(
                    "peer saved the network key, but recording the grant failed: {error}"
                ));
            }
        }
        if !self.store_and_publish_group(network).await {
            return Err(unsaved_snapshot_error(network).to_string());
        }
        Ok(())
    }

    /// Record a grant the peer has already saved: mark it coordinator, add it
    /// to the local admin list, then publish and wait for confirmation. The
    /// admin list is written before the publish result is checked, since the
    /// peer holds the key either way.
    async fn record_admin_grant(&self, network: &str, identity: EndpointId) -> IpcMessage {
        let mut publications = self.records_published.subscribe();
        if let Err(message) = self.commit_admin_grant_state(network, identity).await {
            return ipc_err(message);
        }
        // A caller can stop this coordinator as soon as the handoff succeeds.
        // Confirm publication first so a restart uses the live signed roster
        // instead of restoring this grant as an unpublished local snapshot.
        let publication = tokio::time::timeout(ADMIN_PUBLICATION_TIMEOUT, async {
            loop {
                let net = config::load_network(network)?.context("network was deleted")?;
                if net.last_group_hash_published {
                    return Ok::<_, anyhow::Error>(());
                }
                publications.changed().await?;
            }
        })
        .await
        .context("timed out waiting for the signed network record")
        .and_then(|result| result);
        if let Err(error) = publication {
            return ipc_err(format!(
                "peer saved the network key, but confirming publication of the grant failed: {error:#}"
            ));
        }
        let label = self.peer_label_in_network(network, identity);
        IpcMessage::Ok {
            message: format!("granted network key to {label}"),
        }
    }

    /// Background worker that drains queued admin grants whenever a peer
    /// connects, a grant is queued, a coordinator network restores, or on a
    /// gentle exponential backoff while any grants remain pending.
    pub(crate) async fn run_pending_admin_grants(self: Arc<Self>) {
        let nudge = Arc::clone(&self.admin_grant_nudge);
        let mut wait = ADMIN_RETRY_MIN;
        loop {
            let left = self.attempt_pending_admin_grants().await;
            let pause = async {
                if left {
                    tokio::time::sleep(wait).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = self.shutdown_token.cancelled() => return,
                _ = nudge.notified() => {
                    wait = ADMIN_RETRY_MIN;
                }
                _ = pause => {
                    wait = (wait * 2).min(ADMIN_RETRY_MAX);
                }
            }
        }
    }

    /// One pass over every saved network's queued admin grants. Delivers to
    /// currently-connected peers first so an offline peer's dial timeout never
    /// delays a peer that just connected; then dials disconnected peers once.
    /// Returns whether any queued grants remain.
    pub(crate) async fn attempt_pending_admin_grants(self: &Arc<Self>) -> bool {
        let networks = match config::load() {
            Ok(cfg) => cfg.networks,
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "could not read saved networks for pending admin grants");
                return false;
            }
        };

        let mut all_pending_peers: HashSet<EndpointId> = HashSet::new();
        let mut work: Vec<(String, Vec<EndpointId>)> = Vec::new();
        for net in networks {
            if !net.pending_admins.is_empty() {
                all_pending_peers.extend(net.pending_admins.iter().copied());
                work.push((net.name, net.pending_admins));
            }
        }
        for peer in &all_pending_peers {
            self.pending_admin_peers.insert(*peer);
        }
        self.pending_admin_peers
            .retain(|peer| all_pending_peers.contains(peer));

        if work.is_empty() {
            return false;
        }

        let mut left = false;
        let mut ready: Vec<(String, EndpointId, EndpointId, SecretKey, Connection)> = Vec::new();
        let mut to_dial: Vec<(String, EndpointId, EndpointId, SecretKey)> = Vec::new();

        for (network, pending_ids) in work {
            let (net_pubkey, net_secret_key, roster) = match self.networks.get(&network) {
                Some(handle) => {
                    let s = handle.state.read().unwrap();
                    let Some(key) = s.network_secret_key.clone() else {
                        continue;
                    };
                    (handle.network_key, key, s.roster())
                }
                None => {
                    // Network may still be restoring; keep waiting.
                    left = true;
                    continue;
                }
            };

            let live_conns: HashMap<EndpointId, Connection> = self
                .peers
                .peers_for_network_with_conn(&network)
                .into_iter()
                .map(|(id, _, conn)| (id, conn))
                .collect();

            for identity in pending_ids {
                let Some(member) = roster.get(&identity) else {
                    // Peer is no longer a member (kicked or left): drop the
                    // queued grant so a removed peer can never receive the key.
                    tracing::info!(
                        network = %network,
                        peer = %identity.fmt_short(),
                        "dropping queued admin grant for peer no longer in roster"
                    );
                    self.drop_pending_admins(&network, &[identity]);
                    continue;
                };
                if member.is_coordinator {
                    // Already promoted (for example by another co-coordinator):
                    // record locally and clear the queue entry.
                    tracing::info!(
                        network = %network,
                        peer = %identity.fmt_short(),
                        "peer is already a coordinator; clearing queued admin grant"
                    );
                    let _ = config::update_network(&network, |net| {
                        if !net.admins.contains(&identity) {
                            net.admins.push(identity);
                        }
                        net.pending_admins.retain(|id| *id != identity);
                        Ok(())
                    });
                    self.refresh_pending_admin_peer(identity);
                    continue;
                }

                if let Some(conn) = live_conns.get(&identity) {
                    ready.push((
                        network.clone(),
                        identity,
                        net_pubkey,
                        net_secret_key.clone(),
                        conn.clone(),
                    ));
                } else {
                    to_dial.push((
                        network.clone(),
                        identity,
                        net_pubkey,
                        net_secret_key.clone(),
                    ));
                }
            }
        }

        // First deliver to every peer that already has a live connection.
        for (network, identity, net_pubkey, net_secret_key, conn) in ready {
            if !self
                .deliver_queued_admin_grant(&network, identity, net_pubkey, &net_secret_key, &conn)
                .await
            {
                left = true;
            }
        }

        // Then attempt one dial for each disconnected peer with a queued grant.
        // Race each dial against `admin_grant_nudge` so a peer that dials in
        // (calling `register_peer_conn`) is not stuck waiting out a dial timeout.
        for (network, identity, net_pubkey, net_secret_key) in to_dial {
            if self.shutdown_token.is_cancelled() {
                return true;
            }
            let existing = self
                .peers
                .peers_for_network_with_conn(&network)
                .into_iter()
                .find(|(id, _, _)| *id == identity)
                .map(|(_, _, c)| c);
            let conn = if let Some(conn) = existing {
                conn
            } else {
                let targets = [DialTarget {
                    network: network.clone(),
                    network_key: net_pubkey,
                }];
                let nudged = tokio::select! {
                    _ = self.shutdown_token.cancelled() => return true,
                    _ = self.admin_grant_nudge.notified() => true,
                    _ = self.dial_peer_once(identity, &targets) => false,
                };
                let live = self
                    .peers
                    .peers_for_network_with_conn(&network)
                    .into_iter()
                    .find(|(id, _, _)| *id == identity)
                    .map(|(_, _, c)| c);
                match live {
                    Some(conn) => conn,
                    None => {
                        if nudged {
                            // Preserve the wakeup so the outer loop re-runs
                            // immediately for whichever peer just connected.
                            self.admin_grant_nudge.notify_one();
                        }
                        left = true;
                        continue;
                    }
                }
            };
            if !self
                .deliver_queued_admin_grant(&network, identity, net_pubkey, &net_secret_key, &conn)
                .await
            {
                left = true;
            }
        }

        left
    }

    async fn deliver_queued_admin_grant(
        &self,
        network: &str,
        identity: EndpointId,
        net_pubkey: EndpointId,
        net_secret_key: &SecretKey,
        conn: &Connection,
    ) -> bool {
        let Some(_claim) = self.claim_admin_grant(network, identity) else {
            return false;
        };
        // Re-check config and roster under the claim so a cancelled grant or a
        // freshly kicked peer cannot race past us.
        let still_queued = config::load_network(network)
            .ok()
            .flatten()
            .is_some_and(|net| net.pending_admins.contains(&identity));
        if !still_queued {
            return true;
        }
        let still_member = self
            .networks
            .get(network)
            .is_some_and(|h| h.state.read().unwrap().group.members.is_member(&identity));
        if !still_member {
            self.drop_pending_admins(network, &[identity]);
            return true;
        }

        if let Err(error) = send_admin_grant(conn, net_pubkey, net_secret_key.to_bytes()).await {
            tracing::debug!(
                network = %network,
                peer = %identity.fmt_short(),
                error = %format!("{error:#}"),
                "queued admin grant delivery failed; will retry"
            );
            return false;
        }

        match self.commit_admin_grant_state(network, identity).await {
            Ok(()) => {
                tracing::info!(
                    network = %network,
                    peer = %identity.fmt_short(),
                    "delivered queued admin grant"
                );
                true
            }
            Err(reply) => {
                tracing::warn!(
                    network = %network,
                    peer = %identity.fmt_short(),
                    ?reply,
                    "peer saved queued admin grant, but local publication step reported an error"
                );
                // Peer already holds the key; if `pending_admins` was cleared,
                // don't keep retrying delivery.
                !config::load_network(network)
                    .ok()
                    .flatten()
                    .is_some_and(|net| net.pending_admins.contains(&identity))
            }
        }
    }

    /// List this network's key-holders: the local node (if it holds the key),
    /// every identity it has granted the key to (`ray admin add`), and any
    /// queued grants awaiting delivery.
    pub(crate) fn admin_list(&self, network: &str) -> IpcMessage {
        let self_id = self.transport.endpoint.id();
        let mut admins = Vec::new();
        let (self_holds_key, roster) = match self.networks.get(network) {
            Some(h) => {
                let s = h.state.read().unwrap();
                (s.network_secret_key.is_some(), s.roster())
            }
            None => (false, MemberList::new()),
        };
        let net_cfg = config::load_network(network).ok().flatten();
        let aliases = net_cfg
            .as_ref()
            .map(|n| n.aliases.clone())
            .unwrap_or_default();

        let name_for = |id: EndpointId| display_name_for_peer(&roster, &aliases, id);

        if self_holds_key {
            let self_name =
                name_for(self_id).or_else(|| net_cfg.as_ref().and_then(|n| n.my_hostname.clone()));
            admins.push(ipc::AdminInfo {
                short_id: self_id.fmt_short().to_string(),
                self_node: true,
                pending: false,
                hostname: self_name,
            });
        }
        if let Some(net) = net_cfg {
            for id in &net.admins {
                if *id == self_id {
                    continue;
                }
                admins.push(ipc::AdminInfo {
                    short_id: id.fmt_short().to_string(),
                    self_node: false,
                    pending: false,
                    hostname: name_for(*id),
                });
            }
            for id in &net.pending_admins {
                if *id == self_id || net.admins.contains(id) {
                    continue;
                }
                admins.push(ipc::AdminInfo {
                    short_id: id.fmt_short().to_string(),
                    self_node: false,
                    pending: true,
                    hostname: name_for(*id),
                });
            }
        }
        if !self_holds_key && admins.is_empty() {
            return ipc_err(format!(
                "network '{network}' not found or not a coordinator"
            ));
        }
        IpcMessage::AdminListResponse { admins }
    }
}

/// A grant succeeds only after its recipient durably saves the key.
async fn send_admin_grant(
    conn: &Connection,
    network_pubkey: EndpointId,
    secret_key: [u8; 32],
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut send, mut recv) = conn.open_bi().await.context("open admin grant stream")?;
        control::send_msg(&mut send, Some(network_pubkey), &ControlMsg::AdminGrant {
            network_pubkey,
            secret_key,
        }).await.context("send admin grant")?;
        let response = control::recv_msg(&mut recv).await
            .context("peer did not acknowledge saving the admin grant (update the peer if it runs an older build)")?;
        match response {
            ControlMsg::AdminGrantResult { network_pubkey: received, error } => {
                anyhow::ensure!(received == network_pubkey, "admin grant reply names a different network");
                if let Some(error) = error {
                    anyhow::bail!("peer refused admin grant: {error}");
                }
                Ok(())
            }
            _ => anyhow::bail!("peer did not acknowledge the admin grant"),
        }
    }).await.context("timed out waiting for the peer to save the admin grant")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::RelayMode;
    use iroh::endpoint::presets;

    async fn grant_reply(reply: Option<ControlMsg>) -> Result<()> {
        let alpn = transport::mesh_alpn();
        let recipient = Endpoint::builder(presets::N0)
            .alpns(vec![alpn.clone()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let sender = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let network_key = SecretKey::from([7; 32]);
        let expected_network = network_key.public();
        let accepting = {
            let recipient = recipient.clone();
            tokio::spawn(async move {
                let incoming = recipient.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = incoming.accept_bi().await.unwrap();
                assert!(matches!(
                    control::recv_msg(&mut recv).await.unwrap(),
                    ControlMsg::AdminGrant { .. }
                ));
                if let Some(reply) = reply {
                    control::send_msg(&mut send, Some(expected_network), &reply)
                        .await
                        .unwrap();
                }
                incoming
            })
        };
        let connection = sender.connect(recipient.addr(), &alpn).await.unwrap();
        let result =
            send_admin_grant(&connection, network_key.public(), network_key.to_bytes()).await;
        let _incoming = accepting.await.unwrap();
        sender.close().await;
        recipient.close().await;
        result
    }

    #[tokio::test]
    async fn admin_grant_requires_successful_persistence_reply() {
        let network_pubkey = SecretKey::from([7; 32]).public();
        grant_reply(Some(ControlMsg::AdminGrantResult {
            network_pubkey,
            error: None,
        }))
        .await
        .unwrap();
        let error = grant_reply(Some(ControlMsg::AdminGrantResult {
            network_pubkey,
            error: Some("could not save network key".into()),
        }))
        .await
        .unwrap_err();
        assert!(error.to_string().contains("could not save network key"));
    }

    #[tokio::test]
    async fn admin_grant_rejects_a_reply_for_another_network() {
        let error = grant_reply(Some(ControlMsg::AdminGrantResult {
            network_pubkey: SecretKey::from([8; 32]).public(),
            error: None,
        }))
        .await
        .unwrap_err();
        assert!(error.to_string().contains("different network"));
    }

    /// A grant the peer saved is recorded even when the snapshot cannot be
    /// saved. The admin list used to skip it while the peer held the key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn a_grant_is_recorded_when_the_snapshot_cannot_be_saved() {
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;
        let grantee = SecretKey::generate().public();
        {
            let handle = daemon.registry.networks.get("home").unwrap();
            let mut s = handle.state.write().unwrap();
            // The recovery pointer goes to a network with no config, so the
            // snapshot commit fails while "home" itself stays writable.
            s.network_name = Some("elsewhere".to_string());
        }

        let reply = daemon.registry.record_admin_grant("home", grantee).await;
        assert!(matches!(reply, IpcMessage::Error { .. }), "{reply:?}");
        let net = config::load_network("home").unwrap().unwrap();
        assert!(net.admins.contains(&grantee));
        daemon.shutdown_and_close().await;
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn admin_grant_waits_for_the_signed_roster_to_publish() {
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;
        let grantee = SecretKey::generate().public();
        daemon
            .registry
            .networks
            .get("home")
            .unwrap()
            .state
            .write()
            .unwrap()
            .group
            .members
            .add(crate::membership::Member {
                identity: grantee,
                is_coordinator: false,
                hostname: None,
                user_identity: None,
                device_cert: None,
                last_seen: None,
                exit_node: false,
                exit_families: crate::membership::ExitFamilies::Neither,
            });

        relay.fail.store(true, Ordering::Relaxed);
        let grant = daemon.registry.record_admin_grant("home", grantee);
        tokio::pin!(grant);
        let pending = async {
            let mut poll = tokio::time::interval(Duration::from_millis(10));
            loop {
                poll.tick().await;
                if !config::load_network("home")
                    .unwrap()
                    .unwrap()
                    .last_group_hash_published
                {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            reply = &mut grant => panic!("grant returned before publication: {reply:?}"),
            observed = tokio::time::timeout(Duration::from_secs(5), pending) => observed.unwrap(),
        }

        relay.fail.store(false, Ordering::Relaxed);
        let reply = tokio::time::timeout(Duration::from_secs(10), grant)
            .await
            .unwrap();
        assert!(matches!(reply, IpcMessage::Ok { .. }), "{reply:?}");
        let net = config::load_network("home").unwrap().unwrap();
        assert!(net.last_group_hash_published);

        relay.fail.store(true, Ordering::Relaxed);
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            daemon.registry.record_admin_grant("home", grantee),
        )
        .await
        .unwrap();
        assert!(matches!(reply, IpcMessage::Ok { .. }), "{reply:?}");
        assert!(
            config::load_network("home")
                .unwrap()
                .unwrap()
                .last_group_hash_published
        );
        daemon.shutdown_and_close().await;
    }

    #[tokio::test]
    async fn admin_grant_without_an_acknowledgement_reports_failure() {
        let error = grant_reply(None).await.unwrap_err();
        assert!(error.to_string().contains("did not acknowledge"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn admin_add_queues_offline_peer_by_alias_and_delivers_on_connect() {
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;

        let alpn = transport::mesh_alpn();
        let peer_secret = SecretKey::generate();
        let peer_id = peer_secret.public();
        let net_pubkey = daemon.registry.networks.get("home").unwrap().network_key;
        let expected_secret = daemon
            .registry
            .networks
            .get("home")
            .unwrap()
            .state
            .read()
            .unwrap()
            .network_secret_key
            .clone()
            .unwrap()
            .to_bytes();

        daemon
            .registry
            .networks
            .get("home")
            .unwrap()
            .state
            .write()
            .unwrap()
            .group
            .members
            .add(crate::membership::Member {
                identity: peer_id,
                is_coordinator: false,
                hostname: Some("laptop".into()),
                user_identity: None,
                device_cert: None,
                last_seen: None,
                exit_node: false,
                exit_families: crate::membership::ExitFamilies::Neither,
            });
        let alias_reply = daemon
            .registry
            .set_alias("home", &peer_id.to_string(), "alice-laptop");
        assert!(
            matches!(alias_reply, IpcMessage::Ok { .. }),
            "{alias_reply:?}"
        );
        assert_eq!(
            daemon
                .registry
                .resolve_peer_in_network("home", "alice-laptop"),
            Some(peer_id)
        );

        // Queue while the peer is offline using its local alias.
        let reply = daemon.registry.admin_add("home", "alice-laptop").await;
        match &reply {
            IpcMessage::Ok { message } => assert!(message.contains("queued"), "{message}"),
            other => panic!("expected queued ok, got {other:?}"),
        }
        let net = config::load_network("home").unwrap().unwrap();
        assert_eq!(net.pending_admins, vec![peer_id]);
        assert!(net.admins.is_empty());

        // `admin list` shows the queued entry as pending with its alias.
        match daemon.registry.admin_list("home") {
            IpcMessage::AdminListResponse { admins } => {
                let pending = admins
                    .iter()
                    .find(|a| a.short_id == peer_id.fmt_short().to_string())
                    .expect("queued admin in list");
                assert!(pending.pending);
                assert_eq!(pending.hostname.as_deref(), Some("alice-laptop"));
            }
            other => panic!("unexpected admin_list reply: {other:?}"),
        }

        // Re-running `admin add` while queued is idempotent.
        let again = daemon.registry.admin_add("home", "alice-laptop").await;
        match &again {
            IpcMessage::Ok { message } => assert!(message.contains("already queued"), "{message}"),
            other => panic!("expected already queued ok, got {other:?}"),
        }

        // Now bring the peer online and have it reconnect to the coordinator
        // with MeshHello; `handle_member_hello` -> `register_peer_conn` must
        // wake the background worker and deliver the queued grant on that link.
        let peer_endpoint = Endpoint::builder(presets::N0)
            .secret_key(peer_secret)
            .alpns(vec![alpn.clone()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let peer_conn = peer_endpoint
            .connect(daemon.registry.transport.endpoint.addr(), &alpn)
            .await
            .unwrap();
        let (mut hello_send, mut hello_recv) = peer_conn.open_bi().await.unwrap();
        control::send_msg(
            &mut hello_send,
            Some(net_pubkey),
            &ControlMsg::MeshHello {
                identity: peer_id,
                hostname: Some("laptop".into()),
                device_cert: None,
            },
        )
        .await
        .unwrap();
        let welcome =
            tokio::time::timeout(Duration::from_secs(10), control::recv_msg(&mut hello_recv))
                .await
                .expect("coordinator replied to MeshHello")
                .unwrap();
        assert!(
            matches!(welcome, ControlMsg::Welcome { .. }),
            "expected Welcome, got {welcome:?}"
        );

        let (delivered_tx, delivered_rx) = tokio::sync::oneshot::channel();
        let peer_accept = {
            let peer_conn = peer_conn.clone();
            tokio::spawn(async move {
                loop {
                    let (mut send, mut recv) = peer_conn.accept_bi().await.unwrap();
                    let msg = control::recv_msg(&mut recv).await.unwrap();
                    if let ControlMsg::AdminGrant {
                        network_pubkey,
                        secret_key,
                    } = msg
                    {
                        assert_eq!(network_pubkey, net_pubkey);
                        assert_eq!(secret_key, expected_secret);
                        control::send_msg(
                            &mut send,
                            Some(net_pubkey),
                            &ControlMsg::AdminGrantResult {
                                network_pubkey: net_pubkey,
                                error: None,
                            },
                        )
                        .await
                        .unwrap();
                        let _ = delivered_tx.send(());
                        break;
                    }
                }
            })
        };

        tokio::time::timeout(Duration::from_secs(10), delivered_rx)
            .await
            .expect("queued admin grant delivered on connect")
            .unwrap();

        let finalized = tokio::time::timeout(Duration::from_secs(10), async {
            let mut poll = tokio::time::interval(Duration::from_millis(20));
            loop {
                poll.tick().await;
                let net = config::load_network("home").unwrap().unwrap();
                if net.admins.contains(&peer_id) && net.pending_admins.is_empty() {
                    break;
                }
            }
        })
        .await;
        assert!(finalized.is_ok(), "queued grant did not finalize in config");

        assert!(
            daemon
                .registry
                .networks
                .get("home")
                .unwrap()
                .state
                .read()
                .unwrap()
                .group
                .members
                .get(&peer_id)
                .unwrap()
                .is_coordinator
        );
        match daemon.registry.admin_list("home") {
            IpcMessage::AdminListResponse { admins } => {
                let delivered = admins
                    .iter()
                    .find(|a| a.short_id == peer_id.fmt_short().to_string())
                    .expect("delivered admin in list");
                assert!(!delivered.pending);
            }
            other => panic!("unexpected admin_list reply: {other:?}"),
        }

        peer_accept.await.unwrap();
        drop(peer_conn);
        peer_endpoint.close().await;
        daemon.shutdown_and_close().await;
    }

    /// Members pick their hostnames, so one could otherwise receive the key
    /// meant for another's short id or alias.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn admin_add_rejects_a_hostname_that_names_another_member() {
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        let _env = config::TestConfigDir::new();
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;

        let victim = SecretKey::generate().public();
        let by_id = SecretKey::generate().public();
        let by_alias = SecretKey::generate().public();
        let short = victim.fmt_short().to_string();
        {
            let handle = daemon.registry.networks.get("home").unwrap();
            let mut s = handle.state.write().unwrap();
            for (id, host) in [
                (victim, "victim"),
                (by_id, short.as_str()),
                (by_alias, "boss"),
            ] {
                s.group.members.add(crate::membership::Member {
                    hostname: Some(host.into()),
                    ..crate::membership::Member::for_test(id)
                });
            }
        }
        let _ = daemon
            .registry
            .set_alias("home", &victim.to_string(), "boss");

        for selector in [short.as_str(), "boss"] {
            let reply = daemon.registry.admin_add("home", selector).await;
            let IpcMessage::Error { message } = reply else {
                panic!("expected ambiguity error for '{selector}', got {reply:?}");
            };
            assert!(message.contains("full device id"), "{message}");
        }
        assert!(
            config::load_network("home")
                .unwrap()
                .unwrap()
                .pending_admins
                .is_empty()
        );
        daemon.shutdown_and_close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn admin_add_rejects_ambiguous_multi_device_alias_and_cancel_works() {
        use crate::daemon::mesh::destruction::tests::{Relay, create};

        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;

        let user_id = SecretKey::generate().public();
        let laptop = SecretKey::generate().public();
        let phone = SecretKey::generate().public();
        {
            let handle = daemon.registry.networks.get("home").unwrap();
            let mut s = handle.state.write().unwrap();
            for (id, host) in [(laptop, "laptop"), (phone, "phone")] {
                s.group.members.add(crate::membership::Member {
                    identity: id,
                    is_coordinator: false,
                    hostname: Some(host.into()),
                    user_identity: Some(user_id),
                    device_cert: None,
                    last_seen: None,
                    exit_node: false,
                    exit_families: crate::membership::ExitFamilies::Neither,
                });
            }
        }
        let _ = daemon
            .registry
            .set_alias("home", &user_id.to_string(), "alice");

        // Ambiguous user alias must not pick an arbitrary device.
        let err = daemon.registry.admin_add("home", "alice").await;
        match err {
            IpcMessage::Error { message } => {
                assert!(message.contains("multiple devices"), "{message}");
                assert!(message.contains("laptop"), "{message}");
                assert!(message.contains("phone"), "{message}");
            }
            other => panic!("expected ambiguity error, got {other:?}"),
        }

        // Naming one device queues it; cancel removes it.
        let queued = daemon.registry.admin_add("home", "laptop").await;
        assert!(matches!(queued, IpcMessage::Ok { .. }), "{queued:?}");
        assert!(
            config::load_network("home")
                .unwrap()
                .unwrap()
                .pending_admins
                .contains(&laptop)
        );

        let cancelled = daemon.registry.admin_cancel("home", "laptop");
        assert!(matches!(cancelled, IpcMessage::Ok { .. }), "{cancelled:?}");
        assert!(
            config::load_network("home")
                .unwrap()
                .unwrap()
                .pending_admins
                .is_empty()
        );
        assert!(!daemon.registry.pending_admin_peers.contains(&laptop));

        // Cancelling again errors.
        let missing = daemon.registry.admin_cancel("home", "laptop");
        assert!(matches!(missing, IpcMessage::Error { .. }), "{missing:?}");

        // Queued grant for a member later removed from the roster is dropped.
        let queued = daemon.registry.admin_add("home", "phone").await;
        assert!(matches!(queued, IpcMessage::Ok { .. }), "{queued:?}");
        daemon
            .registry
            .networks
            .get("home")
            .unwrap()
            .state
            .write()
            .unwrap()
            .group
            .members
            .remove(&phone);
        let left = daemon.registry.attempt_pending_admin_grants().await;
        assert!(!left);
        assert!(
            config::load_network("home")
                .unwrap()
                .unwrap()
                .pending_admins
                .is_empty()
        );

        daemon.shutdown_and_close().await;
    }
}
