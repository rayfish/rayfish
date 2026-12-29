//! Only a network key holder can mint, list or revoke invites, and other
//! coordinators are sent the hash of a secret, never the secret.

use super::super::*;

/// The undenied pending join request `selector` names (hostname or id), `None`
/// when nothing matches, `Err` when it is ambiguous.
fn pending_match(state: &NetworkState, selector: &str) -> Result<Option<EndpointId>, ()> {
    resolve_named_identity(
        selector,
        state
            .pending
            .iter()
            .filter(|(_, request)| !request.denied)
            .map(|(identity, request)| (*identity, request.hostname.clone())),
    )
}

impl Daemon {
    // Thin delegates kept for the ray-mobile FFI surface (a separate crate, so it
    // can only call public Daemon methods). The bodies live on NetworkRegistry.
    pub async fn invite_create(
        &self,
        network: &str,
        expires_secs: u64,
        hostname: Option<String>,
        reusable: bool,
    ) -> OpResult<CreatedInvite> {
        self.registry
            .invite_create(network, expires_secs, hostname, reusable)
            .await
    }

    pub fn list_requests(&self, network: &str) -> OpResult<Vec<ipc::PendingRequestInfo>> {
        self.registry.list_requests(network)
    }

    pub async fn accept_request(&self, network: &str, selector: &str) -> OpResult<Done> {
        self.registry.accept_request(network, selector).await
    }

    pub fn deny_request(&self, network: &str, selector: &str) -> OpResult<Done> {
        self.registry.deny_request(network, selector)
    }
}

impl NetworkRegistry {
    /// Part of the embedding API (used by `ray-mobile` and future embedders):
    pub async fn invite_create(
        &self,
        network: &str,
        expires_secs: u64,
        hostname: Option<String>,
        reusable: bool,
    ) -> OpResult<CreatedInvite> {
        if reusable {
            return self
                .reusable_key_create(network, expires_secs, hostname)
                .await;
        }
        let (net_pubkey, lock) = self.coordinator_handle(network)?;
        let bound = hostname.is_some();
        let minted = {
            let _guard = lock.lock().await;
            crate::invite::InviteStore::load(network)
                .and_then(|mut store| store.mint(Duration::from_secs(expires_secs), hostname))
        };
        let (secret, id) =
            minted.map_err(|e| OpError::msg(format!("failed to mint invite: {e:#}")))?;
        let code =
            crate::invite::encode_invite_code(&net_pubkey, &self.transport.endpoint.id(), &secret);
        // Gossip the new invite (hash only, never the secret) to other
        // coordinators so any of them can later redeem it. The wire field
        // carries the hex hash's UTF-8 bytes; receivers decode back to the
        // ledger's hex `String`.
        //
        // A hostname-bound invite is not shared: the message has no field for the
        // name, so another coordinator would let the holder pick any name. Only
        // this node can redeem it.
        let secret_hash = crate::invite::hash_secret(&secret);
        let expires = now_secs().saturating_add(expires_secs);
        if !bound && let Some(handle) = self.networks.get(network) {
            let members = handle.state.read().unwrap().roster();
            let me = self.transport.endpoint.id();
            let net_pubkey = handle.network_key;
            drop(handle);
            gossip_to_coordinators(
                &self.peers,
                network,
                net_pubkey,
                &members,
                me,
                &ControlMsg::InviteShare {
                    id: id.clone(),
                    secret_hash: secret_hash.into_bytes(),
                    expires,
                },
            )
            .await;
        }
        Ok(CreatedInvite {
            code,
            id,
            expires_secs,
        })
    }

    /// Mint a reusable join key: insert its hash into the signed blob and
    /// republish, so any network-key holder can admit. Authority is holding the
    /// network secret key (like firewall suggestions), not the `is_coordinator`
    /// flag. A reusable key cannot bind an authoritative hostname.
    pub(crate) async fn reusable_key_create(
        &self,
        network: &str,
        expires_secs: u64,
        hostname: Option<String>,
    ) -> OpResult<CreatedInvite> {
        if hostname.is_some() {
            return Err(OpError::msg(
                "a reusable key cannot bind a hostname (a multi-use key admits many \
                 machines); drop --hostname or omit --reusable",
            ));
        }
        let Some(h) = self.networks.get(network) else {
            return Err(OpError::msg(format!("network '{network}' not active")));
        };
        let has_key = h.state.read().unwrap().network_secret_key.is_some();
        let (state, dht_notify, net_pubkey) =
            (Arc::clone(&h.state), h.dht_notify.clone(), h.network_key);
        drop(h);
        if !has_key {
            return Err(OpError::msg(
                "only a coordinator (network key holder) can mint a reusable key",
            ));
        }
        let secret = crate::invite::generate_secret();
        let (hash, key) =
            crate::membership::ReusableKey::from_secret(&secret, now_secs(), expires_secs);
        let id = key.id.clone();
        {
            let mut s = state.write().unwrap();
            s.group.reusable_keys.insert(hash.clone(), key);
        }
        if !update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await {
            // The publisher retries whatever is live, so a key left in place
            // would be published later while its secret was never shown. Take
            // it back out. Its own commit may fail too; the publisher's retry
            // then picks up the state without it.
            {
                let mut s = state.write().unwrap();
                s.group.reusable_keys.remove(&hash);
            }
            let _ =
                update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await;
            return Err(unsaved_snapshot_error(network));
        }
        let code =
            crate::invite::encode_invite_code(&net_pubkey, &self.transport.endpoint.id(), &secret);
        Ok(CreatedInvite {
            code,
            id,
            expires_secs,
        })
    }

    pub(crate) async fn invite_list(&self, network: &str) -> IpcMessage {
        // Extract owned handles before any await (DashMap refs must not be held
        // across `.await`).
        let (lock, has_key, reusable) = {
            let Some(handle) = self.networks.get(network) else {
                return ipc_err(format!("network '{network}' not active"));
            };
            let s = handle.state.read().unwrap();
            (
                Arc::clone(&handle.invite_lock),
                s.network_secret_key.is_some(),
                s.group.reusable_keys.clone(),
            )
        };
        if !has_key {
            return ipc_err(format!(
                "only a coordinator (network key holder) can list invites for '{network}'"
            ));
        }
        let mut invites: Vec<ipc::InviteInfo> = Vec::new();
        // Single-use invites from the local ledger (present on the minting node;
        // a co-coordinator's ledger is simply empty).
        {
            let _guard = lock.lock().await;
            if let Ok(store) = crate::invite::InviteStore::load(network) {
                invites.extend(store.list().into_iter().map(|v| ipc::InviteInfo {
                    id: v.id,
                    status: v.status,
                    created: v.created,
                    expires: v.expires,
                    redeemer: v.redeemer,
                    hostname: v.hostname,
                    reusable: false,
                }));
            }
        }
        // Reusable keys from the signed blob, known to every network-key holder.
        let now = now_secs();
        invites.extend(reusable.values().map(|k| {
            let status = if k.revoked {
                "revoked"
            } else if now >= k.expires {
                "expired"
            } else {
                "active"
            };
            ipc::InviteInfo {
                id: k.id.clone(),
                status: status.to_string(),
                created: k.created,
                expires: k.expires,
                redeemer: None,
                hostname: None,
                reusable: true,
            }
        }));
        IpcMessage::InviteListResponse { invites }
    }

    pub(crate) async fn invite_revoke(&self, network: &str, id: &str) -> IpcMessage {
        let (state, dht_notify, lock, has_key) = {
            let Some(handle) = self.networks.get(network) else {
                return ipc_err(format!("network '{network}' not active"));
            };
            let has_key = handle.state.read().unwrap().network_secret_key.is_some();
            (
                Arc::clone(&handle.state),
                handle.dht_notify.clone(),
                Arc::clone(&handle.invite_lock),
                has_key,
            )
        };
        if !has_key {
            return ipc_err(format!(
                "only a coordinator (network key holder) can revoke invites for '{network}'"
            ));
        }
        // A reusable key lives in the signed blob: revoke it there and republish
        // so the revocation propagates to every admin.
        let revoked_reusable = {
            let mut s = state.write().unwrap();
            crate::membership::revoke_reusable(&mut s.group.reusable_keys, id).is_ok()
        };
        if revoked_reusable {
            // The revocation stays live even when it cannot be saved: undoing
            // it would let the key admit again. The publisher retries.
            let mut message = format!("revoked reusable key '{id}' (propagating to all admins)");
            if !update_snapshot_and_publish(&state, &self.transport.blob_store, &dht_notify).await {
                message = format!("{message}\n{}", unsaved_snapshot_warning(network));
            }
            return IpcMessage::Ok { message };
        }
        // Fall back to the local single-use invite ledger.
        let result = {
            let _guard = lock.lock().await;
            crate::invite::InviteStore::load(network).and_then(|mut store| store.revoke(id))
        };
        let revoked = match result {
            Ok(invite) => invite,
            Err(e) => return ipc_err(format!("{e:#}")),
        };
        let mut message = format!("revoked invite '{id}'");
        let (members, net_pubkey) = {
            let s = state.read().unwrap();
            (s.roster(), s.network_public_key)
        };
        let me = self.transport.endpoint.id();
        if !gossip_targets(&members, me).is_empty() {
            // Burning it is how the other coordinators already handle a spent
            // invite, so a revoke needs no message of its own.
            gossip_to_coordinators(
                &self.peers,
                network,
                net_pubkey,
                &members,
                me,
                &ControlMsg::InviteUsed {
                    secret_hash: revoked.secret_hash.into_bytes(),
                },
            )
            .await;
            // A hostname-bound invite was never shared.
            if revoked.hostname.is_none() {
                message.push_str(
                    "\nanother coordinator that is offline now can still accept the code until it expires",
                );
            }
        }
        IpcMessage::Ok { message }
    }

    pub fn list_requests(&self, network: &str) -> OpResult<Vec<ipc::PendingRequestInfo>> {
        let Some(handle) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not active"));
        };
        if !handle.role.is_coordinator() {
            return op_err(format!(
                "only the coordinator of '{network}' has join requests"
            ));
        }
        let s = handle.state.read().unwrap();
        let mut pending: Vec<_> = s.pending.iter().filter(|(_, pj)| !pj.denied).collect();
        pending.sort_by_key(|(id, pj)| (pj.requested_at, **id));
        let requests = pending
            .into_iter()
            .map(|(id, pj)| ipc::PendingRequestInfo {
                short_id: id.fmt_short().to_string(),
                hostname: pj.hostname.clone(),
                waiting_secs: pj.requested_at.elapsed().as_secs(),
            })
            .collect();
        Ok(requests)
    }

    pub async fn accept_request(&self, network: &str, selector: &str) -> OpResult<Done> {
        self.coordinator_handle(network)?;
        // Find and remove the pending request matching its hostname or id.
        let pending = {
            let Some(handle) = self.networks.get(network) else {
                return op_err(format!("network '{network}' not active"));
            };
            let mut s = handle.state.write().unwrap();
            let Ok(found) = pending_match(&s, selector) else {
                return op_err(format!("pending request '{selector}' is ambiguous"));
            };
            found.and_then(|id| s.pending.remove(&id).map(|pj| (id, pj)))
        };
        let Some((identity, pj)) = pending else {
            return op_err(format!("no pending request matching '{selector}'"));
        };

        let user_id = pj.device_cert.as_ref().map(|c| c.user_identity);
        let net_pubkey = {
            let Some(handle) = self.networks.get(network) else {
                return op_err(format!("network '{network}' not active"));
            };
            let net_pubkey = handle.network_key;
            let mut s = handle.state.write().unwrap();
            s.group.approved.approve(ApprovedEntry {
                identity,
                hostname: pj.hostname.clone(),
                user_identity: user_id,
                device_cert: pj.device_cert.clone(),
            });
            s.refresh_snapshot();
            net_pubkey
        };
        // The joiner is approved in live state either way, so tell the other
        // admins and the caller. Failing here instead left the request gone, a
        // retried `ray accept` with nothing to match, and no broadcast.
        let saved = self.store_and_publish_group(network).await;
        broadcast_control_msg(
            &self.peers,
            net_pubkey,
            network,
            &ControlMsg::MemberApproved {
                identity,
                hostname: pj.hostname.clone(),
                device_cert: pj.device_cert.clone(),
            },
        )
        .await;
        let mut message = format!("accepted {} — they'll join shortly", identity.fmt_short());
        if !saved {
            message = format!("{message}\n{}", unsaved_snapshot_warning(network));
        }
        Ok(Done(message))
    }

    pub fn deny_request(&self, network: &str, selector: &str) -> OpResult<Done> {
        self.coordinator_handle(network)?;
        let Some(handle) = self.networks.get(network) else {
            return op_err(format!("network '{network}' not active"));
        };
        let mut s = handle.state.write().unwrap();
        match pending_match(&s, selector) {
            Ok(Some(id)) => {
                if let Some(request) = s.pending.get_mut(&id) {
                    request.denied = true;
                }
                Ok(Done(format!("denied {}", id.fmt_short())))
            }
            Ok(None) => op_err(format!("no pending request matching '{selector}'")),
            Err(()) => op_err(format!("pending request '{selector}' is ambiguous")),
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::daemon::mesh::destruction::tests::{Relay, create};

    /// A coordinator change whose snapshot cannot be saved says so. A minted
    /// reusable key is taken back out and reported as an error, since its
    /// secret is never shown. A revocation, an accepted request and firewall
    /// suggestions stay live, warn, and still reach the other members: an
    /// accept used to fail after moving the joiner out of the pending list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_snapshot_commit_is_reported() {
        let _env = config::TestConfigDir::new();
        let _dir = &_env.dir;
        let relay = Relay::start().await;
        relay.configure();
        let daemon = build_headless(false).await.unwrap();
        create(&daemon, "home").await;
        let registry = &daemon.registry;
        let state = Arc::clone(&registry.networks.get("home").unwrap().state);
        let (hash, key) = crate::membership::ReusableKey::from_secret(b"secret", now_secs(), 3600);
        let reusable_id = key.id.clone();
        let joiner = SecretKey::generate().public();
        {
            let mut s = state.write().unwrap();
            s.group.reusable_keys.insert(hash.clone(), key);
            s.pending.insert(
                joiner,
                PendingJoin {
                    denied: false,
                    hostname: None,
                    device_cert: None,
                    requested_at: Instant::now(),
                },
            );
        }
        // Without its config the recovery pointer cannot be written, so every
        // snapshot commit fails.
        assert!(config::delete_network("home").unwrap());

        let warned = |reply: &IpcMessage| matches!(reply, IpcMessage::Ok { message } if message.contains("will be retried"));

        let minted = registry.reusable_key_create("home", 3600, None).await;
        assert!(minted.is_err(), "{minted:?}");
        assert_eq!(
            state.read().unwrap().group.reusable_keys.len(),
            1,
            "the key is rolled back"
        );
        let revoked = registry.invite_revoke("home", &reusable_id).await;
        assert!(warned(&revoked), "{revoked:?}");
        assert!(state.read().unwrap().group.reusable_keys[&hash].revoked);
        let accepted = reply(registry.accept_request("home", &joiner.to_string()).await);
        assert!(warned(&accepted), "{accepted:?}");
        assert!(state.read().unwrap().group.approved.is_approved(&joiner));
        let suggested = registry
            .firewall_suggest("home", SuggestedFirewall::default())
            .await;
        assert!(warned(&suggested), "{suggested:?}");
        daemon.shutdown_and_close().await;
    }
}
