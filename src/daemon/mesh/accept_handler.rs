//! An accepted connection gets a route on a network only after its peer is
//! seated in that network's roster.
//!
//! Holds the per-network accept handlers (`CoordinatorAcceptState` admits or
//! queues joiners; `MemberAcceptState` welcomes approved members), the
//! `AcceptHandler` enum the router dispatches through, and the `ProtocolRouter`
//! that fans incoming connections out by ALPN (mesh handlers plus the
//! `blobs`/`files`/`pair`/`connect` arms). The roster-projection
//! helpers stay in `daemon/mod.rs` since they are shared infrastructure.

use std::fmt;

use super::super::*;
use crate::daemon;

/// A peer table update can close this connection when another shared-network
/// connection already won selection. Wait until the Welcome stream has been
/// acknowledged before allowing that update to happen.
async fn send_welcome(
    send: &mut iroh::endpoint::SendStream,
    network_key: EndpointId,
    welcome: &ControlMsg,
) -> Result<()> {
    control::send_msg(send, Some(network_key), welcome).await?;
    let stopped = tokio::time::timeout(Duration::from_secs(10), send.stopped())
        .await
        .context("timed out waiting for welcome delivery")??;
    if let Some(code) = stopped {
        // A receiver that has read the frame but not the FIN stops with code 0
        // when its receive stream is dropped.
        anyhow::ensure!(
            code == VarInt::from_u32(0),
            "peer stopped welcome stream: {code}"
        );
    }
    Ok(())
}

async fn send_admin_grant_result(
    mut send: iroh::endpoint::SendStream,
    network_pubkey: EndpointId,
    result: Result<()>,
) {
    let error = result.err().map(|error| format!("{error:#}"));
    if let Err(error) = control::send_msg(
        &mut send,
        Some(network_pubkey),
        &ControlMsg::AdminGrantResult {
            network_pubkey,
            error,
        },
    )
    .await
    {
        tracing::warn!(%error, "could not deliver admin grant result");
    }
}

/// Upper bound on a closed network's in-memory pending-join queue. Keyed by peer
/// identity, so repeat requests from one peer don't grow it; this caps a flood
/// across *distinct* identities (an attacker would need a fresh key per slot).
/// Includes denials awaiting delivery on the joiner's next retry. At the cap,
/// the oldest entry is evicted to admit a newer one.
///
/// Sustained control-message floods on a single connection are guarded by
/// [`ControlGate`](crate::ratelimit::ControlGate). The bounded queue below
/// independently caps memory use across distinct peer identities.
///
/// The queue is kept in-memory: joiners persist pending joins locally and retry
/// with exponential backoff capped at `BACKOFF_MAX` (30s), repopulating the
/// queue on coordinator restart.
/// Evictions are recorded in
/// [`ForwardMetrics::pending_joins_evicted`](crate::stats::ForwardMetrics::pending_joins_evicted).
pub(crate) const MAX_PENDING_JOINS: usize = 256;

/// Make room for a join request from `incoming`: if the queue is full and this is
/// a new identity, drop the oldest entry and return its id. A no-op (returns
/// `None`) when `incoming` is already queued or there is spare capacity.
pub(crate) fn evict_oldest_pending(
    pending: &mut HashMap<EndpointId, PendingJoin>,
    incoming: EndpointId,
    cap: usize,
) -> Option<EndpointId> {
    if pending.contains_key(&incoming) || pending.len() < cap {
        return None;
    }
    let oldest = pending
        .iter()
        .min_by_key(|(_, p)| p.requested_at)
        .map(|(id, _)| *id)?;
    pending.remove(&oldest);
    Some(oldest)
}

/// A paired device is auto-admitted into a closed network only when its device
/// cert is signed by this coordinator's own owner identity. The cert's
/// signature is verified by the caller before this check.
fn owner_admits(device_cert: Option<&control::DeviceCert>, own_identity: EndpointId) -> bool {
    device_cert.map(|c| c.user_identity) == Some(own_identity)
}

/// A paired device of a user identity already seated here is admitted with no
/// approval step, because membership follows the *user* and the device cert is
/// what says this device is that user. The signature is verified by the caller.
///
/// Without this, the two halves of the model disagreed: `ssh` and the firewall
/// resolve a device to its user (`device_user_map`) and hand it everything the
/// user has, while admission keyed on the device id alone, so a phone paired to
/// a laptop that was already a member arrived as a stranger and queued for an
/// approval nobody expected to have to give. Pairing a device to a member is the
/// grant; asking a second time adds nothing an attacker could not already do
/// with the user key that signed the cert.
fn member_admits(device_cert: Option<&control::DeviceCert>, members: &MemberList) -> bool {
    device_cert.is_some_and(|c| members.is_member(&c.user_identity))
}

/// Whether a signed record authored at `record_ts` may replace what we hold,
/// given the timestamp of the last record applied (`floor`).
///
/// Strictly greater, because equal timestamps with different contents are two
/// records we have no ordering for, and keeping ours costs at most one republish
/// interval while taking theirs costs whatever the older one said. `None` accepts
/// anything: we have applied nothing yet, so there is no rollback to prevent.
pub(crate) fn record_is_newer(record_ts: u64, floor: Option<u64>) -> bool {
    floor.is_none_or(|seen| record_ts > seen)
}

/// Tell a joiner its request is parked (awaiting approval or durability).
/// Best effort: the peer retries.
async fn send_join_pending(send: &mut iroh::endpoint::SendStream, network_key: EndpointId) {
    let _ = control::send_msg(send, Some(network_key), &ControlMsg::JoinPending).await;
}

/// Refuse a `MeshHello` with `reason`, logging when it cannot be delivered.
async fn refuse_hello(
    send: &mut iroh::endpoint::SendStream,
    network_key: EndpointId,
    reason: &str,
) {
    let reason = reason.to_string();
    if let Err(error) = send_welcome(send, network_key, &ControlMsg::JoinDenied { reason }).await {
        tracing::debug!(%error, "could not deliver hello refusal");
    }
}

/// Whether a peer this network's roster does not account for may send `msg`.
///
/// A control frame reaches a per-network handler on the strength of the network
/// public key in its envelope, and that key is a discovery key: it is in every
/// invite code and it *is* the pkarr address, so anyone can name it. Without this
/// list, "knows the room id" and "is in the room" were the same thing as far as
/// the handlers were concerned, and the messages meant for members were reachable
/// by anyone who had ever seen an invite.
///
/// Three messages have to survive the filter, because each one is how a peer that
/// is legitimately not on our roster yet talks to us:
///
/// - `JoinRequest` is the whole point of a stranger dialing us.
/// - `MeshHello` is a joiner announcing itself to the rest of the roster right
///   after admission (`connect_to_roster_peers`), which reaches members that have
///   not reconverged yet, and is also an older client's no-invite join.
/// - `SignedRecord` carries a network-key-signed packet that is verified against
///   the network key before anything is applied, so it needs no sender authority
///   at all. It is also precisely the message that repairs a roster too stale to
///   recognize its own coordinator, so gating it on that roster would be circular.
///
/// Everything else is either a coordinator's word (checked again in the arm), a
/// member's statement about itself, or a trigger whose cost is a DHT resolve and
/// a blob fetch. None of those are things to do on a stranger's say-so.
/// Written as a full match with no `_` arm on purpose: a new `ControlMsg` variant
/// then fails to compile until someone decides which side of the wall it belongs
/// on, which is the same reason the settings enums are matched exhaustively.
pub(crate) fn stranger_may_send(msg: &ControlMsg) -> bool {
    match msg {
        ControlMsg::JoinRequest { .. }
        | ControlMsg::MeshHello { .. }
        | ControlMsg::SignedRecord { .. } => true,

        // Coordinator authority. Each is checked again in its own arm.
        ControlMsg::MemberApproved { .. }
        | ControlMsg::AdminGrant { .. }
        | ControlMsg::AdminGrantResult { .. }
        | ControlMsg::InviteShare { .. }
        | ControlMsg::InviteUsed { .. }
        | ControlMsg::KickedFromNetwork
        | ControlMsg::Welcome { .. }
        | ControlMsg::JoinApproved { .. }
        | ControlMsg::JoinPending
        | ControlMsg::JoinUnavailable { .. }
        | ControlMsg::JoinDenied { .. } => false,

        // Cheap to send, a DHT resolve plus a blob fetch to honor.
        ControlMsg::MemberSync | ControlMsg::BlobUpdated => false,

        // A member's statements about itself, and its departure.
        ControlMsg::ExitNodeOffer { .. } | ControlMsg::LeaveNetwork => false,

        // Connection-level: the demux handles these before it ever resolves a
        // per-network handler, so they never reach this decision. Listed rather
        // than caught by a wildcard so the exhaustiveness holds.
        ControlMsg::NetworkHandles { .. }
        | ControlMsg::Ping { .. }
        | ControlMsg::Pong { .. }
        | ControlMsg::Unpaired
        | ControlMsg::PairingRevoked { .. }
        | ControlMsg::CertRefresh { .. }
        | ControlMsg::RequestUnpair
        | ControlMsg::NotSupported { .. }
        | ControlMsg::FileOffer { .. }
        | ControlMsg::FileOfferReply { .. }
        | ControlMsg::FileDeclined { .. }
        | ControlMsg::FileCompleted { .. } => false,
    }
}

/// Whether admitting `joiner` onto this network should also hand it the network
/// secret key (co-coordinator), the `ray connect` direct-link grant.
///
/// A direct link is symmetric, so its one intended peer coordinates it too. The
/// grant therefore follows the *peer* recorded when the link was minted, not the
/// network's `direct` flag, which any later `ray requests accept` would ride
/// into a key it was never offered.
///
/// `direct_peer` is `None` on links minted before it was recorded, so those fall
/// back to the old rule but only while we are still the sole member: that is the
/// state a direct network sits in until its one peer arrives, and it keeps an
/// in-flight `ray connect` from an older build working, while still refusing a
/// third peer on an already-formed link.
pub(crate) fn grants_direct_key(
    net: &config::NetworkConfig,
    joiner: EndpointId,
    state: &SharedNetworkState,
) -> bool {
    if !net.direct {
        return false;
    }
    match net.direct_peer {
        Some(peer) => peer == joiner,
        None => {
            let state = state.read().unwrap();
            state.group.members.iter().len() <= 1
                || state
                    .group
                    .members
                    .get(&joiner)
                    .is_some_and(|member| member.is_coordinator)
        }
    }
}

/// What a `MeshHello`'s identity claim earns its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelloIdentity {
    /// Accept the hello. `Some(user)` is a device→user binding good enough to
    /// record in the `device_user_map`; `None` means the peer speaks only for
    /// its own transport key.
    Accept(Option<EndpointId>),
    /// Refuse the frame: the cert does not hold up, or the sender claimed an
    /// identity other than the key that dialed.
    Reject,
}

/// Decide what a `MeshHello` proved about who is sending it.
///
/// The `device_user_map` this feeds is daemon-wide and is what the inbound
/// firewall (`forward::evaluate_inbound`), mesh SSH (`ssh::resolve_user_policy`)
/// and own-device file auto-accept all authorize on. So a
/// cert only ever earns a binding here after its signature is checked and after
/// it is confirmed to name *this* transport key: a peer that presents a cert it
/// did not receive must not inherit the rights of the identity that signed it.
///
/// The claimed identity must be the transport key, cert or not. The peer table
/// routes a mesh address to the connection registered for it, so a device that
/// claimed its user identity would receive that user's traffic. Every sender
/// claims its transport key. The cert is verified all the same: it hands us a
/// `user_identity` we would otherwise store on its word alone.
///
/// A nullified device (`ray unpair`) keeps its valid signature forever, so the
/// revocation has to be applied here too: its binding is dropped. `revoked` is
/// asked across every network
/// this node runs, because the binding it guards is daemon-wide.
pub(crate) fn check_hello_identity(
    transport_id: EndpointId,
    peer_identity: EndpointId,
    cert: Option<&control::DeviceCert>,
    revoked: bool,
) -> HelloIdentity {
    let binding = match cert {
        // A presented cert must verify and must bind the key that actually
        // dialed us. Anything else is a forgery attempt, not a peer without a
        // cert, so refuse the frame rather than quietly continuing without it.
        Some(c) if !c.verify() || c.device_key != transport_id => return HelloIdentity::Reject,
        // Verified, but revoked: worth nothing.
        Some(_) if revoked => None,
        Some(c) => Some(c.user_identity),
        None => None,
    };
    if peer_identity != transport_id {
        return HelloIdentity::Reject;
    }
    HelloIdentity::Accept(binding)
}

pub(crate) struct CoordinatorAcceptState {
    pub(crate) registry: Arc<NetworkRegistry>,
    pub(crate) network_name: String,
    pub(crate) state: SharedNetworkState,
    pub(crate) dht_notify: Option<Arc<tokio::sync::Notify>>,
    /// Shared with this network's [`NetworkHandle`]; see its `invite_lock`.
    pub(crate) invite_lock: Arc<AsyncMutex<()>>,
}

fn restore_displaced_member(
    members: &mut MemberList,
    tentative: &Member,
    displaced: Option<Member>,
) -> bool {
    if members.get(&tentative.identity) != Some(tentative) {
        return false;
    }
    if let Some(member) = displaced {
        members.add(member);
    } else {
        members.remove(&tentative.identity);
    }
    true
}

impl CoordinatorAcceptState {
    /// Whether `device_key` was nullified (`ray unpair`) on this network or on
    /// any other network this node runs. The user binding a cert earns is
    /// daemon-wide, so a revocation this network has not heard about yet still
    /// counts.
    fn is_revoked(&self, device_key: &EndpointId) -> bool {
        let here = self
            .state
            .read()
            .unwrap()
            .group
            .nullifiers
            .contains(device_key);
        here || self.registry.is_nullified_anywhere(device_key)
    }

    /// Durably commit the current roster snapshot and notify the DHT publisher.
    async fn commit_snapshot(&self) -> bool {
        commit_current_snapshot(
            &self.state,
            &self.registry.transport.blob_store,
            &self.dht_notify,
        )
        .await
    }

    /// Dispatch one control frame arriving on a mesh connection this coordinator
    /// accepts. Returns the peer's mesh address once it is a registered member on this
    /// network (so the per-connection demux can announce our handle table to it),
    /// else `None`. Ping/Pong/`NetworkHandles` are connection-level and handled by
    /// the demux before it ever reaches here.
    pub(crate) async fn handle_frame(
        &self,
        conn: &Connection,
        send: iroh::endpoint::SendStream,
        peer_id: EndpointId,
        msg: ControlMsg,
    ) -> Option<Ipv6Addr> {
        match msg {
            ControlMsg::JoinRequest {
                invite_secret,
                hostname,
                device_cert,
            } => {
                self.handle_join_request(conn, send, peer_id, invite_secret, hostname, device_cert)
                    .await
            }
            // A known member re-announcing (reconnect or rename); an unknown peer
            // sending a bare MeshHello is an older client doing a no-invite join.
            ControlMsg::MeshHello {
                hostname,
                device_cert,
                ..
            } => {
                let is_member = self.state.read().unwrap().group.members.is_member(&peer_id);
                if is_member {
                    self.handle_member_hello(conn, send, peer_id, hostname, device_cert)
                        .await
                } else {
                    self.handle_join_request(conn, send, peer_id, None, hostname, device_cert)
                        .await
                }
            }
            ControlMsg::AdminGrant {
                network_pubkey,
                secret_key,
            } => {
                let valid = network_pubkey == self.net_pubkey()
                    && admin_grant_key_valid(secret_key, self.net_pubkey());
                let result = if !valid {
                    Err(anyhow::anyhow!(
                        "admin grant key does not match network public key"
                    ))
                } else {
                    config::load_network(&self.network_name).and_then(|net| {
                        anyhow::ensure!(
                            net.and_then(|net| net.network_secret_key)
                                .is_some_and(|key| key.to_bytes() == secret_key),
                            "network coordinator key is not durably saved"
                        );
                        Ok(())
                    })
                };
                send_admin_grant_result(send, self.net_pubkey(), result).await;
                None
            }
            // A member left this one network in-band (`ray leave`). Prune it here
            // (roster + republish) without disturbing the networks it still shares
            // with us over the same connection.
            ControlMsg::LeaveNetwork => {
                self.registry
                    .handle_member_leave(&self.network_name, peer_id)
                    .await;
                None
            }
            _ => None,
        }
    }

    /// A fresh joiner's `JoinRequest` (or an older client's bare `MeshHello`): gate
    /// by prior approval, invite secret, and access mode, then admit or queue.
    async fn handle_join_request(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        remote_id: EndpointId,
        invite_secret: Option<Vec<u8>>,
        hostname: Option<String>,
        device_cert: Option<control::DeviceCert>,
    ) -> Option<Ipv6Addr> {
        // Verify a device certificate if presented, and record the transport-key →
        // user-identity binding so paired devices resolve.
        if let Some(ref cert) = device_cert {
            if !cert.verify() || cert.device_key != remote_id {
                self.deny(send, "invalid device certificate".to_string())
                    .await;
                return None;
            }
            // Reject a revoked cert (see `is_revoked`). This one check covers
            // every admission branch below: owner auto-admit, invite,
            // live-approved, and open. A nullified device key is refused; every
            // other device is admitted unchanged (no fleet rotation).
            if self.is_revoked(&cert.device_key) {
                self.deny(send, "device certificate has been revoked".to_string())
                    .await;
                return None;
            }
            self.registry
                .device_user_map
                .insert(remote_id, cert.user_identity);
        }

        // Admission may already have committed and published before the Welcome
        // reached a direct peer. Treat a repeated fresh JoinRequest from any
        // seated member as a reconnect; for the intended direct peer this replays
        // the same signed key grant instead of queueing it as an unknown join.
        if self
            .state
            .read()
            .unwrap()
            .group
            .members
            .is_member(&remote_id)
        {
            return self
                .handle_member_hello(conn, send, remote_id, hostname, device_cert)
                .await;
        }

        // A peer pre-approved via `ray accept` is admitted directly.
        let is_approved = self
            .state
            .read()
            .unwrap()
            .group
            .approved
            .is_approved(&remote_id);
        if is_approved {
            // Live-approved name is joiner-chosen, not authoritative.
            return self
                .admit_peer(conn, send, remote_id, hostname, device_cert, true, false)
                .await
                .into_ip();
        }

        // Unknown peer presenting an invite secret: verify and burn it.
        if let Some(secret) = invite_secret {
            return self
                .redeem_invite_and_admit(conn, send, remote_id, hostname, device_cert, secret)
                .await;
        }

        // Unknown peer, no invite: open networks auto-admit; closed networks queue
        // the request for live operator approval (`ray accept`).
        let mode = self.state.read().unwrap().mode;
        match mode {
            GroupMode::Open => self
                .admit_peer(conn, send, remote_id, hostname, device_cert, false, false)
                .await
                .into_ip(),
            GroupMode::Restricted => {
                // A device cert signed by this coordinator's own owner identity is
                // one of our own paired devices: admit directly (no approval step).
                // The same for a device of any seated member: see `member_admits`.
                let admits = owner_admits(
                    device_cert.as_ref(),
                    self.registry.transport.identity.local_identity(),
                ) || member_admits(
                    device_cert.as_ref(),
                    &self.state.read().unwrap().group.members,
                );
                if admits {
                    return self
                        .admit_peer(conn, send, remote_id, hostname, device_cert, false, false)
                        .await
                        .into_ip();
                }
                // Queue for live operator approval, bounded by MAX_PENDING_JOINS
                // (oldest-evicted) so a peer churning fresh identities can't grow
                // it without limit. Still no per-peer concurrent-stream cap, the
                // control-flood rate limiter covers sustained message floods.
                let denied = {
                    let mut s = self.state.write().unwrap();
                    if s.pending
                        .get(&remote_id)
                        .is_some_and(|request| request.denied)
                    {
                        true
                    } else {
                        if let Some(dropped) =
                            evict_oldest_pending(&mut s.pending, remote_id, MAX_PENDING_JOINS)
                        {
                            self.registry.transport.stats.record_pending_join_eviction();
                            tracing::warn!(
                                evicted = %dropped.fmt_short(),
                                "pending-join queue full; evicted oldest request"
                            );
                        }
                        s.pending.insert(
                            remote_id,
                            PendingJoin {
                                denied: false,
                                // Shown to the operator and matched by their
                                // selector, so only a valid name is kept.
                                hostname: valid_claim(remote_id, hostname),
                                device_cert,
                                requested_at: Instant::now(),
                            },
                        );
                        false
                    }
                };
                if denied {
                    let response = ControlMsg::JoinDenied {
                        reason: "operator denied the join request".to_string(),
                    };
                    match send_welcome(&mut send, self.net_pubkey(), &response).await {
                        Ok(()) => {
                            // Retain the decision until delivery, then allow a later
                            // explicit join to request approval again.
                            let mut state = self.state.write().unwrap();
                            if state
                                .pending
                                .get(&remote_id)
                                .is_some_and(|request| request.denied)
                            {
                                state.pending.remove(&remote_id);
                            }
                        }
                        Err(error) => {
                            tracing::warn!(peer = %remote_id.fmt_short(), %error, "could not deliver join denial")
                        }
                    }
                    return None;
                }
                tracing::info!(peer = %remote_id.fmt_short(), "join queued for approval");
                send_join_pending(&mut send, self.net_pubkey()).await;
                None
            }
        }
    }

    /// The public key of the network this coordinator serves.
    fn net_pubkey(&self) -> EndpointId {
        self.state.read().unwrap().network_public_key
    }

    /// A known member re-announced over a (re)established connection: register its
    /// route + data reader, refresh its device cert, and apply any rename
    /// authoritatively (resolve collisions, update roster + DNS, republish the blob
    /// and broadcast `MemberSync` on a real change). Returns the member's mesh IPv6.
    async fn handle_member_hello(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        remote_id: EndpointId,
        hostname: Option<String>,
        device_cert: Option<control::DeviceCert>,
    ) -> Option<Ipv6Addr> {
        if self
            .state
            .read()
            .unwrap()
            .unconfirmed_durable_hash
            .is_some()
        {
            send_join_pending(&mut send, self.net_pubkey()).await;
            return None;
        }
        let grant_direct = config::load_network(&self.network_name)
            .ok()
            .flatten()
            .is_some_and(|net| grants_direct_key(&net, remote_id, &self.state));
        // A peer that is seated as a direct co-coordinator but has not durably
        // received the key must never be finalized as an ordinary member. If we
        // cannot reproduce the exact signed grant yet, make this attempt fail so
        // the restore/join supervisor retries it.
        let record = self
            .registry
            .current_signed_record(&self.network_name)
            .await;
        if grant_direct && record.is_none() {
            self.deny(
                send,
                "direct coordinator grant is temporarily unavailable; retrying".to_string(),
            )
            .await;
            return None;
        }
        let snapshot_commit = Arc::clone(&self.state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        let stable_welcome = {
            let state = self.state.read().unwrap();
            let record_is_current = record
                .as_ref()
                .is_none_or(|signed| state.converged_hash == Some(signed.hash));
            if state.unconfirmed_durable_hash.is_some() || !record_is_current {
                None
            } else {
                state.group.members.get(&remote_id).map(|member| {
                    let membership = record
                        .as_ref()
                        .map(|signed| (signed.members.clone(), signed.approved.clone()))
                        .unwrap_or_else(|| (state.roster(), state.approved_snapshot()));
                    (derive_ipv6(&member.identity), membership)
                })
            }
        };
        drop(commit_guard);
        let Some((peer_ip, (members, approved))) = stable_welcome else {
            send_join_pending(&mut send, self.net_pubkey()).await;
            return None;
        };

        crate::transport::spawn_path_logger(conn.clone(), remote_id.fmt_short().to_string());
        // Reply on the request stream before any further reconnect work. This is
        // the durable replay path for a direct peer that was admitted and marked
        // coordinator in the signed roster but crashed before persisting its key.
        let direct_key = grant_direct
            .then(|| record.as_ref().map(|signed| signed.key.to_bytes()))
            .flatten();
        let direct_record = record.as_ref().map(|signed| signed.packet.clone());
        let direct_record_published = record.as_ref().is_some_and(|signed| signed.published);
        if let Err(e) = send_welcome(
            &mut send,
            self.net_pubkey(),
            &ControlMsg::Welcome {
                members,
                approved,
                direct_key,
                direct_record,
                direct_record_published,
            },
        )
        .await
        {
            // A peer announcing another shared network may stop the reply
            // stream. Its membership is already known, so keep the reconnect.
            tracing::debug!(peer = %remote_id.fmt_short(), error = %e, "failed to reply Welcome to registered member; continuing reconnect");
        }
        self.registry
            .register_peer_conn(conn, remote_id, &self.network_name);

        // Hand this (re)connecting member our current signed record over the mesh
        // so it converges to the live roster in ~1s instead of waiting out a stale
        // DHT lookup plus the group poll. Only a coordinator holds the network
        // key, so only we can originate it; the member verifies the record against
        // the network key before applying (see `MemberAcceptState::handle_frame`).
        if let Some(record) = record {
            let msg = ControlMsg::SignedRecord {
                packet: record.packet,
            };
            if let Err(e) = open_and_send(conn, Some(self.net_pubkey()), &msg).await {
                tracing::debug!(peer = %remote_id.fmt_short(), error = %e, "failed to hand signed record to reconnecting member");
            }
        }

        let snapshot_commit = Arc::clone(&self.state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        if !self
            .state
            .read()
            .unwrap()
            .group
            .members
            .is_member(&remote_id)
        {
            return None;
        }

        // A known independent member can return without a certificate after
        // unpairing. Clear its old user binding and publish the change. A
        // revoked cert (see `is_revoked`) earns nothing.
        let verified_cert = device_cert.filter(|cert| {
            cert.verify() && cert.device_key == remote_id && !self.is_revoked(&cert.device_key)
        });
        let user_identity = verified_cert.as_ref().map(|cert| cert.user_identity);
        let cert_changed = {
            let mut state = self.state.write().unwrap();
            let member = state.group.members.get_mut(&remote_id)?;
            let changed =
                member.user_identity != user_identity || member.device_cert != verified_cert;
            member.user_identity = user_identity;
            member.device_cert = verified_cert;
            changed
        };
        if let Some(user_identity) = user_identity {
            self.registry
                .device_user_map
                .insert(remote_id, user_identity);
        } else {
            self.registry.device_user_map.remove(&remote_id);
        }

        let Some(desired) = valid_claim(remote_id, hostname) else {
            if cert_changed {
                self.commit_snapshot().await;
                drop(commit_guard);
                broadcast_member_sync(&self.registry, self.net_pubkey(), &self.network_name, None)
                    .await;
            }
            return Some(peer_ip);
        };

        // Resolve collisions authoritatively against the rest of the roster, then
        // detect whether this is a genuine change for this member.
        let (final_hostname, changed) = {
            let s = self.state.read().unwrap();
            let taken = s.taken_hostnames(remote_id);
            let taken_refs: Vec<&str> = taken.iter().map(|s| s.as_str()).collect();
            let final_hostname = crate::hostname::resolve_collision(&desired, &taken_refs);
            let old = s
                .group
                .members
                .get(&remote_id)
                .and_then(|m| m.hostname.as_deref());
            let changed = old != Some(final_hostname.as_str());
            (final_hostname, changed)
        };

        if changed {
            let mut s = self.state.write().unwrap();
            if let Some(m) = s.group.members.get_mut(&remote_id) {
                m.hostname = Some(final_hostname.clone());
            }
        }
        if changed || cert_changed {
            self.commit_snapshot().await;
        }
        drop(commit_guard);

        // Re-assert this peer's DNS entry (idempotent).
        self.registry
            .dns
            .remove_by_ip(&self.network_name, derive_ipv6(&remote_id))
            .await;
        dns::update_hostname(
            &self.registry.dns.hostname_table,
            &self.registry.dns.reverse_table,
            &self.network_name,
            &final_hostname,
            derive_ipv6(&remote_id),
        )
        .await;

        if changed || cert_changed {
            tracing::info!(peer = %remote_id.fmt_short(), network = %self.network_name, hostname = %final_hostname, "peer membership changed; republishing blob + broadcasting MemberSync");
            broadcast_member_sync(&self.registry, self.net_pubkey(), &self.network_name, None)
                .await;
        }
        Some(peer_ip)
    }

    /// Admit (or reject) an unknown peer that presented an invite `secret`.
    /// Tries the local single-use ledger first (burns on success; un-burns only
    /// on definite admission denial, and gossips `InviteUsed` when admitted or
    /// retained pending a durability retry), then the verified blob's reusable
    /// keys (no burn). Denies if neither matches.
    async fn redeem_invite_and_admit(
        &self,
        conn: &Connection,
        send: iroh::endpoint::SendStream,
        remote_id: EndpointId,
        hostname: Option<String>,
        device_cert: Option<control::DeviceCert>,
        secret: Vec<u8>,
    ) -> Option<Ipv6Addr> {
        let redeemed = {
            let _guard = self.invite_lock.lock().await;
            crate::invite::InviteStore::load(&self.network_name)
                .and_then(|mut store| store.redeem(&secret, remote_id))
        };
        match redeemed {
            Ok(invite_hostname) => {
                tracing::info!(peer = %remote_id.fmt_short(), "invite redeemed");
                // A hostname bound to the invite is authoritative: it overrides
                // the joiner's `--hostname` claim and is rejected on collision.
                // A free-chosen name (no binding) keeps collision-rename.
                let authoritative = invite_hostname.is_some();
                let assigned = invite_hostname.or(hostname);
                let admitted = self
                    .admit_peer(
                        conn,
                        send,
                        remote_id,
                        assigned,
                        device_cert,
                        false,
                        authoritative,
                    )
                    .await;
                // Admission can still be denied (hostname/IP collision) after
                // the secret was burned; un-burn only a definite denial. If a
                // post-rename directory sync left durability ambiguous, the
                // retained generation already seats the peer, so the invite must
                // stay spent and be gossiped just as for a completed admission.
                if !admitted.keeps_invite_spent() {
                    let _guard = self.invite_lock.lock().await;
                    if let Ok(mut store) = crate::invite::InviteStore::load(&self.network_name) {
                        let _ = store.restore(&secret);
                    }
                } else {
                    // Tell the other coordinators this single-use invite is
                    // spent so their ledgers burn it too. Hash only, no secret.
                    let secret_hash = crate::invite::hash_secret(&secret);
                    let members = self.state.read().unwrap().roster();
                    gossip_to_coordinators(
                        &self.registry.peers,
                        &self.network_name,
                        self.net_pubkey(),
                        &members,
                        self.registry.transport.identity.local_identity(),
                        &ControlMsg::InviteUsed {
                            secret_hash: secret_hash.into_bytes(),
                        },
                    )
                    .await;
                }
                admitted.into_ip()
            }
            Err(single_use_err) => {
                // Not a single-use invite, it may be a reusable key, which
                // lives in the signed blob and is redeemable by any network-key
                // holder (no burn). The blob is the verified source of truth.
                let reusable_id = {
                    let s = self.state.read().unwrap();
                    crate::membership::validate_reusable_key(
                        &s.group.reusable_keys,
                        &secret,
                        now_secs(),
                    )
                    .map(|k| k.id.clone())
                };
                if let Some(key_id) = reusable_id {
                    tracing::info!(
                        peer = %remote_id.fmt_short(),
                        key_id = %key_id,
                        "reusable key redeemed"
                    );
                    // Reusable joins are non-authoritative: joiner-chosen name,
                    // collision → suffix.
                    self.admit_peer(conn, send, remote_id, hostname, device_cert, false, false)
                        .await
                        .into_ip()
                } else {
                    tracing::warn!(peer = %remote_id.fmt_short(), error = %single_use_err, "invite rejected");
                    self.deny(
                        send,
                        format!("{}: {single_use_err}", crate::invite::INVITE_REJECTED),
                    )
                    .await;
                    None
                }
            }
        }
    }

    /// Finish delivering the refusal before this network's next frame runs.
    async fn deny(&self, mut send: iroh::endpoint::SendStream, reason: String) {
        if let Err(error) = send_welcome(
            &mut send,
            self.net_pubkey(),
            &ControlMsg::JoinDenied { reason },
        )
        .await
        {
            tracing::debug!(%error, "could not deliver join denial");
        }
    }

    /// Admit a non-member peer into the network: settle its hostname, add it to
    /// the member list, broadcast `MemberApproved`, reply `Welcome` on the joiner's
    /// stream, and start forwarding. Shared by the invite, open-mode, and
    /// live-approval admission paths.
    /// Returns `Admitted(ip)` after completing admission, `PendingDurability` if
    /// the peer is retained in a generation whose directory sync is still
    /// ambiguous, or `Denied` for a definite rejection. A caller that burned a
    /// single-use credential restores it only for `Denied`.
    #[allow(clippy::too_many_arguments)]
    async fn admit_peer(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        remote_id: EndpointId,
        hostname: Option<String>,
        device_cert: Option<control::DeviceCert>,
        was_approved: bool,
        // The hostname is coordinator-authoritative (came from an invite binding).
        // Authoritative names are rejected on collision (no silent rename), so no
        // peer can claim another's name to take its suggested firewall rules.
        authoritative: bool,
    ) -> AdmissionResult {
        let peer_ip = derive_ipv6(&remote_id);
        // A direct (`ray connect`) network is a symmetric 2-peer link, so the
        // pre-approved requester is made a co-coordinator: marked coordinator in
        // the roster here and granted the network key over its connection below.
        //
        // Pinned to the peer the link was minted for (`direct_peer`), not to the
        // network's `direct` flag: the flag says the *network* is a direct link,
        // so on its own it handed the network key to anyone ever approved here,
        // and a later `ray requests accept` on that network would give the key
        // away without saying so.
        let grant_direct = was_approved
            && config::load_network(&self.network_name)
                .ok()
                .flatten()
                .is_some_and(|n| grants_direct_key(&n, remote_id, &self.state));

        let (final_hostname, direct_record, direct_record_published) = match self
            .commit_admission(
                remote_id,
                hostname,
                authoritative,
                &device_cert,
                was_approved,
                grant_direct,
            )
            .await
        {
            AdmissionCommit::Committed {
                hostname,
                direct_record,
                direct_record_published,
            } => (hostname, direct_record, direct_record_published),
            AdmissionCommit::Denied { reason } => {
                self.deny(send, reason).await;
                return AdmissionResult::Denied;
            }
            AdmissionCommit::PendingDurability => {
                send_join_pending(&mut send, self.net_pubkey()).await;
                return AdmissionResult::PendingDurability;
            }
        };

        if let Some(ref h) = final_hostname {
            dns::update_hostname(
                &self.registry.dns.hostname_table,
                &self.registry.dns.reverse_table,
                &self.network_name,
                h,
                derive_ipv6(&remote_id),
            )
            .await;
        }

        let net_pubkey = self.net_pubkey();
        broadcast_control_msg(
            &self.registry.peers,
            net_pubkey,
            &self.network_name,
            &ControlMsg::MemberApproved {
                identity: remote_id,
                hostname: final_hostname.clone(),
                device_cert: device_cert.clone(),
            },
        )
        .await;

        // A direct (`ray connect`) link is symmetric, so the pre-approved requester
        // is made a co-coordinator. Hand it the network key inside the Welcome it is
        // already reading on the join stream (deterministic, no separate best-effort
        // stream that could be dropped or race its handler setup).
        let (members, approved, direct_key) = {
            let s = self.state.read().unwrap();
            let direct_key = grant_direct
                .then(|| s.network_secret_key.as_ref().map(|k| k.to_bytes()))
                .flatten();
            (s.roster(), s.approved_snapshot(), direct_key)
        };

        tracing::info!(ip = %peer_ip, "new member admitted and joined");
        if let Err(error) = send_welcome(
            &mut send,
            net_pubkey,
            &ControlMsg::Welcome {
                members,
                approved,
                direct_key,
                direct_record,
                direct_record_published,
            },
        )
        .await
        {
            tracing::warn!(peer = %remote_id.fmt_short(), %error, "failed to deliver Welcome");
            return AdmissionResult::PendingDurability;
        }

        // Register the peer's route + start its single data reader (the accept-side
        // demux already owns this connection's control loop).
        crate::transport::spawn_path_logger(conn.clone(), remote_id.fmt_short().to_string());
        self.registry
            .register_peer_conn(conn, remote_id, &self.network_name);

        broadcast_member_sync(
            &self.registry,
            net_pubkey,
            &self.network_name,
            Some(derive_ipv6(&remote_id)),
        )
        .await;

        // The key rode the Welcome above (see `direct_key`). Record the grant
        // locally (mirrors `admin_add`) so our own `ray admin list` shows the peer
        // as a co-coordinator too.
        if grant_direct {
            let _ = config::update_network(&self.network_name, |net| {
                if !net.admins.contains(&remote_id) {
                    net.admins.push(remote_id);
                }
                Ok(())
            });
        }
        AdmissionResult::Admitted(peer_ip)
    }

    /// Commit a tentative roster change before any Welcome or route update.
    /// A failed directory sync may have installed the new generation already;
    /// retain it live if the rollback is also ambiguous, so retries cannot turn
    /// an admitted peer into a denied one.
    async fn commit_admission(
        &self,
        remote_id: EndpointId,
        // The name as claimed or bound. It is settled under the commit lock, so
        // two admissions cannot both find it free.
        hostname: Option<String>,
        authoritative: bool,
        device_cert: &Option<control::DeviceCert>,
        was_approved: bool,
        grant_direct: bool,
    ) -> AdmissionCommit {
        let snapshot_commit = Arc::clone(&self.state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        let user_id_opt = device_cert.as_ref().map(|c| c.user_identity);
        let (tentative_member, displaced_member, removed_approved, removed_pending) = {
            let mut s = self.state.write().unwrap();
            let taken = s.taken_hostnames(remote_id);
            let taken: Vec<&str> = taken.iter().map(String::as_str).collect();
            let hostname = match hostname
                .map(|desired| crate::hostname::admission_hostname(&desired, &taken, authoritative))
                .transpose()
            {
                Ok(hostname) => hostname,
                Err(reason) => return AdmissionCommit::Denied { reason },
            };
            let tentative_member = Member {
                identity: remote_id,
                is_coordinator: grant_direct,
                hostname,
                user_identity: user_id_opt,
                device_cert: device_cert.clone(),
                last_seen: Some(crate::membership::now_secs()),
                exit_node: false,
                exit_families: ExitFamilies::Unknown,
            };
            let displaced_member = s.group.members.get(&remote_id).cloned();
            let removed_approved = if was_approved {
                s.group.approved.remove(&remote_id)
            } else {
                None
            };
            let removed_pending = s.pending.remove(&remote_id);
            s.group.members.add(tentative_member.clone());
            (
                tentative_member,
                displaced_member,
                removed_approved,
                removed_pending,
            )
        };
        let committed = self.commit_snapshot().await;
        if !committed {
            {
                let mut s = self.state.write().unwrap();
                if restore_displaced_member(
                    &mut s.group.members,
                    &tentative_member,
                    displaced_member,
                ) {
                    if let Some(approved) = removed_approved {
                        s.group.approved.approve(approved);
                    }
                    if let Some(pending) = removed_pending {
                        s.pending.insert(remote_id, pending);
                    }
                    s.refresh_snapshot();
                }
            }
            let rollback_durable = self.commit_snapshot().await;
            if rollback_durable {
                return AdmissionCommit::Denied {
                    reason: "failed to durably commit the updated network roster".to_string(),
                };
            }

            // The failed H2 write may have renamed H2 before its directory sync
            // failed, while the failed rollback may have left that file in place.
            // Keep live state on H2 and retry its durable commit; denying while
            // disk might recover H2 would later grant a supposedly denied peer.
            {
                let mut s = self.state.write().unwrap();
                s.group.approved.remove(&remote_id);
                s.pending.remove(&remote_id);
                s.group.members.add(tentative_member.clone());
                s.refresh_snapshot();
                s.unconfirmed_durable_hash =
                    s.converged_hash.map(|hash| PendingSnapshotDurability {
                        hash,
                        published: false,
                    });
            }
            if !self.commit_snapshot().await {
                if let Some(notify) = &self.dht_notify {
                    notify.notify_one();
                }
                tracing::warn!(
                    network = %self.network_name,
                    peer = %remote_id.fmt_short(),
                    "admission commit remained ambiguous; retained it live and asked the peer to retry"
                );
                return AdmissionCommit::PendingDurability;
            }
        }
        // Sign the record for this generation while still holding the commit
        // lock, so its timestamp orders it after every earlier commit, then
        // release the lock before the relay round trip. Other joins to this
        // network commit while this one waits on the relay; the relay keeps the
        // most recent record whichever publish lands last.
        let target = {
            let s = self.state.read().unwrap();
            s.network_secret_key.clone().zip(s.converged_hash)
        };
        let own_id = self.registry.transport.endpoint.id();
        let signed = target.and_then(|(key, hash)| {
            sign_current_network_record(&self.state, &key, hash, &[own_id])
                .ok()
                .map(|packet| (hash, packet))
        });
        drop(commit_guard);
        let published = match &signed {
            Some((hash, packet)) => {
                self.registry
                    .publish_signed_group_record(&self.network_name, *hash, packet, &self.state)
                    .await
            }
            None => false,
        };
        if !published {
            // The complete generation and unpublished pointer are already
            // durable. Keep the admission live and let the tracked publisher
            // retry. This also conservatively covers a successful DHT write whose
            // publication-marker config write failed: rolling back there would
            // deny a peer the signed record has already admitted.
            tracing::warn!(
                network = %self.network_name,
                peer = %remote_id.fmt_short(),
                "admission publication was not confirmed; retaining its durable pending generation"
            );
        }
        let direct_record_published = published;
        let direct_record = signed.map(|(_, packet)| packet.as_bytes().to_vec());
        AdmissionCommit::Committed {
            hostname: tentative_member.hostname.clone(),
            direct_record,
            direct_record_published,
        }
    }
}

/// A member's hostname claim, or `None` when it is not a single valid label.
/// The roster name becomes `<name>.<network>.ray`, so a claim like `web.prod`
/// would otherwise answer for a host on another network.
fn valid_claim(peer: EndpointId, hostname: Option<String>) -> Option<String> {
    let name = hostname?;
    if crate::hostname::is_valid_hostname(&name) {
        return Some(name);
    }
    tracing::warn!(peer = %peer.fmt_short(), hostname = %name, "ignoring invalid hostname claim");
    None
}

/// Result of writing a tentative admission while holding the snapshot lock.
enum AdmissionCommit {
    Committed {
        hostname: Option<String>,
        direct_record: Option<Vec<u8>>,
        direct_record_published: bool,
    },
    PendingDurability,
    Denied {
        reason: String,
    },
}

/// The coordinator's durable outcome for an attempted admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionResult {
    Admitted(Ipv6Addr),
    /// The retained generation seats the peer, but its directory sync must be
    /// retried before it can be welcomed or published.
    PendingDurability,
    Denied,
}

impl AdmissionResult {
    fn into_ip(self) -> Option<Ipv6Addr> {
        match self {
            Self::Admitted(ip) => Some(ip),
            Self::PendingDurability | Self::Denied => None,
        }
    }

    fn keeps_invite_spent(self) -> bool {
        self != Self::Denied
    }
}

pub(crate) struct MemberAcceptState {
    pub(crate) network_name: String,
    pub(crate) state: SharedNetworkState,
    /// This network's public key, so an `AdminGrant` can be checked against it and
    /// control frames tagged for the peer.
    pub(crate) net_pubkey: EndpointId,
    /// Our own identity, recorded on the roster when we are promoted.
    pub(crate) my_identity: EndpointId,
    /// The network-owning service. On an `AdminGrant` this reader promotes itself
    /// by calling `registry.promote_to_coordinator` directly.
    pub(crate) registry: Arc<NetworkRegistry>,
    /// Serializes single-use invite ledger access for the gossip arms.
    pub(crate) invite_lock: Arc<AsyncMutex<()>>,
    /// Kicks the debounced reconverge worker on a `MemberSync`/`BlobUpdated`
    /// trigger (the roster comes only from the signed pkarr record).
    pub(crate) reconverge_notify: Arc<tokio::sync::Notify>,
}

impl MemberAcceptState {
    /// Dispatch one control frame arriving on a mesh connection this member
    /// participates in. Coordinator broadcasts (`MemberApproved`/`MemberSync`/
    /// `BlobUpdated`/`AdminGrant`) and other members' `MeshHello`s all arrive here.
    /// Returns the peer's mesh IPv6 when the frame registered it (so the demux can
    /// announce our handle table), else `None`.
    pub(crate) async fn handle_frame(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        peer_id: EndpointId,
        msg: ControlMsg,
    ) -> Option<Ipv6Addr> {
        match msg {
            ControlMsg::JoinRequest { .. } => {
                if let Err(error) = control::send_msg(
                    &mut send,
                    Some(self.net_pubkey),
                    &ControlMsg::JoinUnavailable {
                        reason: "peer is not a coordinator for this network".to_string(),
                    },
                )
                .await
                {
                    tracing::debug!(%error, "could not reply to join sent to a member");
                }
                None
            }
            ControlMsg::MeshHello {
                identity,
                hostname,
                device_cert,
            } => {
                self.handle_mesh_hello(conn, send, peer_id, identity, hostname, device_cert)
                    .await
            }
            // Only a coordinator admits, so only a coordinator may say who was
            // admitted. Without this check the message was an unauthenticated
            // write into our approved list, and an entry there is not inert: the
            // sender's next `MeshHello` takes the `is_approved` branch below
            // straight into `admit_approved_member`, which seats it as a member
            // at the IP *this message* chose, writes its `.ray` name, and
            // registers its route. Same gate as `InviteShare`/`KickedFromNetwork`.
            ControlMsg::MemberApproved {
                identity, hostname, ..
            } => {
                if !sender_is_coordinator(&self.state, peer_id) {
                    tracing::warn!(peer = %peer_id.fmt_short(), "ignoring MemberApproved from non-coordinator");
                    return None;
                }
                let entry = ApprovedEntry {
                    identity,
                    hostname,
                    user_identity: None,
                    device_cert: None,
                };
                let mut s = self.state.write().unwrap();
                s.group.approved.approve(entry);
                s.pending.remove(&identity);
                None
            }
            // Triggers only: the roster/firewall come exclusively from the
            // network-key-signed pkarr record, never from peer-supplied membership.
            // Coalesced into the debounced reconverge worker.
            ControlMsg::MemberSync | ControlMsg::BlobUpdated => {
                self.reconverge_notify.notify_one();
                None
            }
            // A coordinator handed us its current signed record over the mesh (fast
            // path on (re)connect). Verify it against the network key and apply it
            // directly, bypassing a possibly-stale DHT lookup. Still the same trust
            // model: the record is network-key-signed and verified here, the peer is
            // only its transport.
            ControlMsg::SignedRecord { packet } => {
                self.apply_signed_record(&packet).await;
                None
            }
            ControlMsg::AdminGrant {
                network_pubkey,
                secret_key,
            } => {
                let result = self.handle_admin_grant(network_pubkey, secret_key).await;
                send_admin_grant_result(send, self.net_pubkey, result).await;
                None
            }
            // Our coordinator says we have been removed from this network (`ray
            // kick`). Act only on a kick from a coordinator (a stranger is ignored),
            // and treat it as a trigger, not authority: confirm against the signed
            // record and leave only if it no longer lists us. Off the demux loop:
            // the confirm (a DHT resolve + blob fetch) and the leave are slow, and
            // leaving tears down this very handler's network.
            ControlMsg::KickedFromNetwork => {
                if sender_is_coordinator(&self.state, peer_id) {
                    let registry = Arc::clone(&self.registry);
                    let network = self.network_name.clone();
                    tokio::spawn(async move {
                        registry.confirm_kick_and_leave(&network).await;
                    });
                }
                None
            }
            _ => None,
        }
    }

    /// Apply a signed network record a coordinator handed us over the mesh (the
    /// `SignedRecord` fast path). Verify it against this network's key, check it is
    /// newer than the last record we applied, and if it names a different blob,
    /// fetch + apply it directly. This bypasses a fresh DHT resolve (which can
    /// serve a stale record for ~60-90s right after a restart), so a reconnecting
    /// member converges to the live roster in ~1s. The trust model is unchanged:
    /// the record is network-key-signed and verified here, exactly like the DHT
    /// copy; the peer is only its transport.
    ///
    /// This message is deliberately exempt from the demux's roster wall (see
    /// `stranger_may_send`), which is exactly why the freshness check belongs
    /// here: a signature says who wrote a record, not when, so without it anyone
    /// holding the room id could hand us a record the DHT served publicly last
    /// week and roll the roster back to it.
    pub(super) async fn apply_signed_record(&self, packet_bytes: &[u8]) {
        let packet = match dht::verify_network_record(packet_bytes, self.net_pubkey) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "rejecting signed record handed over the mesh");
                return;
            }
        };
        let record = match SignedGroupRecord::from_packet(&packet) {
            Ok(record) => record,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable signed record handed over the mesh");
                return;
            }
        };
        // Anyone who knows the network id can replay the current record here as
        // often as it likes. A copy of the blob we hold that is no newer than the
        // floor tells us nothing, so it costs no commit lock, config write or
        // sends. The first sight of the current record is newer than the floor
        // and still goes through, which is what raises the floor.
        {
            let s = self.state.read().unwrap();
            if !s.needs_reconverge(record.hash)
                && !record_is_newer(record.timestamp, s.last_record_timestamp)
            {
                return;
            }
        }
        // Freshness is checked inside, against the last record applied, and the
        // floor only moves once the blob is in hand: a record whose blob we could
        // not fetch must stay acceptable to the next trigger.
        let device_cert = crate::identity::load_device_cert().ok().flatten();
        let outcome = apply_group_record_from(
            &self.registry,
            &self.network_name,
            &self.state,
            &device_cert,
            &record,
            RecordSource::Mesh,
        )
        .await;
        if outcome == ReconvergeOutcome::Stale {
            // Coordinators that publish one edit at once sign records a few
            // milliseconds apart, and the floor keeps one of them: a copy of
            // another at that same instant is no replay.
            if Some(record.timestamp) == self.state.read().unwrap().last_record_timestamp {
                tracing::debug!(
                    record_ts = record.timestamp,
                    "ignoring a signed record as old as the last one applied"
                );
            } else {
                tracing::warn!(
                    record_ts = record.timestamp,
                    "rejecting a signed record older than the last one applied (replay)"
                );
            }
        }
    }

    /// Another member (or an approved-but-not-yet-member peer) announced itself
    /// over a connection to us. Verify identity, then either promote an approved
    /// peer to a member (replying `Welcome`) or register a known member's
    /// connection.
    async fn handle_mesh_hello(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        transport_id: EndpointId,
        peer_identity: EndpointId,
        hostname: Option<String>,
        device_cert: Option<control::DeviceCert>,
    ) -> Option<Ipv6Addr> {
        // Verify the cert and the identity claim together, before anything is
        // recorded. See `check_hello_identity`: the binding this stores is what
        // the firewall and mesh SSH later authorize on, so it is never taken on
        // the sender's word.
        // Nullifiers from every network, not just this one: the binding this
        // writes is daemon-wide, so a device revoked anywhere must not re-earn it
        // by saying hello on a network that has not heard about the revocation.
        let revoked = device_cert
            .as_ref()
            .is_some_and(|c| self.registry.is_nullified_anywhere(&c.device_key));
        let binding = match check_hello_identity(
            transport_id,
            peer_identity,
            device_cert.as_ref(),
            revoked,
        ) {
            HelloIdentity::Accept(binding) => binding,
            HelloIdentity::Reject => {
                refuse_hello(
                    &mut send,
                    self.net_pubkey,
                    "invalid device certificate or identity claim",
                )
                .await;
                return None;
            }
        };
        if let Some(user_identity) = binding {
            self.registry
                .device_user_map
                .insert(transport_id, user_identity);
        } else {
            self.registry.device_user_map.remove(&transport_id);
        }
        // A cert that earned no binding (revoked on any network) is not written
        // to the roster either, matching the coordinator's `handle_member_hello`.
        let device_cert = binding.and(device_cert);
        let (is_member, is_approved) = {
            let s = self.state.read().unwrap();
            (
                s.group.members.is_member(&peer_identity),
                s.group.approved.is_approved(&peer_identity),
            )
        };
        if is_approved {
            let claim = valid_claim(peer_identity, hostname);
            return self
                .admit_approved_member(conn, send, peer_identity, claim, device_cert)
                .await;
        }
        // A seated member's hostname claim is ignored here. Its name in our
        // roster and Magic DNS comes only from the network-key-signed record; a
        // rename reaches us when a coordinator signs it and we reconverge.
        if is_member {
            self.registry
                .register_peer_conn(conn, peer_identity, &self.network_name);
            return Some(derive_ipv6(&peer_identity));
        }
        refuse_hello(
            &mut send,
            self.net_pubkey,
            "peer is not a member of this network",
        )
        .await;
        None
    }

    /// Promote a previously-approved peer to a full member on its `MeshHello`:
    /// seat it with the authoritative IP recorded at approval (not the
    /// peer-supplied one), republish the blob, reply `Welcome`, start its reader,
    /// and trigger a `MemberSync` so the rest of the mesh learns the new roster.
    async fn admit_approved_member(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        peer_identity: EndpointId,
        claim: Option<String>,
        device_cert: Option<control::DeviceCert>,
    ) -> Option<Ipv6Addr> {
        // The address is derived from the identity that dialed, so there is
        // nothing left for a peer to claim and nothing to cross-check it
        // against: the approved entry and the hello agree by construction.
        let member_ip = derive_ipv6(&peer_identity);
        let snapshot_commit = Arc::clone(&self.state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        let pending = { self.state.read().unwrap().unconfirmed_durable_hash };
        if let Some(pending) = pending
            && !persist_group_hash_locked(
                &self.state,
                &self.registry.transport.blob_store,
                &self.network_name,
                pending.hash,
                pending.published,
            )
            .await
        {
            drop(commit_guard);
            send_join_pending(&mut send, self.net_pubkey).await;
            return None;
        }
        let (snap_bytes, final_hostname) = {
            let mut s = self.state.write().unwrap();
            let final_hostname = claim.map(|desired| {
                let taken = s.taken_hostnames(peer_identity);
                let taken: Vec<&str> = taken.iter().map(String::as_str).collect();
                crate::hostname::resolve_collision(&desired, &taken)
            });
            s.group.approved.remove(&peer_identity);
            let user_id_opt = device_cert.as_ref().map(|c| c.user_identity);
            s.group.members.add(Member {
                identity: peer_identity,
                is_coordinator: false,
                hostname: final_hostname.clone(),
                user_identity: user_id_opt,
                device_cert: device_cert.clone(),
                last_seen: Some(crate::membership::now_secs()),
                exit_node: false,
                exit_families: ExitFamilies::Unknown,
            });
            s.refresh_snapshot();
            (
                s.snapshot.as_ref().map(|snap| snap.msgpack_bytes.clone()),
                final_hostname,
            )
        };
        if let Some(bytes) = snap_bytes {
            let _ = self
                .registry
                .transport
                .blob_store
                .blobs()
                .add_slice(&bytes)
                .await;
        }
        drop(commit_guard);
        if let Some(ref h) = final_hostname {
            dns::update_hostname(
                &self.registry.dns.hostname_table,
                &self.registry.dns.reverse_table,
                &self.network_name,
                h,
                member_ip,
            )
            .await;
        }
        let (members, approved_list) = {
            let s = self.state.read().unwrap();
            (s.roster(), s.approved_snapshot())
        };
        if let Err(error) = send_welcome(
            &mut send,
            self.net_pubkey,
            &ControlMsg::Welcome {
                members,
                approved: approved_list,
                // Reconnect path: a returning co-coordinator already holds the key
                // (persisted in its config); only fresh direct admissions grant it.
                direct_key: None,
                direct_record: None,
                direct_record_published: false,
            },
        )
        .await
        {
            tracing::warn!(peer = %peer_identity.fmt_short(), %error, "failed to deliver Welcome");
            return None;
        }
        self.registry
            .register_peer_conn(conn, peer_identity, &self.network_name);
        broadcast_member_sync(
            &self.registry,
            self.net_pubkey,
            &self.network_name,
            Some(member_ip),
        )
        .await;
        Some(member_ip)
    }

    /// A coordinator granted us the per-network key: verify it targets this
    /// network and is self-authenticating, persist it, take publish capability,
    /// and signal the daemon loop to swap in the coordinator accept handler.
    async fn handle_admin_grant(
        &self,
        network_pubkey: EndpointId,
        secret_key: [u8; 32],
    ) -> Result<()> {
        anyhow::ensure!(
            network_pubkey == self.net_pubkey,
            "admin grant is for a different network"
        );
        // Self-authenticating: only adopt a key whose public half equals the
        // network pubkey (defeats a forged AdminGrant from a non-coordinator).
        anyhow::ensure!(
            admin_grant_key_valid(secret_key, self.net_pubkey),
            "admin grant key does not match network public key"
        );
        let key = SecretKey::from(secret_key);
        let snapshot_commit = Arc::clone(&self.state.read().unwrap().snapshot_commit);
        let commit_guard = snapshot_commit.lock().await;
        let previous_authority = {
            let mut s = self.state.write().unwrap();
            let previous_key = s.network_secret_key.replace(key.clone());
            let previous_coordinator = s
                .group
                .members
                .get(&self.my_identity)
                .is_some_and(|m| m.is_coordinator);
            if let Some(m) = s.group.members.get_mut(&self.my_identity) {
                m.is_coordinator = true;
            }
            (previous_key, previous_coordinator)
        };
        // Undo the promotion above in live state. Called at most once, on
        // whichever durability step fails first.
        let restore_authority = move || {
            let (previous_key, previous_coordinator) = previous_authority;
            let mut s = self.state.write().unwrap();
            s.network_secret_key = previous_key;
            if let Some(m) = s.group.members.get_mut(&self.my_identity) {
                m.is_coordinator = previous_coordinator;
            }
            s.refresh_snapshot();
        };
        // The promoted roster must be recoverable before this node can author a
        // record. In particular, do not let the lazy publisher race ahead of the
        // blob-store write and recovery-pointer update.
        if !commit_current_snapshot(&self.state, &self.registry.transport.blob_store, &None).await {
            restore_authority();
            anyhow::bail!("promoted roster could not be durably committed");
        }
        let key_saved = config::update_network(&self.network_name, |net| {
            net.network_secret_key = Some(key.clone());
            Ok(())
        })
        .context("failed to persist admin grant")
        .and_then(|net| net.context("admin grant arrived after network config was deleted"));
        if let Err(error) = key_saved {
            restore_authority();
            if !commit_current_snapshot(&self.state, &self.registry.transport.blob_store, &None)
                .await
            {
                tracing::error!(network = %self.network_name, "could not persist rolled-back admin grant");
            }
            return Err(error);
        }
        drop(commit_guard);
        // The registry owns the exactly-once transition: the winner of concurrent
        // grants installs one notify-driven publisher in NetworkHandle.tasks and
        // swaps the accept handler. Losers observe the Coordinator role and do
        // nothing, so no detached duplicate publisher survives teardown.
        let promoted = self
            .registry
            .promote_to_coordinator(&self.network_name, key);
        anyhow::ensure!(
            promoted
                || self
                    .registry
                    .networks
                    .get(&self.network_name)
                    .is_some_and(|handle| handle.role.is_coordinator()),
            "network is no longer active on this peer"
        );
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) enum AcceptHandler {
    Coordinator(Arc<CoordinatorAcceptState>),
    Member(Arc<MemberAcceptState>),
}

impl AcceptHandler {
    #[cfg(test)]
    pub(crate) fn is_coordinator(&self) -> bool {
        matches!(self, AcceptHandler::Coordinator(_))
    }

    /// Whether this network's roster accounts for `peer_id` at all: a seated
    /// member, or a peer approved and not yet seated.
    ///
    /// Checked against both the transport key and the user identity it resolves
    /// to. Admission seats a member under the key that dialed (`admit_peer`), so
    /// the resolved lookup is normally redundant; it is defense in depth for the
    /// roster shapes that do key a member by user identity, and it costs one map
    /// read.
    pub(crate) fn knows_sender(&self, peer_id: EndpointId) -> bool {
        let (state, registry) = self.parts();
        let user_id = registry.device_user_map.resolve(&peer_id);
        let s = state.read().unwrap();
        [peer_id, user_id]
            .iter()
            .any(|id| s.group.members.is_member(id) || s.group.approved.is_approved(id))
    }

    /// The local name of the network this handler serves. Used by the demux to map
    /// a peer's announced network pubkey back to our local decode-table name.
    pub(crate) fn network_name(&self) -> &str {
        match self {
            AcceptHandler::Coordinator(s) => &s.network_name,
            AcceptHandler::Member(s) => &s.network_name,
        }
    }

    fn network_key(&self) -> EndpointId {
        match self {
            Self::Coordinator(state) => state.net_pubkey(),
            Self::Member(state) => state.net_pubkey,
        }
    }

    fn parts(&self) -> (&SharedNetworkState, &Arc<NetworkRegistry>) {
        match self {
            AcceptHandler::Coordinator(s) => (&s.state, &s.registry),
            AcceptHandler::Member(s) => (&s.state, &s.registry),
        }
    }

    fn registry(&self) -> &Arc<NetworkRegistry> {
        self.parts().1
    }

    /// Network-scoped messages both roles handle identically, dispatched here so
    /// an arm cannot sit in one role's match and be silently discarded by the
    /// other's catch-all (`ExitNodeOffer` once lived only in the Member dispatch,
    /// so a plain coordinator, the one node that records the offer on the signed
    /// roster, dropped it). Returns true if the message was consumed.
    pub(crate) fn handle_common(&self, peer_id: EndpointId, msg: &ControlMsg) -> bool {
        match *msg {
            ControlMsg::SignedRecord { ref packet } => {
                let (state, network) = match self {
                    Self::Coordinator(s) => (&s.state, &s.network_name),
                    Self::Member(s) => (&s.state, &s.network_name),
                };
                let Ok(key) = state.read().map(|s| s.network_public_key) else {
                    return true;
                };
                if let Ok(packet) = dht::verify_network_record(packet, key)
                    && dht::destruction::is_destroyed(&packet)
                {
                    // Destruction is terminal, regardless of timestamp. A newer
                    // live record cannot restore a destroyed network identity.
                    self.registry().schedule_destruction(network, packet);
                    return true;
                }
                false
            }
            // A member tells us it does (or no longer does) offer itself as an
            // exit node. Only a network-key holder records it on the sender's
            // roster entry and republishes (`record_exit_offer` no-ops
            // otherwise). Off the demux loop: signing + DHT publish are slow.
            ControlMsg::ExitNodeOffer {
                enabled,
                exit_families,
            } => {
                let registry = Arc::clone(self.registry());
                let network = self.network_name().to_owned();
                tokio::spawn(async move {
                    registry
                        .record_exit_offer(&network, peer_id, enabled, exit_families)
                        .await;
                });
                true
            }
            _ => false,
        }
    }

    /// Process one network-scoped control frame, returning the peer's mesh IPv6 if
    /// it is now a registered member on this network (else `None`).
    pub(crate) async fn handle_frame(
        &self,
        conn: &Connection,
        mut send: iroh::endpoint::SendStream,
        peer_id: EndpointId,
        msg: ControlMsg,
    ) -> Option<Ipv6Addr> {
        if self.handle_common(peer_id, &msg) {
            return None;
        }
        let destroyed = self.parts().0.read().map(|s| s.destroyed).unwrap_or(true);
        if destroyed {
            let reply = match msg {
                ControlMsg::JoinRequest { .. } | ControlMsg::MeshHello { .. } => {
                    Some(ControlMsg::JoinDenied {
                        reason: "network has been destroyed".to_string(),
                    })
                }
                ControlMsg::AdminGrant { .. } => Some(ControlMsg::AdminGrantResult {
                    network_pubkey: self.network_key(),
                    error: Some("network has been destroyed".to_string()),
                }),
                _ => None,
            };
            if let Some(reply) = reply
                && let Err(error) =
                    control::send_msg(&mut send, Some(self.network_key()), &reply).await
            {
                tracing::debug!(%error, "could not reply for destroyed network");
            }
            return None;
        }
        match (msg, self) {
            // Another coordinator minted a single-use invite: record its hash so
            // it can be redeemed here too.
            (
                ControlMsg::InviteShare {
                    id,
                    secret_hash,
                    expires,
                },
                _,
            ) => {
                self.update_invites(peer_id, "InviteShare", secret_hash, |store, hash| {
                    store.record_shared(id, hash, expires).map(drop)
                })
                .await;
                None
            }
            // Another coordinator redeemed one: burn it so it can't be reused here.
            (ControlMsg::InviteUsed { secret_hash }, _) => {
                self.update_invites(peer_id, "InviteUsed", secret_hash, |store, hash| {
                    store.burn_by_hash(&hash).map(drop)
                })
                .await;
                None
            }
            (msg, Self::Coordinator(s)) => s.handle_frame(conn, send, peer_id, msg).await,
            (msg, Self::Member(s)) => s.handle_frame(conn, send, peer_id, msg).await,
        }
    }

    /// Apply invite gossip to this network's ledger. Honored only from a
    /// coordinator peer in our verified roster.
    async fn update_invites(
        &self,
        peer_id: EndpointId,
        message: &str,
        secret_hash: Vec<u8>,
        update: impl FnOnce(&mut crate::invite::InviteStore, String) -> Result<()>,
    ) {
        let (state, invite_lock) = match self {
            Self::Coordinator(s) => (&s.state, &s.invite_lock),
            Self::Member(s) => (&s.state, &s.invite_lock),
        };
        if !sender_is_coordinator(state, peer_id) {
            if matches!(self, Self::Coordinator(_)) {
                tracing::warn!(peer = %peer_id.fmt_short(), "ignoring {message} from non-coordinator");
            }
            return;
        }
        let Ok(hash) = String::from_utf8(secret_hash) else {
            return;
        };
        let _guard = invite_lock.lock().await;
        if let Ok(mut store) = crate::invite::InviteStore::load(self.network_name()) {
            let _ = update(&mut store, hash);
        }
    }
}

/// iroh [`ProtocolHandler`](iroh::protocol::ProtocolHandler) adapters: one per
/// ALPN, each handing an accepted connection to the owning service. The iroh
/// `Router` dispatches by ALPN and runs each `accept` on its own task, which
/// replaces the hand-rolled accept loop + `match alpn`. Blobs ships its own
/// handler (`BlobsProtocol`), so it needs no adapter. `FileService` backs *two*
/// ALPNs (files + pair), hence two adapters over the same service. Each service
/// method handles its own errors (logs, closes the connection), so `accept`
/// always reports `Ok`.
#[derive(Clone)]
struct MeshProtocol {
    connections: Arc<ConnectionManager>,
    management: Arc<ManagementService>,
}

impl std::fmt::Debug for MeshProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MeshProtocol")
    }
}

impl iroh::protocol::ProtocolHandler for MeshProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        self.management.connection_established(conn.remote_id());
        Arc::clone(&self.connections)
            .drive_mesh_connection(conn, false)
            .await;
        Ok(())
    }
}

/// One iroh adapter: a newtype over a service whose `$method` takes the
/// accepted connection and handles its own errors.
macro_rules! service_protocol {
    ($name:ident, $service:ty, $method:ident) => {
        #[derive(Clone)]
        struct $name(Arc<$service>);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }

        impl iroh::protocol::ProtocolHandler for $name {
            async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
                self.0.$method(conn).await;
                Ok(())
            }
        }
    };
}

service_protocol!(FilesProtocol, FileService, accept_file_offer);
service_protocol!(PairProtocol, FileService, accept_pair_request);
service_protocol!(ConnectProtocol, ConnectService, accept_connect_request);
service_protocol!(ManagementProtocol, ManagementService, accept_connection);

pub(crate) struct ProtocolRouter {
    blobs: Arc<BlobsProtocol>,
    /// File-transfer + pairing state and their ALPN accept arms. The accept loop
    /// delegates the file and pairing arms to this; `Daemon` holds
    /// the same handle for the IPC-side file/pairing commands.
    files: Arc<FileService>,
    /// `ray connect` state (pending/approved/outgoing maps) and the `CONNECT_ALPN`
    /// accept arm. The accept loop delegates to this; `Daemon` holds the same
    /// handle for the IPC-side connect commands.
    connect: Arc<ConnectService>,
    management: Arc<ManagementService>,
    /// The per-peer mesh connection driver: owns the per-network handler registry,
    /// the frame demux, and the ping-probe map. The mesh ALPN is delegated here;
    /// register/handler_for/`pending_pongs` calls pass through to it.
    conn_mngr: Arc<ConnectionManager>,
}

impl ProtocolRouter {
    pub(crate) fn new(
        blobs: BlobsProtocol,
        files: Arc<FileService>,
        connect: Arc<ConnectService>,
        management: Arc<ManagementService>,
        conn: Arc<ConnectionManager>,
    ) -> Self {
        Self {
            blobs: Arc::new(blobs),
            files,
            connect,
            management,
            conn_mngr: conn,
        }
    }

    /// Install the daemon-wide mesh dispatch context on the connection driver.
    pub(crate) fn set_mesh_dispatch(&self, dispatch: MeshDispatch) {
        self.conn_mngr.set_mesh_dispatch(dispatch);
    }

    /// Register a network's accept handler under its public key. Passthrough to
    /// the connection driver, which owns the handler registry.
    pub(crate) fn register(&self, net_pubkey: EndpointId, handler: AcceptHandler) {
        self.conn_mngr.register(net_pubkey, handler);
    }

    /// In-flight `ray ping` probe map (nonce → oneshot), owned by the driver.
    pub(crate) fn pending_pongs(&self) -> &Arc<DashMap<u64, tokio::sync::oneshot::Sender<()>>> {
        &self.conn_mngr.pending_pongs
    }

    /// Build and spawn the iroh protocol [`Router`](iroh::protocol::Router) for
    /// this endpoint. It owns the accept loop and dispatches each inbound
    /// connection by its negotiated ALPN to the matching handler (blobs, files,
    /// pair, connect, mesh), running each on its own task. Replaces the
    /// hand-rolled accept loop. The returned `Router` aborts when dropped, so the
    /// caller must keep it alive (stashed on `Daemon`) and `shutdown()` it on exit.
    pub(crate) fn build_router(&self, endpoint: Endpoint) -> iroh::protocol::Router {
        let files = || Arc::clone(&self.files);
        let connect = || Arc::clone(&self.connect);
        let management = || Arc::clone(&self.management);
        let mut builder = iroh::protocol::Router::builder(endpoint)
            .accept(iroh_blobs::protocol::ALPN, Arc::clone(&self.blobs))
            .accept(transport::FILES_ALPN, FilesProtocol(files()));
        for alpn in [daemon::PAIR_ALPN, daemon::PAIR_V2_ALPN] {
            builder = builder.accept(alpn, PairProtocol(files()));
        }
        for alpn in [transport::CONNECT_ALPN, transport::INVITE_ALPN] {
            builder = builder.accept(alpn, ConnectProtocol(connect()));
        }
        for alpn in [
            crate::management::ALPN,
            crate::management::V2_ALPN,
            crate::management::LEGACY_ALPN,
        ] {
            builder = builder.accept(alpn, ManagementProtocol(management()));
        }
        for alpn in transport::mesh_alpns() {
            builder = builder.accept(
                alpn,
                MeshProtocol {
                    connections: Arc::clone(&self.conn_mngr),
                    management: management(),
                },
            );
        }
        builder.spawn()
    }

    /// Drive one mesh connection for its whole lifetime. Passthrough to the
    /// connection manager, which owns the driver, demux, and handler registry.
    /// Used by the accept loop (above, `pre_registered = false`) and the dial side
    /// (`pre_registered = true`).
    pub(crate) async fn drive_mesh_connection(
        self: Arc<Self>,
        conn: Connection,
        pre_registered: bool,
    ) {
        self.management.connection_established(conn.remote_id());
        Arc::clone(&self.conn_mngr)
            .drive_mesh_connection(conn, pre_registered)
            .await;
    }
}

#[cfg(test)]
mod tests {
    mod welcome_delivery {
        use super::super::*;
        use iroh::RelayMode;
        use iroh::endpoint::{ConnectionError, presets};

        #[tokio::test]
        async fn welcome_arrives_before_a_duplicate_connection_is_closed() {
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
            let mut connections = Vec::new();
            for _ in 0..2 {
                let incoming = {
                    let server = server.clone();
                    tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() })
                };
                let outgoing = client.connect(server.addr(), &alpn).await.unwrap();
                connections.push((incoming.await.unwrap(), outgoing));
            }
            let session_id = |conn: &Connection| {
                let mut id = [0u8; 32];
                conn.export_keying_material(&mut id, b"EXPORTER-rayfish-mesh-selection-v1", b"")
                    .unwrap();
                id
            };
            connections.sort_by_key(|(server_conn, _)| session_id(server_conn));
            let (old_server, _old_client) = connections.remove(0);
            let (new_server, new_client) = connections.remove(0);
            let peers = PeerTable::new();
            let client_id = client.id();
            peers.add(derive_ipv6(&client_id), old_server, client_id, "existing");
            let network_key = SecretKey::generate().public();
            let server_peers = peers.clone();
            let join_reply = tokio::spawn(async move {
                let (mut send, mut recv) = new_server.accept_bi().await.unwrap();
                assert!(matches!(
                    control::recv_msg(&mut recv).await.unwrap(),
                    ControlMsg::JoinRequest { .. }
                ));
                send_welcome(
                    &mut send,
                    network_key,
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
                server_peers.add(derive_ipv6(&client_id), new_server, client_id, "joined");
            });
            let (mut send, mut recv) = new_client.open_bi().await.unwrap();
            control::send_msg(
                &mut send,
                Some(network_key),
                &ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: None,
                    device_cert: None,
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(5), control::recv_msg(&mut recv))
                    .await
                    .unwrap()
                    .unwrap(),
                ControlMsg::Welcome { .. }
            ));
            recv.stop(VarInt::from_u32(0)).unwrap();
            drop(recv);
            join_reply.await.unwrap();
            let closed = tokio::time::timeout(Duration::from_secs(5), new_client.closed())
                .await
                .unwrap();
            assert!(matches!(
                closed,
                ConnectionError::ApplicationClosed(close)
                    if close.error_code == VarInt::from_u32(forward::REPLACED_CONNECTION_CODE)
            ));
            client.close().await;
            server.close().await;
        }
    }

    mod admission_rollback {
        use super::super::*;

        fn member(identity: EndpointId, hostname: &str) -> Member {
            Member {
                hostname: Some(hostname.to_string()),
                ..Member::for_test(identity)
            }
        }

        #[test]
        fn a_member_claim_that_is_not_one_label_is_dropped() {
            let peer = SecretKey::generate().public();
            assert_eq!(
                valid_claim(peer, Some("laptop".into())),
                Some("laptop".into())
            );
            assert_eq!(valid_claim(peer, Some("web.prod".into())), None);
            assert_eq!(valid_claim(peer, None), None);
        }

        #[test]
        fn durability_pending_admission_keeps_a_single_use_invite_spent() {
            assert!(AdmissionResult::PendingDurability.keeps_invite_spent());
            assert!(!AdmissionResult::Denied.keeps_invite_spent());
        }

        #[test]
        fn durability_pending_admission_does_not_report_a_joined_ip() {
            assert_eq!(AdmissionResult::PendingDurability.into_ip(), None);
        }

        #[test]
        fn failed_readmission_restores_the_displaced_member() {
            let identity = SecretKey::generate().public();
            let old = member(identity, "old-name");
            let tentative = member(identity, "new-name");
            let mut members = MemberList::from(vec![tentative.clone()]);

            assert!(restore_displaced_member(
                &mut members,
                &tentative,
                Some(old.clone())
            ));

            assert_eq!(members.get(&identity), Some(&old));
        }

        #[test]
        fn failed_first_admission_removes_the_tentative_member() {
            let identity = SecretKey::generate().public();
            let tentative = member(identity, "new-name");
            let mut members = MemberList::from(vec![tentative.clone()]);

            assert!(restore_displaced_member(&mut members, &tentative, None));

            assert!(members.get(&identity).is_none());
        }

        #[test]
        fn failed_admission_does_not_overwrite_a_concurrent_member_update() {
            let identity = SecretKey::generate().public();
            let tentative = member(identity, "tentative-name");
            let concurrent = member(identity, "concurrent-name");
            let displaced = member(identity, "old-name");
            let mut members = MemberList::from(vec![concurrent.clone()]);

            assert!(!restore_displaced_member(
                &mut members,
                &tentative,
                Some(displaced)
            ));

            assert_eq!(members.get(&identity), Some(&concurrent));
        }
    }

    mod record_freshness {
        use super::super::*;

        /// Nothing applied yet, so there is no rollback to refuse.
        #[test]
        fn any_record_passes_an_empty_floor() {
            assert!(record_is_newer(1, None));
            assert!(record_is_newer(0, None));
        }

        /// The replay this guards. A signature says who authored a record, never
        /// when, so an old record for this network stays valid forever and its hash
        /// differs from the current one, which is all the previous check compared. It
        /// would re-seat kicked members, restore devices the blob nullified, and
        /// revert the suggested firewall.
        #[test]
        fn an_older_record_is_refused() {
            assert!(!record_is_newer(500, Some(1_000)));
        }

        /// Equal timestamps with different contents give no ordering, so we keep
        /// what we have and wait for the next republish rather than guess.
        #[test]
        fn an_equal_timestamp_is_refused() {
            assert!(!record_is_newer(1_000, Some(1_000)));
        }

        #[test]
        fn a_newer_record_is_taken() {
            assert!(record_is_newer(1_001, Some(1_000)));
        }
    }

    mod stranger_policy {
        use super::super::*;
        use crate::membership::test_id as eid;

        /// The three ways a peer our roster does not list may legitimately speak.
        #[test]
        fn only_the_pre_membership_messages_pass() {
            for msg in [
                ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: None,
                    device_cert: None,
                },
                ControlMsg::MeshHello {
                    identity: eid(1),
                    hostname: None,
                    device_cert: None,
                },
                ControlMsg::SignedRecord { packet: vec![] },
            ] {
                assert!(stranger_may_send(&msg), "{msg:?} must reach a coordinator");
            }
        }

        /// Everything a member says, a stranger may not. Listed one by one rather
        /// than by negation so that adding a `ControlMsg` variant is a decision made
        /// here, not a default inherited silently.
        #[test]
        fn member_messages_are_refused_from_a_stranger() {
            for msg in [
                // Coordinator authority.
                ControlMsg::MemberApproved {
                    identity: eid(1),
                    hostname: None,
                    device_cert: None,
                },
                ControlMsg::AdminGrant {
                    network_pubkey: eid(1),
                    secret_key: [0u8; 32],
                },
                ControlMsg::InviteShare {
                    id: "ab".into(),
                    secret_hash: vec![],
                    expires: 0,
                },
                ControlMsg::InviteUsed {
                    secret_hash: vec![],
                },
                ControlMsg::KickedFromNetwork,
                // Triggers: cheap to send, a DHT resolve plus a blob fetch to honor.
                ControlMsg::MemberSync,
                ControlMsg::BlobUpdated,
                // A member's statements about itself, and its departure.
                ControlMsg::ExitNodeOffer {
                    enabled: true,
                    exit_families: ExitFamilies::Dual,
                },
                ControlMsg::LeaveNetwork,
            ] {
                assert!(!stranger_may_send(&msg), "{msg:?} must need membership");
            }
        }
    }

    mod direct_grant {
        use super::super::*;
        use crate::membership::test_id as eid;

        fn state_with_members(ids: &[EndpointId]) -> SharedNetworkState {
            let mut list = MemberList::new();
            for (i, id) in ids.iter().enumerate() {
                list.add(Member {
                    is_coordinator: i == 0,
                    ..Member::for_test(*id)
                });
            }
            Arc::new(RwLock::new(NetworkState::new(
                GroupBlob {
                    members: list,
                    name: Some("team-alex".to_string()),
                    ..Default::default()
                },
                eid(200),
                "team-alex",
            )))
        }

        fn direct_net(peer: Option<EndpointId>) -> config::NetworkConfig {
            let mut net = config::empty_network_config("team-alex");
            net.direct = true;
            net.direct_peer = peer;
            net
        }

        /// The peer the link was minted for gets the network key: that is the whole
        /// point of a direct link being symmetric.
        #[test]
        fn the_minted_for_peer_is_granted() {
            let (me, peer) = (eid(1), eid(2));
            let state = state_with_members(&[me]);
            assert!(grants_direct_key(&direct_net(Some(peer)), peer, &state));
        }

        /// The regression. A direct network approving a *second* peer later (via
        /// `ray requests accept`) used to hand it the network key too, because the
        /// grant keyed on the network being `direct` rather than on who the link was
        /// for. Nothing tells the user they just made a stranger a co-coordinator.
        #[test]
        fn a_later_approved_peer_is_not_granted() {
            let (me, peer, third) = (eid(1), eid(2), eid(3));
            let state = state_with_members(&[me, peer]);
            assert!(!grants_direct_key(&direct_net(Some(peer)), third, &state));
        }

        /// An ordinary mesh never grants, approved or not.
        #[test]
        fn a_normal_network_never_grants() {
            let (me, peer) = (eid(1), eid(2));
            let state = state_with_members(&[me]);
            let mut net = direct_net(Some(peer));
            net.direct = false;
            assert!(!grants_direct_key(&net, peer, &state));
        }

        #[test]
        fn legacy_link_replays_the_grant_to_its_seated_coordinator() {
            let (me, peer) = (eid(1), eid(2));
            let state = state_with_members(&[me, peer]);
            state
                .write()
                .unwrap()
                .group
                .members
                .get_mut(&peer)
                .unwrap()
                .is_coordinator = true;

            assert!(grants_direct_key(&direct_net(None), peer, &state));
        }

        /// Links minted before `direct_peer` was recorded keep working while we are
        /// still alone on them, which is the state they sit in until their one peer
        /// arrives.
        #[test]
        fn legacy_link_grants_only_while_unformed() {
            let (me, peer, third) = (eid(1), eid(2), eid(3));
            let alone = state_with_members(&[me]);
            assert!(grants_direct_key(&direct_net(None), peer, &alone));
            // Once the link has both ends, a third peer gets nothing.
            let formed = state_with_members(&[me, peer]);
            assert!(!grants_direct_key(&direct_net(None), third, &formed));
        }
    }

    mod hello_identity {
        use super::super::*;
        use crate::membership::test_key as key;

        /// The regression this whole helper exists for. A peer claiming its own
        /// transport key used to skip cert verification entirely, and the very next
        /// line recorded the cert's `user_identity` in the daemon-wide
        /// `device_user_map`. That map is what the inbound firewall and mesh SSH
        /// authorize on, so an unsigned cert naming a victim handed the sender the
        /// victim's rules on this node. An unverifiable cert must buy nothing.
        #[test]
        fn unsigned_cert_claiming_own_key_is_refused() {
            let attacker = key(1).public();
            let victim = key(2).public();
            // Signed by the attacker's *own* key but asserting the victim as the
            // user identity: `verify()` fails because the signature does not check
            // out against the claimed `user_identity`.
            let forged = control::DeviceCert {
                user_identity: victim,
                device_key: attacker,
                generation: 0,
                signature: key(1).sign(attacker.as_bytes()),
            };
            assert!(!forged.verify(), "test fixture must be an invalid cert");
            assert_eq!(
                check_hello_identity(attacker, attacker, Some(&forged), false),
                HelloIdentity::Reject,
            );
        }

        /// A cert that verifies but names a *different* device is someone else's,
        /// replayed. Binding it to whoever presented it is the same escalation by
        /// another route.
        #[test]
        fn valid_cert_for_another_device_is_refused() {
            let user = key(1);
            let real_device = key(2).public();
            let attacker = key(3).public();
            let cert = control::DeviceCert::create(&user, &real_device, 0);
            assert!(cert.verify());
            assert_eq!(
                check_hello_identity(attacker, attacker, Some(&cert), false),
                HelloIdentity::Reject,
            );
        }

        /// The legitimate case: a cert signed by the user over this very device key
        /// binds it, but does not let the sender claim the user identity.
        #[test]
        fn valid_cert_binds_its_own_device() {
            let user = key(1);
            let device = key(2).public();
            let cert = control::DeviceCert::create(&user, &device, 0);
            // Speaking as itself.
            assert_eq!(
                check_hello_identity(device, device, Some(&cert), false),
                HelloIdentity::Accept(Some(user.public())),
            );
            // Speaking as its user identity is refused: the route would be for the
            // user's address over this device's connection.
            assert_eq!(
                check_hello_identity(device, user.public(), Some(&cert), false),
                HelloIdentity::Reject,
            );
        }

        /// No cert at all is fine, it just proves nothing beyond the transport key.
        /// Claiming another identity without one is not.
        #[test]
        fn certless_hello_speaks_only_for_itself() {
            let peer = key(1).public();
            let other = key(2).public();
            assert_eq!(
                check_hello_identity(peer, peer, None, false),
                HelloIdentity::Accept(None),
            );
            assert_eq!(
                check_hello_identity(peer, other, None, false),
                HelloIdentity::Reject,
            );
        }

        /// `ray unpair` cannot invalidate a signature, so the nullifier set is the
        /// only thing standing between a revoked device and the user's rights. A
        /// still-valid revoked cert earns no binding.
        #[test]
        fn nullified_device_earns_no_binding() {
            let user = key(1);
            let device = key(2).public();
            let cert = control::DeviceCert::create(&user, &device, 0);
            // Asked across every network this node runs, not just the one the hello
            // arrived on, since the binding it guards is daemon-wide.
            assert_eq!(
                check_hello_identity(device, device, Some(&cert), true),
                HelloIdentity::Accept(None),
            );
            assert_eq!(
                check_hello_identity(device, user.public(), Some(&cert), true),
                HelloIdentity::Reject,
            );
        }
    }

    mod pending_cap {
        use super::super::*;
        use crate::membership::test_id as eid;

        fn pending_at(t: Instant) -> PendingJoin {
            PendingJoin {
                denied: false,
                hostname: None,
                device_cert: None,
                requested_at: t,
            }
        }

        #[test]
        fn no_eviction_below_cap() {
            let mut pending = HashMap::new();
            pending.insert(eid(1), pending_at(Instant::now()));
            assert_eq!(evict_oldest_pending(&mut pending, eid(2), 4), None);
            assert_eq!(pending.len(), 1);
        }

        #[test]
        fn member_admits_any_seated_users_device() {
            let user = iroh::SecretKey::from([7u8; 32]);
            let user_id = user.public();
            let device = iroh::SecretKey::from([9u8; 32]).public();
            let cert = control::DeviceCert::create(&user, &device, 0);

            let mut members = MemberList::new();
            assert!(
                !member_admits(Some(&cert), &members),
                "a device of nobody seated here still needs approval"
            );

            members.add(Member {
                hostname: Some("laptop".to_string()),
                ..Member::for_test(user_id)
            });
            assert!(
                member_admits(Some(&cert), &members),
                "the laptop is a member, so its paired phone is admitted with it"
            );
            assert!(!member_admits(None, &members), "no cert, no shortcut");
        }

        #[test]
        fn owner_admits_only_matching_user_identity() {
            let owner = iroh::SecretKey::from([7u8; 32]);
            let owner_id = owner.public();
            let device = iroh::SecretKey::from([9u8; 32]).public();
            let cert = control::DeviceCert::create(&owner, &device, 0);

            // Cert signed by this owner -> admit.
            assert!(owner_admits(Some(&cert), owner_id));
            // No cert -> do not auto-admit.
            assert!(!owner_admits(None, owner_id));
            // Cert signed by a different user -> do not auto-admit.
            let other = iroh::SecretKey::from([11u8; 32]).public();
            assert!(!owner_admits(Some(&cert), other));
        }

        #[test]
        fn repeat_request_from_same_peer_never_evicts() {
            let mut pending = HashMap::new();
            for s in 0..4u8 {
                pending.insert(eid(s), pending_at(Instant::now()));
            }
            // eid(1) is already queued: a re-request must not evict anyone.
            assert_eq!(evict_oldest_pending(&mut pending, eid(1), 4), None);
            assert_eq!(pending.len(), 4);
        }

        #[test]
        fn full_queue_evicts_the_oldest() {
            let base = Instant::now();
            let mut pending = HashMap::new();
            // eid(0) is the oldest; later ids are progressively newer.
            for s in 0..4u8 {
                pending.insert(eid(s), pending_at(base + Duration::from_millis(s as u64)));
            }
            let evicted = evict_oldest_pending(&mut pending, eid(99), 4);
            assert_eq!(evicted, Some(eid(0)));
            assert_eq!(pending.len(), 3);
            assert!(!pending.contains_key(&eid(0)));
        }
    }

    mod signed_record_fast_path {
        use super::super::*;
        use crate::daemon::mesh::reconvergence::tests::apply::{MemberFixture, NETWORK};

        /// A record whose blob could not be fetched leaves the floor where it was, so
        /// the next attempt at the same record is still taken. The fast path used to
        /// advance the floor first, and a failed fetch then had every later path
        /// refuse the record as a replay.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_unfetched_record_does_not_advance_the_floor() {
            let fx = MemberFixture::start().await;
            let handler = MemberAcceptState {
                network_name: NETWORK.to_string(),
                state: Arc::clone(&fx.state),
                net_pubkey: fx.key.public(),
                my_identity: fx.daemon.transport.endpoint.id(),
                registry: Arc::clone(&fx.daemon.registry),
                invite_lock: Arc::new(AsyncMutex::new(())),
                reconverge_notify: Arc::new(tokio::sync::Notify::new()),
            };
            // No peer or seed can serve this blob.
            let hash = blake3::hash(b"a blob nobody holds");
            let packet = dht::encode_network_record(&fx.key, &hash, &[]).unwrap();
            let floor = fx.state.read().unwrap().last_record_timestamp;

            handler.apply_signed_record(packet.as_bytes()).await;

            assert_eq!(fx.state.read().unwrap().last_record_timestamp, floor);
            let record = SignedGroupRecord::from_packet(&packet).unwrap();
            let retry =
                apply_group_record(&handler.registry, NETWORK, &fx.state, &None, &record).await;
            assert_eq!(retry, ReconvergeOutcome::Unfetched);
            fx.finish().await;
        }

        /// A replay of the current record that is no newer than the floor returns
        /// before the commit lock. Each one used to take it and then write config
        /// and send, for anyone who knows the network id. The first sight of the
        /// record still raises the floor.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_replayed_current_record_does_no_work() {
            let fx = MemberFixture::start().await;
            let handler = MemberAcceptState {
                network_name: NETWORK.to_string(),
                state: Arc::clone(&fx.state),
                net_pubkey: fx.key.public(),
                my_identity: fx.daemon.transport.endpoint.id(),
                registry: Arc::clone(&fx.daemon.registry),
                invite_lock: Arc::new(AsyncMutex::new(())),
                reconverge_notify: Arc::new(tokio::sync::Notify::new()),
            };
            let current = fx
                .state
                .read()
                .unwrap()
                .converged_hash
                .expect("a resumed member has a converged hash");
            let packet = dht::encode_network_record(&fx.key, &current, &[]).unwrap();

            handler.apply_signed_record(packet.as_bytes()).await;
            assert_eq!(
                fx.state.read().unwrap().last_record_timestamp,
                Some(packet.timestamp().as_micros())
            );

            let commit = Arc::clone(&fx.state.read().unwrap().snapshot_commit);
            let held = commit.lock().await;
            tokio::time::timeout(
                Duration::from_secs(5),
                handler.apply_signed_record(packet.as_bytes()),
            )
            .await
            .expect("the replay returns without waiting on the commit lock");
            drop(held);
            fx.finish().await;
        }
    }

    mod concurrent_admission {
        use super::super::*;
        use crate::daemon::testing::{hold_network, loopback_endpoint_on, test_registry};

        #[tokio::test]
        async fn admissions_waiting_on_one_commit_get_distinct_hostnames() {
            let env = crate::config::TestConfigDir::new();
            let (local, registry) = test_registry(env.dir.path()).await;
            let state = hold_network(&registry, "home", NetworkRole::Coordinator, vec![], vec![]);
            let handler = CoordinatorAcceptState {
                registry,
                network_name: "home".into(),
                state: Arc::clone(&state),
                dht_notify: None,
                invite_lock: Arc::new(AsyncMutex::new(())),
            };
            let alpn = transport::mesh_alpn();
            let mut joiners = Vec::new();
            for _ in 0..2 {
                let remote = loopback_endpoint_on(Default::default(), vec![alpn.clone()]).await;
                let (conn, remote_conn) =
                    tokio::join!(local.connect(remote.addr(), &alpn), async {
                        remote.accept().await.unwrap().await.unwrap()
                    });
                let conn = conn.unwrap();
                let (send, _recv) = conn.open_bi().await.unwrap();
                joiners.push((conn, send, remote.id(), remote, remote_conn));
            }
            let second = joiners.pop().unwrap();
            let first = joiners.pop().unwrap();

            let commit = Arc::clone(&state.read().unwrap().snapshot_commit);
            let guard = commit.lock().await;
            let admit = |conn, send, id| {
                handler.admit_peer(conn, send, id, Some("name".into()), None, false, false)
            };
            tokio::join!(
                admit(&first.0, first.1, first.2),
                admit(&second.0, second.1, second.2),
                async { drop(guard) },
            );

            let mut names: Vec<String> = state
                .read()
                .unwrap()
                .group
                .members
                .iter()
                .filter_map(|m| m.hostname.clone())
                .collect();
            names.sort();
            assert_eq!(names, ["name", "name-1"]);
        }
    }

    mod control_frame {
        use super::super::*;
        use crate::config::TestConfigDir;
        use crate::daemon::testing::{
            ServedNetwork, loopback_endpoint_on, make_network_state, sample_registry,
            sample_test_endpoint, seated, serve_coordinator,
        };

        /// The live state and context behind a handler, whichever role it is. Lets a
        /// test seat members and device bindings on a handler it just built.
        fn handler_parts(h: &AcceptHandler) -> (&SharedNetworkState, &Arc<NetworkRegistry>) {
            match h {
                AcceptHandler::Coordinator(s) => (&s.state, &s.registry),
                AcceptHandler::Member(s) => (&s.state, &s.registry),
            }
        }

        /// The demux wall: a peer on the roster may speak for this network.
        #[tokio::test]
        async fn knows_sender_accepts_a_seated_member() {
            let h = sample_coordinator_handler().await;
            let (state, _) = handler_parts(&h);
            let member = SecretKey::from_bytes(&[9u8; 32]).public();
            state.write().unwrap().group.members.add(seated(member));
            assert!(h.knows_sender(member));
        }

        /// A peer approved but not yet seated is still accounted for: it is mid-join
        /// and its `MeshHello` is what completes the admission.
        #[tokio::test]
        async fn knows_sender_accepts_an_approved_peer() {
            let h = sample_coordinator_handler().await;
            let (state, _) = handler_parts(&h);
            let peer = SecretKey::from_bytes(&[10u8; 32]).public();
            {
                let mut s = state.write().unwrap();
                s.group.approved.approve(ApprovedEntry::for_test(peer));
            }
            assert!(h.knows_sender(peer));
        }

        /// The branch the doc comment calls out: a paired peer can be on the roster
        /// under its *user* identity while its frames arrive under a device key, so
        /// the lookup has to try the resolved identity too.
        #[tokio::test]
        async fn knows_sender_resolves_a_device_to_its_roster_user() {
            let h = sample_coordinator_handler().await;
            let (state, registry) = handler_parts(&h);
            let user = SecretKey::from_bytes(&[11u8; 32]).public();
            let device = SecretKey::from_bytes(&[12u8; 32]).public();
            state.write().unwrap().group.members.add(seated(user));
            // Unmapped, the device key is a stranger.
            assert!(!h.knows_sender(device));
            registry.device_user_map.insert(device, user);
            assert!(h.knows_sender(device));
        }

        /// The case the wall exists for: knowing the room id is not being in the room.
        #[tokio::test]
        async fn knows_sender_refuses_a_stranger() {
            let h = sample_coordinator_handler().await;
            let (state, _) = handler_parts(&h);
            let member = SecretKey::from_bytes(&[13u8; 32]).public();
            state.write().unwrap().group.members.add(seated(member));
            let stranger = SecretKey::from_bytes(&[14u8; 32]).public();
            assert!(!h.knows_sender(stranger));
        }

        async fn sample_coordinator_handler() -> AcceptHandler {
            let tmp = tempfile::tempdir().unwrap();
            let blob_store = FsStore::load(tmp.path()).await.unwrap();
            let my_key = SecretKey::from_bytes(&[2u8; 32]);
            let my_id = my_key.public();
            let registry = sample_registry(
                sample_test_endpoint().await,
                IrohIdentityProvider::new(my_id),
                blob_store.clone(),
            );
            AcceptHandler::Coordinator(Arc::new(CoordinatorAcceptState {
                registry,
                network_name: "test-net".to_string(),
                state: make_network_state(),
                dht_notify: None,
                invite_lock: Arc::new(AsyncMutex::new(())),
            }))
        }

        async fn sample_member_handler() -> AcceptHandler {
            let tmp = tempfile::tempdir().unwrap();
            let blob_store = FsStore::load(tmp.path()).await.unwrap();
            let my_key = SecretKey::from_bytes(&[3u8; 32]);
            let my_id = my_key.public();
            let endpoint = sample_test_endpoint().await;
            let registry = sample_registry(
                endpoint.clone(),
                IrohIdentityProvider::new(my_id),
                blob_store.clone(),
            );
            AcceptHandler::Member(Arc::new(MemberAcceptState {
                network_name: "test-net".to_string(),
                state: make_network_state(),
                net_pubkey: SecretKey::from_bytes(&[1u8; 32]).public(),
                my_identity: my_id,
                registry,
                invite_lock: Arc::new(AsyncMutex::new(())),
                reconverge_notify: Arc::new(tokio::sync::Notify::new()),
            }))
        }

        #[tokio::test]
        async fn reconnect_registration_survives_a_stopped_welcome_reply() {
            for stop_reply in [false, true] {
                let alpn = transport::mesh_alpn();
                let server = Endpoint::builder(iroh::endpoint::presets::N0)
                    .alpns(vec![alpn.clone()])
                    .relay_mode(iroh::RelayMode::Disabled)
                    .bind()
                    .await
                    .unwrap();
                let client = Endpoint::builder(iroh::endpoint::presets::N0)
                    .alpns(vec![alpn.clone()])
                    .relay_mode(iroh::RelayMode::Disabled)
                    .bind()
                    .await
                    .unwrap();
                let (outgoing, incoming) =
                    tokio::join!(client.connect(server.addr(), &alpn), async {
                        server.accept().await.unwrap().await.unwrap()
                    },);
                let outgoing = outgoing.unwrap();
                let handler = sample_coordinator_handler().await;
                let (state, registry) = handler_parts(&handler);
                let mut member = seated(client.id());
                member.hostname = Some("member".to_string());
                state.write().unwrap().group.members.add(member);
                let ip = derive_ipv6(&client.id());
                // The first network has already registered and announced itself.
                // The coordinator's hello adds a second network to this connection.
                registry
                    .peers
                    .add(ip, incoming.clone(), client.id(), "other-net");
                let net_key = state.read().unwrap().network_public_key;
                let (mut send, recv) = outgoing.open_bi().await.unwrap();
                let mut recv = Some(recv);
                if stop_reply {
                    // A legacy peer can discard the receive half immediately.
                    drop(recv.take());
                }
                control::send_msg(
                    &mut send,
                    Some(net_key),
                    &ControlMsg::MeshHello {
                        identity: client.id(),
                        hostname: Some("member".to_string()),
                        device_cert: None,
                    },
                )
                .await
                .unwrap();
                let (reply, mut request) = incoming.accept_bi().await.unwrap();
                let control::FrameRead::Frame(frame) =
                    control::recv_frame(&mut request).await.unwrap()
                else {
                    panic!("expected MeshHello");
                };
                if stop_reply {
                    // Ensure STOP_SENDING arrives before the handler writes Welcome,
                    // making the failure deterministic rather than timing-dependent.
                    assert_eq!(
                        tokio::time::timeout(Duration::from_secs(3), reply.stopped())
                            .await
                            .unwrap()
                            .unwrap(),
                        Some(VarInt::from_u32(0))
                    );
                }
                let registered = handler
                    .handle_frame(&incoming, reply, client.id(), frame.msg)
                    .await;
                assert!(registry.peers.shares_network_v6(&ip, "other-net"));
                assert!(registry.peers.shares_network_v6(&ip, "test-net"));
                assert_eq!(
                    registered,
                    Some(ip),
                    "the demux must announce handles for the registered network even if Welcome fails"
                );
                assert_eq!(
                    registry.dns.hostname_table.read().await["test-net"]["member"],
                    ip,
                    "a failed reply must not skip the peer's DNS refresh"
                );
                if let Some(mut recv) = recv {
                    assert!(matches!(
                        tokio::time::timeout(Duration::from_secs(3), control::recv_msg(&mut recv))
                            .await
                            .unwrap()
                            .unwrap(),
                        ControlMsg::Welcome { .. }
                    ));
                }
            }
        }

        /// A plain member takes a seated peer's name only from the signed record. A
        /// `MeshHello` claiming another name must leave the roster and Magic DNS on
        /// the signed one, or any member could pick the name others resolve it by.
        #[tokio::test]
        async fn member_ignores_hostname_claim_in_mesh_hello() {
            let alpn = transport::mesh_alpn();
            let server = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let client = Endpoint::builder(iroh::endpoint::presets::N0)
                .alpns(vec![alpn.clone()])
                .relay_mode(iroh::RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let (outgoing, incoming) = tokio::join!(client.connect(server.addr(), &alpn), async {
                server.accept().await.unwrap().await.unwrap()
            });
            let outgoing = outgoing.unwrap();
            let handler = sample_member_handler().await;
            let (state, registry) = handler_parts(&handler);
            let ip = derive_ipv6(&client.id());
            let mut member = seated(client.id());
            member.hostname = Some("signed-name".to_string());
            state.write().unwrap().group.members.add(member);
            dns::update_hostname(
                &registry.dns.hostname_table,
                &registry.dns.reverse_table,
                "test-net",
                "signed-name",
                ip,
            )
            .await;

            let net_key = SecretKey::from_bytes(&[1u8; 32]).public();
            let (mut send, _recv) = outgoing.open_bi().await.unwrap();
            control::send_msg(
                &mut send,
                Some(net_key),
                &ControlMsg::MeshHello {
                    identity: client.id(),
                    hostname: Some("claimed-name".to_string()),
                    device_cert: None,
                },
            )
            .await
            .unwrap();
            let (reply, mut request) = incoming.accept_bi().await.unwrap();
            let control::FrameRead::Frame(frame) = control::recv_frame(&mut request).await.unwrap()
            else {
                panic!("expected MeshHello");
            };
            let registered = tokio::time::timeout(
                Duration::from_secs(5),
                handler.handle_frame(&incoming, reply, client.id(), frame.msg),
            )
            .await
            .expect("the hello is handled");

            assert_eq!(registered, Some(ip), "a seated member is still registered");
            assert_eq!(
                state
                    .read()
                    .unwrap()
                    .group
                    .members
                    .get(&client.id())
                    .and_then(|m| m.hostname.clone())
                    .as_deref(),
                Some("signed-name"),
            );
            let table = registry.dns.hostname_table.read().await;
            assert_eq!(table["test-net"].get("signed-name"), Some(&ip));
            assert_eq!(table["test-net"].get("claimed-name"), None);
            drop(table);
            client.close().await;
            server.close().await;
        }

        #[tokio::test]
        async fn register_replaces_member_handler_with_coordinator() {
            // AcceptHandler exposes whether it is the coordinator variant.
            assert!(!sample_member_handler().await.is_coordinator());
            assert!(sample_coordinator_handler().await.is_coordinator());
        }

        #[tokio::test]
        async fn exit_offer_is_recorded_by_every_handler_role() {
            // `ExitNodeOffer` must be handled identically by both accept-handler
            // roles: it once reached only the Member dispatch, so a plain
            // coordinator (the one node that can record the offer on the signed
            // roster) silently discarded it and no exit node was ever advertised.
            use crate::membership::{ExitFamilies, Member};
            for handler in [
                sample_coordinator_handler().await,
                sample_member_handler().await,
            ] {
                let (registry, state) = match &handler {
                    AcceptHandler::Coordinator(s) => {
                        (Arc::clone(&s.registry), Arc::clone(&s.state))
                    }
                    AcceptHandler::Member(s) => (Arc::clone(&s.registry), Arc::clone(&s.state)),
                };
                // Hold the network key (recording needs it) and list the sender.
                let sender = SecretKey::from_bytes(&[9u8; 32]).public();
                {
                    let mut s = state.write().unwrap();
                    s.network_secret_key = Some(SecretKey::from_bytes(&[1u8; 32]));
                    s.group.members.add(Member::for_test(sender));
                }
                registry.networks.insert(
                    "test-net".to_string(),
                    NetworkHandle {
                        name: "test-net".to_string(),
                        network_key: state.read().unwrap().network_public_key,
                        role: NetworkRole::Coordinator,
                        state: Arc::clone(&state),
                        dht_notify: None,
                        cancel: CancellationToken::new(),
                        tasks: Vec::new(),
                        invite_lock: Arc::new(AsyncMutex::new(())),
                        incompatible: None,
                    },
                );
                assert!(
                    handler.handle_common(
                        sender,
                        &ControlMsg::ExitNodeOffer {
                            enabled: true,
                            exit_families: ExitFamilies::Dual,
                        },
                    ),
                    "ExitNodeOffer must be consumed by the role-independent dispatch"
                );
                // The recording runs off the demux loop; wait for it to land.
                let mut recorded = false;
                for _ in 0..100 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    // Both halves of the offer: the IPv6 claim rides the same message
                    // and has to reach the signed roster with it, or an IPv6-only
                    // client sees a gateway it will refuse to select.
                    let done = state
                        .read()
                        .unwrap()
                        .group
                        .members
                        .get(&sender)
                        .is_some_and(|m| m.exit_node && m.exit_families.carries_v6());
                    if done {
                        recorded = true;
                        break;
                    }
                }
                assert!(
                    recorded,
                    "exit offer not recorded (coordinator variant: {})",
                    handler.is_coordinator()
                );
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn exit_offer_over_the_wire_reaches_the_coordinator_roster() {
            // End-to-end replication of the original bug: a member opens a real mesh
            // connection to a coordinator and sends `ExitNodeOffer` over it. The frame
            // has to travel through the connection demux into the coordinator's
            // recording path and flip the member's roster `exit_node` flag. Before the
            // fix the coordinator's accept handler dropped the frame on its catch-all,
            // so nothing was recorded and no exit node was ever advertised.
            use crate::membership::{ExitFamilies, Member};
            use iroh::endpoint::presets;
            use iroh::{Endpoint, RelayMode, SecretKey};

            let alpn = transport::mesh_alpn();

            // Coordinator (accepts) and member (dials), on loopback with relay
            // disabled for a deterministic direct connection.
            let coord_key = SecretKey::from_bytes(&[7u8; 32]);
            let coord_id = coord_key.public();
            let coord_ep = Endpoint::builder(presets::N0)
                .secret_key(coord_key)
                .alpns(vec![alpn.clone()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let member_ep = Endpoint::builder(presets::N0)
                .secret_key(SecretKey::from_bytes(&[8u8; 32]))
                .alpns(vec![alpn.clone()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let member_id = member_ep.id();

            // Coordinator registry holding the network key, member already in roster.
            let tmp = tempfile::tempdir().unwrap();
            let blob_store = FsStore::load(tmp.path()).await.unwrap();
            let registry = sample_registry(
                coord_ep.clone(),
                IrohIdentityProvider::new(coord_id),
                blob_store.clone(),
            );
            let state = make_network_state();
            let net_pubkey = state.read().unwrap().network_public_key;
            {
                let mut s = state.write().unwrap();
                s.network_secret_key = Some(SecretKey::from_bytes(&[1u8; 32]));
                s.group.members.add(Member::for_test(member_id));
            }
            registry.networks.insert(
                "test-net".to_string(),
                NetworkHandle {
                    name: "test-net".to_string(),
                    network_key: net_pubkey,
                    role: NetworkRole::Coordinator,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );

            // Coordinator accepts and drives the demux; member dials.
            let coord_addr = coord_ep.addr();
            let accept = serve_coordinator(
                &coord_ep,
                &registry,
                vec![ServedNetwork {
                    key: net_pubkey,
                    name: "test-net",
                    state: Arc::clone(&state),
                }],
            );
            let conn = member_ep
                .connect(coord_addr, &alpn)
                .await
                .expect("member dials coordinator");

            // Member advertises its exit-node offer over the wire.
            let (mut send, _recv) = conn.open_bi().await.unwrap();
            control::send_msg(
                &mut send,
                Some(net_pubkey),
                &ControlMsg::ExitNodeOffer {
                    enabled: true,
                    exit_families: ExitFamilies::V4,
                },
            )
            .await
            .unwrap();

            // The coordinator's roster must reflect the offer.
            let mut recorded = false;
            for _ in 0..300 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if state
                    .read()
                    .unwrap()
                    .group
                    .members
                    .get(&member_id)
                    .is_some_and(|m| m.exit_node)
                {
                    recorded = true;
                    break;
                }
            }
            accept.abort();
            assert!(
                recorded,
                "coordinator did not record the member's exit-node offer received over the wire"
            );
        }

        #[tokio::test]
        async fn denied_request_is_delivered_on_retry_instead_of_being_queued_again() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let coordinator = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let joiner = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                coordinator.clone(),
                IrohIdentityProvider::new(coordinator.id()),
                store.clone(),
            );
            let state = make_network_state();
            let network_key = state.read().unwrap().network_public_key;
            registry.networks.insert(
                "test-net".into(),
                NetworkHandle {
                    name: "test-net".into(),
                    network_key,
                    role: NetworkRole::Coordinator,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            let accepting = serve_coordinator(
                &coordinator,
                &registry,
                vec![ServedNetwork {
                    key: network_key,
                    name: "test-net",
                    state: Arc::clone(&state),
                }],
            );
            let connection = joiner.connect(coordinator.addr(), &alpn).await.unwrap();
            for attempt in 0..2 {
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                control::send_msg(
                    &mut send,
                    Some(network_key),
                    &ControlMsg::JoinRequest {
                        invite_secret: None,
                        hostname: Some("joining-peer".into()),
                        device_cert: None,
                    },
                )
                .await
                .unwrap();
                let reply =
                    tokio::time::timeout(Duration::from_secs(5), control::recv_msg(&mut recv))
                        .await
                        .unwrap()
                        .unwrap();
                // Consume FIN so the handler knows the decision reached the joiner.
                assert!(recv.read_to_end(0).await.unwrap().is_empty());
                if attempt == 1 {
                    assert!(matches!(reply, ControlMsg::JoinDenied { .. }), "{reply:?}");
                } else {
                    assert!(matches!(reply, ControlMsg::JoinPending), "{reply:?}");
                    assert!(registry.deny_request("test-net", "joining-peer").is_ok());
                    assert!(registry.list_requests("test-net").unwrap().is_empty());
                }
            }
            accepting.abort();
            joiner.close().await;
            coordinator.close().await;
            store.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn invalid_hostname_claim_never_enters_the_join_queue() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let coordinator = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let joiner = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                coordinator.clone(),
                IrohIdentityProvider::new(coordinator.id()),
                store.clone(),
            );
            let state = make_network_state();
            let network_key = state.read().unwrap().network_public_key;
            registry.networks.insert(
                "test-net".into(),
                NetworkHandle {
                    name: "test-net".into(),
                    network_key,
                    role: NetworkRole::Coordinator,
                    state: Arc::clone(&state),
                    dht_notify: None,
                    cancel: CancellationToken::new(),
                    tasks: Vec::new(),
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    incompatible: None,
                },
            );
            let accepting = serve_coordinator(
                &coordinator,
                &registry,
                vec![ServedNetwork {
                    key: network_key,
                    name: "test-net",
                    state: Arc::clone(&state),
                }],
            );
            let connection = joiner.connect(coordinator.addr(), &alpn).await.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            control::send_msg(
                &mut send,
                Some(network_key),
                &ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: Some("\x1b[2Jowned".into()),
                    device_cert: None,
                },
            )
            .await
            .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), control::recv_msg(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(reply, ControlMsg::JoinPending), "{reply:?}");
            let requests = registry.list_requests("test-net").unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].hostname, None);
            accepting.abort();
            joiner.close().await;
            coordinator.close().await;
            store.shutdown().await.unwrap();
        }

        /// One coordinator serving two networks, with `device` revoked (`ray unpair`)
        /// on `net-a` only. The device then speaks to the coordinator on `net-b`, which
        /// has not heard about the revocation.
        struct RevokedElsewhere {
            _env: TestConfigDir,
            coord_ep: Endpoint,
            device_ep: Endpoint,
            store: FsStore,
            registry: Arc<NetworkRegistry>,
            state_b: SharedNetworkState,
            net_b: EndpointId,
            user: EndpointId,
            cert: control::DeviceCert,
            accept: tokio::task::JoinHandle<()>,
        }

        impl RevokedElsewhere {
            async fn start(seated_on_b: bool) -> Self {
                use iroh::address_lookup::memory::MemoryLookup;

                let env = TestConfigDir::new();
                let alpn = transport::mesh_alpn();
                let coord_ep = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
                let device_ep = loopback_endpoint_on(MemoryLookup::new(), vec![alpn]).await;
                let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
                let registry = sample_registry(
                    coord_ep.clone(),
                    IrohIdentityProvider::new(coord_ep.id()),
                    store.clone(),
                );
                let user_secret = SecretKey::from_bytes(&[7u8; 32]);
                let user = user_secret.public();
                let cert = control::DeviceCert::create(&user_secret, &device_ep.id(), 1);

                let state_a = make_network_state();
                let net_a = state_a.read().unwrap().network_public_key;
                state_a
                    .write()
                    .unwrap()
                    .group
                    .nullifiers
                    .insert(device_ep.id());
                let state_b = make_network_state();
                let net_b = SecretKey::from_bytes(&[3u8; 32]).public();
                {
                    let mut s = state_b.write().unwrap();
                    s.network_public_key = net_b;
                    s.network_name = "net-b".to_string();
                    if seated_on_b {
                        s.group.members.add(seated(device_ep.id()));
                    }
                }
                for (name, key, state) in [("net-a", net_a, &state_a), ("net-b", net_b, &state_b)] {
                    registry.networks.insert(
                        name.into(),
                        NetworkHandle {
                            name: name.into(),
                            network_key: key,
                            role: NetworkRole::Coordinator,
                            state: Arc::clone(state),
                            dht_notify: None,
                            cancel: CancellationToken::new(),
                            tasks: Vec::new(),
                            invite_lock: Arc::new(AsyncMutex::new(())),
                            incompatible: None,
                        },
                    );
                }
                let accept = serve_coordinator(
                    &coord_ep,
                    &registry,
                    vec![
                        ServedNetwork {
                            key: net_a,
                            name: "net-a",
                            state: state_a,
                        },
                        ServedNetwork {
                            key: net_b,
                            name: "net-b",
                            state: Arc::clone(&state_b),
                        },
                    ],
                );
                Self {
                    _env: env,
                    coord_ep,
                    device_ep,
                    store,
                    registry,
                    state_b,
                    net_b,
                    user,
                    cert,
                    accept,
                }
            }

            /// Send `msg` on `net-b` and return the coordinator's reply.
            async fn ask_b(&self, msg: &ControlMsg) -> ControlMsg {
                let conn = self
                    .device_ep
                    .connect(self.coord_ep.addr(), &transport::mesh_alpn())
                    .await
                    .unwrap();
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                control::send_msg(&mut send, Some(self.net_b), msg)
                    .await
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(5), control::recv_msg(&mut recv))
                    .await
                    .unwrap()
                    .unwrap()
            }

            async fn stop(self) {
                self.accept.abort();
                self.device_ep.close().await;
                self.coord_ep.close().await;
                self.store.shutdown().await.unwrap();
            }
        }

        /// A device revoked on one network must not earn its user binding back by
        /// joining another network on the same coordinator: the binding is daemon-wide.
        #[tokio::test]
        async fn a_join_cannot_reuse_a_cert_revoked_on_another_network() {
            let fx = RevokedElsewhere::start(false).await;
            let reply = fx
                .ask_b(&ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: Some("revoked-device".into()),
                    device_cert: Some(fx.cert.clone()),
                })
                .await;
            assert!(matches!(reply, ControlMsg::JoinDenied { .. }), "{reply:?}");
            let device = fx.device_ep.id();
            assert_ne!(fx.registry.device_user_map.resolve(&device), fx.user);
            fx.stop().await;
        }

        /// The coordinator's hello path drops the binding of a device revoked on any
        /// network, as the member path (`check_hello_identity`) already does.
        #[tokio::test]
        async fn a_hello_cannot_reuse_a_cert_revoked_on_another_network() {
            let fx = RevokedElsewhere::start(true).await;
            let device = fx.device_ep.id();
            // The binding the device held before it was revoked. The coordinator
            // replies Welcome before it settles the binding, so wait for it to go.
            fx.registry.device_user_map.insert(device, fx.user);
            let reply = fx
                .ask_b(&ControlMsg::MeshHello {
                    identity: device,
                    hostname: None,
                    device_cert: Some(fx.cert.clone()),
                })
                .await;
            assert!(matches!(reply, ControlMsg::Welcome { .. }), "{reply:?}");
            tokio::time::timeout(Duration::from_secs(5), async {
                while fx.registry.device_user_map.resolve(&device) == fx.user {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the revoked binding is dropped");
            let member = fx
                .state_b
                .read()
                .unwrap()
                .group
                .members
                .get(&device)
                .cloned();
            assert_eq!(member.and_then(|m| m.user_identity), None);
            fx.stop().await;
        }

        async fn mesh_request_reply(
            connection: &Connection,
            network: EndpointId,
            message: &ControlMsg,
        ) -> ControlMsg {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            control::send_msg(&mut send, Some(network), message)
                .await
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), control::recv_msg(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert!(recv.read_to_end(0).await.unwrap().is_empty());
            reply
        }

        #[tokio::test]
        async fn rejected_join_certificates_and_destroyed_networks_explain_the_refusal() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let coordinator = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let joiner = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                coordinator.clone(),
                IrohIdentityProvider::new(coordinator.id()),
                store.clone(),
            );
            let state = make_network_state();
            let key = state.read().unwrap().network_public_key;
            let accepting = serve_coordinator(
                &coordinator,
                &registry,
                vec![ServedNetwork {
                    key,
                    name: "test-net",
                    state: Arc::clone(&state),
                }],
            );
            let connection = joiner.connect(coordinator.addr(), &alpn).await.unwrap();
            let owner = SecretKey::generate();
            let mut invalid = control::DeviceCert::create(&owner, &joiner.id(), 1);
            invalid.generation += 1;
            let wrong_device =
                control::DeviceCert::create(&owner, &SecretKey::generate().public(), 1);
            let revoked = control::DeviceCert::create(&owner, &joiner.id(), 1);
            for (cert, expected) in [
                (invalid, "invalid device certificate"),
                (wrong_device, "invalid device certificate"),
                (revoked, "device certificate has been revoked"),
            ] {
                if expected.contains("revoked") {
                    state.write().unwrap().group.nullifiers.insert(joiner.id());
                }
                let reply = mesh_request_reply(
                    &connection,
                    key,
                    &ControlMsg::JoinRequest {
                        invite_secret: None,
                        hostname: None,
                        device_cert: Some(cert),
                    },
                )
                .await;
                assert_eq!(
                    reply,
                    ControlMsg::JoinDenied {
                        reason: expected.to_string()
                    }
                );
                assert!(state.read().unwrap().pending.is_empty());
            }
            state.write().unwrap().destroyed = true;
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: None,
                    device_cert: None,
                },
            )
            .await;
            assert_eq!(
                reply,
                ControlMsg::JoinDenied {
                    reason: "network has been destroyed".to_string()
                }
            );
            accepting.abort();
            joiner.close().await;
            coordinator.close().await;
            store.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn unavailable_network_returns_a_retryable_error_instead_of_dropping_the_join() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let server = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let client = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                server.clone(),
                IrohIdentityProvider::new(server.id()),
                store.clone(),
            );
            let accepting = serve_coordinator(&server, &registry, Vec::new());
            let connection = client.connect(server.addr(), &alpn).await.unwrap();
            let reply = mesh_request_reply(
                &connection,
                SecretKey::generate().public(),
                &ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: None,
                    device_cert: None,
                },
            )
            .await;
            assert_eq!(
                reply,
                ControlMsg::JoinUnavailable {
                    reason: "network is not active on this peer".to_string()
                }
            );
            accepting.abort();
            client.close().await;
            server.close().await;
            store.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn member_replies_to_join_and_invalid_admin_grant() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let server = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let client = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                server.clone(),
                IrohIdentityProvider::new(server.id()),
                store.clone(),
            );
            let state = make_network_state();
            state
                .write()
                .unwrap()
                .group
                .members
                .add(seated(client.id()));
            let key = state.read().unwrap().network_public_key;
            let manager = Arc::new(ConnectionManager::new());
            manager.set_mesh_dispatch(MeshDispatch {
                registry: Arc::downgrade(&registry),
                token: CancellationToken::new(),
                on_peer_connected: Arc::new(|_| {}),
            });
            manager.register(
                key,
                AcceptHandler::Member(Arc::new(MemberAcceptState {
                    network_name: "test-net".to_string(),
                    state: Arc::clone(&state),
                    net_pubkey: key,
                    my_identity: server.id(),
                    registry,
                    invite_lock: Arc::new(AsyncMutex::new(())),
                    reconverge_notify: Arc::new(tokio::sync::Notify::new()),
                })),
            );
            let accepting = {
                let server = server.clone();
                tokio::spawn(async move {
                    let conn = server.accept().await.unwrap().await.unwrap();
                    manager.drive_mesh_connection(conn, false).await;
                })
            };
            let connection = client.connect(server.addr(), &alpn).await.unwrap();
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::JoinRequest {
                    invite_secret: None,
                    hostname: None,
                    device_cert: None,
                },
            )
            .await;
            assert_eq!(
                reply,
                ControlMsg::JoinUnavailable {
                    reason: "peer is not a coordinator for this network".to_string()
                }
            );
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::AdminGrant {
                    network_pubkey: key,
                    secret_key: SecretKey::generate().to_bytes(),
                },
            )
            .await;
            assert!(
                matches!(reply, ControlMsg::AdminGrantResult { network_pubkey, error: Some(error) }
                if network_pubkey == key && error == "admin grant key does not match network public key")
            );
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::AdminGrant {
                    network_pubkey: key,
                    secret_key: SecretKey::from_bytes(&[1; 32]).to_bytes(),
                },
            )
            .await;
            assert!(
                matches!(reply, ControlMsg::AdminGrantResult { error: Some(error), .. }
                if error.contains("durably committed") || error.contains("persist admin grant"))
            );
            assert!(state.read().unwrap().network_secret_key.is_none());
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::MeshHello {
                    identity: SecretKey::generate().public(),
                    hostname: None,
                    device_cert: None,
                },
            )
            .await;
            assert!(
                matches!(reply, ControlMsg::JoinDenied { reason } if reason.contains("identity claim"))
            );
            state.write().unwrap().group.members.remove(&client.id());
            let reply = mesh_request_reply(
                &connection,
                key,
                &ControlMsg::MeshHello {
                    identity: client.id(),
                    hostname: None,
                    device_cert: None,
                },
            )
            .await;
            assert!(
                matches!(reply, ControlMsg::JoinDenied { reason } if reason.contains("not a member"))
            );
            accepting.abort();
            client.close().await;
            server.close().await;
            store.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn coordinator_acknowledges_repeated_grants_with_a_durable_key() {
            use iroh::address_lookup::memory::MemoryLookup;

            let env = TestConfigDir::new();
            let alpn = transport::mesh_alpn();
            let server = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let client = loopback_endpoint_on(MemoryLookup::new(), vec![alpn.clone()]).await;
            let store = FsStore::load(env.dir.path().join("blobs")).await.unwrap();
            let registry = sample_registry(
                server.clone(),
                IrohIdentityProvider::new(server.id()),
                store.clone(),
            );
            let state = make_network_state();
            let secret = SecretKey::from_bytes(&[1; 32]);
            let key = secret.public();
            state.write().unwrap().network_secret_key = Some(secret.clone());
            state
                .write()
                .unwrap()
                .group
                .members
                .add(seated(client.id()));
            config::save_network(&config::NetworkConfig {
                name: "test-net".to_string(),
                network_secret_key: Some(secret.clone()),
                network_public_key: Some(key),
                ..Default::default()
            })
            .unwrap();
            let accepting = serve_coordinator(
                &server,
                &registry,
                vec![ServedNetwork {
                    key,
                    name: "test-net",
                    state: Arc::clone(&state),
                }],
            );
            let connection = client.connect(server.addr(), &alpn).await.unwrap();
            for _ in 0..2 {
                let reply = mesh_request_reply(
                    &connection,
                    key,
                    &ControlMsg::AdminGrant {
                        network_pubkey: key,
                        secret_key: secret.to_bytes(),
                    },
                )
                .await;
                assert_eq!(
                    reply,
                    ControlMsg::AdminGrantResult {
                        network_pubkey: key,
                        error: None
                    }
                );
            }
            accepting.abort();
            client.close().await;
            server.close().await;
            store.shutdown().await.unwrap();
        }
    }
}
