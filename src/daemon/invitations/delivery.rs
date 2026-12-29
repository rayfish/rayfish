//! At most one delivery per recipient runs at a time, and a slow recipient
//! never holds up another.
//!
//! Sending private invitations (`ray apply --invite-missing`).
//!
//! The outbox is the invite ledger: a delivery invite keeps its code so every
//! retry offers the same credential. A delivery is dialed to the recipient's
//! identity and counts as delivered only when the recipient's daemon acks it.
//! An unreachable recipient is not an error: the sweep retries until the
//! invite expires, is redeemed, or is revoked, and never mints a new one.
//! Offers ride their own ALPN, so a recipient too old to read one fails the
//! handshake: that is recorded and the sweep leaves it alone.

use super::super::*;
use crate::invite::{Invite, InviteStore};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// What a delivery attempt did. Both are success for the caller: a queued
/// delivery is retried by the sweep.
pub(in crate::daemon) enum DeliveryOutcome {
    Done(String),
    Queued(String),
}

impl DeliveryOutcome {
    pub(in crate::daemon) fn into_message(self) -> String {
        match self {
            Self::Done(message) | Self::Queued(message) => message,
        }
    }
}

/// What the recipient's node did with a dial.
enum Reply {
    /// Stored the offer and acked it.
    Stored,
    Refused(String),
    /// No room for us in the recipient's inbox yet: retried by the sweep.
    Deferred(String),
    /// Shares no ALPN with us: it predates invite delivery.
    TooOld,
}

/// Whether a delivery may mint a new invite. The sweep never does: if the
/// invite was redeemed, revoked or expired since it was picked, there is
/// nothing to resend.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon) enum Mint {
    Allow,
    Never,
}

/// One delivery's share of its recipient's lock. Dropping the last share,
/// however the delivery ends, removes the lock from the map.
struct DeliveryLock<'a> {
    locks: &'a DashMap<EndpointId, Arc<AsyncMutex<()>>>,
    recipient: EndpointId,
    lock: Arc<AsyncMutex<()>>,
}

impl Drop for DeliveryLock<'_> {
    fn drop(&mut self) {
        // Ours and the map's: nobody else holds or waits on it. A delivery
        // starting now takes its clone under the same shard lock this check
        // holds, so it either keeps the entry or makes a fresh one.
        self.locks
            .remove_if(&self.recipient, |_, lock| Arc::strong_count(lock) <= 2);
    }
}

impl ConnectService {
    /// `InviteDeliver`: deliver (or reuse and redeliver) an invite to
    /// `recipient` for `network`.
    pub(in crate::daemon) async fn deliver_invite(
        &self,
        network: &str,
        recipient: EndpointId,
    ) -> OpResult<Done> {
        self.deliver_locked(network, recipient, Mint::Allow)
            .await
            .map(|outcome| Done(outcome.into_message()))
            .map_err(|e| OpError::msg(e.to_string()))
    }

    /// One delivery per recipient at a time, so a slow dial to one recipient
    /// never holds up another. A recipient's lock is dropped from the map once
    /// no delivery holds or waits on it.
    pub(in crate::daemon) async fn deliver_locked(
        &self,
        network: &str,
        recipient: EndpointId,
        mint: Mint,
    ) -> Result<DeliveryOutcome> {
        let lock = Arc::clone(
            &self
                .delivery_locks
                .entry(recipient)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        );
        let held = DeliveryLock {
            locks: &self.delivery_locks,
            recipient,
            lock,
        };
        let _guard = held.lock.lock().await;
        self.deliver_inner(network, recipient, mint).await
    }

    async fn deliver_inner(
        &self,
        network: &str,
        recipient: EndpointId,
        mint: Mint,
    ) -> Result<DeliveryOutcome> {
        let (network_key, invite_lock) =
            self.registry.coordinator_handle(network).map_err(|_| {
                anyhow::anyhow!("invite delivery requires a network this node coordinates")
            })?;
        if self.recipient_joined(network, recipient) {
            return Ok(DeliveryOutcome::Done(format!(
                "{} already has a device in {network}",
                recipient.fmt_short()
            )));
        }
        let invite: Invite = {
            let _guard = invite_lock.lock().await;
            let mut store = InviteStore::load(network)?;
            if mint == Mint::Allow {
                store.delivery_for(recipient, network_key, self.transport.endpoint.id())?
            } else {
                match store.live_delivery(recipient) {
                    Some(invite) => invite,
                    None => return Ok(DeliveryOutcome::Done("no pending delivery".to_string())),
                }
            }
        };
        let delivery = invite.delivery.context("delivery invite missing")?;
        if let Some(reason) = &delivery.refusal {
            anyhow::bail!("invitation to {network} refused: {reason}");
        }
        let offer = control::ConnectMsg::InviteOffer {
            network: ipc::NetworkName::new(network.to_string()),
            code: delivery.code.clone(),
        };
        let reply = tokio::time::timeout(DELIVERY_TIMEOUT, async {
            let conn = match transport::connect_to_peer_with_alpn(
                &self.transport.endpoint,
                recipient,
                transport::INVITE_ALPN,
            )
            .await
            {
                Ok(conn) => conn,
                Err(e) if transport::is_alpn_mismatch(&format!("{e:#}")) => {
                    return Ok(Reply::TooOld);
                }
                Err(e) => return Err(e),
            };
            let (mut send, mut recv) = conn.open_bi().await?;
            control::send_framed(&mut send, &offer).await?;
            // A refusal is terminal; a deferral or a missing acknowledgment
            // is retried.
            match control::recv_framed::<control::ConnectMsg>(&mut recv).await? {
                control::ConnectMsg::Pending => Ok(Reply::Stored),
                control::ConnectMsg::Denied { reason } => Ok(Reply::Refused(reason)),
                control::ConnectMsg::Deferred { reason } => Ok(Reply::Deferred(reason)),
                _ => anyhow::bail!("recipient did not acknowledge"),
            }
        })
        .await;
        match reply {
            Ok(Ok(Reply::Stored)) => {}
            Ok(Ok(Reply::Refused(reason))) => {
                let _guard = invite_lock.lock().await;
                InviteStore::load(network)?.mark_refused(&invite.id, reason.clone())?;
                anyhow::bail!("invitation to {network} refused: {reason}");
            }
            Ok(Ok(Reply::TooOld)) => {
                {
                    let _guard = invite_lock.lock().await;
                    InviteStore::load(network)?.mark_unsupported(&invite.id)?;
                }
                // The sweep finds this on its own, with nobody to read the
                // reply, so it goes to the log too. Never the code itself.
                tracing::warn!(
                    %network,
                    peer = %recipient.fmt_short(),
                    invite = %invite.id,
                    "recipient runs an older Rayfish and cannot receive invites; no longer retrying, send the invite again to get its code"
                );
                // The coordinator's own credential, shown only to its operator.
                return Ok(DeliveryOutcome::Done(format!(
                    "{} runs an older Rayfish that cannot receive invites; send them this code instead: {}",
                    recipient.fmt_short(),
                    delivery.code.as_str()
                )));
            }
            Ok(Ok(Reply::Deferred(reason))) => {
                return Ok(DeliveryOutcome::Queued(format!(
                    "{} has not taken invite {} yet ({reason}); retried until it expires",
                    recipient.fmt_short(),
                    invite.id
                )));
            }
            _ => {
                return Ok(DeliveryOutcome::Queued(format!(
                    "{} is unreachable; invite {} queued and retried until it expires",
                    recipient.fmt_short(),
                    invite.id
                )));
            }
        }
        if !delivery.delivered {
            let _guard = invite_lock.lock().await;
            InviteStore::load(network)?.mark_delivered(&invite.id)?;
        }
        Ok(DeliveryOutcome::Done(format!(
            "invite {} delivered; awaiting the recipient",
            invite.id
        )))
    }

    /// Whether any device of `recipient` (device or user identity) is already a
    /// member of `network`.
    fn recipient_joined(&self, network: &str, recipient: EndpointId) -> bool {
        self.registry.networks.get(network).is_some_and(|handle| {
            handle.state.read().is_ok_and(|state| {
                state
                    .group
                    .members
                    .iter()
                    .any(|member| member.matches_identity(recipient))
            })
        })
    }

    /// Retry undelivered invites every minute until the daemon stops.
    pub(crate) fn start_invite_delivery(self: &Arc<Self>, token: CancellationToken) {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(RETRY_INTERVAL) => {}
                }
                service.sweep_deliveries(&token).await;
            }
        });
    }

    /// Retry every undelivered invite at once: each attempt can wait out a
    /// dial timeout, and the per-recipient locks keep them apart.
    pub(in crate::daemon) async fn sweep_deliveries(&self, token: &CancellationToken) {
        let networks: Vec<String> = self
            .registry
            .networks
            .iter()
            .filter(|n| n.role.is_coordinator())
            .map(|n| n.key().clone())
            .collect();
        let mut queued = Vec::new();
        for network in networks {
            match InviteStore::load(&network) {
                Ok(store) => queued.extend(
                    store
                        .deliveries_to_check()
                        .into_iter()
                        .map(|recipient| (network.clone(), recipient)),
                ),
                Err(_) => tracing::warn!(%network, "could not read the invite ledger for delivery"),
            }
        }
        let attempts = queued.iter().map(|(network, recipient)| async move {
            if !matches!(
                self.deliver_locked(network, *recipient, Mint::Never).await,
                Ok(DeliveryOutcome::Done(_))
            ) {
                tracing::debug!(%network, peer = %recipient.fmt_short(), "invite still queued");
            }
        });
        tokio::select! {
            _ = token.cancelled() => {}
            _ = futures::future::join_all(attempts) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TestConfigDir;
    use crate::daemon::testing::{
        hold_network, invitations_of, invite_from, loopback_endpoint, loopback_endpoint_on,
        receiving_service, registry_on, roster_member, sample_net,
    };

    /// A recipient that predates invite delivery shares no ALPN for it: the
    /// sender is told to share the code, and the sweep stops dialing it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_recipient_is_recorded_and_not_retried() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, _) = delivering_service(env.dir.path(), lookup.clone()).await;
        let old = loopback_endpoint_on(
            iroh::address_lookup::memory::MemoryLookup::new(),
            vec![transport::CONNECT_ALPN.to_vec()],
        )
        .await;
        lookup.add_endpoint_info(old.addr());
        // Accept like an old node's router, which fails the handshake.
        let accepting = tokio::spawn({
            let old = old.clone();
            async move {
                while let Some(incoming) = old.accept().await {
                    let _ = incoming.await;
                }
            }
        });
        let message = reply_text(connect.deliver_invite("sample-net", old.id()).await);
        assert!(message.contains("older Rayfish"), "{message}");
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert!(store.pending_deliveries().is_empty());
        assert_eq!(store.list().len(), 1);
        // A manual retry dials again (it may have upgraded) and reuses the invite.
        let message = reply_text(connect.deliver_invite("sample-net", old.id()).await);
        assert!(message.contains("older Rayfish"), "{message}");
        assert_eq!(
            crate::invite::InviteStore::load("sample-net")
                .unwrap()
                .list()
                .len(),
            1
        );
        sender.close().await;
        old.close().await;
        accepting.abort();
    }

    /// A coordinator-side connect service for `sample-net`, dialing through
    /// `lookup`. Returns the network's shared state so tests can add members.
    async fn delivering_service(
        dir: &std::path::Path,
        lookup: iroh::address_lookup::memory::MemoryLookup,
    ) -> (Endpoint, Arc<ConnectService>, SharedNetworkState) {
        let endpoint = loopback_endpoint(lookup).await;
        let registry = registry_on(&endpoint, &dir.join("sender-blobs")).await;
        let state = hold_network(
            &registry,
            "sample-net",
            NetworkRole::Coordinator,
            vec![],
            vec![],
        );
        let connect = Arc::new(ConnectService::new(registry));
        (endpoint, connect, state)
    }

    fn reply_text(reply: OpResult<Done>) -> String {
        match reply {
            Ok(Done(message)) => message,
            Err(e) => panic!("expected Ok, got {e}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeated_delivery_reuses_one_invite_and_reports_queued() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, _) = delivering_service(env.dir.path(), lookup).await;
        // Nobody knows where this recipient is, so the dial fails.
        let recipient = SecretKey::from_bytes(&[40u8; 32]).public();
        for _ in 0..2 {
            let message = reply_text(connect.deliver_invite("sample-net", recipient).await);
            assert!(message.contains("queued"), "{message}");
        }
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.pending_deliveries(), [recipient]);
        sender.close().await;
    }

    #[tokio::test]
    async fn delivery_to_a_member_is_skipped() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, state) = delivering_service(env.dir.path(), lookup).await;
        let device = SecretKey::from_bytes(&[41u8; 32]).public();
        let user = SecretKey::from_bytes(&[42u8; 32]).public();
        state
            .write()
            .unwrap()
            .group
            .members
            .add(roster_member(device, Some(user)));
        let message = reply_text(connect.deliver_invite("sample-net", user).await);
        assert!(message.contains("already has a device"), "{message}");
        assert!(
            crate::invite::InviteStore::load("sample-net")
                .unwrap()
                .list()
                .is_empty()
        );
        sender.close().await;
    }

    #[tokio::test]
    async fn sweep_never_mints() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, _) = delivering_service(env.dir.path(), lookup).await;
        let recipient = SecretKey::from_bytes(&[43u8; 32]).public();
        // Nothing queued: the sweep step has nothing to send.
        assert_eq!(
            connect
                .deliver_locked("sample-net", recipient, invitations::delivery::Mint::Never)
                .await
                .unwrap()
                .into_message(),
            "no pending delivery"
        );
        connect
            .deliver_invite("sample-net", recipient)
            .await
            .unwrap();
        // Revoked after the sweep picked it: still nothing new is minted.
        let id = crate::invite::InviteStore::load("sample-net")
            .unwrap()
            .list()[0]
            .id
            .clone();
        crate::invite::InviteStore::load("sample-net")
            .unwrap()
            .revoke(&id)
            .unwrap();
        assert_eq!(
            connect
                .deliver_locked("sample-net", recipient, invitations::delivery::Mint::Never)
                .await
                .unwrap()
                .into_message(),
            "no pending delivery"
        );
        connect.sweep_deliveries(&CancellationToken::new()).await;
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].status, "revoked");
        sender.close().await;
    }

    /// A stranger already holding its one pending offer is told to retry, not
    /// refused: the invite stays queued, and the sweep delivers it once the two
    /// share a network.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offer_over_the_stranger_cap_is_deferred_not_refused() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, _) = delivering_service(env.dir.path(), lookup.clone()).await;
        let (receiver, inbox) = receiving_service(env.dir.path()).await;
        lookup.add_endpoint_info(receiver.addr());
        // The sender's one stranger slot is already taken.
        assert!(
            inbox
                .receive_offer(
                    sender.id(),
                    inbound::Inbound::Stranger,
                    sample_net(),
                    invite_from(sender.id())
                )
                .await
        );
        let server = tokio::spawn({
            let inbox = Arc::clone(&inbox);
            let receiver = receiver.clone();
            async move {
                let conn = receiver.accept().await.unwrap().await.unwrap();
                inbox.accept_connect_request(conn).await;
            }
        });
        let message = reply_text(connect.deliver_invite("sample-net", receiver.id()).await);
        server.await.unwrap();
        assert!(message.contains("has not taken"), "{message}");
        assert!(message.contains("too many pending"), "{message}");
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert_eq!(store.pending_deliveries(), [receiver.id()]);
        assert_eq!(invitations_of(&inbox).await.len(), 1);
        // Once the two share a network, the sweep delivers the deferred invite.
        hold_network(
            &inbox.registry,
            "shared-net",
            NetworkRole::Member,
            vec![roster_member(sender.id(), None)],
            vec![],
        );
        let server = tokio::spawn({
            let inbox = Arc::clone(&inbox);
            let receiver = receiver.clone();
            async move {
                let conn = receiver.accept().await.unwrap().await.unwrap();
                inbox.accept_connect_request(conn).await;
            }
        });
        connect.sweep_deliveries(&CancellationToken::new()).await;
        server.await.unwrap();
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert!(store.pending_deliveries().is_empty());
        assert_eq!(store.list().len(), 1);
        assert_eq!(invitations_of(&inbox).await.len(), 2);
        sender.close().await;
        receiver.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offline_then_online_then_delivered_without_duplicates() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, connect, _) = delivering_service(env.dir.path(), lookup.clone()).await;
        let (receiver, inbox) = receiving_service(env.dir.path()).await;
        // Offline: the sender cannot find the recipient yet.
        let message = reply_text(connect.deliver_invite("sample-net", receiver.id()).await);
        assert!(message.contains("queued"), "{message}");
        let first = crate::invite::InviteStore::load("sample-net")
            .unwrap()
            .list();
        lookup.add_endpoint_info(receiver.addr());
        let server = tokio::spawn({
            let inbox = Arc::clone(&inbox);
            let receiver = receiver.clone();
            async move {
                // Store the first offer, then drop the ack.
                let conn = receiver.accept().await.unwrap().await.unwrap();
                let remote = conn.remote_id();
                let (_send, mut recv) = conn.accept_bi().await.unwrap();
                let control::ConnectMsg::InviteOffer { network, code } =
                    control::recv_framed(&mut recv).await.unwrap()
                else {
                    panic!("expected an offer");
                };
                assert!(
                    inbox
                        .receive_offer(remote, inbound::Inbound::Stranger, network, code)
                        .await
                );
                conn.close(0u32.into(), b"lost ack");
                // The retry goes through the real handler and is acked.
                let conn = receiver.accept().await.unwrap().await.unwrap();
                inbox.accept_connect_request(conn).await;
            }
        });
        let message = reply_text(connect.deliver_invite("sample-net", receiver.id()).await);
        assert!(message.contains("queued"), "{message}");
        connect.sweep_deliveries(&CancellationToken::new()).await;
        server.await.unwrap();
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert!(store.pending_deliveries().is_empty());
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].id, first[0].id);
        let invitations = invitations_of(&inbox).await;
        assert_eq!(invitations.len(), 1);
        assert_eq!(invitations[0].coordinator, sender.id());
        assert_eq!(invitations[0].status, ipc::InvitationStatus::Pending);
        sender.close().await;
        receiver.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protocol_reply_declined_delivery_is_recorded_and_stops_polling() {
        let env = TestConfigDir::new();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let (sender, service, _) = delivering_service(env.dir.path(), lookup.clone()).await;
        let (receiver, inbox) = receiving_service(env.dir.path()).await;
        lookup.add_endpoint_info(receiver.addr());
        let server = tokio::spawn({
            let receiver = receiver.clone();
            let inbox = Arc::clone(&inbox);
            async move {
                for _ in 0..2 {
                    let conn = receiver.accept().await.unwrap().await.unwrap();
                    inbox.accept_connect_request(conn).await;
                }
            }
        });
        let first = service.deliver_invite("sample-net", receiver.id()).await;
        assert!(first.is_ok(), "{first:?}");
        let invitations = invitations_of(&inbox).await;
        let declined = inbox.decline_invitation(&invitations[0].id).await;
        assert!(declined.is_ok(), "{declined:?}");
        service.sweep_deliveries(&CancellationToken::new()).await;
        server.await.unwrap();
        let store = crate::invite::InviteStore::load("sample-net").unwrap();
        assert!(store.deliveries_to_check().is_empty());
        assert!(store.list()[0].status.starts_with("refused:"));
        let retry = service.deliver_invite("sample-net", receiver.id()).await;
        assert!(matches!(retry, Err(e) if e.message().contains("refused")));
        sender.close().await;
        receiver.close().await;
    }
}
