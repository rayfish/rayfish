//! A blocked peer never gets past the connect channel's gate, whatever the
//! `inbound` policy says.
//!
//! Who may use the connect channel (`ray connect` requests and invitations).
//!
//! Every decision uses the dialer's authenticated endpoint id, never a claim
//! inside a message: a request's `from_identity` is display only. A refused
//! dialer gets `Denied` with one reason for all causes, so it knows it is
//! refused but cannot tell a block from a closed `inbound` policy.

use super::*;
use crate::config::InboundPolicy;

/// Pending connect requests strangers may hold together. A stranger beyond it
/// evicts the oldest stranger, never a known peer.
pub(crate) const MAX_STRANGER_CONNECTS: usize = 16;

/// How the connect channel treats a dialer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inbound {
    Blocked,
    /// Shares a network with this node, or is its paired primary.
    Known,
    Stranger,
}

/// Classify `remote`, the authenticated endpoint of the dialer. Blocking a
/// user identity covers the devices a roster binds to it.
pub(crate) fn classify(
    registry: &NetworkRegistry,
    blocked: &[EndpointId],
    remote: EndpointId,
) -> Inbound {
    let standing = registry.roster_standing(remote);
    if blocked.contains(&remote)
        || standing
            .user_identity
            .is_some_and(|user| blocked.contains(&user))
    {
        Inbound::Blocked
    } else if standing.known {
        Inbound::Known
    } else {
        Inbound::Stranger
    }
}

/// Whether `policy` lets a dialer of this class through at all.
pub(crate) fn admits(policy: InboundPolicy, class: Inbound) -> bool {
    match class {
        Inbound::Blocked => false,
        Inbound::Known => policy != InboundPolicy::Nobody,
        Inbound::Stranger => policy == InboundPolicy::Anyone,
    }
}

#[cfg(test)]
mod tests {
    use super::super::connect_service::{PendingConnect, evict_oldest_connect};
    use super::*;

    fn id(seed: u8) -> EndpointId {
        SecretKey::from([seed; 32]).public()
    }

    fn request(endpoint: EndpointId, stranger: bool, age_ms: u64) -> PendingConnect {
        PendingConnect {
            from_endpoint: endpoint,
            hostname: None,
            requested_at: Instant::now() - Duration::from_secs(60) + Duration::from_millis(age_ms),
            stranger,
        }
    }

    #[test]
    fn policy_admission_table() {
        use InboundPolicy::*;
        let table = [
            (Anyone, Inbound::Blocked, false),
            (Anyone, Inbound::Known, true),
            (Anyone, Inbound::Stranger, true),
            (Known, Inbound::Blocked, false),
            (Known, Inbound::Known, true),
            (Known, Inbound::Stranger, false),
            (Nobody, Inbound::Blocked, false),
            (Nobody, Inbound::Known, false),
            (Nobody, Inbound::Stranger, false),
        ];
        for (policy, class, expected) in table {
            assert_eq!(admits(policy, class), expected, "{policy:?} {class:?}");
        }
    }

    #[test]
    fn strangers_share_sixteen_slots_and_known_peers_are_not_evicted() {
        let pending = DashMap::new();
        pending.insert(id(200), request(id(200), false, 0));
        for seed in 0..MAX_STRANGER_CONNECTS as u8 {
            pending.insert(id(seed), request(id(seed), true, u64::from(seed) + 1));
        }
        // A re-dial keeps its slot and evicts nobody.
        assert_eq!(
            evict_oldest_connect(&pending, id(3), MAX_STRANGER_CONNECTS, |p| p.stranger),
            None
        );
        // A new stranger evicts the oldest stranger, not the older known peer.
        assert_eq!(
            evict_oldest_connect(&pending, id(99), MAX_STRANGER_CONNECTS, |p| p.stranger),
            Some(id(0))
        );
        assert!(pending.contains_key(&id(200)));
        assert_eq!(pending.len(), MAX_STRANGER_CONNECTS);
    }

    mod roster_standing {
        use super::super::*;
        use crate::config::TestConfigDir;
        use crate::daemon::testing::{hold_network, roster_member, test_registry};

        #[tokio::test]
        async fn classify_marks_blocked_known_and_strangers() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let device = SecretKey::from_bytes(&[21u8; 32]).public();
            let user = SecretKey::from_bytes(&[22u8; 32]).public();
            let approved = SecretKey::from_bytes(&[23u8; 32]).public();
            let primary = SecretKey::from_bytes(&[24u8; 32]);
            let stranger = SecretKey::from_bytes(&[25u8; 32]).public();
            hold_network(
                &registry,
                "sample-net",
                NetworkRole::Member,
                vec![roster_member(device, Some(user))],
                vec![ApprovedEntry::for_test(approved)],
            );
            crate::identity::store_device_cert(&control::DeviceCert::create(
                &primary,
                &endpoint.id(),
                0,
            ))
            .unwrap();
            let mut cfg = AppConfig::default();
            let classify = |cfg: &AppConfig, id| inbound::classify(&registry, &cfg.blocked, id);
            assert_eq!(classify(&cfg, device), inbound::Inbound::Known);
            assert_eq!(classify(&cfg, user), inbound::Inbound::Known);
            assert_eq!(classify(&cfg, approved), inbound::Inbound::Known);
            assert_eq!(classify(&cfg, primary.public()), inbound::Inbound::Known);
            assert_eq!(classify(&cfg, stranger), inbound::Inbound::Stranger);
            cfg.blocked = vec![stranger];
            assert_eq!(classify(&cfg, stranger), inbound::Inbound::Blocked);
            endpoint.close().await;
        }

        #[tokio::test]
        async fn blocking_a_user_identity_covers_its_roster_devices() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let primary = SecretKey::from_bytes(&[28u8; 32]).public();
            let laptop = SecretKey::from_bytes(&[29u8; 32]).public();
            let unrelated = SecretKey::from_bytes(&[36u8; 32]).public();
            hold_network(
                &registry,
                "sample-net",
                NetworkRole::Member,
                vec![
                    roster_member(laptop, Some(primary)),
                    roster_member(unrelated, None),
                ],
                vec![],
            );
            let cfg = AppConfig {
                blocked: vec![primary],
                ..Default::default()
            };
            assert_eq!(
                inbound::classify(&registry, &cfg.blocked, laptop),
                inbound::Inbound::Blocked
            );
            assert_eq!(
                inbound::classify(&registry, &cfg.blocked, unrelated),
                inbound::Inbound::Known
            );
            endpoint.close().await;
        }

        #[tokio::test]
        async fn blocked_member_is_refused_on_connect_but_stays_known_elsewhere() {
            let env = TestConfigDir::new();
            let (endpoint, registry) = test_registry(env.dir.path()).await;
            let member = SecretKey::from_bytes(&[26u8; 32]).public();
            hold_network(
                &registry,
                "sample-net",
                NetworkRole::Member,
                vec![roster_member(member, None)],
                vec![],
            );
            let cfg = AppConfig {
                blocked: vec![member],
                ..Default::default()
            };
            assert_eq!(
                inbound::classify(&registry, &cfg.blocked, member),
                inbound::Inbound::Blocked
            );
            assert!(registry.roster_standing(member).known);
            assert!(registry.networks.get("sample-net").is_some());
            endpoint.close().await;
        }
    }
}
