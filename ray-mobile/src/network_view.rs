//! Networks that are saved but not running are listed beside the live ones, so
//! the app never loses one.

#[cfg(any(target_os = "macos", windows, target_os = "freebsd"))]
use rayfish::hostname;
use rayfish::membership::{self};
use rayfish::{config, identity, ipc};

use super::node_view::{
    FirewallRuleInfo, NetworkConnState, NetworkDetail, PeerConnState, PeerInfo, Status,
};

/// One roster entry as the UI's [`PeerInfo`]. The mesh address is derived from
/// the identity rather than taken from `PeerStatus::ipv6` so live and saved
/// projections agree on it by construction.
fn peer_info(p: &ipc::PeerStatus) -> PeerInfo {
    PeerInfo {
        ipv6: membership::derive_ipv6(&p.endpoint_id).to_string(),
        node_id: p.endpoint_id.to_string(),
        hostname: p.hostname.clone().unwrap_or_default(),
        state: p.state.into(),
    }
}

/// One [`ipc::NetworkStatus`], live or saved, as the UI's [`NetworkDetail`].
pub(super) fn network_detail(
    net: &ipc::NetworkStatus,
    state: NetworkConnState,
    reason: Option<String>,
    auto_accept_firewall: bool,
) -> NetworkDetail {
    NetworkDetail {
        name: net.name.clone(),
        ipv6: net.my_ipv6.to_string(),
        hostname: net.my_hostname.clone().unwrap_or_default(),
        is_coordinator: net.role.is_coordinator(),
        peers: net.peers.iter().map(peer_info).collect(),
        state,
        reason,
        pending_suggestions: u32::try_from(net.pending_suggestions).unwrap_or(u32::MAX),
        auto_accept_firewall,
        group: net.group.clone(),
        created_at: net.created_at.map(|ts| ts.as_secs()),
    }
}

pub(super) fn firewall_rule_info(v: ipc::FirewallRuleView) -> FirewallRuleInfo {
    FirewallRuleInfo {
        direction: v.direction.to_string(),
        action: v.action.to_string(),
        protocol: v.protocol.to_string(),
        port: v.port,
        peer: v.peer,
        network: v.network,
        suggested_by: v.suggested_by,
    }
}

pub(super) fn network_auto_accept_firewall(
    settings: Option<&config::AppConfig>,
    name: &str,
) -> bool {
    settings
        .and_then(|cfg| cfg.networks.iter().find(|saved| saved.name == name))
        .is_some_and(|saved| saved.auto_accept_firewall)
}

/// Project a saved network the daemon has not registered into a [`NetworkDetail`].
///
/// `reason` is the daemon's record of the last restore failure and is `None`
/// until one has actually happened, which is exactly the distinction the UI
/// needs: no failure yet means the restore is still in flight (`Connecting`),
/// and a failure means it is stuck with something to say about why.
///
/// `fallback_ipv6` is this device's own mesh address, used for the name-only row
/// a daemon predating the `saved` projection produces.
fn inactive_network_detail(
    net: &ipc::InactiveNetwork,
    fallback_ipv6: &str,
    auto_accept_firewall: bool,
) -> NetworkDetail {
    let state = match net.reason {
        None => NetworkConnState::Connecting,
        Some(_) => NetworkConnState::NotConnected,
    };
    let Some(saved) = net.saved.as_ref() else {
        return NetworkDetail {
            name: net.name.clone(),
            ipv6: fallback_ipv6.to_string(),
            hostname: String::new(),
            is_coordinator: false,
            peers: Vec::new(),
            state,
            reason: net.reason.clone(),
            pending_suggestions: 0,
            auto_accept_firewall,
            group: None,
            created_at: None,
        };
    };
    network_detail(saved, state, net.reason.clone(), auto_accept_firewall)
}

/// Fold the daemon's unregistered networks in with the live ones and sort the
/// result. One list rather than two so a network keeps its place in the UI when
/// its restore lands, instead of jumping out of a "connecting" section.
pub(super) fn merge_networks(
    mut live: Vec<NetworkDetail>,
    inactive: &[ipc::InactiveNetwork],
    fallback_ipv6: &str,
    settings: Option<&config::AppConfig>,
) -> Vec<NetworkDetail> {
    live.extend(inactive.iter().map(|n| {
        let name = n.saved.as_ref().map(|s| s.name.as_str()).unwrap_or(&n.name);
        inactive_network_detail(
            n,
            fallback_ipv6,
            network_auto_accept_firewall(settings, name),
        )
    }));
    // Stable creation-time order (legacy networks without `created_at` sort
    // first by name) so the list does not shuffle between status refreshes.
    live.sort_by_key(|n| (n.created_at.unwrap_or(0), n.name.to_lowercase()));
    live
}

/// Build an offline status snapshot from the on-disk config, used when the node
/// is stopped so the UI can still show the user's saved networks. Everything is
/// reported offline: `running` is false and every peer's state is `Offline`. The
/// per-network address/hostname come straight from the saved membership.
///
/// The device's own node id and mesh addresses are derived from the persisted
/// identity, so they stay populated while stopped (they never change with the
/// tunnel state) instead of blanking to "-" in the UI.
pub(super) fn saved_networks_status() -> Status {
    let empty = Status {
        running: false,
        node_id: String::new(),
        ipv6: String::new(),
        peers: Vec::new(),
        networks: Vec::new(),
        pending_networks: Vec::new(),
        identity: None,
        network_groups: Vec::new(),
    };
    let Ok(cfg) = config::load() else {
        return empty;
    };
    // Derive this device's stable identity-based fields off disk. Without a
    // persisted identity there are no saved networks to show either, so fall
    // back to the empty snapshot.
    // Read only: a status poll must never be what mints this device's identity.
    let (node_id, device_ipv6) = match identity::load_existing() {
        Ok(Some(secret)) => {
            let id = secret.public();
            (id.to_string(), membership::derive_ipv6(&id).to_string())
        }
        Ok(None) | Err(_) => return empty,
    };
    let network_groups = config::effective_network_groups(&cfg)
        .into_iter()
        .map(Into::into)
        .collect();
    // Same stable creation-time order as the live snapshot below.
    let mut sorted = cfg.networks.clone();
    sorted.sort_by_key(|n| config::network_sort_key(n.created_at, &n.name));
    let networks = sorted
        .iter()
        .map(|net| {
            // Exclude our own roster entry so the peer list mirrors the live
            // snapshot, which lists only the other members.
            let peers = net
                .members
                .iter()
                .filter(|m| m.identity.to_string() != node_id)
                .map(|m| PeerInfo {
                    ipv6: membership::derive_ipv6(&m.identity).to_string(),
                    node_id: m.identity.to_string(),
                    hostname: m.hostname.clone().unwrap_or_default(),
                    state: PeerConnState::Offline,
                })
                .collect();
            NetworkDetail {
                name: net.name.clone(),
                ipv6: device_ipv6.clone(),
                hostname: net.my_hostname.clone().unwrap_or_default(),
                is_coordinator: net.network_secret_key.is_some(),
                peers,
                // Stopped on purpose, so there is nothing in progress and no
                // failure to explain.
                state: NetworkConnState::NotConnected,
                reason: None,
                pending_suggestions: 0,
                auto_accept_firewall: net.auto_accept_firewall,
                group: net.group.clone(),
                created_at: net.created_at.map(|ts| ts.as_secs()),
            }
        })
        .collect();
    Status {
        node_id,
        ipv6: device_ipv6,
        networks,
        network_groups,
        ..empty
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "linux"))]
    use super::*;
    #[cfg(not(target_os = "linux"))]
    use crate::error::RayError;
    #[cfg(not(target_os = "linux"))]
    use crate::node::{CONFIG_DIR_LOCK, Node};
    #[cfg(not(target_os = "linux"))]
    use crate::node_view::{NetworkConnState, NetworkDetail, PeerConnState};
    #[cfg(not(target_os = "linux"))]
    use rayfish::firewall::{Action, Direction, Protocol};
    #[cfg(not(target_os = "linux"))]
    use rayfish::{hostname, ipc};

    mod network_state {
        use super::super::*;
        use crate::node::CONFIG_DIR_LOCK;
        use crate::{Node, RayError};
        use rayfish::firewall::{Action, Direction, Protocol};
        use rayfish::ipc::{InactiveNetwork, NetworkRole, NetworkStatus, PeerState, PeerStatus};
        use std::collections::BTreeMap;
        use std::net::Ipv6Addr;

        fn peer(hostname: &str) -> PeerStatus {
            PeerStatus {
                endpoint_id: iroh::SecretKey::generate().public(),
                ipv6: Ipv6Addr::LOCALHOST,
                hostname: Some(hostname.to_string()),
                user_identity: None,
                is_own_device: false,
                incompatible: false,
                connection: None,
                rtt_high: false,
                // The daemon projects a saved network's roster with every peer
                // offline: it is not registered, so there is no link to any of them.
                state: PeerState::Offline,
                exit_node: false,
                exit_in_use: false,
                is_coordinator: false,
            }
        }

        fn saved(name: &str, peers: Vec<PeerStatus>) -> NetworkStatus {
            NetworkStatus {
                name: name.to_string(),
                role: NetworkRole::Member,
                mode: None,
                my_ipv6: Ipv6Addr::LOCALHOST,
                my_hostname: Some("phone".to_string()),
                network_key: None,
                member_count: peers.len(),
                peers,
                pending_suggestions: 0,
                pending_requests: 0,
                aliases: BTreeMap::new(),
                ephemeral_ttl_secs: None,
                my_exit_node: None,
                exit_offering: false,
                incompatible: None,
                group: None,
                created_at: None,
            }
        }

        fn live(name: &str) -> NetworkDetail {
            NetworkDetail {
                name: name.to_string(),
                ipv6: "200::1".to_string(),
                hostname: "phone".to_string(),
                is_coordinator: false,
                peers: Vec::new(),
                state: NetworkConnState::Connected,
                reason: None,
                pending_suggestions: 0,
                auto_accept_firewall: false,
                group: None,
                created_at: None,
            }
        }

        /// A cold start has every saved network unregistered for the seconds its
        /// restore takes. Nothing has failed yet, so the row reads as in progress,
        /// not as an error, and above all not as absent.
        #[test]
        fn a_restore_that_has_not_failed_yet_reads_as_connecting() {
            let net = InactiveNetwork {
                name: "field".to_string(),
                reason: None,
                saved: Some(saved("field", vec![])),
            };
            let detail = inactive_network_detail(&net, "200::9", false);
            assert_eq!(detail.state, NetworkConnState::Connecting);
            assert_eq!(detail.reason, None);
        }

        /// Once an attempt has actually failed, the daemon has a one-line reason and
        /// the row has to carry it: it is the only place the user can see why, short
        /// of reading the log off the device.
        #[test]
        fn a_failed_restore_reads_as_not_connected_and_keeps_the_reason() {
            let net = InactiveNetwork {
                name: "dgrr-peer".to_string(),
                reason: Some("could not fetch group blob from any peer".to_string()),
                saved: Some(saved("dgrr-peer", vec![])),
            };
            let detail = inactive_network_detail(&net, "200::9", true);
            assert_eq!(detail.state, NetworkConnState::NotConnected);
            assert!(detail.auto_accept_firewall);
            assert_eq!(
                detail.reason.as_deref(),
                Some("could not fetch group blob from any peer")
            );
        }

        /// The saved projection is what makes the row worth opening: its roster,
        /// hostname and address come from the daemon's config, so a network that is
        /// still connecting shows its members rather than an empty card.
        #[test]
        fn an_unregistered_network_carries_its_saved_roster_offline() {
            let net = InactiveNetwork {
                name: "field".to_string(),
                reason: None,
                saved: Some(saved("field", vec![peer("laptop"), peer("desktop")])),
            };
            let detail = inactive_network_detail(&net, "200::9", false);
            assert_eq!(detail.hostname, "phone");
            assert_eq!(detail.ipv6, Ipv6Addr::LOCALHOST.to_string());
            assert_eq!(detail.peers.len(), 2);
            assert!(
                detail
                    .peers
                    .iter()
                    .all(|p| p.state == PeerConnState::Offline),
                "an unregistered network has no link to any of its peers"
            );
        }

        /// A daemon predating the `saved` projection sends the name alone. The row
        /// still has to appear, addressed with this device's own mesh address.
        #[test]
        fn a_network_without_a_saved_projection_degrades_to_a_name_only_row() {
            let net = InactiveNetwork {
                name: "homelab".to_string(),
                reason: Some("runs mesh protocol v2".to_string()),
                saved: None,
            };
            let detail = inactive_network_detail(&net, "200::9", false);
            assert_eq!(detail.name, "homelab");
            assert_eq!(detail.ipv6, "200::9");
            assert!(detail.peers.is_empty());
            assert_eq!(detail.state, NetworkConnState::NotConnected);
        }

        /// Live and unregistered networks share one alphabetically sorted list, so a
        /// network does not jump position when its restore lands.
        #[test]
        fn merged_networks_are_one_alphabetical_list() {
            let inactive = [
                InactiveNetwork {
                    name: "alpha".to_string(),
                    reason: None,
                    saved: Some(saved("alpha", vec![])),
                },
                InactiveNetwork {
                    name: "zulu".to_string(),
                    reason: None,
                    saved: Some(saved("zulu", vec![])),
                },
            ];
            let merged =
                merge_networks(vec![live("Mike"), live("bravo")], &inactive, "200::9", None);
            let names: Vec<&str> = merged.iter().map(|n| n.name.as_str()).collect();
            assert_eq!(names, ["alpha", "bravo", "Mike", "zulu"]);
            assert_eq!(merged[1].state, NetworkConnState::Connected);
            assert_eq!(merged[3].state, NetworkConnState::Connecting);
        }

        #[test]
        fn merged_networks_respect_created_at_order() {
            let mut zulu = saved("zulu", vec![]);
            zulu.created_at = Some(rayfish::ipc::UnixTimestampSecs::from_secs(100));
            let mut alpha = saved("alpha", vec![]);
            alpha.created_at = Some(rayfish::ipc::UnixTimestampSecs::from_secs(300));
            let mut mike = live("mike");
            mike.created_at = Some(200);
            let legacy = live("legacy");

            let inactive = [
                InactiveNetwork {
                    name: "alpha".to_string(),
                    reason: None,
                    saved: Some(alpha),
                },
                InactiveNetwork {
                    name: "zulu".to_string(),
                    reason: None,
                    saved: Some(zulu),
                },
            ];
            let merged = merge_networks(vec![mike, legacy], &inactive, "200::9", None);
            let names: Vec<&str> = merged.iter().map(|n| n.name.as_str()).collect();
            assert_eq!(names, ["legacy", "zulu", "mike", "alpha"]);
        }

        #[test]
        fn firewall_methods_require_started_node_and_map_rule_views() {
            let _dir_lock = CONFIG_DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir =
                std::env::temp_dir().join(format!("rayfish-fw-mobile-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let node = Node::new(dir.to_string_lossy().to_string());

            assert!(matches!(node.firewall_show(), Err(RayError::NotStarted)));
            assert!(matches!(
                node.firewall_set_default_outbound("deny".into()),
                Err(RayError::NotStarted)
            ));
            assert!(matches!(
                node.firewall_set_enabled(false),
                Err(RayError::NotStarted)
            ));
            assert!(matches!(
                node.firewall_set_reject(true),
                Err(RayError::NotStarted)
            ));
            assert!(matches!(
                node.firewall_accept_suggestions("alpha".into()),
                Err(RayError::NotStarted)
            ));
            assert!(matches!(
                node.firewall_deny_suggestions("alpha".into()),
                Err(RayError::NotStarted)
            ));
            assert!(matches!(
                node.set_network_firewall_auto_accept("alpha".into(), true),
                Err(RayError::NotStarted)
            ));

            let mapped = firewall_rule_info(ipc::FirewallRuleView {
                direction: Direction::In,
                action: Action::Allow,
                protocol: Protocol::Tcp,
                port: "443".into(),
                peer: "build-box".into(),
                network: "alpha".into(),
                suggested_by: Some("coord-1".into()),
            });
            assert_eq!(mapped.direction, "in");
            assert_eq!(mapped.action, "allow");
            assert_eq!(mapped.protocol, "tcp");
            assert_eq!(mapped.port, "443");
            assert_eq!(mapped.peer, "build-box");
            assert_eq!(mapped.network, "alpha");
            assert_eq!(mapped.suggested_by.as_deref(), Some("coord-1"));

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
