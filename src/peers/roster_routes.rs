//! A peer has a route only while at least one shared network lists it as a
//! member.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv6Addr;
use std::sync::Arc;

use iroh::EndpointId;
use smol_str::SmolStr;

use super::FastDashMap;
use crate::membership::derive_ipv6;

/// A known roster member that can be dialed even without a live connection.
#[derive(Clone, Debug)]
pub struct RouteTarget {
    pub endpoint_id: EndpointId,
    pub ipv6: Ipv6Addr,
    pub networks: Vec<SmolStr>,
}

struct RouteEntry {
    endpoint_id: EndpointId,
    /// Ordered, because a dial sends its hellos in this order.
    networks: BTreeSet<SmolStr>,
}

impl RouteEntry {
    fn to_target(&self, ipv6: Ipv6Addr) -> RouteTarget {
        RouteTarget {
            endpoint_id: self.endpoint_id,
            ipv6,
            networks: self.networks.iter().cloned().collect(),
        }
    }
}

/// Roster routes used to find and lazily dial peers that are not connected.
#[derive(Clone, Default)]
pub struct RosterRouteMap {
    peers: Arc<FastDashMap<Ipv6Addr, RouteEntry>>,
}

impl RosterRouteMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sync_network(&self, network: &str, members: &[EndpointId]) {
        let net = SmolStr::new(network);
        let fresh: HashMap<Ipv6Addr, EndpointId> =
            members.iter().map(|id| (derive_ipv6(id), *id)).collect();
        let stale: Vec<Ipv6Addr> = self
            .peers
            .iter()
            .filter(|e| e.networks.contains(&net) && !fresh.contains_key(e.key()))
            .map(|e| *e.key())
            .collect();
        for ipv6 in stale {
            self.drop_network(&ipv6, &net);
        }
        for (ipv6, endpoint_id) in fresh {
            self.upsert(ipv6, endpoint_id, net.clone());
        }
    }

    fn upsert(&self, ipv6: Ipv6Addr, endpoint_id: EndpointId, network: SmolStr) {
        let mut entry = self.peers.entry(ipv6).or_insert_with(|| RouteEntry {
            endpoint_id,
            networks: BTreeSet::new(),
        });
        entry.endpoint_id = endpoint_id;
        entry.networks.insert(network);
    }

    fn drop_network(&self, ipv6: &Ipv6Addr, network: &SmolStr) {
        self.peers.remove_if_mut(ipv6, |_, entry| {
            entry.networks.remove(network);
            entry.networks.is_empty()
        });
    }

    pub fn remove(&self, network: &str, ipv6: &Ipv6Addr) {
        self.drop_network(ipv6, &SmolStr::new(network));
    }

    pub fn remove_network(&self, network: &str) {
        self.sync_network(network, &[]);
    }

    pub fn sync_add(&self, network: &str, ipv6: Ipv6Addr, endpoint_id: EndpointId) {
        self.upsert(ipv6, endpoint_id, SmolStr::new(network));
    }

    pub fn resolve_v6(&self, ipv6: &Ipv6Addr) -> Option<RouteTarget> {
        self.peers.get(ipv6).map(|entry| entry.to_target(*ipv6))
    }
}

#[cfg(test)]
mod tests {
    use crate::peers::roster_routes::{RosterRouteMap, RouteTarget};
    use smol_str::SmolStr;

    // ---- RosterRouteMap --------------------------------------------------

    fn member(seed: u8) -> RouteTarget {
        let id = iroh::SecretKey::from_bytes(&[seed; 32]).public();
        RouteTarget {
            endpoint_id: id,
            ipv6: crate::membership::derive_ipv6(&id),
            networks: Vec::new(),
        }
    }

    #[test]
    fn route_map_sync_resolve_and_shrink() {
        let map = RosterRouteMap::new();
        let a = member(1);
        let b = member(2);
        map.sync_network("net", &[a.endpoint_id, b.endpoint_id]);

        let ta = map.resolve_v6(&a.ipv6).expect("a resolvable");
        assert_eq!(ta.endpoint_id, a.endpoint_id);
        assert_eq!(ta.networks, vec![SmolStr::new("net")]);
        assert_eq!(
            map.resolve_v6(&b.ipv6).expect("b via v6").endpoint_id,
            b.endpoint_id
        );

        // Re-sync with a shrunk roster: b is gone.
        map.sync_network("net", &[a.endpoint_id]);
        assert!(map.resolve_v6(&a.ipv6).is_some());
        assert!(
            map.resolve_v6(&b.ipv6).is_none(),
            "dropped member is unresolvable"
        );
        assert!(map.resolve_v6(&b.ipv6).is_none());
    }

    #[test]
    fn route_map_multi_network_keeps_entry_until_last_network() {
        let map = RosterRouteMap::new();
        let a = member(7);
        map.sync_network("dev", &[a.endpoint_id]);
        map.sync_network("db", &[a.endpoint_id]);
        let t = map.resolve_v6(&a.ipv6).expect("resolvable");
        let mut nets = t.networks.clone();
        nets.sort();
        assert_eq!(nets, vec![SmolStr::new("db"), SmolStr::new("dev")]);

        // Leaving one network keeps the peer reachable via the other.
        map.remove_network("dev");
        let t = map.resolve_v6(&a.ipv6).expect("still resolvable via db");
        assert_eq!(t.networks, vec![SmolStr::new("db")]);

        // Leaving the last network drops it entirely.
        map.remove_network("db");
        assert!(map.resolve_v6(&a.ipv6).is_none());
    }

    #[test]
    fn route_map_sync_add_is_incremental() {
        let map = RosterRouteMap::new();
        let a = member(3);
        let b = member(4);
        map.sync_network("net", &[a.endpoint_id]);
        // Incremental add of b must not drop a (unlike a full sync_network).
        map.sync_add("net", b.ipv6, b.endpoint_id);
        assert!(map.resolve_v6(&a.ipv6).is_some());
        assert!(map.resolve_v6(&b.ipv6).is_some());
    }
}
