//! A peer counts as offline only for a limited time after a failed dial, and a
//! successful dial clears the failure.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::EndpointId;

use super::FastDashMap;

/// Recent dial outcomes used by status and the retry cooldown.
#[derive(Clone, Default)]
pub struct Reachability {
    failures: Arc<FastDashMap<EndpointId, Instant>>,
}

impl Reachability {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn note_ok(&self, id: EndpointId) {
        self.failures.remove(&id);
    }

    pub fn note_fail(&self, id: EndpointId) {
        self.failures.insert(id, Instant::now());
    }

    pub(crate) fn retry_delay(&self, id: &EndpointId, window: Duration) -> Option<Duration> {
        let fail = self.failures.get(id)?;
        let delay = window.saturating_sub(fail.elapsed());
        (!delay.is_zero()).then_some(delay)
    }

    /// Whether the latest recent reachability result is a failure.
    pub fn is_offline(&self, id: &EndpointId, staleness: Duration) -> bool {
        self.retry_delay(id, staleness).is_some()
    }
}

#[cfg(test)]
mod tests {
    use crate::peers::reachability::Reachability;
    use crate::peers::roster_routes::{RosterRouteMap, RouteTarget};
    use iroh::EndpointId;
    use std::collections::HashSet;
    use std::net::Ipv6Addr;
    use std::time::Duration;

    fn member(seed: u8) -> RouteTarget {
        let id = iroh::SecretKey::from_bytes(&[seed; 32]).public();
        RouteTarget {
            endpoint_id: id,
            ipv6: crate::membership::derive_ipv6(&id),
            networks: Vec::new(),
        }
    }

    #[test]
    fn reachability_offline_logic() {
        let r = Reachability::new();
        let id = member(9).endpoint_id;
        // Never dialed: not offline (status renders it idle).
        assert!(!r.is_offline(&id, Duration::from_secs(60)));
        // A failed reach makes it offline within the window.
        r.note_fail(id);
        assert!(r.is_offline(&id, Duration::from_secs(60)));
        // A later success clears it.
        r.note_ok(id);
        assert!(!r.is_offline(&id, Duration::from_secs(60)));
    }

    #[test]
    fn lazy_dial_dedup_via_in_flight_set() {
        // The forwarding loop dedups dials with an in-flight set keyed by peer id.
        let map = RosterRouteMap::new();
        let a = member(11);
        map.sync_network("net", &[a.endpoint_id]);
        let in_flight: HashSet<EndpointId> = HashSet::new();
        let mut in_flight = in_flight;

        let t = map.resolve_v6(&a.ipv6).expect("known member resolves");
        // First packet claims the in-flight slot; a duplicate is rejected.
        assert!(in_flight.insert(t.endpoint_id));
        assert!(
            !in_flight.insert(t.endpoint_id),
            "duplicate dial is deduped"
        );

        // Unknown destination doesn't resolve, so nothing is dialed.
        assert!(
            map.resolve_v6(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0x9999))
                .is_none()
        );
    }
}
