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
