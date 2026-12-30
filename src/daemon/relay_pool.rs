//! Relays you configure are used on their own. The default relays are a
//! fallback, used only while none of yours accepts a connection.
//!
//! iroh picks its home relay by probe latency alone. A relay that answers
//! probes but refuses or drops the real connection can therefore stay home for
//! good while a working relay sits next to it in the same map. So the two sets
//! are never mixed: the endpoint holds one of them, and [`RelayPool::run`] swaps
//! them according to whether the home relay is really connected.
//!
//! While the default relays are active, nothing measures the configured ones.
//! The only way to learn that they work again is to try them, so the pool does
//! that on a timer that backs off. A failed trial leaves the node without a
//! home relay for [`CONNECT_GRACE`]. iroh keeps a relay that is no longer home
//! open while it carries traffic, so relayed connections should outlast that.
//!
//! A relay that connects but carries traffic slowly counts as working, and so
//! does one that keeps dropping but reconnects within [`CONNECT_GRACE`].
//!
//! This decides only where this node is reachable. A peer whose own home is a
//! default relay is still dialed there.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::{Endpoint, RelayMap, RelayUrl, Watcher};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::AsyncMutex;

/// How long the active set may go without a connection before the other set is
/// tried. iroh gives up on one connection attempt after 10 seconds.
const CONNECT_GRACE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// First delay before the configured relays are tried again. Doubles on every
/// further fallback, up to [`RETRY_MAX`].
const RETRY_MIN: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(30 * 60);
/// A configured relay connected for this long is healthy again, so the next
/// fallback starts from [`RETRY_MIN`].
const STABLE: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelaySet {
    Configured,
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    Connected,
    Down,
    /// The relays are dropped on purpose, so nothing can be learned.
    Suspended,
}

/// Decides which set is active. Holds no I/O, only what it was last told.
#[derive(Debug)]
struct RelayPolicy {
    active: RelaySet,
    link: Link,
    link_since: Instant,
    /// When to try the configured relays again. Set once the fallback connects:
    /// a host that is simply offline must not push the next trial back.
    retry_at: Option<Instant>,
    retry_delay: Duration,
}

impl RelayPolicy {
    fn new(now: Instant) -> Self {
        Self {
            active: RelaySet::Configured,
            link: Link::Down,
            link_since: now,
            retry_at: None,
            retry_delay: RETRY_MIN,
        }
    }

    /// Record the state of the active set. Returns the set to switch to, if a
    /// switch is due.
    fn observe(&mut self, link: Link, now: Instant) -> Option<RelaySet> {
        if link != self.link {
            if self.active == RelaySet::Configured
                && self.link == Link::Connected
                && now.duration_since(self.link_since) >= STABLE
            {
                self.retry_delay = RETRY_MIN;
            }
            self.link = link;
            self.link_since = now;
        }
        if self.active == RelaySet::Fallback
            && self.link == Link::Connected
            && self.retry_at.is_none()
        {
            self.retry_at = Some(now + self.retry_delay);
            self.retry_delay = (self.retry_delay * 2).min(RETRY_MAX);
        }
        if self.deadline().is_none_or(|deadline| now < deadline) {
            return None;
        }
        self.active = match self.active {
            RelaySet::Configured => RelaySet::Fallback,
            RelaySet::Fallback => RelaySet::Configured,
        };
        self.link = Link::Down;
        self.link_since = now;
        self.retry_at = None;
        Some(self.active)
    }

    /// When a switch becomes due if nothing changes.
    fn deadline(&self) -> Option<Instant> {
        match self.link {
            Link::Down => Some(self.link_since + CONNECT_GRACE),
            Link::Connected => self.retry_at,
            Link::Suspended => None,
        }
    }
}

/// The one owner of the endpoint's relay map after bind.
pub(crate) struct RelayPool {
    endpoint: Endpoint,
    configured: RelayMap,
    /// `None` when there is nothing to fall back to.
    fallback: Option<RelayMap>,
    /// Set while a phone is idle; the endpoint then has no relay at all.
    suspended: Arc<AtomicBool>,
    /// Held across a swap, so a wake racing a suspend or a switch cannot leave
    /// the endpoint with the wrong relays.
    active: AsyncMutex<RelaySet>,
    /// The suspended flag changed.
    resynced: Notify,
}

impl RelayPool {
    /// `configured` must be the set the endpoint was bound with.
    pub(crate) fn new(
        endpoint: Endpoint,
        configured: RelayMap,
        fallback: Option<RelayMap>,
        suspended: Arc<AtomicBool>,
    ) -> Self {
        Self {
            endpoint,
            configured,
            fallback,
            suspended,
            active: AsyncMutex::new(RelaySet::Configured),
            resynced: Notify::new(),
        }
    }

    /// Bring the endpoint's relays in line with the suspended flag. The flag is
    /// read under the lock, so the last caller wins whichever order a suspend
    /// and a wake land in.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub(crate) async fn sync(&self) {
        let active = self.active.lock().await;
        self.apply(*active).await;
        self.resynced.notify_one();
    }

    /// Swap between the configured and the fallback relays until shutdown.
    pub(crate) async fn run(self: Arc<Self>, shutdown: CancellationToken) {
        if self.fallback.is_none() {
            return;
        }
        let mut status = self.endpoint.home_relay_status();
        let mut policy = RelayPolicy::new(Instant::now());
        loop {
            let link = self.link(policy.active, &status.get());
            if let Some(next) = policy.observe(link, Instant::now()) {
                match next {
                    RelaySet::Fallback => {
                        tracing::warn!("no configured relay connects, using the default relays")
                    }
                    RelaySet::Configured => tracing::info!("trying the configured relays again"),
                }
                self.activate(next).await;
            }
            let deadline = policy.deadline();
            tokio::select! {
                _ = shutdown.cancelled() => return,
                changed = status.updated() => if changed.is_err() { return },
                _ = self.resynced.notified() => {}
                _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)),
                    if deadline.is_some() => {}
            }
        }
    }

    fn link(&self, active: RelaySet, home_relays: &[iroh::endpoint::RelayStatus]) -> Link {
        if self.suspended.load(Ordering::Acquire) {
            return Link::Suspended;
        }
        // Right after a swap the status can still name a relay of the old set.
        let relays = self.relays(active);
        let connected = home_relays
            .iter()
            .any(|relay| relay.is_connected() && relays.contains(relay.url()));
        if connected {
            Link::Connected
        } else {
            Link::Down
        }
    }

    fn relays(&self, set: RelaySet) -> &RelayMap {
        match (set, &self.fallback) {
            (RelaySet::Fallback, Some(fallback)) => fallback,
            _ => &self.configured,
        }
    }

    async fn activate(&self, set: RelaySet) {
        let mut active = self.active.lock().await;
        *active = set;
        self.apply(set).await;
    }

    /// Make the endpoint's relay map equal to `set`, or empty while suspended.
    /// Call with `active` locked.
    async fn apply(&self, set: RelaySet) {
        let wanted = if self.suspended.load(Ordering::Acquire) {
            RelayMap::empty()
        } else {
            self.relays(set).clone()
        };
        for url in wanted.urls::<Vec<RelayUrl>>() {
            if let Some(config) = wanted.get(&url) {
                self.endpoint.insert_relay(url, config).await;
            }
        }
        for relays in std::iter::once(&self.configured).chain(&self.fallback) {
            for url in relays.urls::<Vec<RelayUrl>>() {
                if !wanted.contains(&url) {
                    self.endpoint.remove_relay(&url).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use iroh::test_utils::{run_relay_server, run_relay_server_with_access};
    use iroh::tls::CaTlsConfig;
    use iroh_relay::server::{Access, AccessControl, ClientRequest};

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// Observe `link` until the policy switches, and return how long that took.
    fn time_to_switch(policy: &mut RelayPolicy, link: Link, now: &mut Instant) -> Duration {
        let start = *now;
        let before = policy.active;
        while policy.observe(link, *now).is_none() {
            *now = policy.deadline().expect("a switch is due at some point");
        }
        assert_ne!(policy.active, before);
        *now - start
    }

    #[test]
    fn a_short_interruption_keeps_the_configured_relays() {
        let mut now = Instant::now();
        let mut policy = RelayPolicy::new(now);
        for _ in 0..10 {
            assert_eq!(policy.observe(Link::Down, now), None);
            now += CONNECT_GRACE - SECOND;
            assert_eq!(policy.observe(Link::Connected, now), None);
            now += SECOND;
        }
        assert_eq!(policy.active, RelaySet::Configured);
    }

    #[test]
    fn retries_back_off_until_a_configured_relay_is_stable() {
        let mut now = Instant::now();
        let mut policy = RelayPolicy::new(now);
        for retry in [RETRY_MIN, RETRY_MIN * 2, RETRY_MIN * 4] {
            assert_eq!(
                time_to_switch(&mut policy, Link::Down, &mut now),
                CONNECT_GRACE
            );
            assert_eq!(
                time_to_switch(&mut policy, Link::Connected, &mut now),
                retry
            );
        }

        assert_eq!(policy.observe(Link::Connected, now), None);
        now += STABLE;
        time_to_switch(&mut policy, Link::Down, &mut now);
        assert_eq!(
            time_to_switch(&mut policy, Link::Connected, &mut now),
            RETRY_MIN
        );
    }

    #[test]
    fn being_offline_does_not_delay_the_next_retry() {
        let mut now = Instant::now();
        let mut policy = RelayPolicy::new(now);
        for _ in 0..21 {
            time_to_switch(&mut policy, Link::Down, &mut now);
        }
        assert_eq!(policy.active, RelaySet::Fallback);
        assert_eq!(
            time_to_switch(&mut policy, Link::Connected, &mut now),
            RETRY_MIN
        );
    }

    #[test]
    fn time_spent_suspended_does_not_count_as_down() {
        let mut now = Instant::now();
        let mut policy = RelayPolicy::new(now);
        assert_eq!(policy.observe(Link::Suspended, now), None);
        now += RETRY_MAX;
        assert_eq!(policy.deadline(), None);
        assert_eq!(policy.observe(Link::Down, now), None);
        assert_eq!(policy.deadline(), Some(now + CONNECT_GRACE));
    }

    /// Answers latency probes, but admits no client.
    #[derive(Debug)]
    struct RefuseClients;

    impl AccessControl for RefuseClients {
        async fn on_connect(&self, _request: &ClientRequest) -> Access {
            Access::Deny { reason: None }
        }
    }

    async fn start(
        configured: RelayMap,
        fallback: RelayMap,
    ) -> (Endpoint, Arc<RelayPool>, CancellationToken) {
        // The endpoint edits the map it is given, so it gets its own copy.
        let bound = RelayMap::empty();
        bound.extend(&configured);
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(bound))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await
            .unwrap();
        let pool = Arc::new(RelayPool::new(
            endpoint.clone(),
            configured,
            Some(fallback),
            Arc::new(AtomicBool::new(false)),
        ));
        let shutdown = CancellationToken::new();
        tokio::spawn(Arc::clone(&pool).run(shutdown.clone()));
        (endpoint, pool, shutdown)
    }

    async fn wait_for_home(endpoint: &Endpoint, url: &RelayUrl) {
        let mut status = endpoint.home_relay_status();
        tokio::time::timeout(Duration::from_secs(30), async {
            while !status
                .get()
                .iter()
                .any(|relay| relay.is_connected() && relay.url() == url)
            {
                status.updated().await.unwrap();
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{url} did not become the connected home relay"));
    }

    #[tokio::test]
    async fn a_relay_that_only_answers_probes_gives_way_to_the_fallback() {
        let (configured, _, _refusing) =
            run_relay_server_with_access(true, Arc::new(RefuseClients))
                .await
                .unwrap();
        let (fallback, fallback_url, _working) = run_relay_server().await.unwrap();
        let (endpoint, _pool, shutdown) = start(configured, fallback).await;

        wait_for_home(&endpoint, &fallback_url).await;

        shutdown.cancel();
        endpoint.close().await;
    }

    #[tokio::test]
    async fn a_swap_moves_the_home_relay_both_ways() {
        let (configured, configured_url, _first) = run_relay_server().await.unwrap();
        let (fallback, fallback_url, _second) = run_relay_server().await.unwrap();
        let (endpoint, pool, shutdown) = start(configured, fallback).await;
        wait_for_home(&endpoint, &configured_url).await;
        // Only the swap itself is under test from here.
        shutdown.cancel();

        pool.activate(RelaySet::Fallback).await;
        wait_for_home(&endpoint, &fallback_url).await;
        pool.activate(RelaySet::Configured).await;
        wait_for_home(&endpoint, &configured_url).await;

        endpoint.close().await;
    }
}
