//! Activity is a monotonic time, so a clock change never makes a peer look
//! idle.

use std::sync::LazyLock;
use std::time::Instant;

/// Monotonic base for per-connection activity timestamps. Activity is stored as
/// milliseconds since this instant in a plain `AtomicU64` (cheap to bump on the
/// hot path); the idle reaper compares against [`now_ms`].
static ACTIVITY_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Milliseconds since [`ACTIVITY_EPOCH`]. Wraps far past any process lifetime.
pub(super) fn now_ms() -> u64 {
    ACTIVITY_EPOCH.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use crate::peers::table::PeerTable;
    use crate::peers::testing::connected_pair;
    use std::time::Duration;

    #[tokio::test]
    async fn idle_remaining_tracks_activity_clock() {
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        let window = Duration::from_secs(120);

        // Unknown peer has no activity clock to watch.
        assert!(table.idle_remaining(&peer, &conn, window).is_none());

        assert!(table.add(ipv6, conn.clone(), peer, "n1"));

        // Freshly registered: nearly the whole window remains (slack for wall time).
        let rem = table.idle_remaining(&peer, &conn, window).unwrap();
        assert!(
            rem > Duration::from_secs(115),
            "a fresh peer keeps ~the full window, got {rem:?}"
        );

        // A zero-length window means the connection is idle immediately (the same
        // arithmetic the timer uses to decide it's time to close).
        assert_eq!(
            table.idle_remaining(&peer, &conn, Duration::ZERO),
            Some(Duration::ZERO)
        );

        // A fresh activity bump keeps the full window (the timer would re-arm).
        table.link_of(&peer, &conn).unwrap().touch();
        assert!(table.idle_remaining(&peer, &conn, window).unwrap() > Duration::from_secs(115));
    }
}
