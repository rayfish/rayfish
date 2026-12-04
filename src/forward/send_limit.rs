//! Queue limit for the standalone engine's QUIC datagram buffer.
//!
//! The standalone engine hands packets to noQ without waiting. noQ's datagram
//! send buffer is sized for multi-gigabit bursts (1 MiB), which is 84 ms at
//! 100 Mbit/s. When the congestion controller holds the window back because a
//! queue is building at the bottleneck, the excess would wait in that buffer
//! instead, and every packet behind it waits too. This limit keeps about
//! [`FILL_TIME`] of the measured send rate queued and drops the rest, so the
//! inner flows see loss and back off while a fast link still gets deep enough
//! batches for segmentation offload.
//!
//! Benchmark, 2026-12-04, two CPU-pinned Docker peers, 100 Mbit/s with 20 ms
//! delay each way, single TCP flow with 100 pings per second: a fixed 256 KiB
//! buffer cut loaded ping p50 from 196 ms to 52 ms at the same throughput, but
//! cost 16% of unshaped throughput at about 4 Gbit/s. Sizing by rate keeps the
//! short queue on slow links and the full buffer on fast ones.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Time's worth of the send rate QUIC's datagram queue may hold.
const FILL_TIME: Duration = Duration::from_millis(5);
/// Queue floor, so a burst from TUN offload fits even when the rate is low.
const MIN_FILL: usize = 128 * 1024;
/// How often the send rate is sampled.
const RATE_WINDOW: Duration = Duration::from_millis(10);

/// Per-connection send rate and the queue limit derived from it. Shared by
/// every route on the connection, so it uses atomics; a lost race only skews
/// one sample.
#[derive(Debug)]
pub(crate) struct SendLimit {
    epoch: Instant,
    capacity: usize,
    /// Microseconds since `epoch` when the current sample window started.
    window_start_us: AtomicU64,
    window_bytes: AtomicU64,
    /// Bytes per second.
    rate: AtomicU64,
}

impl SendLimit {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            epoch: Instant::now(),
            capacity,
            window_start_us: AtomicU64::new(0),
            window_bytes: AtomicU64::new(0),
            rate: AtomicU64::new(0),
        }
    }

    /// Whether `bytes` more may join QUIC's datagram buffer, which reports
    /// `space` bytes free. An empty queue always takes the packet, whatever
    /// its size.
    pub(crate) fn admits(&self, space: usize, bytes: usize) -> bool {
        let queued = self.capacity.saturating_sub(space);
        queued == 0 || queued.saturating_add(bytes) <= self.limit()
    }

    fn limit(&self) -> usize {
        let rate = self.rate.load(Ordering::Relaxed);
        let bytes = u128::from(rate) * FILL_TIME.as_micros() / 1_000_000;
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        bytes.clamp(MIN_FILL, self.capacity.max(MIN_FILL))
    }

    /// Counts `bytes` handed to QUIC at `now`.
    pub(crate) fn record(&self, bytes: usize, now: Instant) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.window_bytes.fetch_add(bytes, Ordering::Relaxed);
        let now_us = self.micros(now);
        let start = self.window_start_us.load(Ordering::Relaxed);
        let elapsed = now_us.saturating_sub(start);
        let window = u64::try_from(RATE_WINDOW.as_micros()).unwrap_or(u64::MAX);
        if elapsed < window {
            return;
        }
        // One caller closes the window; the others keep counting into the next.
        if self
            .window_start_us
            .compare_exchange(start, now_us, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let total = self.window_bytes.swap(0, Ordering::Relaxed);
        let sample = total.saturating_mul(1_000_000) / elapsed;
        // Follow increases at once; halve per window otherwise, and forget the
        // old rate after an idle gap so a slow link is not overfilled.
        let rate = if elapsed > window.saturating_mul(10) {
            sample
        } else {
            sample.max(self.rate.load(Ordering::Relaxed) / 2)
        };
        self.rate.store(rate, Ordering::Relaxed);
    }

    fn micros(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_micros()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPACITY: usize = 1024 * 1024;

    /// Sends at `bytes_per_ms` for `ms` milliseconds, one record per ms.
    fn send(limit: &SendLimit, start: Instant, ms: u64, bytes_per_ms: usize) -> Instant {
        let mut now = start;
        for _ in 0..ms {
            now += Duration::from_millis(1);
            limit.record(bytes_per_ms, now);
        }
        now
    }

    #[test]
    fn slow_links_keep_the_floor() {
        let limit = SendLimit::new(CAPACITY);
        // 100 Mbit/s is 12.5 KB per ms: 5 ms is 62.5 KB, under the floor.
        send(&limit, limit.epoch, 100, 12_500);
        assert_eq!(limit.limit(), MIN_FILL);
        assert!(limit.admits(CAPACITY - (MIN_FILL - 1_500), 1_500));
        assert!(!limit.admits(CAPACITY - MIN_FILL, 1_500));
    }

    #[test]
    fn fast_links_get_the_whole_buffer() {
        let limit = SendLimit::new(CAPACITY);
        // 4 Gbit/s is 500 KB per ms.
        send(&limit, limit.epoch, 100, 500_000);
        assert_eq!(limit.limit(), CAPACITY);
    }

    #[test]
    fn mid_rates_scale_with_the_rate() {
        let limit = SendLimit::new(CAPACITY);
        // 1 Gbit/s is 125 KB per ms: 5 ms is 625 KB.
        send(&limit, limit.epoch, 100, 125_000);
        let got = limit.limit();
        assert!((600_000..=650_000).contains(&got), "{got}");
    }

    #[test]
    fn an_idle_gap_forgets_the_old_rate() {
        let limit = SendLimit::new(CAPACITY);
        let now = send(&limit, limit.epoch, 100, 500_000);
        let later = now + Duration::from_secs(1);
        limit.record(1_500, later);
        assert_eq!(limit.limit(), MIN_FILL);
    }

    #[test]
    fn an_empty_queue_takes_any_packet() {
        let limit = SendLimit::new(CAPACITY);
        assert!(limit.admits(CAPACITY, 10 * MIN_FILL));
    }
}
