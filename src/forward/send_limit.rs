//! CoDel-style admission for the standalone engine's QUIC datagram buffer.
//!
//! The standalone engine hands packets to noQ without waiting. noQ's datagram
//! send buffer is sized for multi-gigabit bursts (1 MiB), which is 84 ms at
//! 100 Mbit/s. When the congestion controller holds the window back because a
//! queue is building at the bottleneck, the excess waits in that buffer
//! instead, and every packet behind it waits too. This module drops packets
//! when that buffer holds a standing queue, so the inner flows see loss and
//! back off.
//!
//! It follows CoDel (RFC 8289): bursts are fine, a queue that stays above
//! [`TARGET`] of delay for a whole interval is not. Once it has, one packet is
//! dropped, then the next after `interval / sqrt(count)`, until the delay
//! falls below target. The interval is the path's smoothed RTT, at least
//! [`MIN_INTERVAL`], so a sender gets one round trip to react to each drop.
//! The buffer never reports per-packet arrival times, so the delay is
//! estimated: queued bytes divided by the rate the buffer drains at. Unlike
//! CoDel the packet dropped is the arriving one, not the oldest; the inner
//! TCP sees the same loss signal, one RTT later at most.
//!
//! The drain rate is measured every [`RATE_WINDOW`] as bytes admitted minus
//! growth of the queue, and smoothed with a max over the last one to two
//! intervals. A window where the queue ran empty under-reads the rate, since
//! the link was idle part of the time, and a window-based sender is idle for
//! part of every RTT. Averaging those in would over-read the delay of the
//! next burst. A max keeps the busy windows, which is the rate the link
//! actually drains at, and covering a full RTT means it always holds one.
//!
//! Why not a size limit: an earlier version tail-dropped above 5 ms of the
//! measured send rate, at least 128 KiB. On a 145 ms RTT link (about
//! 250 Mbit/s up), inner Cubic sends its ~2 MB window in unpaced bursts once
//! per RTT. Between bursts the rate estimate decayed, so each burst met the
//! 128 KiB floor and was mostly dropped: about 2,700 drops per 80 s with no
//! loss on the network. Cubic halved again and again and throughput fell from
//! 100-340 Mbit/s to 20-43 Mbit/s. Here the same burst fits the buffer, and
//! drains before an interval has passed.
//!
//! Benchmark of the size limit, 2026-12-04, two CPU-pinned Docker peers,
//! 100 Mbit/s with 20 ms delay each way, single TCP flow with 100 pings per
//! second: a fixed 256 KiB buffer cut loaded ping p50 from 196 ms to 52 ms at
//! the same throughput, but cost 16% of unshaped throughput at about 4 Gbit/s.
//! A target in time rather than bytes keeps the full buffer on fast links.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Queueing delay the buffer may hold for longer than an interval.
const TARGET: Duration = Duration::from_millis(5);
/// Queueing delay never admitted once the QUIC window has stopped growing.
/// CoDel ramps its drops up slowly, which suits TCP but lets an unresponsive
/// flood keep the whole buffer full; this caps that wait. A local burst drains
/// at noq's own speed and a growing window is exempt, so neither reaches it.
const MAX_SOJOURN: Duration = Duration::from_millis(25);
/// Shortest interval: CoDel's default, for paths with a short RTT.
const MIN_INTERVAL: Duration = Duration::from_millis(100);
/// Longest interval. The smoothed RTT includes the bottleneck queue, so it
/// grows under load; this keeps that from making drops arbitrarily rare.
const MAX_INTERVAL: Duration = Duration::from_secs(1);
/// How often the drain rate is sampled and the RTT read.
const RATE_WINDOW: Duration = Duration::from_millis(10);
/// A queue this small counts as empty: one packet, as CoDel's `maxpacket`.
const MIN_BACKLOG: usize = 1_500;
/// QUIC window growth over one interval, in percent, above which the queue
/// is waiting for the window to open rather than for a full network. Slow
/// start at least doubles it per interval (the interval is at least an RTT);
/// the controller's cautious growth near its delay target stays well below.
const GROWING_PERCENT: u64 = 150;

/// What the selected path reports, read once per [`RATE_WINDOW`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PathSample {
    pub(crate) rtt: Duration,
    /// QUIC congestion window, bytes.
    pub(crate) cwnd: u64,
}

const RELAXED: Ordering = Ordering::Relaxed;

/// Per-connection drain rate and CoDel drop state. Shared by every route on
/// the connection, so it uses atomics; a lost race only skews one sample or
/// shifts one drop.
#[derive(Debug)]
pub(crate) struct SendLimit {
    epoch: Instant,
    capacity: usize,
    /// Microseconds since `epoch` when the current sample window started.
    window_start_us: AtomicU64,
    /// Bytes admitted since the window started.
    window_admitted: AtomicU64,
    /// Bytes queued when the window started.
    window_queued: AtomicU64,
    /// Max drain rate, bytes per second, in the current and the previous
    /// bucket of one interval each.
    rate_cur: AtomicU64,
    rate_prev: AtomicU64,
    bucket_start_us: AtomicU64,
    interval_us: AtomicU64,
    /// When the delay, above target since a while, may first cause a drop. Zero
    /// while below target.
    first_above_us: AtomicU64,
    /// QUIC window at the last bucket change, and whether it has grown fast
    /// since the one before. While it grows, the queue waits for the window
    /// (slow start), not for the network, so CoDel does not drop.
    cwnd_prev: AtomicU64,
    cwnd_growing: AtomicBool,
    dropping: AtomicBool,
    drop_next_us: AtomicU64,
    count: AtomicU64,
}

impl SendLimit {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            epoch: Instant::now(),
            capacity,
            window_start_us: AtomicU64::new(0),
            window_admitted: AtomicU64::new(0),
            window_queued: AtomicU64::new(0),
            rate_cur: AtomicU64::new(0),
            rate_prev: AtomicU64::new(0),
            bucket_start_us: AtomicU64::new(0),
            interval_us: AtomicU64::new(micros(MIN_INTERVAL)),
            first_above_us: AtomicU64::new(0),
            cwnd_prev: AtomicU64::new(0),
            cwnd_growing: AtomicBool::new(false),
            dropping: AtomicBool::new(false),
            drop_next_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Whether `bytes` more may join QUIC's datagram buffer, which reports
    /// `space` bytes free, at `now`. Counts them as sent when it says yes.
    /// `rtt` reads the path's RTT; it is called at most once per
    /// [`RATE_WINDOW`], never per packet.
    pub(crate) fn admit(
        &self,
        space: usize,
        bytes: usize,
        now: Instant,
        path: impl FnOnce() -> Option<PathSample>,
    ) -> bool {
        let queued = self.capacity.saturating_sub(space);
        let now_us = self.micros(now);
        self.sample(queued, now_us, path);
        let admitted = queued.saturating_add(bytes) <= self.capacity && self.codel(queued, now_us);
        if admitted {
            let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
            self.window_admitted.fetch_add(bytes, RELAXED);
        }
        admitted
    }

    /// The drain rate in bytes per second, zero before the first sample.
    fn rate(&self) -> u64 {
        self.rate_cur
            .load(RELAXED)
            .max(self.rate_prev.load(RELAXED))
    }

    /// Closes the sample window if it is over and folds its drain rate in.
    fn sample(&self, queued: usize, now_us: u64, path: impl FnOnce() -> Option<PathSample>) {
        let start = self.window_start_us.load(RELAXED);
        let elapsed = now_us.saturating_sub(start);
        if elapsed < micros(RATE_WINDOW) {
            return;
        }
        // One caller closes the window; the others count into the next.
        if self
            .window_start_us
            .compare_exchange(start, now_us, RELAXED, RELAXED)
            .is_err()
        {
            return;
        }
        let queued = u64::try_from(queued).unwrap_or(u64::MAX);
        let admitted = self.window_admitted.swap(0, RELAXED);
        let before = self.window_queued.swap(queued, RELAXED);
        let path = path();
        // A new connection is in slow start: count it as growing until a
        // whole interval shows otherwise.
        if let Some(path) = path
            && self.cwnd_prev.load(RELAXED) == 0
            && self
                .cwnd_prev
                .compare_exchange(0, path.cwnd.max(1), RELAXED, RELAXED)
                .is_ok()
        {
            self.cwnd_growing.store(true, RELAXED);
        }
        let interval = match path {
            Some(path) => {
                let interval = micros(path.rtt.clamp(MIN_INTERVAL, MAX_INTERVAL));
                self.interval_us.store(interval, RELAXED);
                interval
            }
            None => self.interval_us.load(RELAXED),
        };
        // A window longer than an interval had no packets for most of it, so
        // its rate says nothing about the link.
        let rate = if elapsed > interval {
            0
        } else {
            let departed = admitted.saturating_add(before).saturating_sub(queued);
            u64::try_from(u128::from(departed) * 1_000_000 / u128::from(elapsed))
                .unwrap_or(u64::MAX)
        };
        let age = now_us.saturating_sub(self.bucket_start_us.load(RELAXED));
        if age >= interval.saturating_mul(2) {
            self.rate_prev.store(0, RELAXED);
        } else if age >= interval {
            self.rate_prev.store(self.rate_cur.load(RELAXED), RELAXED);
        } else {
            self.rate_cur.fetch_max(rate, RELAXED);
            return;
        }
        self.rate_cur.store(rate, RELAXED);
        self.bucket_start_us.store(now_us, RELAXED);
        if let Some(path) = path {
            let prev = self.cwnd_prev.swap(path.cwnd.max(1), RELAXED);
            let growing =
                u128::from(path.cwnd) * 100 >= u128::from(prev) * u128::from(GROWING_PERCENT);
            self.cwnd_growing.store(growing, RELAXED);
        }
    }

    /// CoDel's enqueue decision for a packet arriving behind `queued` bytes.
    fn codel(&self, queued: usize, now_us: u64) -> bool {
        if !self.above_target(queued) {
            // Load first: a store on every packet would bounce the cache line
            // between the routes' threads.
            if self.first_above_us.load(RELAXED) != 0 {
                self.first_above_us.store(0, RELAXED);
            }
            if self.dropping.load(RELAXED) {
                self.dropping.store(false, RELAXED);
            }
            return true;
        }
        let interval = self.interval_us.load(RELAXED);
        let first_above = self.first_above_us.load(RELAXED);
        if first_above == 0 {
            let at = now_us.saturating_add(interval).max(1);
            let _ = self
                .first_above_us
                .compare_exchange(0, at, RELAXED, RELAXED);
            return true;
        }
        if now_us < first_above {
            return true;
        }
        // Above target, but the QUIC window is still opening: the queue
        // drains as it grows, and a drop would only end the inner flows' slow
        // start early.
        if self.cwnd_growing.load(RELAXED) {
            return true;
        }
        if self.waits_longer_than(queued, MAX_SOJOURN) {
            return false;
        }
        if !self.dropping.load(RELAXED) {
            if self
                .dropping
                .compare_exchange(false, true, RELAXED, RELAXED)
                .is_err()
            {
                return true;
            }
            self.count.store(1, RELAXED);
            self.drop_next_us
                .store(now_us.saturating_add(interval), RELAXED);
            return false;
        }
        let next = self.drop_next_us.load(RELAXED);
        if now_us < next {
            return true;
        }
        let count = self.count.load(RELAXED).saturating_add(1);
        // From now rather than from `next`: at enqueue there is no loop to
        // catch up, and a late arrival should not start a run of drops.
        let gap = interval as f64 / (count as f64).sqrt();
        let next_drop = now_us.saturating_add(gap as u64);
        if self
            .drop_next_us
            .compare_exchange(next, next_drop, RELAXED, RELAXED)
            .is_err()
        {
            return true;
        }
        self.count.store(count, RELAXED);
        false
    }

    /// Whether `queued` bytes take longer than [`TARGET`] to drain. Without a
    /// rate yet, no: a sample comes within [`RATE_WINDOW`], well inside an
    /// interval, and guessing low would drop on a fast link.
    fn above_target(&self, queued: usize) -> bool {
        queued >= MIN_BACKLOG && self.waits_longer_than(queued, TARGET)
    }

    /// Whether `queued` bytes take longer than `wait` to drain; no while the
    /// drain rate is unknown.
    fn waits_longer_than(&self, queued: usize, wait: Duration) -> bool {
        let rate = self.rate();
        if rate == 0 {
            return false;
        }
        let bytes = u128::from(rate) * u128::from(micros(wait)) / 1_000_000;
        u128::try_from(queued).unwrap_or(u128::MAX) > bytes
    }

    fn micros(&self, now: Instant) -> u64 {
        micros(now.saturating_duration_since(self.epoch))
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPACITY: usize = 1024 * 1024;
    const PACKET: usize = 1_200;

    /// noQ's buffer as a fluid queue draining at a fixed rate.
    struct Link {
        limit: SendLimit,
        now: Instant,
        queued: f64,
        /// Bytes per microsecond.
        drain: f64,
        rtt: Option<Duration>,
        cwnd: u64,
        drops: Vec<Duration>,
    }

    impl Link {
        fn new(mbit: f64) -> Self {
            let limit = SendLimit::new(CAPACITY);
            let now = limit.epoch;
            Self {
                limit,
                now,
                queued: 0.0,
                drain: mbit / 8.0,
                rtt: None,
                cwnd: 16 * 1024 * 1024,
                drops: Vec::new(),
            }
        }

        fn wait(&mut self, us: f64) {
            self.now += Duration::from_secs_f64(us / 1e6);
            self.queued = (self.queued - self.drain * us).max(0.0);
        }

        fn offer(&mut self) -> bool {
            let space = CAPACITY.saturating_sub(self.queued.round() as usize);
            let path = self.rtt.map(|rtt| PathSample {
                rtt,
                cwnd: self.cwnd,
            });
            let ok = self.limit.admit(space, PACKET, self.now, || path);
            if ok {
                self.queued += PACKET as f64;
            } else {
                self.drops.push(self.elapsed());
            }
            ok
        }

        /// Offers `bytes` in packets at `mbit` per second; returns admitted.
        fn send(&mut self, bytes: usize, mbit: f64) -> usize {
            let gap = PACKET as f64 * 8.0 / mbit;
            let mut admitted = 0;
            for _ in 0..bytes / PACKET {
                self.wait(gap);
                if self.offer() {
                    admitted += PACKET;
                }
            }
            admitted
        }

        fn elapsed(&self) -> Duration {
            self.now - self.limit.epoch
        }
    }

    #[test]
    fn long_rtt_bursts_are_admitted() {
        let mut link = Link::new(120.0);
        link.rtt = Some(Duration::from_millis(145));
        for _ in 0..20 {
            let burst = 2_000_000;
            assert_eq!(link.send(burst, 200.0), burst / PACKET * PACKET);
            // The 2 MB arrives in 80 ms; idle for the rest of the RTT.
            link.wait(65_000.0);
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
    }

    #[test]
    fn local_bursts_are_not_a_standing_queue() {
        // TUN hands over bursts far faster than noQ sends, and noQ drains
        // them at about 1 Gbit/s, while the link averages about 110 Mbit/s.
        // The queue is deep during each burst but empties between them.
        for rtt in [None, Some(Duration::from_millis(145))] {
            let mut link = Link::new(1_000.0);
            link.rtt = rtt;
            for _ in 0..20 {
                // A window of 64 KB offload batches, then one large burst.
                for _ in 0..30 {
                    link.send(64_000, 10_000.0);
                    link.wait(1_000.0);
                }
                link.send(900_000, 10_000.0);
                link.wait(110_000.0);
            }
            assert!(link.drops.is_empty(), "{rtt:?}: {:?}", link.drops);
        }
    }

    #[test]
    fn a_standing_queue_is_dropped_faster_and_faster() {
        let mut link = Link::new(100.0);
        link.queued = 300_000.0;
        // Arrivals match the drain rate, so the queue stands.
        link.send(15_000_000, 100.0);
        let drops = &link.drops;
        assert!(drops.len() > 5, "{drops:?}");
        // The first window gives a rate, then a whole interval must pass.
        assert!(drops[0] >= MIN_INTERVAL + RATE_WINDOW, "{drops:?}");
        assert!(drops[0] < MIN_INTERVAL + RATE_WINDOW * 3, "{drops:?}");
        let gaps: Vec<_> = drops.windows(2).map(|w| w[1] - w[0]).collect();
        let packet = Duration::from_micros(100);
        assert!(gaps[0] >= MIN_INTERVAL, "{gaps:?}");
        for pair in gaps.windows(2) {
            assert!(pair[1] <= pair[0] + packet, "{gaps:?}");
        }
        assert!(gaps[gaps.len() - 1] < gaps[0] / 2, "{gaps:?}");
    }

    #[test]
    fn a_growing_quic_window_holds_drops_back() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        link.cwnd = 64 * 1024;
        link.queued = 300_000.0;
        // Slow start: the window doubles every interval (1.25 MB at 100 Mbit/s).
        for _ in 0..12 {
            link.send(1_250_000, 100.0);
            link.cwnd *= 2;
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
        // Once it stops growing the same standing queue is dropped.
        link.send(5_000_000, 100.0);
        assert!(!link.drops.is_empty());
    }

    #[test]
    fn falling_below_target_stops_drops() {
        let mut link = Link::new(100.0);
        link.queued = 300_000.0;
        link.send(3_000_000, 100.0);
        assert!(!link.drops.is_empty());
        // 5 ms at 100 Mbit/s is 62.5 KB.
        link.queued = 20_000.0;
        let before = link.drops.len();
        link.send(1_000_000, 100.0);
        assert_eq!(link.drops.len(), before);
        // Above target again: another whole interval before a drop.
        link.queued = 300_000.0;
        let from = link.elapsed();
        link.send(3_000_000, 100.0);
        let next = link.drops[before];
        assert!(next - from >= MIN_INTERVAL, "{:?}", next - from);
    }

    #[test]
    fn idle_resets() {
        let mut link = Link::new(100.0);
        link.queued = 300_000.0;
        link.send(15_000_000, 100.0);
        assert!(link.drops.len() > 5);
        link.wait(1e6);
        assert_eq!(link.queued, 0.0);
        let before = link.drops.len();
        let from = link.elapsed();
        link.queued = 300_000.0;
        link.send(4_000_000, 100.0);
        let drops = &link.drops[before..];
        assert!(drops.len() >= 2, "{drops:?}");
        assert!(drops[0] - from >= MIN_INTERVAL, "{drops:?}");
        // The count started over: the next drop is a whole interval later.
        assert!(drops[1] - drops[0] >= MIN_INTERVAL, "{drops:?}");
    }

    #[test]
    fn fast_links_never_drop() {
        // 4 Gbit/s: a full 1 MiB buffer drains in about 2 ms.
        let mut link = Link::new(4_000.0);
        link.queued = 900_000.0;
        link.send(500_000_000, 4_000.0);
        assert!(link.drops.is_empty(), "{:?}", link.drops);
        // Bursts well above the link rate up to the buffer's size.
        for _ in 0..50 {
            link.wait(2_000.0);
            link.send(900_000, 40_000.0);
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
    }

    #[test]
    fn an_unresponsive_flood_waits_at_most_the_cap() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        // 150 Mbit/s offered into a 100 Mbit/s drain for two seconds.
        link.send(37_500_000, 150.0);
        // 25 ms at 100 Mbit/s is 312.5 KB; the full buffer would be 84 ms.
        assert!(link.queued <= 320_000.0, "{}", link.queued);
    }

    #[test]
    fn a_full_buffer_still_drops_at_the_tail() {
        let limit = SendLimit::new(CAPACITY);
        assert!(!limit.admit(PACKET - 1, PACKET, limit.epoch, || None));
        assert!(limit.admit(PACKET, PACKET, limit.epoch, || None));
    }
}
