//! QUIC congestion controller selection for the data plane.
//!
//! Every DATAGRAM frame counts against the congestion window, so the outer
//! controller caps how fast tunnelled packets can leave even though QUIC never
//! retransmits them. The TCP flows inside the tunnel run their own congestion
//! control, so the outer one mostly adds a second, loss-driven brake: Cubic
//! reads random loss on a consumer uplink as congestion and shrinks the window
//! below what the path carries, and the overflow is dropped from the datagram
//! send buffer.
//!
//! Both `quic-engine` choices use [`LossTolerant`], which ignores ordinary
//! loss and leaves rate control to the inner flows, with a window ceiling
//! and a persistent-congestion reset. It does watch queueing delay: when the
//! smoothed RTT rises well above the path's recent minimum, a queue is
//! building at the bottleneck, so it cuts the window and moves the excess into
//! the datagram send buffer, where it is dropped and the inner flows see it.
//! Random loss does not raise the RTT, so it still leaves the window alone.
//! `fq-codel` adds inner-flow scheduling and CoDel queue management in
//! `forward::fq_codel`.
//!
//! # How a delay cut works
//!
//! The window is the most data allowed in flight (sent, not yet acked). A
//! window above the path's bandwidth-delay product (BDP) sends no faster; the
//! excess waits in the bottleneck's queue and delays every packet behind it.
//! Example, 100 Mbit/s and 40 ms base RTT, so a BDP of 500 KB:
//!
//! 1. The window has grown to 2 MB. 1.5 MB waits at the bottleneck, adding
//!    120 ms, so the smoothed RTT reads 160 ms.
//! 2. On an ack, queueing delay is 160 - 40 = 120 ms. The target is half the
//!    base RTT, at least [`DELAY_TARGET_FLOOR`]: 20 ms. 120 > 20, so the
//!    window stops growing. If the queue is still above target one base RTT
//!    later (at least [`DELAY_PERSIST_FLOOR`]), cut. A shorter spike, such
//!    as a CPU stall on a fast path, ends without a cut.
//! 3. The new window is the smaller of 2 MB x (40 + 20) / 160 = 750 KB and
//!    70% of 2 MB, so 750 KB.
//! 4. Nothing more is sent until acks bring in-flight data under 750 KB. The
//!    bottleneck drains meanwhile, down to about 20 ms of queue.
//! 5. Packets from the TUN wait in the datagram send buffer instead, where
//!    `forward::send_limit` runs CoDel: once the queue has held more than
//!    5 ms of its drain rate for an interval, it drops packets, and the inner
//!    TCP sender backs off on that loss.
//! 6. Only an ack for a packet sent after the cut can cut again, since earlier
//!    packets still carry the old queue's delay. So it is one cut per round
//!    trip.
//! 7. The RTT settles near 60 ms. The window grows slowly while queueing is
//!    between half the target and the target, and at full speed below that.
//!
//! noq's BBR3 is not offered. On a netem-shaped link (40 ms RTT, 100 Mbit/s,
//! 0 to 2% loss) it was slower than Cubic in every case, with ping spikes up to
//! a second under load from overfilling the bottleneck queue.
//!
//! The choice only governs what this node sends. Each side of a connection
//! runs its own controller.
//!
//! Benchmark, 2026-10-03: two DigitalOcean Linux peers with two dedicated vCPUs
//! each, direct connections, the same release binary, and both controllers
//! restarted between comparisons. HTB/netem limited each direction to
//! 100 Mbit/s with 20 ms delay and independent random loss. TCP results are
//! medians of three 10-second runs in each direction after two warmup seconds.
//! Loaded ping ran at 100 probes/s; p99 below is the median per-run p99.
//!
//! | Loss | TCP Mbit/s, Cubic / loss-tolerant | Loaded p99 ms, Cubic / loss-tolerant |
//! |------|---------------------------------|------------------------------------|
//! | 0%   | 83.43 / 84.11                   | 122.50 / 128.00                    |
//! | 0.1% | 9.03 / 12.16                    | 54.50 / 41.65                      |
//! | 1%   | 2.30 / 2.99                     | 67.15 / 41.50                      |
//! | 2%   | 1.29 / 1.89                     | 72.20 / 41.60                      |
//!
//! Idle RTT stayed near 41 ms. Without shaping, TCP reached 438.92 / 454.34
//! Mbit/s and loaded p99 was 20.65 / 23.05 ms. Four TCP streams on the shaped
//! lossless path reached 64.22 / 82.70 Mbit/s, with p99 108 / 143 ms.
//!
//! UDP overload remains a tradeoff: with 150 Mbit/s offered in 1000-byte
//! payloads, receiver throughput was 87.40 / 87.32 Mbit/s but loaded p99 was
//! 443.50 / 859.00 ms (medians of two forward runs). At 80 Mbit/s offered in
//! 1200-byte payloads, both delivered 80 Mbit/s and p99 stayed near 42 ms.
//! These Linux measurements cover short runs, not long-term fairness or
//! macOS/Wi-Fi behavior. Cubic was the comparison controller.
//!
//! The delay signal, 2026-12-04: two CPU-pinned Docker peers, 100 Mbit/s with
//! 20 ms delay each way, standalone engine with the rate-sized queue limit in
//! `forward::send_limit`, medians of three fresh pairs. One TCP flow kept
//! 84 Mbit/s (87 before) while loaded ping p50/p99 fell from 200/323 ms to
//! 49/54 ms. Under a 150 Mbit/s UDP flood, ping p50 fell from 186 to 80 ms and
//! ping loss from 41% to under 1%. Without the queue limit the cut only moves
//! the queue into the 1 MiB datagram buffer: ping p99 rose to 405 ms and TCP
//! fell to 59 Mbit/s. One queue cannot protect a small flow from an
//! unresponsive one; that still needs `fq-codel`.
//!
//! The same change on two 2-vCPU DigitalOcean peers, 2026-12-04, medians of
//! six runs, before / after (Tailscale in brackets): on the shaped link, TCP
//! loaded ping p50/p99 281/320 ms to 42/61 ms (277/301) at 88.5 to 83.9
//! Mbit/s (90.5); under the UDP flood, ping p50 824 to 79 ms (109) and ping
//! loss 43% to 0.2% (9.7%). Unshaped, the queue limit alone cut loaded p99
//! from 8.7 to 5.7 ms at the same throughput, but the delay cut then cost 6%
//! (880 to 826 Mbit/s): CPU scheduling spikes on a fast path read as queueing.
//!
//! Waiting one base RTT before the first cut, 2026-12-05, same setup, without
//! / with the wait: on the shaped link TCP retransmits fell from 890 to 232 at
//! 85.9 to 86.5 Mbit/s, with loaded ping p99 69 to 67 ms. A fixed 100 ms wait
//! also cut retransmits but raised p99 to 75 ms, and to 129 ms under the UDP
//! flood (110 without a wait).

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{Controller, ControllerFactory, RttEstimator};

/// Starting window, matching noq's Cubic default (about ten
/// 1200-byte datagrams) so a new path does not burst.
const INITIAL_WINDOW: u64 = 14_720;

/// Window ceiling: roughly the bandwidth-delay product of 1 Gbit/s at 130 ms.
/// It bounds the queue one peer can build at a bottleneck when the inner
/// traffic does not back off on its own (UDP, or a misbehaving sender).
const MAX_WINDOW: u64 = 16 * 1024 * 1024;

/// Queueing delay below which a path never counts as congested, so CPU and
/// scheduling jitter on fast links does not cut the window.
const DELAY_TARGET_FLOOR: Duration = Duration::from_millis(10);

/// Length of one base-RTT bucket. The base RTT is the lower of the current
/// and previous bucket, so a minimum is forgotten after 5 to 10 seconds and a
/// path whose RTT grows is not mistaken for a standing queue.
const BASE_RTT_EPOCH: Duration = Duration::from_secs(5);

/// The queue must stay above target for one base RTT, and at least this
/// long, before the first cut. A spike that clears within a round trip (a CPU
/// stall, a burst from segmentation offload) is not a standing queue, so it
/// does not shrink the window. The floor keeps sub-millisecond paths from
/// cutting on scheduling jitter alone.
const DELAY_PERSIST_FLOOR: Duration = Duration::from_millis(10);

/// Share of the window kept after a delay cut, in tenths.
const DELAY_CUT_TENTHS: u64 = 7;

/// Growth is divided by this while queueing is between half the target and
/// the target, so the window approaches the queue limit without overshooting.
const CAUTIOUS_GROWTH_DIVISOR: u64 = 8;

/// Configuration for [`LossTolerant`].
#[derive(Debug, Clone)]
pub(crate) struct LossTolerantConfig {
    initial_window: u64,
    max_window: u64,
}

impl Default for LossTolerantConfig {
    fn default() -> Self {
        Self {
            initial_window: INITIAL_WINDOW,
            max_window: MAX_WINDOW,
        }
    }
}

impl LossTolerantConfig {
    pub(crate) fn with_max_window(mut self, max_window: u64) -> Self {
        self.max_window = max_window.max(self.initial_window);
        self
    }
}

impl ControllerFactory for LossTolerantConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(LossTolerant::new(self, current_mtu))
    }
}

/// A controller that does not treat packet loss as congestion.
///
/// The window grows by every acknowledged byte up to the configured ceiling,
/// and ordinary loss leaves it alone: the inner TCP flows already see that
/// loss and back off, so a second reaction here only throttles them twice.
/// Three signals still count:
///
/// - Queueing delay: the smoothed RTT over the recent minimum. See "How a
///   delay cut works" in the module docs.
/// - ECN CE marks, which a router sets only when its queue is building, halve
///   the window.
/// - Persistent congestion (every packet lost across several PTOs) drops the
///   window to the minimum, so a path that has gone dark or is badly
///   overloaded is probed again from the bottom instead of flooded.
#[derive(Debug, Clone)]
pub(crate) struct LossTolerant {
    config: Arc<LossTolerantConfig>,
    current_mtu: u64,
    window: u64,
    base_rtt: Option<BaseRtt>,
    /// When the window was last cut for delay. Only packets sent after it
    /// reflect the cut, so they alone may trigger the next one.
    last_delay_cut: Option<Instant>,
    /// When queueing delay last rose above target, if it is still there.
    above_target_since: Option<Instant>,
    /// Whether an ACK frame has ended, so noq's RTT estimate holds a sample.
    rtt_sampled: bool,
}

/// Windowed minimum of the smoothed RTT, kept in two [`BASE_RTT_EPOCH`]
/// buckets.
#[derive(Debug, Clone, Copy)]
struct BaseRtt {
    epoch_start: Instant,
    current: Duration,
    previous: Duration,
}

impl BaseRtt {
    fn new(now: Instant, sample: Duration) -> Self {
        Self {
            epoch_start: now,
            current: sample,
            previous: sample,
        }
    }

    /// Records a sample and returns the base RTT.
    fn update(&mut self, now: Instant, sample: Duration) -> Duration {
        let elapsed = now.saturating_duration_since(self.epoch_start);
        if elapsed >= BASE_RTT_EPOCH * 2 {
            // Idle past both buckets: neither minimum is recent.
            *self = Self::new(now, sample);
        } else if elapsed >= BASE_RTT_EPOCH {
            self.previous = self.current;
            self.current = sample;
            self.epoch_start = now;
        } else {
            self.current = self.current.min(sample);
        }
        self.current.min(self.previous)
    }
}

impl LossTolerant {
    fn new(config: Arc<LossTolerantConfig>, current_mtu: u16) -> Self {
        Self {
            window: config.initial_window,
            current_mtu: u64::from(current_mtu),
            config,
            base_rtt: None,
            last_delay_cut: None,
            above_target_since: None,
            rtt_sampled: false,
        }
    }

    fn minimum_window(&self) -> u64 {
        2 * self.current_mtu
    }

    fn grow(&mut self, acked: u64, app_limited: bool) {
        // An app-limited ack says nothing about what the path can carry, so
        // growing on it would inflate the window past anything ever tested.
        if app_limited {
            return;
        }
        self.window = self
            .window
            .saturating_add(acked)
            .min(self.config.max_window);
    }

    /// The window after a delay cut: scaled by the target RTT over the
    /// measured one, so a deep queue (such as a slow-start overshoot) drains
    /// within a round trip, and never more than [`DELAY_CUT_TENTHS`] of it.
    fn delay_cut(&self, srtt: Duration, target_rtt: Duration) -> u64 {
        let gentle = self.window.saturating_mul(DELAY_CUT_TENTHS) / 10;
        let scaled = u128::from(self.window) * target_rtt.as_micros() / srtt.as_micros().max(1);
        let scaled = u64::try_from(scaled).unwrap_or(u64::MAX);
        gentle.min(scaled).max(self.minimum_window())
    }

    /// Applies one acknowledgement given the smoothed RTT after it.
    fn on_ack_with_rtt(
        &mut self,
        now: Instant,
        sent: Instant,
        acked: u64,
        app_limited: bool,
        srtt: Duration,
    ) {
        // noq calls `on_ack` before it folds the ACK frame into its RTT
        // estimate, so until a frame has ended (`on_end_acks`) the RTT is the
        // configured initial one. Taken as the base, a low one would read as
        // a standing queue on every later ack.
        if !self.rtt_sampled {
            self.grow(acked, app_limited);
            return;
        }
        let base = self
            .base_rtt
            .get_or_insert_with(|| BaseRtt::new(now, srtt))
            .update(now, srtt);
        let queue = srtt.saturating_sub(base);
        let target = DELAY_TARGET_FLOOR.max(base / 2);
        if queue > target {
            // Hold the window while the queue proves it persists, then cut.
            let since = *self.above_target_since.get_or_insert(now);
            let persisted = now.saturating_duration_since(since) >= DELAY_PERSIST_FLOOR.max(base);
            if persisted && self.last_delay_cut.is_none_or(|cut| sent > cut) {
                self.window = self.delay_cut(srtt, base + target);
                self.last_delay_cut = Some(now);
            }
            return;
        }
        self.above_target_since = None;
        if queue > target / 2 {
            self.grow(acked / CAUTIOUS_GROWTH_DIVISOR, app_limited);
        } else {
            self.grow(acked, app_limited);
        }
    }
}

impl Controller for LossTolerant {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _pn: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_ack_with_rtt(now, sent, bytes, app_limited, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        _lost_bytes: u64,
        _largest_lost_pn: u64,
    ) {
        if is_persistent_congestion {
            self.window = self.minimum_window();
        } else if is_ecn {
            self.window = (self.window / 2).max(self.minimum_window());
        } else {
            return;
        }
        // The window just shrank for this queue: a delay cut must wait for
        // packets sent after it, and for the queue to persist again.
        self.last_delay_cut = Some(now);
        self.above_target_since = None;
    }

    fn on_end_acks(
        &mut self,
        _now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.rtt_sampled = true;
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu);
        self.window = self.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: u16 = 1200;

    fn controller() -> LossTolerant {
        LossTolerant::new(Arc::new(LossTolerantConfig::default()), MTU)
    }

    fn congestion(cc: &mut LossTolerant, persistent: bool, ecn: bool) {
        let now = Instant::now();
        cc.on_congestion_event(now, now, persistent, ecn, 1200, 0);
    }

    #[test]
    fn configured_ceiling_limits_growth_without_changing_startup() {
        let config = Arc::new(LossTolerantConfig::default().with_max_window(64 * 1024 * 1024));
        let mut cc = LossTolerant::new(config, MTU);
        assert_eq!(cc.window(), INITIAL_WINDOW);
        cc.grow(u64::MAX, false);
        assert_eq!(cc.window(), 64 * 1024 * 1024);
        congestion(&mut cc, false, false);
        assert_eq!(cc.window(), 64 * 1024 * 1024);
        congestion(&mut cc, true, false);
        assert_eq!(cc.window(), 2 * u64::from(MTU));
    }

    #[test]
    fn ordinary_loss_leaves_the_window_alone() {
        let mut cc = controller();
        cc.grow(100_000, false);
        let before = cc.window();
        congestion(&mut cc, false, false);
        assert_eq!(cc.window(), before);
    }

    #[test]
    fn window_grows_on_acks_up_to_the_ceiling() {
        let mut cc = controller();
        cc.grow(1_000, false);
        assert_eq!(cc.window(), INITIAL_WINDOW + 1_000);
        cc.grow(u64::MAX, false);
        assert_eq!(cc.window(), MAX_WINDOW);
    }

    #[test]
    fn app_limited_acks_do_not_grow_the_window() {
        let mut cc = controller();
        cc.grow(1_000_000, true);
        assert_eq!(cc.window(), INITIAL_WINDOW);
    }

    #[test]
    fn ecn_halves_and_persistent_congestion_resets() {
        let mut cc = controller();
        cc.grow(1_000_000, false);
        let grown = cc.window();
        congestion(&mut cc, false, true);
        assert_eq!(cc.window(), grown / 2);
        congestion(&mut cc, true, false);
        assert_eq!(cc.window(), 2 * u64::from(MTU));
    }

    #[test]
    fn mtu_growth_raises_the_floor() {
        let mut cc = controller();
        congestion(&mut cc, true, false);
        cc.on_mtu_update(9000);
        assert_eq!(cc.window(), 18_000);
    }

    const BASE: Duration = Duration::from_millis(40);

    /// Acks `bytes` sent at `sent`, arriving at `now` with smoothed RTT `srtt`.
    fn ack_rtt(cc: &mut LossTolerant, sent: Instant, now: Instant, bytes: u64, srtt: Duration) {
        cc.on_ack_with_rtt(now, sent, bytes, false, srtt);
    }

    /// A controller past its first ACK frame, which carries noq's initial RTT
    /// rather than a sample.
    fn controller_at(t0: Instant) -> LossTolerant {
        let mut cc = controller();
        cc.on_end_acks(t0, 0, false, None);
        cc
    }

    fn grown(start: Instant) -> LossTolerant {
        let mut cc = controller_at(start);
        ack_rtt(&mut cc, start, start, 1_000_000, BASE);
        cc
    }

    #[test]
    fn queueing_above_target_cuts_once_per_round_trip() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        let late = BASE + Duration::from_millis(30);
        let t1 = t0 + Duration::from_millis(100);
        ack_rtt(&mut cc, t0, t1, 1_200, late);
        assert_eq!(cc.window(), before);
        let t2 = t1 + BASE;
        ack_rtt(&mut cc, t0, t2, 1_200, late);
        assert_eq!(cc.window(), before * 7 / 10);
        // Sent before the cut: already counted.
        ack_rtt(&mut cc, t0, t2 + Duration::from_millis(1), 1_200, late);
        assert_eq!(cc.window(), before * 7 / 10);
        // Sent after the cut and still queued: cut again.
        ack_rtt(
            &mut cc,
            t2 + Duration::from_millis(1),
            t2 + BASE,
            1_200,
            late,
        );
        assert_eq!(cc.window(), before * 7 / 10 * 7 / 10);
    }

    #[test]
    fn growth_slows_as_the_queue_nears_the_target() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        ack_rtt(&mut cc, t0, t0, 8_000, BASE + Duration::from_millis(15));
        assert_eq!(cc.window(), before + 1_000);
        ack_rtt(&mut cc, t0, t0, 8_000, BASE + Duration::from_millis(5));
        assert_eq!(cc.window(), before + 9_000);
    }

    #[test]
    fn low_rtt_paths_tolerate_the_floor() {
        let t0 = Instant::now();
        let mut cc = controller_at(t0);
        ack_rtt(&mut cc, t0, t0, 1_000_000, Duration::from_micros(500));
        let before = cc.window();
        ack_rtt(&mut cc, t0, t0, 1_200, Duration::from_millis(9));
        assert!(cc.window() > before);
        let t1 = t0 + DELAY_PERSIST_FLOOR;
        ack_rtt(&mut cc, t0, t0, 1_200, Duration::from_millis(12));
        ack_rtt(&mut cc, t0, t1, 1_200, Duration::from_millis(12));
        assert!(cc.window() < before);
    }

    #[test]
    fn delay_cut_keeps_the_minimum_window() {
        let t0 = Instant::now();
        let mut cc = controller_at(t0);
        ack_rtt(&mut cc, t0, t0, 0, BASE);
        for i in 1..40 {
            let at = t0 + BASE * i;
            ack_rtt(&mut cc, at, at + Duration::from_millis(1), 0, BASE * 3);
        }
        assert_eq!(cc.window(), 2 * u64::from(MTU));
    }

    #[test]
    fn the_first_ack_frame_does_not_set_the_base_rtt() {
        let t0 = Instant::now();
        let mut cc = controller();
        // The first frame still carries an initial RTT far below the path's.
        ack_rtt(&mut cc, t0, t0, 1_000_000, Duration::from_millis(5));
        ack_rtt(&mut cc, t0, t0 + BASE, 1_000, Duration::from_millis(5));
        cc.on_end_acks(t0 + BASE, 0, false, None);
        let before = cc.window();
        for i in 1..10 {
            let at = t0 + BASE * i;
            ack_rtt(&mut cc, at, at, 1_000, Duration::from_millis(100));
        }
        assert_eq!(cc.window(), before + 9_000);
    }

    #[test]
    fn base_rtt_forgets_an_old_minimum() {
        let t0 = Instant::now();
        let mut base = BaseRtt::new(t0, BASE);
        let longer = BASE * 3;
        assert_eq!(base.update(t0 + BASE_RTT_EPOCH, longer), BASE);
        assert_eq!(base.update(t0 + BASE_RTT_EPOCH * 2, longer), longer);
        // After a long idle gap both buckets are stale.
        let mut base = BaseRtt::new(t0, BASE);
        assert_eq!(base.update(t0 + BASE_RTT_EPOCH * 6, longer), longer);
    }

    #[test]
    fn an_ecn_cut_counts_as_the_delay_cut() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        let late = BASE + Duration::from_millis(30);
        let t1 = t0 + Duration::from_millis(100);
        ack_rtt(&mut cc, t0, t1, 0, late);
        let t2 = t1 + BASE;
        cc.on_congestion_event(t2, t0, false, true, 1_200, 0);
        assert_eq!(cc.window(), before / 2);
        // Same queue, a packet sent before the ECN cut: no second cut.
        ack_rtt(&mut cc, t1, t2 + Duration::from_millis(1), 0, late);
        assert_eq!(cc.window(), before / 2);
    }

    #[test]
    fn loss_still_leaves_a_delay_controlled_window_alone() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        congestion(&mut cc, false, false);
        assert_eq!(cc.window(), before);
    }

    #[test]
    fn a_deep_queue_is_cut_in_proportion() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        // Base 40 ms, target 20 ms: a 600 ms RTT keeps 60/600 of the window.
        let deep = Duration::from_millis(600);
        ack_rtt(&mut cc, t0, t0 + BASE, 1_200, deep);
        ack_rtt(&mut cc, t0, t0 + BASE * 2, 1_200, deep);
        assert_eq!(cc.window(), before / 10);
    }

    #[test]
    fn a_short_spike_neither_cuts_nor_grows() {
        let t0 = Instant::now();
        let mut cc = grown(t0);
        let before = cc.window();
        let spike = BASE * 3;
        let ms = Duration::from_millis;
        // Each spike clears within one base RTT (40 ms).
        ack_rtt(&mut cc, t0, t0 + ms(10), 50_000, spike);
        ack_rtt(&mut cc, t0, t0 + ms(45), 50_000, spike);
        assert_eq!(cc.window(), before);
        // Back under target: the streak ends, and a new spike starts over.
        ack_rtt(&mut cc, t0, t0 + ms(50), 1_000, BASE);
        assert_eq!(cc.window(), before + 1_000);
        ack_rtt(&mut cc, t0, t0 + ms(55), 1_000, spike);
        ack_rtt(&mut cc, t0, t0 + ms(90), 1_000, spike);
        assert_eq!(cc.window(), before + 1_000);
    }

    #[test]
    fn long_paths_wait_one_base_rtt_before_cutting() {
        let t0 = Instant::now();
        let base = Duration::from_millis(300);
        let mut cc = controller_at(t0);
        ack_rtt(&mut cc, t0, t0, 1_000_000, base);
        let before = cc.window();
        // Target 150 ms; 500 ms is over it.
        let late = Duration::from_millis(500);
        ack_rtt(&mut cc, t0, t0, 1_200, late);
        ack_rtt(&mut cc, t0, t0 + Duration::from_millis(100), 1_200, late);
        assert_eq!(cc.window(), before);
        ack_rtt(&mut cc, t0, t0 + base, 1_200, late);
        assert_eq!(cc.window(), before * 7 / 10);
    }
}
