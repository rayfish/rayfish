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
//! Unlike CoDel the packet dropped is the arriving one, not the oldest; the
//! inner TCP sees the same loss signal, one RTT later at most.
//!
//! The delay is the head's sojourn time, as in CoDel. The buffer never reports
//! arrival times, but it is FIFO: the bytes that have left it are all bytes
//! admitted minus those it holds now, so the head is the byte at that offset,
//! and a mark every [`MARK_EVERY`] records when each offset arrived.
//!
//! Three additions keep it from dropping what TCP needs and from letting a
//! flood through:
//!
//! - While the QUIC window opens into sizes it has not had before, by half or
//!   more per interval, CoDel does not drop: the queue waits for slow start,
//!   not for the network, and a drop would end the inner flows' slow start
//!   early. Without this a fresh 145 ms connection lost about a quarter of its
//!   throughput. Regrowth after a cut does not count, or a flood would keep
//!   the buffer full behind the controller's sawtooth.
//! - Packets up to [`SMALL_PACKET`] bytes skip the drop law. A flood takes
//!   CoDel's drops in proportion to its packets: without this, pings sharing a
//!   link with a 150 Mbit/s UDP flood into 100 Mbit/s lost 22-30%.
//! - While more arrives than drains for [`OVERLOAD_INTERVALS`] in a row,
//!   without a pause in arrivals, a packet that would wait longer than
//!   [`MAX_SOJOURN`] is dropped. CoDel's
//!   drop rate ramps up too slowly for a flood, which kept the buffer full.
//!   This wait is the arriving packet's, from the queue and the drain rate; a
//!   cap on the head's wait reacts a whole sojourn late and emptied the
//!   buffer before it let anything in again.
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

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use iroh::endpoint::PathId;

/// Queueing delay the buffer may hold for longer than an interval.
const TARGET: Duration = Duration::from_millis(5);
/// Longest wait admitted while more arrives than drains. CoDel's drop rate
/// ramps up slowly, which suits TCP but lets an unresponsive flood keep the
/// whole buffer full; this bounds that wait.
const MAX_SOJOURN: Duration = Duration::from_millis(25);
/// Packets this small are never picked by CoDel's drop law, only by the cap
/// (doubled) and a full buffer. Pings, TCP ACKs, DNS and keystrokes are this
/// size and add almost nothing to the queue; a flow-blind drop would cost them
/// the same share of loss as the flood they share the link with.
const SMALL_PACKET: usize = 256;
/// Shortest interval: CoDel's default, for paths with a short RTT.
const MIN_INTERVAL: Duration = Duration::from_millis(100);
/// Longest interval. The smoothed RTT includes the bottleneck queue, so it
/// grows under load; this keeps that from making drops arbitrarily rare.
const MAX_INTERVAL: Duration = Duration::from_secs(1);
/// How often the path's RTT and congestion window are read.
const PATH_EVERY: Duration = Duration::from_millis(10);
/// Arrival times are kept at this resolution; it bounds the error of a
/// sojourn time.
const MARK_EVERY: Duration = Duration::from_millis(1);
/// Arrival marks kept, at least two seconds of queue at [`MARK_EVERY`]. Once
/// full, later bytes share the last mark and read as older than they are.
const MAX_MARKS: usize = 2_048;
/// A queue this small counts as empty: one packet, as CoDel's `maxpacket`.
const MIN_BACKLOG: usize = 1_500;
/// QUIC window growth over one interval, in percent, above which the queue
/// is waiting for the window to open rather than for a full network. Slow
/// start at least doubles it per interval (the interval is at least an RTT).
const GROWING_PERCENT: u64 = 150;

/// What the selected path reports, read once per [`PATH_EVERY`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PathSample {
    pub(crate) id: PathId,
    pub(crate) rtt: Duration,
    /// QUIC congestion window, bytes.
    pub(crate) cwnd: u64,
}

/// Per-connection CoDel state, shared by every route on the connection. noq
/// takes its connection lock for every datagram, so one more short lock per
/// packet costs little and keeps the drop law's state consistent.
#[derive(Debug)]
pub(crate) struct SendLimit {
    epoch: Instant,
    capacity: usize,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    /// Bytes admitted since the start. Bytes that have left the buffer, sent
    /// or dropped by noq, are this minus what it holds now.
    admitted: u64,
    /// When the byte at `admitted` arrived, at most every [`MARK_EVERY`]. The
    /// oldest that the departed bytes have reached is when the head arrived.
    marks: VecDeque<Mark>,
    /// Departures since the queue last held a backlog, for the drain rate.
    busy: Option<Busy>,
    /// When the path was last read; `None` before the first read.
    path_read_us: Option<u64>,
    interval_us: u64,
    window: Window,
    /// When the delay, above target since a while, may first cause a drop.
    first_above_us: Option<u64>,
    /// Bytes offered to the buffer, admitted or not.
    offered: u64,
    load: Load,
    dropping: bool,
    drop_next_us: u64,
    count: u32,
}

/// Whether more arrives than drains, judged once an interval. A flood offers
/// more than the link carries for as long as it lasts; TCP is clocked by its
/// ACKs, so its bursts average out to what drains. A burst can fill most of
/// one interval's drain, but it lasts less than an RTT, so it reaches into at
/// most two intervals, never [`OVERLOAD_INTERVALS`] in a row. The queue alone
/// cannot tell the two apart: a flood's queue runs empty for a moment
/// whenever the QUIC window regrows, and a long-RTT TCP burst stands above
/// target for most of an RTT.
#[derive(Debug, Clone, Copy, Default)]
struct Load {
    since_us: u64,
    offered: u64,
    departed: u64,
    /// When a packet was last offered, and the longest gap between two in
    /// this interval. A flood never pauses; TCP does, between bursts and after
    /// a loss, and the cap's own drops must not keep it overloaded.
    last_offer_us: u64,
    max_gap_us: u64,
    /// Intervals in a row that offered more than [`OVERLOAD_PERCENT`].
    streak: u8,
}

/// Offered over departed bytes in an interval, in percent, above which it
/// counts as overloaded: the excess was dropped or added to the queue.
const OVERLOAD_PERCENT: u64 = 110;
/// A gap between offered packets longer than this share of an interval, in
/// percent, means the sender paused: the interval is not overloaded.
const MAX_GAP_PERCENT: u64 = 25;
/// Overloaded intervals in a row before the cap holds.
const OVERLOAD_INTERVALS: u8 = 3;

#[derive(Debug, Clone, Copy)]
struct Mark {
    at_us: u64,
    admitted: u64,
}

/// Bytes departed at two points one to two intervals apart while the queue
/// never ran empty. The link was busy all along, so their difference over the
/// time between is the rate it drains at.
#[derive(Debug, Clone, Copy)]
struct Busy {
    prev: Mark,
    cur: Mark,
}

/// The queue's delay, microseconds.
#[derive(Debug, Clone, Copy, Default)]
struct Delay {
    /// How long the head has waited.
    head: u64,
    /// How long a packet arriving now would wait; `None` until the drain rate
    /// is known.
    tail: Option<u64>,
}

/// Whether the QUIC window is opening into sizes it has not had before. While
/// it grows, the queue waits for the window (slow start), not for the network,
/// so CoDel does not drop. Regrowth after a cut does not count: the controller
/// doubles the window per RTT back toward its delay target after every cut,
/// and a flood would keep the buffer full behind that sawtooth.
#[derive(Debug, Default)]
struct Window {
    /// The path these are for; `None` before the first sample.
    path: Option<PathId>,
    last: u64,
    /// The window at `since_us`, compared once an interval has passed.
    since: u64,
    since_us: u64,
    /// The largest window at the end of an interval.
    peak: u64,
    growing: bool,
}

impl Window {
    /// Folds in a sample; true when it is from a new path.
    fn update(&mut self, path: PathSample, now_us: u64, interval_us: u64) -> bool {
        let cwnd = path.cwnd;
        if self.path != Some(path.id) {
            // A new connection, or a new path such as the move from a relay to
            // a direct one, is in slow start: count it as growing until a
            // whole interval shows otherwise.
            *self = Self {
                path: Some(path.id),
                last: cwnd,
                since: cwnd.max(1),
                since_us: now_us,
                peak: cwnd,
                growing: true,
            };
            return true;
        }
        if cwnd < self.last {
            // A cut ends any growth at once; the next interval starts here,
            // and growing back to where it was cut from is not new.
            self.growing = false;
            self.peak = self.peak.max(self.last);
            self.since = cwnd.max(1);
            self.since_us = now_us;
        } else if now_us.saturating_sub(self.since_us) >= interval_us {
            self.growing = cwnd > self.peak
                && u128::from(cwnd) * 100 >= u128::from(self.since) * u128::from(GROWING_PERCENT);
            self.peak = self.peak.max(cwnd);
            self.since = cwnd.max(1);
            self.since_us = now_us;
        }
        self.last = cwnd;
        false
    }
}

impl SendLimit {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            epoch: Instant::now(),
            capacity,
            state: Mutex::new(State {
                admitted: 0,
                marks: VecDeque::new(),
                busy: None,
                path_read_us: None,
                interval_us: micros(MIN_INTERVAL),
                window: Window::default(),
                first_above_us: None,
                offered: 0,
                load: Load::default(),
                dropping: false,
                drop_next_us: 0,
                count: 0,
            }),
        }
    }

    /// Whether `bytes` more may join QUIC's datagram buffer, which reports
    /// `space` bytes free, at `now`. Counts them as sent when it says yes.
    /// `path` reads the selected path; it is called at most once per
    /// [`PATH_EVERY`], never per packet.
    pub(crate) fn admit(
        &self,
        space: usize,
        bytes: usize,
        now: Instant,
        path: impl FnOnce() -> Option<PathSample>,
    ) -> bool {
        let queued = self.capacity.saturating_sub(space);
        let full = queued.saturating_add(bytes) > self.capacity;
        let now_us = micros(now.saturating_duration_since(self.epoch));
        let queued = u64::try_from(queued).unwrap_or(u64::MAX);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.read_path(now_us, path);
        state.update_load(queued, now_us);
        state.offered = state
            .offered
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        if full {
            return false;
        }
        let delay = state.delay(queued, now_us);
        let admitted = state.codel(delay, bytes, now_us);
        if admitted {
            state.mark(now_us);
            let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
            state.admitted = state.admitted.saturating_add(bytes);
        }
        admitted
    }
}

impl State {
    fn read_path(&mut self, now_us: u64, path: impl FnOnce() -> Option<PathSample>) {
        if self
            .path_read_us
            .is_some_and(|at| now_us.saturating_sub(at) < micros(PATH_EVERY))
        {
            return;
        }
        self.path_read_us = Some(now_us);
        if let Some(path) = path() {
            self.interval_us = micros(path.rtt.clamp(MIN_INTERVAL, MAX_INTERVAL));
            if self.window.update(path, now_us, self.interval_us) {
                // Drain rate, load and drop state belonged to the old path.
                self.busy = None;
                self.load = Load {
                    since_us: now_us,
                    offered: self.offered,
                    departed: self.load.departed,
                    last_offer_us: now_us,
                    ..Load::default()
                };
                self.first_above_us = None;
                self.dropping = false;
                self.count = 0;
            }
        }
    }

    /// The delay of the buffer, given that `queued` bytes are in it.
    fn delay(&mut self, queued: u64, now_us: u64) -> Delay {
        // Below one packet the queue counts as empty. This also forgets what
        // the marks would make of a few control datagrams queued past us.
        if queued < MIN_BACKLOG as u64 {
            self.marks.clear();
            self.busy = None;
            return Delay::default();
        }
        let departed = self.admitted.saturating_sub(queued);
        while self.marks.get(1).is_some_and(|m| m.admitted <= departed) {
            self.marks.pop_front();
        }
        let head = self
            .marks
            .front()
            .map_or(0, |m| now_us.saturating_sub(m.at_us));
        let now = Mark {
            at_us: now_us,
            admitted: departed,
        };
        let busy = self.busy.get_or_insert(Busy {
            prev: now,
            cur: now,
        });
        if now_us.saturating_sub(busy.cur.at_us) >= self.interval_us {
            busy.prev = busy.cur;
            busy.cur = now;
        }
        // The wait at the slower of the two rates: after a window cut the
        // older checkpoint still averages in the faster drain before it.
        let busy = *busy;
        let tail = [busy.prev, busy.cur]
            .into_iter()
            .filter_map(|from| {
                let elapsed = now_us.saturating_sub(from.at_us);
                let drained = departed.saturating_sub(from.admitted);
                (elapsed >= micros(PATH_EVERY) && drained > 0).then(|| {
                    let wait = u128::from(queued) * u128::from(elapsed) / u128::from(drained);
                    u64::try_from(wait).unwrap_or(u64::MAX)
                })
            })
            .max();
        Delay { head, tail }
    }

    fn mark(&mut self, now_us: u64) {
        let due = self
            .marks
            .back()
            .is_none_or(|m| now_us.saturating_sub(m.at_us) >= micros(MARK_EVERY));
        if due && self.marks.len() < MAX_MARKS {
            self.marks.push_back(Mark {
                at_us: now_us,
                admitted: self.admitted,
            });
        }
    }

    /// Closes the load interval if it is over, before the packet arriving at
    /// `now_us` is counted.
    fn update_load(&mut self, queued: u64, now_us: u64) {
        let gap = now_us.saturating_sub(self.load.last_offer_us);
        self.load.last_offer_us = now_us;
        self.load.max_gap_us = self.load.max_gap_us.max(gap);
        let elapsed = now_us.saturating_sub(self.load.since_us);
        if elapsed < self.interval_us {
            return;
        }
        let departed = self.admitted.saturating_sub(queued);
        let offered = self.offered.saturating_sub(self.load.offered);
        let drained = departed.saturating_sub(self.load.departed);
        let overloaded = elapsed < self.interval_us.saturating_mul(2)
            && u128::from(self.load.max_gap_us) * 100
                < u128::from(self.interval_us) * u128::from(MAX_GAP_PERCENT)
            && u128::from(offered) * 100 > u128::from(drained) * u128::from(OVERLOAD_PERCENT);
        self.load = Load {
            since_us: now_us,
            offered: self.offered,
            departed,
            last_offer_us: now_us,
            max_gap_us: 0,
            streak: if overloaded {
                self.load.streak.saturating_add(1)
            } else {
                0
            },
        };
    }

    /// Whether a packet arriving at `delay` would wait past the cap, which
    /// holds while the last [`OVERLOAD_INTERVALS`] were overloaded.
    fn capped(&self, delay: Delay, small: bool) -> bool {
        if self.load.streak < OVERLOAD_INTERVALS || self.window.growing {
            return false;
        }
        let cap = if small {
            MAX_SOJOURN.saturating_mul(2)
        } else {
            MAX_SOJOURN
        };
        delay.tail.is_some_and(|wait| wait > micros(cap))
    }

    /// CoDel's enqueue decision for a `bytes` packet arriving at `delay`.
    fn codel(&mut self, delay: Delay, bytes: usize, now_us: u64) -> bool {
        let small = bytes <= SMALL_PACKET;
        if self.capped(delay, small) {
            return false;
        }
        if delay.head <= micros(TARGET) {
            self.first_above_us = None;
            self.dropping = false;
            return true;
        }
        let first_above = *self
            .first_above_us
            .get_or_insert(now_us.saturating_add(self.interval_us));
        // Above target, but the QUIC window is still opening: the queue
        // drains as it grows, and a drop would only end the inner flows' slow
        // start early.
        if now_us < first_above || self.window.growing {
            return true;
        }
        if small {
            return true;
        }
        if !self.dropping {
            self.dropping = true;
            self.count = 1;
            self.drop_next_us = now_us.saturating_add(self.interval_us);
            return false;
        }
        if now_us < self.drop_next_us {
            return true;
        }
        self.count = self.count.saturating_add(1);
        // From now rather than from the last drop: at enqueue there is no
        // loop to catch up, and a late arrival should not start a run of drops.
        let gap = self.interval_us as f64 / f64::from(self.count).sqrt();
        self.drop_next_us = now_us.saturating_add(gap as u64);
        false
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
        path: PathId,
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
                path: PathId::ZERO,
                drops: Vec::new(),
            }
        }

        fn wait(&mut self, us: f64) {
            self.now += Duration::from_secs_f64(us / 1e6);
            self.queued = (self.queued - self.drain * us).max(0.0);
        }

        fn offer(&mut self, size: usize) -> bool {
            let space = CAPACITY.saturating_sub(self.queued.round() as usize);
            let path = self.rtt.map(|rtt| PathSample {
                id: self.path,
                rtt,
                cwnd: self.cwnd,
            });
            let ok = self.limit.admit(space, size, self.now, || path);
            if ok {
                self.queued += size as f64;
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
                if self.offer(PACKET) {
                    admitted += PACKET;
                }
            }
            admitted
        }

        /// Adds `bytes` to the queue at once, as if offered and admitted.
        fn inject(&mut self, bytes: f64) {
            let now_us = micros(self.now - self.limit.epoch);
            let mut state = self.limit.state.lock().unwrap();
            state.mark(now_us);
            state.offered += bytes as u64;
            state.admitted += bytes as u64;
            self.queued += bytes;
        }

        /// The head's wait, from the fluid model.
        fn delay(&self) -> Duration {
            Duration::from_secs_f64(self.queued / self.drain / 1e6)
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
        link.inject(300_000.0);
        // Arrivals match the drain rate, so the queue stands.
        link.send(15_000_000, 100.0);
        let drops = &link.drops;
        assert!(drops.len() > 5, "{drops:?}");
        // The head passes target 5 ms in, then a whole interval must pass.
        assert!(drops[0] >= MIN_INTERVAL + TARGET, "{drops:?}");
        assert!(drops[0] < MIN_INTERVAL + TARGET * 2, "{drops:?}");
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
        link.inject(300_000.0);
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
        link.inject(300_000.0);
        link.send(3_000_000, 100.0);
        assert!(!link.drops.is_empty());
        // 5 ms at 100 Mbit/s is 62.5 KB. Longer than an interval, so the
        // queue no longer counts as standing either.
        link.wait((link.queued - 20_000.0) / link.drain);
        let before = link.drops.len();
        link.send(2_000_000, 100.0);
        assert_eq!(link.drops.len(), before);
        // Above target again: another whole interval before a drop.
        link.inject(300_000.0);
        let from = link.elapsed();
        link.send(3_000_000, 100.0);
        let next = link.drops[before];
        assert!(next - from >= MIN_INTERVAL, "{:?}", next - from);
    }

    #[test]
    fn idle_resets() {
        let mut link = Link::new(100.0);
        link.inject(300_000.0);
        link.send(15_000_000, 100.0);
        assert!(link.drops.len() > 5);
        link.wait(1e6);
        assert_eq!(link.queued, 0.0);
        assert!(link.offer(PACKET));
        let before = link.drops.len();
        let from = link.elapsed();
        link.inject(300_000.0);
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
        // 150 Mbit/s offered into a 100 Mbit/s drain for two seconds; the
        // full buffer would be 84 ms.
        link.send(37_500_000, 150.0);
        let mut worst = Duration::ZERO;
        for _ in 0..1_000 {
            link.send(PACKET * 10, 150.0);
            worst = worst.max(link.delay());
        }
        assert!(worst <= MAX_SOJOURN + MARK_EVERY * 2, "{worst:?}");
    }

    #[test]
    fn regrowth_after_a_cut_does_not_hold_drops_back() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        // A flood behind the delay controller's sawtooth: a 30% cut every
        // 150 ms, then the window doubles back over 50 ms.
        let mut worst = Duration::ZERO;
        for step in 0..400 {
            link.cwnd = match step % 15 {
                0 => 358 * 1024,
                1..=4 => 358 * 1024 * (4 + step % 15) / 4,
                _ => 716 * 1024,
            };
            // 10 ms of the flood.
            link.send(187_500, 150.0);
            if step > 100 {
                worst = worst.max(link.delay());
            }
        }
        assert!(worst <= MAX_SOJOURN + MARK_EVERY * 2, "{worst:?}");
    }

    #[test]
    fn a_short_dip_keeps_the_cap() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        // 400 ms of the flood: the cap is on.
        link.send(7_500_000, 150.0);
        let mut worst = Duration::ZERO;
        for _ in 0..6 {
            // The QUIC window regrows: 8 ms at 400 Mbit/s takes the queue
            // below target without emptying it.
            link.drain = 400.0 / 8.0;
            link.send(150_000, 150.0);
            assert!(link.queued > MIN_BACKLOG as f64, "{}", link.queued);
            link.drain = 100.0 / 8.0;
            for _ in 0..29 {
                link.send(187_500, 150.0);
                worst = worst.max(link.delay());
            }
        }
        // The drain rate averages in the fast dip for an interval or two, so
        // the cap overshoots a little; without the standing state the buffer
        // refilled to 84 ms after every dip.
        assert!(worst <= MAX_SOJOURN * 3 / 2, "{worst:?}");
    }

    #[test]
    fn the_cap_lets_go_of_bursty_tcp_after_a_flood() {
        let mut link = Link::new(120.0);
        link.rtt = Some(Duration::from_millis(145));
        // A flood arms the cap.
        link.send(15_000_000, 180.0);
        assert!(!link.drops.is_empty());
        // Then Cubic: 2 MB bursts in 80 ms, idle for the rest of the RTT. The
        // first may be cut; within a few RTTs none are.
        for _ in 0..3 {
            link.send(2_000_000, 200.0);
            link.wait(65_000.0);
        }
        let before = link.drops.len();
        for _ in 0..10 {
            link.send(2_000_000, 200.0);
            link.wait(65_000.0);
        }
        assert_eq!(link.drops.len(), before, "{:?}", &link.drops[before..]);
    }

    #[test]
    fn idle_ends_an_overload() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        link.send(15_000_000, 150.0);
        link.wait(10e6);
        // Sparse packets after the idle never count as a flood.
        let before = link.drops.len();
        for size in [60, 200, 1_200, 1_200] {
            link.wait(150_000.0);
            link.offer(size);
        }
        assert_eq!(link.limit.state.lock().unwrap().load.streak, 0);
        assert_eq!(link.drops.len(), before);
    }

    #[test]
    fn small_packets_get_through_a_flood() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        let mut pings = 0;
        let mut lost = 0;
        // 150 Mbit/s of 1200-byte packets with a 100-byte ping every 10 ms.
        // The buffer fills before the cap starts; count from half a second.
        for i in 0..300 {
            link.send(187_500, 150.0);
            if !link.offer(100) && i >= 50 {
                lost += 1;
            }
            pings += usize::from(i >= 50);
        }
        assert!(link.drops.len() > 1_000, "{}", link.drops.len());
        assert_eq!(lost, 0, "{lost} of {pings}");
    }

    #[test]
    fn a_small_packet_flood_waits_at_most_twice_the_cap() {
        let mut link = Link::new(10.0);
        link.rtt = Some(MIN_INTERVAL);
        let mut worst = Duration::ZERO;
        // 15 Mbit/s of 100-byte packets into 10 Mbit/s for three seconds.
        for i in 0..56_250 {
            link.wait(100.0 * 8.0 / 15.0);
            link.offer(100);
            if i > 37_500 {
                worst = worst.max(link.delay());
            }
        }
        assert!(worst <= MAX_SOJOURN * 2 + MARK_EVERY * 2, "{worst:?}");
    }

    #[test]
    fn a_slow_link_takes_a_burst_whole() {
        // 10 Mbit/s with a queue standing above target.
        let mut link = Link::new(10.0);
        link.rtt = Some(MIN_INTERVAL);
        link.cwnd = 64 * 1024;
        link.inject(20_000.0);
        link.send(2_000_000, 10.0);
        assert!(link.queued > MIN_BACKLOG as f64, "{}", link.queued);
        // A 64 KB offload batch arrives at once: its head has not waited, so
        // none of it is tail-dropped, though the batch takes 52 ms to drain.
        let before = link.drops.len();
        let mut admitted = 0;
        for _ in 0..64_000 / PACKET {
            if link.offer(PACKET) {
                admitted += 1;
            }
        }
        assert!(link.drops.len() - before <= 1, "{admitted}");
    }

    #[test]
    fn a_connection_that_starts_late_still_counts_as_growing() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        link.cwnd = 64 * 1024;
        // The first packet comes long after the limit was made.
        link.wait(5e6);
        link.inject(300_000.0);
        for _ in 0..3 {
            link.send(1_250_000, 100.0);
            link.cwnd *= 2;
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
    }

    #[test]
    fn a_new_path_counts_as_growing() {
        let mut link = Link::new(100.0);
        link.rtt = Some(MIN_INTERVAL);
        // A relay path that has opened its window and settled.
        link.cwnd = 1024 * 1024;
        link.send(1_250_000, 100.0);
        link.send(1_250_000, 100.0);
        // The direct path starts over from a small window, behind a queue.
        link.path = PathId::from(1u32);
        link.cwnd = 14 * 1024;
        link.inject(300_000.0);
        for _ in 0..3 {
            link.send(1_250_000, 100.0);
            link.cwnd *= 2;
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
    }

    #[test]
    fn a_window_cut_ends_growth_at_once() {
        let mut link = Link::new(100.0);
        link.rtt = Some(Duration::from_millis(500));
        link.cwnd = 64 * 1024;
        link.inject(300_000.0);
        for _ in 0..4 {
            link.send(6_250_000, 100.0);
            link.cwnd *= 2;
        }
        assert!(link.drops.is_empty(), "{:?}", link.drops);
        // A cut 10 ms into the next interval: drops resume within it, not
        // after the 500 ms it has left.
        link.send(125_000, 100.0);
        link.cwnd /= 2;
        let from = link.elapsed();
        link.send(1_250_000, 100.0);
        let first = link.drops.first().copied();
        assert!(
            first.is_some_and(|d| d - from < Duration::from_millis(50)),
            "{first:?}"
        );
    }

    #[test]
    fn a_full_buffer_still_drops_at_the_tail() {
        let limit = SendLimit::new(CAPACITY);
        assert!(!limit.admit(PACKET - 1, PACKET, limit.epoch, || None));
        assert!(limit.admit(PACKET, PACKET, limit.epoch, || None));
    }
}
