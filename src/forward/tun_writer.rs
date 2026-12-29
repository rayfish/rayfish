//! One task owns writes to the TUN device, and a write error never stops it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::stats::{DropReason, ForwardMetrics};

/// Minimum gap between two TUN write failure or oversize-drop warnings.
const WRITE_ERROR_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Lets one log line through per `interval` and counts the rest, so a failure
/// that repeats at packet rate still shows up, once, with how often it happened.
struct LogBudget {
    interval: Duration,
    last: Option<Instant>,
    suppressed: u64,
}

impl LogBudget {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
            suppressed: 0,
        }
    }

    /// `Some(n)` when a line may be logged now, `n` being how many were
    /// swallowed since the last one.
    fn allow(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < self.interval)
        {
            self.suppressed += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Spawns a task that consumes packets from `tun_rx` and writes them to the TUN
/// device. Single instance per session, serializes writes without a Mutex.
/// `active` is the data-plane gate: while it is false (standby, after `ray
/// down`) inbound datagrams are dropped instead of written, so a node that
/// stays connected to peers still carries no traffic.
pub fn spawn_tun_writer<W: crate::tun::TunWrite>(
    mut tun: W,
    mut tun_rx: mpsc::Receiver<Bytes>,
    active: Arc<AtomicBool>,
    stats: Arc<ForwardMetrics>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let batch_size = tun.write_batch_size().max(1);
        stats.tun_write_batch_limit.set(batch_size as i64);
        stats
            .tun_tcp_offload_enabled
            .set(i64::from(tun.tcp_gso_enabled()));
        stats
            .tun_udp_offload_enabled
            .set(i64::from(tun.udp_gso_enabled()));
        let mut batch = Vec::with_capacity(batch_size);
        let mut write_error_log = LogBudget::new(WRITE_ERROR_LOG_INTERVAL);
        let mut oversize_log = LogBudget::new(WRITE_ERROR_LOG_INTERVAL);
        while let Some(packet) = tun_rx.recv().await {
            batch.clear();
            for packet in std::iter::once(packet)
                .chain(std::iter::from_fn(|| tun_rx.try_recv().ok()))
                .take(batch_size)
            {
                if !active.load(Ordering::Relaxed) {
                    // Data plane is down (standby). Drain and drop so the channel
                    // never backs up while we keep the control plane connected.
                    continue;
                }
                // A peer reader may have queued this just before a TUN reattach
                // lowered the MTU. Never pass an oversized packet to the device.
                // Nothing answers it with a Packet Too Big, so count and warn.
                if packet.len() > usize::from(tun.mtu()) {
                    stats.record_drop(DropReason::PacketTooBig);
                    if let Some(suppressed) = oversize_log.allow(Instant::now()) {
                        tracing::warn!(
                            len = packet.len(),
                            mtu = tun.mtu(),
                            suppressed,
                            "dropped packet larger than the TUN MTU"
                        );
                    }
                    continue;
                }
                batch.push(packet);
            }
            if !batch.is_empty()
                && let Err(e) = tun.write_packets(&batch).await
            {
                stats.tun_write_errors.inc();
                // A device that has gone away fails every batch; one line per
                // batch would flood the journal at packet rate.
                if let Some(suppressed) = write_error_log.allow(Instant::now()) {
                    tracing::warn!(error = %e, packets = batch.len(), suppressed, "TUN batch write failed");
                }
            } else if !batch.is_empty() {
                stats.tun_write_batches.inc();
                stats.tun_write_packets.inc_by(batch.len() as u64);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AsyncMutex;
    use crate::forward::testing::FakeTunWriter;
    use crate::stats::{DropReason, ForwardMetrics};
    use std::time::{Duration, Instant};

    #[test]
    fn write_failures_log_once_per_interval_with_a_count() {
        let start = Instant::now();
        let mut budget = LogBudget::new(Duration::from_secs(10));
        assert_eq!(budget.allow(start), Some(0));
        for i in 1..=5 {
            assert_eq!(budget.allow(start + Duration::from_secs(i)), None);
        }
        assert_eq!(budget.allow(start + Duration::from_secs(10)), Some(5));
        assert_eq!(budget.allow(start + Duration::from_secs(11)), None);
    }

    #[tokio::test]
    async fn tun_writer_writes_when_active() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(true));
        let handle = spawn_tun_writer(writer, rx, active, Arc::new(ForwardMetrics::default()));
        tx.send(Bytes::from_static(b"kept")).await.unwrap();
        drop(tx); // close channel so the writer task exits
        handle.await.unwrap();
        let got = sink.lock().await;
        assert_eq!(got.as_slice(), &[b"kept".to_vec()]);
    }

    #[tokio::test]
    async fn tun_writer_counts_packets_larger_than_the_mtu() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(true));
        let stats = Arc::new(ForwardMetrics::default());
        let handle = spawn_tun_writer(writer, rx, active, Arc::clone(&stats));
        let oversize = vec![0u8; usize::from(crate::tun::TUN_MTU) + 1];
        tx.send(Bytes::from(oversize)).await.unwrap();
        tx.send(Bytes::from_static(b"kept")).await.unwrap();
        drop(tx);
        handle.await.unwrap();
        assert_eq!(sink.lock().await.as_slice(), &[b"kept".to_vec()]);
        assert_eq!(stats.drop_count(DropReason::PacketTooBig), 1);
    }

    #[tokio::test]
    async fn tun_writer_drops_when_inactive() {
        use std::sync::atomic::AtomicBool;
        let writer = FakeTunWriter::default();
        let sink = Arc::clone(&writer.written);
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active = std::sync::Arc::new(AtomicBool::new(false));
        let handle = spawn_tun_writer(writer, rx, active, Arc::new(ForwardMetrics::default()));
        tx.send(Bytes::from_static(b"dropped")).await.unwrap();
        drop(tx);
        handle.await.unwrap();
        assert!(sink.lock().await.is_empty());
    }

    struct BatchingTunWriter {
        batches: Arc<AsyncMutex<Vec<Vec<Vec<u8>>>>>,
    }

    impl crate::tun::TunWrite for BatchingTunWriter {
        async fn write_packet(&mut self, _packet: &[u8]) -> anyhow::Result<()> {
            unreachable!("batch-capable writer must receive write_packets")
        }

        fn write_batch_size(&self) -> usize {
            8
        }

        async fn write_packets(&mut self, packets: &[Bytes]) -> anyhow::Result<()> {
            self.batches
                .lock()
                .await
                .push(packets.iter().map(|packet| packet.to_vec()).collect());
            Ok(())
        }
    }

    #[tokio::test]
    async fn tun_writer_drains_ready_packets_into_one_batch() {
        use std::sync::atomic::AtomicBool;
        let batches = Arc::new(AsyncMutex::new(Vec::new()));
        let writer = BatchingTunWriter {
            batches: Arc::clone(&batches),
        };
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        tx.send(Bytes::from_static(b"one")).await.unwrap();
        tx.send(Bytes::from_static(b"two")).await.unwrap();
        tx.send(Bytes::from_static(b"three")).await.unwrap();
        drop(tx);

        let stats = Arc::new(ForwardMetrics::default());
        spawn_tun_writer(
            writer,
            rx,
            Arc::new(AtomicBool::new(true)),
            Arc::clone(&stats),
        )
        .await
        .unwrap();

        assert_eq!(
            batches.lock().await.as_slice(),
            &[vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]]
        );
        assert_eq!(stats.tun_write_batches.get(), 1);
        assert_eq!(stats.tun_write_packets.get(), 3);
        assert_eq!(stats.tun_write_batch_limit.get(), 8);
    }
}
