//! Each connection has bounded send and receive buffers.

use std::sync::Arc;

use iroh::endpoint::QuicTransportConfig;

use super::congestion::LossTolerantConfig;
#[cfg(test)]
use crate::config::AppConfig;
use crate::config::QuicEngine;

/// The FQ-CoDel scheduler fills only part of this; see `forward::fq_codel`.
const FQ_CODEL_SEND_BUFFER_SIZE: usize = if cfg!(target_os = "linux") {
    256 * 1024
} else {
    16 * 1024
};

const STANDALONE_SEND_BUFFER_SIZE: usize = 1024 * 1024;

const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;

const CONNECTION_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;

/// Keep FQ-CoDel's backlog in its scheduler and allow standalone traffic bursts.
pub(crate) fn datagram_send_buffer_size(engine: QuicEngine) -> usize {
    match engine {
        QuicEngine::FqCodel => FQ_CODEL_SEND_BUFFER_SIZE,
        QuicEngine::Standalone => STANDALONE_SEND_BUFFER_SIZE,
    }
}

/// Builds the [`QuicTransportConfig`] for rayfish's data-plane shape (one QUIC
/// connection carrying DATAGRAM frames per peer, plus reliable control streams).
///
/// Starts from iroh's builder defaults (which carry the multipath / NAT-traversal
/// / heartbeat settings required for holepunching) and only overrides the
/// datagram-relevant knobs. See `bind_endpoint` for the rationale.
#[cfg(test)]
pub(crate) fn quic_transport_config(engine: QuicEngine) -> QuicTransportConfig {
    quic_transport_config_with_window(
        engine,
        crate::config::QuicWindowMiB::default().bytes(),
        AppConfig::default().mesh_quic_offload_enabled(),
    )
}

pub(super) fn quic_transport_config_with_window(
    engine: QuicEngine,
    max_window: u64,
    mesh_offload: bool,
) -> QuicTransportConfig {
    tracing::info!(
        engine = engine.as_ref(),
        mesh_quic_segmentation_offload = mesh_offload,
        max_window,
        "mesh QUIC transport config"
    );
    QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(LossTolerantConfig::new(max_window)))
        // Reliable transfers need enough credit to fill high-bandwidth,
        // high-latency paths without opening extra streams to gain credit.
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        // Linux before 6.11 refuses GSO sends when the NIC lacks TX checksum
        // offload. noq-udp then drops the socket to one datagram per send, and
        // iroh reads that limit on every transmit, so open
        // connections fall back too (n0-computer/iroh#4555).
        .enable_segmentation_offload(mesh_offload)
        // When this bounded queue fills, noQ discards older datagrams rather
        // than making the forwarding path wait behind stale traffic.
        .datagram_send_buffer_size(datagram_send_buffer_size(engine))
        .build()
}
