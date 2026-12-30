//! Mesh, CGNAT and Tailscale addresses on local interfaces are hidden from
//! iroh, so peers never get them as a way to reach this node.
//!
//! iroh endpoint setup and peer connection management.
//!
//! One iroh [`Endpoint`] handles all networks. Mesh ALPNs select the wire
//! version; network selection happens inside each connection.

mod congestion;
mod control_plane_dns;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod dns;
mod encrypted_first;
mod endpoint;
mod path_events;
mod protocol;
mod quic_config;
mod underlay;

pub(crate) use control_plane_dns::PUBLIC_FALLBACK_DNS;
#[cfg(target_os = "macos")]
pub(crate) use endpoint::every_relay;
pub use endpoint::{RAYFISH_LISTEN_PORT, connect_to_peer_with_alpn, create_endpoint_with_alpns};
pub(crate) use endpoint::{
    create_endpoint_with_discovery, fallback_relays, is_alpn_mismatch, is_wrong_peer,
    preferred_relays,
};
pub(crate) use path_events::spawn_path_logger;
pub use protocol::{
    CONNECT_ALPN, FEATURE_EXIT_IPV4, FEATURE_IDLE_CLOSE, FILES_ALPN, INVITE_ALPN,
    MESH_BACKWARDS_COMPAT, MESH_PROTOCOL_VERSION, MESH_RECORD_VERSION, MESH_V5_ALPN, MESH_V6_ALPN,
    mesh_alpn, mesh_alpns,
};
pub(crate) use quic_config::datagram_send_buffer_size;
#[cfg(test)]
pub(crate) use quic_config::quic_transport_config;
