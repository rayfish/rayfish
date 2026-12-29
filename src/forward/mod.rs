//! A packet from a peer reaches the TUN only after the address checks, and then
//! the firewall or the exit-node policy, accept it.
//!
//! Mesh packet forwarding between TUN device and peer QUIC connections.
//!
//! Three concurrent tasks handle the data plane:
//! - [`MeshForwarder::run`]: reads outgoing packets from TUN, routes to correct peer via [`PeerTable`]
//! - [`spawn_peer_reader`]: one per peer, reads incoming datagrams and forwards to TUN writer
//! - [`spawn_tun_writer`]: single task, writes incoming packets to the TUN device

mod close_reason;
pub(crate) mod datagram_tag;
pub(crate) mod fq_codel;
mod fragment;
mod fragment_verdicts;
mod inbound;
mod lazy_dial;
mod mesh_forwarder;
mod peer_reader;
pub(crate) mod send_limit;
mod send_path;
mod ssh_nat;
#[cfg(test)]
pub(crate) mod testing;
mod tun_writer;

pub use close_reason::{
    ABUSE_CODE, CloseReason, DisconnectEvent, IDLE_CODE, KICK_CODE, LEAVE_CODE,
    REPLACED_CONNECTION_CODE,
};
pub(crate) use datagram_tag::{TAG_LEN, tag_datagram};
pub use mesh_forwarder::ForwardCtx;
pub(crate) use mesh_forwarder::MeshForwarder;
pub use peer_reader::spawn_peer_reader;
pub(crate) use ssh_nat::{SSH_LISTEN_PORT, SSH_PORT, csum_replace2};
pub use ssh_nat::{init_ssh_nat, set_ssh_nat_active, set_ssh_nat_port, ssh_port};
pub use tun_writer::spawn_tun_writer;
