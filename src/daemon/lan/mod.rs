//! A LAN sighting grants a peer nothing: it only says the peer exists and where
//! to reach it.

mod mdns;
mod peers;

pub(super) use mdns::MdnsDiscovery;
pub(crate) use peers::LanPeers;
