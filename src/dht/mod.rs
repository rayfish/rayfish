//! A record is accepted only when the key of the network it describes has
//! signed it.
//!
//! DHT-based network record publishing and resolution.
//!
//! Each network has a single pkarr record containing the group blob hash and
//! seed peer list. Only the coordinator (holder of the per-network secret key)
//! can publish or update the record.

pub(crate) mod destruction;
pub(crate) mod mainline;
mod network_record;
mod pkarr_client;

pub(crate) use network_record::RECORD_TTL;
#[cfg(test)]
pub(crate) use network_record::encode_network_record_at;
pub use network_record::{
    decode_network_record, encode_network_record, mesh_version_from_record, verify_network_record,
};
pub use pkarr_client::{
    PkarrClient, create_pkarr_client, pkarr_relay_url, publish_network, publish_record,
    resolve_network_packet,
};
