//! A network record decodes only when its version is known and it names a group
//! blob hash.

use anyhow::{Context as _, Result, ensure};
use iroh::{EndpointId, SecretKey};
use iroh_dns::pkarr::SignedPacket;

use super::destruction;

pub(super) const RECORD_NAME: &str = "_rayfish";

pub(super) const RECORD_VERSION: &str = "v1";

pub(crate) const RECORD_TTL: u32 = 300;

/// Encodes a network record into a signed pkarr packet.
///
/// The record contains the group blob hash, a list of seed peers, and the
/// publishing coordinator's oldest supported mesh protocol (`m,<v>` =
/// [`transport::MESH_RECORD_VERSION`]). The version lets a joiner detect an
/// incompatible mesh protocol *before* dialing (where the versioned ALPN would
/// otherwise reject it opaquely), so it can surface a precise "run ray update"
/// error. The record is network-key-signed, so the version can't be spoofed.
pub fn encode_network_record(
    key: &SecretKey,
    blob_hash: &blake3::Hash,
    seed_peers: &[EndpointId],
) -> Result<SignedPacket> {
    encode_network_record_at(
        key,
        blob_hash,
        seed_peers,
        crate::transport::MESH_RECORD_VERSION,
    )
}

/// [`encode_network_record`], advertising `mesh_version`. Tests pass another
/// version than ours, as a coordinator on another build publishes it.
pub(crate) fn encode_network_record_at(
    key: &SecretKey,
    blob_hash: &blake3::Hash,
    seed_peers: &[EndpointId],
    mesh_version: u32,
) -> Result<SignedPacket> {
    let mut values = vec![
        RECORD_VERSION.to_string(),
        format!("h,{blob_hash}"),
        format!("m,{mesh_version}"),
        format!("d,{}", destruction::discovery_key(key).public()),
    ];
    for peer in seed_peers {
        values.push(format!("p,{peer}"));
    }
    SignedPacket::from_txt_strings(key, RECORD_NAME, values, RECORD_TTL)
        .map_err(|e| anyhow::anyhow!("failed to build network record: {e}"))
}

/// Extracts the coordinator's advertised compatibility version (`m,<v>`) from a
/// network record, if present. Returns `None` for older records published before
/// the version was added: callers treat that as "unknown, fall through to the
/// ALPN gate" rather than blocking.
pub fn mesh_version_from_record(packet: &SignedPacket) -> Option<u32> {
    packet
        .txt_records(RECORD_NAME)
        .iter()
        .find_map(|r| r.strip_prefix("m,").and_then(|v| v.parse::<u32>().ok()))
}

/// Verify a signed network record received out-of-band (handed to us over the
/// mesh, not resolved from the DHT) really is signed by `network_pubkey`.
/// [`SignedPacket::from_bytes`] checks the ed25519 signature; this additionally
/// pins the signer to the expected network key, so a peer can't hand us a
/// validly-signed record for a *different* network. The returned packet is then
/// safe to [`decode_network_record`] and trust exactly like the DHT copy.
pub fn verify_network_record(bytes: &[u8], network_pubkey: EndpointId) -> Result<SignedPacket> {
    let packet = SignedPacket::from_bytes(bytes)
        .map_err(|e| anyhow::anyhow!("invalid signed record: {e}"))?;
    ensure!(
        packet.public_key() == network_pubkey,
        "signed record is for a different network key"
    );
    Ok(packet)
}

pub fn decode_network_record(packet: &SignedPacket) -> Result<(blake3::Hash, Vec<EndpointId>)> {
    ensure!(
        !destruction::is_destroyed(packet),
        "network has been destroyed"
    );
    let records = packet.txt_records(RECORD_NAME);
    ensure!(!records.is_empty(), "no network records found");
    ensure!(
        records[0] == RECORD_VERSION,
        "unsupported record version: {}",
        records[0]
    );

    let mut blob_hash = None;
    let mut peers = Vec::new();

    for record in &records[1..] {
        if let Some(hash_str) = record.strip_prefix("h,") {
            blob_hash = Some(
                hash_str
                    .parse::<blake3::Hash>()
                    .context("invalid blob hash")?,
            );
        } else if let Some(id_str) = record.strip_prefix("p,") {
            peers.push(
                id_str
                    .parse::<EndpointId>()
                    .context("invalid peer endpoint ID")?,
            );
        }
    }

    Ok((blob_hash.context("missing blob hash (h,)")?, peers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn network_record_roundtrip() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test data");
        let peers = vec![
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        ];
        let packet = encode_network_record(&key, &hash, &peers).unwrap();
        let (decoded_hash, decoded_peers) = decode_network_record(&packet).unwrap();
        assert_eq!(decoded_hash, hash);
        assert_eq!(decoded_peers, peers);
    }

    #[test]
    fn network_record_empty_peers() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let packet = encode_network_record(&key, &hash, &[]).unwrap();
        let (decoded_hash, decoded_peers) = decode_network_record(&packet).unwrap();
        assert_eq!(decoded_hash, hash);
        assert!(decoded_peers.is_empty());
    }

    #[test]
    fn network_record_carries_mesh_version() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let packet = encode_network_record(&key, &hash, &[]).unwrap();
        // A fresh record advertises this build's mesh protocol version, and the
        // standard hash/peers decode is unaffected by the added field.
        assert_eq!(
            mesh_version_from_record(&packet),
            Some(crate::transport::MESH_RECORD_VERSION)
        );
        assert_eq!(decode_network_record(&packet).unwrap().0, hash);
    }

    #[test]
    fn mesh_version_absent_on_older_record() {
        // A record published before the `m,` field existed (only version + hash).
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let values = vec![RECORD_VERSION.to_string(), format!("h,{hash}")];
        let packet = SignedPacket::from_txt_strings(&key, RECORD_NAME, values, RECORD_TTL).unwrap();
        assert_eq!(mesh_version_from_record(&packet), None);
    }

    #[test]
    fn verify_network_record_round_trips() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let peer = SecretKey::generate().public();
        let bytes = encode_network_record(&key, &hash, &[peer])
            .unwrap()
            .as_bytes()
            .to_vec();
        // Correct key: verifies and decodes to the same hash + seeds.
        let packet = verify_network_record(&bytes, key.public()).unwrap();
        let (got_hash, got_peers) = decode_network_record(&packet).unwrap();
        assert_eq!(got_hash, hash);
        assert_eq!(got_peers, vec![peer]);
    }

    #[test]
    fn verify_network_record_rejects_wrong_key() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let bytes = encode_network_record(&key, &hash, &[])
            .unwrap()
            .as_bytes()
            .to_vec();
        // A validly-signed record for a *different* network must be refused, so a
        // peer can't hand us a record for a network it controls.
        let other = SecretKey::generate().public();
        assert!(verify_network_record(&bytes, other).is_err());
    }

    #[test]
    fn verify_network_record_rejects_garbage() {
        let key = SecretKey::generate();
        assert!(verify_network_record(b"not a signed packet", key.public()).is_err());
    }

    #[test]
    fn record_version_check() {
        let key = SecretKey::generate();
        let hash = blake3::hash(b"test");
        let packet = encode_network_record(&key, &hash, &[]).unwrap();
        let records = packet.txt_records("_rayfish");
        assert_eq!(records[0], "v1");
    }

    #[test]
    fn decode_rejects_unknown_version() {
        let key = SecretKey::generate();
        let values = vec!["v99".to_string()];
        let packet = SignedPacket::from_txt_strings(&key, "_rayfish", values, 300).unwrap();
        let result = decode_network_record(&packet);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unsupported record version")
        );
    }

    #[test]
    fn decode_rejects_empty_packet() {
        let key = SecretKey::generate();
        let values = vec!["v1".to_string()];
        let packet = SignedPacket::from_txt_strings(&key, "_other", values, 300).unwrap();
        let result = decode_network_record(&packet);
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_missing_hash() {
        let key = SecretKey::generate();
        let peer = SecretKey::generate().public();
        let values = vec!["v1".to_string(), format!("p,{peer}")];
        let packet = SignedPacket::from_txt_strings(&key, "_rayfish", values, 300).unwrap();
        let result = decode_network_record(&packet);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("missing blob hash")
        );
    }
}
