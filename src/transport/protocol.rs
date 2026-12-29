//! Two nodes talk only when they share an ALPN, so a wire change always comes
//! with a new version here.

use std::iter;

/// ALPN for the file-transfer protocol. Version 3 adds offer identities,
/// receipt replies, and acknowledged decline notifications. Bump on a breaking
/// change to the file wire protocol. iroh negotiates the ALPN at the QUIC
/// handshake, so a peer on a different version shares no common ALPN and the
/// transfer simply can't connect: the version gate needs no in-band check.
pub const FILES_ALPN: &[u8] = b"rayfish/files/3";

/// Identity-level ALPN for the `ray connect` friend-request handshake. Unlike
/// `network_alpn`, this is not per-network: it accepts connection requests
/// addressed to this node's identity. The trailing `/1` is its protocol
/// version, **bump it on any breaking change to the `ConnectMsg` handshake**;
/// peers on different versions can't negotiate a connection (transport-enforced).
pub const CONNECT_ALPN: &[u8] = b"rayfish/connect/2";

/// ALPN for delivering a private invitation (`ConnectMsg::InviteOffer`) to a
/// user's identity. Separate from [`CONNECT_ALPN`] so a node too old to read
/// an offer fails the handshake instead of the message: the sender can tell
/// it apart from an offline or refusing recipient and stop retrying.
pub const INVITE_ALPN: &[u8] = b"rayfish/invite/1";

/// Latest mesh wire-protocol version. The endpoint also accepts v6 and v5 so old
/// peers can connect during the rollouts. Bump this on breaking changes; keep
/// each supported older ALPN bound to its own wire behavior.
///
/// Bumped to 2 for the single-connection-per-identity change: one mesh ALPN carries
/// every shared network (network selection is now in-band, a `ControlFrame.net`
/// per control message and a `u16` handle tag per datagram, not encoded in the
/// ALPN as it was in v1's `rayfish/net/<v>/<prefix>`). Version 2 is an unreleased,
/// in-flight breaking batch (the last released version is 1), so later breaking
/// wire changes on this branch fold into 2 rather than bumping again: e.g.
/// `ControlMsg::SignedRecord`, by which a coordinator hands a (re)connecting member
/// its current network-key-signed pkarr record over the mesh so the member
/// converges to the live roster in ~1s instead of waiting out a stale DHT lookup
/// plus the group poll; and `Welcome.direct_key`, which folds a direct
/// (`ray connect`) network's co-coordinator key grant into the join handshake's
/// Welcome (deterministic) instead of a separate best-effort `AdminGrant` stream.
///
/// A new *variant* does not bump this version: the frame reader skips any frame
/// it cannot decode (so an unknown `ControlMsg` variant is dropped, not fatal)
/// and nacks it with `ControlMsg::NotSupported` so the mismatch shows in the
/// sender's log (builds before the nack existed skip silently). A new *field*
/// does. Every frame and blob is msgpack array-encoded (`to_vec`), so a struct's
/// slot count is part of the wire: a new build reads an older peer's shorter
/// array and defaults the tail (`serde(default)`), but the older peer reads the
/// longer one and rejects it whole. Both ends of a connection share this ALPN,
/// so an un-bumped field addition leaves the old side dropping and nacking every
/// frame that carries it, on a connection that stays up and no longer works.
/// Under the map encoding this was free, and exit nodes are what that bought: a
/// v2 peer predating `ControlMsg::ExitNodeOffer` and `Member.exit_node` stayed
/// connected and simply could not offer or discover exit nodes until updated.
/// Compact gave that up. Bump for anything that changes a struct's shape, and
/// for anything an old peer would *misinterpret* (removed or repurposed fields
/// and variants, changed semantics of existing ones).
///
/// Version 6 adds fragmentation below IP so a 1280-byte IPv6 packet survives
/// paths whose QUIC datagram budget is smaller. A v5 connection sends whole
/// packets only; its reader cannot decode fragment framing.
///
/// Version 7 tells a device which pairing an unpair notice ends
/// (`ControlMsg::PairingRevoked`), so a notice read after the device paired
/// again is not taken for one about the new pairing. A v6 or v5 connection
/// carries the bare `ControlMsg::Unpaired` instead; nothing else differs from
/// v6.
pub const MESH_PROTOCOL_VERSION: u32 = 7;

/// Older mesh versions this build speaks, newest first. Add a version here only
/// after its connection-scoped wire behavior is implemented and tested.
pub const MESH_BACKWARDS_COMPAT: &[u32] = &[6, 5];

/// Keep the signed network record readable by v5 clients during the rollout.
/// Once v5 support is removed, this can advance with the mesh ALPN.
pub const MESH_RECORD_VERSION: u32 = if MESH_BACKWARDS_COMPAT.is_empty() {
    MESH_PROTOCOL_VERSION
} else {
    MESH_BACKWARDS_COMPAT[MESH_BACKWARDS_COMPAT.len() - 1]
};

pub const MESH_V6_ALPN: &[u8] = b"rayfish/mesh/6";

pub const MESH_V5_ALPN: &[u8] = b"rayfish/mesh/5";

/// Capability bits a peer advertises in its `MeshHello.features`. These are
/// negotiated inside each mesh connection, so adding one needs no version bump:
/// a peer acts on a bit only if the other side set it, and an absent `features`
/// field decodes to `0` (a peer on a build that predates the bit). This is how
/// idle-close coexists with v0.2.0 peers, which speak mesh v2 but do not
/// understand [`forward::IDLE_CODE`](crate::forward::IDLE_CODE): we simply never
/// idle-close a connection whose peer did not advertise `FEATURE_IDLE_CLOSE`.
pub const FEATURE_IDLE_CLOSE: u64 = 1 << 0;

/// IPv4 exit datagrams use a local client address and gateway NAT leases.
pub const FEATURE_EXIT_IPV4: u64 = 1 << 1;

/// The preferred mesh ALPN. Unlike the old per-network `rayfish/net/<v>/<prefix>`,
/// a peer holds one QUIC connection carrying all networks we share.
/// The accept loop dispatches every mesh connection to one connection handler,
/// which routes each control message to the right network by its `ControlFrame.net`.
pub fn mesh_alpn() -> Vec<u8> {
    format!("rayfish/mesh/{MESH_PROTOCOL_VERSION}").into_bytes()
}

pub fn mesh_alpns() -> Vec<Vec<u8>> {
    iter::once(MESH_PROTOCOL_VERSION)
        .chain(MESH_BACKWARDS_COMPAT.iter().copied())
        .map(|version| format!("rayfish/mesh/{version}").into_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, QuicEngine, ServerOverride};
    use crate::endpoint_hints::WarmLookup;
    use crate::transport::endpoint::{
        BindConfig, bind_endpoint, connect_to_peer_with_alpn, is_alpn_mismatch, is_wrong_peer,
    };
    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::endpoint::presets;
    use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr};

    #[tokio::test]
    async fn endpoint_starts_and_accepts_direct_connections_without_dns() {
        use std::time::Duration;
        use tokio::time::timeout;

        let key = SecretKey::generate();
        let lookup = WarmLookup::default();
        let alpns = mesh_alpns();
        let offline = ServerOverride {
            servers: vec!["https://relay.invalid".into()],
            replace: true,
        };
        let discovery = ServerOverride {
            servers: vec!["https://discovery.invalid".into()],
            replace: true,
        };
        let bind = BindConfig {
            secret_key: &key,
            alpns: &alpns,
            tor: false,
            relay: &offline,
            discovery: &discovery,
            mainline: None,
            nameservers: &[],
            dns_replace: true,
            warm_lookup: &lookup,
            quic_engine: QuicEngine::default(),
            quic_window: crate::config::QuicWindowMiB::default().bytes(),
            mesh_offload: AppConfig::default().mesh_quic_offload_enabled(),
        };
        timeout(Duration::from_secs(5), async {
            let endpoint = bind_endpoint(&bind, 0).await.unwrap();
            let resolver = endpoint.dns_resolver().unwrap();
            assert!(
                resolver
                    .lookup_ipv4("relay.invalid", Duration::from_secs(1))
                    .await
                    .is_err()
            );

            let peer = Endpoint::builder(presets::N0)
                .alpns(alpns.clone())
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(peer.addr());
            let accept = async {
                let incoming = peer.accept().await.unwrap();
                incoming.await.unwrap()
            };
            let alpn = mesh_alpn();
            let (connected, accepted) = tokio::join!(
                connect_to_peer_with_alpn(&endpoint, peer.id(), &alpn),
                accept,
            );
            assert_eq!(connected.unwrap().remote_id(), peer.id());
            assert_eq!(accepted.remote_id(), endpoint.id());
            endpoint.close().await;
            peer.close().await;
        })
        .await
        .unwrap();
    }

    /// A direct hint that now reaches a different endpoint fails the dial
    /// outright, and the error must be recognised so its direct hints are dropped.
    #[tokio::test]
    async fn a_hint_reaching_another_endpoint_is_recognised() {
        use std::time::Duration;
        use tokio::time::timeout;

        let warm = WarmLookup::default();
        let bind = |lookup: Option<WarmLookup>| async move {
            let mut builder = Endpoint::builder(presets::N0)
                .alpns(mesh_alpns())
                .relay_mode(RelayMode::Disabled)
                .clear_address_lookup();
            if let Some(lookup) = lookup {
                builder = builder.address_lookup(lookup);
            }
            builder.bind().await.unwrap()
        };
        let dialer = bind(Some(warm.clone())).await;
        let peer = bind(None).await;
        let impostor = bind(None).await;
        let accept = impostor.clone();
        let acceptor = tokio::spawn(async move {
            while let Some(incoming) = accept.accept().await {
                let _ = incoming.await;
            }
        });
        let stale = impostor
            .addr()
            .addrs
            .into_iter()
            .filter(TransportAddr::is_ip);
        warm.add_endpoint_info(EndpointAddr::from_parts(peer.id(), stale));

        let alpn = mesh_alpn();
        let err = timeout(
            Duration::from_secs(5),
            connect_to_peer_with_alpn(&dialer, peer.id(), &alpn),
        )
        .await
        .unwrap()
        .unwrap_err();
        let err = format!("{err:#}");
        assert!(is_wrong_peer(&err), "{err}");
        assert!(!is_alpn_mismatch(&err), "{err}");

        acceptor.abort();
        dialer.close().await;
        peer.close().await;
        impostor.close().await;
    }

    #[test]
    fn test_mesh_alpn() {
        // The mesh ALPN is a single node-wide protocol id, no per-network suffix.
        let expected = format!("rayfish/mesh/{MESH_PROTOCOL_VERSION}");
        assert_eq!(mesh_alpn(), expected.as_bytes());
        assert_eq!(mesh_alpns()[1..], [MESH_V6_ALPN, MESH_V5_ALPN]);
    }

    #[tokio::test]
    async fn mesh_dial_falls_back_to_older_versions() {
        use iroh::endpoint::presets;
        use std::time::Duration;
        use tokio::time::timeout;

        for version in [MESH_V6_ALPN, MESH_V5_ALPN] {
            let lookup = MemoryLookup::new();
            let newer = Endpoint::builder(presets::N0)
                .alpns(mesh_alpns())
                .address_lookup(lookup.clone())
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            let older = Endpoint::builder(presets::N0)
                .alpns(vec![version.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(older.addr());
            let preferred = mesh_alpn();
            let dial = connect_to_peer_with_alpn(&newer, older.id(), &preferred);
            let accept = async {
                loop {
                    let incoming = older.accept().await.unwrap();
                    if let Ok(conn) = incoming.await {
                        return conn;
                    }
                }
            };
            let (dialed, accepted) =
                timeout(Duration::from_secs(5), async { tokio::join!(dial, accept) })
                    .await
                    .unwrap();
            assert_eq!(dialed.unwrap().alpn(), version);
            assert_eq!(accepted.alpn(), version);
            newer.close().await;
            older.close().await;
        }
    }
}
