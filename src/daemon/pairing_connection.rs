//! A pairing dial falls back to the older protocol only when the peer does not
//! speak the newer one.

use super::*;

/// ALPN for the device-pairing protocol. The trailing number is its protocol
/// version - **bump it on any breaking change to the `PairMsg` handshake**;
/// peers on different versions can't negotiate a connection (transport-enforced).
/// Version 3 adds the unpair exchange (`PairMsg::UnpairRequest`).
pub(super) const PAIR_ALPN: &[u8] = b"rayfish/pair/3";

/// The previous pairing protocol version, still served and offered so pairing
/// and the network list keep working between builds. A connection that
/// negotiates it is refused the version 3 messages, and it tells a device that
/// its primary cannot record an unpair yet.
pub(super) const PAIR_V2_ALPN: &[u8] = b"rayfish/pair/2";

/// Dial `addr` for the pairing protocol, offering version 2 as well so that a
/// primary on an older build still answers. The caller checks the negotiated
/// ALPN before sending a version 3 message.
pub(super) async fn connect_pair(
    endpoint: &Endpoint,
    addr: iroh::EndpointAddr,
) -> Result<Connection> {
    let options =
        iroh::endpoint::ConnectOptions::new().with_additional_alpns(vec![PAIR_V2_ALPN.to_vec()]);
    let connecting = endpoint.connect_with_opts(addr, PAIR_ALPN, options).await?;
    Ok(connecting.await?)
}
