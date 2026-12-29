//! A pairing secret is accepted only while its session is younger than
//! `PAIRING_TTL`.

use crate::daemon::*;

/// An open pairing session: the secret the ticket carries, and when it opened.
/// Held rather than a bare secret so [`PAIRING_TTL`] has something to measure.
pub(crate) struct PairingSession {
    pub(super) secret: [u8; 32],
    pub(super) opened: Instant,
}

/// How long an open pairing session stays open.
///
/// Nothing else closes it. A wrong secret deliberately does not (that was the bug
/// this replaced: any dialer could end the user's pairing window), a successful
/// pair does, and there is no cancel command, so without a deadline `ray pair` on
/// a machine that was then interrupted would leave a standing "sign a DeviceCert
/// for whoever presents these 32 bytes" on a public ALPN until the daemon
/// restarted. The ticket is a QR code people screenshot and paste, so the
/// credential outliving its session by days is the worse failure of the two.
///
/// Five minutes is the scan-it-now window the ticket is for.
pub(crate) const PAIRING_TTL: Duration = Duration::from_secs(300);

pub(super) fn saved_pair_networks() -> Result<Vec<control::PairNetwork>> {
    Ok(config::load()?
        .networks
        .into_iter()
        .filter_map(|network| {
            network.network_public_key.map(|key| control::PairNetwork {
                name: network.name,
                network_key: key.to_string(),
            })
        })
        .collect())
}

pub(super) fn authorized_network_sync(
    cert: &control::DeviceCert,
    remote: EndpointId,
    primary: EndpointId,
    revoked: &[EndpointId],
) -> bool {
    cert.verify()
        && cert.device_key == remote
        && cert.user_identity == primary
        && !revoked.contains(&remote)
}

/// How long a primary waits, after sending a device its certificate, for the
/// device to confirm it saved it.
const CERTIFICATE_SAVED_TIMEOUT: Duration = Duration::from_secs(10);

/// Wait for the device that was just sent its certificate at `generation` to
/// confirm it saved it (`PairMsg::CertificateSaved`), save that, then close the
/// connection, which the device waits for. Until a device confirms, an unpair
/// request about its earlier pairing still revokes it.
pub(super) async fn await_certificate_saved(
    conn: &Connection,
    device: EndpointId,
    generation: u64,
) {
    let confirmation = async {
        let (_send, mut recv) = conn.accept_bi().await?;
        control::recv_framed::<control::PairMsg>(&mut recv).await
    };
    match tokio::time::timeout(CERTIFICATE_SAVED_TIMEOUT, confirmation).await {
        Ok(Ok(control::PairMsg::CertificateSaved { generation: saved })) if saved == generation => {
            if let Err(error) = save_certificate_saved(device, generation) {
                tracing::warn!(device = %device.fmt_short(), error = %format!("{error:#}"), "could not save that the device saved its certificate");
            }
            conn.close(VarInt::from_u32(0), b"saved");
        }
        Ok(Ok(_)) => {
            tracing::warn!(device = %device.fmt_short(), "unexpected message after pairing");
        }
        Ok(Err(error)) => {
            tracing::debug!(device = %device.fmt_short(), error = %format!("{error:#}"), "device did not confirm it saved its certificate");
        }
        Err(_) => {
            tracing::debug!(device = %device.fmt_short(), "timed out waiting for the device to confirm it saved its certificate");
        }
    }
}

/// Outcome of checking a presented pairing secret. Separate from the stored value
/// so the lock is dropped before the (slow) success path runs.
pub(super) enum PairCheck {
    Accepted,
    Mismatch,
    NoSession,
}

/// How long a `PAIR_ALPN` dialer has to send its request. It sends it as soon
/// as it has connected, so nothing here waits for a person.
pub(super) const PAIR_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Read the one request a pairing connection carries.
pub(super) async fn read_pair_request(
    conn: &Connection,
    bound: Duration,
) -> Result<(iroh::endpoint::SendStream, control::PairMsg)> {
    tokio::time::timeout(bound, async {
        let (send, mut recv) = conn.accept_bi().await?;
        let request = control::recv_framed(&mut recv).await?;
        Ok((send, request))
    })
    .await
    .context("the dialer sent no request in time")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::file_service::testing::file_endpoint;

    #[tokio::test]
    async fn a_silent_pairing_dialer_is_given_up_on() {
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let dialer = file_endpoint(lookup.clone()).await;
        let listener = file_endpoint(lookup.clone()).await;
        let (conn, accepted) = tokio::join!(
            dialer.connect(listener.addr(), transport::FILES_ALPN),
            async { listener.accept().await.unwrap().await.unwrap() }
        );
        let _conn = conn.unwrap();
        let read = tokio::time::timeout(
            Duration::from_secs(5),
            read_pair_request(&accepted, Duration::from_millis(100)),
        )
        .await;
        assert!(read.expect("the read has its own bound").is_err());
    }

    #[test]
    fn paired_network_list_requires_a_valid_cert_for_the_dialer() {
        let primary = SecretKey::generate();
        let device = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        let cert = control::DeviceCert::create(&primary, &device, 0);
        assert!(authorized_network_sync(
            &cert,
            device,
            primary.public(),
            &[]
        ));
        assert!(!authorized_network_sync(
            &cert,
            stranger,
            primary.public(),
            &[]
        ));
        assert!(!authorized_network_sync(&cert, device, stranger, &[]));
        assert!(!authorized_network_sync(
            &cert,
            device,
            primary.public(),
            &[device],
        ));
        let mut forged = cert;
        forged.user_identity = stranger;
        assert!(!authorized_network_sync(&forged, device, stranger, &[]));
    }
}
