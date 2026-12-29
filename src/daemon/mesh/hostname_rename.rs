//! A requested rename stays saved as pending and is sent to the coordinators
//! again after a reconverge until the signed blob carries it.

use super::super::*;

/// Decide whether a locally-requested rename has been confirmed by the signed
/// blob. Satisfied when the blob's self-name equals the requested name or its
/// coordinator-assigned collision form `{pending}-{digits}` (e.g. a request for
/// `alice` that the coordinator seated as `alice-1`). Used to clear the pending
/// intent so we stop resending.
pub(crate) fn rename_satisfied(pending: &str, blob: Option<&str>) -> bool {
    blob.is_some_and(|name| {
        name == pending
            || name
                .strip_prefix(pending)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                })
    })
}

/// Whether this node has an unconfirmed rename queued for `network_name`.
/// Gates the reconverge worker's periodic backstop so it idles unless there's
/// a rename to keep delivering.
pub(crate) fn has_pending_hostname(network_name: &str) -> bool {
    matches!(
        config::load_network(network_name),
        Ok(Some(net)) if net.pending_hostname.is_some()
    )
}

/// The hostname this node should announce to peers: a not-yet-confirmed rename
/// intent (`pending_hostname`) if one is queued, otherwise the confirmed name.
/// Read fresh from config at every announce so a rename done mid-session is
/// advertised on the next (re)connect, not a value captured at daemon start.
pub(crate) fn outgoing_hostname(network_name: &str) -> Option<String> {
    let net = config::load_network(network_name).ok().flatten()?;
    net.pending_hostname.or(net.my_hostname)
}

/// Drive a queued rename to completion. If `pending_hostname` is still set after
/// a reconverge (i.e. the freshly-applied blob doesn't yet reflect it), dial
/// every coordinator in the roster and re-send `MeshHello(pending)`. A dialed
/// connection is one the coordinator *accepts*, so its control reader always
/// reads the hello regardless of which side first established the mesh link.
/// Runs only while a rename is in flight, so steady state does no extra dialing.
pub(crate) async fn drain_pending_rename(
    roster: &MemberList,
    network_name: &str,
    my_identity: EndpointId,
    device_cert: &Option<control::DeviceCert>,
    registry: &NetworkRegistry,
) {
    // `apply_roster_to_dns` already cleared the intent if the blob confirmed it,
    // so a value here means it's genuinely still outstanding.
    let Ok(Some(net)) = config::load_network(network_name) else {
        return;
    };
    let (Some(pending), Some(net_pubkey)) = (net.pending_hostname, net.network_public_key) else {
        return;
    };

    let coordinators: Vec<&Member> = roster
        .iter()
        .filter(|m| m.is_coordinator && m.identity != my_identity)
        .collect();
    tracing::info!(
        network = %network_name,
        hostname = %pending,
        coordinators = coordinators.len(),
        "pending rename outstanding; delivering MeshHello to coordinator set"
    );
    if coordinators.is_empty() {
        tracing::warn!(
            network = %network_name,
            hostname = %pending,
            "no other coordinator in roster to deliver pending rename to; will retry on next reconverge/backstop"
        );
    }

    for m in coordinators {
        // A dial to this coordinator already in flight is shared, not repeated.
        match registry.connect_mesh_peer(m.identity).await {
            Ok(DialedPeer { conn, .. }) => {
                if let Ok((mut send, mut recv)) = conn.open_bi().await {
                    let sent = control::send_msg(
                        &mut send,
                        Some(net_pubkey),
                        &ControlMsg::MeshHello {
                            identity: my_identity,
                            hostname: Some(pending.clone()),
                            device_cert: device_cert.clone(),
                        },
                    )
                    .await;
                    if sent.is_ok() {
                        // Keep the connection alive until the coordinator reads
                        // MeshHello and replies (Welcome / JoinPending / etc.):
                        // dropping a freshly dialed, unregistered Connection
                        // immediately after send_msg can close it before the
                        // peer accepts the stream.
                        let _ = tokio::time::timeout(
                            Duration::from_secs(10),
                            control::recv_msg(&mut recv),
                        )
                        .await;
                        tracing::info!(
                            network = %network_name,
                            coordinator = %m.identity.fmt_short(),
                            hostname = %pending,
                            "re-sent pending rename to coordinator"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::debug!(
                    network = %network_name,
                    coordinator = %m.identity.fmt_short(),
                    error = %e,
                    "could not reach coordinator to deliver pending rename; will retry"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rename_satisfied_exact_and_collision_forms() {
        // Exact match confirms the rename.
        assert!(super::rename_satisfied("scw-iroh", Some("scw-iroh")));
        // Coordinator-assigned collision suffix still confirms it.
        assert!(super::rename_satisfied("alice", Some("alice-1")));
        assert!(super::rename_satisfied("alice", Some("alice-42")));
        // A different name (still the old one, or someone else's) does not.
        assert!(!super::rename_satisfied("scw-iroh", Some("bell")));
        // A look-alike that isn't `name-<digits>` does not.
        assert!(!super::rename_satisfied("alice", Some("alice-bob")));
        assert!(!super::rename_satisfied("alice", Some("alicex")));
        assert!(!super::rename_satisfied("alice", Some("alice-")));
        // No blob entry yet: not satisfied.
        assert!(!super::rename_satisfied("alice", None));
    }
}
