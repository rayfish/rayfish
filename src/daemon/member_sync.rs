//! Every member gets a roster change: connected ones at once, absent ones by a
//! dial.

use super::*;

/// Announce our outbound handle table to a peer over `conn` so it can decode the
/// datagrams we tag for each shared network. Full snapshot (idempotent replace on
/// the receiver); connection-level (`net = None`). Resolves each local network
/// name to its public key from config, which is cheap and only runs when a
/// connection's shared-network set changes.
pub(crate) async fn announce_network_handles(
    peers: &PeerTable,
    conn: &Connection,
    peer_ip: Ipv6Addr,
) {
    announce_handles_with(peers, conn, peer_ip, |name| {
        config::load_network(name)
            .ok()
            .flatten()
            .and_then(|n| n.network_public_key)
    })
    .await;
}

/// [`announce_network_handles`] with the network key lookup passed in.
pub(super) async fn announce_handles_with(
    peers: &PeerTable,
    conn: &Connection,
    peer_ip: Ipv6Addr,
    network_key: impl Fn(&str) -> Option<EndpointId>,
) {
    let Some(target) = peers.announce_target(&peer_ip) else {
        return;
    };
    // A simultaneous inbound and outbound handshake may have selected a
    // different physical connection while this caller was registering its
    // network. Announce on the selected link, which is where data will flow.
    let selected = if target.conn.close_reason().is_none() {
        target.conn
    } else {
        conn.clone()
    };
    // Concurrent callers (one per network lane, joins, the coordinator) each
    // send a full snapshot, and the peer keeps whichever stream it accepts
    // last. Take the snapshot and open the stream under one lock so a later
    // snapshot always goes out last.
    let _ordered = target.lock.lock().await;
    let entries: Vec<control::NetworkHandle> = peers
        .outbound_handles(&peer_ip)
        .into_iter()
        .filter_map(|(name, handle)| {
            Some(control::NetworkHandle {
                network: network_key(&name)?,
                handle,
            })
        })
        .collect();
    if entries.is_empty() {
        return;
    }
    let _ = open_and_send(
        &selected,
        None,
        &ControlMsg::NetworkHandles {
            entries,
            features: transport::FEATURE_IDLE_CLOSE | transport::FEATURE_EXIT_IPV4,
            receive_mtu: peers.local_mtu(),
        },
    )
    .await;
}

/// How long to leave a roster member alone after a failed dial before trying it
/// again, so a network carrying genuinely offline devices doesn't pay a dial
/// timeout for each of them on every roster edit.
pub(super) const ABSENT_DIAL_COOLDOWN: Duration = Duration::from_secs(5 * 60);

/// Broadcast a `MemberSync` trigger for one network to every peer that shares it,
/// tagged with the network's public key so each receiver routes it correctly.
/// A single mesh connection carries several networks now, so this filters to the
/// network's own peers rather than blasting every connection.
///
/// Members holding no live connection are dialed in the background. "Not
/// connected" stopped meaning "unreachable" once on-demand peers began
/// idle-closing their links: a phone keeps its home relay open and stays dialable
/// the whole time it looks absent here. Without the dial it would learn about a
/// kick or a firewall change only at its next group poll, which is precisely the
/// poll we slow down on battery-powered nodes.
pub(super) async fn broadcast_member_sync(
    registry: &Arc<NetworkRegistry>,
    net_pubkey: EndpointId,
    network_name: &str,
    exclude_ip: Option<Ipv6Addr>,
) {
    let mut reached: HashSet<EndpointId> = HashSet::new();
    for (id, ip, conn) in registry.peers.peers_for_network_with_conn(network_name) {
        if Some(ip) == exclude_ip {
            continue;
        }
        reached.insert(id);
        if let Err(e) = open_and_send(&conn, Some(net_pubkey), &ControlMsg::MemberSync).await {
            tracing::warn!(peer_ip = %ip, error = %e, "failed to sync members");
        }
    }
    spawn_absent_member_sync(registry, net_pubkey, network_name, exclude_ip, reached);
}

/// The roster members a trigger did not reach over a live connection and that
/// are worth dialing: not us, not the excluded peer, not already reached, and
/// not known-offline. Split out from [`spawn_absent_member_sync`] so the choice
/// of who gets dialed is testable without a live registry.
pub(super) fn absent_member_ips(
    roster: &MemberList,
    my_id: EndpointId,
    exclude_ip: Option<Ipv6Addr>,
    reached: &HashSet<EndpointId>,
    is_offline: impl Fn(&EndpointId) -> bool,
) -> Vec<Ipv6Addr> {
    roster
        .iter()
        .map(|m| (m, derive_ipv6(&m.identity)))
        .filter(|(m, _)| m.identity != my_id && !reached.contains(&m.identity))
        .filter(|(_, v6)| Some(*v6) != exclude_ip)
        .filter(|(m, _)| !is_offline(&m.identity))
        .map(|(_, v6)| v6)
        .collect()
}

/// The coordinators a departure must still reach after the live links carried it:
/// every coordinator on the roster but us that `reached` lacks. Only a coordinator
/// prunes a member, so these are dialed whatever their recent dial history: unlike
/// the `MemberSync` hint [`absent_member_ips`] serves, a leave is never retried.
pub(super) fn leave_recipients(
    roster: &MemberList,
    my_id: EndpointId,
    reached: &HashSet<EndpointId>,
) -> Vec<Ipv6Addr> {
    roster
        .iter()
        .filter(|m| m.is_coordinator && m.identity != my_id && !reached.contains(&m.identity))
        .map(|m| derive_ipv6(&m.identity))
        .collect()
}

/// Dial the roster members [`broadcast_member_sync`] could not reach over an
/// existing connection and deliver the trigger there. Spawned rather than
/// awaited: a coordinator's `ray kick` must not block on dialing every device on
/// the roster, and the trigger is a hint whose only cost when late is a slower
/// reconverge.
pub(super) fn spawn_absent_member_sync(
    registry: &Arc<NetworkRegistry>,
    net_pubkey: EndpointId,
    network_name: &str,
    exclude_ip: Option<Ipv6Addr>,
    reached: HashSet<EndpointId>,
) {
    let my_id = registry.transport.identity.local_identity();
    let absent: Vec<peers::RouteTarget> = absent_member_ips(
        &registry.roster(network_name),
        my_id,
        exclude_ip,
        &reached,
        // A member whose last dial failed recently is offline for real rather
        // than idle-closed, so leave it to its own poll.
        |id| registry.reachability.is_offline(id, ABSENT_DIAL_COOLDOWN),
    )
    .into_iter()
    .filter_map(|ip| registry.resolve_route(IpAddr::V6(ip)))
    .collect();
    if absent.is_empty() {
        return;
    }
    let registry = Arc::clone(registry);
    let network_name = network_name.to_string();
    tokio::spawn(async move {
        tracing::debug!(
            network = %network_name,
            peers = absent.len(),
            "dialing absent members to deliver MemberSync"
        );
        for target in absent {
            if !registry.dial_target(&target).await {
                continue;
            }
            let Some(conn) = registry.peers.conn_for_ip(&target.ipv6) else {
                continue;
            };
            if let Err(e) = open_and_send(&conn, Some(net_pubkey), &ControlMsg::MemberSync).await {
                tracing::debug!(peer_ip = %target.ipv6, error = %e, "failed to sync dialed member");
            }
        }
    });
}

/// Broadcast a network-scoped control message to every peer that shares the
/// network, tagged with its public key. Same per-network filtering as
/// [`broadcast_member_sync`].
pub(super) async fn broadcast_control_msg(
    peers: &PeerTable,
    net_pubkey: EndpointId,
    network_name: &str,
    msg: &ControlMsg,
) {
    let targets = peers.peers_for_network_with_conn(network_name);
    tracing::debug!(
        network = %network_name,
        peers = targets.len(),
        "broadcasting control message"
    );
    for (_id, ip, conn) in targets {
        if let Err(e) = open_and_send(&conn, Some(net_pubkey), msg).await {
            tracing::warn!(peer_ip = %ip, error = %e, "failed to send control message");
        }
    }
}

#[cfg(test)]
mod tests {
    mod absent_member {
        use super::super::*;
        use crate::membership::test_id as id;

        fn member(seed: u8) -> Member {
            Member::for_test(id(seed))
        }

        /// The whole point of the dial fallback: a member that holds no live
        /// connection is a dial candidate, because on-demand peers idle-close their
        /// links while staying reachable.
        #[test]
        fn unconnected_member_is_a_dial_candidate() {
            let roster = MemberList::from(vec![member(1), member(2)]);
            let reached: HashSet<EndpointId> = [id(1)].into_iter().collect();
            let got = absent_member_ips(&roster, id(9), None, &reached, |_| false);
            assert_eq!(got, vec![derive_ipv6(&id(2))]);
        }

        /// Self, the excluded peer, and anyone already reached over a live
        /// connection must never be dialed: the first is nonsense, the second is
        /// the peer the caller deliberately skipped, the third already got it.
        #[test]
        fn self_excluded_and_reached_are_skipped() {
            let roster = MemberList::from(vec![member(1), member(2), member(3), member(4)]);
            let reached: HashSet<EndpointId> = [id(3)].into_iter().collect();
            let got =
                absent_member_ips(&roster, id(1), Some(derive_ipv6(&id(2))), &reached, |_| {
                    false
                });
            assert_eq!(got, vec![derive_ipv6(&id(4))]);
        }

        /// A member whose last dial failed recently is offline for real, not
        /// idle-closed. Re-dialing it on every roster edit would cost a timeout per
        /// edit and teach us nothing.
        #[test]
        fn known_offline_member_is_not_redialed() {
            let roster = MemberList::from(vec![member(1), member(2)]);
            let offline = id(1);
            let got = absent_member_ips(&roster, id(9), None, &HashSet::new(), |i| *i == offline);
            assert_eq!(got, vec![derive_ipv6(&id(2))]);
        }

        fn coordinator(seed: u8) -> Member {
            Member {
                is_coordinator: true,
                ..member(seed)
            }
        }

        /// A leave must reach a coordinator, the only member that can prune it, so
        /// the coordinators the live links missed are dialed and nobody else is:
        /// ordinary members learn of the leave from the coordinator's republish.
        #[test]
        fn a_leave_dials_only_the_coordinators_it_missed() {
            let roster = MemberList::from(vec![
                coordinator(1),
                coordinator(2),
                member(3),
                coordinator(4),
            ]);
            let reached: HashSet<EndpointId> = [id(2)].into_iter().collect();
            let got = leave_recipients(&roster, id(4), &reached);
            assert_eq!(got, vec![derive_ipv6(&id(1))]);
        }
    }

    mod announce_order {
        use super::super::*;
        use iroh::RelayMode;
        use iroh::endpoint::presets;
        use std::sync::mpsc as std_mpsc;

        async fn mesh_endpoint() -> Endpoint {
            Endpoint::builder(presets::N0)
                .alpns(vec![transport::mesh_alpn()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await
                .expect("bind a loopback endpoint")
        }

        fn network_key(name: &str) -> Option<EndpointId> {
            Some(SecretKey::from_bytes(&[name.as_bytes()[0]; 32]).public())
        }

        /// Two announces race: the first stalls after taking its snapshot, and the
        /// second, taken after another network was shared, must still reach the
        /// peer last. The peer keeps the last table it accepts, so the other order
        /// would leave it unable to decode the new network.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_later_snapshot_is_announced_last() {
            let client = mesh_endpoint().await;
            let server = mesh_endpoint().await;
            let alpn = transport::mesh_alpn();
            let (conn, accepted) = tokio::join!(client.connect(server.addr(), &alpn), async {
                server
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("accept")
            });
            let conn = conn.expect("dial");
            let peer_ip = derive_ipv6(&server.id());
            let peers = PeerTable::new();
            peers.add(peer_ip, conn.clone(), server.id(), "a");

            let (entered_tx, mut entered_rx) = mpsc::unbounded_channel::<()>();
            let (release_tx, release_rx) = std_mpsc::channel::<()>();
            let first = tokio::spawn({
                let peers = peers.clone();
                let conn = conn.clone();
                async move {
                    announce_handles_with(&peers, &conn, peer_ip, move |name| {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        network_key(name)
                    })
                    .await;
                }
            });
            entered_rx
                .recv()
                .await
                .expect("the first announce resolves");
            peers.attach_network(&peer_ip, "b");
            let second = tokio::spawn({
                let peers = peers.clone();
                let conn = conn.clone();
                async move { announce_handles_with(&peers, &conn, peer_ip, network_key).await }
            });
            // Give the second announce the chance to overtake, then let the first go.
            tokio::time::sleep(Duration::from_millis(200)).await;
            release_tx.send(()).expect("the first announce is waiting");
            first.await.expect("first announce");
            second.await.expect("second announce");

            let mut tables = Vec::new();
            for _ in 0..2 {
                let (_send, mut recv) =
                    tokio::time::timeout(Duration::from_secs(2), accepted.accept_bi())
                        .await
                        .expect("an announcement arrives")
                        .expect("accept stream");
                match control::recv_frame(&mut recv).await.expect("read frame") {
                    control::FrameRead::Frame(frame) => match frame.msg {
                        ControlMsg::NetworkHandles { entries, .. } => tables.push(entries.len()),
                        _ => panic!("expected NetworkHandles"),
                    },
                    control::FrameRead::Unknown { .. } => panic!("unknown frame"),
                }
            }
            assert_eq!(tables, vec![1, 2], "the newer snapshot must arrive last");
            client.close().await;
            server.close().await;
        }
    }
}
