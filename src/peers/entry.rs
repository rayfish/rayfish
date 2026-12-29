//! A peer sends on one selected connection at a time, and both ends select the
//! same one.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use iroh::EndpointId;
use iroh::endpoint::{Connection, VarInt};
use smol_str::SmolStr;

use super::activity::now_ms;
use super::route::{PeerRoute, SendQueue};
use crate::AsyncMutex;
use crate::config::QuicEngine;
use crate::forward::send_limit::SendLimit;

/// A single peer's identity, its one shared connection, and the network-handle
/// maps that connection carries.
///
/// A peer has one virtual IP (derived from its identity, stable across every
/// network it joins) and one QUIC connection (single mesh ALPN). Reachability is
/// "we share at least one network", tracked by `out_handles`. The connection
/// multiplexes all shared networks; each datagram is prefixed with a `u16`
/// handle identifying its network.
pub struct PeerEntry {
    pub endpoint_id: EndpointId,
    /// Outbound tag table: network → the `u16` handle *we* stamp on datagrams we
    /// send to this peer for that network. We own this namespace and announce it
    /// to the peer (it becomes the peer's inbound decode table). Its keys are also
    /// the source of truth for networks currently shared with this peer, avoiding
    /// a separate `HashSet` with duplicate keys. Handle `0` is reserved as invalid,
    /// so assigned handles start at `1`.
    pub(super) out_handles: HashMap<SmolStr, u16>,
    /// State belonging to the currently selected QUIC connection. Replacing the
    /// connection replaces this whole value, so negotiated state cannot leak
    /// across reconnects.
    pub(super) active: ActiveConnection,
}

/// How long after a connection is registered another one can still be its
/// duplicate, from both ends dialing at the same time. A dial takes at most
/// this long, and a node with a live connection does not dial again.
const DUPLICATE_DIAL_WINDOW: Duration = crate::daemon::MESH_DIAL_TIMEOUT;

pub(super) struct ActiveConnection {
    pub(super) conn: Connection,
    pub(super) send_queue: SendQueue,
    /// Identical at both ends of this TLS session, unlike `stable_id()` which
    /// only identifies a local connection object. Of two concurrent dials both
    /// peers keep the connection with the lowest ID, regardless of initiator or
    /// registration order.
    selection_id: [u8; 32],
    /// When this connection became the peer's current one.
    installed: Instant,
    /// Inbound decode table: handle → network, taken from the peer's announced
    /// `NetworkHandles`. Used to resolve which network an inbound datagram from
    /// this peer belongs to.
    pub(super) in_handles: HashMap<u16, SmolStr>,
    pub(super) link: Arc<LinkState>,
    /// Whether this peer advertised [`transport::FEATURE_IDLE_CLOSE`](crate::transport::FEATURE_IDLE_CLOSE)
    /// in its `MeshHello`. We only idle-close a connection whose peer understands
    /// the idle close code; a peer on a build that predates it (default `false`) is
    /// held open like an eager node so it never flaps.
    pub(super) supports_idle_close: bool,
    /// Held from snapshotting `out_handles` until the `NetworkHandles` stream
    /// is open. The peer replaces its whole decode table per announcement, in
    /// stream order, so an older snapshot must never open its stream after a
    /// newer one.
    pub(super) announce: Arc<AsyncMutex<()>>,
}

/// The part of a connection's state that routes hold too, in one `Arc` so the
/// packet path clones a single handle.
pub(crate) struct LinkState {
    /// Milliseconds ([`now_ms`]) of the last traffic on this connection in either
    /// direction. The on-demand idle reaper closes connections whose last activity
    /// is older than the idle timeout.
    pub(super) last_active: AtomicU64,
    pub(super) receive_mtu: AtomicU16,
    pub(super) exit_ipv4: AtomicU8,
}

impl LinkState {
    /// Record traffic on this connection, which restarts its idle timer.
    pub(crate) fn touch(&self) {
        self.last_active.store(now_ms(), Ordering::Relaxed);
    }

    pub(super) fn exit_ipv4(&self) -> Option<bool> {
        match self.exit_ipv4.load(Ordering::Relaxed) {
            EXIT_IPV4_REFUSED => Some(false),
            EXIT_IPV4_SUPPORTED => Some(true),
            _ => None,
        }
    }
}

/// `exit_ipv4` values: the peer's announcement has not arrived yet, or it said
/// it cannot, or can, translate IPv4 exit traffic.
const EXIT_IPV4_UNKNOWN: u8 = 0;

pub(super) const EXIT_IPV4_REFUSED: u8 = 1;

pub(super) const EXIT_IPV4_SUPPORTED: u8 = 2;

impl ActiveConnection {
    pub(super) fn new(conn: Connection, engine: QuicEngine) -> Self {
        Self {
            send_queue: match engine {
                QuicEngine::FqCodel => SendQueue::FqCodel(Arc::new(OnceLock::new())),
                QuicEngine::Standalone => SendQueue::Standalone(Arc::new(SendLimit::new(
                    crate::transport::datagram_send_buffer_size(engine),
                ))),
            },
            selection_id: connection_selection_id(&conn),
            installed: Instant::now(),
            conn,
            in_handles: HashMap::new(),
            link: Arc::new(LinkState {
                last_active: AtomicU64::new(now_ms()),
                receive_mtu: AtomicU16::new(crate::tun::MIN_TUN_MTU),
                exit_ipv4: AtomicU8::new(EXIT_IPV4_UNKNOWN),
            }),
            supports_idle_close: false,
            announce: Arc::new(AsyncMutex::new(())),
        }
    }

    pub(super) fn matches(&self, conn: &Connection) -> bool {
        self.conn.stable_id() == conn.stable_id()
    }
}

/// Domain-separated session identifier for duplicate selection. Called only on
/// registration, never on the packet path. A completed iroh TLS handshake can
/// always export this fixed, small amount of material.
fn connection_selection_id(conn: &Connection) -> [u8; 32] {
    let mut id = [0; 32];
    conn.export_keying_material(&mut id, b"EXPORTER-rayfish-mesh-selection-v1", b"")
        .expect("established TLS session exports a 32-byte connection ID");
    id
}

impl PeerEntry {
    pub(super) fn new(
        endpoint_id: EndpointId,
        conn: Connection,
        network: SmolStr,
        engine: QuicEngine,
    ) -> Self {
        let mut out_handles = HashMap::new();
        out_handles.insert(network, 1);
        Self {
            endpoint_id,
            out_handles,
            active: ActiveConnection::new(conn, engine),
        }
    }

    /// Install `conn` if it differs from the current connection. Connection-level
    /// state is created and replaced as one value so none survives a reconnect.
    ///
    /// Between duplicates from concurrent dials the lowest TLS session ID wins:
    /// both ends rank every physical connection identically even when the
    /// handshakes register in opposite orders. A closed connection never wins
    /// over a live replacement.
    ///
    /// Past [`DUPLICATE_DIAL_WINDOW`] the new connection wins. The peer dials
    /// only when it has no live connection, so it lost the current one, usually
    /// because its process died without closing it. QUIC reports that only after
    /// the idle timeout, and ranking by ID until then turned away most dials of
    /// the restarted peer.
    pub(super) fn install_connection(&mut self, conn: &Connection, engine: QuicEngine) -> bool {
        if self.active.matches(conn) {
            self.active.link.touch();
            return false;
        }
        if self.active.conn.close_reason().is_none()
            && self.active.installed.elapsed() < DUPLICATE_DIAL_WINDOW
            && self.active.selection_id <= connection_selection_id(conn)
        {
            conn.close(
                VarInt::from_u32(crate::forward::REPLACED_CONNECTION_CODE),
                b"noncanonical",
            );
            return false;
        }
        let old = std::mem::replace(
            &mut self.active,
            ActiveConnection::new(conn.clone(), engine),
        );
        old.conn.close(
            VarInt::from_u32(crate::forward::REPLACED_CONNECTION_CODE),
            b"replaced",
        );
        true
    }

    /// Picks the network a packet to this peer is attributed to (the lexically
    /// smallest one both ends still share) so transport tagging is stable
    /// across lookups, and returns the connection + that network's outbound
    /// handle.
    ///
    /// The pick is taken from the networks the peer *itself* announced a handle
    /// for, not from our shared set alone. The two can disagree: a peer that
    /// left a network while we were the coordinator, or without being able to
    /// tell us, stays in our set for good, since our own roster is the record
    /// nothing else corrects. The peer drops any datagram tagged with a network
    /// it does not share ([`PeerTable::resolve_inbound`]), so tagging one
    /// black-holes the peer entirely while its `.ray` names keep resolving from
    /// that same stale roster. `in_handles` is the peer's own statement of what
    /// this connection carries and is already on the wire, so preferring it
    /// costs nothing and routes over a network that actually works.
    ///
    /// Falls back to the plain pick when the peer has announced nothing yet (its
    /// `NetworkHandles` is still in flight), which is where every peer starts.
    pub(super) fn route(&self, ip: Ipv6Addr) -> Option<PeerRoute> {
        // With one shared network there is nothing to choose between: the filter
        // below could only keep it or fall back to it, so the common case pays
        // nothing per packet for a guard that exists for multi-network peers.
        let network = if self.out_handles.len() < 2 {
            self.out_handles.keys().next()?.clone()
        } else {
            self.out_handles
                .keys()
                .filter(|n| {
                    self.active
                        .in_handles
                        .values()
                        .any(|announced| announced == *n)
                })
                .min()
                .or_else(|| self.out_handles.keys().min())?
                .clone()
        };
        let handle = self.out_handles.get(&network).copied().unwrap_or(0);
        Some(self.route_to(ip, network, handle))
    }

    /// The route over the current connection, tagged for `network` with `handle`.
    pub(super) fn route_to(&self, ip: Ipv6Addr, network: SmolStr, handle: u16) -> PeerRoute {
        PeerRoute {
            conn: self.active.conn.clone(),
            send_queue: self.active.send_queue.clone(),
            endpoint_id: self.endpoint_id,
            ipv6: ip,
            network,
            handle,
            link: Arc::clone(&self.active.link),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership;
    use crate::peers::table::PeerTable;
    use crate::peers::testing::{connected_pair, dial, loopback_endpoint};
    use iroh::Endpoint;
    use iroh::endpoint::{Connection, VarInt};
    use std::time::Duration;

    #[tokio::test]
    async fn same_direction_duplicates_converge_despite_opposite_registration_order() {
        let (server, client, s1, c1) = connected_pair().await;
        let (s2, c2) = dial(&server, &client).await;
        assert_ne!(s1.stable_id(), s2.stable_id());
        assert_ne!(c1.stable_id(), c2.stable_id());
        assert_connection_selection_converges(&server, &client, s1, c1, s2, c2).await;
    }

    #[tokio::test]
    async fn opposite_direction_duplicates_converge_despite_opposite_registration_order() {
        let (server, client, s1, c1) = connected_pair().await;
        let (c2, s2) = dial(&client, &server).await;
        assert_connection_selection_converges(&server, &client, s1, c1, s2, c2).await;
    }

    async fn assert_connection_selection_converges(
        server: &Endpoint,
        client: &Endpoint,
        s1: Connection,
        c1: Connection,
        s2: Connection,
        c2: Connection,
    ) {
        let server_table = PeerTable::new();
        let client_table = PeerTable::new();
        let server_ip = membership::derive_ipv6(&server.id());
        let client_ip = membership::derive_ipv6(&client.id());
        let expected_id = connection_selection_id(&s1).min(connection_selection_id(&s2));
        // Two networks race to register different physical connections. Each end
        // sees the very same connections, but in the opposite order. Do not yield
        // here: both selections happen before QUIC delivers either close frame.
        for (table, ip, id, conn, network) in [
            (&server_table, client_ip, client.id(), s1, "net-a"),
            (&client_table, server_ip, server.id(), c2, "net-b"),
            (&server_table, client_ip, client.id(), s2, "net-b"),
            (&client_table, server_ip, server.id(), c1, "net-a"),
        ] {
            table.add(ip, conn, id, network);
        }
        let server_conn = server_table.conn_for_ip(&client_ip).unwrap();
        let client_conn = client_table.conn_for_ip(&server_ip).unwrap();
        assert_eq!(connection_selection_id(&server_conn), expected_id);
        assert_eq!(connection_selection_id(&client_conn), expected_id);
        // Local stable_id values cannot be compared across endpoints. The TLS
        // exporter identifies the physical session identically at both ends.
        let session_id = |conn: &Connection| {
            let mut id = [0; 32];
            conn.export_keying_material(&mut id, b"rayfish/test/session-id", b"")
                .unwrap();
            id
        };
        assert_eq!(
            session_id(&server_conn),
            session_id(&client_conn),
            "both peers must select the same physical connection"
        );

        // Verify that the chosen routes actually carry data in both directions,
        // including the per-network tags (the two registration orders differ).
        server_table.set_inbound_handles(
            &client_ip,
            &server_conn,
            &client_table
                .outbound_handles(&server_ip)
                .into_iter()
                .map(|(net, handle)| (handle, net))
                .collect::<Vec<_>>(),
        );
        client_table.set_inbound_handles(
            &server_ip,
            &client_conn,
            &server_table
                .outbound_handles(&client_ip)
                .into_iter()
                .map(|(net, handle)| (handle, net))
                .collect::<Vec<_>>(),
        );
        for network in ["net-a", "net-b"] {
            for (sender, receiver, destination, source_id, receiving_conn) in [
                (
                    &server_table,
                    &client_table,
                    client_ip,
                    server.id(),
                    &client_conn,
                ),
                (
                    &client_table,
                    &server_table,
                    server_ip,
                    client.id(),
                    &server_conn,
                ),
            ] {
                let route = sender.route_on_network(&destination, network).unwrap();
                route
                    .conn
                    .send_datagram(crate::forward::tag_datagram(route.handle, b"ping"))
                    .unwrap();
                let packet =
                    tokio::time::timeout(Duration::from_secs(5), receiving_conn.read_datagram())
                        .await
                        .expect("selected connection carries data")
                        .unwrap();
                let (handle, payload) =
                    crate::forward::datagram_tag::untag_datagram(&packet).unwrap();
                assert_eq!(payload, b"ping");
                assert_eq!(
                    receiver.resolve_inbound(
                        &membership::derive_ipv6(&source_id),
                        receiving_conn,
                        handle
                    ),
                    Some(SmolStr::new(network))
                );
            }
        }
    }

    #[tokio::test]
    async fn three_connections_choose_one_global_minimum_for_every_registration_order() {
        let a = loopback_endpoint().await;
        let b = loopback_endpoint().await;
        let a_ip = membership::derive_ipv6(&a.id());
        let b_ip = membership::derive_ipv6(&b.id());
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for a_order in orders {
            for b_order in orders {
                // Mix both initiation directions, including two connections from
                // the same initiator. Every ordering at A is paired with every
                // ordering at B; fresh sessions avoid reusing closed losers.
                let (a0, b0) = dial(&a, &b).await;
                let (b1, a1) = dial(&b, &a).await;
                let (a2, b2) = dial(&a, &b).await;
                let a_conns = [a0, a1, a2];
                let b_conns = [b0, b1, b2];
                for i in 0..3 {
                    assert_eq!(
                        connection_selection_id(&a_conns[i]),
                        connection_selection_id(&b_conns[i])
                    );
                }
                let winner = (0..3)
                    .min_by_key(|&i| connection_selection_id(&a_conns[i]))
                    .unwrap();
                let a_table = PeerTable::new();
                let b_table = PeerTable::new();
                for i in 0..3 {
                    a_table.add(b_ip, a_conns[a_order[i]].clone(), b.id(), "net-a");
                    b_table.add(a_ip, b_conns[b_order[i]].clone(), a.id(), "net-a");
                }
                let a_selected = a_table.conn_for_ip(&b_ip).unwrap();
                let b_selected = b_table.conn_for_ip(&a_ip).unwrap();
                assert_eq!(
                    a_selected.stable_id(),
                    a_conns[winner].stable_id(),
                    "A order {a_order:?}, B order {b_order:?}"
                );
                assert_eq!(
                    b_selected.stable_id(),
                    b_conns[winner].stable_id(),
                    "A order {a_order:?}, B order {b_order:?}"
                );
                // Yield to QUIC so any queued close frames are delivered. A
                // table-only assertion could miss a winner the other end closed.
                for (sender, receiver) in [(&a_selected, &b_selected), (&b_selected, &a_selected)] {
                    sender
                        .send_datagram(bytes::Bytes::from_static(b"still connected"))
                        .unwrap();
                    let packet =
                        tokio::time::timeout(Duration::from_secs(5), receiver.read_datagram())
                            .await
                            .expect("global winner remains usable")
                            .unwrap();
                    assert_eq!(&packet[..], b"still connected");
                }
                a_selected.close(VarInt::from_u32(0), b"test done");
                b_selected.close(VarInt::from_u32(0), b"test done");
            }
        }
    }

    /// A process that dies cannot close its connection, so its peer still counts
    /// the connection as live when the next process dials in. The dead one must
    /// not win on its session ID, and both ends must agree on the new one.
    #[tokio::test]
    async fn a_new_connection_replaces_an_established_one_at_both_ends() {
        let (server, client, s1, c1) = connected_pair().await;
        let (s2, c2) = dial(&server, &client).await;
        // Only a new connection that loses on the ID shows the difference.
        let ((old_server, old_client), (new_server, new_client)) =
            if connection_selection_id(&s1) < connection_selection_id(&s2) {
                ((s1, c1), (s2, c2))
            } else {
                ((s2, c2), (s1, c1))
            };
        for (peer, old, new) in [
            (client.id(), old_server, new_server),
            (server.id(), old_client, new_client),
        ] {
            let ip = membership::derive_ipv6(&peer);
            let table = PeerTable::new();
            assert!(table.add(ip, old.clone(), peer, "net"));
            table.peers.get_mut(&ip).unwrap().active.installed -= DUPLICATE_DIAL_WINDOW;
            assert!(
                table.add(ip, new.clone(), peer, "net"),
                "the new connection must take over"
            );
            assert!(table.conn_is_current(&ip, new.stable_id()));
            assert!(new.close_reason().is_none());
            assert!(old.close_reason().is_some());
        }
    }

    #[tokio::test]
    async fn closed_winner_allows_reconnect_and_its_late_disconnect_preserves_replacement() {
        let (server, client, first, _c1) = connected_pair().await;
        let (second, _c2) = dial(&server, &client).await;
        let (lower, higher) = if connection_selection_id(&first) < connection_selection_id(&second)
        {
            (first, second)
        } else {
            (second, first)
        };
        let peer = client.id();
        let ip = membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        assert!(table.add(ip, lower.clone(), peer, "net-a"));
        lower.close(VarInt::from_u32(0), b"test disconnect");
        assert!(
            table.add(ip, higher.clone(), peer, "net-a"),
            "a dead connection cannot keep winning against live replacements"
        );
        assert!(
            table
                .remove_connection(&ip, Some(lower.stable_id()))
                .is_none()
        );
        assert!(table.conn_is_current(&ip, higher.stable_id()));
        assert_eq!(
            table.remove_connection(&ip, Some(higher.stable_id())),
            Some(vec![SmolStr::new("net-a")])
        );
        assert!(table.conn_for_ip(&ip).is_none());
    }
}
