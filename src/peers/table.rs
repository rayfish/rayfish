//! A peer has one entry however many networks it shares, and the entry goes
//! when the last network does.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use dashmap::DashSet;
use iroh::EndpointId;
use iroh::endpoint::Connection;
use smol_str::SmolStr;

use super::activity::now_ms;
use super::device_user_map::DeviceUserMap;
use super::entry::{EXIT_IPV4_REFUSED, EXIT_IPV4_SUPPORTED, LinkState, PeerEntry};
use super::route::{PeerRoute, SendQueue};
use crate::audit::AuditLog;
use crate::config::QuicEngine;
use crate::forward::fq_codel::Sender as FqSender;
use crate::{AsyncMutex, membership};

/// A `DashMap` using ahash instead of the default SipHash. Used for the
/// per-packet hot maps (routing table, conntrack, device→user resolution):
/// ahash is markedly faster for small keys while keeping a randomized seed, so
/// remote-controlled keys (peer IPs, flow tuples) can't be crafted to collide.
pub type FastDashMap<K, V> = dashmap::DashMap<K, V, ahash::RandomState>;

/// The data-plane routing table: virtual IP → peer, shared by every network.
///
/// Maps each peer's stable virtual IP (one per identity, identical across all
/// the networks that peer joins) to its [`PeerEntry`]. The forwarding loop in
/// `forward` reads a packet's destination IP off the TUN and calls
/// [`lookup_v4`](Self::lookup_v4) / [`lookup_v6`](Self::lookup_v6) to find the
/// connection to send it over.
///
/// There is a single `PeerTable` for the whole daemon, not one per network. A
/// peer is reachable iff we share at least one network with it. Since the
/// transport now uses a single mesh ALPN, a peer has exactly **one** QUIC
/// connection regardless of how many networks it shares with us — [`PeerEntry`]
/// holds that connection plus the set of networks encoded in its outbound-handle
/// map. Datagrams over
/// the shared connection are tagged with a small per-connection network handle
/// The outbound handles stay with the peer, while the inbound handles belong to
/// the active connection. Together they let the receiver recover which network
/// each datagram belongs to.
///
/// Backed by [`FastDashMap`] for lock-free concurrent reads from the forwarding hot
/// path while accept/reconnect tasks mutate it; cloning the table is cheap
/// (shared `Arc`s), so it is handed to every per-network task by value.
#[derive(Clone)]
pub struct PeerTable {
    /// Mesh IPv6 to peer. The only key: a peer's `200::/7` address is
    /// [`membership::derive_ipv6`] of its `EndpointId`, so an id resolves to its
    /// key with a hash and no side table. That is why the per-connection data
    /// reader needs nothing handed to it at spawn time: it knows the QUIC remote
    /// id, which is the address.
    pub(super) peers: Arc<FastDashMap<Ipv6Addr, PeerEntry>>,
    /// Optional append-only audit log. When present, registering a peer's first
    /// connection logs a `connect` event and dropping its last shared network
    /// logs a `disconnect` event. `None` in tests.
    audit: Option<Arc<AuditLog>>,
    /// Peers whose last mesh dial failed on the ALPN version gate (they run an
    /// incompatible mesh protocol). Node-wide: the mesh version is a per-node
    /// property, not per-network. Set by the dialer on an ALPN-mismatch failure,
    /// cleared automatically in [`Self::add`] on any successful (re)connection.
    /// `ray status` reads it to flag such peers instead of showing plain offline.
    version_incompatible: Arc<DashSet<EndpointId>>,
    /// Actual local TUN limit, shared with readers across TUN reattachments.
    local_mtu: Arc<AtomicU16>,
    engine: QuicEngine,
}

/// Where to send a `NetworkHandles` announcement. See
/// [`PeerTable::announce_target`].
pub(crate) struct AnnounceTarget {
    pub(crate) conn: Connection,
    pub(crate) lock: Arc<AsyncMutex<()>>,
}

/// Lowest free handle (≥ 1; `0` is reserved as "invalid") not already assigned
/// in `used`.
fn next_free_handle(used: &HashMap<SmolStr, u16>) -> u16 {
    (1u16..=u16::MAX)
        // Network handles change only on membership updates, not in the packet
        // path. Avoid allocating a temporary HashSet for that infrequent work;
        // this preserves the existing "lowest available handle" behavior.
        .find(|h| !used.values().any(|taken| taken == h))
        .unwrap_or(u16::MAX)
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerTable {
    /// Creates an empty table with no audit logging (used in tests).
    pub fn new() -> Self {
        Self {
            peers: Arc::new(FastDashMap::default()),
            audit: None,
            version_incompatible: Arc::new(DashSet::default()),
            local_mtu: Arc::new(AtomicU16::new(crate::tun::MIN_TUN_MTU)),
            engine: QuicEngine::Standalone,
        }
    }

    /// Creates an empty table that logs peer connect/disconnect events to the
    /// given audit log. The daemon constructs the table this way and clones it
    /// to every per-network task (clones share the same audit handle).
    pub fn with_audit(audit: Arc<AuditLog>) -> Self {
        Self {
            audit: Some(audit),
            ..Self::new()
        }
    }

    /// Selected at boot together with the endpoint transport configuration.
    pub(crate) fn with_engine(mut self, engine: QuicEngine) -> Self {
        self.engine = engine;
        self
    }

    /// Bytes waiting to leave on `conn`: QUIC's datagram send buffer plus any
    /// FQ-CoDel backlog for the peer's current connection.
    pub(crate) fn queued_bytes(&self, conn: &Connection) -> usize {
        let quic = crate::transport::datagram_send_buffer_size(self.engine)
            .saturating_sub(conn.datagram_send_buffer_space());
        let scheduled = self
            .peers
            .get(&membership::derive_ipv6(&conn.remote_id()))
            .filter(|e| e.active.matches(conn))
            .and_then(|e| match &e.active.send_queue {
                SendQueue::FqCodel(slot) => slot.get().map(FqSender::queued_bytes),
                SendQueue::Standalone(_) => None,
            })
            .unwrap_or(0);
        quic + scheduled
    }

    /// Receive limit advertised to peers and enforced before TUN delivery.
    pub fn local_mtu(&self) -> u16 {
        self.local_mtu.load(Ordering::Relaxed)
    }

    pub(crate) fn set_local_mtu(&self, mtu: u16) {
        self.local_mtu.store(mtu, Ordering::Relaxed);
    }

    fn update_current<R>(
        &self,
        ip: &Ipv6Addr,
        conn: &Connection,
        update: impl FnOnce(&mut PeerEntry) -> R,
    ) -> Option<R> {
        let mut entry = self.peers.get_mut(ip)?;
        entry.active.matches(conn).then(|| update(&mut entry))
    }

    /// Ignore stale announcements from replaced connections and constrain remote
    /// values to the IP packet sizes supported by this mesh protocol.
    pub(crate) fn note_receive_mtu(&self, peer_id: &EndpointId, conn: &Connection, mtu: u16) {
        self.update_current(&membership::derive_ipv6(peer_id), conn, |entry| {
            entry.active.link.receive_mtu.store(
                mtu.clamp(crate::tun::MIN_TUN_MTU, crate::tun::TUN_MTU),
                Ordering::Relaxed,
            );
        });
    }

    /// Flag `id` as running an incompatible mesh version (its last mesh dial hit
    /// the ALPN gate). Cleared automatically once the peer connects (see
    /// [`Self::add`]) or explicitly via [`Self::clear_incompatible`].
    pub fn mark_incompatible(&self, id: EndpointId) {
        self.version_incompatible.insert(id);
    }

    /// Clear the incompatible flag for `id` (e.g. a later dial failed for a
    /// different reason, so we can no longer attribute it to the version gate).
    pub fn clear_incompatible(&self, id: &EndpointId) {
        self.version_incompatible.remove(id);
    }

    /// Whether `id`'s last mesh dial failed on the version gate.
    pub fn is_incompatible(&self, id: &EndpointId) -> bool {
        self.version_incompatible.contains(id)
    }

    /// Registers the peer's shared connection and records that we share
    /// `network` with it. The connection is per-identity: if the peer already
    /// has an entry, `network` is unioned into its set and the stored connection
    /// is selected by the shared TLS session ID (lowest wins) when both come from
    /// concurrent dials, else the new one wins. A dead connection is always
    /// replaced; re-adding the selected connection is a no-op. Replacing a
    /// connection closes the old one so its task exits and cannot reclaim the
    /// route with a late control frame. Assigns an outbound handle for `network` if one isn't
    /// already held.
    ///
    /// Returns `true` if `conn` is genuinely new to the peer (first shared
    /// network, or a reconnect that replaced a different connection) — the
    /// caller uses this to decide whether to (re)announce the handle table.
    pub fn add(
        &self,
        ipv6: Ipv6Addr,
        conn: Connection,
        endpoint_id: EndpointId,
        network: &str,
    ) -> bool {
        let net = SmolStr::new(network);
        // Whether the peer had no prior entry at all (drives the audit connect
        // event) and whether the stored connection just became current (tells the
        // dial side to drive a fresh control demux, which owns the data reader).
        // Both are read from the entry's state *before* this add mutates it: an
        // `or_insert_with` seeded with the incoming connection would report
        // "unchanged" on a brand-new peer and the demux would never start.
        let first_ever;
        let conn_changed;
        {
            use dashmap::mapref::entry::Entry;
            let entry = self.peers.entry(ipv6);
            // Check after taking the entry lock. A replaced connection can have a
            // queued control frame already entering this method, but the close
            // marks every clone before that frame can acquire this lock.
            if conn.close_reason().is_some() {
                return false;
            }
            match entry {
                Entry::Occupied(mut o) => {
                    let e = o.get_mut();
                    first_ever = false;
                    conn_changed = e.install_connection(&conn, self.engine);
                    e.endpoint_id = endpoint_id;
                    if !e.out_handles.contains_key(&net) {
                        let h = next_free_handle(&e.out_handles);
                        e.out_handles.insert(net.clone(), h);
                    }
                }
                Entry::Vacant(v) => {
                    first_ever = true;
                    conn_changed = true;
                    v.insert(PeerEntry::new(
                        endpoint_id,
                        conn.clone(),
                        net.clone(),
                        self.engine,
                    ));
                }
            }
        }
        // A live connection just formed, so any prior version-incompatibility flag
        // is stale (the peer was updated / the ALPN now matches).
        self.version_incompatible.remove(&endpoint_id);
        if first_ever && let Some(audit) = &self.audit {
            audit.log_connect(ipv6, &endpoint_id.to_string());
        }
        conn_changed
    }

    /// The peer's mesh IPv6, resolved from its endpoint id. Used by the
    /// per-connection data reader (which knows only the QUIC remote id) to find
    /// the peer's routing entry.
    ///
    /// The address is a pure function of the id, so this is really a membership
    /// test: `None` until the peer is registered by the join handshake, which is
    /// the contract every caller relies on to tell a connected peer from a merely
    /// nameable one.
    pub fn ipv6_for_id(&self, peer_id: &EndpointId) -> Option<Ipv6Addr> {
        let ip = membership::derive_ipv6(peer_id);
        self.peers.contains_key(&ip).then_some(ip)
    }

    pub fn note_exit_ipv4_support(&self, peer: &EndpointId, conn: &Connection, supported: bool) {
        self.update_current(&membership::derive_ipv6(peer), conn, |entry| {
            entry.active.link.exit_ipv4.store(
                if supported {
                    EXIT_IPV4_SUPPORTED
                } else {
                    EXIT_IPV4_REFUSED
                },
                Ordering::Relaxed,
            );
        });
    }

    pub fn exit_ipv4_support(&self, ip: &Ipv6Addr) -> Option<bool> {
        self.peers.get(ip)?.active.link.exit_ipv4()
    }

    /// Record whether `peer_id` advertised idle-close support in its `MeshHello`
    /// (`features & FEATURE_IDLE_CLOSE`). Drives whether the per-connection idle
    /// timer is allowed to close this link.
    pub fn note_idle_support_by_id(
        &self,
        peer_id: &EndpointId,
        conn: &Connection,
        supported: bool,
    ) {
        self.update_current(&membership::derive_ipv6(peer_id), conn, |entry| {
            entry.active.supports_idle_close = supported;
        });
    }

    /// Whether `peer_id` understands the idle close code. `false` when the peer is
    /// unknown or never advertised it, so an unregistered or pre-feature peer is
    /// never idle-closed.
    pub fn supports_idle_close(&self, peer_id: &EndpointId, conn: &Connection) -> bool {
        self.peers
            .get(&membership::derive_ipv6(peer_id))
            .filter(|e| e.active.matches(conn))
            .is_some_and(|e| e.active.supports_idle_close)
    }

    /// The shared state of `peer_id`'s connection `conn`. `None` if the peer is
    /// not registered on it.
    pub(super) fn link_of(
        &self,
        peer_id: &EndpointId,
        conn: &Connection,
    ) -> Option<Arc<LinkState>> {
        self.peers
            .get(&membership::derive_ipv6(peer_id))
            .filter(|e| e.active.matches(conn))
            .map(|e| Arc::clone(&e.active.link))
    }

    /// Time remaining until `peer_id`'s connection has been idle for `idle`
    /// (`Duration::ZERO` once it already has). `None` if the peer is not registered.
    /// Lets a per-connection idle timer sleep exactly the right amount and re-check
    /// on wake without reaching into the activity clock's internals.
    pub fn idle_remaining(
        &self,
        peer_id: &EndpointId,
        conn: &Connection,
        idle: Duration,
    ) -> Option<Duration> {
        let link = self.link_of(peer_id, conn)?;
        let elapsed_ms = now_ms().saturating_sub(link.last_active.load(Ordering::Relaxed));
        let idle_ms = idle.as_millis() as u64;
        Some(Duration::from_millis(idle_ms.saturating_sub(elapsed_ms)))
    }

    /// Resolve an inbound datagram tagged with `handle` from the peer at mesh
    /// IPv6 `ip` to its arrival network, enforcing the in-band reachability wall
    /// in one lock pass: returns `Some` only when the peer is known, the handle
    /// maps to a network the peer announced, **and** our own shared-network set
    /// with this peer currently contains that network. An unknown peer/handle or
    /// a network we don't share drops the datagram (`None`).
    ///
    /// `ip` is the peer's [`membership::derive_ipv6`], which the caller derives
    /// once per connection so the per-datagram path does no hashing.
    pub fn resolve_inbound(
        &self,
        ip: &Ipv6Addr,
        conn: &Connection,
        handle: u16,
    ) -> Option<SmolStr> {
        let e = self.peers.get(ip)?;
        if !e.active.matches(conn) {
            return None;
        }
        let network = e.active.in_handles.get(&handle)?;
        if !e.out_handles.contains_key(network) {
            return None;
        }
        // Reset the idle timer on the same entry we already hold, so a valid
        // inbound datagram counts as activity with no extra lookup. Stamped only
        // past the reachability wall above, so spoofed or out-of-network traffic
        // can't hold an otherwise-idle connection open.
        e.active.link.touch();
        Some(network.clone())
    }

    /// Resolves a mesh IPv6 destination to a [`PeerRoute`], or `None` if no peer
    /// with that address shares a live connection with us. This is the outbound
    /// hot path's lookup.
    pub fn lookup_v6(&self, ip: &Ipv6Addr) -> Option<PeerRoute> {
        self.peers.get(ip).and_then(|e| e.route(*ip))
    }

    /// Route to the peer holding mesh IPv6 `ip`, pinned to a specific `network`
    /// (rather than [`route`](PeerEntry::route)'s lexically-smallest shared one).
    /// Used by exit-node client routing, which must tag the datagram with the exit
    /// network's handle so the exit peer attributes it to the network whose
    /// allow-list permits us. `None` if the peer isn't connected on `network`.
    pub fn route_on_network(&self, ip: &Ipv6Addr, network: &str) -> Option<PeerRoute> {
        let e = self.peers.get(ip)?;
        let handle = *e.out_handles.get(network)?;
        Some(e.route_to(*ip, SmolStr::new(network), handle))
    }

    /// Resolve the network an inbound datagram belongs to from the peer's mesh
    /// IPv6 and the `u16` handle the peer stamped on it (looked up in the peer's
    /// announced inbound table). `None` if the peer or handle is unknown.
    #[cfg(test)]
    pub fn inbound_network_v6(&self, ip: &Ipv6Addr, handle: u16) -> Option<SmolStr> {
        self.peers
            .get(ip)
            .and_then(|e| e.active.in_handles.get(&handle).cloned())
    }

    /// Replace a peer's inbound decode table from its announced `NetworkHandles`.
    /// `entries` is `(handle, network)` pairs.
    ///
    /// Also the one place the two views of "what we share" can be compared, so a
    /// network we still hold the peer in and the peer no longer claims is
    /// reported here, once per announcement, rather than per dropped packet. See
    /// [`PeerEntry::route`] for what the disagreement does.
    fn replace_inbound_handles(e: &mut PeerEntry, table: HashMap<u16, SmolStr>) {
        let stale: Vec<&str> = e
            .out_handles
            .keys()
            .filter(|n| !table.values().any(|announced| announced == *n))
            .map(|n| n.as_str())
            .collect();
        if !stale.is_empty() {
            tracing::info!(
                peer = %e.endpoint_id.fmt_short(),
                networks = ?stale,
                "peer no longer shares these networks with us; routing over the ones \
                 it still holds"
            );
        }
        e.active.in_handles = table;
    }

    /// Replace the inbound handle table only when the announcement arrived on
    /// the connection currently used for this peer. A late announcement from a
    /// superseded connection must not change how datagrams on the live one are
    /// decoded.
    pub fn set_inbound_handles(
        &self,
        ip: &Ipv6Addr,
        conn: &Connection,
        entries: &[(u16, SmolStr)],
    ) {
        let table: HashMap<u16, SmolStr> = entries.iter().cloned().collect();
        self.update_current(ip, conn, |entry| {
            Self::replace_inbound_handles(entry, table);
        });
    }

    /// Our outbound handle table for a peer as `(network, handle)` pairs, to send
    /// the peer in a `NetworkHandles` announcement (the peer stores it as its
    /// inbound decode table).
    pub fn outbound_handles(&self, ip: &Ipv6Addr) -> Vec<(SmolStr, u16)> {
        self.peers
            .get(ip)
            .map(|e| e.out_handles.iter().map(|(n, h)| (n.clone(), *h)).collect())
            .unwrap_or_default()
    }

    /// The selected connection to `ip` and the lock that orders our handle
    /// announcements on it.
    pub(crate) fn announce_target(&self, ip: &Ipv6Addr) -> Option<AnnounceTarget> {
        self.peers.get(ip).map(|e| AnnounceTarget {
            conn: e.active.conn.clone(),
            lock: Arc::clone(&e.active.announce),
        })
    }

    /// The `u16` handle we stamp on datagrams to `ip` for `network`, if assigned.
    /// Used to announce a single network's handle to the peer after we start
    /// sharing it (the announcement is per-network, not a full snapshot, so
    /// networks are added to the peer's decode table incrementally).
    pub fn out_handle(&self, ip: &Ipv6Addr, network: &str) -> Option<u16> {
        self.peers
            .get(ip)
            .and_then(|e| e.out_handles.get(network).copied())
    }

    /// Resolve a roster identity to the live connection we hold for that device.
    /// The roster names a paired peer by its *user* identity while this table is
    /// keyed on the transport (device) id, so try the identity directly and then
    /// every device mapped to it. Returns the peer's addresses with its connection.
    pub fn connected_device_for(
        &self,
        identity: &EndpointId,
        device_user_map: &DeviceUserMap,
    ) -> Option<(Ipv6Addr, Connection)> {
        let by_id = |id: &EndpointId| {
            let ip = membership::derive_ipv6(id);
            let e = self.peers.get(&ip)?;
            Some((ip, e.active.conn.clone()))
        };
        by_id(identity).or_else(|| {
            device_user_map
                .devices_for(identity)
                .into_iter()
                .find_map(|dev| by_id(&dev))
        })
    }

    /// Add `network` to the shared set of a peer we already hold a live connection
    /// to, assigning it an outbound handle. Returns the handle if this call added
    /// the network (so the caller announces it), `None` if the peer has no entry
    /// or already shared the network.
    ///
    /// Repairs the ordering hole between the handshake and the roster: a peer's
    /// `MeshHello` for a network is only registered if that network's roster
    /// already lists the sender ([`handle_member_hello`]), so a hello that lands
    /// while the roster is still converging (a restart, a fresh join) leaves the
    /// connection carrying a network the peer table doesn't know about. Nothing
    /// else repairs that: the entry is only rebuilt by a fresh dial, and until
    /// then `resolve_inbound` drops the network's datagrams and `ray status`
    /// reports the peer `Idle` on it while it is plainly connected on another.
    ///
    /// [`handle_member_hello`]: crate::daemon::mesh
    pub fn attach_network(&self, ip: &Ipv6Addr, network: &str) -> Option<u16> {
        let net = SmolStr::new(network);
        let mut e = self.peers.get_mut(ip)?;
        if e.out_handles.contains_key(&net) {
            return None;
        }
        let handle = next_free_handle(&e.out_handles);
        e.out_handles.insert(net, handle);
        Some(handle)
    }

    /// Merge one `(handle → network)` mapping into a peer's inbound decode table,
    /// keyed by the peer's endpoint id. Upsert (not replace), so announcing one
    /// network's handle doesn't clobber the decode entries for the peer's other
    /// shared networks. A stale entry for a network we no longer share is harmless
    /// (the reachability check in `resolve_inbound` drops its datagrams).
    pub fn add_inbound_handle_by_id(
        &self,
        peer_id: &EndpointId,
        conn: &Connection,
        handle: u16,
        network: SmolStr,
    ) {
        self.update_current(&membership::derive_ipv6(peer_id), conn, |entry| {
            entry.active.in_handles.insert(handle, network);
        });
    }

    /// Resolve an authenticated mesh source IP to its transport identity.
    /// The ingress anti-spoof check guarantees that IP belongs to the peer.
    /// Transport handles are not an authorization scope.
    pub fn identity_for_ip(&self, ip: &Ipv6Addr) -> Option<EndpointId> {
        self.peers.get(ip).map(|e| e.endpoint_id)
    }

    /// True if we currently share `network` with the peer at mesh IPv6 `ip`. The
    /// in-band reachability check for inbound datagrams: a datagram tagged for a
    /// network we don't share with this peer is dropped.
    pub fn shares_network_v6(&self, ip: &Ipv6Addr, network: &str) -> bool {
        self.peers
            .get(ip)
            .map(|e| e.out_handles.contains_key(network))
            .unwrap_or(false)
    }

    /// The shared connection to a peer identified by mesh IPv6, if any.
    pub fn conn_for_ip(&self, ip: &Ipv6Addr) -> Option<Connection> {
        self.peers.get(ip).map(|e| e.active.conn.clone())
    }

    /// Removes the peer entirely (all networks + connection). Used for identity
    /// rotation and full roster removal.
    pub fn remove(&self, ip: &Ipv6Addr) {
        let removed = self.peers.remove(ip);
        if let (Some((_, entry)), Some(audit)) = (removed, &self.audit) {
            audit.log_disconnect(*ip, &entry.endpoint_id.to_string());
        }
    }

    /// Atomically remove the connection named by a disconnect event and return
    /// its networks. A delayed event for a replaced connection cannot remove the
    /// new route, even if registration races with this operation.
    pub fn remove_connection(
        &self,
        ip: &Ipv6Addr,
        stable_id: Option<usize>,
    ) -> Option<Vec<SmolStr>> {
        let (_, entry) = self.peers.remove_if(ip, |_, e| {
            stable_id.is_none_or(|id| e.active.conn.stable_id() == id)
        })?;
        if let Some(audit) = &self.audit {
            audit.log_disconnect(*ip, &entry.endpoint_id.to_string());
        }
        Some(entry.out_handles.into_keys().collect())
    }

    /// Stops sharing `network` with a peer. The peer entry (and its connection)
    /// is dropped only once it shares no network at all — so losing the `dev`
    /// membership doesn't unroute a peer still reachable via `db`. Returns the
    /// peer's connection **iff** this removed its last shared network (so the
    /// caller can close the now-unused connection); `None` otherwise.
    pub fn remove_peer_from_network(&self, ip: &Ipv6Addr, network: &str) -> Option<Connection> {
        // One locked pass: a separate check and removal would let a concurrent
        // `add` keep the entry while its connection is still handed back to close.
        let (_, entry) = self.peers.remove_if_mut(ip, |_, e| {
            e.out_handles.remove(network);
            e.out_handles.is_empty()
        })?;
        if let Some(audit) = &self.audit {
            audit.log_disconnect(*ip, &entry.endpoint_id.to_string());
        }
        Some(entry.active.conn)
    }

    /// True if the stored connection for the peer at `ip` is the one identified
    /// by `stable_id`. Lets a disconnect consumer tell a live connection from a
    /// stale one before acting on a whole-peer removal.
    #[cfg(test)]
    pub fn conn_is_current(&self, ip: &Ipv6Addr, stable_id: usize) -> bool {
        self.peers
            .get(ip)
            .map(|e| e.active.conn.stable_id() == stable_id)
            .unwrap_or(false)
    }

    /// One connection per peer, for global broadcasts.
    pub fn all_connections(&self) -> Vec<(Ipv6Addr, Connection)> {
        self.peers
            .iter()
            .map(|e| (*e.key(), e.active.conn.clone()))
            .collect()
    }

    /// Stops sharing `network` with every peer. Returns the IPs of peers left
    /// sharing no network (fully removed), each paired with its connection so the
    /// caller can close links that are now entirely unused.
    pub fn remove_by_network(&self, network: &str) -> Vec<(Ipv6Addr, Connection)> {
        let mut removed = Vec::new();
        self.peers.retain(|ip, e| {
            e.out_handles.remove(network);
            if e.out_handles.is_empty() {
                removed.push((*ip, e.active.conn.clone()));
                // A peer losing its last shared network is a full disconnect, so
                // audit it here too (matching `remove`/`remove_peer_from_network`);
                // the audit contract is one `disconnect` per peer that fully drops.
                if let Some(audit) = &self.audit {
                    audit.log_disconnect(*ip, &e.endpoint_id.to_string());
                }
                false
            } else {
                true
            }
        });
        removed
    }

    /// The identity + IP of every peer we currently share `network` with.
    pub fn peers_for_network(&self, network: &str) -> Vec<(EndpointId, Ipv6Addr)> {
        self.peers
            .iter()
            .filter(|e| e.out_handles.contains_key(network))
            .map(|e| (e.endpoint_id, *e.key()))
            .collect()
    }

    /// Like [`peers_for_network`](Self::peers_for_network) but also yields the
    /// peer's shared connection (e.g. for per-network control broadcasts). Since
    /// the connection is per-identity, the returned connection carries every
    /// network that peer shares, not just `network`.
    pub fn peers_for_network_with_conn(
        &self,
        network: &str,
    ) -> Vec<(EndpointId, Ipv6Addr, Connection)> {
        self.peers
            .iter()
            .filter(|e| e.out_handles.contains_key(network))
            .map(|e| (e.endpoint_id, *e.key(), e.active.conn.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::testing::{connected_pair, dial};
    use iroh::endpoint::VarInt;

    #[test]
    fn test_peer_table_empty_lookup() {
        let table = PeerTable::new();
        assert!(
            table
                .lookup_v6(&Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 1))
                .is_none()
        );
    }

    #[tokio::test]
    async fn add_reports_first_connection_as_new_so_reader_spawns() {
        // Regression: the *first* registration of a brand-new peer must return
        // `true` (connection changed) so the dial side drives a fresh control
        // demux (which spawns the single data reader). The old placeholder-seeded
        // check returned `false` here, leaving the peer with no reader -> 100%
        // inbound loss.
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();

        assert!(
            table.add(ipv6, conn.clone(), peer, "n1"),
            "first add of a new peer must report the connection as new"
        );
        // Same connection, a second shared network: one reader already serves it,
        // so this must NOT report a new connection (no duplicate reader).
        assert!(
            !table.add(ipv6, conn.clone(), peer, "n2"),
            "re-adding the same connection for another network must not respawn"
        );
        // Both networks route over the one connection.
        let route = table.lookup_v6(&ipv6).expect("peer routable");
        assert_eq!(route.conn.stable_id(), conn.stable_id());
    }

    #[tokio::test]
    async fn attach_network_admits_a_network_the_handshake_missed() {
        // A peer's `MeshHello` for "n2" is only registered if n2's roster already
        // lists the sender, so a hello that arrives mid-reconverge leaves the
        // connection carrying a network the table doesn't know. Reconverge repairs
        // it with `attach_network` once the roster names the peer.
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        table.add(ipv6, conn.clone(), peer, "n1");

        // Before the repair the peer is invisible on n2 (this is what shows as
        // `Idle` in `ray status` while it is Active on n1).
        assert!(table.peers_for_network_with_conn("n2").is_empty());

        let handle = table
            .attach_network(&ipv6, "n2")
            .expect("attaching an unshared network assigns a handle");
        assert_eq!(table.peers_for_network_with_conn("n2").len(), 1);
        assert_eq!(table.out_handle(&ipv6, "n2"), Some(handle));
        // n1 keeps its own distinct handle: the repair must not collide with or
        // clobber the networks already negotiated on this connection.
        assert_ne!(table.out_handle(&ipv6, "n1"), Some(handle));
        assert_eq!(table.peers_for_network_with_conn("n1").len(), 1);

        // Idempotent: a later reconverge re-running the repair changes nothing.
        assert_eq!(table.attach_network(&ipv6, "n2"), None);
        assert_eq!(table.out_handle(&ipv6, "n2"), Some(handle));
        // A peer we hold no connection to cannot be attached.
        let absent = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0x9999);
        assert_eq!(table.attach_network(&absent, "n2"), None);
    }

    #[tokio::test]
    async fn receive_mtu_tracks_announcements_and_resets_on_reconnect() {
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ip = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        table.add(ip, conn.clone(), peer, "net");
        let route = table.lookup_v6(&ip).unwrap();
        assert_eq!(route.receive_mtu(), 1280);
        table.note_receive_mtu(&peer, &conn, 1500);
        assert_eq!(route.receive_mtu(), 1500);
        table.note_receive_mtu(&peer, &conn, 0);
        assert_eq!(route.receive_mtu(), 1280);
        table.note_receive_mtu(&peer, &conn, u16::MAX);
        assert_eq!(route.receive_mtu(), 1500);
        table.add(ip, conn.clone(), peer, "another");
        assert_eq!(
            table
                .route_on_network(&ip, "another")
                .unwrap()
                .receive_mtu(),
            1500
        );

        // The table normally receives the same identity on a new connection.
        // A second test connection supplies a different stable id here.
        let (_srv2, _cli2, replacement, _client2) = connected_pair().await;
        conn.close(VarInt::from_u32(0), b"test reconnect");
        table.add(ip, replacement.clone(), peer, "net");
        let route = table.lookup_v6(&ip).unwrap();
        assert_eq!(route.receive_mtu(), 1280);
        table.note_receive_mtu(&peer, &conn, 1500);
        assert_eq!(
            route.receive_mtu(),
            1280,
            "stale connection cannot raise the limit"
        );
        table.note_receive_mtu(&peer, &replacement, 1400);
        assert_eq!(route.receive_mtu(), 1400);
    }

    #[tokio::test]
    async fn attach_network_reopens_the_reachability_wall_for_that_network() {
        // The missing network is not cosmetic: `resolve_inbound` drops every
        // datagram tagged with a network the peer entry does not list, so an
        // unrepaired entry silently blackholes that network's traffic.
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        table.add(ipv6, conn.clone(), peer, "n1");
        // The peer announced its handle for n2; we just never joined it to the
        // entry's shared set.
        table.add_inbound_handle_by_id(&peer, &conn, 7, SmolStr::new("n2"));

        assert_eq!(
            table.resolve_inbound(&ipv6, &conn, 7),
            None,
            "n2 datagrams must be dropped while the entry does not share n2"
        );

        table.attach_network(&ipv6, "n2");
        assert_eq!(
            table.resolve_inbound(&ipv6, &conn, 7),
            Some(SmolStr::new("n2")),
            "after the repair the same datagram must be accepted on n2"
        );
    }

    /// A network the peer has left but we still hold it in must not be the one
    /// we tag datagrams with: the peer drops anything tagged with a network it
    /// does not share, so the stale name black-holes a peer we have a working
    /// network with. Lexical order is what makes this reachable in practice —
    /// the stale name only has to sort first.
    #[tokio::test]
    async fn route_skips_a_network_the_peer_no_longer_announces() {
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        table.add(ipv6, conn.clone(), peer, "aaa");
        table.add(ipv6, conn.clone(), peer, "zzz");

        // The peer's announcement carries only zzz: it left aaa without us
        // hearing about it (offline, or we are aaa's coordinator so nothing else
        // ever corrects our roster).
        table.set_inbound_handles(&ipv6, &conn, &[(1, SmolStr::new("zzz"))]);

        let route = table.lookup_v6(&ipv6).expect("peer is reachable");
        assert_eq!(route.network, "zzz");
        assert_eq!(route.handle, table.out_handle(&ipv6, "zzz").unwrap());
        // The v6 address of the same peer routes the same way.
        assert_eq!(table.lookup_v6(&ipv6).unwrap().network, "zzz");
    }

    #[tokio::test]
    async fn route_keeps_the_lexical_pick_when_the_peer_agrees_or_is_silent() {
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        table.add(ipv6, conn.clone(), peer, "aaa");
        table.add(ipv6, conn.clone(), peer, "zzz");

        // Nothing announced yet (the handshake is still in flight): the plain
        // pick stands, so a fresh connection routes from its first packet.
        assert_eq!(table.lookup_v6(&ipv6).unwrap().network, "aaa");

        // Peer agrees on both: unchanged, and stable across lookups.
        table.set_inbound_handles(
            &ipv6,
            &conn,
            &[(1, SmolStr::new("aaa")), (2, SmolStr::new("zzz"))],
        );
        assert_eq!(table.lookup_v6(&ipv6).unwrap().network, "aaa");
    }

    #[tokio::test]
    async fn idle_support_capability_and_last_active_lookup() {
        let (_srv, _cli, conn, _client_side) = connected_pair().await;
        let peer = conn.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();

        // Unknown peer: not idle-close-capable, and no activity clock to watch.
        assert!(!table.supports_idle_close(&peer, &conn));
        assert!(table.link_of(&peer, &conn).is_none());

        assert!(table.add(ipv6, conn.clone(), peer, "n1"));

        // Registered but has not announced its capability yet: default is
        // "unsupported" so we never idle-close a peer before it advertises.
        assert!(!table.supports_idle_close(&peer, &conn));
        assert!(table.link_of(&peer, &conn).is_some());

        table.note_idle_support_by_id(&peer, &conn, true);
        assert!(table.supports_idle_close(&peer, &conn));

        table.note_idle_support_by_id(&peer, &conn, false);
        assert!(!table.supports_idle_close(&peer, &conn));
    }

    #[tokio::test]
    async fn add_reports_reconnect_as_new() {
        // A reconnect installs a different QUIC connection (new stable id) to the
        // same peer identity: `add` must report it new so the stale reader is
        // replaced.
        let (server, client, conn1, _c1) = connected_pair().await;
        let peer = conn1.remote_id();
        let ipv6 = crate::membership::derive_ipv6(&peer);
        let table = PeerTable::new();
        assert!(table.add(ipv6, conn1.clone(), peer, "n1"));
        table.note_idle_support_by_id(&peer, &conn1, true);
        table.set_inbound_handles(&ipv6, &conn1, &[(7, SmolStr::new("n1"))]);
        let old_activity = table
            .link_of(&peer, &conn1)
            .expect("the first connection has an activity clock");

        // Second, distinct connection to the same server identity.
        let (conn2, _c2) = dial(&server, &client).await;
        assert_ne!(conn1.stable_id(), conn2.stable_id(), "distinct connections");
        conn1.close(VarInt::from_u32(0), b"test reconnect");
        assert!(
            table.add(ipv6, conn2.clone(), peer, "n1"),
            "a reconnect (different connection) must report the connection as new"
        );
        assert_eq!(
            table.lookup_v6(&ipv6).unwrap().conn.stable_id(),
            conn2.stable_id()
        );
        assert!(
            conn1.close_reason().is_some(),
            "replacing a connection must close its task"
        );
        assert!(!table.supports_idle_close(&peer, &conn2));
        assert_eq!(table.inbound_network_v6(&ipv6, 7), None);
        let new_activity = table
            .link_of(&peer, &conn2)
            .expect("the replacement has an activity clock");
        assert!(!Arc::ptr_eq(&old_activity, &new_activity));

        // A delayed handshake from the connection that conn2 replaced must not
        // reclaim the route. That split the control and data planes: a Pong sent
        // on conn2 still arrived while TUN replies were sent into conn1.
        assert!(
            !table.add(ipv6, conn1.clone(), peer, "n1"),
            "a superseded connection must stay superseded"
        );
        assert_eq!(
            table.lookup_v6(&ipv6).unwrap().conn.stable_id(),
            conn2.stable_id()
        );

        table.set_inbound_handles(&ipv6, &conn2, &[(7, SmolStr::new("n1"))]);
        table.set_inbound_handles(&ipv6, &conn1, &[(9, SmolStr::new("n1"))]);
        assert_eq!(table.inbound_network_v6(&ipv6, 7), Some(SmolStr::new("n1")));
        assert_eq!(table.inbound_network_v6(&ipv6, 9), None);
    }

    #[tokio::test]
    async fn peer_reader_delivers_inbound_datagram_to_tun() {
        use crate::firewall::{FirewallConfig, SharedFirewall};
        use crate::forward::{ForwardCtx, spawn_peer_reader, tag_datagram};
        use crate::stats::ForwardMetrics;
        use bytes::Bytes;
        use std::time::Duration;
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        // R receives, S sends. Establish a real connection; `conn_r` is R's side.
        let (_srv, _cli, conn_r, conn_s) = connected_pair().await;
        let s_id = conn_r.remote_id();
        let s_ipv6 = crate::membership::derive_ipv6(&s_id);
        let r_ipv6 = crate::membership::derive_ipv6(&conn_s.remote_id());

        // Register S in R's table for "net" and teach R that S's tag 1 = "net".
        let peers = PeerTable::new();
        peers.add(s_ipv6, conn_r.clone(), s_id, "net");
        peers.add_inbound_handle_by_id(&s_id, &conn_r, 1, SmolStr::new("net"));

        let (tun_tx, mut tun_rx) = mpsc::channel::<Bytes>(8);
        let ctx = ForwardCtx {
            firewall: SharedFirewall::new(FirewallConfig::default()),
            tun_tx: Arc::new(arc_swap::ArcSwap::new(Arc::new(tun_tx))),
            token: CancellationToken::new(),
            stats: Arc::new(ForwardMetrics::default()),
            device_user_map: DeviceUserMap::new(),
            exit: crate::exit_node::ExitContext::default(),
        };
        spawn_peer_reader(conn_r.clone(), s_id, peers.clone(), ctx);

        // S sends a tagged ICMPv6 echo from its own mesh IP: default firewall
        // allows inbound ICMP, and the source matches S's assigned IP so the
        // anti-spoof check passes. The reader must untag, resolve the network via
        // the handle, and write the raw IP packet (tag stripped) to the TUN.
        let icmp = icmp6_echo_packet(s_ipv6, r_ipv6);
        conn_s
            .send_datagram(tag_datagram(1, &icmp))
            .expect("send datagram");

        let got = tokio::time::timeout(Duration::from_secs(5), tun_rx.recv())
            .await
            .expect("reader forwarded a datagram before timeout")
            .expect("tun channel stayed open");
        assert_eq!(
            &got[..],
            &icmp[..],
            "TUN packet must be the untagged IP packet"
        );
    }

    /// Minimal IPv6/ICMPv6 echo-request packet from `src` to `dst`, enough for
    /// `firewall::parse_packet_info` (version, next header 58, src/dst) and the
    /// seeded inbound `allow icmp` rule, which covers ICMPv6 as well as ICMPv4.
    fn icmp6_echo_packet(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60; // IPv6, traffic class 0
        p[5] = 8; // payload length: the ICMPv6 header below
        p[6] = 58; // next header = ICMPv6
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40] = 128; // ICMPv6 type = echo request
        p
    }

    #[test]
    fn next_free_handle_skips_zero_and_taken() {
        let mut used = HashMap::new();
        assert_eq!(next_free_handle(&used), 1);
        used.insert(SmolStr::new("a"), 1u16);
        used.insert(SmolStr::new("b"), 2u16);
        assert_eq!(next_free_handle(&used), 3);
        used.insert(SmolStr::new("d"), 4u16);
        // 3 is free even though 4 is taken.
        assert_eq!(next_free_handle(&used), 3);
    }
}
