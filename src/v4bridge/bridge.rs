//! A bridged port accepts only on the mesh address, and closes when its IPv4
//! listener does.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::host_address::{HostV4, host_v4_addrs, pick_host_v4};
use super::listen_events;
use super::socket_table::bridgeable_ports;
use crate::forward::{self};
use crate::listener::{accept_retrying, bind_listener};

/// How often the host's listening sockets are re-enumerated where nothing
/// reports a change. A service can start long after `ray up`, so this cannot be
/// a one-shot at activation, and with no notification to wait on the interval
/// is also the worst case for how late the bridge can be. On macOS a rescan
/// spawns `netstat`, which is why it is seconds and not sub-second.
const RESCAN_INTERVAL: Duration = Duration::from_secs(15);

/// The same, on a host where [`listen_events`] reports changes as they happen.
///
/// It is a backstop and not the mechanism: the events carry the latency, and
/// this only bounds how long a missed one can go unnoticed. Something has to,
/// because the ways it can be missed are all silent, and both directions are
/// invisible until someone tries the port. A dropped open leaves a service
/// unreachable exactly as it was before any of this existed; a dropped close
/// leaves us holding a port whose service has moved to an address we cannot
/// reach, which is worse than not bridging it at all.
const BACKSTOP_INTERVAL: Duration = Duration::from_secs(300);

/// How long to let a burst of listen events settle before rescanning. Restarting
/// a service is a close and an open, and binding the mesh address in front of it
/// is a third event of our own; one scan answers all of them.
const EVENT_SETTLE: Duration = Duration::from_millis(200);

/// How long a connection to the local service may take before the bridged
/// connection is dropped.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the supervisor knows about one candidate port.
enum PortState {
    /// A listener is up on the mesh address; cancelling the token stops it.
    Bound(CancellationToken),
    /// The bind failed (something else holds the address, most likely). Retried
    /// on the next rescan, but only logged the first time.
    Failed,
}

/// Bridges the host's IPv4-only listeners onto one mesh address. Its lifetime
/// is the data plane's: the address it binds goes down with the TUN.
pub struct V4Bridge {
    v6: Ipv6Addr,
    ssh_port: Option<u16>,
    state: Arc<V4BridgeState>,
}

/// What a running bridge is doing, for `ray v4-bridge`: the address bridged
/// connections dial from, which is the source a bridged service sees, and the
/// ports held on the mesh address. Written by the bridge's own scan loop, so it
/// reads what the bridge uses rather than a second guess at it.
#[derive(Default)]
pub struct V4BridgeState {
    host: Arc<HostV4>,
    ports: ArcSwap<BTreeSet<u16>>,
}

impl V4BridgeState {
    /// The host address bridged connections dial, or `None` before the first
    /// scan and on a host with no IPv4 address but loopback.
    pub fn host_v4(&self) -> Option<Ipv4Addr> {
        self.host.get()
    }

    /// The ports bound on the mesh address, ascending.
    pub fn ports(&self) -> Vec<u16> {
        self.ports.load().iter().copied().collect()
    }
}

impl V4Bridge {
    pub fn new(v6: Ipv6Addr) -> Self {
        Self {
            v6,
            ssh_port: None,
            state: Arc::default(),
        }
    }

    /// The live state of this bridge once spawned.
    pub fn state(&self) -> Arc<V4BridgeState> {
        Arc::clone(&self.state)
    }

    #[cfg(any(target_os = "macos", all(unix, test)))]
    pub(crate) fn with_ssh_port(mut self, port: u16) -> Self {
        self.ssh_port = Some(port);
        self
    }

    /// Start the rescan supervisor. Runs until `token` is cancelled, which also
    /// stops every listener it opened (they hold child tokens).
    pub fn spawn(self, token: CancellationToken) {
        tokio::spawn(async move {
            // A host that will tell us when its listeners change; `None` leaves
            // this on its timer alone.
            let mut events = listen_events::watch(&token);
            let mut ports: HashMap<u16, PortState> = HashMap::new();
            // Whether the last pass found no IPv4 address to dial, so the
            // reason is logged once per stretch rather than every scan.
            let mut no_host = false;
            loop {
                // The ports we hold on the mesh address, so the enumeration can
                // tell our own listeners from a service's.
                let ours = bound(&ports);
                let ssh_port = self.ssh_port.unwrap_or_else(forward::ssh_port);
                // Reading `/proc/net/tcp*` (or running `netstat`) blocks, and
                // so does listing the host's addresses.
                let v6 = self.v6;
                let scan = tokio::task::spawn_blocking(move || {
                    let found = bridgeable_ports(v6, &ours, ssh_port);
                    (found, pick_host_v4(host_v4_addrs()))
                })
                .await;
                let found = match scan {
                    Ok((found, host)) => {
                        self.state.host.set(host);
                        if host.is_none() && !no_host {
                            info!(
                                "v4 bridge: this host has no IPv4 address but loopback, \
                                 so there is nothing to bridge to"
                            );
                        }
                        no_host = host.is_none();
                        with_upstream(found, host)
                    }
                    Err(_) => None,
                };
                match found {
                    Some(found) => self.reconcile(&found, &mut ports, &token),
                    // Nothing readable here (an unsupported host, or a listing
                    // we could not parse). Bridge nothing and stay quiet: a
                    // wrong guess about the host's sockets costs more than none.
                    None => debug!("v4 bridge: cannot enumerate local listeners here"),
                }
                // Recomputed each pass: a watcher that stops (a read error, not
                // shutdown) has to put the timer back to being the mechanism.
                let interval = match events {
                    Some(_) => BACKSTOP_INTERVAL,
                    None => RESCAN_INTERVAL,
                };
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(interval) => {}
                    Some(()) = next_event(&mut events) => {
                        tokio::time::sleep(EVENT_SETTLE).await;
                        // Whatever else the burst carried is answered by the
                        // scan this pass is about to do.
                        drain(&mut events);
                    }
                }
            }
            debug!("v4 bridge stopped");
        });
    }

    /// Bring the bound set in line with what the host is listening on: open a
    /// listener for each new candidate, drop the ones that no longer qualify.
    fn reconcile(
        &self,
        found: &BTreeSet<u16>,
        ports: &mut HashMap<u16, PortState>,
        parent: &CancellationToken,
    ) {
        ports.retain(|port, state| {
            if found.contains(port) {
                return true;
            }
            if let PortState::Bound(token) = state {
                token.cancel();
                // Either the local service stopped, or it grew an IPv6 listener
                // of its own and no longer needs us in front of it. The second
                // is what keeps the bridge from standing between a service and
                // the address it wanted to bind.
                info!(port, "v4 bridge: no longer bridging, unbound");
            }
            false
        });
        for &port in found {
            if matches!(ports.get(&port), Some(PortState::Bound(_))) {
                continue;
            }
            let first_try = !ports.contains_key(&port);
            let listener = match bind_listener(IpAddr::V6(self.v6), port) {
                Ok(l) => l,
                Err(e) => {
                    if first_try {
                        warn!(port, error = %e,
                            "v4 bridge: cannot bind the mesh address for an IPv4-only listener");
                    }
                    ports.insert(port, PortState::Failed);
                    continue;
                }
            };
            let token = parent.child_token();
            spawn_port(port, listener, Arc::clone(&self.state.host), token.clone());
            ports.insert(port, PortState::Bound(token));
            info!(
                port,
                "v4 bridge: IPv4-only listener now reachable on the mesh address"
            );
        }
        self.state.ports.store(Arc::new(bound(ports)));
    }
}

/// The ports with a listener up on the mesh address.
fn bound(ports: &HashMap<u16, PortState>) -> BTreeSet<u16> {
    ports
        .iter()
        .filter(|(_, state)| matches!(state, PortState::Bound(_)))
        .map(|(port, _)| *port)
        .collect()
}

/// The next listen-change trigger, or a future that never completes on a host
/// with no watcher. A watcher that has stopped clears the option, so the caller
/// puts its timer back rather than waiting on a channel nobody will send on.
async fn next_event(events: &mut Option<Receiver<()>>) -> Option<()> {
    match events {
        Some(rx) => {
            let got = rx.recv().await;
            if got.is_none() {
                *events = None;
            }
            got
        }
        None => std::future::pending().await,
    }
}

/// Discard whatever else is queued. Only ever called immediately before a scan,
/// which is the one thing any of those triggers would have asked for.
fn drain(events: &mut Option<Receiver<()>>) {
    if let Some(rx) = events {
        while rx.try_recv().is_ok() {}
    }
}

/// How many bridged connections one port carries at once. Past it the port
/// stops accepting, so further clients wait in the listen backlog instead of
/// each costing two more descriptors.
const MAX_CONNECTIONS_PER_PORT: usize = 256;

/// Accept on one bridged port until the token is cancelled.
fn spawn_port(port: u16, listener: TcpListener, host: Arc<HostV4>, token: CancellationToken) {
    spawn_port_with_limit(port, listener, host, token, MAX_CONNECTIONS_PER_PORT);
}

fn spawn_port_with_limit(
    port: u16,
    listener: TcpListener,
    host: Arc<HostV4>,
    token: CancellationToken,
    limit: usize,
) {
    tokio::spawn(async move {
        let permits = Arc::new(Semaphore::new(limit));
        loop {
            let permit = tokio::select! {
                _ = token.cancelled() => break,
                permit = Arc::clone(&permits).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let (inbound, from) = tokio::select! {
                _ = token.cancelled() => break,
                accepted = accept_retrying("v4 bridge", || listener.accept()) => accepted,
            };
            let token = token.child_token();
            let host = Arc::clone(&host);
            tokio::spawn(async move {
                let _permit = permit;
                tokio::select! {
                    _ = token.cancelled() => {},
                    _ = bridge_conn(inbound, from, port, host) => {},
                }
            });
        }
        debug!(port, "v4 bridge: listener stopped");
    });
}

/// Join one accepted mesh connection to the local IPv4 service.
async fn bridge_conn(mut inbound: TcpStream, from: SocketAddr, port: u16, host: Arc<HostV4>) {
    // The extra hop must not add a stall of its own: a small write held by
    // Nagle here waits on the far end's delayed ACK exactly as it does on a
    // direct connection, and this connection is one of two carrying the same
    // bytes.
    let _ = inbound.set_nodelay(true);
    let Some(addr) = host.get() else {
        debug!(port, %from, "v4 bridge: this host has no IPv4 address but loopback to dial");
        return;
    };
    let target = SocketAddr::from((addr, port));
    let mut stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!(port, %from, error = %e, "v4 bridge: local service refused the connection");
            host.refresh().await;
            return;
        }
        Err(_) => {
            debug!(port, %from, "v4 bridge: local service did not answer in time");
            host.refresh().await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    debug!(port, %from, "v4 bridge: connection open");
    if let Err(e) = copy_bidirectional(&mut inbound, &mut stream).await {
        debug!(port, %from, error = %e, "v4 bridge: connection ended early");
    }
}

/// The ports to hold given whether the host has an IPv4 address to dial. With
/// none, a bridged port could only accept and then drop every connection, so
/// none is held: the peer gets a plain refusal and the port stays free.
fn with_upstream(found: Option<BTreeSet<u16>>, host: Option<Ipv4Addr>) -> Option<BTreeSet<u16>> {
    match host {
        Some(_) => found,
        None => found.map(|_| BTreeSet::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::bind_listener;
    use crate::v4bridge::host_address::HostV4;
    use crate::v4bridge::testing::MESH;
    use std::collections::{BTreeSet, HashMap};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// The one address a test host is sure to have. The bridge itself never
    /// picks it.
    fn loopback() -> Arc<HostV4> {
        let host = HostV4::default();
        host.set(Some(Ipv4Addr::LOCALHOST));
        Arc::new(host)
    }

    /// The bridge's whole job over loopback: bytes in on IPv6, out on IPv4, and
    /// a close on one side ending the other.
    #[tokio::test]
    async fn a_bridged_connection_carries_bytes_both_ways() {
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the local IPv4 service");
        let port = echo.local_addr().expect("echo address").port();
        tokio::spawn(async move {
            let (mut sock, _) = echo.accept().await.expect("accept from the bridge");
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        // Stand in for the mesh address with IPv6 loopback, and for the host's
        // address with IPv4 loopback: the one pair every test host has.
        let listener =
            bind_listener(IpAddr::V6(Ipv6Addr::LOCALHOST), port).expect("bind the bridge listener");
        let bridged = listener.local_addr().expect("bridge address");
        let token = CancellationToken::new();
        spawn_port(port, listener, loopback(), token.clone());

        let mut client = TcpStream::connect(bridged)
            .await
            .expect("connect over IPv6");
        client
            .write_all(b"ping")
            .await
            .expect("write to the bridge");
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(10), client.read_exact(&mut buf))
            .await
            .expect("the bridged connection never answered")
            .expect("read from the bridge");
        assert_eq!(&buf, b"ping");

        // The echo server closes once the client's write half does; that has to
        // reach the client through the bridge as EOF, not as a hang.
        client.shutdown().await.expect("close the write half");
        let mut rest = Vec::new();
        timeout(Duration::from_secs(10), client.read_to_end(&mut rest))
            .await
            .expect("EOF never came back through the bridge")
            .expect("read to end");
        assert!(rest.is_empty());
        token.cancel();
    }

    #[test]
    fn no_ports_are_held_without_an_ipv4_address_to_dial() {
        let found = Some(BTreeSet::from([80, 8080]));
        let lan = Some(Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(with_upstream(found.clone(), lan), found);
        assert_eq!(with_upstream(found, None), Some(BTreeSet::new()));
        // Unreadable listeners stay unreadable, so nothing is unbound on a guess.
        assert_eq!(with_upstream(None, None), None);
    }

    #[tokio::test]
    async fn a_dead_local_service_closes_the_bridged_connection() {
        // Nothing listens on the IPv4 side, so the connection must end rather
        // than leave the peer holding an open socket that never answers.
        let claim = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("claim a port");
        let port = claim.local_addr().expect("address").port();
        drop(claim);

        let listener =
            bind_listener(IpAddr::V6(Ipv6Addr::LOCALHOST), port).expect("bind the bridge listener");
        let bridged = listener.local_addr().expect("bridge address");
        let token = CancellationToken::new();
        spawn_port(port, listener, loopback(), token.clone());

        let mut client = TcpStream::connect(bridged)
            .await
            .expect("connect over IPv6");
        let mut buf = Vec::new();
        timeout(Duration::from_secs(10), client.read_to_end(&mut buf))
            .await
            .expect("the bridge left the connection open")
            .expect("read to end");
        assert!(buf.is_empty());
        token.cancel();
    }

    #[tokio::test]
    async fn a_port_past_its_connection_cap_waits_for_a_slot() {
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the IPv4 service");
        let port = echo.local_addr().expect("service address").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        let listener =
            bind_listener(IpAddr::V6(Ipv6Addr::LOCALHOST), port).expect("bind the IPv6 bridge");
        let address = listener.local_addr().expect("bridge address");
        let token = CancellationToken::new();
        spawn_port_with_limit(port, listener, loopback(), token.clone(), 1);

        let mut first = TcpStream::connect(address).await.expect("first client");
        first.write_all(b"one!").await.expect("send on the first");
        let mut bytes = [0; 4];
        timeout(CONNECT_TIMEOUT, first.read_exact(&mut bytes))
            .await
            .expect("the first client is bridged")
            .expect("read the first echo");

        // The kernel completes the handshake from the backlog, but the bridge
        // must not take the second client while the first holds the only slot.
        let mut second = TcpStream::connect(address).await.expect("second client");
        second.write_all(b"two!").await.expect("send on the second");
        assert!(
            timeout(Duration::from_millis(300), second.read_exact(&mut bytes))
                .await
                .is_err(),
            "a client past the cap was bridged"
        );

        drop(first);
        timeout(CONNECT_TIMEOUT, second.read_exact(&mut bytes))
            .await
            .expect("the second client is bridged once a slot frees")
            .expect("read the second echo");
        assert_eq!(&bytes, b"two!");
        token.cancel();
    }

    #[tokio::test]
    async fn cancelling_the_bridge_closes_an_active_connection() {
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the IPv4 service");
        let port = echo.local_addr().expect("service address").port();
        let echo_task = tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.expect("accept from the bridge");
            let (mut reader, mut writer) = socket.split();
            tokio::io::copy(&mut reader, &mut writer)
                .await
                .expect("echo the bridged bytes");
        });
        let listener =
            bind_listener(IpAddr::V6(Ipv6Addr::LOCALHOST), port).expect("bind the IPv6 bridge");
        let address = listener.local_addr().expect("bridge address");
        let token = CancellationToken::new();
        spawn_port(port, listener, loopback(), token.clone());
        let mut client = TcpStream::connect(address)
            .await
            .expect("connect to the bridge");
        client.write_all(b"ping").await.expect("send bytes");
        let mut bytes = [0; 4];
        timeout(CONNECT_TIMEOUT, client.read_exact(&mut bytes))
            .await
            .expect("the echo must arrive")
            .expect("read echoed bytes");
        assert_eq!(&bytes, b"ping");

        token.cancel();
        let mut remaining = Vec::new();
        timeout(CONNECT_TIMEOUT, client.read_to_end(&mut remaining))
            .await
            .expect("cancellation must close the client")
            .expect("read EOF");
        assert!(remaining.is_empty());
        timeout(CONNECT_TIMEOUT, echo_task)
            .await
            .expect("cancellation must close the upstream")
            .expect("the echo task must finish");
    }

    /// `ray v4-bridge` reads the ports a pass actually bound, not the ones it
    /// wanted: a port something else holds is not reachable through us.
    #[tokio::test]
    async fn the_state_lists_only_the_ports_bound_on_the_mesh_address() {
        let bridge = V4Bridge::new(Ipv6Addr::LOCALHOST);
        let state = bridge.state();
        assert_eq!(state.host_v4(), None, "no scan has run");
        assert!(state.ports().is_empty());

        let taken = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("hold a port");
        let taken = taken.local_addr().expect("address").port();
        let free = |_| {
            std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
                .and_then(|l| l.local_addr())
                .expect("claim a port")
                .port()
        };
        let mut want: Vec<u16> = (0..2).map(free).collect();
        want.sort_unstable();

        let token = CancellationToken::new();
        let mut ports = HashMap::new();
        let found = want.iter().copied().chain([taken]).collect();
        bridge.reconcile(&found, &mut ports, &token);
        assert_eq!(state.ports(), want, "sorted, and without the taken port");

        bridge.reconcile(&BTreeSet::new(), &mut ports, &token);
        assert!(state.ports().is_empty(), "unbound ports leave the list");
        token.cancel();
    }

    /// The address shown is the one bridged connections dial.
    #[test]
    fn the_state_reports_the_address_the_bridge_dials() {
        let bridge = V4Bridge::new(MESH);
        let state = bridge.state();
        let lan = Ipv4Addr::new(192, 168, 1, 10);
        state.host.set(Some(lan));
        assert_eq!(state.host_v4(), Some(lan));
        state.host.set(None);
        assert_eq!(state.host_v4(), None);
    }
}
