//! A connection is served only after its peer was authorized, and only within
//! the connection limits.

use std::io::ErrorKind;
use std::net::{IpAddr, Shutdown, TcpStream as StdTcpStream};
use std::os::windows::io::AsSocket;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::server::Config;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::handler::SshHandler;
use super::host_firewall;
use super::limits::SshLimits;
use crate::daemon::NetworkRegistry;
use crate::listener::accept_retrying;
use crate::ssh::authz::{SshAuthz, peer_policy};
use crate::ssh::protocol::server_config;
use crate::ssh::{SSH_LISTEN_PORT, key_store, slots};

const MAX_CONNECTIONS: usize = 128;

const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

const LOGIN_GRACE: Duration = Duration::from_secs(60);

pub struct SshServer {
    registry: Arc<NetworkRegistry>,
    authz: SshAuthz,
}

impl SshServer {
    pub(crate) fn new(registry: Arc<NetworkRegistry>, authz: SshAuthz) -> Self {
        Self { registry, authz }
    }

    pub fn spawn(self, addrs: Vec<IpAddr>, cancel: CancellationToken) {
        tokio::spawn(async move {
            if let Err(error) = self.run(addrs, cancel).await {
                warn!(%error, "Windows mesh SSH server stopped");
            }
        });
    }

    async fn run(self, addrs: Vec<IpAddr>, cancel: CancellationToken) -> Result<()> {
        host_firewall::ensure_listener_access(&addrs).await?;
        let key = tokio::task::spawn_blocking(key_store::load_or_generate_host_key)
            .await
            .context("joining SSH host key loader")??;
        let config = Arc::new(server_config(key));
        let slots = Arc::new(slots::ConnectionSlots::new(
            MAX_CONNECTIONS,
            MAX_CONNECTIONS_PER_SOURCE,
        ));
        let limits = SshLimits::default();
        let bound = addrs
            .into_iter()
            .map(|addr| {
                crate::listener::bind_listener(addr, SSH_LISTEN_PORT)
                    .context("binding Windows mesh SSH listener")
            })
            .collect::<Result<Vec<_>>>()?;
        let mut listeners = JoinSet::new();
        for listener in bound {
            let context = ConnectionContext {
                config: Arc::clone(&config),
                registry: Arc::clone(&self.registry),
                authz: Arc::clone(&self.authz),
                slots: Arc::clone(&slots),
                limits: limits.clone(),
                cancel: cancel.child_token(),
            };
            listeners.spawn(accept_connections(listener, context));
        }
        while let Some(result) = listeners.join_next().await {
            if let Err(error) = result {
                warn!(%error, "Windows SSH listener task failed");
                cancel.cancel();
            }
        }
        Ok(())
    }
}

struct ConnectionContext {
    config: Arc<Config>,
    registry: Arc<NetworkRegistry>,
    authz: SshAuthz,
    slots: Arc<slots::ConnectionSlots>,
    limits: SshLimits,
    cancel: CancellationToken,
}

async fn accept_connections(listener: TcpListener, context: ConnectionContext) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = context.cancel.cancelled() => break,
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed { warn!(%error, "Windows SSH connection task failed"); }
            }
            (stream, source) = accept_retrying("Windows mesh SSH", || listener.accept()) => {
                let Some(total) = context.slots.admit() else { continue };
                let IpAddr::V6(ip) = source.ip() else { continue };
                if ip == context.registry.transport.identity.local_ipv6() { continue; }
                let Some(peer) = context.registry.peers.identity_for_ip(&ip) else { continue };
                let networks = context.registry.authorization_networks(peer);
                if networks.is_empty() { continue; }
                let Some(slot) = context.slots.claim(slots::Source::Peer(peer)) else { continue };
                let authorization = peer_policy(&context.registry, &context.authz, peer, &networks);
                let config = Arc::clone(&context.config);
                let handler = SshHandler::new(authorization.policy, authorization.user_identity, context.limits.clone(), context.cancel.child_token());
                connections.spawn(async move {
                    let (_total, _source) = (total, slot);
                    if let Err(error) = serve(config, stream, handler).await {
                        debug!(%error, "Windows SSH connection ended");
                    }
                });
            }
        }
    }
    context.cancel.cancel();
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result {
            warn!(%error, "joining Windows SSH connection");
        }
    }
}

pub(super) async fn serve(
    config: Arc<Config>,
    stream: TcpStream,
    mut handler: SshHandler,
) -> Result<()> {
    let cancel = handler.cancel.clone();
    // A completed protocol drops its handler and cancels channel work. Keep
    // owner cancellation separate so that drop cannot race the protocol result.
    handler.cancel = cancel.child_token();
    let tasks = handler.tasks.clone();
    let result = serve_protocol(config, stream, handler, cancel.clone()).await;
    cancel.cancel();
    tasks.close();
    tasks.wait().await;
    result
}

async fn serve_protocol(
    config: Arc<Config>,
    stream: TcpStream,
    handler: SshHandler,
    cancel: CancellationToken,
) -> Result<()> {
    stream.set_nodelay(true).context("configuring SSH socket")?;
    let hangup = StdTcpStream::from(
        stream
            .as_socket()
            .try_clone_to_owned()
            .context("duplicating SSH socket")?,
    );
    let authenticated = Arc::clone(&handler.authenticated);
    let deadline = Instant::now() + LOGIN_GRACE;
    let mut running = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        result = timeout_at(deadline, russh::server::run_stream(config, stream, handler)) => result.context("SSH version deadline")??,
    };
    tokio::select! {
        result = &mut running => return protocol_result(result, authenticated.load(Ordering::Acquire)),
        _ = cancel.cancelled() => {},
        _ = tokio::time::sleep_until(deadline) => {
            if authenticated.load(Ordering::Acquire) {
                tokio::select! {
                    result = &mut running => return protocol_result(result, authenticated.load(Ordering::Acquire)),
                    _ = cancel.cancelled() => {},
                }
            }
        }
    }
    cancel.cancel();
    // Shutdown wakes russh's owned protocol task, which drops the handler and
    // cancels every session and forward. The duplicate is never used for I/O.
    let shutdown = hangup.shutdown(Shutdown::Both);
    if let Err(error) = &shutdown
        && error.kind() != ErrorKind::NotConnected
    {
        warn!(%error, "SSH socket shutdown failed");
    }
    if let Err(error) = running.await {
        debug!(%error, "SSH protocol stopped after cancellation");
    }
    match shutdown {
        Err(error) if error.kind() != ErrorKind::NotConnected => {
            Err(error).context("closing SSH socket")
        }
        _ => Ok(()),
    }
}

fn protocol_result(result: Result<(), russh::Error>, authenticated: bool) -> Result<()> {
    // Clients close after none-auth rejection when no methods remain. Russh
    // reports that expected unauthenticated close as an I/O EOF.
    if !authenticated
        && matches!(&result, Err(russh::Error::IO(error)) if error.kind() == ErrorKind::UnexpectedEof)
    {
        return Ok(());
    }
    result.context("running SSH protocol")
}

#[cfg(test)]
mod tests {
    //! Native protocol tests run as LocalSystem with a disposable local account.

    use super::*;
    use crate::ssh::windows::testing::{DEADLINE, TestServer, test_account};
    use anyhow::Result;
    use russh::Disconnect;
    use std::io::Error as IoError;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    #[tokio::test]
    #[ignore = "requires LocalSystem and the disposable CI account"]
    async fn windows_ssh_direct_and_reverse_forwarding_carry_real_tcp_bytes() -> Result<()> {
        let user = test_account()?;
        let server = TestServer::start(&user, true).await?;
        let (opened, mut forwarded) = mpsc::channel(1);
        let mut client = server.connect_with_forwarding(Some(opened)).await?;
        anyhow::ensure!(
            client.authenticate_none(user).await?.success(),
            "the forwarding test account could not authenticate"
        );

        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let destination = echo.local_addr()?;
        let echo_task = tokio::spawn(async move {
            let (mut socket, _) = timeout(DEADLINE, echo.accept()).await??;
            let mut input = [0; 4];
            timeout(DEADLINE, socket.read_exact(&mut input)).await??;
            anyhow::ensure!(
                &input == b"ping",
                "the direct forward changed its input bytes"
            );
            socket.write_all(b"pong").await?;
            Ok::<_, anyhow::Error>(())
        });
        let loopback = Ipv4Addr::LOCALHOST.to_string();
        let channel = client
            .channel_open_direct_tcpip(
                loopback.clone(),
                u32::from(destination.port()),
                loopback.clone(),
                0,
            )
            .await?;
        let mut direct = channel.into_stream();
        direct.write_all(b"ping").await?;
        let mut response = [0; 4];
        timeout(DEADLINE, direct.read_exact(&mut response)).await??;
        anyhow::ensure!(
            &response == b"pong",
            "the direct forward changed its response bytes"
        );
        timeout(DEADLINE, echo_task).await???;
        direct.shutdown().await?;

        let port = client.tcpip_forward(loopback.clone(), 0).await?;
        let port_number =
            u16::try_from(port).context("the reverse forward returned an invalid port")?;
        let mut socket = timeout(
            DEADLINE,
            TcpStream::connect((Ipv4Addr::LOCALHOST, port_number)),
        )
        .await??;
        socket.write_all(b"ping").await?;
        let channel = timeout(DEADLINE, forwarded.recv())
            .await?
            .context("the reverse forward did not open an SSH channel")?;
        let mut reverse = channel.into_stream();
        let mut input = [0; 4];
        timeout(DEADLINE, reverse.read_exact(&mut input)).await??;
        anyhow::ensure!(
            &input == b"ping",
            "the reverse forward changed its input bytes"
        );
        reverse.write_all(b"pong").await?;
        timeout(DEADLINE, socket.read_exact(&mut response)).await??;
        anyhow::ensure!(
            &response == b"pong",
            "the reverse forward changed its response bytes"
        );
        reverse.shutdown().await?;
        socket.shutdown().await?;
        client.cancel_tcpip_forward(loopback, port).await?;
        client
            .disconnect(Disconnect::ByApplication, "test complete", "en")
            .await?;
        server.stop().await
    }

    #[test]
    fn only_an_unauthenticated_eof_is_an_expected_authentication_close() {
        let eof = || russh::Error::IO(IoError::new(ErrorKind::UnexpectedEof, "peer closed"));
        assert!(protocol_result(Err(eof()), false).is_ok());
        assert!(protocol_result(Err(eof()), true).is_err());
        let denied = russh::Error::IO(IoError::new(ErrorKind::PermissionDenied, "test refusal"));
        assert!(protocol_result(Err(denied), false).is_err());
    }
}
