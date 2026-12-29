//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use iroh::EndpointId;
use russh::client::Msg as ClientMsg;
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::server::Config;
#[cfg(target_os = "freebsd")]
use russh::server::Handler;
use russh::{Channel, ChannelMsg, client};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::handler::SshHandler;
use super::server::{LOGIN_GRACE, disable_nagle, serve};
use super::session::Origin;
use crate::forward::SSH_PORT;
use crate::ssh::authz::UserPolicy;
use crate::ssh::protocol::server_config;

pub(crate) fn id(seed: u8) -> EndpointId {
    let mut b = [0u8; 32];
    b[0] = seed;
    iroh::SecretKey::from(b).public()
}

/// Client side of the loopback tests: the host key is generated per test,
/// so there is nothing to verify against. Channels the *server* opens back
/// to us (reverse forwards, agent connections) are handed to whichever test
/// asked to watch for them.
pub(crate) struct AcceptAnyHost {
    pub(crate) opened: Option<mpsc::UnboundedSender<Channel<ClientMsg>>>,
}

impl client::Handler for AcceptAnyHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<ClientMsg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let Some(tx) = &self.opened {
            let _ = tx.send(channel);
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<ClientMsg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let Some(tx) = &self.opened {
            let _ = tx.send(channel);
        }
        Ok(())
    }
}

/// The account the tests log in as: the one running them, which is also the
/// one the server runs as, so the session needs no privilege drop.
pub(crate) fn test_account() -> String {
    let uid = uzers::get_effective_uid();
    uzers::get_user_by_uid(uid)
        .expect("these tests need a passwd entry for the uid running them")
        .name()
        .to_string_lossy()
        .to_string()
}

/// Serve the real [`SshHandler`] on loopback and return an authenticated
/// client connection to it. The peer is authorized for any user, the same
/// state a live mesh connection reaches before it opens a channel.
pub(crate) async fn connect_to_test_server() -> client::Handle<AcceptAnyHost> {
    connect_watching_openings(None, test_account(), LOGIN_GRACE).await
}

pub(crate) async fn connect_watching_openings(
    opened: Option<mpsc::UnboundedSender<Channel<ClientMsg>>>,
    login_as: String,
    grace: Duration,
) -> client::Handle<AcceptAnyHost> {
    let addr = serve_one(grace).await;
    let mut handle = client::connect(
        Arc::new(client::Config {
            nodelay: true,
            ..client::Config::default()
        }),
        addr,
        AcceptAnyHost { opened },
    )
    .await
    .expect("client connect");
    assert!(
        handle
            .authenticate_none(login_as)
            .await
            .expect("auth")
            .success(),
        "the `none` method is the mesh SSH auth gate"
    );
    handle
}

/// Serve the next connection on a loopback port, with every login allowed,
/// and return the address to dial.
pub(crate) async fn serve_one(grace: Duration) -> SocketAddr {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let config = Arc::new(Config {
        auth_rejection_time: Duration::ZERO,
        ..server_config(key)
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener address");
    tokio::spawn(async move {
        let (stream, client) = listener.accept().await.expect("accept");
        disable_nagle(&stream);
        let mut policy = UserPolicy::default();
        policy.add(&["*".to_string()]);
        // The same origin the live path builds: the client's real address,
        // and :22 for our side, which is where the client thinks it is.
        let origin = Origin {
            client,
            server: SocketAddr::new(addr.ip(), SSH_PORT),
        };
        let handler = SshHandler::new(policy, id(1), None, origin);
        serve(config, stream, handler, grace).await;
    });
    addr
}

/// Drain one channel to its close, returning what the command wrote to
/// stdout and the exit status it reported. Bounded: a channel that never
/// finishes is exactly the bug under test, and it must fail, not hang.
pub(crate) async fn drain(channel: &mut Channel<ClientMsg>) -> (String, Option<u32>) {
    let collect = async {
        let mut out = Vec::new();
        let mut code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        (String::from_utf8_lossy(&out).to_string(), code)
    };
    timeout(Duration::from_secs(20), collect)
        .await
        .expect("the channel never finished: no output, no exit status, no close")
}

/// Run one command on a fresh session channel and drain it.
pub(crate) async fn run(
    handle: &client::Handle<AcceptAnyHost>,
    command: &str,
) -> (String, Option<u32>) {
    let mut channel = handle
        .channel_open_session()
        .await
        .expect("open session channel");
    channel.exec(true, command).await.expect("exec");
    drain(&mut channel).await
}
