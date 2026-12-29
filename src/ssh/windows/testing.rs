//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::Channel;
use russh::client::{self, Msg as ClientMsg};
use russh::keys::PublicKeyOrCertificate;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::handler::SshHandler;
use super::limits::SshLimits;
use super::server::serve;
use crate::ssh::authz::UserPolicy;
use crate::ssh::protocol::server_config;

pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

pub(crate) async fn serve_test_connection(
    stream: TcpStream,
    allowed_user: &str,
    authorized: bool,
    cancel: CancellationToken,
) -> Result<()> {
    use russh::keys::{Algorithm, PrivateKey};
    use std::sync::Once;

    static LOGGING: Once = Once::new();
    LOGGING.call_once(|| {
        // Other tests may have installed the process logger already.
        if tracing_subscriber::fmt()
            .with_env_filter("rayfish::ssh=debug")
            .with_test_writer()
            .try_init()
            .is_err()
        {
            debug!("SSH test logging is already configured");
        }
    });
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .context("generating test host key")?;
    let mut policy = UserPolicy::default();
    if authorized {
        policy.add(&[allowed_user.to_owned()]);
    }
    let peer = iroh::SecretKey::from([7; 32]).public();
    let handler = SshHandler::new(policy, peer, SshLimits::default(), cancel);
    serve(Arc::new(server_config(key)), stream, handler).await
}

pub(crate) struct AcceptTestHost {
    forwarded: Option<mpsc::Sender<Channel<ClientMsg>>>,
}

impl client::Handler for AcceptTestHost {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Only an ephemeral loopback test server is reachable through this client.
        Ok(true)
    }
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<ClientMsg>,
        _address: &str,
        _port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Some(forwarded) = &self.forwarded {
            reply.accept().await;
            forwarded
                .try_send(channel)
                .map_err(|_| russh::Error::SendError)?;
        }
        Ok(())
    }
}

pub(crate) struct TestServer {
    address: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<()>>>,
}

impl TestServer {
    pub(crate) async fn start(user: &str, authorized: bool) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let stopped = cancel.clone();
        let user = user.to_owned();
        let task = tokio::spawn(async move {
            let (stream, _) = timeout(DEADLINE, listener.accept()).await??;
            serve_test_connection(stream, &user, authorized, stopped).await
        });
        Ok(Self {
            address,
            cancel,
            task: Some(task),
        })
    }

    pub(crate) async fn connect(&self) -> Result<client::Handle<AcceptTestHost>> {
        self.connect_with_forwarding(None).await
    }

    pub(crate) async fn connect_with_forwarding(
        &self,
        forwarded: Option<mpsc::Sender<Channel<ClientMsg>>>,
    ) -> Result<client::Handle<AcceptTestHost>> {
        timeout(
            DEADLINE,
            client::connect(
                Arc::new(client::Config::default()),
                self.address,
                AcceptTestHost { forwarded },
            ),
        )
        .await
        .context("the test SSH handshake timed out")?
        .context("connecting to the native SSH test server")
    }

    pub(crate) async fn stop(mut self) -> Result<()> {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            timeout(DEADLINE, task)
                .await
                .context("the SSH test server did not stop")?
                .context("joining the SSH test server")??;
        }
        Ok(())
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(crate) fn test_account() -> Result<String> {
    anyhow::ensure!(
        crate::windows_security::identity::current_user_sid().as_deref() == Some("S-1-5-18"),
        "Windows SSH integration tests must run as LocalSystem"
    );
    let user = std::env::var("RAYFISH_SSH_TEST_USER")
        .context("set RAYFISH_SSH_TEST_USER to a disposable local account")?;
    anyhow::ensure!(
        user.starts_with("ssh-test-"),
        "the integration account must be a disposable ssh-test account"
    );
    Ok(user)
}
