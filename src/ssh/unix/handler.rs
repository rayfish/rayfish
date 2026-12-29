//! A channel never does more than a shell of the login account could do.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::EndpointId;
use pty_process::Size;
use russh::server::{Auth, ChannelOpenHandle, Handle, Handler, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Sig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, info, warn};

use super::account_socket;
use super::host_keys::sftp_subsystem_command;
use super::login::{LoginInfo, resolve_login};
use super::server::disable_nagle;
use super::session::{
    ChildProc, Exit, Origin, PtyReq, SessionSpec, run_pipe_session, run_pty_session, signal_number,
};
use super::session_env::env_accepted;
use crate::listener::accept_retrying;
use crate::ssh::authz::UserPolicy;

/// Reverse forwards (`ssh -R`, TCP and unix socket together) one connection
/// may hold at once.
const MAX_REVERSE_FORWARDS: usize = 32;

/// Forwarded connections (`ssh -L`, `-D`, `ProxyJump`, and connections
/// accepted on `-R` and agent sockets) one connection may carry at once. A
/// browser behind `-D` opens dozens, not hundreds.
pub(super) const MAX_FORWARDED_CHANNELS: usize = 256;

/// How long a `ssh -L` / `-D` forwarded connection may take to reach its target
/// before the channel is dropped. Short enough that a black-holed address fails
/// while the person who typed the command is still watching.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A slot under a connection's [`MAX_FORWARDED_CHANNELS`], shared by `-L` and
/// by connections accepted on its `-R` and agent sockets, or `None` at the
/// limit.
fn forwarded_slot(slots: &Arc<Semaphore>, peer: EndpointId) -> Option<OwnedSemaphorePermit> {
    let slot = Arc::clone(slots).try_acquire_owned().ok();
    if slot.is_none() {
        warn!(peer = %peer.fmt_short(), limit = MAX_FORWARDED_CHANNELS,
            "mesh SSH: refusing a forwarded connection past the limit");
    }
    slot
}

/// State for one session channel. A connection carries many of them: OpenSSH's
/// `ControlMaster` (and every IDE or tool that multiplexes over one connection)
/// opens a channel per command, several of them at a time. None of this can
/// live in a per-connection slot, or a later channel silently overwrites an
/// earlier one's channel and PTY.
#[derive(Default)]
struct ChannelState {
    /// The open channel, taken when its shell / exec / subsystem starts.
    channel: Option<Channel<Msg>>,
    /// A PTY requested for this channel before its session starts.
    pty: Option<PtyReq>,
    /// Set once the session starts; holds the latest window size for the task
    /// that owns this channel's PTY.
    resize_tx: Option<watch::Sender<Size>>,
    /// Environment the client asked to pass in (`SendEnv` / `SetEnv`), already
    /// filtered by [`env_accepted`], plus `SSH_AUTH_SOCK` and `DISPLAY` when
    /// this channel forwards an agent or X11. Applied on top of the login
    /// environment when the session starts.
    env: Vec<(String, String)>,
    /// Live agent-forwarding socket, if the client asked for one (`ssh -A`).
    /// Dropped with the channel, which removes the socket and its directory.
    agent: Option<DropGuard>,
    /// The running child, for `signal` requests. Empty until the session starts.
    child: Option<ChildProc>,
    /// Cancelled before sending our close, since russh does not call
    /// `channel_close` for an acknowledgement of a server-initiated close.
    finished: CancellationToken,
}

/// Per-connection SSH handler. The peer's login policy is precomputed from its
/// identity before the handshake; `auth_none` resolves the requested unix user
/// and checks it against that policy. Everything that belongs to a single
/// session lives in `channels`, keyed by channel id.
pub(super) struct SshHandler {
    /// Which local users this peer may log in as (computed at connect time).
    policy: UserPolicy,
    /// The connecting peer's user identity (for logging).
    pub(super) user: EndpointId,
    /// Shown before auth when the peer is unauthorized or restricted, so a
    /// refusal reaches the person connecting instead of only this node's log.
    banner: Option<String>,
    /// The resolved login account, set in `auth_none` once the requested user
    /// passes the policy, so the session task doesn't re-run `getpwnam`. Shared,
    /// never consumed: every channel on the connection logs in as this account.
    login: Option<Arc<LoginInfo>>,
    /// The session channels currently open on this connection.
    channels: HashMap<ChannelId, ChannelState>,
    /// Reverse forwards (`ssh -R`) this connection asked for, keyed by the
    /// address and port the client named so `cancel-tcpip-forward` finds them,
    /// and the same for unix-socket reverse forwards keyed by path.
    forwards: HashMap<(String, u32), CancellationToken>,
    socket_forwards: HashMap<String, CancellationToken>,
    /// One permit per forwarded connection in flight, held by its task.
    forwarded: Arc<Semaphore>,
    /// Parent of every token above: cancelled when the handler drops, so a
    /// connection that goes away takes its listeners with it.
    token: CancellationToken,
    /// Where this connection came from, for the session environment and the
    /// login record.
    pub(super) origin: Origin,
    /// Set once a peer is admitted, so the login grace can tell a connection
    /// that authenticated from one that is only holding the socket open.
    authenticated: Arc<AtomicBool>,
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        self.token.cancel();
        // The connection is gone, so the sessions it carried have no terminal
        // and no client left: hang them up the way sshd does, or a peer that
        // drops off the mesh leaves a login shell running here forever.
        for state in self.channels.values() {
            if let Some(child) = &state.child {
                child.signal(libc::SIGHUP);
            }
        }
    }
}

impl SshHandler {
    pub(super) fn new(
        policy: UserPolicy,
        user: EndpointId,
        banner: Option<String>,
        origin: Origin,
    ) -> Self {
        Self {
            policy,
            user,
            banner,
            login: None,
            channels: HashMap::new(),
            forwards: HashMap::new(),
            socket_forwards: HashMap::new(),
            forwarded: Arc::new(Semaphore::new(MAX_FORWARDED_CHANNELS)),
            token: CancellationToken::new(),
            origin,
            authenticated: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The flag [`Handler::auth_none`] sets once this peer is admitted. Taken
    /// before the handler is handed to russh, which owns it from then on.
    pub(super) fn auth_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.authenticated)
    }

    /// A slot for one more forwarded connection, or `None` at the limit.
    fn forwarded_slot(&self) -> Option<OwnedSemaphorePermit> {
        forwarded_slot(&self.forwarded, self.user)
    }

    /// Whether this connection may open one more reverse forward. Replacing
    /// one it already holds (`replacing`) always fits.
    fn reverse_forward_room(&self, replacing: bool) -> bool {
        let room =
            replacing || self.forwards.len() + self.socket_forwards.len() < MAX_REVERSE_FORWARDS;
        if !room {
            warn!(peer = %self.user.fmt_short(), limit = MAX_REVERSE_FORWARDS,
                "mesh SSH: refusing a reverse forward past the limit");
        }
        room
    }

    /// The login this connection authenticated as, if any. Every forwarding
    /// path goes through here: russh dispatches channel opens and global
    /// requests only after auth succeeded, so this is `Some` by then, and a
    /// `None` means something is wrong and the request must be refused.
    fn authorized_login(&self) -> Option<Arc<LoginInfo>> {
        if !self.policy.authorized() {
            return None;
        }
        self.login.clone()
    }

    /// Take `id`'s opened channel and spawn the login shell (or the `exec` /
    /// subsystem command), wiring it to that channel. Returns immediately so
    /// the russh session task stays free to process further requests (resize,
    /// more channels, …). `false` means nothing was spawned and the caller must
    /// fail the request instead of reporting success.
    fn start(
        &mut self,
        channel_id: ChannelId,
        command: Option<String>,
        session: &mut Session,
    ) -> bool {
        // `login` is set in `auth_none` once the requested user is authorized;
        // cloned, never taken, so every channel on this connection gets it.
        let Some(info) = self.login.clone() else {
            return false;
        };
        let Some(state) = self.channels.get_mut(&channel_id) else {
            return false;
        };
        let Some(channel) = state.channel.take() else {
            return false;
        };
        let handle = session.handle();
        let login_name = info.name.clone();
        let pty = state.pty.take();
        let mut env = std::mem::take(&mut state.env);
        env.extend(self.origin.env());
        let origin = self.origin;
        let peer = self.user;
        // The session applies only sizes sent later, never this first value.
        let (resize_tx, resize_rx) = watch::channel(Size::new(0, 0));
        state.resize_tx = Some(resize_tx);
        let child = ChildProc::default();
        state.child = Some(child.clone());
        let finished = state.finished.clone();

        tokio::spawn(async move {
            // A PTY was requested -> interactive terminal. Otherwise (`ssh host
            // cmd` with no -t) use plain pipes so stdout/stderr aren't merged or
            // CRLF-translated, matching a conventional sshd.
            let spec = SessionSpec {
                info,
                command,
                env,
                child_proc: child,
                origin,
            };
            let result = match pty {
                Some(pty_req) => run_pty_session(channel, spec, pty_req, resize_rx).await,
                None => run_pipe_session(channel, handle.clone(), channel_id, spec).await,
            };
            let exit = match result {
                Ok(e) => e,
                Err(e) => {
                    warn!(peer = %peer.fmt_short(), user = %login_name, error = %e, "mesh SSH session failed");
                    Exit::Code(1)
                }
            };
            finished.cancel();
            // A process killed by a signal is reported as one, the way a stock
            // sshd does, so the client prints "killed by SIGKILL" instead of a
            // made-up status.
            match exit {
                Exit::Code(code) => {
                    let _ = handle.exit_status_request(channel_id, code).await;
                }
                Exit::Signal(sig) => {
                    let _ = handle
                        .exit_signal_request(channel_id, sig, false, String::new(), String::new())
                        .await;
                }
            }
            let _ = handle.eof(channel_id).await;
            let _ = handle.close(channel_id).await;
        });
        true
    }

    /// [`Self::start`] a session and answer the request that asked for it.
    fn start_or_fail(
        &mut self,
        channel: ChannelId,
        command: Option<String>,
        reason: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if !self.start(channel, command, session) {
            return self.fail(channel, reason, session);
        }
        session.channel_success(channel)
    }

    /// Answer a session request we cannot serve, and end the channel with it.
    /// Every "cannot happen" path has to reach the client: answering success
    /// with nothing spawned behind it (or not answering at all) leaves the
    /// client waiting forever, with the reason only in this node's log.
    fn fail(
        &mut self,
        channel_id: ChannelId,
        reason: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        warn!(peer = %self.user.fmt_short(), channel = %channel_id, reason,
            "mesh SSH: cannot start a session on this channel");
        session.channel_failure(channel_id)?;
        session.exit_status_request(channel_id, 1)?;
        session.eof(channel_id)?;
        session.close(channel_id)?;
        self.channels.remove(&channel_id);
        Ok(())
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.banner.clone())
    }

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        if !self.policy.authorized() {
            info!(peer = %self.user.fmt_short(), "mesh SSH: rejecting unauthorized peer");
            return Ok(Auth::reject());
        }
        // Resolve the requested account so the per-user policy is enforced by
        // uid (a uid-0 account under a non-`root` name can't bypass the non-root
        // default). An unknown user is rejected here rather than failing later
        // after a shell spawn. The resolved info is reused by the session task.
        // The lookup can wait on a name service, so it runs off the worker.
        let name = user.to_owned();
        let resolved = tokio::task::spawn_blocking(move || resolve_login(&name))
            .await
            .map_err(anyhow::Error::from)
            .flatten();
        match resolved {
            Ok(info) if self.policy.permits(user, info.uid) => {
                self.login = Some(Arc::new(info));
                self.authenticated.store(true, Ordering::Relaxed);
                Ok(Auth::Accept)
            }
            Ok(info) => {
                info!(peer = %self.user.fmt_short(), user, uid = info.uid,
                    "mesh SSH: peer not permitted to log in as this user");
                Ok(Auth::reject())
            }
            Err(e) => {
                debug!(peer = %self.user.fmt_short(), user, error = %e,
                    "mesh SSH: requested login user not found");
                Ok(Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels
            .retain(|_, state| !state.finished.is_cancelled());
        self.channels.insert(
            channel.id(),
            ChannelState {
                channel: Some(channel),
                ..Default::default()
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // `ssh -L`, `ssh -D` and `ProxyJump` all ride this channel type.
        // Dropping `reply` on an early return refuses the channel.
        if self.authorized_login().is_none() {
            return Ok(());
        }
        let Ok(port) = u16::try_from(port_to_connect) else {
            debug!(peer = %self.user.fmt_short(), port_to_connect,
                "mesh SSH: rejecting forward to an out-of-range port");
            return Ok(());
        };
        let Some(slot) = self.forwarded_slot() else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let target = format!("{host_to_connect}:{port}");
        let peer = self.user;
        let handle = session.handle();
        // Connect off the session task: it is shared by every channel on this
        // connection, so a slow or black-holed connect here would stall the
        // peer's shells and its other forwards. The open is answered once the
        // connect settles, so a failure reaches the client as "connect failed".
        spawn_forward(&self.token, async move {
            let _slot = slot;
            let connected = timeout(CONNECT_TIMEOUT, TcpStream::connect(&target)).await;
            let upstream = match connected {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    debug!(peer = %peer.fmt_short(), %target, error = %e,
                        "mesh SSH: forwarded connection failed");
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                    return;
                }
                Err(_) => {
                    debug!(peer = %peer.fmt_short(), %target,
                        "mesh SSH: forwarded connection timed out");
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                    return;
                }
            };
            disable_nagle(&upstream);
            debug!(peer = %peer.fmt_short(), %target, "mesh SSH: forwarding to");
            reply.accept().await;
            splice(channel, handle, upstream).await;
        });
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // `ssh -L <port>:/run/some.sock` and anything forwarding a unix socket
        // (docker, gpg-agent, a database's local socket).
        let Some(info) = self.authorized_login() else {
            return Ok(());
        };
        let Some(slot) = self.forwarded_slot() else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let path = PathBuf::from(socket_path);
        let peer = self.user;
        let handle = session.handle();
        spawn_forward(&self.token, async move {
            let _slot = slot;
            match timeout(CONNECT_TIMEOUT, account_socket::connect(info, path.clone())).await {
                Ok(Ok(sock)) => {
                    debug!(peer = %peer.fmt_short(), socket = %path.display(),
                        "mesh SSH: forwarding to");
                    reply.accept().await;
                    splice(channel, handle, sock).await;
                }
                Ok(Err(e)) => {
                    debug!(peer = %peer.fmt_short(), socket = %path.display(), error = %e,
                        "mesh SSH: forwarded socket connection failed");
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
                Err(_) => {
                    debug!(peer = %peer.fmt_short(), socket = %path.display(),
                        "mesh SSH: forwarded socket connection timed out");
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // `ssh -R`: this host listens, the peer's side answers.
        let Some(info) = self.authorized_login() else {
            return Ok(false);
        };
        if !self.reverse_forward_room(false) {
            return Ok(false);
        }
        let Ok(requested) = u16::try_from(*port) else {
            return Ok(false);
        };
        // The daemon binds as root; a privileged port stays root's, as in sshd.
        if requested != 0 && requested < 1024 && info.uid != 0 {
            warn!(peer = %self.user.fmt_short(), user = %info.name, port = requested,
                "mesh SSH: refusing a privileged reverse forward port");
            return Ok(false);
        }
        let bind = SocketAddr::new(reverse_bind_addr(address), requested);
        let listener = match TcpListener::bind(bind).await {
            Ok(l) => l,
            Err(e) => {
                warn!(peer = %self.user.fmt_short(), %bind, error = %e,
                    "mesh SSH: cannot bind a reverse forward");
                return Ok(false);
            }
        };
        // Port 0 means "pick one and tell me": the client needs the real port
        // back, both to print it and to cancel the forward later.
        let bound = listener.local_addr().map(|a| a.port()).unwrap_or(requested);
        *port = bound as u32;

        let token = self.token.child_token();
        self.forwards
            .insert((address.to_string(), *port), token.clone());

        info!(peer = %self.user.fmt_short(), listen = %SocketAddr::new(bind.ip(), bound),
            "mesh SSH: reverse forward open");
        let handle = session.handle();
        let peer = self.user;
        // The client matches an incoming forwarded connection against the
        // address it asked to have bound, so echo that back rather than the
        // address we narrowed it to.
        let advertised = address.to_string();
        let slots = Arc::clone(&self.forwarded);
        // Cancelling this listener leaves its open connections alone, so
        // they end with the SSH connection instead.
        let connection = self.token.clone();
        tokio::spawn(async move {
            loop {
                let (sock, origin) = tokio::select! {
                    _ = token.cancelled() => break,
                    accepted = accept_retrying("mesh SSH reverse forward", || listener.accept()) => accepted,
                };
                let Some(slot) = forwarded_slot(&slots, peer) else {
                    continue;
                };
                disable_nagle(&sock);
                let handle = handle.clone();
                let advertised = advertised.clone();
                spawn_forward(&connection, async move {
                    let _slot = slot;
                    let opened = handle
                        .channel_open_forwarded_tcpip(
                            advertised,
                            bound as u32,
                            origin.ip().to_string(),
                            origin.port() as u32,
                        )
                        .await;
                    match opened {
                        Ok(channel) => splice(channel, handle, sock).await,
                        Err(e) => debug!(peer = %peer.fmt_short(), error = %e,
                            "mesh SSH: peer refused a reverse-forwarded connection"),
                    }
                });
            }
            debug!(port = bound, "mesh SSH: reverse forward closed");
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // Not ours to cancel: say so instead of reporting a success the client
        // would read as "the port is free now".
        Ok(self
            .forwards
            .remove(&(address.to_string(), port))
            .inspect(CancellationToken::cancel)
            .is_some())
    }

    async fn streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // `ssh -R /path/on/this/host.sock:...`, how gpg-agent and ssh-agent
        // sockets are published onto a remote host.
        let Some(info) = self.authorized_login() else {
            return Ok(false);
        };
        if !self.reverse_forward_room(self.socket_forwards.contains_key(socket_path)) {
            return Ok(false);
        }
        // Bound by the login account itself, so it lands only where that
        // account could have created it and belongs to it from the start. A
        // stale socket of the account's own at the path is replaced.
        let path = PathBuf::from(socket_path);
        let account_socket::Bound { listener, file } = match account_socket::listen(
            Arc::clone(&info),
            path.clone(),
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                warn!(peer = %self.user.fmt_short(), socket = socket_path, error = %format!("{e:#}"),
                    "mesh SSH: cannot bind a reverse socket forward");
                return Ok(false);
            }
        };

        if let Some(previous) = self.socket_forwards.remove(socket_path) {
            previous.cancel();
        }
        let token = self.token.child_token();
        self.socket_forwards
            .insert(socket_path.to_string(), token.clone());

        info!(peer = %self.user.fmt_short(), socket = socket_path,
            "mesh SSH: reverse socket forward open");
        let handle = session.handle();
        let peer = self.user;
        let advertised = socket_path.to_string();
        let slots = Arc::clone(&self.forwarded);
        // Cancelling this listener leaves its open connections alone, so
        // they end with the SSH connection instead.
        let connection = self.token.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = tokio::select! {
                    _ = token.cancelled() => break,
                    accepted = accept_retrying("mesh SSH reverse socket forward", || listener.accept()) => accepted,
                };
                let Some(slot) = forwarded_slot(&slots, peer) else {
                    continue;
                };
                let handle = handle.clone();
                let advertised = advertised.clone();
                spawn_forward(&connection, async move {
                    let _slot = slot;
                    match handle.channel_open_forwarded_streamlocal(advertised).await {
                        Ok(channel) => splice(channel, handle, sock).await,
                        Err(e) => debug!(peer = %peer.fmt_short(), error = %e,
                            "mesh SSH: peer refused a reverse-forwarded socket connection"),
                    }
                });
            }
            // The listener holds the only reference to this path; take the
            // socket file with it so the next session can bind again.
            drop(listener);
            if let Err(e) = account_socket::remove_socket(info, path.clone(), file).await {
                debug!(socket = %path.display(), error = %format!("{e:#}"),
                    "mesh SSH: cannot remove a reverse-forwarded socket");
            }
            debug!(socket = %path.display(), "mesh SSH: reverse socket forward closed");
        });
        Ok(true)
    }

    async fn cancel_streamlocal_forward(
        &mut self,
        socket_path: &str,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(self
            .socket_forwards
            .remove(socket_path)
            .inspect(CancellationToken::cancel)
            .is_some())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // `ssh -A`: a socket on this host that speaks to the client's agent, so
        // a key never leaves the machine it lives on. The socket belongs to
        // this channel and goes away with it.
        let Some(info) = self.authorized_login() else {
            return Ok(false);
        };
        let Some(state) = self.channels.get(&channel) else {
            return Ok(false);
        };
        let token = state.finished.child_token();
        let peer = self.user;
        let (agent_dir, account_socket::Bound { listener, file }) =
            match open_agent_socket(Arc::clone(&info)).await {
                Ok(a) => a,
                Err(e) => {
                    warn!(peer = %peer.fmt_short(), error = %e,
                    "mesh SSH: cannot set up agent forwarding");
                    return Ok(false);
                }
            };
        let path = agent_dir.join(AGENT_SOCKET);
        let accept_token = token.clone();
        let socket = path.clone();
        let handle = session.handle();
        let slots = Arc::clone(&self.forwarded);
        // Cancelling this listener leaves its open connections alone, so
        // they end with the SSH connection instead.
        let connection = self.token.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = tokio::select! {
                    _ = accept_token.cancelled() => break,
                    accepted = accept_retrying("mesh SSH agent socket", || listener.accept()) => accepted,
                };
                let Some(slot) = forwarded_slot(&slots, peer) else {
                    continue;
                };
                let handle = handle.clone();
                spawn_forward(&connection, async move {
                    let _slot = slot;
                    match handle.channel_open_agent().await {
                        Ok(channel) => splice(channel, handle, sock).await,
                        Err(e) => debug!(peer = %peer.fmt_short(), error = %e,
                            "mesh SSH: peer refused an agent connection"),
                    }
                });
            }
            drop(listener);
            remove_agent_dir(info, agent_dir, Some(file)).await;
            debug!(socket = %socket.display(), "mesh SSH: agent forwarding closed");
        });

        // Safe: the channel was there at the top of this method and `&mut self`
        // has not been released since.
        if let Some(state) = self.channels.get_mut(&channel) {
            state
                .env
                .push(("SSH_AUTH_SOCK".to_string(), path.display().to_string()));
            state.agent = Some(token.drop_guard());
        }
        Ok(true)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !env_accepted(variable_name) {
            debug!(peer = %self.user.fmt_short(), variable = variable_name,
                "mesh SSH: not accepting this environment variable");
            return session.channel_failure(channel);
        }
        let Some(state) = self.channels.get_mut(&channel) else {
            return session.channel_failure(channel);
        };
        state
            .env
            .push((variable_name.to_string(), variable_value.to_string()));
        session.channel_success(channel)
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(number) = signal_number(&signal) else {
            debug!(peer = %self.user.fmt_short(), ?signal, "mesh SSH: unknown signal, ignored");
            return Ok(());
        };
        if let Some(child) = self.channels.get(&channel).and_then(|s| s.child.as_ref()) {
            debug!(peer = %self.user.fmt_short(), ?signal, "mesh SSH: signalling the session");
            child.signal(number);
        }
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // X11 forwarding is not implemented. Answer it: russh's default replies
        // nothing at all, and `ssh -X` then waits on a request that will never
        // come back instead of printing "X11 forwarding request failed" and
        // carrying on with a working shell.
        debug!(peer = %self.user.fmt_short(), "mesh SSH: refusing X11 forwarding (not supported)");
        session.channel_failure(channel)
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The client closed the channel. Hang up anything still running under
        // it; the rest of the connection's channels carry on.
        if let Some(state) = self.channels.remove(&channel)
            && let Some(child) = &state.child
        {
            child.signal(libc::SIGHUP);
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The PTY belongs to this channel alone: a second channel on the same
        // connection must keep its plain pipes.
        let Some(state) = self.channels.get_mut(&channel) else {
            return self.fail(
                channel,
                "pty requested on a channel that is not open",
                session,
            );
        };
        state.pty = Some(PtyReq {
            term: term.to_string(),
            col: col_width as u16,
            row: row_height as u16,
        });
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start_or_fail(
            channel,
            None,
            "shell requested on a channel with no session",
            session,
        )
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.start_or_fail(
            channel,
            Some(cmd),
            "exec requested on a channel with no session",
            session,
        )
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // `sftp` is not optional in practice: OpenSSH 9.0+ `scp` speaks the SFTP
        // protocol by default, so without this both `scp` and `sftp` to a mesh
        // host fail. Every branch must answer the request -- russh's default
        // handler replies nothing at all, which leaves the client waiting
        // forever instead of reporting an error.
        if name != "sftp" {
            debug!(peer = %self.user.fmt_short(), subsystem = name,
                "mesh SSH: rejecting unsupported subsystem");
            return session.channel_failure(channel);
        }
        // `sshd -T` behind it is a child process: keep it off the worker.
        let command = match tokio::task::spawn_blocking(sftp_subsystem_command).await {
            Ok(command) => command,
            Err(e) => {
                warn!(error = %e, "mesh SSH: sftp server lookup failed");
                None
            }
        };
        let Some(command) = command else {
            warn!(peer = %self.user.fmt_short(),
                "mesh SSH: no sftp-server binary found, so scp and sftp cannot work. \
                 Install the OpenSSH sftp server package (openssh-sftp-server on Debian \
                 and Ubuntu, openssh-server elsewhere)");
            return session.channel_failure(channel);
        };
        // Run it through the login shell like the exec path, which is what a
        // stock sshd does for a subsystem too.
        self.start_or_fail(
            channel,
            Some(command),
            "subsystem requested on a channel with no session",
            session,
        )
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Only the channel that asked for a PTY has somewhere to send this; a
        // resize on any other channel is not an error, just nothing to do.
        if let Some(tx) = self
            .channels
            .get(&channel)
            .and_then(|s| s.resize_tx.as_ref())
        {
            let _ = tx.send(Size::new(row_height as u16, col_width as u16));
        }
        session.channel_success(channel)
    }
}

/// Run one forwarded connection until it ends or the SSH connection does,
/// whichever is first. Without that, a target that keeps its side open would
/// hold the task and its socket in the daemon for good.
fn spawn_forward(
    connection: &CancellationToken,
    forward: impl Future<Output = ()> + Send + 'static,
) {
    tokio::spawn(connection.child_token().run_until_cancelled_owned(forward));
}

/// Pump an SSH channel and a local socket against each other until either side
/// closes, then end the channel. Every forwarded connection is this: the
/// channel *is* the socket, whichever side asked for it.
async fn splice<S>(channel: Channel<Msg>, handle: Handle, mut local: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let channel_id = channel.id();
    let mut stream = channel.into_stream();
    if let Err(e) = tokio::io::copy_bidirectional(&mut stream, &mut local).await {
        debug!(channel = %channel_id, error = %e, "mesh SSH: forwarded connection ended early");
    }
    let _ = handle.eof(channel_id).await;
    let _ = handle.close(channel_id).await;
}

/// File name of the agent-forwarding socket inside its private directory.
const AGENT_SOCKET: &str = "agent.sock";

/// Create the agent-forwarding socket for one session: a private directory
/// holding a single unix socket, both owned by the login account, so nothing
/// but that account can talk to the peer's ssh-agent through it. Returns the
/// directory and the bound listener; the socket the session's `SSH_AUTH_SOCK`
/// names is [`AGENT_SOCKET`] inside that directory.
///
/// Both are created by the login account itself, so root never chowns or
/// follows a path that account can change. The directory name is random and
/// created exclusively, so nothing can be waiting at the path.
async fn open_agent_socket(info: Arc<LoginInfo>) -> Result<(PathBuf, account_socket::Bound)> {
    // `/tmp`, as sshd uses, not `temp_dir()`: on macOS that is the daemon's
    // own per-user directory, which the login account cannot enter.
    let dir =
        PathBuf::from("/tmp").join(format!("rayfish-ssh-agent.{:016x}", rand::random::<u64>()));
    account_socket::create_dir(Arc::clone(&info), dir.clone())
        .await
        .context("creating the agent socket directory")?;
    match account_socket::listen(Arc::clone(&info), dir.join(AGENT_SOCKET)).await {
        Ok(bound) => Ok((dir, bound)),
        Err(e) => {
            remove_agent_dir(info, dir, None).await;
            Err(e).context("binding the agent socket")
        }
    }
}

/// Remove an agent socket directory and the socket `file` in it, as the login
/// account.
async fn remove_agent_dir(
    info: Arc<LoginInfo>,
    dir: PathBuf,
    file: Option<account_socket::SocketFile>,
) {
    let removed = match file {
        Some(file) => {
            account_socket::remove_socket(Arc::clone(&info), dir.join(AGENT_SOCKET), file).await
        }
        None => Ok(()),
    };
    let removed = match removed {
        Ok(()) => account_socket::remove_dir(info, dir.clone()).await,
        Err(e) => Err(e),
    };
    if let Err(e) = removed {
        debug!(dir = %dir.display(), error = %format!("{e:#}"),
            "mesh SSH: cannot remove an agent socket directory");
    }
}

/// Which local address an `ssh -R` listener binds. A reverse forward publishes
/// the *peer's* service on this host, so a wildcard or external bind address is
/// narrowed to loopback, exactly what a stock sshd does with its default
/// `GatewayPorts no`. The client's default (`localhost`) already lands there.
fn reverse_bind_addr(address: &str) -> IpAddr {
    match address {
        "" | "localhost" | "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "::1" => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => {
            debug!(
                requested = other,
                "mesh SSH: reverse forward narrowed to loopback"
            );
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use crate::ssh::protocol::server_config;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use crate::ssh::unix::local;
    use crate::ssh::unix::server::LOGIN_GRACE;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use crate::ssh::unix::server::serve;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use crate::ssh::unix::session::Origin;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use crate::ssh::unix::testing::id;
    use crate::ssh::unix::testing::{
        AcceptAnyHost, connect_to_test_server, connect_watching_openings, drain, serve_one,
        test_account,
    };
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use anyhow::Result;
    use russh::client::Msg as ClientMsg;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use russh::keys::{Algorithm, PrivateKey};
    use russh::{Channel, ChannelMsg, ChannelOpenFailure, Sig, client};
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    use std::net::SocketAddr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    /// Run a self-SSH server on loopback that admits each connection the way
    /// the daemon does: as the local uid owning the client socket, or not at
    /// all. Returns the address clients dial.
    #[cfg(target_os = "linux")]
    fn spawn_self_ssh_server() -> Result<SocketAddr> {
        let mesh = local::bind(Ipv6Addr::LOCALHOST, 0)?;
        let local = local::bind(Ipv6Addr::LOCALHOST, 0)?;
        let address = local.local_addr()?;
        let config = Arc::new(server_config(PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ed25519,
        )?));
        tokio::spawn(async move {
            loop {
                let Ok((stream, client)) = local::accept(&mesh, Some(&local)).await else {
                    return;
                };
                let server = stream.local_addr().expect("server address");
                let Some(uid) = local::uid(client, server).await else {
                    continue;
                };
                let handler = SshHandler::new(
                    UserPolicy::local(uid),
                    id(1),
                    None,
                    Origin { client, server },
                );
                tokio::spawn(serve(Arc::clone(&config), stream, handler, LOGIN_GRACE));
            }
        });
        Ok(address)
    }

    /// An SSH client to `address` whose TCP socket belongs to an `nc` child,
    /// as a real self-SSH client's does. `None` without `nc`.
    #[cfg(target_os = "linux")]
    async fn self_ssh_client(
        address: SocketAddr,
    ) -> Result<Option<(tokio::process::Child, client::Handle<AcceptAnyHost>)>> {
        let Some(mut nc) = local::tests::nc_client(address) else {
            return Ok(None);
        };
        let stdout = nc.stdout.take().expect("piped stdout");
        let stdin = nc.stdin.take().expect("piped stdin");
        let handle = client::connect_stream(
            Arc::new(client::Config::default()),
            tokio::io::join(stdout, stdin),
            AcceptAnyHost { opened: None },
        )
        .await?;
        Ok(Some((nc, handle)))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn self_ssh_authenticates_the_socket_owner_and_executes() -> Result<()> {
        let address = spawn_self_ssh_server()?;
        if uzers::get_effective_uid() != 0 {
            let Some((_nc, mut denied)) = self_ssh_client(address).await? else {
                return Ok(());
            };
            assert!(!denied.authenticate_none("root").await?.success());
        }
        let Some((_nc, mut handle)) = self_ssh_client(address).await? else {
            return Ok(());
        };
        assert!(handle.authenticate_none(test_account()).await?.success());
        let mut channel = handle.channel_open_session().await?;
        channel.exec(true, "printf self-ssh-ok").await?;
        let (output, code) = drain(&mut channel).await;
        assert_eq!(output, "self-ssh-ok");
        assert_eq!(code, Some(0));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_forward_into_self_ssh_is_not_a_login_as_the_daemon() -> Result<()> {
        // `ssh -J host host` or `-L` to this host's own SSH port: the daemon
        // dials it as root, and must not be taken for a local root client.
        let address = spawn_self_ssh_server()?;
        let peer = connect_to_test_server().await;
        let tunnel = peer
            .channel_open_direct_tcpip(
                address.ip().to_string(),
                address.port().into(),
                "127.0.0.1",
                1,
            )
            .await?;
        let attempt = client::connect_stream(
            Arc::new(client::Config::default()),
            tunnel.into_stream(),
            AcceptAnyHost { opened: None },
        )
        .await;
        let admitted = match attempt {
            Ok(mut handle) => matches!(
                handle.authenticate_none(test_account()).await,
                Ok(result) if result.success()
            ),
            Err(_) => false,
        };
        assert!(!admitted, "a daemon-dialed connection logged in");
        Ok(())
    }

    /// The same, plus the channels the server opens back to the client: what a
    /// reverse forward and agent forwarding deliver.
    async fn connect_and_watch_openings() -> (
        client::Handle<AcceptAnyHost>,
        mpsc::UnboundedReceiver<Channel<ClientMsg>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            connect_watching_openings(Some(tx), test_account(), LOGIN_GRACE).await,
            rx,
        )
    }

    #[tokio::test]
    async fn an_authenticated_session_outlives_the_login_grace() {
        // The grace has to stop counting once a peer is admitted, or every
        // session would be cut off partway through whatever it was doing.
        // Allow the cryptographic handshake to complete under parallel test
        // load, then wait past the same grace before using the session.
        let grace = Duration::from_secs(2);
        let handle = connect_watching_openings(None, test_account(), grace).await;
        tokio::time::sleep(grace + Duration::from_millis(100)).await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open a session channel after the grace has passed");
        channel.exec(true, "echo alive").await.expect("exec");
        let (out, code) = drain(&mut channel).await;
        assert!(out.contains("alive"), "output after the grace: {out}");
        assert_eq!(code, Some(0));
    }

    #[tokio::test]
    async fn concurrent_channels_keep_their_own_output_and_pty() {
        // Both channels are open before either one starts a command, so a
        // single per-connection slot would let the second clobber the first.
        // `$TERM` is the tell: it is set only for a PTY session, so the pipe
        // channel seeing it would mean the PTY request leaked across channels.
        let handle = connect_to_test_server().await;
        let mut tty = handle
            .channel_open_session()
            .await
            .expect("open pty channel");
        let mut pipe = handle
            .channel_open_session()
            .await
            .expect("open pipe channel");

        tty.request_pty(true, "xterm-rayfish", 80, 24, 0, 0, &[])
            .await
            .expect("request pty");
        tty.exec(true, "echo on-tty term=$TERM")
            .await
            .expect("exec");
        pipe.exec(true, "echo on-pipe term=$TERM")
            .await
            .expect("exec");

        let (tty_out, tty_code) = drain(&mut tty).await;
        let (pipe_out, pipe_code) = drain(&mut pipe).await;

        assert!(tty_out.contains("on-tty"), "pty channel output: {tty_out}");
        assert!(!tty_out.contains("on-pipe"), "cross-talk: {tty_out}");
        assert!(
            tty_out.contains("term=xterm-rayfish"),
            "the pty channel gets its terminal: {tty_out}"
        );
        assert_eq!(tty_code, Some(0));

        assert!(
            pipe_out.contains("on-pipe"),
            "pipe channel output: {pipe_out}"
        );
        assert!(!pipe_out.contains("on-tty"), "cross-talk: {pipe_out}");
        assert!(
            !pipe_out.contains("xterm-rayfish"),
            "the pty must not leak onto the other channel: {pipe_out}"
        );
        assert!(
            !pipe_out.contains('\r'),
            "a pipe session is not line-translated: {pipe_out:?}"
        );
        assert_eq!(pipe_code, Some(0));
    }

    #[tokio::test]
    async fn pty_hangup_drains_output_larger_than_the_client_window() {
        let config = client::Config {
            window_size: 4,
            ..client::Config::default()
        };
        let addr = serve_one(LOGIN_GRACE).await;
        let mut client = client::connect(Arc::new(config), addr, AcceptAnyHost { opened: None })
            .await
            .expect("connect");
        assert!(
            client
                .authenticate_none(test_account())
                .await
                .expect("auth")
                .success()
        );
        let mut channel = client.channel_open_session().await.expect("open session");
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .expect("request pty");
        channel
            .exec(true, "printf completed; exit 23")
            .await
            .expect("exec");
        let (output, code) = drain(&mut channel).await;
        assert_eq!(output, "completed");
        assert_eq!(code, Some(23));
    }

    #[tokio::test]
    async fn direct_tcpip_open_fails_when_the_target_refuses() {
        // Nothing listens on the port. The open must fail as "connect failed",
        // which is what `ssh -L` prints, rather than hand the client a channel
        // that will never carry data.
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind to claim a port");
        let port = dead.local_addr().expect("address").port();
        drop(dead);

        let handle = connect_to_test_server().await;
        let opened = timeout(
            Duration::from_secs(20),
            handle.channel_open_direct_tcpip("127.0.0.1", port as u32, "127.0.0.1", 1234),
        )
        .await
        .expect("a forward to a refused port must not hang");
        assert!(
            matches!(
                opened,
                Err(russh::Error::ChannelOpenFailure(
                    ChannelOpenFailure::ConnectFailed
                ))
            ),
            "want a connect-failed refusal, got {:?}",
            opened.map(|c| c.id())
        );
    }

    #[tokio::test]
    async fn reverse_forward_carries_a_connection_back_to_the_client() {
        // `ssh -R`: this host listens, and each connection to the bound port
        // becomes a channel the *server* opens to the client.
        let (handle, mut opened) = connect_and_watch_openings().await;
        let port = handle
            .tcpip_forward("localhost", 0)
            .await
            .expect("reverse forward request");
        assert_ne!(port, 0, "a port-0 request must come back with the real one");

        let mut local = TcpStream::connect((Ipv4Addr::LOCALHOST, port as u16))
            .await
            .expect("connect to the reverse-forwarded port");
        let channel = timeout(Duration::from_secs(20), opened.recv())
            .await
            .expect("no forwarded channel arrived")
            .expect("the connection dropped");

        let mut stream = channel.into_stream();
        local.write_all(b"ping").await.expect("write on the socket");
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(20), stream.read_exact(&mut buf))
            .await
            .expect("the forwarded bytes never arrived")
            .expect("read from the channel");
        assert_eq!(&buf, b"ping");

        stream.write_all(b"pong").await.expect("write back");
        timeout(Duration::from_secs(20), local.read_exact(&mut buf))
            .await
            .expect("nothing came back the other way")
            .expect("read from the socket");
        assert_eq!(&buf, b"pong", "the forward carries both directions");

        handle
            .cancel_tcpip_forward("localhost", port)
            .await
            .expect("cancel the forward");
        // The listener goes with the cancellation, so the port stops answering.
        let mut refused = false;
        for _ in 0..40 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port as u16))
                .await
                .is_err()
            {
                refused = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(refused, "a cancelled forward must release its port");
    }

    #[tokio::test]
    async fn direct_streamlocal_channel_reaches_a_unix_socket() {
        // `ssh -L <port>:/path/to.sock`: docker, gpg-agent, database sockets.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("echo.sock");
        let echo = UnixListener::bind(&path).expect("bind echo socket");
        let handle = connect_to_test_server().await;
        let channel = handle
            .channel_open_direct_streamlocal(path.display().to_string())
            .await
            .expect("open direct-streamlocal channel");

        let mut stream = channel.into_stream();
        timeout(Duration::from_secs(20), async {
            let (mut socket, _) = echo.accept().await.expect("accept forwarded connection");
            let mut buf = [0u8; 4];
            stream.write_all(b"ping").await.expect("write to channel");
            socket.read_exact(&mut buf).await.expect("read from socket");
            assert_eq!(&buf, b"ping");
            socket.write_all(b"pong").await.expect("write to socket");
            stream
                .read_exact(&mut buf)
                .await
                .expect("read from channel");
            assert_eq!(&buf, b"pong");
        })
        .await
        .expect("forwarded socket round trip timed out");
    }

    /// Whether the other end of `socket` fully closes within `limit`. A half
    /// close (end of file) does not count.
    async fn hangs_up_within(socket: UnixStream, limit: Duration) -> bool {
        let socket = socket.into_std().expect("a std socket");
        let millis = i32::try_from(limit.as_millis()).expect("a short limit");
        tokio::task::spawn_blocking(move || {
            let mut poll = libc::pollfd {
                fd: std::os::fd::AsRawFd::as_raw_fd(&socket),
                // Always reported on Linux. macOS reports it only when asked.
                events: libc::POLLHUP,
                revents: 0,
            };
            // SAFETY: one valid pollfd, and `socket` outlives the call.
            let ready = unsafe { libc::poll(&mut poll, 1, millis) };
            ready == 1 && poll.revents & libc::POLLHUP != 0
        })
        .await
        .expect("poll task")
    }

    /// A target that stays open after end of file must not keep the forward, its
    /// socket and its task alive once the SSH connection is gone.
    #[tokio::test]
    async fn a_forwarded_connection_ends_with_the_ssh_connection() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("silent.sock");
        let silent = UnixListener::bind(&path).expect("bind socket");
        let handle = connect_to_test_server().await;
        let channel = handle
            .channel_open_direct_streamlocal(path.display().to_string())
            .await
            .expect("open direct-streamlocal channel");
        let (socket, _) = timeout(Duration::from_secs(20), silent.accept())
            .await
            .expect("forward timed out")
            .expect("accept forwarded connection");
        handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await
            .expect("disconnect");
        drop((channel, handle));
        assert!(hangs_up_within(socket, Duration::from_secs(10)).await);
    }

    #[tokio::test]
    async fn a_connection_can_open_more_than_ten_session_channels() {
        let handle = connect_to_test_server().await;
        let mut open = Vec::new();
        for _ in 0..12 {
            open.push(
                handle
                    .channel_open_session()
                    .await
                    .expect("open a concurrent session"),
            );
        }
    }

    #[tokio::test]
    async fn a_connection_cannot_hold_unbounded_reverse_forwards() {
        let handle = connect_to_test_server().await;
        for _ in 0..MAX_REVERSE_FORWARDS {
            handle
                .tcpip_forward("localhost", 0)
                .await
                .expect("a reverse forward within the limit");
        }
        assert!(
            handle.tcpip_forward("localhost", 0).await.is_err(),
            "a reverse forward past the limit must be refused"
        );
    }

    #[tokio::test]
    async fn a_held_socket_forward_can_be_replaced_at_the_limit() {
        // Re-requesting a forward the connection already holds replaces it;
        // it does not count as one more.
        let handle = connect_to_test_server().await;
        for _ in 1..MAX_REVERSE_FORWARDS {
            handle
                .tcpip_forward("localhost", 0)
                .await
                .expect("a reverse forward within the limit");
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("r.sock").display().to_string();
        handle
            .streamlocal_forward(path.clone())
            .await
            .expect("the last forward within the limit");
        handle
            .streamlocal_forward(path)
            .await
            .expect("replacing a held forward at the limit");
    }

    #[tokio::test]
    async fn a_reverse_forward_cannot_carry_unbounded_connections() {
        // Anyone on this host can connect to a `-R` port; each connection
        // becomes a channel to the client, under the same cap as `-L`.
        let (handle, mut opened) = connect_and_watch_openings().await;
        let port = handle
            .tcpip_forward("localhost", 0)
            .await
            .expect("reverse forward request");
        let mut held = Vec::new();
        let mut channels = Vec::new();
        for _ in 0..MAX_FORWARDED_CHANNELS {
            held.push(
                TcpStream::connect((Ipv4Addr::LOCALHOST, port as u16))
                    .await
                    .expect("connect"),
            );
            channels.push(
                timeout(Duration::from_secs(20), opened.recv())
                    .await
                    .expect("no forwarded channel")
                    .expect("connection dropped"),
            );
        }
        let mut extra = TcpStream::connect((Ipv4Addr::LOCALHOST, port as u16))
            .await
            .expect("connect");
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(20), extra.read(&mut byte))
            .await
            .expect("a connection past the limit must be closed");
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn session_env_takes_locale_and_drops_the_rest() {
        // `SendEnv`/`SetEnv` may describe the client's locale, not steer the
        // login shell: a peer that could set LD_PRELOAD would be running its
        // own code inside every session.
        let handle = connect_to_test_server().await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel
            .set_env(false, "LC_RAYFISH", "kept")
            .await
            .expect("set an accepted variable");
        channel
            .set_env(false, "LD_PRELOAD", "/tmp/evil.so")
            .await
            .expect("set a rejected variable");
        channel
            .exec(true, "echo env:$LC_RAYFISH:$LD_PRELOAD:")
            .await
            .expect("exec");
        let (out, code) = drain(&mut channel).await;
        assert!(out.contains("env:kept::"), "session environment: {out}");
        assert_eq!(code, Some(0));
    }

    #[tokio::test]
    async fn a_signal_request_reaches_the_session_process() {
        // The client asking to kill what it started, and the exit reported as
        // the signal it was rather than an invented status code.
        let handle = connect_to_test_server().await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel.exec(true, "sleep 30").await.expect("exec");

        // The signal is repeated because it is only deliverable once the child
        // exists, and nothing on the wire says when that is.
        let mut signalled = None;
        for _ in 0..100 {
            let _ = channel.signal(Sig::TERM).await;
            match timeout(Duration::from_millis(200), channel.wait()).await {
                Ok(Some(ChannelMsg::ExitSignal { signal_name, .. })) => {
                    signalled = Some(format!("{signal_name:?}"));
                }
                Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
                Ok(Some(_)) => {}
                Err(_) => continue,
            }
        }
        assert_eq!(
            signalled.as_deref(),
            Some("TERM"),
            "the session must end reported as killed by SIGTERM"
        );
    }

    #[tokio::test]
    async fn a_completed_command_removes_its_agent_socket_on_a_reused_connection() {
        let handle = connect_to_test_server().await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel.agent_forward(true).await.expect("request an agent");
        channel
            .exec(true, "printf '%s' \"$SSH_AUTH_SOCK\"")
            .await
            .expect("exec");
        let (path, code) = drain(&mut channel).await;
        assert_eq!(code, Some(0));
        assert!(!path.is_empty(), "the command must receive an agent socket");
        timeout(Duration::from_secs(20), async {
            while tokio::fs::try_exists(&path)
                .await
                .expect("check agent socket")
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the agent socket outlived its command");

        handle
            .channel_open_session()
            .await
            .expect("the connection must remain reusable");
    }

    #[tokio::test]
    async fn agent_forwarding_hands_the_session_a_socket_that_reaches_the_client() {
        // `ssh -A`: the session gets an SSH_AUTH_SOCK whose other end is the
        // client's agent, so a key never has to live on this host.
        let (handle, mut opened) = connect_and_watch_openings().await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel.agent_forward(true).await.expect("request an agent");
        channel
            .exec(true, "printf '%s\\n' \"$SSH_AUTH_SOCK\"; sleep 5")
            .await
            .expect("exec");

        // Read the path the session was given, while it is still running (the
        // socket lives exactly as long as the channel).
        let mut path = String::new();
        for _ in 0..100 {
            match timeout(Duration::from_secs(20), channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => {
                    path.push_str(&String::from_utf8_lossy(&data));
                    if path.contains('\n') {
                        break;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        let path = path.trim().to_string();
        assert!(
            path.starts_with("/tmp/rayfish-ssh-agent."),
            "the session's SSH_AUTH_SOCK: {path:?}"
        );

        let mut sock = UnixStream::connect(&path)
            .await
            .expect("the session's agent socket must accept connections");
        let agent = timeout(Duration::from_secs(20), opened.recv())
            .await
            .expect("no agent channel reached the client")
            .expect("the connection dropped");

        // What the session writes to the socket comes out on the client's side
        // of the agent channel, which is where a real ssh-agent would answer.
        sock.write_all(b"ping").await.expect("write to the socket");
        let mut stream = agent.into_stream();
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(20), stream.read_exact(&mut buf))
            .await
            .expect("the agent bytes never arrived")
            .expect("read from the agent channel");
        assert_eq!(&buf, b"ping");
    }

    /// Kept out of the normal run: an interactive login shell depends on the
    /// host's shell and its rc files, and as root it goes through `login(1)`,
    /// which writes real utmp/wtmp records. Run it deliberately, as root, to
    /// exercise the login handoff:
    ///
    /// ```text
    /// cargo test --lib -- --ignored --exact ssh::tests::a_login_shell_runs_and_exits
    /// ```
    #[tokio::test]
    #[ignore]
    async fn a_login_shell_runs_and_exits() {
        // Reaching `login(1)` needs a root server and a non-root login, which
        // under `sudo` is the account that invoked it.
        let login_as = match uzers::get_effective_uid() {
            0 => std::env::var("SUDO_USER").unwrap_or_else(|_| test_account()),
            _ => test_account(),
        };
        let handle = connect_watching_openings(None, login_as, LOGIN_GRACE).await;
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel
            .request_pty(true, "xterm-rayfish", 80, 24, 0, 0, &[])
            .await
            .expect("request pty");
        channel.request_shell(true).await.expect("request shell");
        // The quotes matter: the terminal echoes what we type, so the command
        // has to look different from its own output for the marker to mean the
        // shell ran it. And it is offered repeatedly because `login` flushes
        // the terminal before exec'ing the shell, so anything typed while it
        // was still printing the motd is gone.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut retype = tokio::time::Instant::now();
        let mut out = String::new();
        let mut ran = false;
        while tokio::time::Instant::now() < deadline {
            if !ran && tokio::time::Instant::now() >= retype {
                let _ = channel.data(&b"echo ray\"fish\"-marker\n"[..]).await;
                retype = tokio::time::Instant::now() + Duration::from_millis(500);
            }
            match timeout(Duration::from_millis(200), channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => {
                    out.push_str(&String::from_utf8_lossy(&data));
                    if !ran && out.contains("rayfish-marker") {
                        ran = true;
                        let _ = channel.data(&b"exit\n"[..]).await;
                    }
                }
                Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
                Ok(Some(_)) => {}
                Err(_) => continue,
            }
        }
        assert!(ran, "the login shell never ran our command: {out:?}");
    }

    #[test]
    fn reverse_forwards_bind_loopback_only() {
        // A reverse forward publishes the peer's service on this host, so a
        // wildcard bind is narrowed, like sshd's default `GatewayPorts no`.
        for (host, expected) in [
            ("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ("*", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("0.0.0.0", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("10.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ] {
            assert_eq!(reverse_bind_addr(host), expected, "bind host {host:?}");
        }
    }
}
