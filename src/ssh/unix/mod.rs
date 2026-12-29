#![cfg(unix)]

//! Embedded mesh SSH server (`ray firewall ssh on`), Tailscale-style.
//!
//! The daemon runs a small SSH server on each mesh IP's configured SSH port
//! (22 by default). A stock `ssh` client connecting to `<peer>.ray` (or the mesh IP)
//! lands here. There are no SSH keys: the connecting peer is already
//! cryptographically identified by the QUIC mesh link, and the kernel TCP stack
//! delivers the connection with the peer's mesh IP as the socket source (the
//! ingress anti-spoof check in [`crate::forward`] guarantees that IP is really
//! the peer's). We map that IP back to the peer identity via [`crate::peers::PeerTable`] and
//! admit the session iff the peer is in a shared network's `ssh_allow` list.
//! Grants are checked across verified memberships, not the network handles on
//! the current connection. Reconnecting through another network cannot hide a grant.
//!
//! Authorization is the only gate; SSH auth itself is the `none` method (the
//! identity is already proven). Which local accounts a peer may log in as comes
//! from its `SshRule.users` (see [`UserPolicy`]): empty grants any non-root
//! account, an explicit list grants exactly those, `*` grants any including root.
//!
//! An authorized peer gets what a stock sshd session gives it: shells, `exec`,
//! sftp (so `scp` works), forwarding in both directions (`ssh -L`, `-D`,
//! `ProxyJump`, `-R`, and the unix-socket forms of both), agent forwarding
//! (`ssh -A`), locale environment variables, and signals. X11 forwarding is the
//! one thing missing, and it is refused explicitly rather than left hanging.
//!
//! An interactive session is handed to `login(1)` where the host has one, so
//! the things a directly-spawned shell silently skips come from the system
//! instead of from us: the PAM account check (a locked or expired account is
//! refused), the PAM session (logind session, `XDG_RUNTIME_DIR`, resource
//! limits), the utmp/wtmp records behind `who` and `last`, `/etc/nologin` and
//! the motd. Root is the exception: `login` refuses a root session on a tty
//! outside `/etc/securetty`, and refuses it by hanging, so root (and every
//! non-interactive session, which has no login record either way) still spawns
//! the shell directly.
//!
//! Forwarding runs in the daemon, which is root, so it must not be worth more
//! than a shell on the same host. A TCP forward goes anywhere the host can
//! reach (loopback services included), exactly like a shell would, and a
//! non-root account cannot reverse-forward a privileged port. Every unix-socket
//! connect, bind and cleanup (`-L`, `-R` and agent sockets) runs in a forked
//! child that has become the login account ([`account_socket`]): there the
//! filesystem *is* the access control, and a listening service reads the
//! caller's uid from `SO_PEERCRED`. Forwards and connections are
//! capped so one peer cannot exhaust the daemon.
//!
//! Authorization is evaluated once, when the connection is accepted, so
//! `ray firewall ssh allow/deny` changes apply to *new* sessions; an
//! already-established session is not torn down by a later `deny`.
//!
//! Self-connections use a separate listener on the configured mesh SSH port.
//! The client socket's local UID authorizes login to that same account; root
//! may select any account. Mesh grants do not give local users extra privileges.
//! An IPv6 host sshd already occupying that port continues to handle self-SSH.

mod account_socket;
#[cfg(any(target_os = "macos", test))]
pub mod app_helper;
mod host_keys;
mod local;
mod login;
mod session;
mod session_env;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream as StdTcpStream};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::EndpointId;
use pty_process::Size;
use russh::server::{Auth, ChannelOpenHandle, Config, Handle, Handler, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Sig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, info, warn};

use super::authz::{SshAuthorization, SshAuthz, UserPolicy, peer_policy};
use super::protocol::server_config;
use super::{SSH_LISTEN_PORT, slots};
use crate::daemon::NetworkRegistry;
use crate::listener::accept_retrying;
use host_keys::{load_host_key, sftp_subsystem_command};
use login::{LoginInfo, resolve_login};
use session::{
    ChildProc, Exit, Origin, PtyReq, SessionSpec, run_pipe_session, run_pty_session, signal_number,
};
use session_env::env_accepted;

// The port a stock `ssh` client targets (`ssh user@host.ray`) and the internal
// port the embedded server actually binds. Both live in `crate::forward` (the
// always-compiled core) because the userspace SSH NAT there rewrites the mesh SSH port
// <-> the listen port on every platform, including Android where this module is
// gated out. We can't bind `:22` directly: a host sshd on `0.0.0.0:22` makes the
// kernel reject a more-specific `<mesh-ip>:22` bind (EADDRINUSE), so the daemon
// binds `SSH_LISTEN_PORT` and translates the port in the forwarding path instead
// of an OS-firewall redirect. Re-exported here so the public path stays stable.

/// Reverse forwards (`ssh -R`, TCP and unix socket together) one connection
/// may hold at once.
const MAX_REVERSE_FORWARDS: usize = 32;

/// Forwarded connections (`ssh -L`, `-D`, `ProxyJump`, and connections
/// accepted on `-R` and agent sockets) one connection may carry at once. A
/// browser behind `-D` opens dozens, not hundreds.
const MAX_FORWARDED_CHANNELS: usize = 256;

/// SSH connections the server holds at once, across every peer and listener.
/// Past this, new connections are closed on accept.
const MAX_CONNECTIONS: usize = 256;

/// SSH connections one mesh peer, or one local account, may hold at once, so
/// a single source cannot fill [`MAX_CONNECTIONS`] for everyone else.
const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

/// How long a `ssh -L` / `-D` forwarded connection may take to reach its target
/// before the channel is dropped. Short enough that a black-holed address fails
/// while the person who typed the command is still watching.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection has, from being accepted to completing authentication,
/// before it is dropped. Keepalives only establish that the peer is responsive;
/// without this deadline a peer could answer them forever without authenticating.
/// Generous next to a handshake that is a few round trips over a mesh link.
const LOGIN_GRACE: Duration = Duration::from_secs(60);

/// Handle to a running SSH server so the daemon can stop it on `ray down` /
/// `ssh off`. Dropping or cancelling the token tears down every listener.
pub struct SshServer {
    registry: Arc<NetworkRegistry>,
    authz: SshAuthz,
}

impl SshServer {
    pub(crate) fn new(registry: Arc<NetworkRegistry>, authz: SshAuthz) -> Self {
        Self { registry, authz }
    }

    /// Spawn a listener on each mesh address (at [`SSH_LISTEN_PORT`]). Runs until
    /// `token` is cancelled. The configured mesh SSH port is mapped to this port
    /// by the userspace NAT in `forward.rs`, with a separate listener for self-SSH.
    pub fn spawn(self, addrs: Vec<IpAddr>, token: CancellationToken) {
        session_env::warm_scope_tools();
        tokio::spawn(async move {
            let key = match load_host_key() {
                Ok(k) => k,
                Err(e) => {
                    warn!(error = %e, "mesh SSH: could not load host key; SSH disabled");
                    return;
                }
            };
            let config = Arc::new(server_config(key));
            let slots = Arc::new(slots::ConnectionSlots::new(
                MAX_CONNECTIONS,
                MAX_CONNECTIONS_PER_SOURCE,
            ));
            for addr in addrs {
                let listener = match crate::listener::bind_listener(addr, SSH_LISTEN_PORT) {
                    Ok(l) => l,
                    Err(e) => {
                        warn!(%addr, port = SSH_LISTEN_PORT, error = %e, "mesh SSH: cannot bind listener; skipping");
                        continue;
                    }
                };
                let local_listener = match addr {
                    IpAddr::V6(address) => {
                        match local::bind_retry(address, crate::forward::ssh_port()).await {
                            Ok(listener) => Some(listener),
                            Err(error) => {
                                warn!(%error, "mesh SSH: cannot bind self-SSH port; a host sshd may already own it");
                                None
                            }
                        }
                    }
                    IpAddr::V4(_) => None,
                };
                info!(%addr, port = SSH_LISTEN_PORT, mesh_port = crate::forward::ssh_port(), "mesh SSH listening");
                let registry = Arc::clone(&self.registry);
                let authz = Arc::clone(&self.authz);
                let config = Arc::clone(&config);
                let token = token.clone();
                let slots = Arc::clone(&slots);
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = token.cancelled() => break,
                            (stream, peer) = accept_retrying("mesh SSH", || {
                                local::accept(&listener, local_listener.as_ref())
                            }) => {
                                let Some(slot) = slots.admit() else {
                                    warn!(%peer, "mesh SSH: refusing a connection past the connection limit");
                                    continue;
                                };
                                disable_nagle(&stream);
                                let conn = ConnContext {
                                    config: Arc::clone(&config),
                                    registry: Arc::clone(&registry),
                                    authz: Arc::clone(&authz),
                                    slots: Arc::clone(&slots),
                                };
                                tokio::spawn(async move {
                                    let _slot = slot;
                                    handle_conn(stream, peer, conn).await;
                                });
                            }
                        }
                    }
                    debug!(%addr, "mesh SSH listener stopped");
                });
            }
        });
    }
}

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

/// Turn off Nagle on an SSH-carrying socket.
///
/// SSH is a request/response protocol made of small writes. Nagle holds a small
/// write back waiting for more data to coalesce, while the peer's delayed ACK
/// holds the acknowledgement back waiting for a reply to piggyback on, and the
/// two wait for each other until a timer breaks the tie. That costs a stall per
/// exchange: opening a session channel over a 34 ms mesh link measured 117 ms
/// with Nagle on against 84 ms for OpenSSH over a slower transport, and ansible,
/// which opens one channel per task, paid it once per task.
///
/// russh has a `nodelay` config flag, but it only applies it inside its own
/// accept loop (`run_on_socket`), and we do our own accept and hand the stream
/// to `run_stream`. So it has to be set here, on every socket carrying SSH:
/// the session itself and both directions of port forwarding.
fn disable_nagle(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        debug!(error = %e, "mesh SSH: could not set TCP_NODELAY");
    }
}

/// What every accepted connection needs from the server.
struct ConnContext {
    config: Arc<Config>,
    registry: Arc<NetworkRegistry>,
    authz: SshAuthz,
    slots: Arc<slots::ConnectionSlots>,
}

/// Resolve the connecting peer, decide authorization, and run the SSH session.
async fn handle_conn(stream: TcpStream, peer: SocketAddr, conn: ConnContext) {
    let ConnContext {
        config,
        registry,
        authz,
        slots,
    } = conn;
    // The mesh listener only ever binds our own overlay address, so a session
    // arrives over IPv6 or it is not a mesh session at all.
    let IpAddr::V6(src) = peer.ip() else {
        debug!(peer = %peer.ip(), "mesh SSH: non-IPv6 source on the mesh listener, dropping");
        return;
    };
    let (
        source,
        SshAuthorization {
            user_identity,
            policy,
            banner,
        },
    ) = if src == registry.transport.identity.local_ipv6() {
        let Ok(server) = stream.local_addr() else {
            return;
        };
        let Some(uid) = local::uid(peer, server).await else {
            debug!(%src, "mesh SSH: cannot identify local socket owner, dropping");
            return;
        };
        let authorization = SshAuthorization {
            user_identity: registry.transport.identity.local_identity(),
            policy: UserPolicy::local(uid),
            banner: None,
        };
        (slots::Source::LocalUid(uid), authorization)
    } else {
        let Some(peer_id) = registry.peers.identity_for_ip(&src) else {
            debug!(%src, "mesh SSH: connection from unknown mesh IP, dropping");
            return;
        };
        let networks = registry.authorization_networks(peer_id);
        let authorization = peer_policy(&registry, &authz, peer_id, &networks);
        (slots::Source::Peer(peer_id), authorization)
    };
    let Some(_source_slot) = slots.claim(source) else {
        warn!(%src, peer = %user_identity.fmt_short(), limit = MAX_CONNECTIONS_PER_SOURCE,
            "mesh SSH: refusing a connection past the per-source limit");
        return;
    };
    // Logged before the handshake, and with the source port, so a session that
    // stalls before it authenticates (and so logs nothing else) is still
    // visible here and can be matched to a socket in `ss` output.
    debug!(%src, port = peer.port(), peer = %user_identity.fmt_short(),
        authorized = policy.authorized(), "mesh SSH connection");
    // The address the client believes it reached, not the internal listen port
    // the SSH NAT sent it to: this is what the session reports in
    // `SSH_CONNECTION` and what `login` records as the origin.
    let server = stream
        .local_addr()
        .map(|a| SocketAddr::new(a.ip(), crate::forward::ssh_port()))
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V6(src), crate::forward::ssh_port()));
    let handler = SshHandler::new(
        policy,
        user_identity,
        banner,
        Origin {
            client: peer,
            server,
        },
    );
    serve(config, stream, handler, LOGIN_GRACE).await;
}

/// Run the SSH protocol on an accepted connection, dropping it if the peer has
/// not authenticated within `grace`.
///
/// The two halves of the handshake have to be bounded separately. russh reads
/// the client's version string inside `run_stream`, before there is a session
/// to speak of, so that half is bounded by dropping the future, which takes the
/// socket with it. Everything after it runs in a task russh spawns and owns,
/// and nothing here can cancel that task: what ends it is `shutdown(2)` on a
/// duplicate of the socket, which fails its next read, so it drops the handler
/// and with it the connection's channels, forwards and agent sockets.
async fn serve(config: Arc<Config>, stream: TcpStream, handler: SshHandler, grace: Duration) {
    let client = handler.origin.client;
    let (src, port) = (client.ip(), client.port());
    let peer = handler.user;
    let authenticated = handler.auth_flag();
    // A hangup handle. Never read from or written to: the session task owns the
    // socket for I/O, this only ever shuts it down.
    let hangup = match stream.as_fd().try_clone_to_owned().map(StdTcpStream::from) {
        Ok(h) => h,
        Err(e) => {
            warn!(%src, port, error = %e,
                "mesh SSH: cannot duplicate the connection socket; dropping");
            return;
        }
    };
    let deadline = Instant::now() + grace;
    let mut running =
        match timeout_at(deadline, russh::server::run_stream(config, stream, handler)).await {
            Ok(Ok(running)) => running,
            Ok(Err(e)) => {
                debug!(error = %e, "mesh SSH session ended with error");
                return;
            }
            Err(_) => {
                warn!(%src, port, peer = %peer.fmt_short(), secs = grace.as_secs(),
                "mesh SSH: no version string within the login grace; dropping");
                return;
            }
        };
    match timeout_at(deadline, &mut running).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => debug!(error = %e, "mesh SSH session ended with error"),
        // Authenticated in time. From here the session runs as long as the
        // client remains responsive to SSH traffic or keepalives.
        Err(_) if authenticated.load(Ordering::Relaxed) => {
            if let Err(e) = running.await {
                debug!(error = %e, "mesh SSH session ended with error");
            }
        }
        Err(_) => {
            warn!(%src, port, peer = %peer.fmt_short(), secs = grace.as_secs(),
                "mesh SSH: no authentication within the login grace; dropping");
            let _ = hangup.shutdown(Shutdown::Both);
            let _ = running.await;
        }
    }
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
    /// Set once the session starts; forwards window-resize events to the task
    /// that owns this channel's PTY.
    resize_tx: Option<mpsc::UnboundedSender<Size>>,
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
struct SshHandler {
    /// Which local users this peer may log in as (computed at connect time).
    policy: UserPolicy,
    /// The connecting peer's user identity (for logging).
    user: EndpointId,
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
    origin: Origin,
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
    fn new(policy: UserPolicy, user: EndpointId, banner: Option<String>, origin: Origin) -> Self {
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
    fn auth_flag(&self) -> Arc<AtomicBool> {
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
        let (resize_tx, resize_rx) = mpsc::unbounded_channel();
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
        match resolve_login(user) {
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
        if !self.reverse_forward_room(self.forwards.contains_key(&(address.to_string(), *port))) {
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

        let key = (address.to_string(), *port);
        if let Some(previous) = self.forwards.remove(&key) {
            previous.cancel();
        }
        let token = self.token.child_token();
        self.forwards.insert(key, token.clone());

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

    #[allow(clippy::too_many_arguments)]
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

    #[allow(clippy::too_many_arguments)]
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
    use std::net::Ipv4Addr;
    use std::process::{Command as StdCommand, Stdio};

    use russh::client;
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
    use russh::{ChannelMsg, client::Msg as ClientMsg};
    use smol_str::SmolStr;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::process::Command;
    use tokio::time::timeout;

    use super::host_keys::{host_key_paths, parse_hostkey_paths, parse_sftp_subsystem};
    use super::session_env::{prepare_pts, tty_name};
    use super::*;
    use crate::forward::SSH_PORT;
    use crate::ssh::authz::{auth_banner, resolve_user_policy};
    use crate::ssh::new_authz;

    fn id(seed: u8) -> EndpointId {
        let mut b = [0u8; 32];
        b[0] = seed;
        iroh::SecretKey::from(b).public()
    }

    #[test]
    fn banner_tells_an_unauthorized_peer_why_and_how_to_fix_it() {
        // The whole point: without this the client only sees a password prompt
        // from the system sshd and reads the refusal as a network problem.
        let peer = id(7);
        let nets = [SmolStr::new("trade"), SmolStr::new("homelab")];
        let banner = auth_banner(&UserPolicy::default(), &peer, &nets)
            .expect("an unauthorized peer must be told");
        assert!(banner.contains("not authorized"));
        assert!(banner.contains(&peer.fmt_short().to_string()));
        assert!(banner.contains("ray firewall ssh allow homelab"));
        assert!(banner.contains("system sshd"));
    }

    #[test]
    fn no_banner_for_authorized_peers() {
        let peer = id(8);
        let mut policy = UserPolicy::default();
        policy.add(&[]);
        assert_eq!(auth_banner(&policy, &peer, &[SmolStr::new("trade")]), None);

        let mut named = UserPolicy::default();
        named.add(&["deploy".to_string(), "ci".to_string()]);
        assert_eq!(auth_banner(&named, &peer, &[SmolStr::new("trade")]), None);

        let mut any = UserPolicy::default();
        any.add(&["*".to_string()]);
        assert_eq!(auth_banner(&any, &peer, &[SmolStr::new("trade")]), None);
    }

    fn rule(peer: &str, users: &[&str]) -> crate::config::SshRule {
        crate::config::SshRule {
            peer: peer.to_string(),
            users: users.iter().map(|u| u.to_string()).collect(),
        }
    }

    #[test]
    fn authz_matches_identity_and_wildcard_per_network() {
        let alice = id(1);
        let bob = id(2);
        let authz = new_authz();
        let mut map = HashMap::new();
        // `net1` authorizes alice explicitly; `net2` authorizes any peer.
        map.insert("net1".to_string(), vec![rule(&alice.to_string(), &[])]);
        map.insert("net2".to_string(), vec![rule("*", &[])]);
        authz.store(Arc::new(map));

        let authorized = |u, nets: &[&str]| {
            let nets: Vec<SmolStr> = nets.iter().map(SmolStr::new).collect();
            resolve_user_policy(&authz, u, &nets).authorized()
        };
        // alice on net1 → allowed; bob on net1 → denied.
        assert!(authorized(&alice, &["net1"]));
        assert!(!authorized(&bob, &["net1"]));
        // wildcard on net2 → anyone allowed.
        assert!(authorized(&bob, &["net2"]));
        // a network with no allow list → denied.
        assert!(!authorized(&alice, &["net3"]));
        // union across shared networks: alice shares net3 (no rule) + net2 (*).
        assert!(authorized(&alice, &["net3", "net2"]));
    }

    #[test]
    fn parse_sftp_subsystem_keeps_the_command_and_its_arguments() {
        // `/bin/sh` stands in for sftp-server: the parser only requires an
        // absolute path that exists, and every unix host has this one.
        let dump = "permitrootlogin no\nsubsystem sftp /bin/sh -f AUTH -l INFO\n";
        assert_eq!(
            parse_sftp_subsystem(dump).as_deref(),
            Some("/bin/sh -f AUTH -l INFO")
        );
    }

    #[test]
    fn parse_sftp_subsystem_rejects_what_it_cannot_spawn() {
        // internal-sftp is code inside sshd, not a binary.
        assert_eq!(parse_sftp_subsystem("subsystem sftp internal-sftp\n"), None);
        // A path this host doesn't have (sshd config copied from elsewhere).
        assert_eq!(
            parse_sftp_subsystem("subsystem sftp /nonexistent/sftp-server\n"),
            None
        );
        // Another subsystem, and a bare directive, must not match.
        assert_eq!(parse_sftp_subsystem("subsystem netconf /bin/sh\n"), None);
        assert_eq!(parse_sftp_subsystem("subsystem\nsubsystem sftp\n"), None);
        assert_eq!(parse_sftp_subsystem(""), None);
    }

    #[test]
    fn parse_hostkey_paths_extracts_hostkey_lines() {
        // `sshd -T` prints one lowercase directive per line; only `hostkey`
        // lines carry a path, and there can be several. Other directives and
        // blank lines are ignored.
        let dump = "port 22\n\
            hostkey /etc/ssh/ssh_host_rsa_key\n\
            hostkey /etc/ssh/ssh_host_ecdsa_key\n\
            HostKey /etc/ssh/ssh_host_ed25519_key\n\
            hostkeyalgorithms ssh-ed25519\n\
            permitrootlogin no\n";
        let paths = parse_hostkey_paths(dump);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/etc/ssh/ssh_host_rsa_key"),
                PathBuf::from("/etc/ssh/ssh_host_ecdsa_key"),
                PathBuf::from("/etc/ssh/ssh_host_ed25519_key"),
            ]
        );
    }

    #[test]
    fn parse_hostkey_paths_empty_when_no_hostkey() {
        assert!(parse_hostkey_paths("port 22\npermitrootlogin no\n").is_empty());
    }

    #[test]
    fn host_key_paths_fall_back_when_sshd_dump_fails() {
        assert_eq!(
            host_key_paths(None),
            vec![
                PathBuf::from("/etc/ssh/ssh_host_ed25519_key"),
                PathBuf::from("/usr/local/etc/ssh/ssh_host_ed25519_key"),
            ]
        );
    }

    #[test]
    fn host_key_paths_use_sshd_configuration_when_available() {
        assert_eq!(
            host_key_paths(Some("hostkey /custom/ssh_host_ed25519_key\n")),
            vec![PathBuf::from("/custom/ssh_host_ed25519_key")]
        );
    }

    #[test]
    fn user_policy_default_is_nonroot() {
        // An allow rule with no explicit users grants any non-root user but not
        // root, enforced by uid (so a uid-0 account under any name is blocked).
        let alice = id(1);
        let authz = new_authz();
        authz.store(Arc::new(HashMap::from([(
            "net".to_string(),
            vec![rule(&alice.to_string(), &[])],
        )])));
        let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net")]);
        assert!(p.permits("deploy", 1000), "non-root user allowed");
        assert!(!p.permits("root", 0), "root (uid 0) blocked by default");
        assert!(
            !p.permits("toor", 0),
            "any uid-0 account blocked, not just 'root'"
        );
    }

    /// Client side of the loopback tests: the host key is generated per test,
    /// so there is nothing to verify against. Channels the *server* opens back
    /// to us (reverse forwards, agent connections) are handed to whichever test
    /// asked to watch for them.
    struct AcceptAnyHost {
        opened: Option<mpsc::UnboundedSender<Channel<ClientMsg>>>,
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
    fn test_account() -> String {
        let uid = uzers::get_effective_uid();
        uzers::get_user_by_uid(uid)
            .expect("these tests need a passwd entry for the uid running them")
            .name()
            .to_string_lossy()
            .to_string()
    }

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

    /// Serve the real [`SshHandler`] on loopback and return an authenticated
    /// client connection to it. The peer is authorized for any user, the same
    /// state a live mesh connection reaches before it opens a channel.
    async fn connect_to_test_server() -> client::Handle<AcceptAnyHost> {
        connect_watching_openings(None, test_account(), LOGIN_GRACE).await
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

    async fn connect_watching_openings(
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

    /// Serve one connection with a short login grace and hand back the client
    /// socket, so a test can stall the handshake the way a black-holed mesh
    /// path does and watch the server let go.
    async fn connect_with_grace(grace: Duration) -> TcpStream {
        let addr = serve_one(grace).await;
        TcpStream::connect(addr).await.expect("client connect")
    }

    /// Serve the next connection on a loopback port, with every login allowed,
    /// and return the address to dial.
    async fn serve_one(grace: Duration) -> SocketAddr {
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

    /// Read until the server hangs up, or fail. `read_to_end` returning at all
    /// is the assertion: it means the socket is gone.
    async fn wait_for_hangup(sock: &mut TcpStream) {
        let mut sink = Vec::new();
        timeout(Duration::from_secs(10), sock.read_to_end(&mut sink))
            .await
            .expect("the server held a stalled handshake open past the login grace")
            .ok();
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
    async fn keepalives_preserve_idle_sessions_and_close_unresponsive_clients() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let interval = Duration::from_millis(250);
        let config = Arc::new(Config {
            keepalive_interval: Some(interval),
            auth_rejection_time: Duration::ZERO,
            ..server_config(key)
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, client) = listener.accept().await.unwrap();
            let mut policy = UserPolicy::default();
            policy.add(&["*".to_string()]);
            let origin = Origin {
                client,
                server: SocketAddr::new(addr.ip(), SSH_PORT),
            };
            serve(
                config,
                stream,
                SshHandler::new(policy, id(1), None, origin),
                LOGIN_GRACE,
            )
            .await;
        });

        // A transparent proxy can swallow replies without closing TCP. The
        // client still receives probes and answers them, just as it would on
        // a mesh path whose return traffic has stopped reaching the server.
        let upstream = TcpStream::connect(addr).await.unwrap();
        let (client_stream, proxy_stream) = tokio::io::duplex(65536);
        let blackhole = Arc::new(AtomicBool::new(false));
        let drop_replies = Arc::clone(&blackhole);
        let proxy = tokio::spawn(async move {
            let (mut client_read, mut client_write) = tokio::io::split(proxy_stream);
            let (mut server_read, mut server_write) = upstream.into_split();
            let forward_replies = async {
                let mut buf = [0u8; 8192];
                loop {
                    let n = client_read.read(&mut buf).await?;
                    if n == 0 {
                        return Ok::<_, std::io::Error>(());
                    }
                    if !drop_replies.load(Ordering::Relaxed) {
                        server_write.write_all(&buf[..n]).await?;
                    }
                }
            };
            let _ = tokio::try_join!(
                forward_replies,
                tokio::io::copy(&mut server_read, &mut client_write)
            );
        });
        let mut handle = client::connect_stream(
            Arc::new(client::Config::default()),
            client_stream,
            AcceptAnyHost { opened: None },
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_none(test_account())
                .await
                .unwrap()
                .success()
        );

        // More than two failure windows with no application traffic. Only
        // automatic SSH replies keep this session alive.
        tokio::time::sleep(interval * 9).await;
        assert!(!server.is_finished(), "responsive idle client was dropped");
        let (out, code) = run(&handle, "echo alive").await;
        assert!(out.contains("alive"));
        assert_eq!(code, Some(0));

        blackhole.store(true, Ordering::Relaxed);
        timeout(interval * 6, server)
            .await
            .expect("unresponsive client survived the keepalive failure window")
            .unwrap();
        proxy.abort();
    }

    #[tokio::test]
    async fn a_peer_that_never_sends_its_version_string_is_dropped() {
        // Both halves of the handshake need their own bound, and this is the
        // half russh runs before there is a session: without the grace it sits
        // here indefinitely, holding the socket.
        let mut sock = connect_with_grace(Duration::from_millis(200)).await;
        wait_for_hangup(&mut sock).await;
    }

    #[tokio::test]
    async fn a_peer_that_never_authenticates_is_dropped() {
        // The other half: the version exchange completes, so russh owns a
        // session task, and then nothing else arrives. This is the shape of the
        // real hang, where the mesh path stops carrying the flow mid-handshake.
        let mut sock = connect_with_grace(Duration::from_millis(200)).await;
        sock.write_all(b"SSH-2.0-stalls_here\r\n")
            .await
            .expect("write version string");
        wait_for_hangup(&mut sock).await;
    }

    /// Drain one channel to its close, returning what the command wrote to
    /// stdout and the exit status it reported. Bounded: a channel that never
    /// finishes is exactly the bug under test, and it must fail, not hang.
    async fn drain(channel: &mut Channel<ClientMsg>) -> (String, Option<u32>) {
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
    async fn run(handle: &client::Handle<AcceptAnyHost>, command: &str) -> (String, Option<u32>) {
        let mut channel = handle
            .channel_open_session()
            .await
            .expect("open session channel");
        channel.exec(true, command).await.expect("exec");
        drain(&mut channel).await
    }

    #[tokio::test]
    async fn every_channel_on_one_connection_runs_its_command() {
        // The `ssh -M` / ControlMaster case, and what Zed remote development
        // does: several commands in a row, each its own session channel on one
        // connection. Run beyond the former limit, including finished commands.
        let handle = connect_to_test_server().await;
        for n in 1..=12 {
            let (out, code) = run(&handle, &format!("echo ran-{n}")).await;
            assert!(
                out.contains(&format!("ran-{n}")),
                "channel {n} output: {out}"
            );
            assert_eq!(code, Some(0), "channel {n} exit status");
        }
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pipe_and_pty_commands_report_exit_status_before_close() {
        let handle = Arc::new(connect_to_test_server().await);
        // Exercise both session runners on a reused connection. Multiple workers
        // allow an automatic channel close to overtake the exit-status message.
        for with_pty in [false, true] {
            for _ in 0..8 {
                let mut tasks = Vec::new();
                for _ in 0..8 {
                    let handle = Arc::clone(&handle);
                    tasks.push(tokio::spawn(async move {
                        let mut channel =
                            handle.channel_open_session().await.expect("open session");
                        let command = if with_pty {
                            channel
                                .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                                .await
                                .expect("request pty");
                            "printf completed; exit 23"
                        } else {
                            "cat >/dev/null; printf completed; exit 23"
                        };
                        channel.exec(true, command).await.expect("exec");
                        if !with_pty {
                            channel.data(&b"input\n"[..]).await.expect("send stdin");
                            channel.eof().await.expect("close stdin");
                        }
                        let (out, code) = drain(&mut channel).await;
                        assert_eq!(out, "completed", "pty={with_pty}");
                        assert_eq!(code, Some(23), "closed without exit status, pty={with_pty}");
                    }));
                }
                for task in tasks {
                    task.await.expect("session task");
                }
            }
        }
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
    async fn direct_tcpip_channel_carries_a_forwarded_connection() {
        // `ssh -L`, `ssh -D` and `ProxyJump` all open this channel type. With
        // no handler for it russh refuses the open ("administratively
        // prohibited"), so every forward through a mesh host failed.
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo listener");
        let port = echo.local_addr().expect("echo address").port();
        tokio::spawn(async move {
            let (mut sock, _) = echo.accept().await.expect("accept forwarded connection");
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        let handle = connect_to_test_server().await;
        let channel = handle
            .channel_open_direct_tcpip("127.0.0.1", port as u32, "127.0.0.1", 1234)
            .await
            .expect("open direct-tcpip channel");

        let mut stream = channel.into_stream();
        stream.write_all(b"ping").await.expect("write to forward");
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(20), stream.read_exact(&mut buf))
            .await
            .expect("the forwarded connection never answered")
            .expect("read from forward");
        assert_eq!(&buf, b"ping", "bytes come back off the forwarded socket");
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
    async fn a_forwarded_socket_is_dialed_by_a_process_running_as_the_login_account() {
        // A root daemon dialing for the peer would show up as uid 0 to a
        // service that authorizes by SO_PEERCRED (the ray IPC socket, the
        // system bus). The dial has to come from a separate process that has
        // already become the login account.
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("cred.sock");
        let listener = UnixListener::bind(&path).expect("bind socket");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let _ = tx.send(sock.peer_cred().expect("peer credentials"));
        });

        let handle = connect_to_test_server().await;
        handle
            .channel_open_direct_streamlocal(path.display().to_string())
            .await
            .expect("open direct-streamlocal channel");
        let cred = timeout(Duration::from_secs(20), rx)
            .await
            .expect("the forward never dialed the socket")
            .expect("accept task ended");
        assert_ne!(cred.pid(), Some(std::process::id() as i32));
        assert_eq!(cred.uid(), uzers::get_effective_uid());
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
    async fn a_connection_cannot_carry_unbounded_forwarded_channels() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind target");
        let port = listener.local_addr().expect("target address").port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let handle = connect_to_test_server().await;
        let mut open = Vec::new();
        for _ in 0..MAX_FORWARDED_CHANNELS {
            open.push(
                handle
                    .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 1)
                    .await
                    .expect("a forwarded channel within the limit"),
            );
        }
        assert!(
            handle
                .channel_open_direct_tcpip("127.0.0.1", port.into(), "127.0.0.1", 1)
                .await
                .is_err(),
            "a forwarded channel past the limit must be refused"
        );
    }

    /// Root only: run as `sudo <test binary> --ignored root_forwards`. The
    /// daemon side is root and logs in as `nobody`, so every check below is the
    /// kernel's answer for that account rather than for root.
    #[tokio::test]
    #[ignore]
    async fn root_forwards_use_the_login_accounts_permissions() {
        if uzers::get_effective_uid() != 0 {
            eprintln!("skipped: needs root");
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let nobody = uzers::get_user_by_name("nobody").expect("a nobody account");
        // A root-only directory: mode bits inside it say "anyone", but nobody
        // cannot even reach them.
        let private = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(private.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod private dir");
        let hidden = private.path().join("hidden.sock");
        let _hidden_listener = UnixListener::bind(&hidden).expect("bind hidden socket");
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o666))
            .expect("chmod hidden socket");
        let open_dir = private.path().join("open");
        std::fs::create_dir(&open_dir).expect("create open dir");
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777))
            .expect("chmod open dir");

        // A socket nobody can reach, which reports who dialed it.
        let public = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(public.path(), std::fs::Permissions::from_mode(0o755))
            .expect("chmod public dir");
        let cred_path = public.path().join("cred.sock");
        let cred_listener = UnixListener::bind(&cred_path).expect("bind cred socket");
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o666))
            .expect("chmod cred socket");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (sock, _) = cred_listener.accept().await.expect("accept");
            let _ = tx.send(sock.peer_cred().expect("peer credentials"));
        });

        let handle = connect_watching_openings(None, "nobody".to_string(), LOGIN_GRACE).await;
        handle
            .channel_open_direct_streamlocal(cred_path.display().to_string())
            .await
            .expect("open direct-streamlocal channel");
        let cred = timeout(Duration::from_secs(20), rx)
            .await
            .expect("the forward never dialed the socket")
            .expect("accept task ended");
        assert_eq!(
            cred.uid(),
            nobody.uid(),
            "the dial must not carry root's uid"
        );

        // `-L` to a socket the account cannot reach: refused, either at the
        // open or by the channel closing without a byte.
        if let Ok(channel) = handle
            .channel_open_direct_streamlocal(hidden.display().to_string())
            .await
        {
            let mut stream = channel.into_stream();
            let mut buf = [0u8; 1];
            let read = timeout(Duration::from_secs(20), stream.read(&mut buf))
                .await
                .expect("the refused forward never closed");
            assert!(matches!(read, Ok(0) | Err(_)), "reached a hidden socket");
        }

        // `-R` into a directory the account cannot reach.
        let reverse = open_dir.join("reverse.sock");
        assert!(
            handle
                .streamlocal_forward(reverse.display().to_string())
                .await
                .is_err(),
            "bound a socket where nobody cannot"
        );
        assert!(!reverse.exists());

        // `-R` on a privileged port.
        assert!(
            handle.tcpip_forward("localhost", 1023).await.is_err(),
            "nobody must not bind a privileged port"
        );
    }

    /// A command without a PTY leads its own process group, so `kill 0` in it
    /// cannot reach the daemon or another session.
    #[tokio::test]
    async fn a_pipe_session_has_its_own_process_group() {
        let handle = connect_to_test_server().await;
        let (output, status) = run(&handle, "ps -o pgid= -p $$").await;
        assert_eq!(status, Some(0));
        let group: libc::pid_t = output.trim().parse().expect("a process group id");
        // SAFETY: getpgrp takes no arguments and cannot fail.
        assert_ne!(group, unsafe { libc::getpgrp() });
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

    #[tokio::test]
    async fn openssh_exits_after_using_a_forwarded_agent() {
        // OpenSSH closes an agent channel once the agent connection ends and
        // waits for the server to close it back before exiting. A server that
        // drops the channel without answering leaves `ssh -A host cmd` hanging
        // after `cmd` has finished. Needs the OpenSSH client and agent.
        if StdCommand::new("ssh").arg("-V").output().is_err()
            || StdCommand::new("ssh-agent").arg("-k").output().is_err()
        {
            eprintln!("skipping: no OpenSSH client or agent");
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let agent_sock = dir.path().join("agent.sock");
        let mut agent = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&agent_sock)
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start ssh-agent");
        // It prints its environment once the socket is listening.
        let mut ready = String::new();
        BufReader::new(agent.stdout.take().expect("agent stdout is piped"))
            .read_line(&mut ready)
            .await
            .expect("read ssh-agent output");
        assert!(
            ready.starts_with("SSH_AUTH_SOCK="),
            "ssh-agent said: {ready}"
        );

        let addr = serve_one(LOGIN_GRACE).await;
        let run = Command::new("ssh")
            .env("SSH_AUTH_SOCK", &agent_sock)
            .args(["-A", "-F", "/dev/null", "-p", &addr.port().to_string()])
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
            ])
            .args(["-o", "BatchMode=yes", "-o", "PreferredAuthentications=none"])
            .args(["-o", "LogLevel=ERROR"])
            .arg(format!("{}@{}", test_account(), addr.ip()))
            .arg("ssh-add -l; echo agent-rc=$?")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let out = timeout(Duration::from_secs(20), run)
            .await
            .expect("ssh -A did not exit after its command finished")
            .expect("run ssh");
        let _ = agent.kill().await;
        let stdout = String::from_utf8_lossy(&out.stdout);
        // ssh-add exits 1 for an empty agent it reached and 2 for no agent.
        assert!(
            stdout.contains("agent-rc=1"),
            "the session did not reach the agent: {stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "ssh exit: {:?}", out.status);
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

    /// The server must offer "none" alone as its compression. Russh's zlib is
    /// broken on the receive side: with `zlib@openssh.com` negotiated, the
    /// second SSH_MSG_CHANNEL_DATA an OpenSSH client sends fails to decompress
    /// and the connection dies with `SshEncoding: length invalid`. `Compression
    /// yes` is common enough in people's ssh_config that this is the path they
    /// hit first -- the session drops the moment they type a second command --
    /// so the advertisement itself is what this pins. Russh's own client
    /// interoperates with russh's zlib, so only the wire tells the truth here.
    #[tokio::test]
    async fn the_server_offers_no_compression() {
        let mut sock = connect_with_grace(LOGIN_GRACE).await;
        sock.write_all(b"SSH-2.0-rayfish-test\r\n")
            .await
            .expect("send our version string");

        // Enough for the version line and the KEXINIT behind it, which is still
        // in the clear this early.
        let mut buf = vec![0u8; 8192];
        let mut have = 0;
        let kexinit = loop {
            let n = timeout(Duration::from_secs(10), sock.read(&mut buf[have..]))
                .await
                .expect("the server never sent its KEXINIT")
                .expect("read from the server");
            assert!(n > 0, "the server hung up before its KEXINIT");
            have += n;
            if let Some(payload) = first_packet_payload(&buf[..have]) {
                break payload.to_vec();
            }
        };

        const SSH_MSG_KEXINIT: u8 = 20;
        assert_eq!(
            kexinit.first().copied(),
            Some(SSH_MSG_KEXINIT),
            "the server's first packet is its KEXINIT"
        );
        // msg type, then a 16-byte cookie, then the algorithm name-lists.
        let lists = name_lists(&kexinit[17..]);
        // kex, host key, cipher c2s, cipher s2c, mac c2s, mac s2c, then the two
        // compression lists.
        assert_eq!(
            (
                lists.get(6).map(String::as_str),
                lists.get(7).map(String::as_str)
            ),
            (Some("none"), Some("none")),
            "the server must not offer zlib: {lists:?}"
        );
    }

    /// Split off the payload of the first complete binary packet in `bytes`,
    /// skipping the version line ahead of it. `None` until all of it has
    /// arrived. Unencrypted packets only, which is all this early in a session.
    fn first_packet_payload(bytes: &[u8]) -> Option<&[u8]> {
        let line_end = bytes.windows(2).position(|w| w == b"\r\n")? + 2;
        let packet = bytes.get(line_end..)?;
        let length = u32::from_be_bytes(packet.get(..4)?.try_into().ok()?) as usize;
        let padding = *packet.get(4)? as usize;
        let payload_len = length.checked_sub(padding + 1)?;
        packet.get(5..5 + payload_len)
    }

    /// The `name-list` sequence of a KEXINIT body: each one a u32 length and
    /// that many bytes of comma-separated names.
    fn name_lists(mut bytes: &[u8]) -> Vec<String> {
        let mut lists = Vec::new();
        while bytes.len() >= 4 {
            let (len_bytes, rest) = bytes.split_at(4);
            let Ok(len) = u32::from_be_bytes(len_bytes.try_into().unwrap_or([0; 4])).try_into()
            else {
                break;
            };
            let len: usize = len;
            if rest.len() < len {
                break;
            }
            let (list, rest) = rest.split_at(len);
            lists.push(String::from_utf8_lossy(list).into_owned());
            bytes = rest;
        }
        lists
    }

    #[tokio::test]
    async fn a_session_knows_it_is_remote() {
        // Prompts, `screen`, and any script that asks "am I over ssh" read
        // these. A session without them looks local.
        let handle = connect_to_test_server().await;
        let (out, code) = run(&handle, "echo conn:$SSH_CONNECTION client:$SSH_CLIENT").await;
        assert_eq!(code, Some(0));
        // "<client ip> <client port> <server ip> <server port>", and the server
        // port is the 22 the client dialled, not the internal listen port.
        let conn = out
            .split_whitespace()
            .find(|w| w.starts_with("conn:"))
            .map(|w| w.trim_start_matches("conn:").to_string())
            .expect("SSH_CONNECTION is set");
        assert_eq!(
            conn, "127.0.0.1",
            "SSH_CONNECTION starts at the client: {out}"
        );
        assert!(
            out.contains(&format!(" {SSH_PORT} ")) || out.ends_with(&format!(" {SSH_PORT}")),
            "the server port is the one the client dialled: {out}"
        );
        assert!(out.contains("client:127.0.0.1"), "SSH_CLIENT is set: {out}");
    }

    #[tokio::test]
    async fn a_pty_reports_its_terminal() {
        // SSH_TTY names the pts the session runs on; `write`, `who` and
        // anything that talks to a terminal by path need it.
        let (_pty, pts) = pty_process::open().expect("open a pty");
        prepare_pts(&pts);
        let name = tty_name(&pts).expect("the child end of a pty has a name");
        assert!(name.starts_with("/dev/"), "a terminal path, got {name:?}");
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

    #[test]
    fn accepted_env_is_locale_only() {
        for name in ["LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM"] {
            assert!(env_accepted(name), "{name}");
        }
        // The ones that would run the peer's code inside the session.
        for name in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PATH",
            "BASH_ENV",
            "SSH_AUTH_SOCK",
        ] {
            assert!(!env_accepted(name), "{name}");
        }
    }

    #[test]
    fn user_policy_explicit_and_wildcard() {
        let alice = id(1);
        let authz = new_authz();
        // net1: alice may only be `deploy`; net2: alice may be any user (`*`).
        authz.store(Arc::new(HashMap::from([
            (
                "net1".to_string(),
                vec![rule(&alice.to_string(), &["deploy"])],
            ),
            ("net2".to_string(), vec![rule(&alice.to_string(), &["*"])]),
        ])));

        // Only net1 shared → just `deploy`, root and others denied.
        let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net1")]);
        assert!(p.permits("deploy", 1000));
        assert!(!p.permits("ci", 1001));
        assert!(!p.permits("root", 0));

        // net2 shared → `*` wins, even root.
        let p = resolve_user_policy(&authz, &alice, &[SmolStr::new("net2")]);
        assert!(p.permits("root", 0));

        // Union: explicit `deploy` (net1) + `*` (net2) → `*` dominates.
        let p = resolve_user_policy(
            &authz,
            &alice,
            &[SmolStr::new("net1"), SmolStr::new("net2")],
        );
        assert!(p.permits("root", 0));
        assert!(p.permits("anyone", 1234));
    }
}
