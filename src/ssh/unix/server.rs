//! A connection is served only after its peer was authorized, and only within
//! the connection limits.

use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream as StdTcpStream};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use russh::server::Config;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::handler::SshHandler;
use super::host_keys::load_host_key;
use super::session::Origin;
use super::{local, session_env};
use crate::daemon::NetworkRegistry;
use crate::listener::accept_retrying;
use crate::ssh::authz::{SshAuthorization, SshAuthz, UserPolicy, peer_policy};
use crate::ssh::protocol::server_config;
use crate::ssh::{SSH_LISTEN_PORT, slots};

/// SSH connections the server holds at once, across every peer and listener.
/// Past this, new connections are closed on accept.
const MAX_CONNECTIONS: usize = 256;

/// SSH connections one mesh peer, or one local account, may hold at once, so
/// a single source cannot fill [`MAX_CONNECTIONS`] for everyone else.
pub(super) const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

/// How long a connection has, from being accepted to completing authentication,
/// before it is dropped. Keepalives only establish that the peer is responsive;
/// without this deadline a peer could answer them forever without authenticating.
/// Generous next to a handshake that is a few round trips over a mesh link.
pub(super) const LOGIN_GRACE: Duration = Duration::from_secs(60);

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
    /// by the userspace NAT in `forward::ssh_nat`, with a separate listener for self-SSH.
    pub fn spawn(self, addrs: Vec<IpAddr>, token: CancellationToken) {
        session_env::warm_scope_tools();
        tokio::spawn(async move {
            let key = match load_host_key().await {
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
pub(super) fn disable_nagle(stream: &TcpStream) {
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
pub(super) async fn serve(
    config: Arc<Config>,
    stream: TcpStream,
    handler: SshHandler,
    grace: Duration,
) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::SSH_PORT;
    use crate::ssh::authz::UserPolicy;
    use crate::ssh::unix::handler::MAX_FORWARDED_CHANNELS;
    use crate::ssh::unix::testing::{
        AcceptAnyHost, connect_to_test_server, connect_watching_openings, drain, id, run,
        serve_one, test_account,
    };
    use russh::client;
    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::Config;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::process::{Command as StdCommand, Stdio};
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, UnixListener};
    use tokio::process::Command;
    use tokio::time::timeout;

    /// Serve one connection with a short login grace and hand back the client
    /// socket, so a test can stall the handshake the way a black-holed mesh
    /// path does and watch the server let go.
    async fn connect_with_grace(grace: Duration) -> TcpStream {
        let addr = serve_one(grace).await;
        TcpStream::connect(addr).await.expect("client connect")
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
}
