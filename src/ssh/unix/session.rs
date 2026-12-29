//! Every session process leads its own process group, so a signal from the
//! client never reaches the daemon.
//!
//! Shared session input for PTY and pipe execution.
//!
//! Use channel halves here: `into_stream` closes the channel on drop, before
//! the caller has sent the process's exit status or signal.

use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Context, Result};
use bytes::Bytes;
use pty_process::Size;
use russh::Sig;
use russh::server::{Handle, Msg};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::watch;

use super::login::LoginInfo;
use super::session_env::{
    drop_privs, login_env, login_program, prepare_pts, session_dir, shell_launch, tty_name,
};

/// Where a connection came from and where it landed, as the client sees it.
/// Feeds `SSH_CONNECTION` / `SSH_CLIENT` and the origin `login(1)` records.
#[derive(Clone, Copy)]
pub(super) struct Origin {
    pub(super) client: SocketAddr,
    pub(super) server: SocketAddr,
}

impl Origin {
    /// The two variables every sshd sets, so a session can tell it is remote
    /// and from where. Same field order as OpenSSH.
    pub(super) fn env(&self) -> [(String, String); 2] {
        let (c, s) = (self.client, self.server);
        [
            (
                "SSH_CONNECTION".to_string(),
                format!("{} {} {} {}", c.ip(), c.port(), s.ip(), s.port()),
            ),
            (
                "SSH_CLIENT".to_string(),
                format!("{} {} {}", c.ip(), c.port(), s.port()),
            ),
        ]
    }
}

/// A requested pseudo-terminal's initial geometry and terminal type.
pub(super) struct PtyReq {
    pub(super) term: String,
    pub(super) col: u16,
    pub(super) row: u16,
}

/// A handle for signalling the process behind a session channel. The pid is
/// published by the session task once it has spawned, so a `signal` request
/// that arrives first finds 0 and is dropped rather than hitting some unrelated
/// process.
///
/// Every session child leads its own session (`pty_process` does that for a
/// PTY, [`run_pipe_session`] for pipes), so its pid is also its process group
/// and the signal goes to the whole job, like a terminal's ^C.
#[derive(Clone, Default)]
pub(super) struct ChildProc {
    pid: Arc<AtomicU32>,
}

impl ChildProc {
    /// Send `sig` to the child's process group, or do nothing if it has not
    /// started (or has already been reaped, in which case the pid is cleared).
    pub(super) fn signal(&self, sig: i32) {
        let pid = self.pid.load(Ordering::Relaxed);
        if pid == 0 {
            return;
        }
        // SAFETY: a plain kill(2); an already-exited group fails with ESRCH.
        unsafe {
            libc::kill(-(pid as i32), sig);
        }
    }
}

/// Everything a session runner needs beyond its SSH channel.
pub(super) struct SessionSpec {
    pub(super) info: Arc<LoginInfo>,
    pub(super) command: Option<String>,
    pub(super) env: Vec<(String, String)>,
    pub(super) child_proc: ChildProc,
    pub(super) origin: Origin,
}

/// How a session process ended. SSH reports a signal differently from an exit
/// status, so callers need the distinction rather than a single integer.
pub(super) enum Exit {
    Code(u32),
    Signal(Sig),
}

impl Exit {
    pub(super) fn from_status(status: std::process::ExitStatus) -> Self {
        use std::os::unix::process::ExitStatusExt;

        match (status.code(), status.signal()) {
            (Some(code), _) => Self::Code(code as u32),
            (None, Some(signal)) => Self::Signal(signal_name(signal)),
            (None, None) => Self::Code(0),
        }
    }
}

/// The one table both directions read, so the exit-signal names sent to the
/// client and the signal requests accepted from it cannot drift apart. Names
/// are RFC 4254 section 6.10 style, which drops the `SIG` prefix (`USR2`, not
/// `SIGUSR2` or `12`).
const SIGNALS: &[(&str, i32)] = &[
    ("ABRT", libc::SIGABRT),
    ("ALRM", libc::SIGALRM),
    ("FPE", libc::SIGFPE),
    ("HUP", libc::SIGHUP),
    ("ILL", libc::SIGILL),
    ("INT", libc::SIGINT),
    ("KILL", libc::SIGKILL),
    ("PIPE", libc::SIGPIPE),
    ("QUIT", libc::SIGQUIT),
    ("SEGV", libc::SIGSEGV),
    ("TERM", libc::SIGTERM),
    ("USR1", libc::SIGUSR1),
    ("USR2", libc::SIGUSR2),
    ("TSTP", libc::SIGTSTP),
    ("CONT", libc::SIGCONT),
    ("WINCH", libc::SIGWINCH),
];

/// The wire name of `sig`. russh keeps its own `Sig::name` private.
fn sig_wire_name(sig: &Sig) -> &str {
    match sig {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(name) => name,
    }
}

/// Maps a local unix signal to the name reported in an SSH exit-signal.
/// A signal outside the table falls back to its number. russh sends only the
/// name, so `Custom` reaches the client the same as a named variant.
fn signal_name(signal: i32) -> Sig {
    let name = SIGNALS.iter().find(|s| s.1 == signal).map(|s| s.0);
    Sig::Custom(name.map_or_else(|| signal.to_string(), str::to_string))
}

/// Maps a client's SSH signal request to its local unix signal number.
pub(super) fn signal_number(signal: &Sig) -> Option<i32> {
    let name = sig_wire_name(signal);
    SIGNALS.iter().find(|s| s.0 == name).map(|s| s.1)
}

/// Allocate a PTY, spawn the login shell (or `exec` command), and transfer
/// bytes between the SSH channel and PTY until the child exits.
pub(super) async fn run_pty_session(
    channel: Channel<Msg>,
    spec: SessionSpec,
    pty_req: PtyReq,
    mut resize_rx: watch::Receiver<Size>,
) -> Result<Exit> {
    let SessionSpec {
        info,
        command,
        env,
        child_proc,
        origin,
    } = spec;
    let (pty, pts) = pty_process::open().context("opening pty")?;
    prepare_pts(&pts);
    let _ = pty.resize(Size::new(pty_req.row, pty_req.col));
    let tty = tty_name(&pts);
    // Keep a slave fd open until the child exits. `login` briefly reopens its
    // terminal while starting, which would otherwise make the PTY reader see
    // EIO and end the SSH stream early.
    let keep_open = pts.as_fd().try_clone_to_owned().ok();

    // An interactive non-root shell goes through `login(1)` for PAM and
    // session accounting. Root and command sessions spawn the shell directly,
    // in its own systemd scope where available (see `shell_launch`).
    let handoff = (command.is_none() && info.uid != 0)
        .then(login_program)
        .flatten();
    let mut drop_in_child = false;
    let mut cmd = match &handoff {
        Some(login) => pty_process::Command::new(login)
            .arg("-p")
            .arg("-h")
            .arg(origin.client.ip().to_string())
            .arg("-f")
            .arg(&info.name),
        None => {
            let launch = shell_launch(&info, command.as_deref()).await;
            drop_in_child = launch.drop_in_child;
            pty_process::Command::new(&launch.program).args(&launch.args)
        }
    };
    cmd = cmd
        .env_clear()
        .envs(login_env(&info.home, &info.shell, &info.name))
        .env("TERM", &pty_req.term)
        .envs(tty.map(|tty| ("SSH_TTY".to_string(), tty)))
        .envs(env);
    if handoff.is_none() {
        cmd = cmd.current_dir(session_dir(&info.home));
    }
    // SAFETY: one setrlimit call, async-signal-safe.
    #[cfg(target_os = "linux")]
    {
        cmd = unsafe { cmd.pre_exec(crate::rlimit::restore_nofile_limit) };
    }
    if drop_in_child {
        let drop = drop_privs(&info);
        // SAFETY: drops supplementary groups, group, and user before exec.
        cmd = unsafe { cmd.pre_exec(drop) };
    }
    let mut child = cmd.spawn(pts).context("spawning login shell")?;
    child_proc
        .pid
        .store(child.id().unwrap_or(0), Ordering::Relaxed);

    let (mut channel_read, channel_write) = channel.split();
    let (mut pty_read, mut pty_write) = pty.into_split();
    // Client input and resize requests both write to the PTY.
    let c2p = tokio::spawn(async move {
        let mut chan_read = channel_read.make_reader();
        let mut buf = [0u8; 8192];
        loop {
            tokio::select! {
                result = chan_read.read(&mut buf) => match result {
                    Ok(0) | Err(_) => break,
                    Ok(length) if pty_write.write_all(&buf[..length]).await.is_err() => break,
                    Ok(_) => {}
                },
                Ok(()) = resize_rx.changed() => {
                    let size = *resize_rx.borrow_and_update();
                    let _ = pty_write.resize(size);
                }
            }
        }
    });
    let p2c = tokio::spawn(async move {
        // A Linux PTY reports EIO on hangup. Finish sending each read before
        // reading again so a closed slave cannot discard pending SSH output.
        copy_output(&mut pty_read, |bytes| channel_write.data_bytes(bytes)).await;
    });

    let status = child.wait().await.context("waiting on child")?;
    child_proc.pid.store(0, Ordering::Relaxed);
    drop(keep_open);
    let _ = p2c.await;
    c2p.abort();
    Ok(Exit::from_status(status))
}

/// Run a command without a PTY, preserving stdout and stderr as separate SSH
/// streams.
pub(super) async fn run_pipe_session(
    channel: Channel<Msg>,
    handle: Handle,
    channel_id: ChannelId,
    spec: SessionSpec,
) -> Result<Exit> {
    let SessionSpec {
        info,
        command,
        env,
        child_proc,
        ..
    } = spec;
    let launch = shell_launch(&info, command.as_deref()).await;
    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.args)
        .current_dir(session_dir(&info.home))
        .env_clear()
        .envs(login_env(&info.home, &info.shell, &info.name))
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The shell must not share the daemon's process group, or `kill 0` in a
    // command signals the daemon and every other session.
    // SAFETY: one setsid call, async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // SAFETY: one setrlimit call, async-signal-safe.
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(crate::rlimit::restore_nofile_limit);
    }
    if launch.drop_in_child {
        let drop = drop_privs(&info);
        // SAFETY: drops supplementary groups, group, and user before exec.
        unsafe {
            cmd.pre_exec(drop);
        }
    }
    let mut child = cmd.spawn().context("spawning command")?;
    child_proc
        .pid
        .store(child.id().unwrap_or(0), Ordering::Relaxed);
    let mut stdin = child.stdin.take().context("child stdin")?;
    let mut stdout = child.stdout.take().context("child stdout")?;
    let mut stderr = child.stderr.take().context("child stderr")?;

    let (mut channel_read, _) = channel.split();
    // The channel reader only carries stdin. SSH output uses the handle so
    // stderr remains extended data instead of mixing with stdout.
    let stdin_task = tokio::spawn(async move {
        let mut chan_read = channel_read.make_reader();
        let _ = tokio::io::copy(&mut chan_read, &mut stdin).await;
    });
    let stdout_handle = handle.clone();
    let out_task = tokio::spawn(async move {
        copy_output(&mut stdout, |bytes| stdout_handle.data(channel_id, bytes)).await;
    });
    let stderr_handle = handle.clone();
    let err_task = tokio::spawn(async move {
        copy_output(&mut stderr, |bytes| {
            stderr_handle.extended_data(channel_id, 1, bytes)
        })
        .await;
    });

    let status = child.wait().await.context("waiting on child")?;
    child_proc.pid.store(0, Ordering::Relaxed);
    let _ = out_task.await;
    let _ = err_task.await;
    stdin_task.abort();
    Ok(Exit::from_status(status))
}

async fn copy_output<F, Fut, E>(reader: &mut (impl AsyncRead + Unpin), mut send: F)
where
    F: FnMut(Bytes) -> Fut,
    Fut: Future<Output = std::result::Result<(), E>>,
{
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(length) if send(Bytes::copy_from_slice(&buf[..length])).await.is_err() => break,
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_signal_round_trips() {
        for &(name, number) in SIGNALS {
            let sig = signal_name(number);
            assert_eq!(sig_wire_name(&sig), name, "signal {number}");
            assert_eq!(signal_number(&sig), Some(number), "signal {name}");
        }
    }

    #[test]
    fn named_variants_from_russh_map_to_their_signal() {
        for (sig, number) in [
            (Sig::ABRT, libc::SIGABRT),
            (Sig::ALRM, libc::SIGALRM),
            (Sig::FPE, libc::SIGFPE),
            (Sig::HUP, libc::SIGHUP),
            (Sig::ILL, libc::SIGILL),
            (Sig::INT, libc::SIGINT),
            (Sig::KILL, libc::SIGKILL),
            (Sig::PIPE, libc::SIGPIPE),
            (Sig::QUIT, libc::SIGQUIT),
            (Sig::SEGV, libc::SIGSEGV),
            (Sig::TERM, libc::SIGTERM),
            (Sig::USR1, libc::SIGUSR1),
        ] {
            assert_eq!(signal_number(&sig), Some(number), "signal {sig:?}");
        }
    }

    #[test]
    fn custom_names_have_no_prefix_or_number() {
        assert_eq!(sig_wire_name(&signal_name(libc::SIGUSR2)), "USR2");
        assert_eq!(sig_wire_name(&signal_name(libc::SIGWINCH)), "WINCH");
        assert_eq!(signal_number(&Sig::Custom("SIGUSR2".into())), None);
        assert_eq!(signal_number(&Sig::Custom("12".into())), None);
    }
}
