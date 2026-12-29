//! A channel runs as the logged-in account, never as the service.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use iroh::EndpointId;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Pty, Sig};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, warn};

use super::limits::{SessionTasks, SshLimits};
use super::login;
use super::login::{LoginInfo, resolve_login};
use super::process::{SessionSpec, TerminalSize, run_session};
use crate::listener::accept_retrying;
use crate::ssh::authz;
use crate::ssh::authz::UserPolicy;

const MAX_CHANNELS: usize = 32;

const MAX_FORWARDED: usize = 64;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

struct ChannelState {
    channel: Option<Channel<Msg>>,
    terminal: Option<TerminalSize>,
    resize: watch::Sender<TerminalSize>,
    env: Vec<(String, String)>,
    cancel: CancellationToken,
}

pub(super) struct SshHandler {
    policy: Arc<UserPolicy>,
    peer: EndpointId,
    login: Option<Arc<LoginInfo>>,
    channels: HashMap<ChannelId, ChannelState>,
    forwards: HashMap<(String, u32), CancellationToken>,
    forwarded: Arc<Semaphore>,
    logons: Arc<Semaphore>,
    sessions: SessionTasks,
    pub(super) cancel: CancellationToken,
    pub(super) authenticated: Arc<AtomicBool>,
    pub(super) tasks: TaskTracker,
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl SshHandler {
    pub(super) fn new(
        policy: UserPolicy,
        peer: EndpointId,
        limits: SshLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            policy: Arc::new(policy),
            peer,
            logons: limits.logons,
            sessions: SessionTasks::new(limits.sessions, MAX_CHANNELS),
            cancel,
            login: None,
            channels: HashMap::new(),
            forwards: HashMap::new(),
            forwarded: Arc::new(Semaphore::new(MAX_FORWARDED)),
            authenticated: Arc::new(AtomicBool::new(false)),
            tasks: TaskTracker::new(),
        }
    }

    fn start(
        &mut self,
        id: ChannelId,
        command: Option<String>,
        program: Option<PathBuf>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let (Some(login), Some(state)) = (self.login.clone(), self.channels.get_mut(&id)) else {
            return session.channel_failure(id);
        };
        let started = self.sessions.spawn(&self.tasks, || {
            let channel = state.channel.take()?;
            let spec = SessionSpec {
                login,
                command,
                program,
                terminal: state.terminal,
                env: std::mem::take(&mut state.env),
            };
            let resize = state.resize.subscribe();
            let cancel = state.cancel.clone();
            let handle = session.handle();
            Some(async move {
                let status = match run_session(channel, spec, resize, cancel.clone()).await {
                    Ok(status) => status,
                    Err(error) => {
                        warn!(error = %format!("{error:#}"), "Windows SSH shell failed");
                        if let Err(error) = handle
                            .extended_data(
                                id,
                                1,
                                b"Windows could not start the requested session.\r\n".as_slice(),
                            )
                            .await
                        {
                            debug!(?error, "reporting SSH session failure");
                        }
                        1
                    }
                };
                cancel.cancel();
                if let Err(error) = handle.exit_status_request(id, status).await {
                    debug!(?error, "reporting SSH process exit");
                }
                if let Err(error) = handle.eof(id).await {
                    debug!(?error, "ending SSH session output");
                }
                if let Err(error) = handle.close(id).await {
                    debug!(?error, "closing SSH session");
                }
            })
        });
        if started {
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(authz::auth_banner(&self.policy, &self.peer, &[]))
    }

    async fn auth_none(&mut self, name: &str) -> Result<Auth, Self::Error> {
        if !self.policy.authorized() || name.encode_utf16().count() > 256 || name.contains('\0') {
            return Ok(Auth::reject());
        }
        let Ok(permit) = Arc::clone(&self.logons).try_acquire_owned() else {
            return Ok(Auth::reject());
        };
        let name = name.to_owned();
        let policy = Arc::clone(&self.policy);
        let resolved = tokio::task::spawn_blocking(move || -> Result<Option<LoginInfo>> {
            let _permit = permit;
            let mut login = resolve_login(&name)?;
            let privileged = login.is_privileged()?;
            let allowed = policy.permits_account(privileged, |account| {
                match login.matches_account(account) {
                    Ok(matches) => matches,
                    Err(error) => {
                        debug!(%error, "Windows SSH grant does not resolve to an account");
                        false
                    }
                }
            });
            if !allowed {
                return Ok(None);
            }
            login.prepare_profile()?;
            Ok(Some(login))
        })
        .await;
        match resolved {
            Ok(Ok(Some(login))) => {
                self.login = Some(Arc::new(login));
                self.authenticated.store(true, Ordering::Release);
                return Ok(Auth::Accept);
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => {
                debug!(error = %format!("{error:#}"), peer = %self.peer.fmt_short(), "Windows SSH account logon rejected")
            }
            Err(error) => warn!(%error, "Windows SSH account task failed"),
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels
            .retain(|_, state| !state.cancel.is_cancelled());
        if self.login.is_none() || self.channels.len() >= MAX_CHANNELS {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let (resize, _) = watch::channel(TerminalSize { cols: 80, rows: 24 });
        self.channels.insert(
            channel.id(),
            ChannelState {
                channel: Some(channel),
                terminal: None,
                resize,
                env: Vec::new(),
                cancel: self.cancel.child_token(),
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _px: u32,
        _py: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = terminal_size(cols, rows);
        if let (Some(state), Some(size)) = (self.channels.get_mut(&id), size)
            && state.channel.is_some()
        {
            state.terminal = Some(size);
            state.resize.send_replace(size);
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn window_change_request(
        &mut self,
        id: ChannelId,
        cols: u32,
        rows: u32,
        _px: u32,
        _py: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let (Some(state), Some(size)) = (self.channels.get(&id), terminal_size(cols, rows))
            && state.terminal.is_some()
        {
            state.resize.send_replace(size);
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn env_request(
        &mut self,
        id: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Locale only. PATH, COMSPEC, PSModulePath and profile variables must
        // come from the target account, never from a connecting peer.
        if (name == "LANG" || name.starts_with("LC_"))
            && name.len() <= 64
            && value.len() <= 1024
            && !name.contains('\0')
            && !value.contains('\0')
            && let Some(state) = self.channels.get_mut(&id)
            && state.channel.is_some()
            && state.env.len() < 16
        {
            state.env.push((name.to_owned(), value.to_owned()));
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start(id, None, None, session)
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(command) = std::str::from_utf8(data)
            && command.len() <= 32_000
            && !command.contains('\0')
        {
            self.start(id, Some(command.to_owned()), None, session)
        } else {
            session.channel_failure(id)
        }
    }

    async fn channel_close(
        &mut self,
        id: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.remove(&id) {
            state.cancel.cancel();
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        id: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if matches!(signal, Sig::KILL | Sig::TERM | Sig::HUP)
            && let Some(state) = self.channels.get(&id)
        {
            state.cancel.cancel();
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.login.is_none() || host.len() > 253 || host.contains('\0') {
            return Ok(());
        }
        let Ok(port) = u16::try_from(port) else {
            return Ok(());
        };
        let Ok(slot) = Arc::clone(&self.forwarded).try_acquire_owned() else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let host = host.to_owned();
        let cancel = self.cancel.child_token();
        let handle = session.handle();
        self.tasks.spawn(async move {
            let _slot = slot;
            let upstream = tokio::select! {
                _ = cancel.cancelled() => return,
                result = timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port))) => match result {
                    Ok(Ok(stream)) => stream,
                    _ => { reply.reject(ChannelOpenFailure::ConnectFailed).await; return; }
                }
            };
            reply.accept().await;
            forward_channel(channel, handle, upstream, cancel).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let Some(login) = &self.login else {
            return Ok(false);
        };
        if self.forwards.len() >= 32 || address.len() > 253 {
            return Ok(false);
        }
        let Ok(requested) = u16::try_from(*port) else {
            return Ok(false);
        };
        if requested > 0 && requested < 1024 && !login.is_privileged().unwrap_or(false) {
            return Ok(false);
        }
        let ip = if address == "::1" {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let listener = match TcpListener::bind(SocketAddr::new(ip, requested)).await {
            Ok(listener) => listener,
            Err(error) => {
                debug!(%error, "binding Windows SSH reverse forward");
                return Ok(false);
            }
        };
        let bound = listener.local_addr().map_err(russh::Error::from)?.port();
        *port = u32::from(bound);
        let key = (address.to_owned(), *port);
        let cancel = self.cancel.child_token();
        self.forwards.insert(key, cancel.clone());
        let tasks = self.tasks.clone();
        let slots = Arc::clone(&self.forwarded);
        let handle = session.handle();
        let address = address.to_owned();
        self.tasks.spawn(async move {
            loop {
                let (stream, origin) = tokio::select! {
                    _ = cancel.cancelled() => break,
                    accepted = accept_retrying("Windows SSH reverse forward", || listener.accept()) => accepted,
                };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let handle = handle.clone();
                let address = address.clone();
                let cancel = cancel.child_token();
                tasks.spawn(async move {
                    let _slot = slot;
                    let channel = tokio::select! {
                        _ = cancel.cancelled() => return,
                        result = timeout(CONNECT_TIMEOUT, handle.channel_open_forwarded_tcpip(address, u32::from(bound), origin.ip().to_string(), u32::from(origin.port()))) => match result {
                            Ok(Ok(channel)) => channel,
                            _ => return,
                        }
                    };
                    forward_channel(channel, handle, stream, cancel).await;
                });
            }
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(self
            .forwards
            .remove(&(address.to_owned(), port))
            .inspect(CancellationToken::cancel)
            .is_some())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && self
                .channels
                .get(&id)
                .is_some_and(|state| state.terminal.is_none())
        {
            match login::sftp_server() {
                Ok(Some(program)) => return self.start(id, None, Some(program), session),
                Ok(None) => debug!("Windows OpenSSH SFTP helper is not installed"),
                Err(error) => warn!(%error, "finding Windows SFTP helper"),
            }
        }
        session.channel_failure(id)
    }

    async fn x11_request(
        &mut self,
        id: ChannelId,
        _single: bool,
        _protocol: &str,
        _cookie: &str,
        _screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(id)
    }
}

async fn forward_channel(
    channel: Channel<Msg>,
    handle: russh::server::Handle,
    mut socket: TcpStream,
    cancel: CancellationToken,
) {
    let id = channel.id();
    if let Err(error) = socket.set_nodelay(true) {
        debug!(%error, "configuring SSH forward socket");
    }
    let mut channel = channel.into_stream();
    tokio::select! {
        _ = cancel.cancelled() => return,
        result = copy_bidirectional(&mut channel, &mut socket) => {
            if let Err(error) = result { debug!(%error, "Windows SSH forward closed"); }
        }
    }
    if let Err(error) = handle.eof(id).await {
        debug!(?error, "ending SSH forward output");
    }
    if let Err(error) = handle.close(id).await {
        debug!(?error, "closing SSH forward");
    }
}

fn terminal_size(cols: u32, rows: u32) -> Option<TerminalSize> {
    let cols = u16::try_from(cols)
        .ok()
        .filter(|size| *size > 0 && *size <= i16::MAX as u16)?;
    let rows = u16::try_from(rows)
        .ok()
        .filter(|size| *size > 0 && *size <= i16::MAX as u16)?;
    Some(TerminalSize { cols, rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::windows::testing::{DEADLINE, TestServer, test_account};
    use anyhow::{Context, Result};
    use russh::client::{AuthResult, Msg as ClientMsg};
    use russh::{Channel, ChannelMsg, Disconnect};
    use std::ffi::OsStr;
    use std::io::Error as IoError;
    use tokio::task::spawn_blocking;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    const MAX_OUTPUT: usize = 128 * 1024;

    struct Output {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        status: Option<u32>,
    }

    async fn drain(channel: &mut Channel<ClientMsg>) -> Result<Output> {
        timeout(DEADLINE, async {
            let mut output = Output {
                stdout: Vec::new(),
                stderr: Vec::new(),
                status: None,
            };
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => {
                        anyhow::ensure!(
                            output.stdout.len() + data.len() <= MAX_OUTPUT,
                            "SSH output exceeded the test bound"
                        );
                        output.stdout.extend_from_slice(&data);
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        anyhow::ensure!(
                            output.stderr.len() + data.len() <= MAX_OUTPUT,
                            "SSH stderr exceeded the test bound"
                        );
                        output.stderr.extend_from_slice(&data);
                    }
                    ChannelMsg::Failure => {
                        anyhow::bail!("the SSH server rejected the channel request")
                    }
                    ChannelMsg::ExitStatus { exit_status } => output.status = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok(output)
        })
        .await
        .context("the SSH channel did not complete")?
    }

    #[tokio::test]
    #[ignore = "requires LocalSystem and the disposable CI account"]
    async fn windows_ssh_exec_and_interactive_powershell_use_the_login_account() -> Result<()> {
        let user = test_account()?;
        let expected_sid = crate::windows_security::identity::account_sid(OsStr::new(&user))?;
        let server = TestServer::start(&user, true).await?;
        let mut client = server.connect().await?;
        anyhow::ensure!(
            client.authenticate_none(user).await?.success(),
            "the allowed local account could not authenticate"
        );

        let mut command = client.channel_open_session().await?;
        command.exec(true, "Write-Progress -Activity 'ssh-test-progress' -Status 'controlled fixture' -PercentComplete 50; if ([string]::IsNullOrWhiteSpace($env:USERPROFILE) -or $env:USERPROFILE -match 'systemprofile') { exit 99 }; [Console]::WriteLine(('rayfish-' + 'exec-ok')); [Console]::WriteLine(('rayfish-unicode:' + [char]0x00e9 + [char]0x6f22)); Write-Output ('rayfish-output:' + [char]0x00e9 + [char]0x6f22); [Console]::Error.WriteLine(('rayfish-stderr:' + [char]0x00e9 + [char]0x6f22)); [Console]::WriteLine([Security.Principal.WindowsIdentity]::GetCurrent().User.Value); exit 23").await?;
        let output = drain(&mut command).await?;
        let stdout = String::from_utf8(output.stdout).context("exec output is not UTF-8")?;
        anyhow::ensure!(
            stdout.contains("rayfish-exec-ok"),
            "the SSH exec command did not run"
        );
        anyhow::ensure!(
            stdout
                .lines()
                .any(|line| line.trim() == "rayfish-unicode:\u{00e9}\u{6f22}"),
            "SSH exec did not preserve Unicode output as UTF-8"
        );
        anyhow::ensure!(
            stdout
                .lines()
                .any(|line| line.trim() == "rayfish-output:\u{00e9}\u{6f22}"),
            "PowerShell output did not preserve Unicode as UTF-8"
        );
        anyhow::ensure!(
            stdout.lines().any(|line| line.trim() == expected_sid),
            "SSH exec ran under the wrong account token"
        );
        anyhow::ensure!(
            output.status == Some(23),
            "SSH exec did not preserve its exit status"
        );

        let stderr = String::from_utf8(output.stderr).context("exec stderr is not UTF-8")?;
        let diagnostic: String = stderr.chars().take(2048).collect();
        anyhow::ensure!(
            stderr.trim() == "rayfish-stderr:\u{00e9}\u{6f22}",
            "SSH exec did not forward clean, separate stderr: {diagnostic:?}"
        );
        client
            .disconnect(Disconnect::ByApplication, "test complete", "en")
            .await?;
        server.stop().await
    }

    #[tokio::test]
    #[ignore = "requires LocalSystem and the disposable CI account"]
    async fn windows_ssh_interactive_powershell_uses_the_login_account() -> Result<()> {
        let user = test_account()?;
        let expected_sid = crate::windows_security::identity::account_sid(OsStr::new(&user))?;
        let server = TestServer::start(&user, true).await?;
        let mut client = server.connect().await?;
        anyhow::ensure!(
            client.authenticate_none(user).await?.success(),
            "the interactive shell account could not authenticate"
        );
        let mut terminal = client.channel_open_session().await?;
        terminal
            .request_pty(true, "xterm-256color", 120, 30, 0, 0, &[])
            .await?;
        terminal.request_shell(true).await?;
        terminal.window_change(132, 40, 0, 0).await?;
        // The complete marker is absent from the input, so console input echo cannot
        // make a shell that never executes commands pass this assertion.
        terminal.data(&b"[Console]::WriteLine(('rayfish-' + 'pty-ok')); [Console]::WriteLine([Security.Principal.WindowsIdentity]::GetCurrent().User.Value); exit 17\r\n"[..]).await?;
        let output = drain(&mut terminal).await?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::ensure!(
            stdout.contains("rayfish-pty-ok"),
            "the interactive PowerShell command did not run"
        );
        anyhow::ensure!(
            stdout.contains(&expected_sid),
            "the interactive shell ran under the wrong account token"
        );
        anyhow::ensure!(
            output.status == Some(17),
            "the interactive shell did not preserve its exit status"
        );
        client
            .disconnect(Disconnect::ByApplication, "test complete", "en")
            .await?;
        server.stop().await
    }

    #[tokio::test]
    #[ignore = "requires LocalSystem and the disposable CI account"]
    async fn windows_ssh_denies_unlisted_users_and_unapproved_peers() -> Result<()> {
        let user = test_account()?;
        for authorized in [true, false] {
            let server = TestServer::start(&user, authorized).await?;
            let mut client = server.connect().await?;
            let account = if authorized {
                "ssh-denied-placeholder"
            } else {
                &user
            };
            let denied = client.authenticate_none(account).await?;
            anyhow::ensure!(
                matches!(denied, AuthResult::Failure { remaining_methods, partial_success: false } if remaining_methods.is_empty()),
                "the unauthorized SSH login did not receive a complete rejection"
            );
            // None is the server's only authentication method. Russh closes its
            // client task after that method is rejected, before another disconnect
            // message can be sent. Require that exact reason, not any socket error.
            anyhow::ensure!(
                matches!(
                    timeout(DEADLINE, client).await?,
                    Err(russh::Error::NoAuthMethod)
                ),
                "the rejected SSH connection ended for an unexpected reason"
            );
            server.stop().await?;
        }
        Ok(())
    }

    struct ProcessProof(HANDLE);

    // SAFETY: This wrapper owns its kernel handle and transfers it without sharing
    // mutation; Windows permits waiting and closing from another thread.
    unsafe impl Send for ProcessProof {}

    impl ProcessProof {
        fn open(pid: u32) -> Result<Self> {
            // SAFETY: No handle ownership is transferred to OpenProcess.
            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            anyhow::ensure!(
                !handle.is_null(),
                "opening the test process: {}",
                IoError::last_os_error()
            );
            let proof = Self(handle);
            // SAFETY: The live handle is owned by this wrapper.
            anyhow::ensure!(
                unsafe { WaitForSingleObject(proof.0, 0) } == WAIT_TIMEOUT,
                "the test command did not stay alive"
            );
            Ok(proof)
        }

        async fn exited(self) -> Result<()> {
            spawn_blocking(move || self.wait_for_exit())
                .await
                .context("joining the test process wait")?
        }

        fn wait_for_exit(&self) -> Result<()> {
            // SAFETY: The handle remains owned and live for the bounded wait.
            anyhow::ensure!(
                unsafe { WaitForSingleObject(self.0, 10_000) } == WAIT_OBJECT_0,
                "an SSH command process survived channel cleanup"
            );
            Ok(())
        }
    }

    impl Drop for ProcessProof {
        fn drop(&mut self) {
            // SAFETY: This wrapper closes its owned handle exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires LocalSystem and the disposable CI account"]
    async fn windows_ssh_channel_close_kills_the_command_and_its_descendant() -> Result<()> {
        let user = test_account()?;
        let server = TestServer::start(&user, true).await?;
        let mut client = server.connect().await?;
        anyhow::ensure!(
            client.authenticate_none(user).await?.success(),
            "the test account could not authenticate"
        );
        let mut channel = client.channel_open_session().await?;
        channel.exec(true, "$child=Start-Process powershell.exe -ArgumentList '-NoLogo','-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 300' -PassThru; [Console]::WriteLine(('RAYFISH-PIDS:{0}:{1}' -f $PID,$child.Id)); Start-Sleep -Seconds 300").await?;
        let ids = timeout(DEADLINE, async {
            let mut stdout = Vec::new();
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => {
                        anyhow::ensure!(
                            stdout.len() + data.len() <= MAX_OUTPUT,
                            "the test process output exceeded its bound"
                        );
                        stdout.extend_from_slice(&data);
                        let text = String::from_utf8_lossy(&stdout);
                        if let Some(line) = text.split_inclusive('\n').find(|line| {
                            line.ends_with('\n')
                                && line.starts_with("RAYFISH-PIDS:")
                                && line.matches(':').count() == 2
                        }) {
                            let mut ids = line.trim().split(':').skip(1);
                            let parent = ids
                                .next()
                                .context("missing test parent PID")?
                                .parse::<u32>()?;
                            let descendant = ids
                                .next()
                                .context("missing test descendant PID")?
                                .parse::<u32>()?;
                            return Ok::<_, anyhow::Error>((
                                ProcessProof::open(parent)?,
                                ProcessProof::open(descendant)?,
                            ));
                        }
                    }
                    ChannelMsg::Failure => {
                        anyhow::bail!("the SSH server rejected the cleanup test command")
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            anyhow::bail!("the cleanup test command did not report its process identifiers")
        })
        .await
        .context("the cleanup test command did not start")??;
        channel.close().await?;
        let (parent, descendant) = ids;
        tokio::try_join!(parent.exited(), descendant.exited())?;
        client
            .disconnect(Disconnect::ByApplication, "test complete", "en")
            .await?;
        server.stop().await
    }
}
