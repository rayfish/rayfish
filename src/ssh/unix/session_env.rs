//! A client can set only locale variables, `TZ`, `COLORTERM` and `TERM` in its
//! session.
//!
//! Process setup shared by PTY and pipe SSH sessions.

use std::ffi::OsString;
use std::io::{Error, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
#[cfg(target_os = "linux")]
use std::time::Duration;

use super::login::LoginInfo;
#[cfg(target_os = "linux")]
use crate::child::wait_bounded;

/// Whether a client-controlled variable is safe to pass to a login session.
pub(super) fn env_accepted(name: &str) -> bool {
    matches!(name, "LANG" | "TZ" | "COLORTERM" | "TERM") || name.starts_with("LC_")
}

pub(super) fn login_program() -> Option<PathBuf> {
    // illumos login(1) has no pre-authenticated `-f` mode, so the handoff
    // would prompt for a password and fail with "Login incorrect".
    if cfg!(target_os = "illumos") {
        return None;
    }
    if uzers::get_effective_uid() != 0 || std::env::var_os("RAYFISH_SSH_NO_LOGIN").is_some() {
        return None;
    }
    ["/bin/login", "/usr/bin/login"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| is_executable(path))
}

/// illumos ptys are STREAMS devices: the slave is not a terminal until
/// `ptem` and `ldterm` are pushed onto it.
#[cfg(target_os = "illumos")]
pub(super) fn prepare_pts(pts: &impl AsRawFd) {
    const STR: libc::c_int = (b'S' as libc::c_int) << 8;
    const I_PUSH: libc::c_int = STR | 0o02;
    const I_FIND: libc::c_int = STR | 0o13;
    let fd = pts.as_raw_fd();
    for module in [c"ptem", c"ldterm"] {
        // SAFETY: the fd is open and each module name is NUL-terminated.
        unsafe {
            if libc::ioctl(fd, I_FIND, module.as_ptr()) == 0 {
                libc::ioctl(fd, I_PUSH, module.as_ptr());
            }
        }
    }
}

#[cfg(not(target_os = "illumos"))]
pub(super) fn prepare_pts(_pts: &impl AsRawFd) {}

pub(super) fn tty_name(pts: &impl AsRawFd) -> Option<String> {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: the buffer is writable for the length given.
    let result = unsafe { libc::ttyname_r(pts.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    if result != 0 {
        return None;
    }
    // SAFETY: ttyname_r succeeded, so the buffer holds a NUL-terminated name.
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    name.to_str().ok().map(str::to_string)
}

/// How to start a session's shell when it does not go through `login(1)`.
pub(super) struct Launch {
    pub(super) program: PathBuf,
    pub(super) args: Vec<OsString>,
    /// Whether the child still runs as the daemon's user and must switch to
    /// the session user in `pre_exec`. False once a wrapper does it.
    pub(super) drop_in_child: bool,
}

/// Tools that start a session in its own systemd scope.
#[cfg(target_os = "linux")]
struct ScopeTools {
    systemd_run: PathBuf,
    setpriv: PathBuf,
    /// Whether this `systemd-run` knows `--expand-environment`. Versions
    /// before 254 do not, and never expanded `$` in a scope's command line.
    expand_option: bool,
}

/// The shell invocation for a session, run in its own transient systemd scope
/// when possible.
///
/// Without `login(1)` the shell would otherwise stay in the daemon's service
/// cgroup, so restarting rayfish (an update, `ray down`) kills every session
/// and any job it left running, as `KillMode=control-group` intends for the
/// service itself. `systemd-run --scope` and `setpriv` both exec in place, so
/// the pid we signal, the exit status, the environment and the stdio pipes are
/// those of the shell itself, the same as a direct spawn. `setpriv` does the
/// group and user switch in that fresh single-threaded process.
///
/// Finding the tools stats a few paths and, once per daemon, runs a probe, so
/// it happens on the blocking pool rather than a runtime worker.
pub(super) async fn shell_launch(info: &LoginInfo, command: Option<&str>) -> Launch {
    let shell_args: Vec<OsString> = match command {
        Some(command) => vec!["-c".into(), command.into()],
        None => vec!["-l".into()],
    };
    #[cfg(target_os = "linux")]
    if let Some(tools) = tokio::task::spawn_blocking(scope_tools)
        .await
        .ok()
        .flatten()
    {
        return scoped_launch(&tools, info, shell_args);
    }
    Launch {
        program: info.shell.clone(),
        args: shell_args,
        drop_in_child: true,
    }
}

#[cfg(target_os = "linux")]
fn scoped_launch(tools: &ScopeTools, info: &LoginInfo, shell_args: Vec<OsString>) -> Launch {
    let mut command: Vec<OsString> = vec![info.shell.clone().into()];
    command.extend(shell_args);
    let description = format!("rayfish SSH session for {}", info.name);
    Launch {
        program: tools.systemd_run.clone(),
        args: scope_args(tools, &description, info.uid, info.gid, command),
        drop_in_child: false,
    }
}

/// The `systemd-run` arguments that run `command` in a scope as `uid` and
/// `gid`. Sessions and the probe share them, so the probe tests what runs.
#[cfg(target_os = "linux")]
fn scope_args(
    tools: &ScopeTools,
    description: &str,
    uid: u32,
    gid: u32,
    command: Vec<OsString>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["--scope".into(), "--quiet".into(), "--collect".into()];
    // The command must reach the shell byte for byte: since 258 `systemd-run`
    // otherwise expands `${VAR}` and `$$` in it.
    if tools.expand_option {
        args.push("--expand-environment=no".into());
    }
    args.extend([
        format!("--description={description}").into(),
        "--".into(),
        tools.setpriv.clone().into(),
        format!("--reuid={uid}").into(),
        format!("--regid={gid}").into(),
        "--init-groups".into(),
        "--".into(),
    ]);
    args.extend(command);
    args
}

#[cfg(target_os = "linux")]
fn scope_tools() -> Option<ScopeTools> {
    // Only root can create a scope in the system manager and switch users.
    if uzers::get_effective_uid() != 0 || !Path::new("/run/systemd/system").is_dir() {
        return None;
    }
    let find = |name: &str| {
        ["/usr/bin", "/bin"]
            .into_iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| is_executable(path))
    };
    let mut tools = ScopeTools {
        systemd_run: find("systemd-run")?,
        setpriv: find("setpriv")?,
        expand_option: true,
    };
    // The binaries can exist while the wrapper still fails: no access to PID 1
    // in a container, an SELinux denial, or a busybox `setpriv` without
    // `--reuid` and `--init-groups`. It would then exit 1 after the session
    // started, so check once that the whole wrapper really runs.
    static EXPAND_OPTION: OnceLock<Option<bool>> = OnceLock::new();
    let form = EXPAND_OPTION.get_or_init(|| {
        let test_bin = find("test")?;
        let mut failure = String::new();
        let form = [true, false].into_iter().find(|&expand_option| {
            tools.expand_option = expand_option;
            probe_scope(&tools, &test_bin)
                .map_err(|error| failure = error)
                .is_ok()
        });
        // Only now: an old `systemd-run` fails the first form by design.
        if form.is_none() {
            tracing::warn!(%failure, "systemd-run --scope with setpriv failed, SSH sessions stay in the daemon's cgroup");
        }
        form
    });
    tools.expand_option = (*form)?;
    Some(tools)
}

/// Find the scope tools and run their probe now, off the session path, so the
/// first session does not wait for it. Called when the SSH server starts.
pub(super) fn warm_scope_tools() {
    #[cfg(target_os = "linux")]
    tokio::task::spawn_blocking(scope_tools);
}

/// Run a command through the same wrapper a session uses, switching to root as
/// root (a no-op), within a short bound. This blocks, but only once per daemon.
///
/// The command is `test '$$' != '$'`: it fails if `$$` arrives expanded, so a
/// wrapper that would rewrite commands is never used.
#[cfg(target_os = "linux")]
fn probe_scope(tools: &ScopeTools, test_bin: &Path) -> Result<(), String> {
    const TIMEOUT: Duration = Duration::from_secs(3);
    let command = vec![test_bin.into(), "$$".into(), "!=".into(), "$".into()];
    let mut child = Command::new(&tools.systemd_run)
        .args(scope_args(tools, "rayfish SSH probe", 0, 0, command))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())?;
    match wait_bounded(&mut child, TIMEOUT) {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(status.to_string()),
        Err(error) => Err(error.to_string()),
    }
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Build the `pre_exec` hook that switches the child to the session user.
///
/// The supplementary groups are resolved here, in the parent. The hook runs
/// between fork and exec in a multithreaded process, where an NSS lookup such
/// as `initgroups` can deadlock on a lock another thread held at fork time, so
/// the child only makes the raw set*id calls and checks they took effect.
pub(super) fn drop_privs(
    info: &LoginInfo,
) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    let (uid, gid) = (info.uid, info.gid);
    let already_dropped =
        uid != 0 && uzers::get_effective_uid() == uid && uzers::get_effective_gid() == gid;
    let groups = if already_dropped {
        Vec::new()
    } else {
        info.groups.clone()
    };
    move || {
        if already_dropped {
            return Ok(());
        }
        // SAFETY: only async-signal-safe syscalls on memory owned by the
        // closure; `groups` is not reallocated here.
        unsafe {
            if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
                return Err(Error::last_os_error());
            }
            if libc::setgid(gid as libc::gid_t) != 0 {
                return Err(Error::last_os_error());
            }
            if libc::setuid(uid as libc::uid_t) != 0 {
                return Err(Error::last_os_error());
            }
            if libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != gid
                || libc::getegid() != gid
            {
                return Err(Error::from(ErrorKind::PermissionDenied));
            }
        }
        Ok(())
    }
}

pub(super) fn login_env<'a>(
    home: &Path,
    shell: &Path,
    name: &str,
) -> [(&'a str, std::ffi::OsString); 5] {
    [
        ("HOME", home.into()),
        ("USER", name.into()),
        ("LOGNAME", name.into()),
        ("SHELL", shell.into()),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ),
    ]
}

/// The directory a session starts in: the account's home, or `/` when the
/// home is missing, as OpenSSH does. Spawning with a missing home as the
/// working directory fails the whole session before the shell ever runs.
pub(super) fn session_dir(home: &Path) -> &Path {
    if home.is_dir() {
        home
    } else {
        tracing::debug!(home = %home.display(), "mesh SSH: home directory missing, starting in /");
        Path::new("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::unix::session_env::{env_accepted, prepare_pts, tty_name};

    #[test]
    fn a_missing_home_starts_the_session_in_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert_eq!(session_dir(dir.path()), dir.path());
        let missing = dir.path().join("gone");
        assert_eq!(session_dir(&missing), Path::new("/"));
    }

    /// Runs the real `systemd-run` arguments against the user manager, which
    /// needs no root. `setpriv` does, so it is cut out of the command line.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scope_hands_the_command_to_the_shell_unchanged() {
        let user_scope = |args: &[OsString]| {
            Command::new("systemd-run")
                .arg("--user")
                .args(args)
                .output()
        };
        let trial = [
            "--scope",
            "--quiet",
            "--collect",
            "--expand-environment=no",
            "true",
        ]
        .map(OsString::from);
        if !user_scope(&trial).is_ok_and(|output| output.status.success()) {
            eprintln!("skipped: no systemd 254 or later user manager");
            return;
        }
        let tools = ScopeTools {
            systemd_run: "/usr/bin/systemd-run".into(),
            setpriv: "/usr/bin/setpriv".into(),
            expand_option: true,
        };
        let info = LoginInfo {
            uid: 1000,
            gid: 1001,
            home: "/".into(),
            shell: "/bin/sh".into(),
            name: "user".into(),
            groups: Vec::new(),
        };
        let command = r#"x=5; printf '[%s]' "${x}" "$x""#;
        let mut args = scoped_launch(&tools, &info, vec!["-c".into(), command.into()]).args;
        let setpriv = args
            .iter()
            .position(|arg| arg == "/usr/bin/setpriv")
            .expect("setpriv in the command line");
        let shell = args
            .iter()
            .position(|arg| arg == "/bin/sh")
            .expect("shell in the command line");
        args.drain(setpriv..shell);
        let output = user_scope(&args).expect("running systemd-run");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "[5][5]");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_launch_execs_the_shell_as_the_user_inside_a_scope() {
        let tools = ScopeTools {
            systemd_run: "/usr/bin/systemd-run".into(),
            setpriv: "/usr/bin/setpriv".into(),
            expand_option: true,
        };
        let info = LoginInfo {
            uid: 1000,
            gid: 1001,
            home: "/home/user".into(),
            shell: "/bin/bash".into(),
            name: "user".into(),
            groups: vec![1001],
        };
        let launch = scoped_launch(&tools, &info, vec!["-c".into(), "echo hi".into()]);
        assert_eq!(launch.program, Path::new("/usr/bin/systemd-run"));
        assert!(!launch.drop_in_child);
        let args: Vec<&str> = launch
            .args
            .iter()
            .map(|arg| arg.to_str().expect("test args are UTF-8"))
            .collect();
        assert_eq!(
            args,
            [
                "--scope",
                "--quiet",
                "--collect",
                "--expand-environment=no",
                "--description=rayfish SSH session for user",
                "--",
                "/usr/bin/setpriv",
                "--reuid=1000",
                "--regid=1001",
                "--init-groups",
                "--",
                "/bin/bash",
                "-c",
                "echo hi",
            ]
        );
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
}
