//! Installing, starting or restarting the system service needs root or an
//! elevated Administrator, and is refused in the macOS app bundle.
//!
//! CLI service-management handlers: up, install, start/stop/restart, operator.

use crate::*;
use ipc::{GlobalKey, NodeKey};
use rayfish::config::AppConfig;
use rayfish::config::settings::{apply_firewall, apply_global};
use rayfish::firewall::FirewallConfig;
#[cfg(target_os = "linux")]
use rayfish::init_system::InitSystem;
#[cfg(target_os = "linux")]
use rayfish::service::appimage;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::str::FromStr;

/// Message shown when the macOS app CLI cannot reach the app's Network Extension.
pub(crate) const MACOS_APP_CONNECT_HINT: &str =
    "Rayfish is not running. Open the Rayfish app and connect the VPN.";

/// Message shown when a standalone system-service command is invoked from the macOS app CLI.
pub(crate) const MACOS_APP_SERVICE_HINT: &str = "The Rayfish macOS app manages the VPN directly instead of a system service. Open Rayfish to connect or disconnect.";

/// The launchd job of the system service.
#[cfg(target_os = "macos")]
pub(crate) const LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/com.rayfish.vpn.plist";

/// Refuse a service command in the macOS app's CLI.
pub(crate) fn ensure_service_managed() -> Result<()> {
    anyhow::ensure!(
        !rayfish::update::running_in_macos_app_bundle(),
        "{MACOS_APP_SERVICE_HINT}"
    );
    Ok(())
}

/// Whether this process is root, or an elevated Administrator on Windows, which
/// has no euid. The Windows arm is there to compile rather than to decide
/// anything: the callers that reach it check `HAS_SYSTEM_DIRS` first.
pub(crate) fn is_root() -> bool {
    #[cfg(unix)]
    {
        uzers::get_effective_uid() == 0
    }
    #[cfg(windows)]
    {
        rayfish::windows_identity::is_current_process_elevated_admin()
    }
}

/// Standard `sudo` `secure_path` directories checked before trusting bare `ray`.
const SUDO_SAFE_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Quote one shell token only when it contains whitespace or shell syntax.
pub(crate) fn shell_quote_arg(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe = value.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '+' | '@' | '=')
    });
    if safe {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn first_executable_in_dirs(dirs: &[&Path], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

fn same_binary(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Choose `"ray"` when `sudo ray` is guaranteed to invoke `exe` (both under a
/// standard `secure_path` and under the caller's `PATH`), otherwise shell-quote
/// `exe`'s absolute path so the printed hint stays runnable even when `ray` is
/// only a shell alias or lives outside `sudo`'s PATH.
pub(crate) fn sudo_ray_program_for(
    exe: &Path,
    safe_dirs: &[&Path],
    env_path: Option<&OsStr>,
) -> String {
    let exe_text = exe.to_string_lossy();
    let clean_text = strip_deleted_suffix(&exe_text);
    let clean_exe = Path::new(clean_text);

    let resolves_in_safe = first_executable_in_dirs(safe_dirs, "ray")
        .is_some_and(|found| same_binary(&found, clean_exe));
    let resolves_in_env = env_path.is_none_or(|path| {
        let dirs: Vec<PathBuf> = std::env::split_paths(path).collect();
        let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        first_executable_in_dirs(&refs, "ray").is_none_or(|found| same_binary(&found, clean_exe))
    });

    if resolves_in_safe && resolves_in_env {
        "ray".to_string()
    } else {
        shell_quote_arg(clean_text)
    }
}

/// The file to run to get this binary again: the AppImage when there is one,
/// since the binary inside it has a path only while it runs.
fn runnable_exe() -> std::io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(appimage) = appimage::running_from() {
        return Ok(appimage);
    }
    std::env::current_exe()
}

/// Format `sudo <ray> <subcommand>` using a runnable path to this binary.
pub(crate) fn sudo_ray(subcommand: &str) -> String {
    let program = match runnable_exe() {
        Ok(exe) => {
            let safe: Vec<&Path> = SUDO_SAFE_DIRS.iter().map(Path::new).collect();
            let env_path = std::env::var_os("PATH");
            sudo_ray_program_for(&exe, &safe, env_path.as_deref())
        }
        Err(_) => "ray".to_string(),
    };
    format!("sudo {program} {subcommand}")
}

/// Format a runnable `sudo` re-invocation of the current command's arguments.
#[cfg(unix)]
fn sudo_current_command() -> String {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|arg| shell_quote_arg(&arg))
        .collect();
    if args.is_empty() {
        sudo_ray("<command>")
    } else {
        sudo_ray(&args.join(" "))
    }
}

/// A validated assignment using the same keys and values as `ray config set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpSetting {
    key: NodeKey,
    value: String,
}

impl FromStr for UpSetting {
    type Err = String;

    fn from_str(assignment: &str) -> Result<Self, Self::Err> {
        let (key, value) = assignment.split_once('=').unwrap_or((assignment, "on"));
        let key = key.parse::<NodeKey>()?;
        let validation = match key {
            // Peer names need the daemon's registry to resolve them.
            NodeKey::Global(key) if key.is_peer_list() => Ok(()),
            NodeKey::Global(key) => apply_global(&mut AppConfig::default(), key, value, false),
            NodeKey::Firewall(key) => apply_firewall(&mut FirewallConfig::default(), key, value),
        };
        validation.map_err(|error| format!("{key}: {error}"))?;
        Ok(Self {
            key,
            value: value.to_owned(),
        })
    }
}

/// Create the `rayfish` system group if it doesn't already exist (Linux).
/// Best-effort: the daemon's config writer falls back to `root:root` ownership
/// when the group is missing, so a failure here only loosens the group-read
/// posture, never breaks startup.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_rayfish_group() {
    // `getent group rayfish` exits 0 if the group exists.
    let exists = Command::new("getent")
        .args(["group", "rayfish"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !exists {
        let _ = Command::new("groupadd")
            .args(["--system", "rayfish"])
            .status();
    }
}

/// Strip the `" (deleted)"` marker Linux appends to `/proc/self/exe` once the
/// running binary's inode has been unlinked. `ray update` calls `self_replace`,
/// which unlinks the running binary, and *then* rewrites the service unit from
/// the running exe path. Without this strip the unit would get
/// `ExecStart=/usr/local/bin/ray (deleted) daemon` and the service would
/// crash-loop with `unrecognized subcommand '(deleted)'`, bricking remote
/// self-update.
pub(crate) fn strip_deleted_suffix(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

/// Write the system service unit/plist, substituting the path of the binary
/// currently running so the service execs the same `ray` the user invoked
/// (rather than a hardcoded /usr/local/bin/ray). Idempotent, safe to call on
/// every `ray up`, keeping the exec path fresh if the binary moves. An AppImage
/// installs its binary first and the service runs that copy.
pub(crate) fn ensure_service_installed() -> Result<()> {
    ensure_service_managed()?;
    let exe = std::env::current_exe()
        .context("failed to determine current executable path")?
        .to_string_lossy()
        .into_owned();
    let exe = strip_deleted_suffix(&exe).to_owned();

    #[cfg(target_os = "linux")]
    {
        // Before anything is written: an unsupported host gets no binary.
        let init = InitSystem::require()?;
        let exe = if appimage::running_from().is_some() {
            appimage::install_running_binary(Path::new(appimage::INSTALLED_EXE))?;
            println!("installed {}", appimage::INSTALLED_EXE);
            appimage::INSTALLED_EXE.to_owned()
        } else {
            exe
        };
        // Ensure the `rayfish` system group exists before the daemon writes its
        // config tree under /etc/rayfish (owned root:rayfish). Idempotent;
        // best-effort: the daemon falls back to root:root if the group is
        // absent (see config::set_owner).
        ensure_rayfish_group();
        init.install_unit(&exe)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let plist =
            include_str!("../../contrib/com.rayfish.vpn.plist").replace("/usr/local/bin/ray", &exe);
        std::fs::write(LAUNCHD_PLIST, plist)
            .with_context(|| format!("failed to write {LAUNCHD_PLIST}"))?;
        Ok(())
    }

    #[cfg(windows)]
    {
        rayfish::windows_service::install(std::path::Path::new(&exe))?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = exe;
        anyhow::bail!("system service not supported on this platform");
    }
}

/// `ray up`: activate the VPN.
///
/// If the daemon is already running (the common case, the system service
/// starts it at boot), this is just an unprivileged IPC call asking the daemon
/// to bring the TUN up, configure DNS, and reconnect networks. Only when no
/// daemon is reachable do we fall back to installing/starting the system
/// service, which requires root.
pub(crate) async fn cmd_up(
    hostname: Option<String>,
    controllers: Vec<ipc::EnrollmentTicket>,
    enable_ssh: bool,
    mut settings: Vec<UpSetting>,
) -> Result<()> {
    if enable_ssh {
        anyhow::ensure!(
            !settings
                .iter()
                .any(|s| s.key == NodeKey::Global(GlobalKey::Ssh)),
            "use either --enable-ssh or --set ssh, not both"
        );
        settings.insert(
            0,
            UpSetting {
                key: NodeKey::Global(GlobalKey::Ssh),
                value: "on".to_owned(),
            },
        );
    }
    #[cfg(windows)]
    let mut operator_claim = WindowsOperatorClaim::begin()?;
    if let Ok(mut stream) = ipc::connect().await {
        ipc::send(&mut stream, ipc::IpcMessage::Up { hostname }).await?;
        match ipc::recv(&mut stream).await? {
            ipc::IpcMessage::Ok { message } => {
                // The daemon accepted the request, so the operator SID this
                // process claimed is the one it authorized against. Anything
                // else leaves the claim to be rolled back on drop.
                #[cfg(windows)]
                operator_claim.commit();
                println!("{}", style::printable_lines(&message));
            }
            other => fail_reply("error", other),
        }
        return finish_up(settings, controllers).await;
    }

    #[cfg(windows)]
    drop(operator_claim);

    anyhow::ensure!(
        !rayfish::instance::is_rootless(),
        "rootless instance is not running; start it with ray rootless"
    );

    if rayfish::update::running_in_macos_app_bundle() {
        eprintln!("{MACOS_APP_CONNECT_HINT}");
        std::process::exit(1);
    }

    // No daemon reachable, install and start the system service (needs root).
    #[cfg(unix)]
    if !is_root() {
        let cmd = sudo_ray("up");
        eprintln!(
            "rayfish service is not running. Start it with: {cmd}\n\
             (the daemon needs root to install the system service and create the TUN device)"
        );
        std::process::exit(1);
    }
    install_and_start_service(hostname).await?;
    finish_up(settings, controllers).await
}

async fn finish_up(
    settings: Vec<UpSetting>,
    controllers: Vec<ipc::EnrollmentTicket>,
) -> Result<()> {
    for setting in settings {
        ipc_mutate(crate::config_set(setting.key, setting.value)).await?;
    }
    ipc_enroll_controllers(&controllers).await
}

/// Install/refresh the system service and (re)start it. Requires root.
///
/// Starting the service is fire-and-forget at the OS level, so we then wait for
/// the daemon to actually accept an IPC connection before declaring success. If
/// it never comes up (e.g. it crashed on a port/route conflict with another
/// VPN), we surface the tail of its log so the user knows what went wrong
/// instead of seeing a cheerful "started" followed by a dead `ray status`.
pub(crate) async fn install_and_start_service(hostname: Option<String>) -> Result<()> {
    ensure_service_managed()?;
    // The Windows counterpart of the `is_root` precheck in `cmd_up`, kept
    // here because every caller reaches the SCM through this function. Without
    // it the failure surfaces as a raw access-denied from `OpenSCManager`, which
    // does not tell anyone what to do about it.
    #[cfg(windows)]
    if !rayfish::windows_identity::is_current_process_elevated_admin() {
        anyhow::bail!(
            "rayfish service is not running, and installing it needs Administrator.\n\
             Reopen this terminal as Administrator and rerun: ray up"
        );
    }
    #[cfg(windows)]
    let mut operator_claim = WindowsOperatorClaim::begin()?;
    ensure_service_installed()?;
    // We are root here, which is what it takes to write into the directories
    // the shells already search. Doing it from the service installer is what
    // makes tab completion something you have rather than something you set up,
    // and `ray update` comes back through here, so the stubs stay current.
    completions::install_with_service();

    #[cfg(target_os = "linux")]
    {
        let init = InitSystem::require()?;
        init.enable();
        init.restart();
        if !init.supervises() {
            println!(
                "note: {} does not restart the daemon if it exits; \
                 use `{}` to bring it back.",
                init,
                sudo_ray("start"),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Tear down any previously loaded job (e.g. one pointing at a stale
        // binary path) before loading the freshly written plist.
        run_cmd_quiet("launchctl", &["unload", LAUNCHD_PLIST]);
        run_cmd("launchctl", &["load", "-w", LAUNCHD_PLIST]);
    }

    #[cfg(windows)]
    {
        rayfish::windows_service::start()?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        anyhow::bail!("system service not supported on this platform");
    }

    // Wait for the freshly started daemon to accept IPC, then activate the VPN.
    let spinner = progress::spinner("starting service…");
    let daemon = wait_for_daemon(DAEMON_REACHABLE_TIMEOUT).await;
    spinner.finish_and_clear();
    match daemon {
        Some(mut stream) => {
            ipc::send(&mut stream, ipc::IpcMessage::Up { hostname }).await?;
            // A failed `up` still exits non-zero, but not before the grant below:
            // the service is installed and running by this point, and the user's
            // next move is to retry `ray up` without sudo. Taking that away as
            // well would make the failure harder to recover from than it is.
            let failed = match ipc::recv(&mut stream).await? {
                ipc::IpcMessage::Ok { message } => {
                    // Windows' equivalent of the grant below: the daemon
                    // authorized against the SID this process claimed, so make
                    // the claim permanent. Anything else rolls it back on drop.
                    #[cfg(windows)]
                    operator_claim.commit();
                    println!("rayfish service started. {message}");
                    None
                }
                ipc::IpcMessage::Error { message } => Some(message),
                // Not `fail_unexpected`: exiting here would skip the grant below,
                // and the ordering above is the whole point. Same treatment as a
                // daemon-side error, so it exits non-zero after the grant.
                other => Some(unexpected_detail(&other)),
            };
            // We're root here (installing the service). Grant the invoking user
            // operator access so they can run `ray` without sudo from now on,
            // the way `tailscale up --operator=$USER` does.
            grant_operator_to_invoking_user().await;
            if let Some(message) = failed {
                fail_with("error", &message);
            }
            Ok(())
        }
        None => {
            #[cfg(windows)]
            drop(operator_claim);
            eprintln!(
                "rayfish service was started but the daemon never became reachable.\n\
                 It likely crashed on startup. Common causes are DNS port 53 already in\n\
                 use, a conflicting route, or no permission to create the TUN device."
            );
            print_daemon_log_tail();
            std::process::exit(1);
        }
    }
}

/// When the service is (re)installed under `sudo`, grant the invoking user
/// (`$SUDO_USER`) operator access so subsequent `ray` commands work without
/// root. Best-effort: silent if there is no `$SUDO_USER` or the daemon refuses.
pub(crate) async fn grant_operator_to_invoking_user() {
    let Ok(user) = std::env::var("SUDO_USER") else {
        return;
    };
    if user == "root" {
        return;
    }
    let Some(uid) = uid_for_user(&user) else {
        return;
    };
    if let Ok(ipc::IpcMessage::Ok { .. }) = ipc_request(ipc::IpcMessage::SetOperator { uid }).await
    {
        println!("granted operator access to '{user}' — run ray without sudo");
    }
}

/// Ensure the process is running as root for service-manager operations.
/// Prints a clear `sudo` hint and exits non-zero otherwise.
pub(crate) fn require_root() -> Result<()> {
    #[cfg(windows)]
    anyhow::ensure!(
        rayfish::windows_identity::is_current_process_elevated_admin(),
        "this command requires an elevated Administrator terminal"
    );
    #[cfg(unix)]
    if !is_root() {
        let cmd = sudo_current_command();
        eprintln!(
            "this command manages the system service and needs root.\n\
             Re-run with: {cmd}"
        );
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(windows)]
struct WindowsOperatorClaim {
    sid: Option<String>,
}

#[cfg(windows)]
impl WindowsOperatorClaim {
    fn begin() -> Result<Self> {
        if !rayfish::windows_identity::is_current_process_elevated_admin() {
            return Ok(Self { sid: None });
        }
        let sid = rayfish::windows_identity::current_user_sid()
            .context("elevated Windows process has no user SID")?;
        Ok(Self {
            sid: config::claim_operator_sid(&sid)?.then_some(sid),
        })
    }

    fn commit(&mut self) {
        self.sid = None;
    }
}

#[cfg(windows)]
impl Drop for WindowsOperatorClaim {
    fn drop(&mut self) {
        if let Some(sid) = self.sid.take()
            && let Err(error) = config::remove_operator_sid_if_matches(&sid)
        {
            tracing::error!(%error, "failed to compensate Windows operator claim");
        }
    }
}

/// `ray install`: install the system service if needed (or refresh an existing
/// install), then start it and verify the daemon comes up. Requires root.
///
/// `--auto-update` opts this node into automatic stable updates: it is persisted
/// to `settings.toml` *before* the (re)start so the freshly launched daemon
/// reads it at boot and spawns the periodic update task. Unlike the other
/// config-writing commands (which route through the daemon, see main.rs), this
/// one writes directly: there is no daemon to route to yet, and it runs as root
/// immediately before starting the service, so it shares the service's config
/// dir.
pub(crate) async fn cmd_install(auto_update: bool) -> Result<()> {
    ensure_service_managed()?;
    require_root()?;
    if auto_update {
        // A no-op when it is already on: the update skips the write.
        config::update_settings(|cfg| {
            cfg.auto_update = true;
            Ok(())
        })?;
        println!("automatic stable updates enabled for this node");
    }
    install_and_start_service(None).await
}

/// Whether the system service unit/plist is installed on this host.
pub(crate) fn service_unit_exists() -> bool {
    #[cfg(target_os = "linux")]
    {
        InitSystem::installed().is_some()
    }
    #[cfg(target_os = "macos")]
    {
        Path::new(LAUNCHD_PLIST).exists()
    }
    #[cfg(windows)]
    {
        rayfish::windows_service::exists()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    false
}

/// Restart the installed service via the OS service manager (without rewriting
/// the unit file) and wait for the daemon to accept IPC again. Shared by
/// `ray restart` and `ray update`; mirrors the `up`/`install` diagnostics.
#[allow(unreachable_code)]
pub(crate) async fn restart_service_and_wait() -> Result<()> {
    #[cfg(target_os = "linux")]
    InitSystem::require()?.restart();

    #[cfg(target_os = "macos")]
    run_cmd("launchctl", &["kickstart", "-k", "system/com.rayfish.vpn"]);

    #[cfg(windows)]
    rayfish::windows_service::stop().and_then(|_| rayfish::windows_service::start())?;

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    anyhow::bail!("system service not supported on this platform");

    wait_for_daemon_or_exit("rayfish service was restarted but the daemon never became reachable.")
        .await;
    println!("rayfish service restarted.");
    Ok(())
}

/// Wait for the daemon to accept IPC, or print `failure` plus the daemon log
/// tail and exit non-zero.
async fn wait_for_daemon_or_exit(failure: &str) {
    if wait_for_daemon(DAEMON_REACHABLE_TIMEOUT).await.is_none() {
        eprintln!("{failure}");
        print_daemon_log_tail();
        std::process::exit(1);
    }
}

/// Check that this process may manage the service, and exit if there is none.
/// `next` ends the message with what to do about that.
fn require_installed_service(next: &str) -> Result<()> {
    ensure_service_managed()?;
    require_root()?;
    if !service_unit_exists() {
        eprintln!("rayfish service is not installed. {next}");
        std::process::exit(1);
    }
    Ok(())
}

/// `ray restart`: restart the already-installed system service via the OS
/// service manager (does not rewrite the unit file). Requires root. The daemon
/// comes back up active.
pub(crate) async fn cmd_restart() -> Result<()> {
    require_installed_service(&format!("Run: {}", sudo_ray("up")))?;
    restart_service_and_wait().await
}

/// `ray stop`: stop the installed system service so the daemon exits and all
/// peer connections close cleanly (a clean offline, distinct from `ray down`
/// standby). Does not disable or uninstall the unit. Requires root.
#[allow(unreachable_code)]
pub(crate) async fn cmd_stop() -> Result<()> {
    if rayfish::instance::is_rootless() {
        return ipc_mutate(ipc::IpcMessage::Shutdown).await;
    }
    require_installed_service("Nothing to stop.")?;

    #[cfg(target_os = "linux")]
    InitSystem::require()?.stop()?;

    #[cfg(target_os = "macos")]
    run_cmd("launchctl", &["unload", LAUNCHD_PLIST]);

    #[cfg(windows)]
    rayfish::windows_service::stop()?;

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    anyhow::bail!("system service not supported on this platform");

    println!("rayfish service stopped.");
    Ok(())
}

/// `ray start`: start the already-installed system service via the OS service
/// manager and wait for the daemon to accept IPC. The daemon comes back up with
/// the control and data planes on. Requires root.
#[allow(unreachable_code)]
pub(crate) async fn cmd_start() -> Result<()> {
    require_installed_service(&format!("Run: {}", sudo_ray("up")))?;

    #[cfg(target_os = "linux")]
    InitSystem::require()?.start();

    #[cfg(target_os = "macos")]
    run_cmd("launchctl", &["load", "-w", LAUNCHD_PLIST]);

    #[cfg(windows)]
    rayfish::windows_service::start()?;

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    anyhow::bail!("system service not supported on this platform");

    wait_for_daemon_or_exit("rayfish service was started but the daemon never became reachable.")
        .await;
    println!("rayfish service started.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_preserve_values_and_default_bare_keys_to_on() {
        for (assignment, expected) in [
            ("v4-bridge", "on"),
            ("v4-bridge=off", "off"),
            ("dns=partial", "partial"),
            ("download-dir=", ""),
            (
                "relay=https://relay.example/?option=value",
                "https://relay.example/?option=value",
            ),
            ("file-auto-accept-peers=build-box", "build-box"),
        ] {
            let setting: UpSetting = assignment.parse().unwrap();
            assert_eq!(setting.key.name(), assignment.split('=').next().unwrap());
            assert_eq!(setting.value, expected);
        }
    }

    #[tokio::test]
    async fn enable_ssh_conflict_is_rejected_before_any_ipc() {
        for assignment in ["ssh=on", "ssh=off"] {
            let error = cmd_up(None, Vec::new(), true, vec![assignment.parse().unwrap()])
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "use either --enable-ssh or --set ssh, not both"
            );
        }
    }

    #[test]
    fn shell_quote_arg_quotes_only_when_needed() {
        assert_eq!(shell_quote_arg("/usr/local/bin/ray"), "/usr/local/bin/ray");
        assert_eq!(shell_quote_arg("--version"), "--version");
        assert_eq!(shell_quote_arg(""), "''");
        assert_eq!(
            shell_quote_arg("/Applications/My Rayfish.app/Contents/MacOS/ray"),
            "'/Applications/My Rayfish.app/Contents/MacOS/ray'"
        );
        assert_eq!(
            shell_quote_arg("/Users/o'hara/bin/ray"),
            "'/Users/o'\\''hara/bin/ray'"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sudo_ray_program_uses_bare_name_only_when_sudo_and_path_resolve_to_exe() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let safe_dir = dir.path().join("usr-local-bin");
        let user_dir = dir.path().join("user-bin");
        let spaced_dir = dir.path().join("My Apps");
        std::fs::create_dir_all(&safe_dir).unwrap();
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::create_dir_all(&spaced_dir).unwrap();

        let make_exec = |path: &Path| {
            std::fs::write(path, b"#!/bin/sh\n").unwrap();
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(path, perms).unwrap();
        };

        let safe_ray = safe_dir.join("ray");
        make_exec(&safe_ray);
        let safe_dirs = [safe_dir.as_path()];

        // Installed in a standard sudo dir with no shadowing in PATH -> bare `ray`.
        let path_safe_only = std::env::join_paths([&safe_dir]).unwrap();
        assert_eq!(
            sudo_ray_program_for(&safe_ray, &safe_dirs, Some(path_safe_only.as_os_str())),
            "ray"
        );

        // Linux ` (deleted)` suffix after self_replace still resolves cleanly.
        let deleted = PathBuf::from(format!("{} (deleted)", safe_ray.display()));
        assert_eq!(
            sudo_ray_program_for(&deleted, &safe_dirs, Some(path_safe_only.as_os_str())),
            "ray"
        );

        // Symlink inside safe_dir pointing to the real binary -> bare `ray`.
        let real_bin = dir.path().join("real-ray");
        make_exec(&real_bin);
        let symlink_safe_dir = dir.path().join("symlink-safe-bin");
        std::fs::create_dir_all(&symlink_safe_dir).unwrap();
        std::os::unix::fs::symlink(&real_bin, symlink_safe_dir.join("ray")).unwrap();
        assert_eq!(
            sudo_ray_program_for(&real_bin, &[symlink_safe_dir.as_path()], None),
            "ray"
        );

        // Binary outside sudo safe dirs (e.g. ~/.local/bin or shell alias) -> absolute path.
        let user_ray = user_dir.join("ray");
        make_exec(&user_ray);
        assert_eq!(
            sudo_ray_program_for(&user_ray, &safe_dirs, Some(path_safe_only.as_os_str())),
            user_ray.to_string_lossy()
        );

        // Shadowed earlier in PATH -> use absolute path so `sudo` preserving PATH runs this binary.
        let shadowed_path = std::env::join_paths([&user_dir, &safe_dir]).unwrap();
        assert_eq!(
            sudo_ray_program_for(&safe_ray, &safe_dirs, Some(shadowed_path.as_os_str())),
            safe_ray.to_string_lossy()
        );

        // Spaces in path -> single-quoted absolute path.
        let spaced_ray = spaced_dir.join("ray");
        make_exec(&spaced_ray);
        assert_eq!(
            sudo_ray_program_for(&spaced_ray, &safe_dirs, None),
            format!("'{}'", spaced_ray.display())
        );
    }

    #[cfg(all(target_os = "macos", feature = "macos-app"))]
    #[tokio::test]
    async fn macos_app_refuses_service_manager_and_self_update_commands() {
        for err in [
            ensure_service_installed().unwrap_err(),
            cmd_install(false).await.unwrap_err(),
            cmd_start().await.unwrap_err(),
            cmd_stop().await.unwrap_err(),
            cmd_restart().await.unwrap_err(),
            cmd_uninstall_service().unwrap_err(),
        ] {
            assert_eq!(err.to_string(), MACOS_APP_SERVICE_HINT);
        }

        let err = cmd_update(false, false, false, false, None)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), rayfish::update::MACOS_APP_UPDATE_HINT);
        let check_err = cmd_update(false, true, false, false, None)
            .await
            .unwrap_err();
        assert_eq!(
            check_err.to_string(),
            rayfish::update::MACOS_APP_UPDATE_HINT
        );
    }
}
