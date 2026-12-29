//! A unit file installed by a .deb or .rpm package is never written or deleted
//! here.
//!
//! Linux init-system abstraction for service management.
//!
//! rayfish runs as a system service, but not every Linux host runs systemd:
//! Alpine and Gentoo use OpenRC, MX Linux and Devuan ship SysV init. The unit
//! layout, the enable/start commands, and even the file that has to be written
//! differ per init, so every `ray up`/`install`/`start`/`stop`/`restart`/
//! `uninstall` path goes through [`InitSystem`] instead of shelling out to
//! `systemctl` directly.
//!
//! Detection is about what is *running*, not what is installed: a Debian host
//! booted with systemd still has `/etc/init.d`, so the `/run` markers are
//! checked first. When nothing is recognised, callers report the failure and
//! point the user at `sudo ray daemon`, which needs no service manager at all.
//!
//! macOS (launchd) is not modelled here; it has a single service manager and
//! its call sites stay `#[cfg(target_os = "macos")]`.

use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

/// Service name used by every init: `rayfish.service` under systemd,
/// `/etc/init.d/rayfish` under OpenRC and SysV.
pub const SERVICE_NAME: &str = "rayfish";

/// Path placeholder in the bundled unit/init templates, replaced with the path
/// of the `ray` binary that is actually running.
const EXE_PLACEHOLDER: &str = "/usr/local/bin/ray";

const SYSTEMD_UNIT: &str = "/etc/systemd/system/rayfish.service";
const INITD_SCRIPT: &str = "/etc/init.d/rayfish";

/// Where the .deb and .rpm install the binary.
const PACKAGED_EXE: &str = "/usr/bin/ray";

/// Where the .deb and .rpm install their systemd unit. The package manager
/// owns this file, so `ray` never writes or deletes it. `/lib` covers Debian
/// hosts that have not merged `/usr`.
const PACKAGED_UNITS: [&str; 2] = [
    "/usr/lib/systemd/system/rayfish.service",
    "/lib/systemd/system/rayfish.service",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::Display)]
pub enum InitSystem {
    #[strum(to_string = "systemd")]
    Systemd,
    #[strum(to_string = "OpenRC")]
    OpenRc,
    #[strum(to_string = "SysV init")]
    SysVInit,
}

impl InitSystem {
    /// The init system this host is running under, or `None` if it is one we
    /// have no template for.
    pub fn detect() -> Option<Self> {
        // `/run/systemd/system` exists only when PID 1 is systemd, which is the
        // check systemd itself documents for "booted with systemd".
        if Path::new("/run/systemd/system").is_dir() {
            return Some(Self::Systemd);
        }
        if Path::new("/run/openrc").exists() || Path::new("/sbin/openrc-run").exists() {
            return Some(Self::OpenRc);
        }
        if Path::new("/etc/init.d").is_dir() {
            return Some(Self::SysVInit);
        }
        None
    }

    /// Same as [`detect`](Self::detect), with an error that tells the user how
    /// to run rayfish without a service manager.
    pub fn require() -> Result<Self> {
        Self::detect().context(
            "no supported init system found (systemd, OpenRC or SysV init).\n\
             Run the daemon directly instead: sudo ray daemon",
        )
    }

    /// The init a rayfish service is *already* installed under, if any.
    ///
    /// This matters when a host is switched between inits (or when a unit was
    /// left behind by a previous install): teardown has to act on the file that
    /// is really there, not on the one the current init would have written.
    pub fn installed() -> Option<Self> {
        if Path::new(SYSTEMD_UNIT).exists() || packaged_unit_exists() {
            return Some(Self::Systemd);
        }
        if Path::new(INITD_SCRIPT).exists() {
            // Both OpenRC and SysV live at the same path; the running init
            // decides how to drive it.
            return match Self::detect() {
                Some(Self::Systemd) | None => Some(Self::SysVInit),
                other => other,
            };
        }
        None
    }

    /// Where this init's service definition lives.
    pub fn unit_path(self) -> &'static Path {
        match self {
            Self::Systemd => Path::new(SYSTEMD_UNIT),
            Self::OpenRc | Self::SysVInit => Path::new(INITD_SCRIPT),
        }
    }

    /// The bundled service definition for this init, with [`EXE_PLACEHOLDER`]
    /// still in it.
    fn template(self) -> &'static str {
        match self {
            Self::Systemd => include_str!("../../contrib/rayfish.service"),
            Self::OpenRc => include_str!("../../contrib/rayfish.openrc"),
            Self::SysVInit => include_str!("../../contrib/rayfish.init"),
        }
    }

    /// Write (or refresh) the service definition, pointing it at `exe`.
    /// Idempotent, so it is safe on every `ray up`.
    pub fn install_unit(self, exe: &str) -> Result<()> {
        if self == Self::Systemd && defers_to_package(exe, packaged_unit_exists()) {
            // The package's unit already runs this binary. A copy in /etc
            // would shadow it and outlive the package when it is removed.
            remove_if_present(Path::new(SYSTEMD_UNIT))?;
            run("systemctl", &["daemon-reload"]);
            return Ok(());
        }
        let path = self.unit_path();
        std::fs::write(path, self.template().replace(EXE_PLACEHOLDER, exe))
            .with_context(|| format!("failed to write {}", path.display()))?;

        match self {
            Self::Systemd => run("systemctl", &["daemon-reload"]),
            // Init scripts are executed directly by the init system, so they
            // have to carry the exec bit.
            Self::OpenRc | Self::SysVInit => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
                    .with_context(|| format!("failed to chmod {}", path.display()))?;
            }
        }
        Ok(())
    }

    /// Delete the service definition `ray` wrote, if there is one. A unit
    /// installed by the .deb or .rpm stays: removing the package removes it.
    pub fn remove_unit(self) -> Result<()> {
        remove_if_present(self.unit_path())?;
        if self == Self::Systemd {
            run("systemctl", &["daemon-reload"]);
        }
        Ok(())
    }

    /// Start the service at boot. Best-effort: a failure here costs the boot
    /// start, not the running daemon.
    pub fn enable(self) {
        match self {
            Self::Systemd => run("systemctl", &["enable", SERVICE_NAME]),
            Self::OpenRc => run("rc-update", &["add", SERVICE_NAME, "default"]),
            // Debian-family and RH-family SysV hosts have different registration
            // tools; try both and let the absent one fail quietly.
            Self::SysVInit => {
                run_quiet("update-rc.d", &[SERVICE_NAME, "defaults"]);
                run_quiet("chkconfig", &["--add", SERVICE_NAME]);
            }
        }
    }

    /// Stop the service and remove it from boot.
    pub fn disable(self) {
        match self {
            Self::Systemd => run("systemctl", &["disable", "--now", SERVICE_NAME]),
            Self::OpenRc => {
                run_quiet("rc-service", &[SERVICE_NAME, "stop"]);
                run("rc-update", &["del", SERVICE_NAME, "default"]);
            }
            Self::SysVInit => {
                run_quiet(INITD_SCRIPT, &["stop"]);
                run_quiet("update-rc.d", &["-f", SERVICE_NAME, "remove"]);
                run_quiet("chkconfig", &["--del", SERVICE_NAME]);
            }
        }
    }

    /// Best-effort: the caller confirms the start by waiting for the daemon.
    pub fn start(self) {
        if let Err(error) = self.action("start") {
            eprintln!("warning: {error:#}");
        }
    }

    /// Stop the service. Nothing after this can confirm the stop, so a failure
    /// is returned rather than warned about.
    pub fn stop(self) -> Result<()> {
        self.action("stop")
    }

    /// Best-effort: the caller confirms the restart by waiting for the daemon.
    pub fn restart(self) {
        if let Err(error) = self.action("restart") {
            eprintln!("warning: {error:#}");
        }
    }

    fn action(self, verb: &str) -> Result<()> {
        match self {
            Self::Systemd => run_checked("systemctl", &[verb, SERVICE_NAME]),
            Self::OpenRc => run_checked("rc-service", &[SERVICE_NAME, verb]),
            Self::SysVInit => run_checked(INITD_SCRIPT, &[verb]),
        }
    }

    /// A restart command the *daemon itself* can spawn and walk away from (used
    /// by the auto-updater, which cannot wait for its own replacement).
    ///
    /// Under systemd the restart runs in a transient `systemd-run --scope` unit
    /// so it sits **outside** `rayfish.service`'s cgroup: the service teardown
    /// (`KillMode=control-group`) would otherwise kill this client before it
    /// enqueued the restart job with PID 1. OpenRC and SysV kill by pidfile, so
    /// a plain detached child survives on its own.
    pub fn detached_restart_command(self) -> Command {
        let (program, args): (&str, &[&str]) = match self {
            Self::Systemd => (
                "systemd-run",
                &["--scope", "systemctl", "restart", SERVICE_NAME],
            ),
            Self::OpenRc => ("rc-service", &[SERVICE_NAME, "restart"]),
            Self::SysVInit => (INITD_SCRIPT, &["restart"]),
        };
        let mut command = Command::new(program);
        command.args(args);
        command
    }

    /// Whether this init supervises the daemon (restarting it after the panic
    /// hook aborts). SysV init does not, so a crash there stays down until the
    /// next `ray start`.
    pub fn supervises(self) -> bool {
        !matches!(self, Self::SysVInit)
    }
}

/// Whether the .deb or .rpm installed a systemd unit on this host.
pub fn packaged_unit_exists() -> bool {
    PACKAGED_UNITS.iter().any(|path| Path::new(path).exists())
}

/// Whether `ray up` should leave the service definition to the package: only
/// when the package's unit exists and points at the binary that is running.
/// A `ray` installed elsewhere still gets its own unit in /etc.
fn defers_to_package(exe: &str, packaged_unit: bool) -> bool {
    packaged_unit && exe == PACKAGED_EXE
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("failed to remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Run a command, reporting a non-zero exit but not treating it as fatal.
fn run(program: &str, args: &[&str]) {
    if let Err(e) = run_checked(program, args) {
        eprintln!("warning: {e:#}");
    }
}

/// Run a command, failing on a non-zero exit.
fn run_checked(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("failed to run {program}"))?;
    anyhow::ensure!(
        status.success(),
        "{program} {} exited with {status}",
        args.join(" ")
    );
    Ok(())
}

/// Run a command, ignoring output and exit status (best-effort teardown, or a
/// tool that may not exist on this distro flavour).
fn run_quiet(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_runs_fail_on_a_non_zero_exit() {
        assert!(run_checked("true", &[]).is_ok());
        assert!(run_checked("false", &[]).is_err());
        assert!(run_checked("/nonexistent/rayfish-test-binary", &[]).is_err());
    }

    /// Every template must carry the placeholder the installer rewrites; a
    /// typo there would silently install a unit pointing at a binary that may
    /// not exist.
    #[test]
    fn templates_carry_the_exe_placeholder() {
        for init in [
            InitSystem::Systemd,
            InitSystem::OpenRc,
            InitSystem::SysVInit,
        ] {
            assert!(
                init.template().contains(EXE_PLACEHOLDER),
                "{} template has no {EXE_PLACEHOLDER} placeholder",
                init
            );
        }
    }

    #[test]
    fn only_the_packaged_binary_defers_to_the_packaged_unit() {
        assert!(defers_to_package("/usr/bin/ray", true));
        assert!(!defers_to_package("/usr/bin/ray", false));
        assert!(!defers_to_package("/usr/local/bin/ray", true));
    }

    #[test]
    fn removing_a_missing_unit_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rayfish.service");
        assert!(remove_if_present(&path).is_ok());
        std::fs::write(&path, "").unwrap();
        assert!(remove_if_present(&path).is_ok());
        assert!(!path.exists());
    }

    #[test]
    fn initd_inits_share_one_path() {
        assert_eq!(
            InitSystem::OpenRc.unit_path(),
            InitSystem::SysVInit.unit_path()
        );
        assert_ne!(
            InitSystem::Systemd.unit_path(),
            InitSystem::SysVInit.unit_path()
        );
    }
}
