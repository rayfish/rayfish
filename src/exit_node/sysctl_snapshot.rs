//! A sysctl the gateway changed goes back to the value the host had, even after
//! a crash.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
use anyhow::Result;

#[cfg(target_os = "linux")]
use super::linux::*;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use super::pf::*;

/// The forwarding sysctls a gateway turns on: paths under `/proc/sys` on Linux,
/// dotted names for `sysctl(8)` on the BSDs.
#[cfg(target_os = "linux")]
const V4_FORWARD: &str = "net/ipv4/ip_forward";

#[cfg(target_os = "linux")]
pub(super) const V6_FORWARD: &str = "net/ipv6/conf/all/forwarding";

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const V4_FORWARD: &str = "net.inet.ip.forwarding";

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) const V6_FORWARD: &str = "net.inet6.ip6.forwarding";

/// What [`enable`] changed, so [`disable`] can put it back. Written to disk rather
/// than kept in memory because the panic hook (which `abort()`s) has to be able to
/// tear the gateway down, and because a crashed daemon must never leave the host
/// forwarding: the next start, or a hand-run `ray down`, restores from this file.
///
/// Present-but-empty fields mean "we could not read the original, so do not touch
/// it on the way out". `pf_token` is BSD-only (see [`pf_enable`]).
///
/// `v4` is IPv4 forwarding as it was when we turned it on for the lease pool,
/// and empty while we have not. It is stored as `v4_set`: older builds wrote a
/// `v4` they never changed, and restoring that would undo whatever set it since.
///
/// `extra` holds further sysctls to put back after `v4`/`v6`, in order: on Linux the
/// per-interface IPv6 `forwarding` values (writing `all` overwrites every one of
/// them) and any `accept_ra` we raised. Each is its own `sysctl:<path>=<value>` line,
/// which an older build reading the file skips, and a file an older build wrote
/// simply has none.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[derive(Default)]
pub(super) struct Snapshot {
    pub(super) v4: String,
    pub(super) v6: String,
    pub(super) pf_token: Option<String>,
    pub(super) tun_name: Option<String>,
    pub(super) extra: Vec<SavedSysctl>,
    /// The boot the values were read in (Linux). `None` in a file that an older
    /// build wrote.
    pub(super) boot_id: Option<String>,
}

/// One sysctl value to restore on teardown.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SavedSysctl {
    pub(super) path: String,
    pub(super) value: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
impl Snapshot {
    /// Read the snapshot, or a default one if it does not exist / cannot be parsed.
    pub(super) fn load(path: &Path) -> Self {
        let mut snap = Self::default();
        let Ok(body) = fs::read_to_string(path) else {
            return snap;
        };
        for line in body.lines() {
            // Split on the last `=`: values are numbers or a pf token, while an
            // interface name inside a `sysctl:` path may itself contain one.
            if let Some((path, value)) = line
                .strip_prefix("sysctl:")
                .and_then(|rest| rest.rsplit_once('='))
            {
                snap.extra.push(SavedSysctl {
                    path: path.to_string(),
                    value: value.to_string(),
                });
                continue;
            }
            match line.split_once('=') {
                Some(("tun", v)) => snap.tun_name = Some(v.to_owned()),
                Some(("v4_set", v)) => snap.v4 = v.to_string(),
                Some(("v6", v)) => snap.v6 = v.to_string(),
                Some(("pf_token", v)) if !v.is_empty() => snap.pf_token = Some(v.to_string()),
                Some(("boot_id", v)) if !v.is_empty() => snap.boot_id = Some(v.to_string()),
                _ => {}
            }
        }
        snap
    }

    /// The saved snapshot, if it describes the running system. A reboot puts the
    /// host's own values back, so a snapshot from another boot (left by a power
    /// loss) is stale: to restore it would undo what the host set since.
    #[cfg(target_os = "linux")]
    pub(super) fn load_for_boot(path: &Path, boot_id: Option<&str>) -> Option<Self> {
        if !path.exists() {
            return None;
        }
        let snap = Self::load(path);
        match (&snap.boot_id, boot_id) {
            (Some(saved), Some(current)) if saved != current => None,
            _ => Some(snap),
        }
    }

    pub(super) fn save(&self, path: &Path) -> Result<()> {
        let mut body = format!("v4_set={}\nv6={}\n", self.v4, self.v6);
        if let Some(tun) = &self.tun_name {
            body.push_str(&format!("tun={tun}\n"));
        }
        if let Some(token) = &self.pf_token {
            body.push_str(&format!("pf_token={token}\n"));
        }
        if let Some(boot_id) = &self.boot_id {
            body.push_str(&format!("boot_id={boot_id}\n"));
        }
        for saved in &self.extra {
            body.push_str(&format!("sysctl:{}={}\n", saved.path, saved.value));
        }
        crate::config::write_file(path, body.as_bytes(), false)
    }

    /// Turn IPv4 forwarding on for the lease pool, or put back what it was when
    /// we turned it on. `v4` is saved only at that moment and cleared once
    /// restored, so a host that never carried IPv4 keeps whatever Docker or
    /// libvirt set after the snapshot was first taken.
    pub(super) fn set_v4_forwarding(&mut self, path: &Path, on: bool) -> Result<()> {
        if on {
            if self.v4.is_empty() {
                self.v4 = read_sysctl(V4_FORWARD);
                self.save(path)?;
            }
            write_sysctl(V4_FORWARD, "1")
        } else {
            if !self.v4.is_empty() {
                let _ = write_sysctl(V4_FORWARD, &self.v4);
                self.v4.clear();
                self.save(path)?;
            }
            Ok(())
        }
    }

    /// Put the forwarding sysctls back, skipping any we never managed to read.
    /// `extra` goes last, because writing `all/forwarding` resets every
    /// interface's own value and those have to land on top of it. An interface
    /// that has gone away since fails its write, which is ignored.
    pub(super) fn restore_sysctls(&self) {
        for (name, value) in [(V4_FORWARD, &self.v4), (V6_FORWARD, &self.v6)] {
            if !value.is_empty() {
                let _ = write_sysctl(name, value);
            }
        }
        for saved in &self.extra {
            let _ = write_sysctl(&saved.path, &saved.value);
        }
    }
}

/// Where the pre-`enable` state is stashed so [`disable`] (and the panic hook) can
/// put it back.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(super) fn snapshot_path() -> Option<PathBuf> {
    crate::config::config_dir()
        .ok()
        .map(|d| d.join("exit-forward.snapshot"))
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::*;
    #[cfg(target_os = "freebsd")]
    use anyhow::Context as _;
    #[cfg(target_os = "linux")]
    use std::fs;

    /// The snapshot keeps its extra sysctls in order and still reads a file an
    /// older build wrote, which has none and whose `v4` rayfish never set.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_snapshot_round_trips_extra_sysctls_and_reads_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exit-forward.snapshot");
        fs::write(&path, "v4=0\nv6=0\n").unwrap();
        let old = Snapshot::load(&path);
        assert_eq!((old.v4.as_str(), old.v6.as_str()), ("", "0"));
        assert!(old.extra.is_empty());

        let saved = |path: &str, value: &str| SavedSysctl {
            path: path.to_string(),
            value: value.to_string(),
        };
        let snap = Snapshot {
            v4: "0".into(),
            v6: "0".into(),
            pf_token: None,
            tun_name: None,
            boot_id: None,
            extra: vec![
                saved("net/ipv6/conf/eth0/forwarding", "1"),
                saved("net/ipv6/conf/odd=name/accept_ra", "1"),
            ],
        };
        snap.save(&path).unwrap();
        let back = Snapshot::load(&path);
        assert_eq!(back.extra, snap.extra);
        assert_eq!((back.v4.as_str(), back.v6.as_str()), ("0", "0"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_snapshot_from_another_boot_is_not_restored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exit-forward.snapshot");
        assert!(Snapshot::load_for_boot(&path, Some("boot-b")).is_none());
        let snap = Snapshot {
            v6: "0".into(),
            boot_id: Some("boot-a".into()),
            ..Default::default()
        };
        snap.save(&path).unwrap();

        assert!(Snapshot::load_for_boot(&path, Some("boot-b")).is_none());
        assert!(Snapshot::load_for_boot(&path, Some("boot-a")).is_some());
        assert!(Snapshot::load_for_boot(&path, None).is_some());
        fs::write(&path, "v6=0\n").unwrap();
        assert!(Snapshot::load_for_boot(&path, Some("boot-b")).is_some());
    }
}
