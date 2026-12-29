//! The service must never run a path inside an AppImage: the mount is gone when
//! the command that created it exits, and the AppImage file itself often sits
//! in a directory the user can write, which root must not execute from.
//!
//! So `sudo ray-linux-x86_64.AppImage up` first copies its static `ray` binary
//! to [`INSTALLED_EXE`], the path `install.sh` uses. From there `ray update`,
//! the unit and tab completion work as in any other install.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Where the binary from an AppImage is installed for the service.
pub const INSTALLED_EXE: &str = "/usr/local/bin/ray";

/// The AppImage file this process was started from, if any.
pub fn running_from() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mount = PathBuf::from(std::env::var_os("APPDIR")?);
    let file = PathBuf::from(std::env::var_os("APPIMAGE")?);
    contains(&mount, &exe).then_some(file)
}

/// Whether `exe` is inside the AppImage mounted at `mount`. The variables alone
/// prove nothing: a terminal that is an AppImage passes its own to every child.
fn contains(mount: &Path, exe: &Path) -> bool {
    // `current_exe` has its symlinks resolved, the mount path does not.
    std::fs::canonicalize(mount)
        .is_ok_and(|mount| mount != Path::new("/") && exe.starts_with(mount))
}

/// Copy the running binary to `target`. The rename also replaces a `ray` that
/// is running, which could not be opened for writing.
pub fn install_running_binary(target: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("failed to determine current executable path")?;
    copy_executable(&exe, target).with_context(|| format!("failed to install {}", target.display()))
}

fn copy_executable(source: &Path, target: &Path) -> Result<()> {
    let dir = target.parent().context("no parent directory")?;
    std::fs::create_dir_all(dir)?;
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    io::copy(&mut std::fs::File::open(source)?, &mut staged)?;
    let file = staged.as_file();
    file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    file.sync_all()?;
    staged.persist(target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_binary_under_the_mount_is_in_the_appimage() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mount = root.join("mount");
        std::fs::create_dir(&mount).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&mount, &link).unwrap();

        assert!(contains(&mount, &mount.join("usr/bin/ray")));
        assert!(contains(&link, &mount.join("usr/bin/ray")));
        assert!(!contains(&mount, Path::new("/usr/local/bin/ray")));
        assert!(!contains(&root.join("missing"), &mount.join("usr/bin/ray")));
    }

    #[test]
    fn copying_replaces_the_target_with_an_executable() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::write(&source, "new").unwrap();
        let target = dir.path().join("bin/ray");

        copy_executable(&source, &target).unwrap();
        std::fs::write(&source, "newer").unwrap();
        copy_executable(&source, &target).unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"newer");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            std::fs::read_dir(dir.path().join("bin")).unwrap().count(),
            1
        );
    }
}
