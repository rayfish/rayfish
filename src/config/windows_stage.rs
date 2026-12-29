//! On Windows a configuration file is created protected, so it is never
//! readable before its access rules are set.

#[cfg(any(windows, all(windows, not(test))))]
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[cfg(windows)]
use anyhow::Context;
#[cfg(any(windows, all(windows, not(test))))]
use anyhow::Result;

#[cfg(windows)]
pub(super) fn windows_config_stage_path(dir: &Path, filename: &str) -> PathBuf {
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    dir.join(format!(".{filename}.tmp.{nonce}"))
}

#[cfg(windows)]
pub(super) fn create_windows_config_stage(path: &Path) -> Result<std::fs::File> {
    #[cfg(not(test))]
    {
        crate::windows_security::create_protected_new_file(path)
    }
    #[cfg(test)]
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating unique config stage {}", path.display()))
}

#[cfg(all(windows, not(test)))]
pub(super) fn validate_existing_windows_config_child(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => drop(crate::windows_security::open_protected_file_no_follow(
            path,
        )?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_stage_names_are_random_and_create_new() {
        let dir = tempfile::tempdir().unwrap();
        let first = windows_config_stage_path(dir.path(), "settings.toml");
        let second = windows_config_stage_path(dir.path(), "settings.toml");
        assert_ne!(first, second);
        let name = first.file_name().unwrap().to_string_lossy();
        let nonce = name.strip_prefix(".settings.toml.tmp.").unwrap();
        assert_eq!(nonce.len(), 64);
        assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));

        drop(create_windows_config_stage(&first).unwrap());
        assert!(create_windows_config_stage(&first).is_err());
    }
}
