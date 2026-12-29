//! A generated host key is saved and reused, so clients keep seeing the same
//! key across restarts.
//!
//! Persistent host key for installations without a system SSH host key.

use anyhow::{Context, Result};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};

pub(super) fn load_or_generate_host_key() -> Result<PrivateKey> {
    let path = crate::config::config_dir()?.join("ssh_host_key");
    let pem =
        crate::config::if_exists(std::fs::read_to_string(&path)).context("reading ssh host key")?;
    if let Some(pem) = pem {
        return PrivateKey::from_openssh(&pem).context("parsing ssh host key");
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .context("generating ssh host key")?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .context("encoding ssh host key")?;
    crate::config::write_file(&path, pem.as_bytes(), true)?;
    Ok(key)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Clients would see a changed host key if a new one replaced it.
    #[test]
    fn an_unreadable_host_key_is_an_error_and_is_kept() {
        let _dir = crate::config::TestConfigDir::new();
        let path = crate::config::config_dir().unwrap().join("ssh_host_key");
        std::os::unix::fs::symlink(&path, &path).unwrap();

        assert!(load_or_generate_host_key().is_err());
        assert!(path.is_symlink());
    }
}
