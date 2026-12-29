//! Each network has its own file, written whole under one lock, so a write to
//! one network never touches another.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use anyhow::{Context, Result};

use super::destruction;
use super::durable_file::{sync_dir, sync_file_and_parent, write_file};
use super::paths::*;
use super::schema::*;

pub(super) const NETWORKS_SUBDIR: &str = "networks";

/// Process-wide transaction boundary for network shards. Public per-network
/// reads take a shared guard; save, update, migration, and delete take an
/// exclusive guard so a stale whole-file write cannot overwrite another task's
/// fields or resurrect a deleted network.
static NETWORK_CONFIG_LOCK: RwLock<()> = RwLock::new(());

/// Both lock modes check the update tripwire first: taken inside an update callback
/// they would deadlock.
pub(super) fn read_lock() -> Result<RwLockReadGuard<'static, ()>> {
    ensure_not_in_network_update()?;
    Ok(NETWORK_CONFIG_LOCK
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner()))
}

pub(super) fn write_lock() -> Result<RwLockWriteGuard<'static, ()>> {
    ensure_not_in_network_update()?;
    Ok(NETWORK_CONFIG_LOCK
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()))
}

thread_local! {
    /// Tripwire for the non-reentrant update callback contract. The process
    /// lock deliberately remains the real transaction boundary.
    static IN_NETWORK_CONFIG_UPDATE: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct NetworkUpdateScope;

impl NetworkUpdateScope {
    pub(super) fn enter() -> Result<Self> {
        ensure_not_in_network_update()?;
        IN_NETWORK_CONFIG_UPDATE.with(|active| active.set(true));
        Ok(Self)
    }
}

impl Drop for NetworkUpdateScope {
    fn drop(&mut self) {
        IN_NETWORK_CONFIG_UPDATE.with(|active| active.set(false));
    }
}

fn ensure_not_in_network_update() -> Result<()> {
    IN_NETWORK_CONFIG_UPDATE.with(|active| {
        anyhow::ensure!(
            !active.get(),
            "network config update callbacks must not call network config APIs"
        );
        Ok(())
    })
}

/// Reject a network name that can't be a safe single path component (defence in
/// depth, names are already validated as hostnames elsewhere).
pub(super) fn validate_net_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        anyhow::bail!("invalid network name for config file: {name:?}");
    }
    Ok(())
}

/// Persist a single network to `networks/<name>.toml`. Direct full-record
/// writes share the same transaction boundary as updates and deletes.
pub fn save_network(net: &NetworkConfig) -> Result<()> {
    let dir = config_dir()?;
    let _guard = write_lock()?;
    save_network_unlocked(&dir, net)
}

/// `None` when the file or directory `result` is about does not exist.
pub(crate) fn if_exists<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

/// Where the config directory `dir` keeps one network's config.
pub(super) fn network_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(NETWORKS_SUBDIR).join(format!("{name}.toml"))
}

/// Caller holds [`NETWORK_CONFIG_LOCK`] when this runs in production.
pub(super) fn save_network_unlocked(dir: &Path, net: &NetworkConfig) -> Result<()> {
    validate_net_name(&net.name)?;
    if let Some(key) = net.key() {
        anyhow::ensure!(
            destruction::load_in(dir, key)?.is_none(),
            "network has been destroyed"
        );
    }
    let path = network_path(dir, &net.name);
    let contents = toml::to_string_pretty(net).context("serializing network config")?;
    // Secret-bearing: holds the per-network coordinator secret key.
    write_file(&path, contents.as_bytes(), true)
}

/// Load a single network's config, if present.
pub fn load_network(name: &str) -> Result<Option<NetworkConfig>> {
    let dir = config_dir()?;
    let _guard = read_lock()?;
    load_network_unlocked(&dir, name)
}

/// Caller holds [`NETWORK_CONFIG_LOCK`] when this runs in production.
pub(super) fn load_network_unlocked(dir: &Path, name: &str) -> Result<Option<NetworkConfig>> {
    validate_net_name(name)?;
    let path = network_path(dir, name);
    let Some(s) = if_exists(std::fs::read_to_string(&path))
        .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };
    Ok(Some(
        toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))?,
    ))
}

/// Atomically load, synchronously mutate, and save an existing network's latest
/// config. The callback must not call another network-config API; the lock is
/// deliberately never held across an await. Returns `None` when the network was
/// deleted or never existed.
pub fn update_network(
    name: &str,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<Option<NetworkConfig>> {
    update_network_in(&config_dir()?, name, update)
}

pub(super) fn update_network_in(
    dir: &Path,
    name: &str,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<Option<NetworkConfig>> {
    let _guard = write_lock()?;
    let Some(mut net) = load_network_unlocked(dir, name)? else {
        return Ok(None);
    };
    if apply_network_update(name, &mut net, update)? {
        save_network_unlocked(dir, &net)?;
    } else {
        // A prior atomic write may have installed this exact file and then
        // reported an ambiguous parent-directory sync failure. A no-op retry is
        // still a durability barrier, not merely a serialization optimization.
        let path = network_path(dir, name);
        sync_file_and_parent(&path)?;
    }
    Ok(Some(net))
}

/// Run one network update callback against `net`, which was loaded for `name`.
/// Refuses a stored record or an update that names a different network, and
/// returns whether the callback changed the serialized record.
fn apply_network_update(
    name: &str,
    net: &mut NetworkConfig,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<bool> {
    anyhow::ensure!(
        net.name == name,
        "network config {name:?} contains mismatched name {:?}",
        net.name
    );
    let before = toml::to_string(net).context("serializing network config")?;
    let update_scope = NetworkUpdateScope::enter()?;
    update(net)?;
    drop(update_scope);
    anyhow::ensure!(
        net.name == name,
        "network update cannot rename {name:?} to {:?}",
        net.name
    );
    let after = toml::to_string(net).context("serializing network config")?;
    Ok(after != before)
}

/// Atomically update the latest network config, inserting `initial` only when
/// the network is absent. This is the fresh-join counterpart to
/// [`update_network`]; existing node-local fields remain available to `update`.
pub fn update_network_or_insert(
    name: &str,
    initial: NetworkConfig,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<NetworkConfig> {
    update_network_or_insert_in(&config_dir()?, name, initial, update)
}

fn update_network_or_insert_in(
    dir: &Path,
    name: &str,
    initial: NetworkConfig,
    update: impl FnOnce(&mut NetworkConfig) -> Result<()>,
) -> Result<NetworkConfig> {
    let _guard = write_lock()?;
    let existing = load_network_unlocked(dir, name)?;
    let inserting = existing.is_none();
    let mut net = existing.unwrap_or(initial);
    let changed = apply_network_update(name, &mut net, update)?;
    if inserting || changed {
        save_network_unlocked(dir, &net)?;
    }
    Ok(net)
}

/// Delete a single network's config file. Returns true if it existed.
pub fn delete_network(name: &str) -> Result<bool> {
    let dir = config_dir()?;
    let _guard = write_lock()?;
    delete_network_unlocked(&dir, name)
}

/// Make the deletions made so far in the config tree durable, which removing a
/// file is not until its directory is synced. An unpair confirms its cleanup
/// only once the networks and certificate it deleted stay deleted.
pub fn sync_deletions() -> Result<()> {
    let dir = config_dir()?;
    let networks = dir.join(NETWORKS_SUBDIR);
    if networks.is_dir() {
        sync_dir(&networks)?;
    }
    sync_dir(&dir)
}

/// Caller holds [`NETWORK_CONFIG_LOCK`] when this runs in production.
fn delete_network_unlocked(dir: &Path, name: &str) -> Result<bool> {
    validate_net_name(name)?;
    let path = network_path(dir, name);
    let removed = if_exists(std::fs::remove_file(&path))
        .with_context(|| format!("removing {}", path.display()))?;
    Ok(removed.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::global_settings::{load_in, save_settings_in};
    use crate::config::testing::net;

    /// "No config" lets an update save a fresh one over the stored record.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_network_config_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = network_path(tmp.path(), "homelab");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&path, &path).unwrap();

        assert!(load_network_unlocked(tmp.path(), "homelab").is_err());
    }

    #[test]
    fn per_network_roundtrip_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        save_network_unlocked(dir, &net("homelab")).unwrap();
        save_network_unlocked(dir, &net("genesis")).unwrap();
        save_settings_in(
            dir,
            &AppConfig {
                default_hostname: Some("laptop".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.networks.len(), 2);
        assert_eq!(loaded.default_hostname.as_deref(), Some("laptop"));

        // Single-network load.
        assert!(load_network_unlocked(dir, "homelab").unwrap().is_some());
        assert!(load_network_unlocked(dir, "absent").unwrap().is_none());

        // Deleting one leaves the other untouched.
        assert!(delete_network_unlocked(dir, "homelab").unwrap());
        assert!(!delete_network_unlocked(dir, "homelab").unwrap());
        let after = load_in(dir).unwrap();
        assert_eq!(after.networks.len(), 1);
        assert_eq!(after.networks[0].name, "genesis");
    }

    #[test]
    fn network_aliases_roundtrip_and_default_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // A network with aliases persists them across a save/load cycle.
        let mut n = net("homelab");
        n.aliases.insert("alice".into(), "id-alice".into());
        n.aliases.insert("bob".into(), "id-bob".into());
        save_network_unlocked(dir, &n).unwrap();
        let loaded = load_network_unlocked(dir, "homelab").unwrap().unwrap();
        assert_eq!(
            loaded.aliases.get("alice").map(String::as_str),
            Some("id-alice")
        );
        assert_eq!(
            loaded.aliases.get("bob").map(String::as_str),
            Some("id-bob")
        );

        // A network with no aliases omits the key; loading a toml without it
        // defaults to an empty map (backward compatible with pre-alias configs).
        let plain = net("genesis");
        assert!(plain.aliases.is_empty());
        let toml = ::toml::to_string(&plain).unwrap();
        assert!(
            !toml.contains("aliases"),
            "empty aliases must not be serialized"
        );
        let back: NetworkConfig = ::toml::from_str(&toml).unwrap();
        assert!(back.aliases.is_empty());
    }

    // Regression for the bug that prompted this change: concurrent saves of
    // distinct networks used to clobber one another through a single
    // non-atomic `networks.toml`. With one file per network they cannot.
    #[test]
    fn concurrent_saves_do_not_clobber() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        const N: usize = 24;

        std::thread::scope(|s| {
            for i in 0..N {
                let dir = dir.clone();
                s.spawn(move || {
                    save_network_unlocked(&dir, &net(&format!("net-{i}"))).unwrap();
                });
            }
        });

        let loaded = load_in(&dir).unwrap();
        assert_eq!(
            loaded.networks.len(),
            N,
            "all concurrent saves must survive"
        );
    }

    #[test]
    fn concurrent_same_network_updates_preserve_unrelated_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        save_network_unlocked(&dir, &net("homelab")).unwrap();
        let barrier = std::sync::Barrier::new(3);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                update_network_in(&dir, "homelab", |net| {
                    net.aliases.insert("alice".into(), "id-alice".into());
                    Ok(())
                })
                .unwrap();
            });
            scope.spawn(|| {
                barrier.wait();
                update_network_in(&dir, "homelab", |net| {
                    net.last_group_hash = Some(blake3::hash(b"latest group"));
                    net.auto_accept_files = false;
                    Ok(())
                })
                .unwrap();
            });
            barrier.wait();
        });

        let loaded = load_network_unlocked(&dir, "homelab").unwrap().unwrap();
        assert_eq!(
            loaded.aliases.get("alice").map(String::as_str),
            Some("id-alice")
        );
        assert_eq!(loaded.last_group_hash, Some(blake3::hash(b"latest group")));
        assert!(!loaded.auto_accept_files);
    }

    #[test]
    fn update_or_insert_uses_initial_only_when_network_is_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut initial = net("homelab");
        initial.aliases.insert("local".into(), "first".into());

        update_network_or_insert_in(dir, "homelab", initial, |net| {
            net.last_group_hash = Some(blake3::hash(b"first group"));
            net.auto_accept_firewall = true;
            Ok(())
        })
        .unwrap();

        let mut stale_initial = net("homelab");
        stale_initial.aliases.insert("local".into(), "stale".into());
        update_network_or_insert_in(dir, "homelab", stale_initial, |net| {
            net.my_hostname = Some("latest".into());
            Ok(())
        })
        .unwrap();

        let loaded = load_network_unlocked(dir, "homelab").unwrap().unwrap();
        assert_eq!(
            loaded.aliases.get("local").map(String::as_str),
            Some("first")
        );
        assert_eq!(loaded.last_group_hash, Some(blake3::hash(b"first group")));
        assert!(loaded.auto_accept_firewall);
        assert_eq!(loaded.my_hostname.as_deref(), Some("latest"));
    }

    #[test]
    fn network_update_reentry_is_rejected_before_locking() {
        let _scope = NetworkUpdateScope::enter().unwrap();
        let error = ensure_not_in_network_update().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("network config update callbacks must not call network config APIs")
        );
    }

    /// A no-op update still re-syncs the file, and that must succeed. It runs on
    /// every retry of an already-durable write, so a re-sync that always fails
    /// leaves the caller retrying a write that has nothing left to do: the
    /// coordinator republished its pkarr record every five seconds instead of
    /// every two and a half minutes, for as long as the daemon ran. Windows is
    /// the case this guards, where `FlushFileBuffers` rejects a read-only handle.
    #[test]
    fn a_no_op_network_update_re_syncs_rather_than_failing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        save_network_unlocked(dir, &net("homelab")).unwrap();

        let updated = update_network_in(dir, "homelab", |_| Ok(()))
            .expect("a no-op update re-syncs the file rather than reporting a disk error")
            .expect("the network exists");

        assert_eq!(updated.name, "homelab");
    }

    #[test]
    fn failed_network_update_does_not_persist_partial_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        save_network_unlocked(dir, &net("homelab")).unwrap();

        let result = update_network_in(dir, "homelab", |net| {
            net.aliases.insert("alice".into(), "id-alice".into());
            anyhow::bail!("reject update")
        });

        assert!(result.is_err());
        assert!(
            load_network_unlocked(dir, "homelab")
                .unwrap()
                .unwrap()
                .aliases
                .is_empty()
        );
    }

    #[test]
    fn rejects_unsafe_network_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(save_network_unlocked(dir, &net("../escape")).is_err());
        assert!(load_network_unlocked(dir, "a/b").is_err());
    }
}
