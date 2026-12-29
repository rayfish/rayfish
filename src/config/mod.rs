use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::fs::Permissions;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::fs::{self, File};
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
// Only the test-only `CONFIG_ENV_LOCK` holds one.
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::{EndpointId, SecretKey};
use ray_proto::ipc::{MachineHostname, UnixTimestampSecs};
use serde::{Deserialize, Deserializer, Serialize};

use crate::endpoint_hints::{self, EndpointHint};
use crate::management::EnrollmentReceipt;
use crate::membership::{DeviceCert, GroupMode};

/// Per-network transport preference. Defined in `ray-proto` (shared with GUI
/// frontends); re-exported here so existing `crate::config::TransportMode` paths work.
pub use ray_proto::TransportMode;

pub(crate) mod destruction;
mod durable_file;

pub use durable_file::{restrict_perms, write_file};
use durable_file::{sync_dir, sync_file_and_parent};

pub mod settings;

mod schema;
pub use schema::*;

// ---- Storage layout -------------------------------------------------------
//
// Config is sharded so a write to one network can never clobber another:
//
//   <config_dir>/settings.toml          globals (mdns, operator, default
//                                        hostname), owner-only
//   <config_dir>/networks/<name>.toml   one NetworkConfig each, secret-bearing
//
// All writes go through `write_file` (temp file in the same dir + rename), so
// a concurrent reader never observes a torn file. This replaces the old single
// `networks.toml` whose non-atomic full-file rewrites raced under concurrent
// load-modify-save and silently dropped networks.
//
// Linux stores the tree under /etc/rayfish owned root:rayfish (see
// `config_dir`); secret-bearing files are 0600 root:root, dirs 0750
// root:rayfish.

const LEGACY_FILE: &str = "networks.toml";
const SETTINGS_FILE: &str = "settings.toml";
const NETWORKS_SUBDIR: &str = "networks";

/// Process-wide transaction boundary for network shards. Public per-network
/// reads take a shared guard; save, update, migration, and delete take an
/// exclusive guard so a stale whole-file write cannot overwrite another task's
/// fields or resurrect a deleted network.
static NETWORK_CONFIG_LOCK: RwLock<()> = RwLock::new(());

/// Both lock modes check the update tripwire first: taken inside an update callback
/// they would deadlock.
fn read_lock() -> Result<RwLockReadGuard<'static, ()>> {
    ensure_not_in_network_update()?;
    Ok(NETWORK_CONFIG_LOCK
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner()))
}

fn write_lock() -> Result<RwLockWriteGuard<'static, ()>> {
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

struct NetworkUpdateScope;

impl NetworkUpdateScope {
    fn enter() -> Result<Self> {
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

mod paths;
pub use paths::*;

#[cfg(windows)]
mod operator;
#[cfg(windows)]
pub use operator::*;

/// Reject a network name that can't be a safe single path component (defence in
/// depth, names are already validated as hostnames elsewhere).
fn validate_net_name(name: &str) -> Result<()> {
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

#[cfg(windows)]
fn windows_config_stage_path(dir: &Path, filename: &str) -> PathBuf {
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    dir.join(format!(".{filename}.tmp.{nonce}"))
}

#[cfg(windows)]
fn create_windows_config_stage(path: &Path) -> Result<std::fs::File> {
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
fn validate_existing_windows_config_child(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => drop(crate::windows_security::open_protected_file_no_follow(
            path,
        )?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    }
    Ok(())
}

/// Linux-only: relocate a pre-`/etc` config tree into `/etc/rayfish` on first
/// start after the upgrade that moved the location. Earlier Linux builds stored
/// everything under the daemon's `~/.config/rayfish` (i.e. `/root/.config`); this
/// moves `secret_key`, `networks.toml`, `firewall.toml`, `invites/`, etc. over so
/// the node keeps its identity and networks. No-op on macOS (location unchanged)
/// and once `/etc/rayfish` is populated, and skipped entirely when the config
/// location is set explicitly. Must run before any config/identity read
/// (called at the top of `build_daemon`).
pub fn migrate_location() {
    #[cfg(target_os = "linux")]
    {
        // An explicit config location (env var or embedder) is deliberate, not
        // an upgrade in progress: never pull `/root/.config/rayfish` into it.
        if effective_override().is_some() {
            return;
        }
        let Ok(new) = config_dir() else { return };
        // Already populated → nothing to relocate.
        if new.join("secret_key").exists()
            || new.join(SETTINGS_FILE).exists()
            || new.join(LEGACY_FILE).exists()
            || new.join(NETWORKS_SUBDIR).is_dir()
        {
            return;
        }
        let Some(old) = dirs::config_dir().map(|d| d.join("rayfish")) else {
            return;
        };
        if old == new || !old.is_dir() {
            return;
        }
        let Ok(entries) = std::fs::read_dir(&old) else {
            return;
        };
        let mut moved = 0;
        for e in entries.flatten() {
            let dest = new.join(e.file_name());
            // Same-filesystem rename is atomic; if it fails (e.g. EXDEV across
            // mounts) the entry is left in place and the daemon starts fresh,
            // logged so the operator can move it by hand.
            match std::fs::rename(e.path(), &dest) {
                Ok(()) => moved += 1,
                Err(err) => {
                    tracing::warn!(entry = ?e.path(), error = %err, "could not relocate config entry into /etc/rayfish")
                }
            }
        }
        if moved > 0 {
            // Lock the relocated tree down: secrets keep old, possibly-loose perms
            // (older builds wrote the key without restricting it). Be conservative
            // by using 0600 everything; later targeted writes relax non-secret files.
            if let Ok(entries) = std::fs::read_dir(&new) {
                for e in entries.flatten() {
                    if e.path().is_file() {
                        restrict_perms(&e.path(), true);
                    }
                }
            }
            tracing::info!(from = %old.display(), to = %new.display(), entries = moved, "relocated config tree to /etc/rayfish");
        }
    }
}

/// One-time migration: split a legacy single `networks.toml` into the sharded
/// layout, keeping the original as `networks.toml.bak` (never deleted).
fn migrate_legacy(dir: &Path) -> Result<()> {
    let legacy = dir.join(LEGACY_FILE);
    if !legacy.exists() {
        return Ok(());
    }
    let contents = std::fs::read_to_string(&legacy).context("reading legacy networks.toml")?;
    let old: AppConfig = toml::from_str(&contents).context("parsing legacy networks.toml")?;

    save_settings_in(dir, &old)?;
    for net in &old.networks {
        save_network_unlocked(dir, net)?;
    }

    let bak = dir.join("networks.toml.bak");
    std::fs::rename(&legacy, &bak)
        .with_context(|| format!("renaming legacy config to {}", bak.display()))?;
    tracing::info!(backup = %bak.display(), networks = old.networks.len(), "migrated legacy config to per-network files");
    Ok(())
}

/// Load the full config, assembling it from `settings.toml` + `networks/*.toml`.
/// Returns a default config if nothing is stored yet. Runs the legacy migration
/// on first call after an upgrade.
pub fn load() -> Result<AppConfig> {
    let dir = config_dir()?;
    {
        let _guard = write_lock()?;
        migrate_legacy(&dir)?;
    }
    let _guard = read_lock()?;
    load_in(&dir)
}

/// The two settings the connect channel checks on every inbound dial.
#[derive(Debug, Clone, Default)]
pub struct InboundSettings {
    pub inbound: InboundPolicy,
    pub blocked: Vec<EndpointId>,
}

/// [`InboundSettings`] from `settings.toml` alone. It runs on every inbound
/// connect dial, strangers included, so it skips the network files and the
/// legacy migration [`load`] performs.
pub fn load_inbound() -> Result<InboundSettings> {
    let dir = config_dir()?;
    let _guard = read_lock()?;
    let settings = load_settings_in(&dir)?;
    Ok(InboundSettings {
        inbound: settings.inbound,
        blocked: settings.blocked,
    })
}

/// [`load`] for a process that only reads the daemon's config (the CLI when the
/// daemon is down). Creates nothing and runs no migration; a config tree that
/// isn't there, or isn't readable by this user, reads as an empty config.
pub fn load_for_read() -> Result<AppConfig> {
    let _guard = read_lock()?;
    load_in(&config_dir_for_read()?)
}

/// `settings.toml` holds every global; a missing file is a fresh install.
fn load_settings_in(dir: &Path) -> Result<AppConfig> {
    let path = dir.join(SETTINGS_FILE);
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let contents = std::fs::read_to_string(&path).context("reading settings.toml")?;
    toml::from_str(&contents).context("parsing settings.toml")
}

fn load_in(dir: &Path) -> Result<AppConfig> {
    let mut config = load_settings_in(dir)?;

    let mut networks = Vec::new();
    let ndir = dir.join(NETWORKS_SUBDIR);
    if ndir.is_dir() {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&ndir)
            .with_context(|| format!("reading {}", ndir.display()))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false))
            .collect();
        paths.sort();
        for p in paths {
            let s =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            // Atomic writes make a torn file unreachable, but be defensive: skip
            // an unparseable network rather than failing the whole load.
            match toml::from_str::<NetworkConfig>(&s) {
                Ok(nc) => networks.push(nc),
                Err(e) => {
                    tracing::warn!(path = %p.display(), error = %e, "skipping unreadable network config")
                }
            }
        }
    }

    config.networks = networks;
    Ok(config)
}

/// Atomically load, synchronously mutate, and save the globals. The read and the
/// write happen under one exclusive guard, so two tasks changing different
/// globals cannot lose each other's field the way a `load` + `save_settings`
/// pair does. Returns the saved config.
///
/// Same contract as [`update_network`]: the callback must not call another
/// config API, and the guard is deliberately never held across an await.
pub fn update_settings(update: impl FnOnce(&mut AppConfig) -> Result<()>) -> Result<AppConfig> {
    update_settings_in(&config_dir()?, update)
}

fn update_settings_in(
    dir: &Path,
    update: impl FnOnce(&mut AppConfig) -> Result<()>,
) -> Result<AppConfig> {
    let _guard = write_lock()?;
    let mut config = load_in(dir)?;
    let before = settings_toml(&config)?;
    let update_scope = NetworkUpdateScope::enter()?;
    let applied = update(&mut config);
    drop(update_scope);
    applied?;
    // A callback that decided there was nothing to do must not cost a write:
    // every save fsyncs the file and its directory entry.
    if settings_toml(&config)? != before {
        save_settings_in(dir, &config)?;
    }
    Ok(config)
}

fn save_settings_in(dir: &Path, config: &AppConfig) -> Result<()> {
    let path = dir.join(SETTINGS_FILE);
    let contents = settings_toml(config)?;
    // Owner-only: it names the operator and trusted peers.
    write_file(&path, contents.as_bytes(), true)
}

/// The `settings.toml` projection of `config`, serialized. Also the change
/// detector for [`update_settings`]: identical text means nothing to write.
fn settings_toml(config: &AppConfig) -> Result<String> {
    // Every global, minus the networks, which live in their own files.
    let mut settings = toml::Table::try_from(config).context("serializing settings")?;
    settings.remove("networks");
    toml::to_string_pretty(&settings).context("serializing settings")
}

/// Record a queued join so its background retry survives a daemon restart.
/// Idempotent: a second call with the same key updates the stored name and
/// transport but does not duplicate the entry.
pub fn add_pending_join(entry: PendingJoinEntry) -> Result<()> {
    add_pending_join_in(&config_dir()?, entry)
}

fn add_pending_join_in(dir: &Path, entry: PendingJoinEntry) -> Result<()> {
    update_settings_in(dir, |cfg| {
        if let Some(existing) = cfg
            .pending_joins
            .iter_mut()
            .find(|e| e.network_key == entry.network_key)
        {
            existing.name = entry.name;
            existing.transport = entry.transport;
        } else {
            cfg.pending_joins.push(entry);
        }
        Ok(())
    })?;
    Ok(())
}

/// Drop a pending-join marker once the network is admitted (or abandoned).
pub fn remove_pending_join(network_key: &str) -> Result<()> {
    remove_pending_join_in(&config_dir()?, network_key)
}

fn remove_pending_join_in(dir: &Path, network_key: &str) -> Result<()> {
    update_settings_in(dir, |cfg| {
        cfg.pending_joins.retain(|e| e.network_key != network_key);
        Ok(())
    })?;
    Ok(())
}

/// Record an outgoing `ray connect` request so its retry survives a restart.
/// Idempotent per peer: asking again keeps the original `since` and updates
/// the hostname.
pub fn add_outgoing_connect(peer: EndpointId, hostname: Option<String>) -> Result<()> {
    add_outgoing_connect_in(&config_dir()?, peer, hostname)
}

fn add_outgoing_connect_in(dir: &Path, peer: EndpointId, hostname: Option<String>) -> Result<()> {
    update_settings_in(dir, |cfg| {
        if let Some(existing) = cfg.outgoing_connects.iter_mut().find(|e| e.peer == peer) {
            existing.hostname = hostname;
        } else {
            cfg.outgoing_connects.push(OutgoingConnectEntry {
                peer,
                hostname,
                since: now_unix_secs(),
            });
        }
        Ok(())
    })?;
    Ok(())
}

/// Drop an outgoing `ray connect` request once it is answered or cancelled.
/// Returns whether one was stored.
pub fn remove_outgoing_connect(peer: EndpointId) -> Result<bool> {
    remove_outgoing_connect_in(&config_dir()?, peer)
}

fn remove_outgoing_connect_in(dir: &Path, peer: EndpointId) -> Result<bool> {
    let mut removed = false;
    update_settings_in(dir, |cfg| {
        let before = cfg.outgoing_connects.len();
        cfg.outgoing_connects.retain(|e| e.peer != peer);
        removed = cfg.outgoing_connects.len() != before;
        Ok(())
    })?;
    Ok(removed)
}

/// Current wall-clock time as whole seconds since the Unix epoch.
pub fn now_unix_secs() -> UnixTimestampSecs {
    UnixTimestampSecs::from_secs(crate::membership::now_secs())
}

/// Validate a local network group name: trimmed, non-empty, <= 64 chars, no
/// control characters.
pub fn validate_group_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    anyhow::ensure!(!trimmed.is_empty(), "group name cannot be empty");
    anyhow::ensure!(
        trimmed.chars().count() <= 64,
        "group name must be at most 64 characters"
    );
    anyhow::ensure!(
        !trimmed.chars().any(char::is_control),
        "group name cannot contain control characters"
    );
    Ok(trimmed.to_string())
}

/// Default sort key for networks: creation timestamp ascending (legacy networks
/// without `created_at` sort first as 0), then name ascending.
pub fn network_sort_key(created_at: Option<UnixTimestampSecs>, name: &str) -> (u64, String) {
    (
        created_at.map(UnixTimestampSecs::as_secs).unwrap_or(0),
        name.to_ascii_lowercase(),
    )
}

/// Order network names oldest first (see [`network_sort_key`]), which decides
/// who answers a hostname that several networks hold.
pub fn sort_by_age(names: &mut [String], networks: &[NetworkConfig]) {
    names.sort_by_cached_key(|name| {
        let config = networks.iter().find(|network| &network.name == name);
        network_sort_key(config.and_then(|network| network.created_at), name)
    });
}

/// Return all local network groups in display order: explicit groups from
/// `settings.toml` sorted stably by `created_at` ascending, followed by any
/// group name referenced only on a network config.
pub fn effective_network_groups(cfg: &AppConfig) -> Vec<NetworkGroup> {
    let mut groups = cfg.network_groups.clone();
    groups.sort_by_key(|g| g.created_at);
    let mut nets: Vec<&NetworkConfig> = cfg.networks.iter().collect();
    nets.sort_by_key(|n| network_sort_key(n.created_at, &n.name));
    for net in nets {
        if let Some(group) = net.group.as_deref()
            && !groups.iter().any(|g| g.name.eq_ignore_ascii_case(group))
        {
            groups.push(NetworkGroup {
                name: group.to_string(),
                created_at: UnixTimestampSecs::from_secs(0),
            });
        }
    }
    groups
}

/// Read all local network groups in display order.
pub fn list_network_groups() -> Result<Vec<NetworkGroup>> {
    let cfg = load()?;
    Ok(effective_network_groups(&cfg))
}

/// Create a local network group in `settings.toml`, rejecting case-insensitive
/// duplicates.
pub fn create_network_group(raw_name: &str) -> Result<NetworkGroup> {
    let name = validate_group_name(raw_name)?;
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    if let Some(existing) = cfg
        .network_groups
        .iter()
        .find(|g| g.name.eq_ignore_ascii_case(&name))
    {
        anyhow::bail!("group '{}' already exists", existing.name);
    }
    if let Some(existing) = cfg
        .networks
        .iter()
        .filter_map(|n| n.group.as_deref())
        .find(|g| g.eq_ignore_ascii_case(&name))
    {
        anyhow::bail!("group '{existing}' already exists");
    }
    let group = NetworkGroup {
        name,
        created_at: now_unix_secs(),
    };
    cfg.network_groups.push(group.clone());
    save_settings_in(&dir, &cfg)?;
    Ok(group)
}

/// Rename a local network group and update every network assigned to it.
pub fn rename_network_group(raw_old: &str, raw_new: &str) -> Result<NetworkGroup> {
    let old_name = raw_old.trim();
    anyhow::ensure!(!old_name.is_empty(), "group name cannot be empty");
    let new_name = validate_group_name(raw_new)?;
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let existing_idx = cfg
        .network_groups
        .iter()
        .position(|g| g.name.eq_ignore_ascii_case(old_name));
    let used_by_net = cfg.networks.iter().any(|n| {
        n.group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(old_name))
    });
    if existing_idx.is_none() && !used_by_net {
        anyhow::bail!("group '{old_name}' not found");
    }
    let conflict = cfg
        .network_groups
        .iter()
        .enumerate()
        .find(|(i, g)| Some(*i) != existing_idx && g.name.eq_ignore_ascii_case(&new_name));
    if let Some((_, other)) = conflict {
        anyhow::bail!("group '{}' already exists", other.name);
    }
    if let Some(other) = cfg
        .networks
        .iter()
        .filter_map(|n| n.group.as_deref())
        .find(|g| !g.eq_ignore_ascii_case(old_name) && g.eq_ignore_ascii_case(&new_name))
    {
        anyhow::bail!("group '{other}' already exists");
    }

    let renamed = if let Some(idx) = existing_idx {
        cfg.network_groups[idx].name = new_name.clone();
        cfg.network_groups[idx].clone()
    } else {
        let group = NetworkGroup {
            name: new_name.clone(),
            created_at: now_unix_secs(),
        };
        cfg.network_groups.push(group.clone());
        group
    };
    save_settings_in(&dir, &cfg)?;

    for net in &mut cfg.networks {
        if net
            .group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(old_name))
        {
            net.group = Some(new_name.clone());
            save_network_unlocked(&dir, net)?;
        }
    }
    Ok(renamed)
}

/// Delete a local network group and unassign any networks in it (keeping the
/// networks themselves intact). Returns the number of unassigned networks.
pub fn delete_network_group(raw_name: &str) -> Result<usize> {
    let name = raw_name.trim();
    anyhow::ensure!(!name.is_empty(), "group name cannot be empty");
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let before = cfg.network_groups.len();
    cfg.network_groups
        .retain(|g| !g.name.eq_ignore_ascii_case(name));
    let removed_entry = cfg.network_groups.len() != before;
    let mut unassigned = 0usize;
    for net in &mut cfg.networks {
        if net
            .group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(name))
        {
            net.group = None;
            save_network_unlocked(&dir, net)?;
            unassigned += 1;
        }
    }
    if !removed_entry && unassigned == 0 {
        anyhow::bail!("group '{name}' not found");
    }
    if removed_entry {
        save_settings_in(&dir, &cfg)?;
    }
    Ok(unassigned)
}

/// Assign a saved network to a local group (auto-creating the group if needed),
/// or clear its group when `raw_group` is `None` or empty.
pub fn assign_network_group(network: &str, raw_group: Option<&str>) -> Result<Option<String>> {
    let dir = config_dir()?;
    let _guard = write_lock()?;
    let mut cfg = load_in(&dir)?;
    let Some(net_idx) = cfg.networks.iter().position(|n| n.name == network) else {
        anyhow::bail!("network '{network}' not found");
    };
    let canonical = match raw_group.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let valid = validate_group_name(raw)?;
            let canonical = if let Some(existing) = cfg
                .network_groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(&valid))
            {
                existing.name.clone()
            } else {
                cfg.network_groups.push(NetworkGroup {
                    name: valid.clone(),
                    created_at: now_unix_secs(),
                });
                save_settings_in(&dir, &cfg)?;
                valid
            };
            Some(canonical)
        }
        None => None,
    };
    let net = &mut cfg.networks[net_idx];
    if net.group != canonical {
        net.group = canonical.clone();
        save_network_unlocked(&dir, net)?;
    }
    Ok(canonical)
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
fn network_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(NETWORKS_SUBDIR).join(format!("{name}.toml"))
}

/// Caller holds [`NETWORK_CONFIG_LOCK`] when this runs in production.
fn save_network_unlocked(dir: &Path, net: &NetworkConfig) -> Result<()> {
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
fn load_network_unlocked(dir: &Path, name: &str) -> Result<Option<NetworkConfig>> {
    validate_net_name(name)?;
    let path = network_path(dir, name);
    if !path.exists() {
        return Ok(None);
    }
    let s =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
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

fn update_network_in(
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

/// A `ray rename` in progress, saved before the network's file moves. See
/// [`rename_network`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameIntent {
    pub from: String,
    pub to: String,
}

const RENAME_INTENT_FILE: &str = "rename-intent.toml";

/// Save a network's config under a new local name: `networks/<from>.toml`
/// becomes `networks/<to>.toml`, the name inside it follows, and so does the
/// network's invite ledger (`invites/<from>.toml`), without which its
/// single-use invites could no longer be redeemed, listed or revoked. Returns
/// the renamed config, or `None` when no network is saved as `from`, and
/// refuses a `to` that is taken.
///
/// The move and the rewrite after it are two steps, and between them the file
/// lists the network under a name it cannot be loaded by, so neither name
/// restores it. A [`RenameIntent`] is saved first, and from then on the rename
/// is committed: a start that finds the intent completes it with
/// [`finish_rename`] before restoring any network. The intent also covers what
/// the caller renames after this returns (the firewall rules that name the
/// network), so the caller clears it with [`clear_rename_intent`] once those
/// are saved too. While it stands, another rename is refused.
///
/// The file is moved, not copied and then deleted: a crash between a copy and
/// the delete would leave the network saved twice, under two names that would
/// both restore it.
pub fn rename_network(from: &str, to: &str) -> Result<Option<NetworkConfig>> {
    rename_network_in(&config_dir()?, from, to)
}

fn rename_network_in(dir: &Path, from: &str, to: &str) -> Result<Option<NetworkConfig>> {
    validate_net_name(to)?;
    let _guard = write_lock()?;
    if let Some(pending) = load_rename_intent(dir)? {
        anyhow::bail!(
            "renaming network {:?} to {:?} has not finished; restart the daemon to finish it",
            pending.from,
            pending.to
        );
    }
    let Some(net) = load_network_unlocked(dir, from)? else {
        return Ok(None);
    };
    anyhow::ensure!(
        net.name == from,
        "network config {from:?} contains mismatched name {:?}",
        net.name
    );
    let target = network_path(dir, to);
    anyhow::ensure!(!target.exists(), "a network is already saved as {to:?}");
    let intent = RenameIntent {
        from: from.to_string(),
        to: to.to_string(),
    };
    let contents = toml::to_string(&intent).context("serializing rename intent")?;
    write_file(&dir.join(RENAME_INTENT_FILE), contents.as_bytes(), false)?;
    finish_rename_unlocked(dir, &intent)
}

/// The rename that has not finished, if one is saved.
pub fn rename_intent() -> Result<Option<RenameIntent>> {
    let dir = config_dir()?;
    let _guard = read_lock()?;
    load_rename_intent(&dir)
}

fn load_rename_intent(dir: &Path) -> Result<Option<RenameIntent>> {
    let path = dir.join(RENAME_INTENT_FILE);
    let Some(s) = if_exists(std::fs::read_to_string(&path))
        .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };
    Ok(Some(
        toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))?,
    ))
}

/// Complete the config half of a saved rename: move the network's file if it
/// has not moved yet, then its invite ledger, then rewrite the name inside it if
/// that is still the old one. Safe to repeat. Returns the renamed config, or `None` when there is
/// nothing to rename: the network is gone, or another file was saved under the
/// new name by hand, which the daemon itself never does while the intent stands.
pub fn finish_rename(intent: &RenameIntent) -> Result<Option<NetworkConfig>> {
    finish_rename_in(&config_dir()?, intent)
}

fn finish_rename_in(dir: &Path, intent: &RenameIntent) -> Result<Option<NetworkConfig>> {
    let _guard = write_lock()?;
    finish_rename_unlocked(dir, intent)
}

/// Caller holds [`NETWORK_CONFIG_LOCK`] when this runs in production.
fn finish_rename_unlocked(dir: &Path, intent: &RenameIntent) -> Result<Option<NetworkConfig>> {
    let RenameIntent { from, to } = intent;
    validate_net_name(from)?;
    validate_net_name(to)?;
    let ndir = dir.join(NETWORKS_SUBDIR);
    let source = network_path(dir, from);
    let target = network_path(dir, to);
    if source.exists() {
        if target.exists() {
            return Ok(None);
        }
        std::fs::rename(&source, &target)
            .with_context(|| format!("renaming network config {from:?} to {to:?}"))?;
        sync_dir(&ndir)?;
    }
    let Some(mut net) = load_network_unlocked(dir, to)? else {
        return Ok(None);
    };
    // Moved over any ledger left under the new name by a network saved there
    // before, whose invites no longer name a network here.
    let ledger = crate::invite::ledger_path_in(dir, from);
    if ledger.exists() {
        let moved = crate::invite::ledger_path_in(dir, to);
        std::fs::rename(&ledger, &moved)
            .with_context(|| format!("moving network {from:?}'s invites to {to:?}"))?;
        sync_dir(moved.parent().context("invite ledger has no directory")?)?;
    }
    if net.name != *to {
        anyhow::ensure!(
            net.name == *from,
            "network config {to:?} contains mismatched name {:?}",
            net.name
        );
        net.name = to.clone();
        save_network_unlocked(dir, &net)?;
    }
    Ok(Some(net))
}

/// Forget a rename once everything that names the network follows it.
pub fn clear_rename_intent() -> Result<()> {
    clear_rename_intent_in(&config_dir()?)
}

fn clear_rename_intent_in(dir: &Path) -> Result<()> {
    let _guard = write_lock()?;
    let path = dir.join(RENAME_INTENT_FILE);
    let removed = if_exists(std::fs::remove_file(&path))
        .with_context(|| format!("removing {}", path.display()))?;
    if removed.is_some() {
        sync_dir(dir)?;
    }
    Ok(())
}

/// Process-wide lock serializing tests that mutate `RAYFISH_CONFIG_DIR` (or any
/// other env var read by [`config_dir`]), since lib tests share one process and
/// run on parallel threads. Shared across test modules (`identity`, `daemon`)
/// so none of them observe a `RAYFISH_CONFIG_DIR` value set by a concurrent test.
#[cfg(test)]
pub(crate) static CONFIG_ENV_LOCK: Mutex<()> = Mutex::new(());

/// Holds [`CONFIG_ENV_LOCK`] and points `RAYFISH_CONFIG_DIR` at a fresh temp
/// dir, restoring the previous value on drop, even if the test panics.
///
/// `Drop::drop` runs before the fields are dropped, so the environment is
/// restored before the lock is released.
#[cfg(test)]
pub(crate) struct TestConfigDir {
    previous: Option<std::ffi::OsString>,
    pub(crate) dir: tempfile::TempDir,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl TestConfigDir {
    pub(crate) fn new() -> Self {
        let lock = CONFIG_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("RAYFISH_CONFIG_DIR");
        // SAFETY: the process-wide lock is held until after the drop restores it.
        unsafe { std::env::set_var("RAYFISH_CONFIG_DIR", dir.path()) };
        Self {
            previous,
            dir,
            _lock: lock,
        }
    }

    /// Switch to another fresh directory while keeping the lock, as a node
    /// restarting with different on-disk state.
    pub(crate) fn switch_to_fresh_dir(&mut self) {
        self.dir = tempfile::tempdir().unwrap();
        // SAFETY: the process-wide lock is still held.
        unsafe { std::env::set_var("RAYFISH_CONFIG_DIR", self.dir.path()) };
    }
}

#[cfg(test)]
impl Drop for TestConfigDir {
    fn drop(&mut self) {
        // SAFETY: the process-wide lock is still held.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("RAYFISH_CONFIG_DIR", value),
                None => std::env::remove_var("RAYFISH_CONFIG_DIR"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::test_id;

    #[cfg(unix)]
    #[test]
    fn blob_store_moves_to_the_state_directory_once() {
        let root = tempfile::tempdir().expect("tempdir is creatable in tests");
        let old = root.path().join("etc-blobs");
        let new = root.path().join("var-blobs");
        std::fs::create_dir(&old).expect("create old store");
        std::fs::write(old.join("blobs.db"), b"db").expect("seed old store");

        assert_eq!(migrate_blobs(&old, &new), new);
        assert!(!old.exists());
        assert_eq!(std::fs::read(new.join("blobs.db")).expect("moved"), b"db");
        // Second start: nothing left to move.
        assert_eq!(migrate_blobs(&old, &new), new);
    }

    #[cfg(unix)]
    #[test]
    fn blob_store_migration_never_overwrites_the_new_location() {
        let root = tempfile::tempdir().expect("tempdir is creatable in tests");
        let old = root.path().join("etc-blobs");
        let new = root.path().join("var-blobs");
        std::fs::create_dir(&old).expect("create old store");
        std::fs::create_dir(&new).expect("create new store");
        assert_eq!(migrate_blobs(&old, &new), new);
        assert!(old.exists());
    }

    #[cfg(unix)]
    #[test]
    fn blob_store_copy_matches_and_replaces_nothing_on_failure() {
        let root = tempfile::tempdir().expect("tempdir is creatable in tests");
        let old = root.path().join("etc-blobs");
        std::fs::create_dir_all(old.join("data").join("ab")).expect("create old store");
        std::fs::write(old.join("blobs.db"), b"db").expect("seed old store");
        std::fs::write(old.join("data").join("ab").join("blob"), vec![7u8; 70_000])
            .expect("seed old store");
        let new = root.path().join("var-blobs");

        copy_blob_store(&old, &new).expect("copy succeeds");
        assert_eq!(std::fs::read(new.join("blobs.db")).expect("copied"), b"db");
        assert_eq!(
            std::fs::metadata(new.join("data").join("ab").join("blob"))
                .expect("copied")
                .len(),
            70_000
        );
        assert!(
            old.join("blobs.db").exists(),
            "the original is left for the caller"
        );
        assert!(!root.path().join(".blobs.migrating").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&new)
                .expect("copied")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }

        // Copying onto an existing store fails at the rename and leaves it be.
        std::fs::write(new.join("blobs.db"), b"newer").expect("touch new store");
        std::fs::write(new.join("extra"), b"x").expect("touch new store");
        assert!(copy_blob_store(&old, &new).is_err());
        assert_eq!(std::fs::read(new.join("blobs.db")).expect("kept"), b"newer");
        assert!(!root.path().join(".blobs.migrating").exists());
    }

    #[cfg(unix)]
    #[test]
    fn blob_store_stays_put_when_it_cannot_move() {
        let root = tempfile::tempdir().expect("tempdir is creatable in tests");
        let old = root.path().join("etc-blobs");
        std::fs::create_dir(&old).expect("create old store");
        let new = root.path().join("missing-parent").join("blobs");
        assert_eq!(migrate_blobs(&old, &new), old);
        assert!(old.exists());
    }
    use std::net::Ipv6Addr;

    use iroh::{EndpointAddr, TransportAddr};

    /// `ray-mobile` used to publish its config directory by writing
    /// `RAYFISH_CONFIG_DIR`, which mutates the process environment and so is
    /// undefined behaviour once other threads run. The embedder override
    /// replaces that write, so it has to win over the variable the way the
    /// overwrite did. `ray-mobile`'s own tests cover the wiring end to end;
    /// this is the precedence on its own, with nothing global touched.
    #[test]
    fn the_embedder_override_beats_the_env_var() {
        let from_env = OsString::from("/srv/rayfish-from-env");
        let from_code = PathBuf::from("/srv/rayfish-from-code");

        assert_eq!(
            resolve_override(None, Some(from_env.clone())),
            Some(PathBuf::from("/srv/rayfish-from-env"))
        );
        assert_eq!(
            resolve_override(Some(from_code.clone()), Some(from_env)),
            Some(from_code.clone())
        );
        // Still in effect with no variable at all: the platform default is what
        // the override exists to displace on Android.
        assert_eq!(
            resolve_override(Some(from_code.clone()), None),
            Some(from_code)
        );
        assert_eq!(resolve_override(None, None), None);
    }

    /// An embedder handing over an empty path is the same accident the env var
    /// already guards against, and must not resolve config to the process's
    /// current directory. It falls through to the variable, then the default.
    #[test]
    fn an_empty_embedder_override_is_no_override() {
        assert_eq!(resolve_override(Some(PathBuf::new()), None), None);
        assert_eq!(
            resolve_override(Some(PathBuf::new()), Some(OsString::from("/srv/rayfish"))),
            Some(PathBuf::from("/srv/rayfish"))
        );
    }

    /// A bare `ray config get` used to print a hand-kept list of five keys, so a
    /// new setting was reachable but invisible. It now lists the whole enum.
    #[test]
    fn the_bare_listing_covers_every_global_key() {
        let rows = config_get(&AppConfig::default(), None);
        let names: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
        for k in settings::GlobalKey::ALL {
            assert!(names.contains(&k.name()), "{} not listed", k.name());
        }
        assert_eq!(rows.len(), settings::GlobalKey::ALL.len());
    }

    #[test]
    fn config_dir_override_ignores_unset_and_empty() {
        assert_eq!(config_dir_override(None), None);
        // An exported-but-empty var must not resolve the tree to `""` (which
        // `create_dir_all` would reject) or to the process's cwd.
        assert_eq!(config_dir_override(Some(OsString::new())), None);
        assert_eq!(
            config_dir_override(Some(OsString::from("/srv/rayfish"))),
            Some(PathBuf::from("/srv/rayfish"))
        );
    }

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

    #[test]
    fn test_serialize_roundtrip() {
        let config = AppConfig {
            networks: vec![
                NetworkConfig {
                    name: "gaming".to_string(),
                    group_mode: GroupMode::Open,
                    members: vec![
                        MemberEntry {
                            identity: test_id(2),
                            is_coordinator: true,
                            hostname: None,
                        },
                        MemberEntry {
                            identity: test_id(3),
                            is_coordinator: false,
                            hostname: None,
                        },
                    ],
                    last_group_hash_published: true,
                    ..Default::default()
                },
                NetworkConfig {
                    name: "work".to_string(),
                    last_group_hash_published: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks.len(), 2);
        assert_eq!(parsed.networks[0].name, "gaming");
        assert_eq!(parsed.networks[0].members.len(), 2);
        assert_eq!(parsed.networks[1].name, "work");
    }

    #[test]
    fn test_deserialize_empty() {
        let config: AppConfig = toml::from_str("").unwrap();
        assert!(config.networks.is_empty());
    }

    #[test]
    fn test_serialize_with_approved() {
        let id1 = test_id(1);
        let id2 = test_id(2);
        let config = AppConfig {
            networks: vec![NetworkConfig {
                name: "gaming".to_string(),
                members: vec![MemberEntry {
                    identity: id1,
                    is_coordinator: true,
                    hostname: None,
                }],
                approved: vec![ApprovedConfigEntry {
                    identity: id2,
                    hostname: None,
                }],
                last_group_hash_published: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks[0].approved.len(), 1);
        assert_eq!(parsed.networks[0].approved[0].identity, id2);
    }

    #[test]
    fn test_serialize_with_network_key() {
        let secret = SecretKey::generate();
        let public = secret.public();
        let config = AppConfig {
            networks: vec![NetworkConfig {
                name: "gaming".to_string(),
                network_secret_key: Some(secret.clone()),
                network_public_key: Some(public),
                last_group_hash_published: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: AppConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.networks[0].network_public_key, Some(public));
        assert!(parsed.networks[0].network_secret_key.is_some());
    }

    #[test]
    fn test_direct_flag_default_false() {
        let toml_str = r#"
[[networks]]
name = "team-alice"
"#;
        let config: AppConfig = toml::from_str(toml_str).unwrap();
        assert!(!config.networks[0].direct);
    }

    #[test]
    fn test_deserialize_minimal() {
        let toml_str = r#"
[[networks]]
name = "test"
"#;
        let config: AppConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.networks.len(), 1);
        assert_eq!(config.networks[0].name, "test");
        assert_eq!(config.networks[0].group_mode, GroupMode::Restricted);
        assert!(config.networks[0].members.is_empty());
        assert!(config.networks[0].approved.is_empty());
        assert!(config.networks[0].network_secret_key.is_none());
        assert!(config.networks[0].network_public_key.is_none());
    }

    #[test]
    fn ephemeral_ttl_roundtrips_and_defaults_none() {
        let mut n = net("eph");
        n.ephemeral_ttl_secs = Some(3600);
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.ephemeral_ttl_secs, Some(3600));
        // A config written before the field existed omits the key -> None.
        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.ephemeral_ttl_secs, None);
    }

    #[test]
    fn last_group_hash_roundtrips_and_defaults_none() {
        let hash = blake3::hash(b"complete signed roster");
        let mut n = net("cached");
        n.last_group_hash = Some(hash);
        n.last_group_hash_published = false;
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.last_group_hash, Some(hash));
        assert!(!back.last_group_hash_published);

        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.last_group_hash, None);
        assert!(minimal.last_group_hash_published);
    }

    #[test]
    fn last_record_timestamp_roundtrips_and_defaults_none() {
        let mut n = net("floored");
        n.last_record_timestamp = Some(1_700_000_000_000_000);
        let text = toml::to_string(&n).unwrap();
        let back: NetworkConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.last_record_timestamp, Some(1_700_000_000_000_000));

        let minimal: NetworkConfig = toml::from_str("name = \"x\"").unwrap();
        assert_eq!(minimal.last_record_timestamp, None);
        assert!(
            !toml::to_string(&minimal)
                .unwrap()
                .contains("last_record_timestamp")
        );
    }

    fn net(name: &str) -> NetworkConfig {
        NetworkConfig {
            name: name.to_string(),
            network_secret_key: Some(SecretKey::generate()),
            last_group_hash_published: true,
            ..Default::default()
        }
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

    /// A rename moves the whole config, keys and node-local settings included,
    /// and the network's invite ledger, over one an earlier network left under
    /// the new name, and leaves nothing saved under the old name.
    #[test]
    fn rename_moves_a_network_to_its_new_name() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut home = net("homelab");
        home.aliases.insert("alice".into(), "id-alice".into());
        save_network_unlocked(dir, &home).unwrap();
        let ledger = crate::invite::ledger_path_in(dir, "homelab");
        std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
        std::fs::write(&ledger, "# homelab's invites\n").unwrap();
        let left = crate::invite::ledger_path_in(dir, "lab");
        std::fs::write(&left, "# invites of a network once saved as lab\n").unwrap();

        let renamed = rename_network_in(dir, "homelab", "lab").unwrap().unwrap();
        assert!(load_network_unlocked(dir, "homelab").unwrap().is_none());
        assert!(!ledger.exists());
        assert_eq!(
            std::fs::read_to_string(&left).unwrap(),
            "# homelab's invites\n"
        );
        let lab = load_network_unlocked(dir, "lab").unwrap().unwrap();
        let expected = NetworkConfig {
            name: "lab".into(),
            ..home
        };
        for config in [&renamed, &lab] {
            assert_eq!(
                ::toml::to_string(config).unwrap(),
                ::toml::to_string(&expected).unwrap()
            );
        }
        // The name inside the file moved too, so updates under the new name work.
        assert!(update_network_in(dir, "lab", |_| Ok(())).unwrap().is_some());
        assert_eq!(load_in(dir).unwrap().networks.len(), 1);
        // The intent outlives the move, for the caller's firewall rules.
        assert_eq!(
            load_rename_intent(dir).unwrap(),
            Some(RenameIntent {
                from: "homelab".into(),
                to: "lab".into(),
            })
        );
        clear_rename_intent_in(dir).unwrap();
        assert!(load_rename_intent(dir).unwrap().is_none());
        assert!(
            rename_network_in(dir, "homelab", "office")
                .unwrap()
                .is_none()
        );
    }

    /// A crash part-way through a rename leaves one of three states, and the
    /// saved intent finishes each. Between the move and the rewrite, the network
    /// is listed under a name that cannot load it, so nothing could restore it,
    /// and its invite ledger is still under the old name.
    #[test]
    fn an_interrupted_rename_is_finished_from_its_intent() {
        let intent = RenameIntent {
            from: "homelab".into(),
            to: "lab".into(),
        };
        for crash in ["before the move", "before the rewrite", "after the rewrite"] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            let home = net("homelab");
            save_network_unlocked(dir, &home).unwrap();
            let ledger = crate::invite::ledger_path_in(dir, "homelab");
            std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
            std::fs::write(&ledger, "# homelab's invites\n").unwrap();
            write_file(
                &dir.join(RENAME_INTENT_FILE),
                ::toml::to_string(&intent).unwrap().as_bytes(),
                false,
            )
            .unwrap();
            match crash {
                "before the rewrite" => {
                    let ndir = dir.join(NETWORKS_SUBDIR);
                    std::fs::rename(ndir.join("homelab.toml"), ndir.join("lab.toml")).unwrap();
                    let listed = load_in(dir).unwrap().networks;
                    assert_eq!(listed[0].name, "homelab");
                    assert!(load_network_unlocked(dir, "homelab").unwrap().is_none());
                }
                "after the rewrite" => {
                    finish_rename_unlocked(dir, &intent).unwrap();
                }
                _ => {}
            }

            let lab = finish_rename_in(dir, &intent).unwrap().unwrap();
            assert_eq!(lab.name, "lab", "{crash}");
            assert!(!ledger.exists(), "{crash}");
            assert_eq!(
                std::fs::read_to_string(crate::invite::ledger_path_in(dir, "lab")).unwrap(),
                "# homelab's invites\n",
                "{crash}"
            );
            let listed = load_in(dir).unwrap().networks;
            assert_eq!(listed.len(), 1, "{crash}");
            assert_eq!(listed[0].name, "lab", "{crash}");
            let expected = NetworkConfig {
                name: "lab".into(),
                ..home
            };
            assert_eq!(
                ::toml::to_string(&load_network_unlocked(dir, "lab").unwrap().unwrap()).unwrap(),
                ::toml::to_string(&expected).unwrap(),
                "{crash}"
            );
            // Finishing again changes nothing.
            assert_eq!(
                finish_rename_in(dir, &intent).unwrap().map(|net| net.name),
                Some("lab".into()),
                "{crash}"
            );
        }
    }

    /// Nothing is renamed over a network saved under the new name meanwhile, which
    /// the daemon never does while the intent stands but a hand edit can, and a
    /// network that is gone has nothing left to finish.
    #[test]
    fn an_interrupted_rename_never_replaces_another_network() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let intent = RenameIntent {
            from: "homelab".into(),
            to: "lab".into(),
        };
        let (homelab, lab) = (net("homelab"), net("lab"));
        save_network_unlocked(dir, &homelab).unwrap();
        save_network_unlocked(dir, &lab).unwrap();
        assert!(finish_rename_in(dir, &intent).unwrap().is_none());
        for kept in [&homelab, &lab] {
            let saved = load_network_unlocked(dir, &kept.name).unwrap().unwrap();
            assert_eq!(
                ::toml::to_string(&saved).unwrap(),
                ::toml::to_string(kept).unwrap()
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        assert!(finish_rename_in(tmp.path(), &intent).unwrap().is_none());
    }

    /// A rename that has not finished blocks the next one: its intent is the only
    /// record of what is left to do.
    #[test]
    fn a_rename_waits_for_an_unfinished_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        save_network_unlocked(dir, &net("homelab")).unwrap();
        save_network_unlocked(dir, &net("office")).unwrap();
        rename_network_in(dir, "homelab", "lab").unwrap().unwrap();

        let refused = rename_network_in(dir, "office", "work").unwrap_err();
        assert!(
            refused.to_string().contains("has not finished"),
            "{refused:#}"
        );
        assert!(load_network_unlocked(dir, "office").unwrap().is_some());
        assert!(load_network_unlocked(dir, "work").unwrap().is_none());
    }

    /// A rename never replaces the config of a network already saved under the
    /// new name, whose secret key would go with it.
    #[test]
    fn rename_refuses_a_name_another_network_is_saved_under() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let (homelab, genesis) = (net("homelab"), net("genesis"));
        save_network_unlocked(dir, &homelab).unwrap();
        save_network_unlocked(dir, &genesis).unwrap();

        assert!(rename_network_in(dir, "homelab", "genesis").is_err());
        for kept in [&homelab, &genesis] {
            let saved = load_network_unlocked(dir, &kept.name).unwrap().unwrap();
            assert_eq!(
                ::toml::to_string(&saved).unwrap(),
                ::toml::to_string(kept).unwrap()
            );
        }
        // Refused before anything was committed.
        assert!(load_rename_intent(dir).unwrap().is_none());
    }

    #[test]
    fn settings_download_fields_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let cfg = AppConfig {
            file_auto_accept_peers: vec![SecretKey::from([41; 32]).public()],
            download_dir: Some("/srv/incoming".to_string()),
            download_user: Some(1000),
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.download_dir.as_deref(), Some("/srv/incoming"));
        assert_eq!(loaded.download_user, Some(1000));
        assert_eq!(loaded.file_auto_accept_peers, cfg.file_auto_accept_peers);
    }

    #[test]
    fn settings_inbound_and_blocked_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            inbound: InboundPolicy::Known,
            blocked: vec![SecretKey::from([45; 32]).public()],
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.inbound, InboundPolicy::Known);
        assert_eq!(loaded.blocked, cfg.blocked);
    }

    #[test]
    fn ssh_port_defaults_to_22_and_persists() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().ssh_port, 22);
        let cfg = AppConfig {
            ssh_port: 2222,
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().ssh_port, 2222);
    }

    #[test]
    fn v4_bridge_defaults_on_and_preserves_explicit_off() {
        let tmp = tempfile::tempdir().expect("create config directory");
        assert!(load_in(tmp.path()).expect("load fresh settings").v4_bridge);
        std::fs::write(tmp.path().join(SETTINGS_FILE), "mdns_enabled = false\n")
            .expect("write settings without the bridge key");
        assert!(load_in(tmp.path()).expect("load older settings").v4_bridge);

        let cfg = AppConfig {
            v4_bridge: false,
            ..Default::default()
        };
        save_settings_in(tmp.path(), &cfg).expect("save the disabled bridge");
        assert!(!load_in(tmp.path()).expect("reload settings").v4_bridge);
    }

    #[test]
    fn management_state_roundtrips_with_typed_values() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let controller_key = SecretKey::generate();
        let controller = controller_key.public();
        let machine = test_id(32);
        let enrolled_at = UnixTimestampSecs::from_secs(100);
        let last_seen = UnixTimestampSecs::from_secs(200);
        let cfg = AppConfig {
            controllers: vec![ControllerGrant {
                identity: controller,
                enrolled_at,
                receipt: Some(EnrollmentReceipt::issue(
                    &controller_key,
                    machine,
                    enrolled_at,
                )),
            }],
            managed_machines: vec![ManagedMachine {
                identity: machine,
                hostname: "build-box".parse().unwrap(),
                enrolled_at,
                last_seen: Some(last_seen),
            }],
            forgotten_machines: vec![test_id(33)],
            enrollment_credentials: vec![EnrollmentCredential {
                id: ray_proto::ipc::EnrollmentCredentialId::new("abc123".to_string()),
                secret_hash: blake3::hash(b"fabricated enrollment secret"),
                expires_at: UnixTimestampSecs::from_secs(300),
                reusable: true,
                enrolled_machines: vec![machine],
                revoked: false,
            }],
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.controllers, cfg.controllers);
        assert_eq!(loaded.managed_machines, cfg.managed_machines);
        assert_eq!(loaded.forgotten_machines, cfg.forgotten_machines);
        assert_eq!(loaded.enrollment_credentials, cfg.enrollment_credentials);
    }

    #[test]
    fn legacy_controller_grant_loads_without_a_receipt() {
        let settings: AppConfig = toml::from_str(&format!(
            "[[controllers]]\nidentity = '{}'\nenrolled_at = 100\n",
            test_id(31)
        ))
        .unwrap();
        assert!(settings.controllers[0].receipt.is_none());
        assert!(settings.forgotten_machines.is_empty());
    }

    #[test]
    fn settings_endpoint_hints_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let hint = EndpointHint {
            peer: test_id(7),
            addr: TransportAddr::Ip("203.0.113.7:1234".parse().unwrap()),
            last_success: UnixTimestampSecs::from_secs(100),
        };
        let cfg = AppConfig {
            endpoint_hints: vec![hint.clone()],
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.endpoint_hints, vec![hint]);
    }

    #[test]
    fn legacy_endpoint_hints_are_removed_when_startup_prunes() {
        #[derive(Serialize)]
        struct LegacySettings {
            endpoint_hints: Vec<EndpointAddr>,
        }
        let tmp = tempfile::tempdir().unwrap();
        let legacy = LegacySettings {
            endpoint_hints: vec![
                EndpointAddr::new(test_id(7))
                    .with_ip_addr("192.0.2.1:1234".parse().unwrap())
                    .with_relay_url("https://relay.example.com".parse().unwrap()),
            ],
        };
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            toml::to_string(&legacy).unwrap(),
        )
        .unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.endpoint_hints.len(), 2);
        assert!(
            loaded
                .endpoint_hints
                .iter()
                .all(|hint| hint.last_success.as_secs() == 0)
        );
        update_settings_in(tmp.path(), |cfg| {
            endpoint_hints::prune(&mut cfg.endpoint_hints, UnixTimestampSecs::from_secs(100));
            Ok(())
        })
        .unwrap();
        assert!(load_in(tmp.path()).unwrap().endpoint_hints.is_empty());
        assert!(
            !std::fs::read_to_string(tmp.path().join(SETTINGS_FILE))
                .unwrap()
                .contains("endpoint_hints")
        );
    }

    /// The IPv6-only cutover deleted the `ipv6-only` setting, and the release
    /// notes promise a `settings.toml` still carrying it upgrades rather than
    /// failing to parse. Nothing in `Settings` names the key any more, so what
    /// keeps that promise is the absence of `deny_unknown_fields`, which is
    /// exactly the kind of thing a later tidy-up adds without noticing.
    #[test]
    fn a_stale_ipv6_only_key_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            "mdns_enabled = false\nipv6_only = true\n",
        )
        .unwrap();
        let loaded = load_in(tmp.path()).expect("a settings.toml from an older build still loads");
        assert!(!loaded.mdns_enabled, "the keys we do know are still read");
    }

    /// Contact keys are gone; a settings.toml that still has one loads, and the
    /// key is not written back.
    #[test]
    fn a_stale_contact_key_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(SETTINGS_FILE),
            format!(
                "mdns_enabled = false\ncontact_secret_key = \"{}\"\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let loaded = load_in(tmp.path()).expect("a settings.toml with a contact key still loads");
        assert!(!loaded.mdns_enabled);
        assert!(
            !settings_toml(&loaded)
                .unwrap()
                .contains("contact_secret_key")
        );
    }

    #[test]
    fn settings_download_fields_default_none() {
        let tmp = tempfile::tempdir().unwrap();
        // No settings.toml written: fields default to None.
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.download_dir, None);
        assert_eq!(loaded.download_user, None);
    }

    #[test]
    fn fresh_install_defaults_to_partial_dns() {
        let tmp = tempfile::tempdir().unwrap();
        let loaded = load_in(tmp.path()).unwrap();
        assert_eq!(loaded.dns_mode, DnsMode::Partial);
        assert!(loaded.dns_mode.enabled());
        assert!(!loaded.dns_mode.short_names());
    }

    #[test]
    fn a_settings_file_without_a_dns_key_uses_partial() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(SETTINGS_FILE), "mdns_enabled = true\n").unwrap();
        assert_eq!(load_in(tmp.path()).unwrap().dns_mode, DnsMode::Partial);
    }

    #[test]
    fn fresh_install_matches_an_empty_settings_file() {
        let fresh = tempfile::tempdir().expect("create config directory");
        let empty = tempfile::tempdir().expect("create config directory");
        std::fs::write(empty.path().join(SETTINGS_FILE), "").expect("write empty settings");
        let fresh = load_in(fresh.path()).expect("load fresh install");
        let empty = load_in(empty.path()).expect("load empty settings");
        assert!(fresh.on_demand && empty.on_demand);
        assert!(fresh.pf_passthrough && empty.pf_passthrough);
    }

    #[test]
    fn legacy_dns_bool_and_partial_mode_load() {
        let tmp = tempfile::tempdir().expect("create config directory");
        let path = tmp.path().join(SETTINGS_FILE);
        std::fs::write(&path, "dns_enabled = false\n").expect("write old setting");
        assert_eq!(
            load_in(tmp.path()).expect("load old setting").dns_mode,
            DnsMode::Off
        );
        std::fs::write(&path, "dns_mode = 'partial'\n").expect("write new setting");
        assert_eq!(
            load_in(tmp.path()).expect("load new setting").dns_mode,
            DnsMode::Partial
        );
    }

    #[test]
    fn quic_engine_round_trips_and_tolerates_unknown_values() {
        use std::fs::write;

        let tmp = tempfile::tempdir().expect("create config directory");
        let path = tmp.path().join(SETTINGS_FILE);
        assert_eq!(
            load_in(tmp.path()).expect("fresh install").quic_engine,
            QuicEngine::Standalone
        );
        write(&path, "").expect("write settings without a controller");
        assert_eq!(
            load_in(tmp.path())
                .expect("load unset controller")
                .quic_engine,
            QuicEngine::Standalone
        );
        for controller in [QuicEngine::Standalone, QuicEngine::FqCodel] {
            let value = controller.as_ref();
            write(&path, format!("quic_engine = '{value}'\n")).expect("write setting");
            let loaded = load_in(tmp.path()).expect("load setting");
            assert_eq!(loaded.quic_engine, controller);
            assert!(
                settings_toml(&loaded)
                    .expect("serialize")
                    .contains(&format!("quic_engine = \"{value}\""))
            );
        }
        for (legacy, engine) in [
            ("cubic", QuicEngine::Standalone),
            ("loss-tolerant", QuicEngine::Standalone),
            ("fq-codel", QuicEngine::FqCodel),
        ] {
            write(&path, format!("quic_congestion = '{legacy}'\n")).expect("write legacy setting");
            let loaded = load_in(tmp.path()).expect("load legacy setting");
            assert_eq!(loaded.quic_engine, engine);
            let saved = settings_toml(&loaded).expect("serialize migrated setting");
            assert!(saved.contains(&format!("quic_engine = \"{}\"", engine.as_ref())));
            assert!(!saved.contains("quic_congestion"));
        }
        // A removed or hand-typed controller must not stop the daemon loading.
        write(&path, "quic_engine = 'bbr3'\n").expect("write unknown");
        assert_eq!(
            load_in(tmp.path()).expect("load unknown").quic_engine,
            QuicEngine::Standalone
        );
    }

    #[test]
    fn dns_mode_accepts_only_named_values() {
        for (value, mode) in [
            ("on", DnsMode::On),
            ("partial", DnsMode::Partial),
            ("off", DnsMode::Off),
        ] {
            assert_eq!(value.parse::<DnsMode>().expect("named mode"), mode);
        }
        for value in [
            "1", "yes", "true", "0", "no", "false", "ON", "OFF", "PARTIAL",
        ] {
            assert!(
                value.parse::<DnsMode>().is_err(),
                "{value} must be rejected"
            );
        }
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

    #[test]
    fn settings_roundtrip_server_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // A fresh dir (no settings.toml) loads all three overrides as unset.
        let fresh = load_in(dir).unwrap();
        assert!(fresh.relay.is_unset());
        assert!(fresh.discovery_dns.is_unset());
        assert!(fresh.dns_upstreams.is_unset());

        let cfg = AppConfig {
            relay: ServerOverride {
                servers: vec!["http://r:1".into()],
                replace: true,
            },
            dns_upstreams: ServerOverride {
                servers: vec!["1.1.1.1".into()],
                replace: false,
            },
            ..Default::default()
        };
        save_settings_in(dir, &cfg).unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.relay, cfg.relay);
        assert_eq!(loaded.dns_upstreams, cfg.dns_upstreams);
        assert!(loaded.discovery_dns.is_unset());
    }

    #[test]
    fn relay_urls_expands_rayfish_preset() {
        let o = ServerOverride {
            servers: vec!["rayfish".into()],
            replace: false,
        };
        assert_eq!(
            relay_urls(&o).unwrap(),
            vec![RELAY_PRESET_RAYFISH.to_string()]
        );
        let d = ServerOverride {
            servers: vec!["rayfish".into()],
            replace: false,
        };
        assert_eq!(
            discovery_urls(&d).unwrap(),
            vec![DISCOVERY_PRESET_RAYFISH.to_string()]
        );
    }

    #[test]
    fn url_entry_rejects_bad() {
        assert!(
            relay_urls(&ServerOverride {
                servers: vec!["ftp://x".into()],
                replace: false
            })
            .is_err()
        );
        assert!(
            relay_urls(&ServerOverride {
                servers: vec!["not a url".into()],
                replace: false
            })
            .is_err()
        );
        // A real http URL passes through unchanged.
        let ok = ServerOverride {
            servers: vec!["http://r:1".into()],
            replace: false,
        };
        assert_eq!(relay_urls(&ok).unwrap(), vec!["http://r:1".to_string()]);
    }

    #[test]
    fn resolve_upstreams_augment_and_replace() {
        let captured = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        let one = Ipv4Addr::new(1, 1, 1, 1);

        // Unset: captured unchanged.
        assert_eq!(
            resolve_upstreams(&ServerOverride::default(), captured.clone()),
            captured
        );

        // Augment: custom first, then captured.
        let aug = ServerOverride {
            servers: vec!["1.1.1.1".into()],
            replace: false,
        };
        assert_eq!(
            resolve_upstreams(&aug, captured.clone()),
            vec![IpAddr::V4(one), captured[0]]
        );

        // Replace: custom only.
        let rep = ServerOverride {
            servers: vec!["1.1.1.1".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&rep, captured.clone()),
            vec![IpAddr::V4(one)]
        );

        // Tailscale remains the preferred upstream even when the user added a
        // different resolver, while Rayfish itself still intercepts `.ray`.
        let tailscale = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
        assert_eq!(
            resolve_upstreams(&aug, vec![captured[0], tailscale]),
            vec![tailscale, IpAddr::V4(one), captured[0]]
        );
    }

    /// A host whose resolv.conf names an IPv6 server keeps forwarding to it,
    /// under the same override rules as its IPv4 ones.
    #[test]
    fn captured_v6_upstreams_follow_the_override_rules() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            resolve_upstreams(&ServerOverride::default(), vec![v4, v6]),
            vec![v4, v6]
        );
        let replace = ServerOverride {
            servers: vec!["9.9.9.9".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&replace, vec![v4, v6]),
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );
        // Already listed (the operator named it too): not twice.
        let augment = ServerOverride {
            servers: vec![v6.to_string()],
            replace: false,
        };
        assert_eq!(resolve_upstreams(&augment, vec![v6]), vec![v6]);
    }

    /// An IPv6 upstream can be a resolver on a mesh peer. `--replace` must leave
    /// that address intact so it receives every non-`.ray` lookup.
    #[test]
    fn replace_with_only_ipv6_uses_the_configured_peer() {
        let captured = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))];
        let peer: Ipv6Addr = "200::1234".parse().unwrap();
        let v6_only = ServerOverride {
            servers: vec![peer.to_string()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&v6_only, captured.clone()),
            vec![IpAddr::V6(peer)]
        );

        // Both families retain their order under `--replace`.
        let mixed = ServerOverride {
            servers: vec![peer.to_string(), "1.1.1.1".into()],
            replace: true,
        };
        assert_eq!(
            resolve_upstreams(&mixed, captured),
            vec![IpAddr::V6(peer), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
    }

    /// `has_usable_upstream` has to agree with what `resolve_upstreams` keeps.
    ///
    /// It waives the refusal to take over `/etc/resolv.conf` with no verified
    /// upstream of our own. Answering yes on a setting that then narrows to
    /// nothing would take the file, install the re-assert watcher, and leave the
    /// forwarder with an empty list: the host loses every name outside `.ray`,
    /// and repairing the file by hand is undone by the watcher. That is worse
    /// than the refusal it bypassed, so the two must not disagree.
    #[test]
    fn only_a_usable_upstream_waives_the_takeover_guard() {
        let captured: Vec<IpAddr> = Vec::new();
        for (servers, usable) in [
            (vec!["2606:4700:4700::1111"], true),
            (vec!["2606:4700:4700::1111", "2001:4860:4860::8888"], true),
            (vec!["1.1.1.1"], true),
            (vec!["2606:4700:4700::1111", "1.1.1.1"], true),
            (vec!["not-an-address"], false),
            (vec![], false),
        ] {
            for replace in [false, true] {
                let o = ServerOverride {
                    servers: servers.iter().map(|s| s.to_string()).collect(),
                    replace,
                };
                assert_eq!(has_usable_upstream(&o), usable, "{servers:?}");
                // The claim this guard makes, stated the other way round: saying
                // yes must mean the forwarder actually gets a server.
                assert_eq!(
                    !resolve_upstreams(&o, captured.clone()).is_empty(),
                    usable,
                    "{servers:?} replace={replace}"
                );
            }
        }
    }

    #[test]
    fn config_set_n0_resets() {
        let mut cfg = AppConfig::default();
        config_set(&mut cfg, settings::GlobalKey::Relay, "rayfish", true).unwrap();
        assert!(!cfg.relay.is_unset());
        config_set(&mut cfg, settings::GlobalKey::Relay, "n0", false).unwrap();
        assert!(cfg.relay.is_unset());
    }

    #[test]
    fn config_set_dns_upstreams_rejects_non_ip() {
        let mut cfg = AppConfig::default();
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "1.1.1.1",
                false
            )
            .is_ok()
        );
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "not-an-ip",
                false
            )
            .is_err()
        );
        // rayfish is not a valid upstream keyword.
        assert!(
            config_set(
                &mut cfg,
                settings::GlobalKey::DnsUpstreams,
                "rayfish",
                false
            )
            .is_err()
        );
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

    /// The network shards got a transaction boundary but `settings.toml` did
    /// not, so the ten `load()` -> mutate one global -> `save_settings()` sites
    /// still raced: each wrote back the whole file, reverting whatever another
    /// task had changed in between.
    #[test]
    fn concurrent_settings_updates_preserve_unrelated_globals() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let barrier = std::sync::Barrier::new(3);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                update_settings_in(&dir, |cfg| {
                    cfg.operator_uid = Some(1234);
                    Ok(())
                })
                .unwrap();
            });
            scope.spawn(|| {
                barrier.wait();
                update_settings_in(&dir, |cfg| {
                    cfg.default_hostname = Some("umbrel".into());
                    Ok(())
                })
                .unwrap();
            });
            barrier.wait();
        });

        let loaded = load_in(&dir).unwrap();
        assert_eq!(loaded.operator_uid, Some(1234));
        assert_eq!(loaded.default_hostname.as_deref(), Some("umbrel"));
    }

    /// A failing callback must leave the file as it was, not write a
    /// half-applied config.
    #[test]
    fn a_failed_settings_update_saves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        update_settings_in(&dir, |cfg| {
            cfg.operator_uid = Some(7);
            Ok(())
        })
        .unwrap();

        let err = update_settings_in(&dir, |cfg| {
            cfg.operator_uid = Some(9);
            anyhow::bail!("callback failed")
        });

        assert!(err.is_err());
        assert_eq!(load_in(&dir).unwrap().operator_uid, Some(7));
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
    fn migrate_legacy_splits_and_backs_up() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Write a legacy single-file config (the pre-shard format).
        let legacy = AppConfig {
            default_hostname: Some("laptop".into()),
            networks: vec![net("homelab"), net("genesis")],
            ..Default::default()
        };
        std::fs::write(
            dir.join(LEGACY_FILE),
            toml::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        migrate_legacy(dir).unwrap();

        // Legacy file preserved as a backup, original gone.
        assert!(!dir.join(LEGACY_FILE).exists());
        assert!(dir.join("networks.toml.bak").exists());

        // Both networks + globals are now in the sharded layout.
        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.networks.len(), 2);
        assert_eq!(loaded.default_hostname.as_deref(), Some("laptop"));

        // Idempotent: a second migrate (no legacy file) is a no-op.
        migrate_legacy(dir).unwrap();
        assert_eq!(load_in(dir).unwrap().networks.len(), 2);
    }

    #[test]
    fn rejects_unsafe_network_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(save_network_unlocked(dir, &net("../escape")).is_err());
        assert!(load_network_unlocked(dir, "a/b").is_err());
    }

    #[test]
    fn pending_join_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Start from an empty settings file.
        save_settings_in(dir, &AppConfig::default()).unwrap();

        add_pending_join_in(
            dir,
            PendingJoinEntry {
                network_key: "abc123".to_string(),
                name: Some("homelab".to_string()),
                transport: Some(TransportMode::Tor),
            },
        )
        .unwrap();

        let loaded = load_in(dir).unwrap();
        assert_eq!(loaded.pending_joins.len(), 1);
        assert_eq!(loaded.pending_joins[0].network_key, "abc123");
        assert_eq!(loaded.pending_joins[0].transport, Some(TransportMode::Tor));

        // Adding the same key again does not duplicate it.
        add_pending_join_in(
            dir,
            PendingJoinEntry {
                network_key: "abc123".to_string(),
                name: None,
                transport: None,
            },
        )
        .unwrap();
        assert_eq!(load_in(dir).unwrap().pending_joins.len(), 1);

        remove_pending_join_in(dir, "abc123").unwrap();
        assert!(load_in(dir).unwrap().pending_joins.is_empty());
    }

    /// A pending join saved before the transport was recorded still loads.
    #[test]
    fn a_pending_join_without_a_transport_loads() {
        let entry: PendingJoinEntry =
            toml::from_str("network_key = \"abc123\"\nname = \"homelab\"\n").unwrap();
        assert_eq!(entry.name.as_deref(), Some("homelab"));
        assert_eq!(entry.transport, None);
    }

    /// The temp file was named `.{fname}.tmp.{pid}`: one path per file per
    /// process, so two threads writing the same config opened the same temp
    /// file and one could rename a file the other was still filling. The
    /// survivor's content was then whatever the two writers had interleaved.
    #[test]
    fn concurrent_writes_to_one_path_never_mix() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.toml");
        let candidates = ["a".repeat(4096), "b".repeat(16384), "c".repeat(65536)];

        for _ in 0..25 {
            std::thread::scope(|s| {
                for c in &candidates {
                    s.spawn(|| write_file(&path, c.as_bytes(), false).unwrap());
                }
            });
            let got = std::fs::read_to_string(&path).unwrap();
            assert!(
                candidates.contains(&got),
                "torn file: {} bytes, starts {:?}",
                got.len(),
                &got[..got.len().min(8)]
            );
        }

        let left: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(left.is_empty(), "temp files left behind: {left:?}");
    }

    #[test]
    fn settings_file_leaves_the_networks_to_their_own_files() {
        let config = AppConfig {
            networks: vec![empty_network_config("lab")],
            ..Default::default()
        };
        let text = settings_toml(&config).expect("serialize settings");
        let parsed: AppConfig = toml::from_str(&text).expect("parse settings");
        assert!(parsed.networks.is_empty());
        assert_eq!(parsed.ssh_port, config.ssh_port);
    }

    #[test]
    fn network_groups_lifecycle_and_created_at_order() {
        let tmp = tempfile::tempdir().unwrap();
        set_thread_config_dir(tmp.path().to_path_buf());

        save_network(&empty_network_config("acme-prod")).unwrap();
        save_network(&empty_network_config("acme-staging")).unwrap();
        save_network(&empty_network_config("home-lab")).unwrap();

        // Create groups, rejecting case-insensitive duplicates and empty names.
        let work = create_network_group("Work").unwrap();
        assert_eq!(work.name, "Work");
        assert!(create_network_group("work").is_err());
        assert!(create_network_group("   ").is_err());
        assert!(create_network_group("bad\nname").is_err());

        // Assign with different casing canonicalizes to the existing group.
        let assigned = assign_network_group("acme-prod", Some("work")).unwrap();
        assert_eq!(assigned.as_deref(), Some("Work"));
        // Assign to a new group auto-creates it.
        let personal = assign_network_group("home-lab", Some("Personal")).unwrap();
        assert_eq!(personal.as_deref(), Some("Personal"));

        // Rename updates settings and every assigned network.
        let renamed = rename_network_group("work", "Company A").unwrap();
        assert_eq!(renamed.name, "Company A");
        assert_eq!(
            load_network("acme-prod").unwrap().unwrap().group.as_deref(),
            Some("Company A")
        );
        assert_eq!(
            load_network("home-lab").unwrap().unwrap().group.as_deref(),
            Some("Personal")
        );

        // Explicit created_at ordering is respected (not alphabetical).
        update_settings(|cfg| {
            cfg.network_groups = vec![
                NetworkGroup {
                    name: "Personal".to_string(),
                    created_at: UnixTimestampSecs::from_secs(200),
                },
                NetworkGroup {
                    name: "Company A".to_string(),
                    created_at: UnixTimestampSecs::from_secs(100),
                },
                NetworkGroup {
                    name: "Alpha Later".to_string(),
                    created_at: UnixTimestampSecs::from_secs(300),
                },
            ];
            Ok(())
        })
        .unwrap();
        let names: Vec<String> = list_network_groups()
            .unwrap()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(names, vec!["Company A", "Personal", "Alpha Later"]);

        // Delete unassigns networks without deleting the networks themselves.
        let unassigned = delete_network_group("Company A").unwrap();
        assert_eq!(unassigned, 1);
        assert!(load_network("acme-prod").unwrap().unwrap().group.is_none());
        assert!(delete_network_group("Company A").is_err());

        // Clear assignment directly.
        assert!(assign_network_group("home-lab", None).unwrap().is_none());
        assert!(load_network("home-lab").unwrap().unwrap().group.is_none());
    }

    #[test]
    fn networks_are_ordered_by_age_and_then_name() {
        let networks: Vec<NetworkConfig> = [("work", 10), ("home", 20), ("lab", 10)]
            .into_iter()
            .map(|(name, created)| NetworkConfig {
                name: name.to_string(),
                created_at: Some(UnixTimestampSecs::from_secs(created)),
                ..Default::default()
            })
            .collect();
        let mut names = ["home", "work", "lab"].map(String::from).to_vec();
        sort_by_age(&mut names, &networks);
        assert_eq!(names, ["lab", "work", "home"]);
    }

    #[test]
    fn outgoing_connect_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        save_settings_in(dir, &AppConfig::default()).unwrap();
        let peer = SecretKey::from([51; 32]).public();
        let other = SecretKey::from([52; 32]).public();

        add_outgoing_connect_in(dir, peer, Some("laptop".into())).unwrap();
        add_outgoing_connect_in(dir, other, None).unwrap();
        let first = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].peer, peer);
        assert_eq!(first[0].hostname.as_deref(), Some("laptop"));

        // Asking again keeps one entry and its first-sent time.
        add_outgoing_connect_in(dir, peer, Some("desk".into())).unwrap();
        let again = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].since, first[0].since);
        assert_eq!(again[0].hostname.as_deref(), Some("desk"));

        assert!(remove_outgoing_connect_in(dir, peer).unwrap());
        assert!(!remove_outgoing_connect_in(dir, peer).unwrap());
        let left = load_in(dir).unwrap().outgoing_connects;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].peer, other);
    }
}
