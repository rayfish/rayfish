//! Each network has its own file, so saving one network cannot overwrite
//! another.

pub(crate) mod destruction;
mod durable_file;
mod global_settings;
mod network_groups;
mod network_rename;
mod networks;
mod old_layout;
#[cfg(windows)]
mod operator;
mod paths;
mod schema;
pub mod settings;
#[cfg(test)]
pub(crate) mod testing;
mod windows_stage;

pub use durable_file::{restrict_perms, write_file};
pub use global_settings::{
    InboundSettings, add_outgoing_connect, add_pending_join, load, load_for_read, load_inbound,
    now_unix_secs, remove_outgoing_connect, remove_pending_join, update_settings,
};
pub use network_groups::{
    assign_network_group, create_network_group, delete_network_group, effective_network_groups,
    list_network_groups, network_sort_key, rename_network_group, sort_by_age, validate_group_name,
};
pub use network_rename::{
    RenameIntent, clear_rename_intent, finish_rename, rename_intent, rename_network,
};
pub(crate) use networks::if_exists;
pub use networks::{
    delete_network, load_network, save_network, sync_deletions, update_network,
    update_network_or_insert,
};
pub use old_layout::migrate_location;
#[cfg(windows)]
pub use operator::*;
pub use paths::*;
/// Per-network transport preference. Defined in `ray-proto` (shared with GUI
/// frontends); re-exported here so existing `crate::config::TransportMode` paths work.
pub use ray_proto::TransportMode;
pub use schema::*;

#[cfg(test)]
use std::sync::Mutex;

use networks::write_lock;
#[cfg(all(windows, not(test)))]
use windows_stage::validate_existing_windows_config_child;
#[cfg(windows)]
use windows_stage::{create_windows_config_stage, windows_config_stage_path};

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
