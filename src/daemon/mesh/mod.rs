//! [`Daemon`]'s IPC operations, split by domain. Each submodule holds an
//! additional `impl Daemon` block and opens with `use super::super::*;` to
//! inherit the imports and private types declared in `daemon/mod.rs`.
//!
//! These live under `mesh/` (rather than as siblings of `daemon/mod.rs`) so the
//! module names can be the clean domain names (`firewall`, `connect`, …)
//! without colliding with the `use crate::{firewall, dns, …}` aliases that
//! `daemon/mod.rs` brings into its own namespace. The modules export no names of
//! their own (only `impl Daemon` blocks), so no re-export is needed; the
//! methods attach to `Daemon` and are called as `self.method()`.

mod accept_handler;
mod admin;
mod alias;
mod bootstrap;
mod coordinator;
mod destruction;
pub(super) mod diagnostics;
mod dial_order;
mod exit_node;
mod files;
mod firewall;
mod hostname_rename;
mod installation;
mod invite;
mod join_handshake;
mod network_setup;
mod ping_probe;
mod publisher;
mod reconvergence;
mod runtime;
mod unpairing;

// The join handshake (`join`) and the background-task / reconvergence modules
// (split out of the former `background.rs`: `publish`, `reconverge`,
// `coordinator`, `select`, `rename`) moved here from `daemon/mod.rs`; re-export
// their names so the rest of the daemon reaches them (via the daemon-level
// `pub(crate) use mesh::*`).
pub(crate) use accept_handler::*;
pub(crate) use coordinator::*;
pub(crate) use network_setup::{ensure_transport_supported, save_network_transport};
// Device-side cert-refresh helper, reached by both control readers.
pub(crate) use files::{resolve_download_target, store_refreshed_cert};
pub(crate) use hostname_rename::*;
pub(crate) use installation::*;
pub(crate) use join_handshake::*;
pub(crate) use publisher::*;
pub(crate) use reconvergence::*;
// The pairing's confirmation, saved by the pairing accept arm, and the mesh
// versions whose unpair notice names none, read by the control demux.
pub(crate) use unpairing::{predates_pairing_generations, save_certificate_saved};
// The saved-network parameter group the member-restore loop hands to
// `warm_resume_member_network` in `network_setup`.
pub(crate) use dial_order::*;
// `run_daemon` is the public process entry point (called by `ray daemon`).
pub use bootstrap::run_daemon;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub use bootstrap::run_rootless;
// `build_headless` is the embedder (mobile) construction entry point.
pub use bootstrap::build_headless;
#[cfg(unix)]
pub use bootstrap::start_embedded_ipc;
#[cfg(unix)]
pub use bootstrap::{CleanupOutcome, cleanup_after_exit};
