//! When no daemon is running, `connect_daemon` names what to start: the app in
//! a macOS bundle, the service everywhere else.
//!
//! CLI command handlers, split by domain, plus the clap definitions (`args`)
//! and process setup (`startup`). `main.rs` (the binary crate root) holds `main`
//! dispatch and the shared `--json` output helpers.
//!
//! Each submodule opens with `use crate::*;` to inherit the crate-root imports
//! and helpers, and this module flattens them back out with `pub use <m>::*;`.
//! `main.rs` then does `use cli::*;`, so every handler (in root or any
//! submodule) resolves the others through the crate-root namespace. Submodules
//! are kept private (`mod`, not `pub mod`) so only their *contents* are
//! re-exported, avoiding a name clash with the `use rayfish::{firewall, …}`
//! aliases in the crate root.
//!
//! `completions` is the one exception: its contents are generic names (`networks`,
//! `peers`, `aliases`) that would collide the moment they were flattened, and
//! the clap attributes in `args.rs` read better qualified anyway
//! (`#[arg(add = completions::networks())]`), so the module itself is what's
//! exported.

use crate::ipc::{self, IpcMessage};

mod alias;
mod args;
mod blocked;
pub(crate) mod completions;
mod connections;
mod deep_link;
mod exit_node;
mod files;
mod firewall;
mod group;
#[cfg(not(all(target_os = "macos", feature = "macos-app")))]
mod gui;
pub(crate) mod help;
mod invite;
mod logs;
mod management;
mod network;
mod pairing;
mod service;
mod startup;
mod status;
mod update;
mod v4_bridge;

pub(crate) use alias::*;
pub(crate) use args::*;
pub(crate) use blocked::*;
pub(crate) use connections::*;
pub(crate) use deep_link::*;
pub(crate) use exit_node::*;
pub(crate) use files::*;
pub(crate) use firewall::*;
pub(crate) use group::*;
#[cfg(not(all(target_os = "macos", feature = "macos-app")))]
pub(crate) use gui::*;
pub(crate) use invite::*;
pub(crate) use logs::*;
pub(crate) use management::*;
pub(crate) use network::*;
pub(crate) use pairing::*;
pub(crate) use service::*;
pub(crate) use startup::*;
pub(crate) use status::*;
pub(crate) use update::*;
pub(crate) use v4_bridge::*;

/// Connect to the daemon over IPC, formatting the "not running" error for the
/// current CLI mode (app bundle vs standalone binary).
pub(crate) async fn connect_daemon() -> anyhow::Result<ipc::IpcFramed> {
    ipc::connect_with_context(|| {
        if rayfish::update::running_in_macos_app_bundle() {
            MACOS_APP_CONNECT_HINT.to_string()
        } else {
            format!("daemon not running; start it with: {}", sudo_ray("up"))
        }
    })
    .await
}

/// Send one request to the daemon and return its reply.
pub(crate) async fn ipc_request(request: IpcMessage) -> anyhow::Result<IpcMessage> {
    let mut stream = connect_daemon().await?;
    ipc::send(&mut stream, request).await?;
    ipc::recv(&mut stream).await
}

/// Validate an `on|off` argument client-side, before the daemon is dialled.
///
/// The daemon parses the word again through the settings registry, which is the
/// authority; this pre-check exists for two reasons the registry cannot serve.
/// The `ray firewall` / `ray files` handlers print a daemon error and still
/// return `Ok(())`, so a typo caught only server-side would exit 0 instead of 1.
/// And the wording here is the one those commands have always printed, which
/// differs from the registry's.
///
/// Deliberately stricter than `settings::parse_bool` (no `1`/`0`/`true`-only
/// spellings beyond the originals): matching the old behaviour exactly means
/// rejecting exactly what it rejected.
pub(crate) fn parse_on_off(state: &str) -> anyhow::Result<bool> {
    match state.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        other => anyhow::bail!("expected `on` or `off`, got '{other}'"),
    }
}
