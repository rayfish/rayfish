//! A peer can only offer a file: nothing is fetched until the user accepts it
//! or an auto-accept rule covers the sender.
//!
//! The file and pairing ALPN accept arms live
//! here; the `ProtocolRouter` accept loop holds an `Arc<FileService>` and
//! delegates to them. The IPC handlers (`send_file`/`accept_file`/`start_pairing`
//! /…) stay on `Daemon` since they orchestrate over core handles (endpoint,
//! peers, the shared blob store) and read this service's state.

mod blob_tags;
mod destination;
mod pairing_session;
mod receiver;
mod recipient;
mod saved_offers;
mod service;
#[cfg(test)]
pub(crate) mod testing;

#[cfg(unix)]
pub(crate) use destination::configured_dir_owner;
pub(crate) use recipient::Recipient;
#[cfg(windows)]
pub(crate) use recipient::WindowsCaller;
pub(crate) use service::{FileService, OUTBOX_SWEEP_INTERVAL};
