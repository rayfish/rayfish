//! The saved queues are bounded, and a file that cannot be read never blocks
//! the daemon.

use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};

use super::destination;
use super::recipient::Recipient;
use super::service::FileService;
use crate::daemon::*;

/// Return an unsuccessful receive to the queue, including when its task is canceled.
///
/// A receive stopped by daemon shutdown keeps its accepted destination, so the
/// next start resumes it; any other failure makes it a plain pending offer.
pub(super) struct ReceiveOfferGuard {
    pub(super) service: Arc<FileService>,
    pub(super) file: Option<PendingFile>,
}

impl Drop for ReceiveOfferGuard {
    fn drop(&mut self) {
        if let Some(mut file) = self.file.take() {
            let service = &self.service;
            let mut queue = service.pending_files.lock().unwrap();
            let mut active = service.active_files.lock().unwrap();
            if service.registry.shutdown_token.is_cancelled() {
                // The active entry is the latest word on where it is going,
                // including any name it was being saved under.
                if let Some(current) = active.iter().find(|entry| entry.offer_id == file.offer_id) {
                    file.accepted.clone_from(&current.accepted);
                }
            } else {
                file.accepted = None;
            }
            active.retain(|entry| entry.offer_id != file.offer_id);
            // Fits: the queue and the active receives share one cap, and this
            // file was active.
            queue.push(file);
            if let Err(error) = save_pending_files(&queue, &active) {
                tracing::warn!(%error, "could not persist restored file offer");
            }
            service.transfers.changed();
        }
    }
}

pub(super) const OUTBOX_FILE: &str = "outbox.json";

pub(super) const DECISIONS_FILE: &str = "file-decisions.json";

const PENDING_FILE: &str = "pending-files.json";

pub(super) fn state_path(file: &str) -> Option<PathBuf> {
    config::config_dir().ok().map(|dir| dir.join(file))
}

pub(super) fn load_outbox() -> Vec<OutboxEntry> {
    let Some(path) = state_path(OUTBOX_FILE) else {
        return Vec::new();
    };
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "unreadable send outbox; starting empty");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct FileDecision {
    #[serde(default)]
    pub(super) accepted: bool,
    pub(super) peer: EndpointId,
    pub(super) offer_id: control::FileOfferId,
    pub(super) delivered: bool,
}

/// Read a JSON list saved by [`save_json_list`], capped at [`MAX_PENDING_FILES`].
/// A missing file is empty; any other failure is logged as `could not {action}`
/// and also reads as empty.
fn load_json_list<T: serde::de::DeserializeOwned>(path: Option<PathBuf>, action: &str) -> Vec<T> {
    let Some(path) = path else {
        return Vec::new();
    };
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<Vec<T>>(&bytes)
            .map(|mut entries| {
                entries.truncate(MAX_PENDING_FILES);
                entries
            })
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "could not {action}");
                Vec::new()
            }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            tracing::warn!(%error, "could not {action}");
            Vec::new()
        }
    }
}

/// Write `entries` as root-only JSON at `path` (atomic, via `config::write_file`).
pub(super) fn save_json_list<T: Serialize>(
    path: Option<PathBuf>,
    entries: &[T],
) -> Result<(), String> {
    let path = path.ok_or_else(|| "cannot resolve config directory".to_string())?;
    let bytes = serde_json::to_vec(entries).map_err(|error| error.to_string())?;
    config::write_file(&path, &bytes, true).map_err(|error| error.to_string())
}

pub(super) fn load_declines() -> Vec<FileDecision> {
    load_json_list(state_path(DECISIONS_FILE), "read file declines")
}

/// An outbound send waiting for its peer. Persisted (JSON, in the config dir)
/// so a queued send survives a daemon restart; the bytes themselves already
/// live in the persistent blob store. `id` is session-local, reassigned on load.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OutboxEntry {
    #[serde(default)]
    pub(super) offer_id: control::FileOfferId,
    #[serde(default)]
    pub(super) delivered: bool,
    #[serde(default)]
    pub(super) blob_tag: Option<String>,
    #[serde(skip)]
    pub(super) transfer_id: u64,
    #[serde(skip)]
    pub(crate) id: u64,
    /// A delivery attempt is running, so the peer may get the offer even if
    /// it is canceled now.
    #[serde(skip)]
    pub(super) offering: bool,
    pub(crate) peer: EndpointId,
    pub(crate) filename: String,
    pub(crate) size: u64,
    pub(crate) blob_hash: blake3::Hash,
}

/// A received file offer awaiting `ray files accept`, or one being received.
///
/// Saved in `pending-files.json` together with the receives in progress, so
/// both survive a restart. `accepted` marks a receive in progress; files saved
/// before it existed load as plain offers.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingFile {
    pub(super) offer_id: control::FileOfferId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) accepted: Option<AcceptedReceive>,
    pub(crate) id: u64,
    pub(crate) from: EndpointId,
    pub(crate) filename: String,
    pub(crate) size: u64,
    pub(crate) mime_type: String,
    pub(crate) blob_hash: iroh_blobs::Hash,
}

impl PendingFile {
    /// Cut the peer's strings to a bounded length. All offers are listed in one
    /// IPC frame, which long ones would overflow.
    pub(super) fn fit_strings(&mut self) {
        self.filename = destination::name::fitted_name(&self.filename);
        let end = self.mime_type.floor_char_boundary(MAX_OFFER_MIME_BYTES);
        self.mime_type.truncate(end);
    }
}

/// Where an accepted receive is going, kept so it can restart after the daemon
/// does. The directory ownership check runs again when the file is written.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(not(windows), derive(PartialEq, Eq))]
pub(super) struct AcceptedReceive {
    pub(super) output: Option<String>,
    pub(super) recipient: Recipient,
    /// The name the complete file was being renamed to, saved just before
    /// the rename. A restart between the rename and recording the delivery
    /// finds the file under it rather than saving it a second time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) saved_as: Option<String>,
}

pub(super) fn load_pending_files() -> Vec<PendingFile> {
    load_json_list(state_path(PENDING_FILE), "load pending files")
}

/// Save the queue and the receives under way, which is everything a restart
/// needs to find again.
pub(super) fn save_pending_files(
    pending: &[PendingFile],
    active: &[PendingFile],
) -> Result<(), String> {
    let durable: Vec<_> = pending.iter().chain(active).cloned().collect();
    save_json_list(state_path(PENDING_FILE), &durable)
}

/// Cap on incoming file offers, queued and running together. It also bounds
/// the send outbox and the decisions waiting to reach their senders.
///
/// `FILES_ALPN` takes an offer from any dialer that knows our endpoint id, and
/// each one appends attacker-sized strings, so the queue is memory a stranger
/// can grow one dial at a time. At the cap, the oldest queued offer of an
/// unknown sender makes way: one that shares no network with us, is not our own
/// device and is not trusted. A known sender's offer is never dropped, because
/// it was told the offer arrived and will not send it again. With no unknown
/// offer to drop, the newcomer gets no reply and retries later.
///
/// The offer is only a description; the bytes are not fetched until `ray files
/// accept`.
pub(crate) const MAX_PENDING_FILES: usize = 256;

/// Queued and running offers one sender may hold, so that it cannot take the
/// whole queue. An offer over this gets no reply, and the sender retries it.
pub(super) const MAX_PENDING_FILES_PER_SENDER: usize = 64;

/// Longest MIME type kept from an offer, in bytes. See
/// [`PendingFile::fit_strings`].
const MAX_OFFER_MIME_BYTES: usize = 255;

/// Whether a peer-supplied file name is a single plain path component. The
/// name is joined onto the receiver's download directory by a root daemon, so
/// anything that could climb out of it (`..`, separators of either platform,
/// a drive prefix) or name the directory itself is refused outright.
pub(super) fn is_safe_file_name(name: &str) -> bool {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(part)), None) if part == name
    )
}

/// Take the queued offer with `id` out of `pending`, if it is still there.
/// Shared by accept and reject. Taking an offer prevents a second accept or
/// reject from racing with its receive; a failed receive puts it back.
pub(crate) fn take_pending(pending: &mut Vec<PendingFile>, id: u64) -> Option<PendingFile> {
    pending.extract_if(.., |f| f.id == id).next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::file_service::testing::{
        answer_next, connected_pair, file_endpoint, file_service, id, offer, offer_from, outgoing,
        pending, receiver_service, transfer,
    };
    #[cfg(unix)]
    use crate::daemon::file_service::testing::{cached_offer, path_arg};
    use crate::daemon::transfers;

    #[tokio::test]
    async fn an_offer_without_an_application_receipt_stays_queued() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        sender
            .outbox
            .lock()
            .unwrap()
            .push(outgoing(&sender, receiver_endpoint.id(), 1));
        let ((), ()) = tokio::join!(
            Arc::clone(&sender).flush_outbox_for(receiver_endpoint.id()),
            async {
                let conn = receiver_endpoint.accept().await.unwrap().await.unwrap();
                let (_send, mut recv) = conn.accept_bi().await.unwrap();
                assert!(matches!(
                    control::recv_msg(&mut recv).await.unwrap(),
                    control::ControlMsg::FileOffer { .. }
                ));
                conn.close(VarInt::from_u32(0), b"no receipt");
            }
        );
        let queued = sender.outbox.lock().unwrap();
        assert!(!queued[0].delivered);
        let saved = load_outbox();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].offer_id, queued[0].offer_id);
    }

    #[tokio::test]
    async fn decline_retries_after_a_lost_connection_and_fails_only_its_offer() {
        let tmp = tempfile::tempdir().unwrap();
        let (sender, receiver) = connected_pair(tmp.path()).await;
        let mut first = outgoing(&sender, id(&receiver), 1);
        first.delivered = true;
        let mut second = outgoing(&sender, id(&receiver), 2);
        second.delivered = true;
        let first_id = first.transfer_id;
        let second_id = second.transfer_id;
        let offer_id = second.offer_id;
        sender.outbox.lock().unwrap().extend([first, second]);
        sender.save_outbox();
        receiver.declines.lock().unwrap().push(FileDecision {
            accepted: false,
            peer: id(&sender),
            offer_id,
            delivered: false,
        });
        receiver.save_declines().unwrap();
        let ((), ()) = tokio::join!(Arc::clone(&receiver).flush_outbox_for(id(&sender)), async {
            let conn = sender
                .transport
                .endpoint
                .accept()
                .await
                .unwrap()
                .await
                .unwrap();
            let (_send, mut recv) = conn.accept_bi().await.unwrap();
            assert!(matches!(
                control::recv_msg(&mut recv).await.unwrap(),
                control::ControlMsg::FileDeclined { .. }
            ));
            conn.close(VarInt::from_u32(0), b"lost connection");
        });
        assert!(!receiver.declines.lock().unwrap()[0].delivered);
        assert!(!load_declines()[0].delivered);
        let ((), ()) = tokio::join!(
            Arc::clone(&receiver).flush_outbox_for(id(&sender)),
            answer_next(&sender),
        );
        assert!(receiver.declines.lock().unwrap()[0].delivered);
        let first = transfer(&sender, first_id);
        let second = transfer(&sender, second_id);
        assert_eq!(first.state, transfers::TransferState::Offered);
        assert_eq!(second.state, transfers::TransferState::Failed);
        assert_eq!(second.error.as_deref(), Some("recipient declined the file"));
        sender
            .transfers
            .provider_started(blake3::hash(b"payload").into(), id(&receiver));
        assert_eq!(
            transfer(&sender, second_id).state,
            transfers::TransferState::Failed
        );
        assert_eq!(load_outbox().len(), 1);
        assert!(load_declines()[0].delivered);
    }

    #[tokio::test]
    async fn active_receive_survives_new_offers_retries_and_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let first = pending(1);
        let from = first.from;
        service.queue_incoming_offer(from, first);
        let file = take_pending(&mut service.pending_files.lock().unwrap(), 1).unwrap();
        service.active_files.lock().unwrap().push(file.clone());
        let guard = ReceiveOfferGuard {
            service: Arc::clone(&service),
            file: Some(file),
        };
        let second = pending(2);
        service.queue_incoming_offer(second.from, second);
        assert_eq!(load_pending_files().len(), 2);
        let outcome = service.queue_incoming_offer(from, pending(1)).unwrap();
        assert!(matches!(outcome.reply, control::FileReply::Received));
        assert!(outcome.auto_accept.is_none());
        assert_eq!(service.pending_files.lock().unwrap().len(), 1);
        drop(guard);
        assert!(service.active_files.lock().unwrap().is_empty());
        assert_eq!(service.pending_files.lock().unwrap().len(), 2);
        assert_eq!(load_pending_files().len(), 2);
    }

    // Calls the apps' accept, which Windows refuses: it has no caller
    // token for the chosen directory. Windows accepts through `Recipient::caller`.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn failed_completion_persistence_keeps_the_file_and_does_not_requeue() {
        let tmp = tempfile::tempdir().unwrap();
        let service = cached_offer(tmp.path()).await;
        std::fs::create_dir(state_path(DECISIONS_FILE).unwrap()).unwrap();
        let response = service
            .accept_file(1, path_arg(&tmp.path().join("downloads")), None)
            .await;
        let Err(error) = response else {
            panic!("confirmation failure must be reported")
        };
        let message = error.to_string();
        assert!(
            message.contains("but could not record delivery confirmation"),
            "{message}"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("downloads/file.bin")).unwrap(),
            b"payload"
        );
        // Not queued again: a second accept would save a second copy.
        assert!(service.pending_files.lock().unwrap().is_empty());
        assert!(service.active_files.lock().unwrap().is_empty());
        assert!(service.declines.lock().unwrap().is_empty());
        assert!(load_pending_files().is_empty());
        let receive = service.transfers.list().pop().unwrap();
        assert_eq!(receive.state, transfers::TransferState::Failed);
    }

    #[tokio::test]
    async fn an_offer_with_an_oversized_name_or_type_is_cut() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let mut file = offer_from(1, 1);
        file.filename = format!("{}.txt", "\u{3042}".repeat(200));
        file.mime_type = "a".repeat(60_000);
        assert!(offer(&service, file));
        let queue = service.pending_files.lock().unwrap();
        assert!(queue[0].filename.len() <= 255);
        assert!(queue[0].filename.ends_with(".txt"));
        assert_eq!(queue[0].mime_type.len(), MAX_OFFER_MIME_BYTES);
    }

    #[tokio::test]
    async fn saved_offers_with_oversized_strings_are_cut_on_load() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let mut file = pending(1);
        file.filename = format!("{}.txt", "\u{e9}".repeat(30_000));
        file.mime_type = "\u{e9}".repeat(30_000);
        save_pending_files(&[file], &[]).unwrap();
        let service = receiver_service(tmp.path()).await;
        let listed = service.list_files().incoming.remove(0);
        assert!(listed.filename.len() <= 255);
        assert!(listed.filename.ends_with(".txt"));
        assert!(listed.mime_type.len() <= MAX_OFFER_MIME_BYTES);
    }

    #[test]
    fn only_plain_file_names_are_safe() {
        for name in ["photo.jpg", ".hidden", "a b..c", "..."] {
            assert!(is_safe_file_name(name), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "/etc/passwd",
            "a\\b",
            "..\\x",
            "a\0b",
        ] {
            assert!(!is_safe_file_name(name), "{name:?}");
        }
    }

    #[tokio::test]
    async fn an_offer_with_a_traversing_name_is_declined() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let mut file = pending(1);
        file.filename = "../../etc/cron.d/evil".into();
        let outcome = service.queue_incoming_offer(file.from, file).unwrap();
        assert!(matches!(outcome.reply, control::FileReply::Declined { .. }));
        assert!(service.pending_files.lock().unwrap().is_empty());
        assert!(load_pending_files().is_empty());
    }

    /// `ray files accept` and `ray files reject` both consume the offer, so a
    /// second command on the same id must find nothing left to act on.
    #[test]
    fn taking_a_pending_offer_removes_only_that_one() {
        let mut queue = vec![pending(1), pending(2), pending(3)];

        let taken = take_pending(&mut queue, 2).expect("id 2 is queued");
        assert_eq!(taken.id, 2);
        assert_eq!(
            queue.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![1, 3],
            "the other offers stay queued, in order"
        );

        assert!(
            take_pending(&mut queue, 2).is_none(),
            "an id already taken is gone, not taken twice"
        );
        assert!(take_pending(&mut queue, 99).is_none());
        assert_eq!(queue.len(), 2, "a miss leaves the queue untouched");
    }

    #[tokio::test]
    async fn successful_receive_does_not_restore_the_offer() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let queue = &service.pending_files;
        queue.lock().unwrap().push(pending(2));
        let mut offer = ReceiveOfferGuard {
            service: Arc::clone(&service),
            file: Some(pending(1)),
        };
        offer.file.take();
        drop(offer);
        assert!(take_pending(&mut queue.lock().unwrap(), 1).is_none());
        assert_eq!(queue.lock().unwrap().len(), 1);
    }

    /// Pins the outbox persistence format: `EndpointId` and `blake3::Hash`
    /// must survive a JSON round trip (the file is reloaded across daemon
    /// restarts, so a serde-shape regression would silently drop the queue).
    #[test]
    fn outbox_entry_roundtrips_through_json() {
        let peer = SecretKey::from([7u8; 32]).public();
        let entry = OutboxEntry {
            offer_id: control::FileOfferId([3; 32]),
            delivered: false,
            offering: false,
            blob_tag: None,
            transfer_id: 0,
            id: 3,
            peer,
            filename: "report.pdf".to_string(),
            size: 42,
            blob_hash: blake3::hash(b"payload"),
        };
        let bytes = serde_json::to_vec(&vec![entry.clone()]).unwrap();
        let loaded: Vec<OutboxEntry> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(loaded.len(), 1);
        // `id` is #[serde(skip)]: session-local, reassigned on load.
        assert_eq!(loaded[0].id, 0);
        assert_eq!(loaded[0].peer, entry.peer);
        assert_eq!(loaded[0].filename, entry.filename);
        assert_eq!(loaded[0].size, entry.size);
        assert_eq!(loaded[0].blob_hash, entry.blob_hash);
    }
}
