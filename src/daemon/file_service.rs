//! File-transfer and device-pairing state, owned as one unit instead of being
//! split across `ProtocolRouter` (pending offers, id counter, pairing secret,
//! signing key) and `Daemon`.
//!
//! The file and pairing ALPN accept arms live
//! here; the `ProtocolRouter` accept loop holds an `Arc<FileService>` and
//! delegates to them. The IPC handlers (`send_file`/`accept_file`/`start_pairing`
//! /…) stay on `Daemon` since they orchestrate over core handles (endpoint,
//! peers, the shared blob store) and read this service's state.

use super::transfers;
use super::*;
use iroh_blobs::api::blobs::BlobStatus;
use std::hint::black_box;
use std::path::{Component, PathBuf};

use dashmap::mapref::entry::Entry;
use futures::StreamExt;
use iroh_blobs::api::remote::GetProgressItem;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio_util::io::ReaderStream;

mod dest_name;
mod receive;
#[cfg(unix)]
mod receive_dest;
#[cfg(unix)]
pub(crate) use receive_dest::configured_dir_owner;
#[cfg(windows)]
#[path = "file_service/receive_dest_windows.rs"]
mod receive_dest;

/// Who an accepted file is for, and how far the directory it lands in is
/// trusted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(not(windows), derive(PartialEq, Eq))]
pub(crate) struct Recipient {
    /// The user the file (and any directory created for it) is handed to.
    /// `None` leaves it owned by the daemon. Unix only in effect: Windows
    /// grants the file to `caller` instead.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) owner: Option<(u32, u32)>,
    /// `owner` named the directory, so it must be one they own. Off for the
    /// root-configured auto-accept target, which is trusted as long as no
    /// link redirects it.
    pub(crate) caller_chose_dir: bool,
    /// Who asked, on Windows, where there is no uid to compare: the daemon
    /// asks Windows whether this caller could write the directory themselves.
    /// Saved only as whether it was LocalSystem: a user's token cannot
    /// outlive the daemon, so that receive is not saved at all (see
    /// [`Recipient::survives_restart`]) and anything else loads as `Unknown`.
    #[cfg(windows)]
    #[serde(default, rename = "caller_is_system", with = "saved_caller")]
    pub(crate) caller: WindowsCaller,
}

/// The Windows caller behind an accept, as far as the destination check
/// needs to know.
#[cfg(windows)]
#[derive(Clone, Debug, Default)]
pub(crate) enum WindowsCaller {
    /// LocalSystem, the daemon's own account: it could write there anyway.
    System,
    /// A user whose token decides, through the directory's ACL.
    User(Arc<crate::windows_identity::ClientToken>),
    /// Nothing identified the caller. A directory they chose is refused.
    #[default]
    Unknown,
}

/// [`WindowsCaller`] in `pending-files.json`: whether it was LocalSystem.
#[cfg(windows)]
mod saved_caller {
    use super::WindowsCaller;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        caller: &WindowsCaller,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(matches!(caller, WindowsCaller::System))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WindowsCaller, D::Error> {
        Ok(if bool::deserialize(deserializer)? {
            WindowsCaller::System
        } else {
            WindowsCaller::Unknown
        })
    }
}

impl Recipient {
    /// Whether a receive for this recipient can restart after the daemon does.
    /// On Windows a directory the caller chose is checked against their token,
    /// which is gone after a restart, so such a receive is not saved and its
    /// offer comes back to the queue instead.
    pub(crate) fn survives_restart(&self) -> bool {
        #[cfg(windows)]
        {
            !self.caller_chose_dir || matches!(self.caller, WindowsCaller::System)
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    /// A local caller accepting a file into a directory they named (or the
    /// CLI defaulted to their Downloads).
    pub(crate) fn caller(peer: Option<&PeerIdentity>) -> Self {
        Self {
            owner: peer.and_then(PeerIdentity::unix_cred),
            caller_chose_dir: true,
            #[cfg(windows)]
            caller: match peer {
                Some(PeerIdentity::Windows {
                    is_local_system: true,
                    ..
                }) => WindowsCaller::System,
                Some(PeerIdentity::Windows {
                    token: Some(token), ..
                }) => WindowsCaller::User(Arc::clone(token)),
                _ => WindowsCaller::Unknown,
            },
        }
    }
}

/// Upper bound on one background offer dial. `Endpoint::connect` retries
/// discovery with no timeout of its own; the outbox retries on the next
/// peer-connected event anyway, so a stuck dial must not pin the flush task.
const OFFER_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// How often the outbox re-attempts delivery to peers that currently hold a
/// live mesh connection. The peer-connected hook is the primary trigger; this
/// sweep only catches offers whose delivery failed transiently while the
/// connection stayed up.
pub(crate) const OUTBOX_SWEEP_INTERVAL: Duration = Duration::from_secs(120);

/// Peers with a flush pass running. The value is the rerun mark: a trigger
/// that finds the pass already running sets it instead of starting its own,
/// and the running pass goes round again so the trigger's offer is attempted.
type FlushMarks = DashMap<EndpointId, bool>;

/// Ownership of one peer's flush. Dropping it (cancellation, panic) releases
/// the peer; the normal exit is [`FlushGuard::release_unless_rerun`].
struct FlushGuard {
    flushing: Arc<FlushMarks>,
    peer: EndpointId,
    held: bool,
}

impl FlushGuard {
    /// Take the peer's flush, or mark the running one for a rerun and return
    /// `None`.
    fn acquire(flushing: &Arc<FlushMarks>, peer: EndpointId) -> Option<Self> {
        match flushing.entry(peer) {
            Entry::Occupied(mut running) => {
                *running.get_mut() = true;
                None
            }
            Entry::Vacant(free) => {
                free.insert(false);
                Some(Self {
                    flushing: Arc::clone(flushing),
                    peer,
                    held: true,
                })
            }
        }
    }

    /// Release the peer unless a rerun was requested during the pass; then
    /// clear the mark, keep the peer, and return `false`. Checking the mark
    /// and releasing happen under one shard lock, so a trigger either lands
    /// before (and gets the rerun) or after (and starts its own pass).
    fn release_unless_rerun(&mut self) -> bool {
        match self.flushing.entry(self.peer) {
            Entry::Occupied(mut running) if *running.get() => {
                *running.get_mut() = false;
                false
            }
            Entry::Occupied(running) => {
                running.remove();
                self.held = false;
                true
            }
            Entry::Vacant(_) => {
                self.held = false;
                true
            }
        }
    }
}

impl Drop for FlushGuard {
    fn drop(&mut self) {
        if self.held {
            self.flushing.remove(&self.peer);
        }
    }
}

/// Tag naming for transfer blobs, and the reclaim that follows a tag going away.
///
/// A blob in the store is kept alive by a tag; GC sweeps whatever no tag points
/// at. Nothing here used to delete tags, so `config_dir()/blobs` grew forever:
/// every file ever sent stayed next to the original, and every file ever
/// received stayed next to the copy in Downloads. Both ends now tag for exactly
/// as long as they need the bytes and reclaim afterwards.
///
/// Names are derived, not stored: the sender's tag is keyed by `(hash, peer)`,
/// so the right tag can be found again after a restart without persisting
/// anything alongside the outbox.
///
/// Both names are per-transfer rather than per-blob, and that is what makes the
/// refcount work. The same file can go to several people, so two outstanding
/// sends of one file are two tags over one blob and the bytes survive until the
/// last of them is picked up; likewise two offers of the same file from
/// different senders are two receive tags, so accepting one cannot sweep the
/// blob the other is still fetching.
mod blob_tags {
    use super::*;

    pub(super) fn send(hash: &iroh_blobs::Hash, peer: &EndpointId) -> String {
        format!("send/{hash}/{}", peer.fmt_short())
    }

    pub(super) fn send_offer(
        hash: &iroh_blobs::Hash,
        peer: &EndpointId,
        offer_id: control::FileOfferId,
    ) -> String {
        format!(
            "{}/{}",
            send(hash, peer),
            blake3::Hash::from_bytes(offer_id.0)
        )
    }

    /// Keyed by the pending offer's id, which is unique per received offer.
    pub(super) fn recv(hash: &iroh_blobs::Hash, offer_id: u64) -> String {
        format!("recv/{hash}/{offer_id}")
    }
}

impl FileService {
    /// Drop `tag`, making its blob collectable if nothing else points at it. The
    /// store's periodic GC (see `BLOB_GC_INTERVAL`) does the actual reclaim;
    /// `Blobs::delete` is private precisely so callers go through GC.
    ///
    /// Best-effort and detached: a failed reclaim wastes disk, it never fails
    /// the transfer that triggered it, so the error is logged and swallowed.
    fn reclaim_blob(&self, tag: String) {
        reclaim_blob(self.transport.blob_store.clone(), tag);
    }

    /// Point a persistent tag at a freshly imported blob so GC leaves it alone,
    /// and release the import's temp tag now that something durable holds it.
    async fn tag_blob(&self, tag: String, temp: iroh_blobs::api::TempTag) -> Result<(), String> {
        let haf = temp.hash_and_format();
        self.transport
            .blob_store
            .tags()
            .set(tag, haf)
            .await
            .map_err(|e| format!("blob store error: {e}"))
    }
}

fn reclaim_blob(store: FsStore, tag: String) {
    tokio::spawn(async move {
        if let Err(e) = store.tags().delete(&tag).await {
            tracing::warn!(%tag, error = %e, "could not drop blob tag");
        }
    });
}

/// Return an unsuccessful receive to the queue, including when its task is canceled.
///
/// A receive stopped by daemon shutdown keeps its accepted destination, so the
/// next start resumes it; any other failure makes it a plain pending offer.
struct ReceiveOfferGuard {
    file: Option<PendingFile>,
    shutdown: CancellationToken,
    pending: Arc<Mutex<Vec<PendingFile>>>,
    active: Arc<Mutex<Vec<PendingFile>>>,
    offer_id: control::FileOfferId,
    transfers: Arc<transfers::TransferRegistry>,
    store: FsStore,
}

impl Drop for ReceiveOfferGuard {
    fn drop(&mut self) {
        if let Some(mut file) = self.file.take() {
            let mut queue = self.pending.lock().unwrap();
            let mut active = self.active.lock().unwrap();
            if self.shutdown.is_cancelled() {
                // The active entry is the latest word on where it is going,
                // including any name it was being saved under.
                if let Some(current) = active.iter().find(|entry| entry.offer_id == self.offer_id) {
                    file.accepted.clone_from(&current.accepted);
                }
            } else {
                file.accepted = None;
            }
            active.retain(|entry| entry.offer_id != self.offer_id);
            make_room(&mut queue, &self.store);
            queue.push(file);
            if let Err(error) = save_pending_files(&queue, &active) {
                tracing::warn!(%error, "could not persist restored file offer");
            }
            self.transfers.changed();
        }
    }
}

/// Evict the oldest queued offer if the queue is full, and release the receive
/// tag that kept its partially fetched data.
fn make_room(queue: &mut Vec<PendingFile>, store: &FsStore) {
    if let Some(evicted) = evict_oldest_file(queue, MAX_PENDING_FILES) {
        reclaim_blob(
            store.clone(),
            blob_tags::recv(&evicted.blob_hash, evicted.id),
        );
    }
}

/// What a cancel adds to its reply when an attempt to offer the file is
/// running.
fn in_flight_note(entry: &OutboxEntry) -> &'static str {
    if entry.offering {
        "; the offer in flight may already have reached the peer"
    } else {
        ""
    }
}

fn outbox_path() -> Option<PathBuf> {
    config::config_dir().ok().map(|d| d.join("outbox.json"))
}

fn load_outbox() -> Vec<OutboxEntry> {
    let Some(path) = outbox_path() else {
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
struct FileDecision {
    #[serde(default)]
    accepted: bool,
    peer: EndpointId,
    offer_id: control::FileOfferId,
    delivered: bool,
}

fn decline_path() -> Option<PathBuf> {
    config::config_dir()
        .ok()
        .map(|dir| dir.join("file-decisions.json"))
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
fn save_json_list<T: Serialize>(path: Option<PathBuf>, entries: &[T]) -> Result<(), String> {
    let path = path.ok_or_else(|| "cannot resolve config directory".to_string())?;
    let bytes = serde_json::to_vec(entries).map_err(|error| error.to_string())?;
    config::write_file(&path, &bytes, true).map_err(|error| error.to_string())
}

fn load_declines() -> Vec<FileDecision> {
    load_json_list(decline_path(), "read file declines")
}

/// An outbound send waiting for its peer. Persisted (JSON, in the config dir)
/// so a queued send survives a daemon restart; the bytes themselves already
/// live in the persistent blob store. `id` is session-local, reassigned on load.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OutboxEntry {
    #[serde(default)]
    offer_id: control::FileOfferId,
    #[serde(default)]
    delivered: bool,
    #[serde(default)]
    blob_tag: Option<String>,
    #[serde(skip)]
    transfer_id: u64,
    #[serde(skip)]
    pub(crate) id: u64,
    /// A delivery attempt is running, so the peer may get the offer even if
    /// it is canceled now.
    #[serde(skip)]
    offering: bool,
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
    offer_id: control::FileOfferId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted: Option<AcceptedReceive>,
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
    fn fit_strings(&mut self) {
        self.filename = dest_name::fitted_name(&self.filename);
        let end = self.mime_type.floor_char_boundary(MAX_OFFER_MIME_BYTES);
        self.mime_type.truncate(end);
    }
}

/// Where an accepted receive is going, kept so it can restart after the daemon
/// does. The directory ownership check runs again when the file is written.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(not(windows), derive(PartialEq, Eq))]
struct AcceptedReceive {
    output: Option<String>,
    recipient: Recipient,
    /// The name the complete file was being renamed to, saved just before
    /// the rename. A restart between the rename and recording the delivery
    /// finds the file under it rather than saving it a second time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    saved_as: Option<String>,
}

fn pending_files_path() -> Option<PathBuf> {
    config::config_dir()
        .ok()
        .map(|dir| dir.join("pending-files.json"))
}

fn load_pending_files() -> Vec<PendingFile> {
    load_json_list(pending_files_path(), "load pending files")
}

/// Save that accepted receive `offer_id` is about to be renamed to `name`,
/// for [`AcceptedReceive::saved_as`]. Runs on the blocking pool with the
/// rename. A failure is logged and the rename goes ahead: failing the receive
/// would put the offer back to be downloaded and saved again anyway.
fn note_saving_as(
    pending: &Mutex<Vec<PendingFile>>,
    active: &Mutex<Vec<PendingFile>>,
    offer_id: control::FileOfferId,
    name: &str,
) {
    let pending = pending.lock().unwrap();
    let mut active = active.lock().unwrap();
    let Some(accepted) = active
        .iter_mut()
        .find(|entry| entry.offer_id == offer_id)
        .and_then(|entry| entry.accepted.as_mut())
    else {
        return;
    };
    accepted.saved_as = Some(name.to_string());
    if let Err(error) = save_pending_files(&pending, &active) {
        tracing::warn!(%error, "could not note the name a received file is saved under");
    }
}

/// Save the queue and the receives under way, which is everything a restart
/// needs to find again.
fn save_pending_files(pending: &[PendingFile], active: &[PendingFile]) -> Result<(), String> {
    let durable: Vec<_> = pending.iter().chain(active).cloned().collect();
    save_json_list(pending_files_path(), &durable)
}

/// An open pairing session: the secret the ticket carries, and when it opened.
/// Held rather than a bare secret so [`PAIRING_TTL`] has something to measure.
pub(crate) struct PairingSession {
    secret: [u8; 32],
    opened: Instant,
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
const MAX_PENDING_FILES_PER_SENDER: usize = 64;

/// Longest MIME type kept from an offer, in bytes. See
/// [`PendingFile::fit_strings`].
const MAX_OFFER_MIME_BYTES: usize = 255;

/// Whether a peer-supplied file name is a single plain path component. The
/// name is joined onto the receiver's download directory by a root daemon, so
/// anything that could climb out of it (`..`, separators of either platform,
/// a drive prefix) or name the directory itself is refused outright.
fn is_safe_file_name(name: &str) -> bool {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(part)), None) if part == name
    )
}

/// Drop the oldest queued offer when `pending` is at `cap`, returning it.
/// Offers are pushed in arrival order, so the oldest is the front.
pub(crate) fn evict_oldest_file(pending: &mut Vec<PendingFile>, cap: usize) -> Option<PendingFile> {
    if pending.len() < cap {
        return None;
    }
    let dropped = pending.remove(0);
    tracing::warn!(
        evicted = dropped.id,
        from = %dropped.from.fmt_short(),
        "pending file-offer queue full; evicted oldest offer"
    );
    Some(dropped)
}

/// Take the queued offer with `id` out of `pending`, if it is still there.
/// Shared by accept and reject. Taking an offer prevents a second accept or
/// reject from racing with its receive; a failed receive puts it back.
pub(crate) fn take_pending(pending: &mut Vec<PendingFile>, id: u64) -> Option<PendingFile> {
    let i = pending.iter().position(|f| f.id == id)?;
    Some(pending.remove(i))
}

/// How long an open pairing session stays open.
///
/// Nothing else closes it. A wrong secret deliberately does not (that was the bug
/// this replaced: any dialer could end the user's pairing window), a successful
/// pair does, and there is no cancel command, so without a deadline `ray pair` on
/// a machine that was then interrupted would leave a standing "sign a DeviceCert
/// for whoever presents these 32 bytes" on a public ALPN until the daemon
/// restarted. The ticket is a QR code people screenshot and paste, so the
/// credential outliving its session by days is the worse failure of the two.
///
/// Five minutes is the scan-it-now window the ticket is for.
pub(crate) const PAIRING_TTL: Duration = Duration::from_secs(300);

fn saved_pair_networks() -> Result<Vec<control::PairNetwork>> {
    Ok(config::load()?
        .networks
        .into_iter()
        .filter_map(|network| {
            network.network_public_key.map(|key| control::PairNetwork {
                name: network.name,
                network_key: key.to_string(),
            })
        })
        .collect())
}

fn authorized_network_sync(
    cert: &control::DeviceCert,
    remote: EndpointId,
    primary: EndpointId,
    revoked: &[EndpointId],
) -> bool {
    cert.verify()
        && cert.device_key == remote
        && cert.user_identity == primary
        && !revoked.contains(&remote)
}

/// Whether two pairing secrets match, in time independent of *where* they differ.
///
/// Hand-rolled rather than a `subtle` dependency for one call site. The
/// accumulate-then-compare shape is what keeps it branch-free: every byte is read
/// on every call, and `black_box` stops the optimizer from noticing it could stop
/// once `diff` is nonzero.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    black_box(diff) == 0
}

/// How long a primary waits, after sending a device its certificate, for the
/// device to confirm it saved it.
const CERTIFICATE_SAVED_TIMEOUT: Duration = Duration::from_secs(10);

/// Wait for the device that was just sent its certificate at `generation` to
/// confirm it saved it (`PairMsg::CertificateSaved`), save that, then close the
/// connection, which the device waits for. Until a device confirms, an unpair
/// request about its earlier pairing still revokes it.
async fn await_certificate_saved(conn: &Connection, device: EndpointId, generation: u64) {
    let confirmation = async {
        let (_send, mut recv) = conn.accept_bi().await?;
        control::recv_framed::<control::PairMsg>(&mut recv).await
    };
    match tokio::time::timeout(CERTIFICATE_SAVED_TIMEOUT, confirmation).await {
        Ok(Ok(control::PairMsg::CertificateSaved { generation: saved })) if saved == generation => {
            if let Err(error) = save_certificate_saved(device, generation) {
                tracing::warn!(device = %device.fmt_short(), error = %format!("{error:#}"), "could not save that the device saved its certificate");
            }
            conn.close(VarInt::from_u32(0), b"saved");
        }
        Ok(Ok(_)) => {
            tracing::warn!(device = %device.fmt_short(), "unexpected message after pairing");
        }
        Ok(Err(error)) => {
            tracing::debug!(device = %device.fmt_short(), error = %format!("{error:#}"), "device did not confirm it saved its certificate");
        }
        Err(_) => {
            tracing::debug!(device = %device.fmt_short(), "timed out waiting for the device to confirm it saved its certificate");
        }
    }
}

/// Outcome of checking a presented pairing secret. Separate from the stored value
/// so the lock is dropped before the (slow) success path runs.
enum PairCheck {
    Accepted,
    Mismatch,
    NoSession,
}

struct FileOfferOutcome {
    offer_id: control::FileOfferId,
    reply: control::FileReply,
    auto_accept: Option<u64>,
}

impl FileOfferOutcome {
    fn declined(offer_id: control::FileOfferId, reason: impl Into<String>) -> Self {
        Self {
            offer_id,
            reply: control::FileReply::Declined {
                reason: reason.into(),
            },
            auto_accept: None,
        }
    }
}

/// How long a `PAIR_ALPN` dialer has to send its request. It sends it as soon
/// as it has connected, so nothing here waits for a person.
const PAIR_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Read the one request a pairing connection carries.
async fn read_pair_request(
    conn: &Connection,
    bound: Duration,
) -> Result<(iroh::endpoint::SendStream, control::PairMsg)> {
    tokio::time::timeout(bound, async {
        let (send, mut recv) = conn.accept_bi().await?;
        let request = control::recv_framed(&mut recv).await?;
        Ok((send, request))
    })
    .await
    .context("the dialer sent no request in time")?
}

pub(crate) struct FileService {
    /// Received file offers awaiting `ray files accept`.
    pub(crate) pending_files: Arc<Mutex<Vec<PendingFile>>>,
    /// Monotonic id source for pending offers.
    file_id_counter: AtomicU64,
    active_files: Arc<Mutex<Vec<PendingFile>>>,
    /// Active pairing secret and when it was opened (set by `start_pairing`,
    /// consumed by a matching pair request, and expired by [`PAIRING_TTL`]).
    pairing_secret: Mutex<Option<PairingSession>>,
    /// This node's transport secret key, used to sign device certs on pairing.
    secret_key: SecretKey,
    /// Foundation handles (endpoint + blob store) for fetching accepted files.
    transport: Arc<Transport>,
    /// The network-owning service, for the own-device auto-accept membership gate.
    registry: Arc<NetworkRegistry>,
    /// Transport-key → user-identity map, to resolve a file sender's owner.
    device_user_map: peers::DeviceUserMap,
    /// In-flight transfers, for progress reporting.
    pub(crate) transfers: Arc<transfers::TransferRegistry>,
    /// Outbound sends awaiting delivery (peer offline, or the offer dial
    /// failed). Flushed on every peer-connected event and by a slow sweep.
    /// Ids come from `file_id_counter`, shared with inbound pending offers.
    outbox: Arc<Mutex<Vec<OutboxEntry>>>,
    /// Peers with a flush in flight, so a burst of connect events (or the
    /// sweep racing a connect) can't deliver the same offer twice, plus each
    /// one's rerun mark so a collapsed trigger is not lost.
    flushing: Arc<FlushMarks>,
    declines: Mutex<Vec<FileDecision>>,
    /// Accepted receives still running, so they can be canceled.
    receives: receive::ActiveReceives,
    /// Bounds how many receives fetch at once.
    receive_slots: tokio::sync::Semaphore,
    /// Timing for retrying an interrupted receive.
    resume: receive::ResumePolicy,
}

impl FileService {
    pub(crate) fn new(
        secret_key: SecretKey,
        transport: Arc<Transport>,
        registry: Arc<NetworkRegistry>,
        device_user_map: peers::DeviceUserMap,
        transfers: Arc<transfers::TransferRegistry>,
    ) -> Self {
        // Reload queued sends from the previous run. Ids and transfer entries
        // are session-local: reassign fresh ones (the transfer re-registers as
        // Offered so provider events find it by hash+peer when the peer pulls).
        let mut queued = load_outbox();
        let ids = AtomicU64::new(1);
        for entry in &mut queued {
            entry.id = ids.fetch_add(1, Ordering::Relaxed);
            entry.transfer_id = transfers.register_send(
                entry.peer,
                entry.filename.clone(),
                entry.size,
                entry.blob_hash.into(),
            );
        }
        let declines = load_declines();
        let pending: Vec<_> = load_pending_files()
            .into_iter()
            .filter(|file| {
                !declines
                    .iter()
                    .any(|entry| entry.peer == file.from && entry.offer_id == file.offer_id)
            })
            .collect();
        // An older daemon saved strings of any length.
        let pending: Vec<_> = pending
            .into_iter()
            .map(|mut file| {
                file.fit_strings();
                file
            })
            .collect();
        // Preserve incoming IDs because receive blob tags are derived from them.
        for file in &pending {
            ids.fetch_max(file.id.saturating_add(1), Ordering::Relaxed);
        }
        Self {
            pending_files: Arc::new(Mutex::new(pending)),
            file_id_counter: ids,
            active_files: Arc::new(Mutex::new(Vec::new())),
            pairing_secret: Mutex::new(None),
            secret_key,
            transport,
            registry,
            device_user_map,
            transfers,
            outbox: Arc::new(Mutex::new(queued)),
            flushing: Arc::new(DashMap::new()),
            declines: Mutex::new(declines),
            receives: Arc::default(),
            receive_slots: receive::receive_slots(),
            resume: receive::ResumePolicy::default(),
        }
    }

    /// `FILES_ALPN`: read a single `FileOffer` and queue it for `ray files`.
    /// Rejects offers whose claimed sender doesn't match the dialing identity.
    /// An idle Android node also checks the current roster before reading an
    /// offer, so unknown endpoints cannot make the phone process file metadata.
    pub(crate) async fn accept_file_offer(self: &Arc<Self>, conn: Connection) {
        let remote_id = conn.remote_id();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if self.transport.is_suspended()
            && self
                .registry
                .resolve_route(IpAddr::V6(derive_ipv6(&remote_id)))
                .is_none()
        {
            conn.close(VarInt::from_u32(0), b"unknown file sender");
            return;
        }
        let exchange = async {
            let (mut send, mut recv) = conn.accept_bi().await?;
            let outcome = match control::recv_msg(&mut recv).await? {
                control::ControlMsg::FileOffer {
                    from,
                    filename,
                    size,
                    mime_type,
                    blob_hash,
                    offer_id,
                } => match self.queue_incoming_offer(
                    remote_id,
                    PendingFile {
                        id: self.file_id_counter.fetch_add(1, Ordering::Relaxed),
                        offer_id,
                        accepted: None,
                        from,
                        filename,
                        size,
                        mime_type,
                        blob_hash: blob_hash.into(),
                    },
                ) {
                    Some(outcome) => outcome,
                    None => {
                        // No reply: a sender takes a decline as final, and
                        // retries an exchange that failed.
                        conn.close(VarInt::from_u32(0), b"file offer queue full");
                        return Ok(None);
                    }
                },
                control::ControlMsg::FileCompleted { offer_id } => {
                    match self
                        .record_remote_outcome(remote_id, offer_id, |t, id| t.finish(id, true))
                    {
                        Ok(()) => FileOfferOutcome {
                            offer_id,
                            reply: control::FileReply::Received,
                            auto_accept: None,
                        },
                        Err(error) => FileOfferOutcome::declined(
                            offer_id,
                            format!("could not save file completion: {error}"),
                        ),
                    }
                }
                control::ControlMsg::FileDeclined { offer_id, reason } => {
                    match self.record_remote_outcome(remote_id, offer_id, |t, id| {
                        t.fail_receive(id, reason)
                    }) {
                        Ok(()) => FileOfferOutcome {
                            offer_id,
                            reply: control::FileReply::Received,
                            auto_accept: None,
                        },
                        Err(error) => FileOfferOutcome::declined(
                            offer_id,
                            format!("could not save file decline: {error}"),
                        ),
                    }
                }
                _ => anyhow::bail!("unexpected file message"),
            };
            control::send_msg(
                &mut send,
                None,
                &control::ControlMsg::FileOfferReply {
                    offer_id: outcome.offer_id,
                    reply: outcome.reply,
                },
            )
            .await?;
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
            anyhow::Ok(outcome.auto_accept)
        };
        match tokio::time::timeout(OFFER_CONNECT_TIMEOUT, exchange).await {
            Ok(Ok(Some(id))) => self.try_auto_accept_file(id).await,
            Ok(Ok(None)) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, peer = %remote_id.fmt_short(), "file exchange failed")
            }
            Err(error) => {
                tracing::warn!(%error, peer = %remote_id.fmt_short(), "file exchange timed out")
            }
        }
    }

    /// `None` when there is no room for the offer now, and the sender should
    /// get no reply.
    fn queue_incoming_offer(
        &self,
        remote: EndpointId,
        mut file: PendingFile,
    ) -> Option<FileOfferOutcome> {
        let offer_id = file.offer_id;
        if file.from != remote {
            return Some(FileOfferOutcome::declined(
                offer_id,
                "file offer sender identity mismatch",
            ));
        }
        if !is_safe_file_name(&file.filename) {
            return Some(FileOfferOutcome::declined(offer_id, "invalid file name"));
        }
        // Cut, not declined: Windows and macOS allow names of 255 characters,
        // which can be more bytes, and the file is saved under a cut name anyway.
        file.fit_strings();
        let trusted = config::load()
            .map(|cfg| cfg.file_auto_accept_peers)
            .unwrap_or_default();
        let decisions = self.declines.lock().unwrap();
        if let Some(decision) = decisions
            .iter()
            .find(|entry| entry.peer == remote && entry.offer_id == offer_id)
        {
            return Some(if decision.accepted {
                FileOfferOutcome {
                    offer_id,
                    reply: control::FileReply::Completed,
                    auto_accept: None,
                }
            } else {
                FileOfferOutcome::declined(offer_id, "recipient declined the file")
            });
        }
        drop(decisions);
        let mut queue = self.pending_files.lock().unwrap();
        if let Some(existing) = queue
            .iter()
            .find(|entry| entry.from == remote && entry.offer_id == offer_id)
        {
            return Some(FileOfferOutcome {
                offer_id,
                reply: control::FileReply::Received,
                auto_accept: Some(existing.id),
            });
        }
        let active = self.active_files.lock().unwrap();
        if active
            .iter()
            .any(|entry| entry.from == remote && entry.offer_id == offer_id)
        {
            return Some(FileOfferOutcome {
                offer_id,
                reply: control::FileReply::Received,
                auto_accept: None,
            });
        }
        let held = queue
            .iter()
            .chain(active.iter())
            .filter(|entry| entry.from == remote)
            .count();
        if held >= MAX_PENDING_FILES_PER_SENDER {
            return None;
        }
        let evicted = if queue.len() + active.len() >= MAX_PENDING_FILES {
            let index = queue
                .iter()
                .position(|entry| !self.is_known_sender(entry.from, &trusted))?;
            Some((index, queue.remove(index)))
        } else {
            None
        };
        let id = file.id;
        queue.push(file);
        if let Err(error) = save_pending_files(&queue, &active) {
            queue.pop();
            if let Some((index, entry)) = evicted {
                queue.insert(index, entry);
            }
            return Some(FileOfferOutcome::declined(
                offer_id,
                format!("could not save file offer: {error}"),
            ));
        }
        if let Some((_, entry)) = evicted {
            tracing::warn!(
                evicted = entry.id,
                from = %entry.from.fmt_short(),
                "file offer queue full; dropped the oldest offer of an unknown sender"
            );
            self.reclaim_blob(blob_tags::recv(&entry.blob_hash, entry.id));
        }
        self.transfers.changed();
        Some(FileOfferOutcome {
            offer_id,
            reply: control::FileReply::Received,
            auto_accept: Some(id),
        })
    }

    /// Whether offers from `from` are protected when the queue is full: it
    /// shares a network with us, is one of our devices, or is `trusted`.
    fn is_known_sender(&self, from: EndpointId, trusted: &[EndpointId]) -> bool {
        trusted.contains(&from)
            || self.is_own_device_sender(from)
            || self.registry.roster_standing(from).known
    }

    /// Whether a file sender resolves to *our own* user identity (a paired
    /// device of ours), the gate for own-device file auto-accept. An unpaired
    /// node uses its endpoint id as its own user identity, so a stranger can
    /// never match. Shared by `try_auto_accept_file` and `list_files`.
    pub(crate) fn is_own_device_sender(&self, from: EndpointId) -> bool {
        self.device_user_map.resolve(&from) == self.registry.own_identity()
    }

    pub(crate) fn should_auto_accept_file(&self, from: EndpointId) -> bool {
        let trusted = config::load()
            .map(|cfg| cfg.file_auto_accept_peers.contains(&from))
            .unwrap_or(false);
        trusted
            || (self.is_own_device_sender(from) && self.registry.member_on_autoaccept_network(from))
    }

    /// Evaluate a newly-queued (or already-pending) file offer against the
    /// trusted-peer or own-device policy. Explicit trust applies to the exact
    /// sender identity. Own devices still require an opted-in shared network.
    /// Leaves the offer queued unless it actually accepts via `accept_file`.
    pub(crate) async fn try_auto_accept_file(self: &Arc<Self>, id: u64) {
        // Peek the offer's sender without consuming the queue entry.
        let from = {
            let pending = self.pending_files.lock().unwrap();
            match pending.iter().find(|f| f.id == id) {
                Some(f) => f.from,
                None => return,
            }
        };

        if !self.should_auto_accept_file(from) {
            return;
        }

        // Placement must be explicitly resolvable (download-dir / download-user /
        // operator). With none configured we do not write as root: leave the
        // offer queued for manual `ray files accept`.
        let (dir, cred) = match resolve_download_target() {
            Some((dir, cred)) => (dir, cred),
            None => {
                tracing::warn!(
                    from = %from.fmt_short(),
                    "auto-accept: no download target configured (set `ray files download-dir` or `download-user`); leaving offer queued"
                );
                return;
            }
        };
        let output = Some(dir.to_string_lossy().into_owned());
        // Root set both the directory and its user (`check_authorized`), so the
        // directory is trusted as configured. Its user may still own part of
        // the path, so a link in it is not (see `receive_dest`).
        let recipient = Recipient {
            owner: cred,
            caller_chose_dir: false,
            #[cfg(windows)]
            caller: WindowsCaller::System,
        };

        // Only the start is awaited: an interrupted receive keeps retrying for
        // hours, and the receive task logs its own outcome.
        match self.begin_receive(id, output, recipient, self.resume).await {
            Ok(_) => tracing::info!(from = %from.fmt_short(), "file auto-accepted"),
            Err(error) => {
                tracing::warn!(from = %from.fmt_short(), %error, "file auto-accept failed");
            }
        }
    }

    /// Fetch a pending file's blob from its sender, write it to disk, and (when a
    /// `peer_cred` is given) hand it to that user. A caller who names `output`
    /// must own that directory unless they are root: the write happens with
    /// the daemon's privileges. Failed receives stay queued with their
    /// downloaded ranges so the destination can retry.
    ///
    /// The embedder entry point, which knows the caller only by uid. On
    /// Windows that identifies nobody, so a named directory is refused there;
    /// IPC goes through [`Self::accept_file_for`] with the pipe's caller.
    ///
    /// Its caller (the Android app) blocks until the receive ends, so it stops
    /// retrying much sooner than a receive nobody waits on
    /// ([`receive::ResumePolicy::for_blocking_call`]). An accept that gives up keeps
    /// what arrived, and accepting again continues from there.
    pub(crate) async fn accept_file(
        self: &Arc<Self>,
        id: u64,
        output: Option<String>,
        peer_cred: Option<(u32, u32)>,
    ) -> OpResult<Done> {
        let recipient = Recipient {
            owner: peer_cred,
            caller_chose_dir: true,
            #[cfg(windows)]
            caller: WindowsCaller::Unknown,
        };
        let policy = self.resume.for_blocking_call();
        self.wait_for_receive(id, output, recipient, policy).await
    }

    /// Like [`Self::accept_file`], but returns once the receive has started.
    /// For the apps, whose provider calls time out long before a large
    /// download ends; they follow it in the transfer list.
    pub(crate) async fn start_accepting_file(
        self: &Arc<Self>,
        id: u64,
        output: Option<String>,
        peer_cred: Option<(u32, u32)>,
    ) -> OpResult<Done> {
        let recipient = Recipient {
            owner: peer_cred,
            caller_chose_dir: true,
            #[cfg(windows)]
            caller: WindowsCaller::Unknown,
        };
        // Dropping the outcome leaves the receive running; it logs the result.
        drop(
            self.begin_receive(id, output, recipient, self.resume)
                .await?,
        );
        Ok(Done(format!(
            "receiving file {id}; see `ray files` for progress"
        )))
    }

    /// Start the receive and wait for its outcome. The receive itself runs
    /// in a task of its own (see [`receive`]), so it continues, and keeps
    /// retrying, if this caller goes away.
    pub(crate) async fn accept_file_for(
        self: &Arc<Self>,
        id: u64,
        output: Option<String>,
        recipient: Recipient,
    ) -> OpResult<Done> {
        self.wait_for_receive(id, output, recipient, self.resume)
            .await
    }

    async fn wait_for_receive(
        self: &Arc<Self>,
        id: u64,
        output: Option<String>,
        recipient: Recipient,
        policy: receive::ResumePolicy,
    ) -> OpResult<Done> {
        let outcome = self.begin_receive(id, output, recipient, policy).await?;
        outcome
            .await
            .unwrap_or_else(|_| op_err("the receive stopped before reporting a result"))
    }

    /// `ray pair list`: enumerate this user's other paired devices as roster
    /// members sharing our `user_identity` but a different device id.
    pub(crate) fn list_paired_devices(&self) -> IpcMessage {
        let own_user = self.registry.own_identity();
        let own_device = self.transport.endpoint.id();
        let mut by_device: HashMap<EndpointId, (Option<String>, Vec<String>)> = HashMap::new();
        for entry in self.registry.networks.iter() {
            let net_name = entry.key().clone();
            let roster = entry.value().state.read().unwrap().roster();
            for m in roster {
                if m.user_identity == Some(own_user)
                    && m.identity != own_user
                    && m.identity != own_device
                {
                    let e = by_device
                        .entry(m.identity)
                        .or_insert_with(|| (m.hostname.clone(), Vec::new()));
                    if e.0.is_none() {
                        e.0 = m.hostname.clone();
                    }
                    e.1.push(net_name.clone());
                }
            }
        }
        let devices = by_device
            .into_iter()
            .map(|(device_id, (hostname, mut networks))| {
                networks.sort();
                networks.dedup();
                ipc::PairedDeviceInfo {
                    device_id,
                    short_id: device_id.fmt_short().to_string(),
                    hostname,
                    networks,
                }
            })
            .collect();
        IpcMessage::PairedDevices { devices }
    }

    /// Add a file to the blob store and offer it to a peer over `FILES_ALPN`.
    /// The read happens daemon-side, so this only works for paths the daemon
    /// itself can see; IPC clients use `send_file_fd`. Kept for in-process
    /// callers (ray-mobile), where daemon and app share one privilege domain.
    pub(crate) async fn send_file(self: &Arc<Self>, path: &str, peer: &str) -> OpResult<Done> {
        self.send_file_named(path, None, peer).await
    }

    pub(crate) async fn send_file_named(
        self: &Arc<Self>,
        path: &str,
        requested_filename: Option<&str>,
        peer: &str,
    ) -> OpResult<Done> {
        let file_path = Path::new(path);
        // Same guard the fd path applies: a FIFO or a character device would
        // stall or balloon the import.
        match std::fs::metadata(file_path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return op_err(format!("not a regular file: '{}'", file_path.display())),
            Err(e) => return op_err(format!("cannot read '{}': {e}", file_path.display())),
        };
        let filename = requested_filename
            .and_then(|name| Path::new(name).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| {
                file_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "file".to_string());

        let peer_id = match self.registry.resolve_peer_flexible(peer).await {
            Some(id) => id,
            None => return op_err(format!("unknown peer '{peer}'")),
        };
        // `add_path` streams the file into the blob store a chunk at a time (and
        // reflinks instead of copying where the filesystem supports it). Reading
        // the whole file into a `Vec` first, as this used to, meant peak memory of
        // one full file per concurrent send, which is what killed the Android app
        // on large videos.
        let temp = match self
            .transport
            .blob_store
            .blobs()
            .add_path(file_path)
            .temp_tag()
            .await
        {
            Ok(t) => t,
            Err(e) => return op_err(format!("blob store error: {e}")),
        };
        self.queue_offer(peer_id, peer, filename, temp).await
    }

    /// `send_file` for a descriptor received over IPC (`SendFileFd`): the
    /// client opened the file with its own privileges, the daemon never
    /// resolves a path. This is what lets `ray send` reach TCC-protected
    /// folders on macOS and files the daemon can't read but the caller can.
    #[cfg(unix)]
    pub(crate) async fn send_file_fd(
        self: &Arc<Self>,
        fd: OwnedFd,
        filename: &str,
        peer: &str,
    ) -> OpResult<Done> {
        let file = File::from(fd);
        // fstat before reading: an fd is attacker-chosen input, and reading a
        // FIFO or a device (/dev/zero) here would stall or balloon the daemon.
        match file.metadata() {
            Ok(m) if m.is_file() => {}
            Ok(_) => return op_err("not a regular file"),
            Err(e) => return op_err(format!("cannot stat file: {e}")),
        };
        // The client names the file; keep only the basename so a hostile
        // client can't smuggle path components into the offer.
        let filename = Path::new(filename)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());

        let peer_id = match self.registry.resolve_peer_flexible(peer).await {
            Some(id) => id,
            None => return op_err(format!("unknown peer '{peer}'")),
        };
        // There is no path to hand `add_path` here, only the caller's fd, so feed
        // the store a chunk stream off the descriptor. Same reason as the path
        // case: `read_to_end` into a `Vec` put the whole file in RAM.
        let chunks = ReaderStream::new(tokio::fs::File::from_std(file));
        let temp = match self
            .transport
            .blob_store
            .blobs()
            .add_stream(chunks)
            .await
            .temp_tag()
            .await
        {
            Ok(t) => t,
            Err(e) => return op_err(format!("blob store error: {e}")),
        };
        self.queue_offer(peer_id, peer, filename, temp).await
    }

    /// Shared tail of the send flow: pin the imported blob with a durable tag,
    /// queue the offer, and reply immediately. Delivery is asynchronous: a
    /// background flush attempts it right away, and the outbox re-flushes
    /// whenever a mesh connection to the peer comes up, so a send to an offline
    /// peer parks here instead of making the caller wait on an unbounded dial.
    ///
    /// `temp` is the import's temp tag. It keeps the blob alive only as long as
    /// it is held, so its durable per-offer tag has to be in place
    /// before it drops at the end of this function. The sender's copy is
    /// reclaimed when the peer finishes pulling it (see `note_send_completed`),
    /// not here: the offer can sit undelivered for days, and the bytes have to
    /// outlive that wait.
    async fn queue_offer(
        self: &Arc<Self>,
        peer_id: EndpointId,
        peer: &str,
        filename: String,
        temp: iroh_blobs::api::TempTag,
    ) -> OpResult<Done> {
        if self.outbox.lock().unwrap().len() >= MAX_PENDING_FILES {
            return op_err("file send queue is full; cancel a pending send first");
        }
        let hash = temp.hash();
        let offer_id = control::FileOfferId::new();
        let blob_tag = blob_tags::send_offer(&hash, &peer_id, offer_id);
        if let Err(e) = self.tag_blob(blob_tag.clone(), temp).await {
            return op_err(e);
        }
        // The size of what was imported: the file may have changed since the
        // caller opened it, and the receiver refuses any other size.
        let size = match self.transport.blob_store.blobs().status(hash).await {
            Ok(BlobStatus::Complete { size }) => size,
            status => {
                self.reclaim_blob(blob_tag);
                return op_err(format!(
                    "blob store error: import is not complete: {status:?}"
                ));
            }
        };

        // Register the transfer now, before the peer can possibly learn the hash:
        // it is only after the import above that the blob exists to be pulled,
        // and on auto-accept the receiver can fetch the entire blob the moment
        // the offer lands, so every provider event (Started/Progress/Completed)
        // must find the entry already registered.
        let transfer_id = self
            .transfers
            .register_send(peer_id, filename.clone(), size, hash);

        let entry = OutboxEntry {
            offer_id,
            delivered: false,
            blob_tag: Some(blob_tag.clone()),
            transfer_id,
            id: self.file_id_counter.fetch_add(1, Ordering::Relaxed),
            offering: false,
            peer: peer_id,
            filename: filename.clone(),
            size,
            blob_hash: hash.into(),
        };
        let offer_id = entry.offer_id;
        {
            let mut outbox = self.outbox.lock().unwrap();
            if outbox.len() >= MAX_PENDING_FILES {
                drop(outbox);
                self.transfers.finish(transfer_id, false);
                self.reclaim_blob(blob_tag);
                return op_err("file send queue is full; cancel a pending send first");
            }
            outbox.push(entry);
        }
        if let Err(error) = self.persist_outbox() {
            self.outbox
                .lock()
                .unwrap()
                .retain(|entry| entry.offer_id != offer_id);
            self.transfers.finish(transfer_id, false);
            self.reclaim_blob(blob_tag);
            return op_err(format!("could not save queued file offer: {error}"));
        }

        // Kick delivery in the background either way: even a peer with no live
        // mesh connection may be dialable (fresh mDNS discovery, say), and the
        // attempt is bounded by OFFER_CONNECT_TIMEOUT.
        let svc = Arc::clone(self);
        tokio::spawn(async move { svc.flush_outbox_for(peer_id).await });

        let message = if self.peer_connected(peer_id) {
            format!("sending {} ({}) to {}", filename, format_size(size), peer)
        } else {
            format!(
                "queued {} ({}) for {}; it delivers when the peer comes online (see `ray files`)",
                filename,
                format_size(size),
                peer
            )
        };
        Ok(Done(message))
    }

    /// The peer finished pulling a blob we offered it: our copy has done its job,
    /// so drop this send's tag and let GC reclaim the bytes if nothing else
    /// points at them. Driven by the provider's `Completed` event, which is the
    /// blob-read completion signal. Cached receives confirm by offer identity.
    ///
    /// Not called on an aborted pull: keep the bytes for the receiver's retry.
    pub(crate) fn note_send_completed(self: &Arc<Self>, hash: iroh_blobs::Hash, peer: EndpointId) {
        let removed = {
            let mut entries = self.outbox.lock().unwrap();
            entries
                .iter()
                .position(|entry| {
                    entry.blob_tag.is_none()
                        && entry.peer == peer
                        && iroh_blobs::Hash::from(entry.blob_hash) == hash
                })
                .map(|index| entries.remove(index))
        };
        self.save_outbox();
        if let Some(entry) = removed {
            self.reclaim_send(&entry);
        }
    }

    fn reclaim_send(&self, entry: &OutboxEntry) {
        if let Some(tag) = &entry.blob_tag {
            self.reclaim_blob(tag.clone());
        } else {
            self.reclaim_send_if_unused(entry.blob_hash.into(), entry.peer);
        }
    }

    fn reclaim_send_if_unused(&self, hash: iroh_blobs::Hash, peer: EndpointId) {
        if !self
            .outbox
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.peer == peer && iroh_blobs::Hash::from(entry.blob_hash) == hash)
        {
            self.reclaim_blob(blob_tags::send(&hash, &peer));
        }
    }

    /// The recipient settled `offer_id` (completed or declined it): drop the
    /// send from the outbox and end its transfer with `finish`. A failed save
    /// puts the send back.
    fn record_remote_outcome(
        &self,
        peer: EndpointId,
        offer_id: control::FileOfferId,
        finish: impl FnOnce(&transfers::TransferRegistry, u64),
    ) -> Result<(), String> {
        let removed = {
            let mut entries = self.outbox.lock().unwrap();
            entries
                .iter()
                .position(|entry| entry.peer == peer && entry.offer_id == offer_id)
                .map(|index| entries.remove(index))
        };
        if let Some(entry) = removed {
            if let Err(error) = self.persist_outbox() {
                self.outbox.lock().unwrap().push(entry);
                return Err(error);
            }
            finish(&self.transfers, entry.transfer_id);
            self.reclaim_send(&entry);
        }
        Ok(())
    }

    /// Distinct peers with queued sends that hold a live mesh connection right
    /// now: the periodic sweep's work list (it never dials offline peers).
    pub(crate) fn outbox_peers(&self) -> Vec<EndpointId> {
        let mut peers: Vec<EndpointId> =
            self.outbox.lock().unwrap().iter().map(|e| e.peer).collect();
        peers.extend(
            self.declines
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| !entry.delivered)
                .map(|entry| entry.peer),
        );
        peers.sort();
        peers.dedup();
        peers.retain(|p| self.peer_connected(*p));
        peers
    }

    /// True when any shared network holds a live mesh connection to `peer`.
    fn peer_connected(&self, peer: EndpointId) -> bool {
        self.registry.networks.iter().any(|entry| {
            self.registry
                .peers
                .peers_for_network_with_conn(entry.key())
                .iter()
                .any(|(pid, _, _)| *pid == peer)
        })
    }

    /// Deliver every queued offer for `peer`, stopping at the first failure
    /// (the next peer-connected event or sweep retries). Called from the
    /// mesh-connection hook, the enqueue path, and the periodic sweep; the
    /// `flushing` guard collapses concurrent triggers so an offer can't be
    /// delivered twice.
    ///
    /// A collapsed trigger marks the running pass for a rerun, and the pass
    /// re-reads the outbox before releasing the peer, so an offer queued
    /// mid-pass is always attempted. Only triggers set the mark, never a
    /// failed delivery, so reruns are bounded by real events (sends,
    /// connects, sweeps) and a failing peer costs at most one extra pass per
    /// pass, however many triggers piled up behind it.
    pub(crate) async fn flush_outbox_for(self: Arc<Self>, peer: EndpointId) {
        let Some(mut guard) = FlushGuard::acquire(&self.flushing, peer) else {
            return;
        };
        loop {
            self.flush_pass(peer).await;
            if guard.release_unless_rerun() {
                return;
            }
        }
    }

    /// One pass over `peer`'s queued offers and undelivered decisions, as
    /// they stand when it starts.
    async fn flush_pass(&self, peer: EndpointId) {
        let entries: Vec<_> = self
            .outbox
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.peer == peer && !entry.delivered)
            .cloned()
            .collect();
        for entry in entries {
            // Upgraded outbox entries receive a new identity on load. Save it
            // before sending so a lost receipt and restart reuse that identity.
            if let Err(error) = self.persist_outbox() {
                tracing::warn!(%error, "could not save file offer before delivery");
                break;
            }
            // The pass works on a copy, and the send may have been canceled
            // since it was taken.
            if !self.set_offering(entry.offer_id, true) {
                continue;
            }
            let delivery = self.deliver_offer(&entry).await;
            self.set_offering(entry.offer_id, false);
            match delivery {
                Ok(control::FileReply::Received) => {
                    if let Some(queued) = self
                        .outbox
                        .lock()
                        .unwrap()
                        .iter_mut()
                        .find(|queued| queued.offer_id == entry.offer_id)
                    {
                        queued.delivered = true;
                    }
                    self.save_outbox();
                    self.transfers.changed();
                }
                Ok(control::FileReply::Completed) => {
                    if let Err(error) =
                        self.record_remote_outcome(peer, entry.offer_id, |t, id| t.finish(id, true))
                    {
                        tracing::warn!(%error, "could not save completed send");
                        break;
                    }
                }
                Ok(control::FileReply::Declined { reason }) => {
                    if let Err(error) = self.record_remote_outcome(peer, entry.offer_id, |t, id| {
                        t.fail_receive(id, reason)
                    }) {
                        tracing::warn!(%error, "could not save declined send");
                        break;
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, peer = %peer.fmt_short(), "file offer delivery failed; will retry");
                    break;
                }
            }
        }
        let declines: Vec<_> = self
            .declines
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.peer == peer && !entry.delivered)
            .cloned()
            .collect();
        for entry in declines {
            let msg = if entry.accepted {
                control::ControlMsg::FileCompleted {
                    offer_id: entry.offer_id,
                }
            } else {
                control::ControlMsg::FileDeclined {
                    offer_id: entry.offer_id,
                    reason: "recipient declined the file".into(),
                }
            };
            match self.exchange_file_message(peer, entry.offer_id, &msg).await {
                Ok(control::FileReply::Received) => {
                    if let Some(queued) = self
                        .declines
                        .lock()
                        .unwrap()
                        .iter_mut()
                        .find(|queued| queued.peer == peer && queued.offer_id == entry.offer_id)
                    {
                        queued.delivered = true;
                    }
                    if let Err(error) = self.save_declines() {
                        tracing::warn!(%error, "could not persist file decline delivery");
                    }
                }
                result => {
                    tracing::debug!(?result, peer = %peer.fmt_short(), "file decline delivery failed; will retry");
                    break;
                }
            }
        }
    }

    /// Mark the queued send `offer_id`. `false` when it is no longer queued.
    fn set_offering(&self, offer_id: control::FileOfferId, offering: bool) -> bool {
        let mut outbox = self.outbox.lock().unwrap();
        let queued = outbox.iter_mut().find(|entry| entry.offer_id == offer_id);
        queued.map(|entry| entry.offering = offering).is_some()
    }

    /// One bounded delivery attempt: dial `FILES_ALPN`, send the offer, wait
    /// for the peer to read it. The transfer entry stays Offered afterwards;
    /// the peer pulling the blob is what moves it (provider events).
    async fn deliver_offer(&self, entry: &OutboxEntry) -> Result<control::FileReply, String> {
        let msg = control::ControlMsg::FileOffer {
            from: self.transport.endpoint.id(),
            filename: entry.filename.clone(),
            size: entry.size,
            mime_type: guess_mime_type(&entry.filename),
            blob_hash: entry.blob_hash,
            offer_id: entry.offer_id,
        };
        self.exchange_file_message(entry.peer, entry.offer_id, &msg)
            .await
    }

    async fn exchange_file_message(
        &self,
        peer: EndpointId,
        offer_id: control::FileOfferId,
        msg: &control::ControlMsg,
    ) -> Result<control::FileReply, String> {
        tokio::time::timeout(
            OFFER_CONNECT_TIMEOUT,
            self.exchange_file_message_inner(peer, offer_id, msg),
        )
        .await
        .map_err(|_| "file exchange timed out".to_string())?
    }

    async fn exchange_file_message_inner(
        &self,
        peer: EndpointId,
        offer_id: control::FileOfferId,
        msg: &control::ControlMsg,
    ) -> Result<control::FileReply, String> {
        let conn = match transport::connect_to_peer_with_alpn(
            &self.transport.endpoint,
            peer,
            transport::FILES_ALPN,
        )
        .await
        {
            Ok(conn) => conn,
            Err(error) if transport::is_alpn_mismatch(&format!("{error:#}")) => {
                return Ok(control::FileReply::Declined {
                    reason: "peer uses an incompatible file protocol; update the peer".into(),
                });
            }
            Err(error) => return Err(format!("connect failed: {error}")),
        };
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("failed to open stream: {e}"))?;
        // File offers ride the separate FILES_ALPN, not the mesh demux, so they
        // carry no network scope.
        control::send_msg(&mut send, None, msg)
            .await
            .map_err(|e| format!("failed to send offer: {e}"))?;
        let response = control::recv_msg(&mut recv)
            .await
            .map_err(|error| format!("failed to read file reply: {error}"))?;
        match response {
            control::ControlMsg::FileOfferReply {
                offer_id: reply_id,
                reply,
            } if reply_id == offer_id => {
                conn.close(VarInt::from_u32(0), b"file reply received");
                Ok(reply)
            }
            _ => Err("unexpected file reply".to_string()),
        }
    }

    /// `ray files cancel <id>`: drop a send that the peer has not confirmed.
    pub(crate) fn cancel_send(&self, id: u64) -> OpResult<Done> {
        let removed = {
            let mut outbox = self.outbox.lock().unwrap();
            let i = outbox.iter().position(|e| e.id == id);
            i.map(|i| outbox.remove(i))
        };
        match removed {
            Some(entry) => {
                self.transfers.finish(entry.transfer_id, false);
                self.save_outbox();
                self.reclaim_send(&entry);
                let (kind, note) = if entry.delivered {
                    ("send", "; the peer already has the offer")
                } else {
                    ("queued send", in_flight_note(&entry))
                };
                Ok(Done(format!(
                    "canceled {kind} of {} to {}{note}",
                    entry.filename,
                    entry.peer.fmt_short()
                )))
            }
            None => op_err(format!("no queued send with id {id}")),
        }
    }

    /// Cancel an outgoing transfer after its offer was delivered. A packet
    /// already in flight may finish, but this transfer cannot be revived and
    /// the local blob is released for GC.
    ///
    /// For a receive, stops the fetch and any pending retry. The offer goes
    /// back to the queue with what was downloaded, to accept or reject later.
    pub(crate) fn cancel_transfer(&self, id: u64) -> OpResult<Done> {
        if let Some(cancel) = self.receives.lock().unwrap().get(&id) {
            cancel.cancel();
            return Ok(Done(format!(
                "canceled file transfer {id}; the offer stays in `ray files`"
            )));
        }
        match self.transfers.cancel(id) {
            Some((hash, peer)) => {
                let removed = {
                    let mut outbox = self.outbox.lock().unwrap();
                    outbox
                        .iter()
                        .position(|entry| entry.transfer_id == id)
                        .map(|index| outbox.remove(index))
                };
                self.save_outbox();
                let mut note = "";
                if let Some(entry) = removed {
                    note = in_flight_note(&entry);
                    self.reclaim_send(&entry);
                } else {
                    self.reclaim_send_if_unused(hash, peer);
                }
                Ok(Done(format!("canceled file transfer {id}{note}")))
            }
            None => op_err(format!("no active transfer with id {id}")),
        }
    }

    /// Persist the outbox (atomic write via `config::write_file`). Filenames
    /// and peers are not secrets in the config-dir threat model, but keep the
    /// file root-only like the rest of the daemon state.
    fn save_outbox(&self) {
        if let Err(error) = self.persist_outbox() {
            tracing::warn!(%error, "could not persist file send outbox");
        }
    }

    fn persist_outbox(&self) -> Result<(), String> {
        let entries = self.outbox.lock().unwrap();
        save_json_list(outbox_path(), &entries)
    }

    /// List pending file offers awaiting `ray files accept`, tagging each with
    /// whether it came from one of our own paired devices.
    pub(crate) fn list_files(&self) -> FileQueues {
        let pending = self.pending_files.lock().unwrap();
        let files = pending
            .iter()
            .map(|f| ipc::PendingFileInfo {
                id: f.id,
                from: f.from.fmt_short().to_string(),
                filename: f.filename.clone(),
                size: f.size,
                mime_type: f.mime_type.clone(),
                own_device: self.is_own_device_sender(f.from),
            })
            .collect();
        let listed = self.transfers.list();
        // A delivered send is listed with the transfers while its transfer is
        // live. After that only this list shows it, until the peer confirms.
        let live: HashSet<u64> = listed
            .iter()
            .filter(|t| {
                matches!(
                    t.state,
                    transfers::TransferState::Offered | transfers::TransferState::Transferring
                )
            })
            .map(|t| t.id)
            .collect();
        let transfers = listed
            .into_iter()
            .map(|t| ipc::TransferFileInfo {
                id: t.id,
                outgoing: t.outgoing,
                peer: t.peer,
                filename: t.filename,
                size: t.size,
                transferred: t.transferred,
                state: match t.state {
                    transfers::TransferState::Offered => ipc::TransferFileState::Offered,
                    transfers::TransferState::Transferring => ipc::TransferFileState::Transferring,
                    transfers::TransferState::Done => ipc::TransferFileState::Done,
                    transfers::TransferState::Failed => ipc::TransferFileState::Failed,
                },
                destination: t.destination,
                error: t.error,
            })
            .collect();
        let outbox = self
            .outbox
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| !entry.delivered || !live.contains(&entry.transfer_id))
            .map(|e| ipc::OutboxFileInfo {
                id: e.id,
                peer: e.peer.fmt_short().to_string(),
                filename: e.filename.clone(),
                size: e.size,
            })
            .collect();
        FileQueues {
            incoming: files,
            outbox,
            transfers,
        }
    }

    /// Decline a pending file offer: drop it from the queue without fetching the
    /// blob. Release any data retained from an unsuccessful receive.
    pub(crate) fn reject_file(self: &Arc<Self>, id: u64) -> OpResult<Done> {
        let mut pending = self.pending_files.lock().unwrap();
        let Some(file) = pending.iter().find(|file| file.id == id) else {
            return op_err(format!("no pending file with id {id}"));
        };
        if let Err(error) = self.record_decision(file, false) {
            return op_err(format!("could not save file decline: {error}"));
        }
        let file =
            take_pending(&mut pending, id).expect("the offer remains locked until it is taken");
        let active = self.active_files.lock().unwrap();
        if let Err(error) = save_pending_files(&pending, &active) {
            tracing::warn!(%error, "could not persist removed incoming file");
        }
        drop(active);
        drop(pending);
        self.reclaim_blob(blob_tags::recv(&file.blob_hash, file.id));
        self.transfers.changed();
        let service = Arc::clone(self);
        let peer = file.from;
        tokio::spawn(async move { service.flush_outbox_for(peer).await });
        Ok(Done(format!(
            "declined {} from {}",
            file.filename,
            peer.fmt_short()
        )))
    }

    fn record_completed_offer(&self, file: &PendingFile) -> Result<(), String> {
        self.record_decision(file, true)
    }

    /// Queue the decision on `file` for its sender and save it. A full queue
    /// drops a delivered decision, or else the oldest one: a sender that never
    /// comes back must not stop later decisions. A failed save takes the new
    /// decision back out.
    fn record_decision(&self, file: &PendingFile, accepted: bool) -> Result<(), String> {
        {
            let mut decisions = self.declines.lock().unwrap();
            if decisions.len() >= MAX_PENDING_FILES {
                let index = decisions
                    .iter()
                    .position(|entry| entry.delivered)
                    .unwrap_or(0);
                decisions.remove(index);
            }
            decisions.push(FileDecision {
                peer: file.from,
                offer_id: file.offer_id,
                accepted,
                delivered: false,
            });
        }
        if let Err(error) = self.save_declines() {
            self.declines
                .lock()
                .unwrap()
                .retain(|entry| entry.peer != file.from || entry.offer_id != file.offer_id);
            return Err(error);
        }
        Ok(())
    }

    fn save_declines(&self) -> Result<(), String> {
        let entries = self.declines.lock().unwrap();
        save_json_list(decline_path(), &entries)
    }

    /// Sweep the queued file offers, accepting any that now qualify. Called
    /// after a peer is trusted or own-device auto-accept is enabled, so earlier
    /// offers do not wait for the sender to retry.
    pub(crate) async fn drain_auto_acceptable(self: &Arc<Self>) {
        let ids: Vec<u64> = self
            .pending_files
            .lock()
            .unwrap()
            .iter()
            .map(|f| f.id)
            .collect();
        for id in ids {
            self.try_auto_accept_file(id).await;
        }
    }

    /// Mint a pairing ticket for this device. Only a primary (holding no cert of
    /// its own) may mint device certs; a secondary is refused so a new device
    /// can't be bound to the wrong identity.
    pub(crate) fn start_pairing(&self) -> OpResult<String> {
        if self.registry.current_device_cert().is_some() {
            return op_err(
                "this device is already paired; add new devices from your primary device",
            );
        }

        let secret: [u8; 32] = rand::random();

        let endpoint_id = self.transport.endpoint.id();
        let ticket = control::encode_pairing_ticket(endpoint_id, &secret);

        *self.pairing_secret.lock().unwrap() = Some(PairingSession {
            secret,
            opened: Instant::now(),
        });

        tracing::info!("pairing session opened; awaiting a secondary to scan the ticket");
        Ok(ticket)
    }

    /// `PAIR_ALPN`: complete a device-pairing handshake. Verifies the dialer's
    /// secret against the active pairing session and, on match, signs and returns
    /// a `DeviceCert` binding the new device key to our identity. Also answers a
    /// paired device's network list request and, over version 3 only, its
    /// unpair request.
    pub(crate) async fn accept_pair_request(&self, conn: Connection) {
        let remote_id = conn.remote_id();
        match read_pair_request(&conn, PAIR_REQUEST_TIMEOUT).await {
            Ok((mut send, request)) => {
                match request {
                    control::PairMsg::Request {
                        secret,
                        device_pubkey,
                    } => {
                        // Certify the key that actually dialed us. The client
                        // always sends its own endpoint id here (`mesh/files.rs`),
                        // so requiring it costs nothing and removes the question
                        // of what a cert for a third key would mean if a ticket
                        // were ever relayed.
                        if device_pubkey != remote_id {
                            tracing::warn!(
                                claimed = %device_pubkey.fmt_short(),
                                actual = %remote_id.fmt_short(),
                                "pair request asks to certify a different key; refusing"
                            );
                            return;
                        }
                        // Compare against the stored pairing secret and consume
                        // it only on a match, both under one lock. Taking it
                        // first meant any dialer that sent the wrong bytes (or
                        // garbage) closed the user's pairing window from across
                        // the internet: the ticket names our endpoint and nothing
                        // else gates this ALPN.
                        //
                        // Leaving the secret in place on a mismatch is what makes
                        // the comparison's timing matter, so it is constant-time.
                        // A wrong guess no longer ends the session, so guesses are
                        // now unlimited for as long as the window is open, and an
                        // early-exiting `==` over 32 bytes would answer how much
                        // of the prefix was right.
                        let check = {
                            let mut held = self.pairing_secret.lock().unwrap();
                            match held.as_ref() {
                                // Expired: clear it on the way past, so the state
                                // does not outlive the window the user opened.
                                Some(s) if s.opened.elapsed() >= PAIRING_TTL => {
                                    held.take();
                                    PairCheck::NoSession
                                }
                                Some(s) if ct_eq(&s.secret, &secret) => {
                                    held.take();
                                    PairCheck::Accepted
                                }
                                // Keep the window open for the real device.
                                Some(_) => PairCheck::Mismatch,
                                None => PairCheck::NoSession,
                            }
                        };
                        match check {
                            PairCheck::Accepted => {
                                if let Err(error) = self
                                    .registry
                                    .remember_independent_paired_device(device_pubkey)
                                {
                                    tracing::warn!(%error, "could not record existing memberships before pairing");
                                    return;
                                }
                                // The pairing's generation, one above the device's
                                // last, saved before it gets the cert signed at it,
                                // in the same write that ends the notices `ray
                                // unpair` left it. A notice or request about an
                                // earlier pairing names a lower generation, so
                                // neither undoes this one if it is acted on late.
                                // A deliberate (re-)pair also re-authorizes this
                                // device first, clearing any nullifier for it
                                // (durable seed + every coordinated blob) with
                                // the records published: the device joins the
                                // networks shared below at once, and a record
                                // still nullifying it would end the new pairing.
                                let generation = match self
                                    .registry
                                    .save_new_pairing(device_pubkey)
                                    .await
                                {
                                    Ok(generation) => generation,
                                    Err(message) => {
                                        tracing::warn!(device = %device_pubkey.fmt_short(), %message, "could not save the pairing; refusing it");
                                        conn.close(
                                            VarInt::from_u32(0),
                                            b"the primary could not save the pairing; pair again",
                                        );
                                        return;
                                    }
                                };
                                // Sign the device's public key
                                // Share our saved networks so the new device can auto-join them. Only
                                // networks with a known public key (skips freshly created, unsynced ones).
                                let networks = saved_pair_networks().unwrap_or_default();
                                let cert = control::DeviceCert::create(
                                    &self.secret_key,
                                    &device_pubkey,
                                    generation,
                                );
                                let response = control::PairMsg::Response { cert, networks };
                                if let Err(e) = control::send_framed(&mut send, &response).await {
                                    tracing::warn!(error = %e, "failed to send pair response");
                                    return;
                                }
                                // Flush before the connection drops: finish the stream and wait
                                // (briefly) for the joiner to close. Returning here drops `conn`,
                                // which RSTs the stream: without this the joiner often sees
                                // "connection lost" and never receives the cert even though we
                                // logged success below.
                                let _ = send.finish();
                                // A device on version 3 confirms once the cert is
                                // saved, which is what makes a request about its
                                // earlier pairing obsolete.
                                if conn.alpn() == PAIR_ALPN {
                                    await_certificate_saved(&conn, device_pubkey, generation).await;
                                }
                                let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                                    .await;
                                tracing::info!(device = %device_pubkey.fmt_short(), "device paired successfully");
                            }
                            PairCheck::Mismatch => {
                                tracing::warn!(peer = %remote_id.fmt_short(), "pairing secret mismatch");
                            }
                            PairCheck::NoSession => {
                                tracing::warn!(peer = %remote_id.fmt_short(), "no pairing session active");
                            }
                        }
                    }
                    control::PairMsg::NetworkListRequest { cert } => {
                        let Ok(cfg) = config::load() else {
                            return;
                        };
                        if !authorized_network_sync(
                            &cert,
                            remote_id,
                            self.transport.endpoint.id(),
                            &config::revoked_device_ids(&cfg),
                        ) {
                            tracing::warn!(device = %remote_id.fmt_short(), "refused paired network sync");
                            return;
                        }
                        let Ok(networks) = saved_pair_networks() else {
                            return;
                        };
                        let response = control::PairMsg::NetworkListResponse { networks };
                        if control::send_framed(&mut send, &response).await.is_ok() {
                            let _ = send.finish();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
                        }
                    }
                    control::PairMsg::UnpairRequest { cert } => {
                        // New in version 3; a version 2 peer never sends it.
                        if conn.alpn() != PAIR_ALPN {
                            tracing::warn!(device = %remote_id.fmt_short(), "unpair request over pairing version 2; ignoring");
                            return;
                        }
                        // The certificate is the evidence of the pairing, checked in
                        // place of the rosters, which a device that left its
                        // networks is no longer on: it must be ours, and for the
                        // key that dialed.
                        if !cert.verify()
                            || cert.user_identity != self.transport.endpoint.id()
                            || cert.device_key != remote_id
                        {
                            tracing::warn!(device = %remote_id.fmt_short(), "refused unpair request without a certificate we issued to it");
                            return;
                        }
                        // Answered only once the revocation is saved, and again
                        // when it already was, so a lost answer is safe to ask for.
                        // A pairing the device has replaced since, and confirmed
                        // the replacement of, is answered without a revocation,
                        // which would end the new one.
                        match self
                            .registry
                            .record_unpair(remote_id, cert.generation)
                            .await
                        {
                            Ok(true) => {
                                tracing::info!(device = %remote_id.fmt_short(), "recorded unpair requested by the device");
                            }
                            Ok(false) => {
                                tracing::info!(device = %remote_id.fmt_short(), "unpair request for a pairing the device has since replaced; nothing to revoke");
                            }
                            Err(error) => {
                                tracing::warn!(device = %remote_id.fmt_short(), %error, "could not record unpair request");
                                return;
                            }
                        }
                        if control::send_framed(&mut send, &control::PairMsg::UnpairRecorded)
                            .await
                            .is_ok()
                        {
                            let _ = send.finish();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
                        }
                    }
                    _ => {
                        tracing::warn!(peer = %remote_id.fmt_short(), "unexpected pair message type");
                    }
                }
            }
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), peer = %remote_id.fmt_short(), "failed to read pair request");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_blobs::Hash;
    use std::time::Instant;

    pub(super) async fn file_service(endpoint: Endpoint, dir: &Path) -> Arc<FileService> {
        let store = FsStore::load(dir).await.unwrap();
        let registry = crate::daemon::accept_handler_tests::sample_registry(
            endpoint.clone(),
            IrohIdentityProvider::new(endpoint.id()),
            store,
        );
        Arc::new(FileService::new(
            SecretKey::generate(),
            Arc::clone(&registry.transport),
            registry,
            peers::DeviceUserMap::new(),
            Arc::new(transfers::TransferRegistry::new()),
        ))
    }

    pub(super) async fn file_endpoint(
        lookup: iroh::address_lookup::memory::MemoryLookup,
    ) -> Endpoint {
        Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![transport::FILES_ALPN.to_vec()])
            .relay_mode(iroh::RelayMode::Disabled)
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap()
    }

    fn outgoing(service: &FileService, peer: EndpointId, seed: u8) -> OutboxEntry {
        let hash = blake3::hash(b"payload");
        OutboxEntry {
            id: u64::from(seed),
            offer_id: control::FileOfferId([seed; 32]),
            delivered: false,
            offering: false,
            blob_tag: None,
            transfer_id: service
                .transfers
                .register_send(peer, "file.bin".into(), 7, hash.into()),
            peer,
            filename: "file.bin".into(),
            size: 7,
            blob_hash: hash,
        }
    }

    #[tokio::test]
    async fn file_receipt_deduplicates_and_survives_a_receiver_restart() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        let entry = outgoing(&sender, receiver_endpoint.id(), 1);
        for _ in 0..2 {
            let (reply, ()) = tokio::join!(sender.deliver_offer(&entry), async {
                let conn = receiver_endpoint.accept().await.unwrap().await.unwrap();
                receiver.accept_file_offer(conn).await;
            });
            assert!(matches!(reply.unwrap(), control::FileReply::Received));
        }
        assert_eq!(receiver.pending_files.lock().unwrap().len(), 1);
        let restarted =
            file_service(receiver_endpoint.clone(), &tmp.path().join("restarted")).await;
        assert_eq!(restarted.pending_files.lock().unwrap().len(), 1);
        let (reply, ()) = tokio::join!(sender.deliver_offer(&entry), async {
            let conn = receiver_endpoint.accept().await.unwrap().await.unwrap();
            restarted.accept_file_offer(conn).await;
        });
        assert!(matches!(reply.unwrap(), control::FileReply::Received));
        assert_eq!(restarted.pending_files.lock().unwrap().len(), 1);
    }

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
    async fn an_offer_queued_during_a_running_flush_is_delivered_by_that_flush() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        let peer = receiver_endpoint.id();
        sender
            .outbox
            .lock()
            .unwrap()
            .push(outgoing(&sender, peer, 1));

        // The first offer's connection is held unanswered, so the pass is
        // still in flight when the second offer is queued and its trigger
        // arrives. Every later connection is answered normally.
        let (conn_tx, conn_rx) = tokio::sync::oneshot::channel();
        let accept_rest = {
            let receiver = Arc::clone(&receiver);
            let receiver_endpoint = receiver_endpoint.clone();
            tokio::spawn(async move {
                let first = receiver_endpoint.accept().await.unwrap().await.unwrap();
                conn_tx.send(first).unwrap();
                while let Some(incoming) = receiver_endpoint.accept().await {
                    if let Ok(conn) = incoming.await {
                        receiver.accept_file_offer(conn).await;
                    }
                }
            })
        };
        let ((), ()) = tokio::join!(Arc::clone(&sender).flush_outbox_for(peer), async {
            let conn = conn_rx.await.unwrap();
            sender
                .outbox
                .lock()
                .unwrap()
                .push(outgoing(&sender, peer, 2));
            // Collapses into the running pass: the guard is held.
            Arc::clone(&sender).flush_outbox_for(peer).await;
            receiver.accept_file_offer(conn).await;
        });
        accept_rest.abort();

        let outbox = sender.outbox.lock().unwrap();
        assert_eq!(outbox.len(), 2);
        assert!(
            outbox.iter().all(|entry| entry.delivered),
            "every queued offer gets a delivery attempt"
        );
        assert_eq!(receiver.pending_files.lock().unwrap().len(), 2);
        assert!(sender.flushing.is_empty());
    }

    #[tokio::test]
    async fn a_send_canceled_during_a_flush_is_not_offered() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        let peer = receiver_endpoint.id();
        for seed in [1, 2] {
            let entry = outgoing(&sender, peer, seed);
            sender.outbox.lock().unwrap().push(entry);
        }

        let (conn_tx, conn_rx) = tokio::sync::oneshot::channel();
        let accept_rest = {
            let receiver = Arc::clone(&receiver);
            let receiver_endpoint = receiver_endpoint.clone();
            tokio::spawn(async move {
                let first = receiver_endpoint.accept().await.unwrap().await.unwrap();
                conn_tx.send(first).unwrap();
                while let Some(incoming) = receiver_endpoint.accept().await {
                    if let Ok(conn) = incoming.await {
                        receiver.accept_file_offer(conn).await;
                    }
                }
            })
        };
        let ((), ()) = tokio::join!(Arc::clone(&sender).flush_outbox_for(peer), async {
            let conn = conn_rx.await.unwrap();
            // The second offer has not left yet, the first is on its way.
            let Ok(Done(message)) = sender.cancel_send(2) else {
                panic!("the waiting send is cancelable");
            };
            assert!(!message.contains("may already"), "{message}");
            let Ok(Done(message)) = sender.cancel_send(1) else {
                panic!("the send in flight is cancelable");
            };
            assert!(message.contains("may already"), "{message}");
            receiver.accept_file_offer(conn).await;
        });
        accept_rest.abort();

        assert!(sender.outbox.lock().unwrap().is_empty());
        assert_eq!(receiver.pending_files.lock().unwrap().len(), 1);
    }

    /// The offered size must be what was imported, not what the file held
    /// when it was looked at. A descriptor that does not start at the
    /// beginning stands in for a file that changes during the import.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_offered_size_is_that_of_the_imported_bytes() {
        use std::io::{Seek, SeekFrom};

        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("sender")).await;
        let peer = crate::membership::test_id(7);
        crate::daemon::accept_handler_tests::hold_network(
            &service.registry,
            "net",
            NetworkRole::Member,
            vec![Member::for_test(peer)],
            vec![],
        );
        let path = tmp.path().join("log.txt");
        std::fs::write(&path, b"0123456789").unwrap();
        let mut file = File::open(&path).unwrap();
        file.seek(SeekFrom::Start(4)).unwrap();

        let sent = service
            .send_file_fd(file.into(), "log.txt", &peer.to_string())
            .await;
        assert!(sent.is_ok());
        assert_eq!(service.outbox.lock().unwrap()[0].size, 6);
    }

    /// A peer that pulled the file and never answered must not leave a send
    /// that holds a slot and cannot be seen or canceled.
    #[tokio::test]
    async fn a_delivered_send_without_confirmation_can_be_canceled() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let peer = crate::membership::test_id(7);
        let mut entry = outgoing(&service, peer, 1);
        entry.delivered = true;
        service.outbox.lock().unwrap().push(entry);
        // While the transfer is live it is listed and canceled as a transfer.
        assert!(service.list_files().outbox.is_empty());

        service
            .transfers
            .provider_finished(blake3::hash(b"payload").into(), peer, true);
        assert_eq!(service.list_files().outbox.len(), 1);
        let Ok(Done(message)) = service.cancel_send(1) else {
            panic!("the unconfirmed send is cancelable");
        };
        assert!(message.contains("already has the offer"), "{message}");
        assert!(service.outbox.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_silent_pairing_dialer_is_given_up_on() {
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let dialer = file_endpoint(lookup.clone()).await;
        let listener = file_endpoint(lookup.clone()).await;
        let (conn, accepted) = tokio::join!(
            dialer.connect(listener.addr(), transport::FILES_ALPN),
            async { listener.accept().await.unwrap().await.unwrap() }
        );
        let _conn = conn.unwrap();
        let read = tokio::time::timeout(
            Duration::from_secs(5),
            read_pair_request(&accepted, Duration::from_millis(100)),
        )
        .await;
        assert!(read.expect("the read has its own bound").is_err());
    }

    #[tokio::test]
    async fn decline_retries_after_a_lost_connection_and_fails_only_its_offer() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint.clone(), &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        let mut first = outgoing(&sender, receiver_endpoint.id(), 1);
        first.delivered = true;
        let mut second = outgoing(&sender, receiver_endpoint.id(), 2);
        second.delivered = true;
        let first_id = first.transfer_id;
        let second_id = second.transfer_id;
        let offer_id = second.offer_id;
        sender.outbox.lock().unwrap().extend([first, second]);
        sender.save_outbox();
        receiver.declines.lock().unwrap().push(FileDecision {
            accepted: false,
            peer: sender_endpoint.id(),
            offer_id,
            delivered: false,
        });
        receiver.save_declines().unwrap();
        let ((), ()) = tokio::join!(
            Arc::clone(&receiver).flush_outbox_for(sender_endpoint.id()),
            async {
                let conn = sender_endpoint.accept().await.unwrap().await.unwrap();
                let (_send, mut recv) = conn.accept_bi().await.unwrap();
                assert!(matches!(
                    control::recv_msg(&mut recv).await.unwrap(),
                    control::ControlMsg::FileDeclined { .. }
                ));
                conn.close(VarInt::from_u32(0), b"lost connection");
            }
        );
        assert!(!receiver.declines.lock().unwrap()[0].delivered);
        assert!(!load_declines()[0].delivered);
        let ((), ()) = tokio::join!(
            Arc::clone(&receiver).flush_outbox_for(sender_endpoint.id()),
            async {
                let conn = sender_endpoint.accept().await.unwrap().await.unwrap();
                sender.accept_file_offer(conn).await;
            }
        );
        assert!(receiver.declines.lock().unwrap()[0].delivered);
        let entries = sender.transfers.list();
        let first = entries.iter().find(|entry| entry.id == first_id).unwrap();
        let second = entries.iter().find(|entry| entry.id == second_id).unwrap();
        assert_eq!(first.state, transfers::TransferState::Offered);
        assert_eq!(second.state, transfers::TransferState::Failed);
        assert_eq!(second.error.as_deref(), Some("recipient declined the file"));
        sender
            .transfers
            .provider_started(blake3::hash(b"payload").into(), receiver_endpoint.id());
        assert_eq!(
            sender
                .transfers
                .list()
                .iter()
                .find(|entry| entry.id == second_id)
                .unwrap()
                .state,
            transfers::TransferState::Failed
        );
        assert_eq!(load_outbox().len(), 1);
        assert!(load_declines()[0].delivered);
    }

    #[tokio::test]
    async fn a_completed_offer_is_acknowledged_without_being_queued_again() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint.clone(), &tmp.path().join("receiver")).await;
        let file = pending(1);
        service.record_completed_offer(&file).unwrap();
        let restarted = file_service(endpoint, &tmp.path().join("restarted")).await;
        let outcome = restarted.queue_incoming_offer(file.from, file).unwrap();
        assert!(matches!(outcome.reply, control::FileReply::Completed));
        assert!(outcome.auto_accept.is_none());
        assert!(restarted.pending_files.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_incompatible_file_protocol_fails_instead_of_retrying() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![b"rayfish/files/2".to_vec()])
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        let entry = outgoing(&sender, receiver_endpoint.id(), 1);
        let transfer_id = entry.transfer_id;
        sender.outbox.lock().unwrap().push(entry);
        let ((), ()) = tokio::join!(
            Arc::clone(&sender).flush_outbox_for(receiver_endpoint.id()),
            async {
                assert!(receiver_endpoint.accept().await.unwrap().await.is_err());
            }
        );
        assert!(sender.outbox.lock().unwrap().is_empty());
        let transfers = sender.transfers.list();
        let transfer = transfers
            .iter()
            .find(|entry| entry.id == transfer_id)
            .unwrap();
        assert_eq!(transfer.state, transfers::TransferState::Failed);
        assert_eq!(
            transfer.error.as_deref(),
            Some("peer uses an incompatible file protocol; update the peer")
        );
    }

    #[tokio::test]
    async fn active_receive_survives_new_offers_retries_and_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let first = pending(1);
        let from = first.from;
        let offer_id = first.offer_id;
        service.queue_incoming_offer(from, first);
        let file = take_pending(&mut service.pending_files.lock().unwrap(), 1).unwrap();
        service.active_files.lock().unwrap().push(file.clone());
        let guard = ReceiveOfferGuard {
            shutdown: CancellationToken::new(),
            file: Some(file),
            offer_id,
            pending: Arc::clone(&service.pending_files),
            active: Arc::clone(&service.active_files),
            transfers: Arc::clone(&service.transfers),
            store: service.transport.blob_store.clone(),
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
    async fn a_cached_receive_completes_the_sender_without_a_provider_event() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let sender = file_service(sender_endpoint.clone(), &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        let mut entry = outgoing(&sender, receiver_endpoint.id(), 1);
        entry.delivered = true;
        let transfer_id = entry.transfer_id;
        let mut file = pending(1);
        file.from = sender_endpoint.id();
        file.offer_id = entry.offer_id;
        file.filename = "file.bin".into();
        file.size = 7;
        sender.outbox.lock().unwrap().push(entry);
        let source = tmp.path().join("cached.bin");
        std::fs::write(&source, b"payload").unwrap();
        let _tag = receiver
            .transport
            .blob_store
            .blobs()
            .add_path(&source)
            .temp_tag()
            .await
            .unwrap();
        receiver.queue_incoming_offer(sender_endpoint.id(), file);
        let (response, ()) = tokio::join!(
            receiver.accept_file(
                1,
                Some(tmp.path().join("downloads").to_string_lossy().into_owned()),
                None
            ),
            async {
                let conn = sender_endpoint.accept().await.unwrap().await.unwrap();
                sender.accept_file_offer(conn).await;
            }
        );
        assert!(response.is_ok());
        assert_eq!(
            std::fs::read(tmp.path().join("downloads/file.bin")).unwrap(),
            b"payload"
        );
        assert!(sender.outbox.lock().unwrap().is_empty());
        assert_eq!(
            sender
                .transfers
                .list()
                .iter()
                .find(|entry| entry.id == transfer_id)
                .unwrap()
                .state,
            transfers::TransferState::Done
        );
    }

    // Calls the apps' accept, which Windows refuses: it has no caller
    // token for the chosen directory. Windows accepts through `Recipient::caller`.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn failed_completion_persistence_keeps_the_file_and_does_not_requeue() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let mut file = pending(1);
        file.filename = "file.bin".into();
        file.size = 7;
        let source = tmp.path().join("cached.bin");
        std::fs::write(&source, b"payload").unwrap();
        let _tag = service
            .transport
            .blob_store
            .blobs()
            .add_path(&source)
            .temp_tag()
            .await
            .unwrap();
        service.queue_incoming_offer(file.from, file);
        std::fs::create_dir(decline_path().unwrap()).unwrap();
        let response = service
            .accept_file(
                1,
                Some(tmp.path().join("downloads").to_string_lossy().into_owned()),
                None,
            )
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
    async fn provider_completion_keeps_modern_same_content_offers_until_exact_replies() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("sender")).await;
        let peer = SecretKey::generate().public();
        let mut first = outgoing(&service, peer, 1);
        let mut second = outgoing(&service, peer, 2);
        let first_id = first.transfer_id;
        let second_id = second.transfer_id;
        let first_offer = first.offer_id;
        let second_offer = second.offer_id;
        let hash = first.blob_hash.into();
        first.blob_tag = Some(blob_tags::send_offer(&hash, &peer, first_offer));
        second.blob_tag = Some(blob_tags::send_offer(&hash, &peer, second_offer));
        service.outbox.lock().unwrap().extend([first, second]);
        service.transfers.provider_finished(hash, peer, true);
        service.note_send_completed(hash, peer);
        assert_eq!(service.outbox.lock().unwrap().len(), 2);
        service
            .record_remote_outcome(peer, first_offer, |t, id| {
                t.fail_receive(id, "recipient declined the file".into())
            })
            .unwrap();
        service
            .record_remote_outcome(peer, second_offer, |t, id| t.finish(id, true))
            .unwrap();
        assert!(service.outbox.lock().unwrap().is_empty());
        let entries = service.transfers.list();
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.id == first_id)
                .unwrap()
                .state,
            transfers::TransferState::Failed
        );
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.id == second_id)
                .unwrap()
                .state,
            transfers::TransferState::Done
        );
    }

    #[tokio::test]
    async fn an_offer_from_a_mismatched_sender_receives_an_explicit_decline() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let from = pending(1).from;
        assert!(matches!(
            service.queue_incoming_offer(from, pending(2)),
            Some(FileOfferOutcome {
                reply: control::FileReply::Declined { .. },
                ..
            })
        ));
    }

    /// Offer number `n` from the sender with key `seed`.
    fn offer_from(seed: u8, n: u16) -> PendingFile {
        let mut offer = pending(u64::from(n));
        offer.from = SecretKey::from([seed; 32]).public();
        offer.offer_id.0[..2].copy_from_slice(&n.to_le_bytes());
        offer
    }

    /// Whether the offer was queued and receipted.
    fn offer(service: &FileService, file: PendingFile) -> bool {
        matches!(
            service.queue_incoming_offer(file.from, file),
            Some(FileOfferOutcome {
                reply: control::FileReply::Received,
                ..
            })
        )
    }

    fn trust(seeds: &[u8]) {
        config::update_settings(|cfg| {
            for seed in seeds {
                cfg.file_auto_accept_peers
                    .push(SecretKey::from([*seed; 32]).public());
            }
            Ok(())
        })
        .unwrap();
    }

    async fn receiver_service(tmp: &Path) -> Arc<FileService> {
        config::set_thread_config_dir(tmp.join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        file_service(endpoint, &tmp.join("receiver")).await
    }

    #[tokio::test]
    async fn one_sender_cannot_fill_the_offer_queue() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let cap = MAX_PENDING_FILES_PER_SENDER as u16;
        for n in 0..cap {
            assert!(offer(&service, offer_from(1, n)), "{n}");
        }
        let over = offer_from(1, cap);
        assert!(service.queue_incoming_offer(over.from, over).is_none());
        assert!(offer(&service, offer_from(2, 0)));
    }

    #[tokio::test]
    async fn a_full_queue_makes_way_only_at_the_cost_of_unknown_senders() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        trust(&[1, 2, 3, 4, 5]);
        let per_sender = MAX_PENDING_FILES_PER_SENDER as u16;
        let strangers = 2;
        for n in 0..MAX_PENDING_FILES as u16 {
            let seed = match n {
                n if n < strangers => 100 + n as u8,
                n => 1 + ((n - strangers) / per_sender) as u8,
            };
            assert!(offer(&service, offer_from(seed, n)), "{n}");
        }
        // Each newcomer takes the place of the oldest unknown sender's offer.
        assert!(offer(&service, offer_from(5, 1000)));
        assert!(offer(&service, offer_from(102, 1001)));
        assert!(offer(&service, offer_from(5, 1002)));
        // Only trusted senders are left, so nobody makes way: no reply.
        for newcomer in [offer_from(5, 1004), offer_from(103, 1005)] {
            assert!(
                service
                    .queue_incoming_offer(newcomer.from, newcomer)
                    .is_none()
            );
        }
        let queue = service.pending_files.lock().unwrap();
        assert_eq!(queue.len(), MAX_PENDING_FILES);
        assert!(queue.iter().all(|file| {
            service.is_known_sender(file.from, &config::load().unwrap().file_auto_accept_peers)
        }));
    }

    #[tokio::test]
    async fn undelivered_decisions_do_not_block_new_offers() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        for n in 0..MAX_PENDING_FILES as u16 + 1 {
            let file = offer_from(1, n);
            service.record_decision(&file, false).unwrap();
        }
        assert!(offer(&service, offer_from(2, 0)));
        let declines = service.declines.lock().unwrap();
        assert_eq!(declines.len(), MAX_PENDING_FILES);
        assert_eq!(declines[0].offer_id, offer_from(1, 1).offer_id);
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

    /// The sender must keep an offer the recipient has no room for.
    #[tokio::test]
    async fn an_offer_there_is_no_room_for_stays_in_the_senders_outbox() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let sender_endpoint = file_endpoint(lookup.clone()).await;
        let receiver_endpoint = file_endpoint(lookup.clone()).await;
        lookup.add_endpoint_info(sender_endpoint.addr());
        lookup.add_endpoint_info(receiver_endpoint.addr());
        let from = sender_endpoint.id();
        let sender = file_service(sender_endpoint, &tmp.path().join("sender")).await;
        let receiver = file_service(receiver_endpoint.clone(), &tmp.path().join("receiver")).await;
        for n in 0..MAX_PENDING_FILES_PER_SENDER as u16 {
            let mut file = offer_from(1, n);
            file.from = from;
            assert!(offer(&receiver, file));
        }
        let peer = receiver_endpoint.id();
        sender
            .outbox
            .lock()
            .unwrap()
            .push(outgoing(&sender, peer, 200));
        let ((), ()) = tokio::join!(Arc::clone(&sender).flush_outbox_for(peer), async {
            let conn = receiver_endpoint.accept().await.unwrap().await.unwrap();
            receiver.accept_file_offer(conn).await;
        });
        let outbox = sender.outbox.lock().unwrap();
        assert_eq!(outbox.len(), 1);
        assert!(!outbox[0].delivered);
    }

    #[test]
    fn paired_network_list_requires_a_valid_cert_for_the_dialer() {
        let primary = SecretKey::generate();
        let device = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        let cert = control::DeviceCert::create(&primary, &device, 0);
        assert!(authorized_network_sync(
            &cert,
            device,
            primary.public(),
            &[]
        ));
        assert!(!authorized_network_sync(
            &cert,
            stranger,
            primary.public(),
            &[]
        ));
        assert!(!authorized_network_sync(&cert, device, stranger, &[]));
        assert!(!authorized_network_sync(
            &cert,
            device,
            primary.public(),
            &[device],
        ));
        let mut forged = cert;
        forged.user_identity = stranger;
        assert!(!authorized_network_sync(&forged, device, stranger, &[]));
    }

    fn pending(id: u64) -> PendingFile {
        PendingFile {
            offer_id: control::FileOfferId([id as u8; 32]),
            accepted: None,
            id,
            from: SecretKey::from([id as u8; 32]).public(),
            filename: format!("file{id}.bin"),
            size: 1,
            mime_type: "application/octet-stream".to_string(),
            blob_hash: blake3::hash(b"payload").into(),
        }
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
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let mut file = pending(1);
        file.filename = "../../etc/cron.d/evil".into();
        let outcome = service.queue_incoming_offer(file.from, file).unwrap();
        assert!(matches!(outcome.reply, control::FileReply::Declined { .. }));
        assert!(service.pending_files.lock().unwrap().is_empty());
        assert!(load_pending_files().is_empty());
    }

    #[tokio::test]
    async fn a_saved_offer_with_a_traversing_name_is_not_exported() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let mut file = pending(1);
        file.filename = "../escaped.bin".into();
        file.size = 7;
        let source = tmp.path().join("cached.bin");
        std::fs::write(&source, b"payload").unwrap();
        let _tag = service
            .transport
            .blob_store
            .blobs()
            .add_path(&source)
            .temp_tag()
            .await
            .unwrap();
        // As if loaded from a queue an older daemon saved without validation.
        service.pending_files.lock().unwrap().push(file);
        let response = service
            .accept_file(
                1,
                Some(tmp.path().join("downloads").to_string_lossy().into_owned()),
                None,
            )
            .await;
        assert!(response.is_err());
        assert!(!tmp.path().join("escaped.bin").exists());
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
    async fn canceled_receive_restores_the_offer_and_keeps_its_blob() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let store = gc_store(tmp.path()).await;
        let src = tmp.path().join("payload.bin");
        std::fs::write(&src, vec![7u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&src).temp_tag().await.unwrap();
        let hash = temp.hash();
        let tag = blob_tags::recv(&hash, 1);
        store
            .tags()
            .set(&tag, temp.hash_and_format())
            .await
            .unwrap();
        drop(temp);

        let mut file = pending(1);
        file.blob_hash = hash;
        let queue = Arc::new(Mutex::new(vec![file, pending(2)]));
        let transfers = Arc::new(transfers::TransferRegistry::new());
        let mut changes = transfers.subscribe();
        let offer = ReceiveOfferGuard {
            shutdown: CancellationToken::new(),
            file: take_pending(&mut queue.lock().unwrap(), 1),
            pending: Arc::clone(&queue),
            active: Arc::new(Mutex::new(Vec::new())),
            offer_id: control::FileOfferId::new(),
            transfers,
            store: store.clone(),
        };
        assert!(take_pending(&mut queue.lock().unwrap(), 1).is_none());
        assert!(!changes.has_changed().unwrap());
        drop(offer);
        changes.changed().await.unwrap();

        let retried = take_pending(&mut queue.lock().unwrap(), 1).unwrap();
        assert_eq!(retried.blob_hash, hash);
        assert_eq!(queue.lock().unwrap()[0].id, 2);
        let junk = canary(&store, tmp.path(), "canary.bin").await;
        collected(&store, junk, "the untagged canary").await;
        assert!(store.blobs().has(hash).await.unwrap());

        // Once the retained receive tag is released, GC can collect the data.
        reclaim_blob(store.clone(), tag);
        collected(&store, hash, "the rejected receive").await;
    }

    #[tokio::test]
    async fn successful_receive_does_not_restore_the_offer() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let store = FsStore::load(tmp.path()).await.unwrap();
        let queue = Arc::new(Mutex::new(vec![pending(2)]));
        let mut offer = ReceiveOfferGuard {
            shutdown: CancellationToken::new(),
            file: Some(pending(1)),
            pending: Arc::clone(&queue),
            active: Arc::new(Mutex::new(Vec::new())),
            offer_id: control::FileOfferId::new(),
            transfers: Arc::new(transfers::TransferRegistry::new()),
            store,
        };
        offer.file.take();
        drop(offer);
        assert!(take_pending(&mut queue.lock().unwrap(), 1).is_none());
        assert_eq!(queue.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn restored_receive_caps_the_queue_and_reclaims_evicted_data() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let store = gc_store(tmp.path()).await;
        let src = tmp.path().join("payload.bin");
        std::fs::write(&src, vec![5u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&src).temp_tag().await.unwrap();
        let hash = temp.hash();
        store
            .tags()
            .set(blob_tags::recv(&hash, 1), temp.hash_and_format())
            .await
            .unwrap();
        drop(temp);
        let mut files: Vec<_> = (1..=MAX_PENDING_FILES as u64).map(pending).collect();
        files[0].blob_hash = hash;
        let queue = Arc::new(Mutex::new(files));
        let offer = ReceiveOfferGuard {
            shutdown: CancellationToken::new(),
            file: Some(pending(999)),
            pending: Arc::clone(&queue),
            active: Arc::new(Mutex::new(Vec::new())),
            offer_id: control::FileOfferId::new(),
            transfers: Arc::new(transfers::TransferRegistry::new()),
            store: store.clone(),
        };
        drop(offer);
        assert_eq!(queue.lock().unwrap().len(), MAX_PENDING_FILES);
        assert!(take_pending(&mut queue.lock().unwrap(), 1).is_none());
        assert!(take_pending(&mut queue.lock().unwrap(), 999).is_some());
        collected(&store, hash, "the evicted receive").await;
    }

    #[cfg(not(windows))]
    #[test]
    fn pending_files_saved_without_an_accepted_destination_still_load() {
        let old = serde_json::to_string(&[pending(1)]).unwrap();
        assert!(!old.contains("accepted"), "{old}");
        let loaded: Vec<PendingFile> = serde_json::from_str(&old).unwrap();
        assert_eq!(loaded[0].accepted, None);
        let mut file = pending(2);
        file.accepted = Some(AcceptedReceive {
            output: Some("/path/to/work".into()),
            recipient: Recipient {
                owner: Some((1000, 1000)),
                caller_chose_dir: true,
            },
            saved_as: None,
        });
        let saved = serde_json::to_string(&[file.clone()]).unwrap();
        assert!(!saved.contains("saved_as"), "{saved}");
        if let Some(accepted) = file.accepted.as_mut() {
            accepted.saved_as = Some("report.pdf".into());
        }
        let saved = serde_json::to_vec(&[file.clone()]).unwrap();
        let loaded: Vec<PendingFile> = serde_json::from_slice(&saved).unwrap();
        assert_eq!(loaded[0].accepted, file.accepted);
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

    /// Two outstanding sends of one file must be two tags over one blob, so the
    /// first pickup cannot sweep the bytes the second recipient still needs.
    #[test]
    fn send_tags_are_per_recipient() {
        let content = blake3::hash(b"same file");
        let hash = iroh_blobs::Hash::from(content);
        let a = SecretKey::from([1u8; 32]).public();
        let b = SecretKey::from([2u8; 32]).public();
        // The name is persisted in the blob store, so it must keep the shape it
        // had when it was built from the blake3 hash directly.
        assert_eq!(
            blob_tags::send(&hash, &a),
            format!("send/{}/{}", content.to_hex(), a.fmt_short())
        );
        assert_ne!(blob_tags::send(&hash, &a), blob_tags::send(&hash, &b));
        // ...and stable, since the name is re-derived rather than stored: the
        // reclaim after a daemon restart has to find the same tag.
        assert_eq!(blob_tags::send(&hash, &a), blob_tags::send(&hash, &a));
    }

    /// Same, for two senders offering identical content: accepting one offer
    /// must not collect the blob the other is still fetching.
    #[test]
    fn recv_tags_are_per_offer() {
        let hash = iroh_blobs::Hash::from_bytes(*blake3::hash(b"same file").as_bytes());
        assert_ne!(blob_tags::recv(&hash, 1), blob_tags::recv(&hash, 2));
    }

    /// A short-interval store, so a test can watch a sweep happen instead of
    /// waiting out `BLOB_GC_INTERVAL`.
    async fn gc_store(dir: &std::path::Path) -> FsStore {
        let mut opts = iroh_blobs::store::fs::options::Options::new(dir);
        opts.gc = Some(iroh_blobs::store::GcConfig {
            interval: Duration::from_millis(100),
            add_protected: None,
        });
        FsStore::load_with_opts(dir.join("blobs.db"), opts)
            .await
            .unwrap()
    }

    /// An untagged blob, there to be collected. Its disappearance is the only
    /// sound signal that a sweep ran to completion, so every assertion below
    /// waits on one instead of on the clock.
    async fn canary(store: &FsStore, dir: &std::path::Path, name: &str) -> Hash {
        let path = dir.join(name);
        // Past the 16 KiB inline threshold, so this is a real on-disk blob.
        std::fs::write(&path, vec![3u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&path).temp_tag().await.unwrap();
        temp.hash()
    }

    /// Wait for a sweep to collect `hash`. A fixed sleep here is a deadline the
    /// test loses whenever the runner is slow enough: the sweep is a background
    /// task on a 100ms timer, and on a loaded two-core CI box it does not always
    /// land inside the budget a fast laptop never misses. Poll for the effect,
    /// and keep the timeout far above any real sweep so a failure means gc is
    /// broken rather than busy.
    async fn collected(store: &FsStore, hash: Hash, what: &str) {
        let start = Instant::now();
        while store.blobs().has(hash).await.unwrap() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "gc never collected {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The invariant the whole reclaim design rests on: a tagged blob survives
    /// garbage collection, and dropping its tag is what frees the bytes. If GC
    /// ever stopped honoring tags this would delete files mid-transfer; if it
    /// stopped collecting untagged blobs the store would grow forever, which is
    /// the bug this replaced.
    #[tokio::test]
    async fn dropping_a_tag_is_what_frees_the_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let store = gc_store(tmp.path()).await;

        // Import past the 16 KiB inline threshold, so this exercises a real
        // on-disk blob rather than one stored inside the metadata db.
        let src = tmp.path().join("payload.bin");
        std::fs::write(&src, vec![7u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&src).temp_tag().await.unwrap();
        let hash = temp.hash();
        let tag = "send/test".to_string();
        store
            .tags()
            .set(&tag, iroh_blobs::HashAndFormat::raw(hash))
            .await
            .unwrap();
        drop(temp);

        // Added after the tag, so the sweep that takes it is one that already
        // saw the tag: surviving that sweep is the thing being asserted.
        let canary = canary(&store, tmp.path(), "canary.bin").await;
        collected(&store, canary, "the untagged canary").await;
        assert!(
            store.blobs().has(hash).await.unwrap(),
            "a tagged blob must survive gc"
        );

        store.tags().delete(&tag).await.unwrap();
        collected(&store, hash, "the blob whose tag was deleted").await;
    }

    /// `accept_file` tags the blob *before* fetching it, so for a moment the tag
    /// names a hash the store does not have yet. That must neither error nor
    /// abort the sweep, or a GC firing mid-fetch would take out unrelated
    /// in-flight transfers.
    #[tokio::test]
    async fn a_tag_for_an_absent_blob_does_not_break_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let store = gc_store(tmp.path()).await;

        let absent = iroh_blobs::Hash::from_bytes(*blake3::hash(b"never fetched").as_bytes());
        store
            .tags()
            .set("recv/pending", iroh_blobs::HashAndFormat::raw(absent))
            .await
            .unwrap();

        // A real, tagged blob alongside it: if the dangling tag aborted the mark
        // phase, the sweep would either skip everything or collect this.
        let src = tmp.path().join("payload.bin");
        std::fs::write(&src, vec![9u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&src).temp_tag().await.unwrap();
        let present = temp.hash();
        store
            .tags()
            .set("send/live", iroh_blobs::HashAndFormat::raw(present))
            .await
            .unwrap();
        drop(temp);

        // An untagged blob, purely so the assertions below can tell "gc ran and
        // behaved" apart from "gc never ran". Without it every assertion here
        // would also hold if the sweep had silently aborted.
        let junk_hash = canary(&store, tmp.path(), "junk.bin").await;

        collected(&store, junk_hash, "the untagged canary").await;
        assert!(
            store.blobs().has(present).await.unwrap(),
            "gc must still protect tagged blobs despite a dangling tag"
        );
        assert!(!store.blobs().has(absent).await.unwrap());
    }

    /// A receiver holding `payload` as offer 1 named `file.bin`, with no
    /// sender needed since the blob is already complete locally.
    #[cfg(unix)]
    async fn cached_offer(tmp: &Path) -> Arc<FileService> {
        config::set_thread_config_dir(tmp.join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.join("receiver")).await;
        let mut file = pending(1);
        file.filename = "file.bin".into();
        file.size = 7;
        let source = tmp.join("cached.bin");
        std::fs::write(&source, b"payload").unwrap();
        let tag = service
            .transport
            .blob_store
            .blobs()
            .add_path(&source)
            .temp_tag()
            .await
            .unwrap();
        // Keep the blob past this helper; the receive tags it itself.
        std::mem::forget(tag);
        service.queue_incoming_offer(file.from, file);
        service
    }

    #[cfg(unix)]
    fn current_cred() -> (u32, u32) {
        // SAFETY: getuid and getgid cannot fail and touch no memory.
        unsafe { (libc::getuid(), libc::getgid()) }
    }

    /// The daemon writes as root, so an operator naming a directory they do
    /// not own (`/etc`, another user's home) must be refused, with nothing
    /// written and the offer left to retry.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_output_dir_the_caller_does_not_own_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let service = cached_offer(tmp.path()).await;
        let (uid, gid) = current_cred();
        let other = (uid.wrapping_add(1).max(1), gid);
        let downloads = tmp.path().join("downloads");
        std::fs::create_dir(&downloads).unwrap();
        let response = service
            .accept_file(
                1,
                Some(downloads.join("sub").to_string_lossy().into_owned()),
                Some(other),
            )
            .await;
        let Err(error) = response else {
            panic!("a directory owned by someone else must be refused");
        };
        let message = error.to_string();
        assert!(message.contains("not owned by uid"), "{message}");
        assert!(!downloads.join("sub").exists());
        assert_eq!(service.pending_files.lock().unwrap().len(), 1);
    }

    /// The apps' accept returns as soon as the receive starts, so a folder
    /// the file cannot go to has to be refused then, not after the whole
    /// download. The sender here is unreachable: nothing could be fetched.
    #[cfg(unix)]
    #[tokio::test]
    async fn starting_an_accept_into_a_refused_directory_fails_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        config::set_thread_config_dir(tmp.path().join("config"));
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        let service = file_service(endpoint, &tmp.path().join("receiver")).await;
        let file = pending(1);
        service.queue_incoming_offer(file.from, file);
        let (uid, gid) = current_cred();
        let other = (uid.wrapping_add(1).max(1), gid);
        let output = Some(tmp.path().join("downloads").to_string_lossy().into_owned());
        let Err(error) = service.start_accepting_file(1, output, Some(other)).await else {
            panic!("a directory owned by someone else must be refused before the download");
        };
        assert!(error.message().contains("not owned by uid"), "{error}");
        assert_eq!(service.pending_files.lock().unwrap().len(), 1);
        assert!(service.transfers.list().is_empty());
        assert!(!tmp.path().join("downloads").exists());
    }

    /// LocalSystem's receive is saved to resume after a restart, so it has
    /// to come back as LocalSystem's, or the resumed receive downloads the
    /// whole file and is then refused.
    #[cfg(windows)]
    #[test]
    fn a_saved_system_caller_loads_as_system() {
        let saved = |caller| {
            let recipient = Recipient {
                owner: None,
                caller_chose_dir: true,
                caller,
            };
            let json = serde_json::to_string(&recipient).unwrap();
            serde_json::from_str::<Recipient>(&json).unwrap().caller
        };
        assert!(matches!(
            saved(WindowsCaller::System),
            WindowsCaller::System
        ));
        assert!(matches!(
            saved(WindowsCaller::Unknown),
            WindowsCaller::Unknown
        ));
        let older: Recipient =
            serde_json::from_str(r#"{"owner":null,"caller_chose_dir":true}"#).unwrap();
        assert!(matches!(older.caller, WindowsCaller::Unknown));
    }

    /// A link planted at the file name must not redirect the daemon's write.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_at_the_destination_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let service = cached_offer(tmp.path()).await;
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        let downloads = tmp.path().join("downloads");
        std::fs::create_dir(&downloads).unwrap();
        std::os::unix::fs::symlink(&victim, downloads.join("file.bin")).unwrap();
        let response = service
            .accept_file(
                1,
                Some(downloads.to_string_lossy().into_owned()),
                Some(current_cred()),
            )
            .await;
        let Ok(Done(message)) = response else {
            panic!("the receive should land next to the link: {response:?}");
        };
        assert!(message.contains("file (1).bin"), "{message}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(
            downloads
                .join("file.bin")
                .symlink_metadata()
                .unwrap()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(downloads.join("file (1).bin")).unwrap(),
            b"payload"
        );
    }

    /// The ordinary case: the caller's own directory, created if missing, and
    /// both it and the file end up theirs.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_receive_into_the_callers_own_dir_is_theirs() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let service = cached_offer(tmp.path()).await;
        let (uid, gid) = current_cred();
        let downloads = tmp.path().join("downloads");
        let response = service
            .accept_file(
                1,
                Some(downloads.to_string_lossy().into_owned()),
                Some((uid, gid)),
            )
            .await;
        assert!(response.is_ok(), "{response:?}");
        let saved = downloads.join("file.bin");
        assert_eq!(std::fs::read(&saved).unwrap(), b"payload");
        assert_eq!(std::fs::metadata(&saved).unwrap().uid(), uid);
        assert_eq!(std::fs::metadata(&downloads).unwrap().uid(), uid);
        assert!(service.pending_files.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod pairing_secret_tests {
    use super::ct_eq;

    /// The comparison has to be exact wherever the difference falls, since the
    /// whole point of the constant-time form is that it does not stop early.
    #[test]
    fn ct_eq_matches_equality() {
        let a = [7u8; 32];
        assert!(ct_eq(&a, &a));
        for pos in [0usize, 15, 31] {
            let mut b = a;
            b[pos] ^= 1;
            assert!(!ct_eq(&a, &b), "must differ at byte {pos}");
        }
        assert!(!ct_eq(&a, &[0u8; 32]));
    }
}
