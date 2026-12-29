//! Fixtures shared by the tests of this folder. They never reach the network or
//! the host configuration.

use std::time::Instant;

use iroh_blobs::Hash;

use super::saved_offers::{OutboxEntry, PendingFile};
use super::service::{FileOfferOutcome, FileService};
use crate::daemon::{transfers, *};

pub(crate) async fn file_service(endpoint: Endpoint, dir: &Path) -> Arc<FileService> {
    service_with_store(endpoint, FsStore::load(dir).await.unwrap())
}

pub(crate) fn service_with_store(endpoint: Endpoint, store: FsStore) -> Arc<FileService> {
    let registry = crate::daemon::testing::sample_registry(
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

pub(crate) async fn file_endpoint(lookup: iroh::address_lookup::memory::MemoryLookup) -> Endpoint {
    Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(vec![transport::FILES_ALPN.to_vec()])
        .relay_mode(iroh::RelayMode::Disabled)
        .address_lookup(lookup)
        .bind()
        .await
        .unwrap()
}

/// A receiver nothing is offered to yet.
pub(crate) async fn receiver_service(tmp: &Path) -> Arc<FileService> {
    config::set_thread_config_dir(tmp.join("config"));
    let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
    file_service(endpoint, &tmp.join("receiver")).await
}

/// A sender and a receiver that can dial each other.
pub(crate) async fn connected_pair(tmp: &Path) -> (Arc<FileService>, Arc<FileService>) {
    config::set_thread_config_dir(tmp.join("config"));
    let lookup = iroh::address_lookup::memory::MemoryLookup::new();
    let sender = file_endpoint(lookup.clone()).await;
    let receiver = file_endpoint(lookup.clone()).await;
    lookup.add_endpoint_info(sender.addr());
    lookup.add_endpoint_info(receiver.addr());
    (
        file_service(sender, &tmp.join("sender")).await,
        file_service(receiver, &tmp.join("receiver")).await,
    )
}

pub(crate) fn id(service: &FileService) -> EndpointId {
    service.transport.endpoint.id()
}

pub(crate) fn transfer(service: &FileService, id: u64) -> transfers::TransferInfo {
    let mut listed = service.transfers.list().into_iter();
    listed.find(|entry| entry.id == id).unwrap()
}

/// `path` as the output directory of an accept.
pub(crate) fn path_arg(path: &Path) -> Option<String> {
    Some(path.to_string_lossy().into_owned())
}

/// Answer the next file connection to `service`.
pub(crate) async fn answer_next(service: &Arc<FileService>) {
    let incoming = service.transport.endpoint.accept().await.unwrap();
    service.accept_file_offer(incoming.await.unwrap()).await;
}

/// Put the bytes of `payload` in the blob store, as if already fetched.
pub(crate) async fn cache_payload(service: &FileService, tmp: &Path) {
    let source = tmp.join("cached.bin");
    std::fs::write(&source, b"payload").unwrap();
    let tag = (service.transport.blob_store.blobs())
        .add_path(&source)
        .temp_tag()
        .await
        .unwrap();
    // Keep the blob past this helper; a receive tags it itself.
    std::mem::forget(tag);
}

pub(crate) fn outgoing(service: &FileService, peer: EndpointId, seed: u8) -> OutboxEntry {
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

/// Offer number `n` from the sender with key `seed`.
pub(crate) fn offer_from(seed: u8, n: u16) -> PendingFile {
    let mut offer = pending(u64::from(n));
    offer.from = SecretKey::from([seed; 32]).public();
    offer.offer_id.0[..2].copy_from_slice(&n.to_le_bytes());
    offer
}

/// Whether the offer was queued and receipted.
pub(crate) fn offer(service: &FileService, file: PendingFile) -> bool {
    matches!(
        service.queue_incoming_offer(file.from, file),
        Some(FileOfferOutcome {
            reply: control::FileReply::Received,
            ..
        })
    )
}

pub(crate) fn pending(id: u64) -> PendingFile {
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

/// A short-interval store, so a test can watch a sweep happen instead of
/// waiting out `BLOB_GC_INTERVAL`.
pub(crate) async fn gc_store(dir: &std::path::Path) -> FsStore {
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
pub(crate) async fn canary(store: &FsStore, dir: &std::path::Path, name: &str) -> Hash {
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
pub(crate) async fn collected(store: &FsStore, hash: Hash, what: &str) {
    let start = Instant::now();
    while store.blobs().has(hash).await.unwrap() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "gc never collected {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A receiver holding `payload` as offer 1 named `file.bin`, with no
/// sender needed since the blob is already complete locally.
#[cfg(unix)]
pub(crate) async fn cached_offer(tmp: &Path) -> Arc<FileService> {
    let service = receiver_service(tmp).await;
    let mut file = pending(1);
    file.filename = "file.bin".into();
    file.size = 7;
    cache_payload(&service, tmp).await;
    service.queue_incoming_offer(file.from, file);
    service
}
