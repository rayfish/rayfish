//! Every blob kept for a transfer has a tag naming that transfer, so the store
//! reclaims it when the transfer ends.
//!
//! Tag naming for transfer blobs, and the reclaim that follows a tag going away.
//!
//! A blob in the store is kept alive by a tag; GC sweeps whatever no tag points
//! at. Nothing here used to delete tags, so `config_dir()/blobs` grew forever:
//! every file ever sent stayed next to the original, and every file ever
//! received stayed next to the copy in Downloads. Both ends now tag for exactly
//! as long as they need the bytes and reclaim afterwards.
//!
//! Names are derived, not stored: the sender's tag is keyed by `(hash, peer)`,
//! so the right tag can be found again after a restart without persisting
//! anything alongside the outbox.
//!
//! Both names are per-transfer rather than per-blob, and that is what makes the
//! refcount work. The same file can go to several people, so two outstanding
//! sends of one file are two tags over one blob and the bytes survive until the
//! last of them is picked up; likewise two offers of the same file from
//! different senders are two receive tags, so accepting one cannot sweep the
//! blob the other is still fetching.

use crate::daemon::*;

pub(in crate::daemon) fn send(hash: &iroh_blobs::Hash, peer: &EndpointId) -> String {
    format!("send/{hash}/{}", peer.fmt_short())
}

pub(in crate::daemon) fn send_offer(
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
pub(in crate::daemon) fn recv(hash: &iroh_blobs::Hash, offer_id: u64) -> String {
    format!("recv/{hash}/{offer_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::file_service::saved_offers::{ReceiveOfferGuard, take_pending};
    use crate::daemon::file_service::service::FileService;
    use crate::daemon::file_service::testing::{
        canary, collected, file_endpoint, gc_store, outgoing, pending, receiver_service,
        service_with_store, transfer,
    };
    use crate::daemon::transfers;

    #[tokio::test]
    async fn provider_completion_keeps_modern_same_content_offers_until_exact_replies() {
        let tmp = tempfile::tempdir().unwrap();
        let service = receiver_service(tmp.path()).await;
        let peer = SecretKey::generate().public();
        let mut first = outgoing(&service, peer, 1);
        let mut second = outgoing(&service, peer, 2);
        let first_id = first.transfer_id;
        let second_id = second.transfer_id;
        let first_offer = first.offer_id;
        let second_offer = second.offer_id;
        let hash = first.blob_hash.into();
        first.blob_tag = Some(send_offer(&hash, &peer, first_offer));
        second.blob_tag = Some(send_offer(&hash, &peer, second_offer));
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
        assert_eq!(
            transfer(&service, first_id).state,
            transfers::TransferState::Failed
        );
        assert_eq!(
            transfer(&service, second_id).state,
            transfers::TransferState::Done
        );
    }

    #[tokio::test]
    async fn canceled_receive_restores_the_offer_and_keeps_its_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let (service, store) = gc_service(tmp.path()).await;
        let src = tmp.path().join("payload.bin");
        std::fs::write(&src, vec![7u8; 64 * 1024]).unwrap();
        let temp = store.blobs().add_path(&src).temp_tag().await.unwrap();
        let hash = temp.hash();
        let tag = recv(&hash, 1);
        store
            .tags()
            .set(&tag, temp.hash_and_format())
            .await
            .unwrap();
        drop(temp);

        let mut file = pending(1);
        file.blob_hash = hash;
        let queue = &service.pending_files;
        queue.lock().unwrap().extend([file, pending(2)]);
        let mut changes = service.transfers.subscribe();
        let offer = ReceiveOfferGuard {
            service: Arc::clone(&service),
            file: take_pending(&mut queue.lock().unwrap(), 1),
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
        service.reclaim_blob(tag);
        collected(&store, hash, "the rejected receive").await;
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
            send(&hash, &a),
            format!("send/{}/{}", content.to_hex(), a.fmt_short())
        );
        assert_ne!(send(&hash, &a), send(&hash, &b));
        // ...and stable, since the name is re-derived rather than stored: the
        // reclaim after a daemon restart has to find the same tag.
        assert_eq!(send(&hash, &a), send(&hash, &a));
    }

    /// Same, for two senders offering identical content: accepting one offer
    /// must not collect the blob the other is still fetching.
    #[test]
    fn recv_tags_are_per_offer() {
        let hash = iroh_blobs::Hash::from_bytes(*blake3::hash(b"same file").as_bytes());
        assert_ne!(recv(&hash, 1), recv(&hash, 2));
    }

    /// A receiver on a [`gc_store`], and that store.
    async fn gc_service(tmp: &Path) -> (Arc<FileService>, FsStore) {
        config::set_thread_config_dir(tmp.join("config"));
        let store = gc_store(tmp).await;
        let endpoint = file_endpoint(iroh::address_lookup::memory::MemoryLookup::new()).await;
        (service_with_store(endpoint, store.clone()), store)
    }
}
