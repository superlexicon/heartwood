//! Heartwood Native Quorum Streaming `BLOB` Chunk Vault & 7-Year WORM Retention Enforcer.

pub mod chunk_store;
pub mod vault;

pub use chunk_store::{
    BoxChunkFuture, ChunkStoreError, DEFAULT_CHUNK_SIZE, LocalChunkStore, LocalOnlyChunkMesh,
    PeerChunkMesh, ScopedPeerChunkMesh, select_replica_nodes,
};
pub use vault::{
    BlobPinRecord, BlobUploadAuthenticator, BlobVault, BlobVaultError,
    DEFAULT_MAX_ACTOR_UPLOAD_BYTES_PER_MIN, DEFAULT_MAX_BLOB_SIZE_BYTES,
    DEFAULT_MAX_UPLOADS_PER_ACTOR, DEFAULT_STAGED_BLOB_TTL, MAX_ALLOWED_BLOB_CAP_BYTES,
    SignedBlobQuery, blob_router,
};

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn blob_vault_multi_chunk_range_read_signed_urls_and_worm_retention_lock_verify() {
        let dir = tempdir().unwrap();
        let vault = BlobVault::open_standalone(dir.path(), b"heartwood-master-dek").unwrap();

        // 1. Stream a 3.4 MiB binary spanning two 2 MiB ChaCha20-Poly1305 + BLAKE3 chunks!
        let large_payload: Vec<u8> = (0..3_400_000usize).map(|i| (i % 251) as u8).collect();
        let manifest = vault
            .upload_blob("application/pdf", &large_payload)
            .await
            .unwrap();
        assert_eq!(manifest.chunk_hashes.len(), 2);

        // 2. Verify Range read crossing the 2 MiB chunk boundary (`2_097_100..=2_097_300`)
        let range_bytes = vault
            .read_blob_range(&manifest, 2_097_100, 2_097_300)
            .await
            .unwrap();
        assert_eq!(range_bytes, &large_payload[2_097_100..=2_097_300]);

        // 3. Verify HMAC-SHA256 signed download URL verification & expiration
        let signed = vault.sign_download_url("http://127.0.0.1:8080", &manifest.blob_id, 5_000);
        let sig_hex = signed.split("sig=").nth(1).unwrap();
        vault
            .verify_signed_download(&manifest.blob_id, 5_000, sig_hex, 4_000)
            .unwrap();
        assert!(
            vault
                .verify_signed_download(&manifest.blob_id, 5_000, sig_hex, 6_000)
                .is_err()
        );

        // 4. Pin manifest with a 7-year WORM lock (`retain_until_hlc = 1_000_000`) and verify deletion fails!
        vault.pin_manifest(manifest.clone(), 1_000_000);
        vault.decrement_ref(&manifest.blob_id); // Even after live row is deleted (ref_count = 0)...
        let worm_err = vault
            .try_purge_blob(&manifest.blob_id, 500_000)
            .unwrap_err();
        assert!(matches!(
            worm_err,
            BlobVaultError::WormRetentionLocked { .. }
        ));

        // Once 7-year WORM window expires (`current_hlc >= 1_000_000`), purge succeeds cleanly!
        let purged = vault.try_purge_blob(&manifest.blob_id, 1_000_001).unwrap();
        assert!(purged);

        // 5. Verify multi-frame constant-memory streaming upload (`upload_blob_stream`) + `stream_blob_range`
        let frames: Vec<Result<bytes::Bytes, std::convert::Infallible>> = (0..35usize)
            .map(|k| Ok(bytes::Bytes::from(vec![(k % 251) as u8; 100_000]))) // 3.5 MiB in 100 KB frames
            .collect();
        let stream_manifest = vault
            .upload_blob_stream("video/mp4", futures_util::stream::iter(frames))
            .await
            .unwrap();
        assert_eq!(stream_manifest.total_size, 3_500_000);
        assert_eq!(stream_manifest.chunk_hashes.len(), 2);

        let mut egress = vault
            .stream_blob_range(stream_manifest, 2_000_000, 2_200_000)
            .unwrap();
        let mut received = 0usize;
        while let Some(chunk_res) = futures_util::StreamExt::next(&mut egress).await {
            received += chunk_res.unwrap().len();
        }
        assert_eq!(received, 200_001);

        // 6. Verify KYC document / selfie size cap enforcement (both direct stream & chunked sessions!)
        let capped_vault = vault.clone().with_max_blob_size(4 * 1024 * 1024); // 4 MiB cap (2 chunks)
        let oversize = vec![0xABu8; 4 * 1024 * 1024 + 1];
        assert!(matches!(
            capped_vault.upload_blob("image/jpeg", &oversize).await,
            Err(BlobVaultError::BlobTooLarge { .. })
        ));
        // Reject total_size_bytes > max_blob_bytes or expected_chunks > max_chunks upfront on init!
        assert!(matches!(
            capped_vault.init_chunked_upload("video/mp4", Some(3), Some(5 * 1024 * 1024)),
            Err(BlobVaultError::BlobTooLarge { .. })
        ));
        assert!(matches!(
            capped_vault.init_chunked_upload("video/mp4", Some(17), None),
            Err(BlobVaultError::BlobTooLarge { .. })
        ));
        // Reject cumulative chunk overrun even when expected_chunks & total_size_bytes were omitted!
        let uid = capped_vault
            .init_chunked_upload("image/png", None, None)
            .unwrap();
        capped_vault
            .put_upload_chunk(&uid, 0, &vec![0x11u8; DEFAULT_CHUNK_SIZE])
            .await
            .unwrap();
        capped_vault
            .put_upload_chunk(&uid, 1, &vec![0x22u8; DEFAULT_CHUNK_SIZE])
            .await
            .unwrap();
        assert!(matches!(
            capped_vault.put_upload_chunk(&uid, 2, &[0x33u8; 1024]).await,
            Err(BlobVaultError::BlobTooLarge { .. })
        ));

        // 7. Verify per-node DEK isolation on LocalChunkStore (Node 2 DEK & platform_secret cannot decrypt Node 1 disk chunks!)
        let n1_dek = [0x11u8; 32];
        let n2_dek = [0x22u8; 32];
        let n1_store = LocalChunkStore::open_with_node_dek(&dir.path().join("n1_iso"), &n1_dek).unwrap();
        let n2_store = LocalChunkStore::open_with_node_dek(&dir.path().join("n2_iso"), &n2_dek).unwrap();
        let plat_store = LocalChunkStore::open(&dir.path().join("plat_iso"), b"shared-platform-secret").unwrap();
        let (chk_hex, n1_disk_env) = n1_store.seal_and_store_plaintext(b"top-secret-kyc-passport-scan").unwrap();
        assert!(n2_store.decrypt_and_verify(&chk_hex, &n1_disk_env).is_err());
        assert!(plat_store.decrypt_and_verify(&chk_hex, &n1_disk_env).is_err());

        // 8. Verify per-actor upload ownership (`UnauthorizedUploadOwner`) & quotas (`UploadQuotaExceeded`)!
        let quota_vault = BlobVault::open_standalone(&dir.path().join("q_vault"), b"q-dek")
            .unwrap()
            .with_actor_upload_quotas(2, 4096);
        let alice_u1 = quota_vault
            .init_chunked_upload_for_actor(Some("principal:alice"), "image/jpeg", Some(1), Some(1024))
            .unwrap();
        // Bob attempting to hijack Alice's upload session MUST fail without destroying Alice's session!
        assert!(matches!(
            quota_vault
                .put_upload_chunk_for_actor(Some("principal:bob"), &alice_u1, 0, &[0xAAu8; 512])
                .await,
            Err(BlobVaultError::UnauthorizedUploadOwner(_))
        ));
        assert!(matches!(
            quota_vault.complete_chunked_upload_for_actor(Some("principal:bob"), &alice_u1),
            Err(BlobVaultError::UnauthorizedUploadOwner(_))
        ));
        // Alice can still complete her untouched session!
        quota_vault
            .put_upload_chunk_for_actor(Some("principal:alice"), &alice_u1, 0, &[0xBBu8; 1024])
            .await
            .unwrap();
        quota_vault
            .complete_chunked_upload_for_actor(Some("principal:alice"), &alice_u1)
            .unwrap();

        // Concurrency cap (max 2 active uploads for principal:alice)
        let _s1 = quota_vault
            .init_chunked_upload_for_actor(Some("principal:alice"), "image/png", Some(1), None)
            .unwrap();
        let _s2 = quota_vault
            .init_chunked_upload_for_actor(Some("principal:alice"), "image/png", Some(1), None)
            .unwrap();
        assert!(matches!(
            quota_vault.init_chunked_upload_for_actor(Some("principal:alice"), "image/png", Some(1), None),
            Err(BlobVaultError::UploadQuotaExceeded(_))
        ));
        // Per-minute byte budget cap (1024 already uploaded + 3500 > 4096 bytes/min)
        assert!(matches!(
            quota_vault
                .put_upload_chunk_for_actor(Some("principal:alice"), &_s1, 0, &[0xCCu8; 3500])
                .await,
            Err(BlobVaultError::UploadQuotaExceeded(_))
        ));

        // 9. Verify Orphan Staged-Blob TTL Garbage Collection (`gc_expired_staged_blobs`):
        //    Unreferenced (`ref_count == 0`) uploads expire and purge `.chk` files from disk,
        //    while SQL-pinned (`ref_count >= 1`) blobs are strictly preserved!
        let ttl_vault = BlobVault::open_standalone(&dir.path().join("ttl_vault"), b"ttl-dek")
            .unwrap()
            .with_staged_blob_ttl(std::time::Duration::from_millis(50));
        let orphan_manifest = ttl_vault
            .upload_blob("image/png", &[0x5Au8; 16_384])
            .await
            .unwrap();
        let pinned_manifest = ttl_vault
            .upload_blob("application/pdf", &[0xA5u8; 16_384])
            .await
            .unwrap();
        ttl_vault.pin_manifest(pinned_manifest.clone(), 0);
        assert!(ttl_vault.get_pin(&orphan_manifest.blob_id).is_some());
        assert!(ttl_vault.chunk_store().has_chunk(&orphan_manifest.chunk_hashes[0]));

        tokio::time::sleep(std::time::Duration::from_millis(75)).await;
        let purged = ttl_vault.gc_expired_staged_blobs();
        assert_eq!(purged, 1, "Expected 1 expired orphan staged blob purged");
        assert!(ttl_vault.get_pin(&orphan_manifest.blob_id).is_none());
        assert!(
            !ttl_vault
                .chunk_store()
                .has_chunk(&orphan_manifest.chunk_hashes[0]),
            "Orphan staged blob chunk must be physically deleted from disk after TTL"
        );
        // Pinned blob must remain completely intact!
        let (_, pinned_read) = ttl_vault
            .read_blob_by_id(&pinned_manifest.blob_id)
            .await
            .unwrap();
        assert_eq!(pinned_read.len(), 16_384);
    }
}
