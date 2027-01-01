//! Heartwood CoW MVCC Snapshot Manager, Checksummed Redo-Only WAL, and NO-STEAL SAVEPOINT Overlay.

pub mod cipher;
pub mod memlock;
pub mod overlay;
pub mod page;
pub mod pool;
pub mod wal;

pub use cipher::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, ENCRYPTED_MANIFEST_MAGIC, ENCRYPTED_PAGE_STRIDE, PageDiskCipher,
};
pub use memlock::{LockedSecret32, harden_process_memory, is_core_dump_disabled, wipe_slice};
pub use overlay::SavepointOverlay;
pub use page::{
    INVALID_PAGE_ID, PAGE_HEADER_SIZE, PAGE_MAGIC, PAGE_SIZE, Page, PageAddr, PageId, PageKind,
    WalError,
};
pub use pool::{
    HostedVaultSnapshotMeta, PageSource, SNAPSHOT_PAGES_PER_CHUNK, SnapshotChunkManifest,
    SnapshotSpaceManifest, SnapshotStagingImporter, SnapshotView, StorageManager, StorageSnapshot,
    VIRTUAL_SPACE_LOCAL_MASK, VIRTUAL_SPACE_SLOT_SHIFT,
};
pub use wal::{RecoveredWalState, RedoWal};

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn savepoint_rollback_and_cow_mvcc_snapshot_isolation_verify() {
        let dir = tempdir().unwrap();
        let storage = StorageManager::open(dir.path()).unwrap();

        let mut overlay = storage.begin_overlay();
        let (addr1, mut p1) = overlay.allocate_page(100, PageKind::BTreeLeaf);
        p1.data[64..68].copy_from_slice(b"V1_A");
        overlay.put_dirty(addr1, p1);

        let sp = overlay.savepoint();
        let (addr2, mut p2) = overlay.allocate_page(100, PageKind::BTreeLeaf);
        p2.data[64..67].copy_from_slice(b"BAD");
        overlay.put_dirty(addr2, p2);
        overlay.rollback_to_savepoint(sp).unwrap();

        let snap_v1 = storage.commit_overlay(1, 1000, overlay).unwrap();
        assert_eq!(snap_v1.lsn, 1);

        // Concurrent writer commits V2 overwriting addr1 while reader still holds `snap_v1`!
        let mut ov2 = storage.begin_overlay();
        let mut p1_v2 = (*snap_v1.read_page_pinned(addr1).unwrap()).clone();
        p1_v2.data[64..68].copy_from_slice(b"V2_B");
        ov2.put_dirty(addr1, p1_v2);
        let snap_v2 = storage.commit_overlay(2, 2000, ov2).unwrap();

        // Pinned MVCC reader at LSN 1 still sees V1_A with 0 locks, while new readers see V2_B!
        assert_eq!(&snap_v1.read_page_pinned(addr1).unwrap().data[64..68], b"V1_A");
        assert_eq!(&snap_v2.read_page_pinned(addr1).unwrap().data[64..68], b"V2_B");
    }

    #[test]
    fn redo_wal_recovers_committed_frames_and_truncates_torn_power_loss_tail() {
        let dir = tempdir().unwrap();
        let addr = PageAddr::new(200, 0);

        {
            let storage = StorageManager::open_with_checkpoint_threshold(dir.path(), 0).unwrap();
            let mut ov = storage.begin_overlay();
            let (_, mut page) = ov.allocate_page(200, PageKind::BTreeLeaf);
            page.data[100..111].copy_from_slice(b"COMMITTED_1");
            ov.put_dirty(addr, page);
            ov.set_catalog_meta(b"catalog_v3".to_vec());
            storage.commit_overlay(10, 5000, ov).unwrap();
        }

        let wal_path = dir.path().join("redo.wal");
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(b"WALF\x0b\x00\x00\x00\x00\x00\x00\x00_TORN_POWER_LOSS_BYTES")
                .unwrap();
            f.sync_all().unwrap();
        }

        std::fs::remove_dir_all(dir.path().join("spaces")).unwrap();

        let recovered = StorageManager::open_with_checkpoint_threshold(dir.path(), 0).unwrap();
        assert_eq!(recovered.last_applied_lsn(), 10);
        assert_eq!(recovered.catalog_meta().as_deref(), Some(&b"catalog_v3"[..]));
        let page = recovered.read_page(addr, None).unwrap();
        assert_eq!(&page.data[100..111], b"COMMITTED_1");
    }

    #[test]
    fn chacha20poly1305_encryption_at_rest_protects_pages_wal_and_manifest_with_identical_bft_root_blake3() {
        let dir_enc_a = tempdir().unwrap();
        let dir_enc_b = tempdir().unwrap();
        let dir_plain = tempdir().unwrap();

        let dek_a = [0x41u8; 32];
        let dek_b = [0x7Bu8; 32];
        let wrong_dek = [0xFFu8; 32];
        let secret_marker = b"TOP_SECRET_ARGON2_HASH_DO_NOT_LEAK_TO_DISK";
        let secret_meta = b"SECRET_CATALOG_SCHEMA_USERS_WALLETS_V3";
        let addr = PageAddr::new(300, 0);

        // 1. Write identical logical B+Tree page + catalog metadata to:
        //    - Encrypted node A (`dek_a`)
        //    - Encrypted node B (`dek_b`)
        //    - Unencrypted node C
        let write_logical_state = |st: &StorageManager| {
            let mut ov = st.begin_overlay();
            let (_, mut p) = ov.allocate_page(300, PageKind::BTreeLeaf);
            p.data[128..128 + secret_marker.len()].copy_from_slice(secret_marker);
            ov.put_dirty(addr, p);
            ov.set_catalog_meta(secret_meta.to_vec());
            st.commit_overlay(7, 77_000, ov).unwrap();
        };

        let st_a = StorageManager::open_encrypted(dir_enc_a.path(), dek_a).unwrap();
        let st_plain = StorageManager::open(dir_plain.path()).unwrap();
        write_logical_state(&st_a);
        write_logical_state(&st_plain);

        // 2. Before checkpoint: verify `redo.wal` on `dir_enc_a` contains ZERO bytes of `secret_marker` or `secret_meta`!
        let raw_wal_a = std::fs::read(dir_enc_a.path().join("redo.wal")).unwrap();
        assert!(
            !raw_wal_a
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "Encrypted redo.wal leaked sensitive page plaintext!"
        );
        assert!(
            !raw_wal_a
                .windows(secret_meta.len())
                .any(|w| w == secret_meta),
            "Encrypted redo.wal leaked catalog schema metadata!"
        );

        // 3. Force checkpoint to `.hwd` space files & `checkpoint.manifest`, then verify ZERO plaintext on disk!
        st_a.checkpoint().unwrap();
        st_plain.checkpoint().unwrap();

        let hwd_path_a = dir_enc_a.path().join("spaces/space_000300.hwd");
        let raw_hwd_a = std::fs::read(&hwd_path_a).unwrap();
        assert_eq!(raw_hwd_a.len(), ENCRYPTED_PAGE_STRIDE);
        assert!(
            !raw_hwd_a
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "Encrypted .hwd space file leaked sensitive page plaintext!"
        );
        let raw_manifest_a = std::fs::read(dir_enc_a.path().join("checkpoint.manifest")).unwrap();
        assert!(
            !raw_manifest_a
                .windows(secret_meta.len())
                .any(|w| w == secret_meta),
            "Encrypted checkpoint.manifest leaked catalog schema metadata!"
        );

        // 4. Verify chunked BFT snapshot fast-forward from Node A (`dek_a`) -> Node B (`dek_b`)
        //    preserves IDENTICAL `root_blake3` digests across nodes with DIFFERENT local disk DEKs!
        let (manifest_a, snap_a) = st_a.export_chunked_manifest(None).unwrap().unwrap();
        let (manifest_plain, _) = st_plain.export_chunked_manifest(None).unwrap().unwrap();
        assert_eq!(
            manifest_a.root_blake3, manifest_plain.root_blake3,
            "Local disk encryption must NEVER alter BFT state-root BLAKE3 digest!"
        );

        let st_b = StorageManager::open_encrypted(dir_enc_b.path(), dek_b).unwrap();
        let mut importer_b = st_b.begin_chunked_import(manifest_a.clone()).unwrap();
        let chunk_0 = snap_a.read_space_chunk(300, 0).unwrap();
        importer_b.write_verified_chunk(300, 0, &chunk_0).unwrap();
        st_b.finalize_chunked_import(importer_b).unwrap();

        let (manifest_b, _) = st_b.export_chunked_manifest(None).unwrap().unwrap();
        assert_eq!(manifest_b.root_blake3, manifest_a.root_blake3);
        drop(st_a);
        drop(st_b);

        // 5. Reopen `dir_enc_a` with WRONG key or NO key -> MUST fail closed!
        assert!(matches!(
            StorageManager::open_encrypted(dir_enc_a.path(), wrong_dek),
            Err(WalError::DiskDecryptionFailed(_))
        ));
        assert!(matches!(
            StorageManager::open(dir_enc_a.path()),
            Err(WalError::DiskDecryptionFailed(_))
        ));

        // 6. Reopen `dir_enc_a` with `dek_a` and `dir_enc_b` with `dek_b` -> recovers exact data!
        let reopened_a = StorageManager::open_encrypted(dir_enc_a.path(), dek_a).unwrap();
        let page_a = reopened_a.read_page(addr, None).unwrap();
        assert_eq!(
            &page_a.data[128..128 + secret_marker.len()],
            secret_marker
        );

        let reopened_b = StorageManager::open_encrypted(dir_enc_b.path(), dek_b).unwrap();
        let page_b = reopened_b.read_page(addr, None).unwrap();
        assert_eq!(
            &page_b.data[128..128 + secret_marker.len()],
            secret_marker
        );
    }
}
