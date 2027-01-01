//! Heartwood Native 8 KiB Slotted-Page B+Tree and Packed Binary Tuple Codec.

pub mod btree;
pub mod slotted;
pub mod tuple;
pub mod value;

pub use btree::BPlusTree;
pub use slotted::SlottedPage;
pub use tuple::{ROW_VER_HEADER_BYTES, TupleLayout};
pub use value::{
    BTreeError, BlobManifestRef, BlobValue, DataType, INLINE_BLOB_THRESHOLD, Value,
    encode_sortable_key, f64_total_key,
};

#[cfg(test)]
mod tests {
    use heartwood_wal::StorageManager;
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn binary_tuple_layout_supports_ledger_i128_blob_refs_and_o1_row_version() {
        let layout = TupleLayout::new(vec![
            DataType::Uuid,
            DataType::Text,
            DataType::Ledger,
            DataType::Blob,
            DataType::JsonDoc,
        ]);

        let id = Uuid::now_v7();
        let blob_ref = BlobValue::ChunkedRef(BlobManifestRef {
            blob_id: "b3_deadbeef".into(),
            total_size: 12_500_000,
            mime_type: "application/pdf".into(),
            chunk_hashes: vec!["c1".into(), "c2".into()],
        });
        let row = vec![
            Value::Uuid(id),
            Value::Text("treasury@heartwood.db".into()),
            Value::Ledger(9_500_000_000_000_000_000_000i128),
            Value::Blob(blob_ref.clone()),
            Value::JsonDoc(serde_json::json!({"roles": ["auditor", "signer"]})),
        ];

        let encoded = layout.encode_with_version(77, &row).unwrap();
        assert_eq!(TupleLayout::decode_row_version(&encoded).unwrap(), 77);
        assert_eq!(layout.decode_column(&encoded, 0).unwrap(), Value::Uuid(id));
        assert_eq!(
            layout.decode_column(&encoded, 2).unwrap(),
            Value::Ledger(9_500_000_000_000_000_000_000i128)
        );
        assert_eq!(
            layout.decode_column(&encoded, 3).unwrap(),
            Value::Blob(blob_ref)
        );
        let (ver, decoded) = layout.decode_all_with_version(&encoded).unwrap();
        assert_eq!(ver, 77);
        assert_eq!(decoded, row);

        // Selective projection skips JSON/Blob/Text columns in O(1) while reading Ledger i128!
        let mask = [true, false, true, false, false];
        let (sel_ver, sel_decoded) = layout
            .decode_selected_with_version(&encoded, &mask)
            .unwrap();
        assert_eq!(sel_ver, 77);
        assert_eq!(sel_decoded[0], Value::Uuid(id));
        assert_eq!(sel_decoded[1], Value::Null);
        assert_eq!(
            sel_decoded[2],
            Value::Ledger(9_500_000_000_000_000_000_000i128)
        );
        assert_eq!(sel_decoded[3], Value::Null);
        assert_eq!(sel_decoded[4], Value::Null);
    }

    #[test]
    fn slotted_bplustree_supports_lock_free_mvcc_snapshots_splits_and_overflow() {
        let dir = tempdir().unwrap();
        let storage = StorageManager::open(dir.path()).unwrap();
        let tree = BPlusTree::new(101);

        for batch in 0..6u64 {
            let mut ov = storage.begin_overlay();
            for i in 0..200u64 {
                let n = (batch * 200 + i) as i64;
                let mixed = (n * 7919) % 1200;
                let key = encode_sortable_key(&[Value::Ledger(mixed as i128)]);
                let val = format!("payload_row_{mixed:05}_{}", "x".repeat(120)).into_bytes();
                tree.insert(&storage, &mut ov, &key, &val, false).unwrap();
            }
            storage.commit_overlay(batch + 1, 10_000 + batch, ov).unwrap();
        }

        // Pin immutable snapshot at LSN 6 before inserting row 999_999 at LSN 7!
        let snap_lsn6 = storage.latest_snapshot();
        assert_eq!(tree.entry_count(&*snap_lsn6, None).unwrap(), 1200);

        {
            let mut ov = storage.begin_overlay();
            let big_key = encode_sortable_key(&[Value::Ledger(999_999)]);
            let big_payload = vec![b'Z'; 40_960];
            tree.insert(&storage, &mut ov, &big_key, &big_payload, false)
                .unwrap();
            storage.commit_overlay(7, 20_000, ov).unwrap();
        }

        // Wait-free MVCC check: pinned `snap_lsn6` still sees 1200 rows, while `latest_snapshot` sees 1201!
        assert_eq!(tree.entry_count(&*snap_lsn6, None).unwrap(), 1200);
        assert_eq!(storage.min_pinned_snapshot_lsn(), 6);
        drop(snap_lsn6);
        assert_eq!(storage.min_pinned_snapshot_lsn(), 7);
        assert_eq!(tree.entry_count(&*storage.latest_snapshot(), None).unwrap(), 1201);
    }

    #[test]
    fn bplustree_reclaims_and_reuses_empty_leaves_and_overflow_pages_with_zero_file_bloat() {
        let dir = tempdir().unwrap();
        let storage = StorageManager::open(dir.path()).unwrap();
        let tree = BPlusTree::new(202);

        // 1. Insert 250 chronological rows + 10 multi-page overflow rows
        {
            let mut ov = storage.begin_overlay();
            for i in 0..250i64 {
                let k = encode_sortable_key(&[Value::BigInt(i)]);
                let v = if i % 25 == 0 {
                    vec![b'O'; 20_000] // 3 chained Overflow pages each!
                } else {
                    vec![b'R'; 350]
                };
                tree.insert(&storage, &mut ov, &k, &v, false).unwrap();
            }
            storage.commit_overlay(1, 1000, ov).unwrap();
        }
        let peak_pages = storage.space_page_count(202);
        assert!(peak_pages > 20);
        assert_eq!(tree.free_page_count(&storage, None).unwrap(), 0);

        // 2. Prune the oldest 200 rows (simulating HOT -> 7-YEAR WORM ARCHIVE rollover!)
        {
            let mut ov = storage.begin_overlay();
            for i in 0..200i64 {
                let k = encode_sortable_key(&[Value::BigInt(i)]);
                let removed = tree.delete(&storage, &mut ov, &k).unwrap();
                assert!(removed.is_some());
            }
            storage.commit_overlay(2, 2000, ov).unwrap();
        }
        let reclaimed = tree.free_page_count(&storage, None).unwrap();
        assert!(reclaimed >= 20, "Expected reclaimed leaf + overflow pages, got {reclaimed}");
        assert_eq!(tree.entry_count(&storage, None).unwrap(), 50);

        // 3. Insert 200 brand-new rows -> MUST recycle freelist pages without growing `space_page_count`!
        {
            let mut ov = storage.begin_overlay();
            for i in 250..450i64 {
                let k = encode_sortable_key(&[Value::BigInt(i)]);
                let v = if i % 25 == 0 {
                    vec![b'N'; 20_000]
                } else {
                    vec![b'M'; 350]
                };
                tree.insert(&storage, &mut ov, &k, &v, false).unwrap();
            }
            storage.commit_overlay(3, 3000, ov).unwrap();
        }
        assert_eq!(tree.entry_count(&storage, None).unwrap(), 250);
        assert_eq!(tree.free_page_count(&storage, None).unwrap(), 0);
        // Without recycling this would have grown from 52 to ~94 pages; with freelist reuse it stays within 1 boundary split page!
        assert!(
            storage.space_page_count(202) <= peak_pages + 1,
            "Expected <= {} pages after full freelist reuse, got {}",
            peak_pages + 1,
            storage.space_page_count(202)
        );
    }
}
