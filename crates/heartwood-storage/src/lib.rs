//! Heartwood Unified Living-Ring + Sealed-Heartwood Storage Engine & 7-Year WORM Archiver.

pub mod db;
pub mod events;

pub use db::{
    AdminAccountRecord, AdminRoleRecord, AsOfTarget, DEFAULT_OPERATIONAL_ADMIN_MAX_DECRYPT_PER_MIN,
    DecryptionAuditRecord, FrozenPrincipalRecord, HeartwoodDatabase, HeartwoodDbError,
    HistoricalExportReport, HostedAppVaultBridge, PersistedGovernanceState,
    PrincipalScopeGrantRecord, RollbackAuditRecord, RollbackCertVerifier, RollbackDryRunReport,
    SecurityThreatRecord, ServiceAccountRecord, ServiceRoleRecord, SignedEndpointExecutor,
    VerifiedAccountFreeze, VerifiedAdminAccountRevoke, VerifiedAdminAccountUpsert,
    VerifiedAdminRoleUpsert, VerifiedDestructiveDdl, VerifiedRollbackMeta, VerifiedRuntimePolicy,
    VerifiedServiceAccountRevoke, VerifiedServiceAccountUpsert, VerifiedServiceRoleUpsert,
    VerifiedSuperadminRotation, canonical_validator_threat_proof_bytes, validate_threat_subject,
};
pub use heartwood_sql::ServiceAccessMode;
pub use heartwood_wal::{
    HostedVaultSnapshotMeta, SNAPSHOT_PAGES_PER_CHUNK, SnapshotChunkManifest,
    SnapshotSpaceManifest, SnapshotStagingImporter, SnapshotView, StorageSnapshot,
    VIRTUAL_SPACE_LOCAL_MASK, VIRTUAL_SPACE_SLOT_SHIFT,
};
pub type HybridDatabase = HeartwoodDatabase;
pub type HybridDbError = HeartwoodDbError;
pub use events::{
    AcmeChallengeKind, AcmeChallengeRecord, AutoscaleAction, AutoscaleLeaseRecord,
    AutoscalePolicyConfig, ChangeEvent, CmdOutcome, CmdPayload,
    DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS, DEFAULT_PLATFORM_TLS_SLOT, HistoryArchiveSegment,
    NodeLoadSample, PersistedAutoscaleState, PersistedClusterTlsBundle, PersistedHostedAppRecord,
    RejectCode, SourceKind, StandbyHostSpec, StateMachineCmd, StaticAssetEntry,
    StaticWebBundleManifest, ThreatEnforcementAction, ValidatorThreatObservation,
    canonical_acme_challenge_proof_bytes, canonical_acme_dns_ready_proof_bytes,
    canonical_acme_remove_proof_bytes, canonical_autoscale_lease_proof_bytes,
    canonical_cluster_tls_bundle_proof_bytes, canonical_node_telemetry_proof_bytes,
};

#[cfg(test)]
mod tests {
    use heartwood_blobs::BlobVaultError;
    use heartwood_btree::Value;
    use heartwood_sql::{SqlParams, parse_sql};
    use tempfile::tempdir;
    use tokio_stream::StreamExt;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn custom_parser_bans_autoincrement_nondeterministic_functions_and_reserved_history_names() {
        let bad_autoinc = "CREATE TABLE users (id BIGINT PRIMARY KEY AUTOINCREMENT, email TEXT)";
        assert!(parse_sql(bad_autoinc).unwrap_err().to_string().contains("AUTOINCREMENT"));

        let bad_now = "INSERT INTO users VALUES ($1, NOW())";
        assert!(parse_sql(bad_now).unwrap_err().to_string().contains(":hlc_now"));

        let bad_no_pk = "CREATE TABLE logs (msg TEXT NOT NULL)";
        assert!(parse_sql(bad_no_pk).unwrap_err().to_string().contains("PRIMARY KEY"));
    }

    #[tokio::test]
    async fn unified_history_stream_streaming_blobs_and_seven_year_worm_archiver_verify() {
        let dir = tempdir().unwrap();
        let db = HeartwoodDatabase::open(dir.path()).unwrap();

        // 1. Create `wallets` with HOT 30 DAYS, ARCHIVE 7 YEARS IMMUTABLE, LEDGER(MIN 0), and BLOB
        let ddl = "
            CREATE TABLE wallets (
                id UUID PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                secret_hash TEXT NOT NULL REDACTED,
                balance LEDGER(MIN 0) NOT NULL,
                kyc_blob BLOB
            ) WITH HISTORY (
                HOT 30 DAYS MAX 100 MB,
                ARCHIVE 7 YEARS IMMUTABLE
            );
        ";
        db.apply_committed_batch(
            1,
            1_000_000,
            &[StateMachineCmd {
                idempotency_key: "ddl-1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: ddl.into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        // 2. Upload a 2.5 MiB KYC PDF out-of-band into BlobVault and link its BlobManifestRef in SQL!
        let kyc_bytes: Vec<u8> = (0..2_500_000usize).map(|i| (i % 239) as u8).collect();
        let kyc_manifest = db
            .blob_vault()
            .upload_blob("application/pdf", &kyc_bytes)
            .await
            .unwrap();

        let wid = Uuid::now_v7();
        let day_ms = 86_400_000u64;
        let t0 = 10 * day_ms; // Day 10 (will expire when compacted at Day 60!)
        db.apply_committed_batch(
            2,
            t0,
            &[StateMachineCmd {
                idempotency_key: "ins-w1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO wallets VALUES ($1, $2, $3, $4, $5) CONTEXT '{\"step\":\"open\"}'".into(),
                    params: SqlParams::new()
                        .push(wid)
                        .push("alice@heartwood.io")
                        .push("argon2$secret")
                        .push(10_000i128)
                        .push(kyc_manifest.clone()),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        // Day 15: DEBIT 2_500 (also older than 30 days at Day 60)
        db.apply_committed_batch(
            3,
            15 * day_ms,
            &[StateMachineCmd {
                idempotency_key: "debit-w1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "UPDATE wallets SET balance = DEBIT(balance, 2500) WHERE id = $1".into(),
                    params: SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        // Day 55: CREDIT 500 (within HOT 30 DAYS window at Day 60!)
        db.apply_committed_batch(
            4,
            55 * day_ms,
            &[StateMachineCmd {
                idempotency_key: "credit-w1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "UPDATE wallets SET balance = CREDIT(balance, 500) WHERE id = $1".into(),
                    params: SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        // 3. Verify resumable `.changes(0)` catches up all 3 events directly from `wallets_history`
        //    with 1.5 us Living-Ring entity hydration and REDACTED secret_hash stripped!
        let mut stream = db.watch_changes(Some("wallets".into()), 0).unwrap();
        let e1 = stream.next().await.unwrap();
        let e2 = stream.next().await.unwrap();
        let e3 = stream.next().await.unwrap();
        assert_eq!(e1.op, "INSERT");
        assert_eq!(e2.op, "DEBIT");
        assert_eq!(e3.op, "CREDIT");
        assert!(e1.new_val.as_ref().unwrap().get("secret_hash").is_none());
        assert_eq!(e3.new_val.as_ref().unwrap()["balance"], 8000);

        // 4. Run HOT -> 7-YEAR WORM ARCHIVE compaction at Day 60!
        //    Events at Day 10 (+10000) and Day 15 (-2500) roll into encrypted WORM chunks;
        //    Event at Day 55 (+500) stays in hot NVMe B+Tree!
        let segments = db
            .compact_expired_history_local(5, 60 * day_ms)
            .await
            .unwrap();
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].row_count, 2);

        // Hot-only query now sees only the 1 recent row (+500)...
        let (_, hot_only) = db
            .query_sql(
                "SELECT COUNT(*), SUM(balance_delta) FROM wallets_history WHERE entity_id = $1",
                &SqlParams::new().push(wid),
            )
            .unwrap();
        assert_eq!(hot_only.rows[0][0], Value::BigInt(1));
        assert_eq!(hot_only.rows[0][1], Value::Ledger(500));

        // ...while `INCLUDE ARCHIVE` transparently merges encrypted 7-year WORM chunks + hot B+Tree!
        let (_, full_audit) = db
            .query_sql(
                "SELECT COUNT(*), SUM(balance_delta) FROM wallets_history INCLUDE ARCHIVE WHERE entity_id = $1",
                &SqlParams::new().push(wid),
            )
            .unwrap();
        assert_eq!(full_audit.rows[0][0], Value::BigInt(3));
        assert_eq!(full_audit.rows[0][1], Value::Ledger(8000));

        // 5. Verify 7-year WORM immutability blocks purging the archived chunk before 7 years!
        let arch_blob_id = &segments[0].blob_manifest.blob_id;
        db.blob_vault().decrement_ref(arch_blob_id);
        let err = db
            .blob_vault()
            .try_purge_blob(arch_blob_id, 365 * day_ms) // Only 1 year elapsed (< 7 years!)
            .unwrap_err();
        assert!(matches!(err, BlobVaultError::WormRetentionLocked { .. }));

        // 6. Verify Bloom filter + HLC zone-map pruning skips cold WORM chunk decryption completely
        //    when querying an unarchived `entity_id` or a non-overlapping `hlc_ts` window!
        let other_wallet = Uuid::now_v7();
        let (matched_other, total_segs) = db
            .explain_archive_pruning(
                "SELECT COUNT(*) FROM wallets_history INCLUDE ARCHIVE WHERE entity_id = $1",
                &SqlParams::new().push(other_wallet),
            )
            .unwrap();
        assert_eq!(total_segs, 1);
        assert_eq!(
            matched_other, 0,
            "256-byte BLAKE3 entity Bloom filter must prune segment for absent entity_id"
        );

        let (matched_hlc, _) = db
            .explain_archive_pruning(
                "SELECT COUNT(*) FROM wallets_history INCLUDE ARCHIVE WHERE entity_id = $1 AND hlc_ts BETWEEN $2 AND $3",
                &SqlParams::new()
                    .push(wid)
                    .push((40 * day_ms) as i64)
                    .push((59 * day_ms) as i64),
            )
            .unwrap();
        assert_eq!(
            matched_hlc, 0,
            "HLC min/max zone map must prune Day 10..15 WORM segment for Day 40..59 query"
        );

        let (matched_hit, _) = db
            .explain_archive_pruning(
                "SELECT COUNT(*) FROM wallets_history INCLUDE ARCHIVE WHERE entity_id = $1 AND hlc_ts <= $2",
                &SqlParams::new().push(wid).push((20 * day_ms) as i64),
            )
            .unwrap();
        assert_eq!(matched_hit, 1);
    }

    #[tokio::test]
    async fn reverse_delta_point_in_time_export_rewinds_inserts_updates_deletes_ledgers_blobs_nosql_and_worm_archives() {
        let dir = tempdir().unwrap();
        let db = HeartwoodDatabase::open(dir.path().join("live_db")).unwrap();
        let day_ms = 86_400_000u64;

        // LSN 1 (Day 1): Create table with LEDGER(MIN 0), UNIQUE(email), BLOB, and HOT 20 DAYS / ARCHIVE 7 YEARS
        db.apply_committed_batch(
            1,
            1 * day_ms,
            &[StateMachineCmd {
                idempotency_key: "ddl".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE accounts (
                        id UUID PRIMARY KEY,
                        email TEXT NOT NULL UNIQUE,
                        pin_hash TEXT NOT NULL REDACTED,
                        balance LEDGER(MIN 0) NOT NULL,
                        doc BLOB
                    ) WITH HISTORY (
                        HOT 20 DAYS MAX 100 MB,
                        ARCHIVE 7 YEARS IMMUTABLE
                    )"
                    .into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        let alice_id = Uuid::now_v7();
        let bob_id = Uuid::now_v7();
        let charlie_id = Uuid::now_v7();

        let doc_v1: Vec<u8> = (0..3_000usize).map(|i| (i % 233) as u8).collect();
        let manifest_v1 = db
            .blob_vault()
            .upload_blob("application/pdf", &doc_v1)
            .await
            .unwrap();

        // LSN 2 (Day 5): Insert Alice (balance=1000, email=alice_v1@hw.io, doc=manifest_v1) and Bob (balance=500)
        db.apply_committed_batch(
            2,
            5 * day_ms,
            &[
                StateMachineCmd {
                    idempotency_key: "ins-alice".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "INSERT INTO accounts VALUES ($1, 'alice_v1@hw.io', 'secret1', 1000, $2)".into(),
                        params: SqlParams::new().push(alice_id).push(manifest_v1.clone()),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "ins-bob".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "INSERT INTO accounts VALUES ($1, 'bob@hw.io', 'secret2', 500, NULL)".into(),
                        params: SqlParams::new().push(bob_id),
                        base_read_lsn: None,
                    },
                },
            ],
        )
        .unwrap();

        // LSN 3 (Day 10): Credit Alice +750 (1750), update Alice email -> alice_v2@hw.io, put NoSQL config v1
        db.apply_committed_batch(
            3,
            10 * day_ms,
            &[
                StateMachineCmd {
                    idempotency_key: "cr-alice".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE accounts SET balance = CREDIT(balance, 750) WHERE id = $1".into(),
                        params: SqlParams::new().push(alice_id),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "upd-alice-email".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE accounts SET email = 'alice_v2@hw.io' WHERE id = $1".into(),
                        params: SqlParams::new().push(alice_id),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "ns-v1".into(),
                    payload: CmdPayload::NoSqlPut {
                        collection: "sys_cfg".into(),
                        doc_id: "mode".into(),
                        document: serde_json::json!({"tier": "v1"}),
                        overwrite: true,
                    },
                },
            ],
        )
        .unwrap();

        // LSN 4 (Day 35): Debit Alice -400 (1350), DELETE Bob, INSERT Charlie (9999), update NoSQL config -> v2,
        //                 AND add a post-Day-10 nullable column via ALTER TABLE ADD COLUMN!
        db.apply_committed_batch(
            4,
            35 * day_ms,
            &[
                StateMachineCmd {
                    idempotency_key: "db-alice".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE accounts SET balance = DEBIT(balance, 400) WHERE id = $1".into(),
                        params: SqlParams::new().push(alice_id),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "del-bob".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "DELETE FROM accounts WHERE id = $1".into(),
                        params: SqlParams::new().push(bob_id),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "ins-charlie".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "INSERT INTO accounts VALUES ($1, 'charlie@hw.io', 'secret3', 9999, NULL)".into(),
                        params: SqlParams::new().push(charlie_id),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "alt-col".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "ALTER TABLE accounts ADD COLUMN vip_note TEXT".into(),
                        params: SqlParams::new(),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "ns-v2".into(),
                    payload: CmdPayload::NoSqlPut {
                        collection: "sys_cfg".into(),
                        doc_id: "mode".into(),
                        document: serde_json::json!({"tier": "v2"}),
                        overwrite: true,
                    },
                },
            ],
        )
        .unwrap();

        // LSN 5 (Day 40): Compact expired hot history (Day 5 & Day 10!) into 7-year encrypted WORM chunks!
        let archived = db
            .compact_expired_history_local(5, 40 * day_ms)
            .await
            .unwrap();
        assert_eq!(archived.len(), 1);

        // A. Export historical database AS OF LSN 3 (rewinding LSN 4's debit, Bob deletion, Charlie insert, ALTER TABLE, & NoSQL v2!)
        let export_lsn3_dir = dir.path().join("export_as_of_lsn_3");
        let rep3 = db
            .export_database_as_of_async(AsOfTarget::Lsn(3), &export_lsn3_dir)
            .await
            .unwrap();
        assert_eq!(rep3.reversed_sql_events, 3);
        assert_eq!(rep3.reversed_nosql_events, 1);

        let db_at_3 = HeartwoodDatabase::open(&export_lsn3_dir).unwrap();
        // Verify post-LSN-3 `vip_note` column was cleanly rolled back via `SPACE_CATALOG_HISTORY`!
        assert!(
            db_at_3
                .catalog_snapshot()
                .tables
                .get("accounts")
                .unwrap()
                .column_index("vip_note")
                .is_none()
        );
        // Verify secondary UNIQUE(email) index lookup works on rewound DB!
        let (_, alice_3) = db_at_3
            .query_sql(
                "SELECT balance, BLOB_SIZE(doc) AS doc_sz FROM accounts WHERE email = 'alice_v2@hw.io'",
                &SqlParams::new(),
            )
            .unwrap();
        assert_eq!(alice_3.rows[0], vec![Value::Ledger(1750), Value::BigInt(3_000)]);
        // Verify deleted Bob was resurrected at LSN 3!
        let (_, bob_3) = db_at_3
            .query_sql(
                "SELECT email, balance FROM accounts WHERE id = $1",
                &SqlParams::new().push(bob_id),
            )
            .unwrap();
        assert_eq!(
            bob_3.rows[0],
            vec![Value::Text("bob@hw.io".into()), Value::Ledger(500)]
        );
        // Verify Charlie (inserted at LSN 4) does not exist at LSN 3!
        let (_, charlie_3) = db_at_3
            .query_sql(
                "SELECT COUNT(*) FROM accounts WHERE id = $1",
                &SqlParams::new().push(charlie_id),
            )
            .unwrap();
        assert_eq!(charlie_3.rows[0][0], Value::BigInt(0));
        // Verify NoSQL document rewound from v2 -> v1!
        assert_eq!(
            db_at_3.get_nosql_doc("sys_cfg", "mode").unwrap().1.unwrap()["tier"],
            "v1"
        );
        // Verify BLOB chunk was exported cleanly into standalone `export_as_of_lsn_3`!
        let (_, exported_blob) = db_at_3
            .blob_vault()
            .read_blob_by_id(&manifest_v1.blob_id)
            .await
            .unwrap();
        assert_eq!(exported_blob, doc_v1);

        // B. Export historical database AS OF TIMESTAMP Day 7 (`7 * day_ms`), rewinding across BOTH hot B+Tree
        //    AND the cold encrypted 7-year WORM archive segment back to Day 5 (`alice_v1@hw.io`, balance=1000)!
        let export_day7_dir = dir.path().join("export_as_of_day_7");
        let rep_d7 = db
            .export_database_as_of_async(AsOfTarget::HlcTimestamp(7 * day_ms), &export_day7_dir)
            .await
            .unwrap();
        assert_eq!(rep_d7.reversed_sql_events, 5);

        let db_at_d7 = HeartwoodDatabase::open(&export_day7_dir).unwrap();
        let (_, alice_d7) = db_at_d7
            .query_sql(
                "SELECT email, balance FROM accounts WHERE id = $1",
                &SqlParams::new().push(alice_id),
            )
            .unwrap();
        assert_eq!(
            alice_d7.rows[0],
            vec![Value::Text("alice_v1@hw.io".into()), Value::Ledger(1000)]
        );
        assert!(db_at_d7.get_nosql_doc("sys_cfg", "mode").unwrap().1.is_none());
    }

    #[test]
    fn deterministic_wave_hlc_ttl_pruning_and_bounded_plan_cache_preserve_identical_bft_root_blake3() {
        // 1. Bounded `PreparedPlanCache` enforces strict memory cap under ad-hoc SQL floods!
        let bounded_cache = heartwood_sql::PreparedPlanCache::with_capacity(16);
        for i in 0..100usize {
            let parsed = bounded_cache
                .parse_cached(&format!("SELECT id, name FROM t_{i} WHERE id = {i}"))
                .unwrap();
            assert_eq!(parsed.len(), 1);
            assert!(
                bounded_cache.len() <= 16,
                "PreparedPlanCache exceeded capacity 16: got {}",
                bounded_cache.len()
            );
        }

        // 2. Two independent BFT replicas apply identical waves across TTL expiration boundaries
        //    and MUST produce bit-for-bit identical `SnapshotChunkManifest.root_blake3` digests!
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let replica_a = HeartwoodDatabase::open(dir_a.path()).unwrap();
        let replica_b = HeartwoodDatabase::open(dir_b.path()).unwrap();

        // Configure 5,000 ms idempotency TTL and 10,000 ms NoSQL changefeed ring TTL on both replicas
        replica_a.set_ttl_retention(5_000, 10_000);
        replica_b.set_ttl_retention(5_000, 10_000);

        let ddl = vec![StateMachineCmd {
            idempotency_key: "ddl-ttl".into(),
            payload: CmdPayload::SqlMutation {
                sql: "CREATE TABLE kv (id BIGINT PRIMARY KEY, v COUNTER NOT NULL)".into(),
                params: SqlParams::new(),
                base_read_lsn: None,
            },
        }];
        replica_a.apply_committed_batch(1, 1_000, &ddl).unwrap();
        replica_b.apply_committed_batch(1, 1_000, &ddl).unwrap();

        let ins_and_nosql = vec![
            StateMachineCmd {
                idempotency_key: "tx-early-1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO kv VALUES (1, 10)".into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            },
            StateMachineCmd {
                idempotency_key: "ns-early-1".into(),
                payload: CmdPayload::NoSqlPut {
                    collection: "webhooks".into(),
                    doc_id: "wh-1".into(),
                    document: serde_json::json!({"status": "received"}),
                    overwrite: true,
                },
            },
        ];
        replica_a.apply_committed_batch(2, 2_000, &ins_and_nosql).unwrap();
        replica_b.apply_committed_batch(2, 2_000, &ins_and_nosql).unwrap();
        assert_eq!(replica_a.idempotency_cache_count().unwrap(), 3);
        assert_eq!(replica_a.nosql_event_ring_count().unwrap(), 1);

        // Retry `tx-early-1` INSIDE the 5,000 ms TTL window (`hlc_ts = 4_000 <= 2_000 + 5_000`) -> deduplicated!
        let dup_inside_ttl = vec![StateMachineCmd {
            idempotency_key: "tx-early-1".into(),
            payload: CmdPayload::SqlMutation {
                sql: "UPDATE kv SET v = CREDIT(v, 999) WHERE id = 1".into(),
                params: SqlParams::new(),
                base_read_lsn: None,
            },
        }];
        replica_a.apply_committed_batch(3, 4_000, &dup_inside_ttl).unwrap();
        replica_b.apply_committed_batch(3, 4_000, &dup_inside_ttl).unwrap();
        assert_eq!(
            replica_a
                .query_sql("SELECT v FROM kv WHERE id = 1", &SqlParams::new())
                .unwrap()
                .1
                .rows[0][0],
            Value::BigInt(10),
            "Duplicate idempotency_key within TTL window must not re-apply CREDIT(v, 999)"
        );

        // Advance wave HLC to `hlc_ts = 15_000` (expiring BOTH `ddl-ttl`/`tx-early-1`/`ns-early-1` idempotency keys
        // AND the `hlc_ts = 2_000` NoSQL event ring entry, while preserving the live NoSQL document `wh-1`!)
        let wave_4 = vec![StateMachineCmd {
            idempotency_key: "tx-fresh".into(),
            payload: CmdPayload::SqlMutation {
                sql: "UPDATE kv SET v = CREDIT(v, 5) WHERE id = 1".into(),
                params: SqlParams::new(),
                base_read_lsn: None,
            },
        }];
        replica_a.apply_committed_batch(4, 15_000, &wave_4).unwrap();
        replica_b.apply_committed_batch(4, 15_000, &wave_4).unwrap();

        assert_eq!(
            replica_a.idempotency_cache_count().unwrap(),
            1,
            "All 3 expired idempotency records must be deterministically pruned, leaving only tx-fresh"
        );
        assert_eq!(
            replica_a.nosql_event_ring_count().unwrap(),
            0,
            "Expired NoSQL changefeed ring entry must be deterministically pruned"
        );
        // Live NoSQL document itself remains untouched!
        assert_eq!(
            replica_a.get_nosql_doc("webhooks", "wh-1").unwrap().1.unwrap()["status"],
            "received"
        );

        // Verify both replicas maintain bit-for-bit identical BFT state-root digests!
        let (man_a, _) = replica_a.export_chunked_manifest(None).unwrap().unwrap();
        let (man_b, _) = replica_b.export_chunked_manifest(None).unwrap().unwrap();
        assert_eq!(
            man_a.root_blake3, man_b.root_blake3,
            "Deterministic wave-HLC TTL pruning must produce identical BFT root_blake3 digests across replicas!"
        );
    }

    #[tokio::test]
    async fn sql_returning_clauses_and_server_filtered_changefeeds_verify() {
        let dir = tempdir().unwrap();
        let db = HeartwoodDatabase::open(dir.path()).unwrap();

        db.apply_committed_batch(
            1,
            1_000,
            &[StateMachineCmd {
                idempotency_key: "ddl-ret".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE wallets (
                        id UUID PRIMARY KEY,
                        user_id UUID NOT NULL,
                        secret_pin TEXT NOT NULL REDACTED,
                        balance LEDGER(MIN 0) NOT NULL
                    ) WITH HISTORY"
                        .into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        let wid_a = Uuid::now_v7();
        let uid_a = Uuid::now_v7();
        let wid_b = Uuid::now_v7();
        let uid_b = Uuid::now_v7();

        // 1. INSERT ... RETURNING * strips REDACTED `secret_pin` and returns post-insert row!
        let ins_out = db
            .apply_committed_batch(
                2,
                2_000,
                &[
                    StateMachineCmd {
                        idempotency_key: "ins-a".into(),
                        payload: CmdPayload::SqlMutation {
                            sql: "INSERT INTO wallets VALUES ($1, $2, 'pin-9999', 1000) RETURNING *"
                                .into(),
                            params: SqlParams::new().push(wid_a).push(uid_a),
                            base_read_lsn: None,
                        },
                    },
                    StateMachineCmd {
                        idempotency_key: "ins-b".into(),
                        payload: CmdPayload::SqlMutation {
                            sql: "INSERT INTO wallets VALUES ($1, $2, 'pin-8888', 200) RETURNING id, balance"
                                .into(),
                            params: SqlParams::new().push(wid_b).push(uid_b),
                            base_read_lsn: None,
                        },
                    },
                ],
            )
            .unwrap();
        match &ins_out[0] {
            CmdOutcome::SqlOk {
                rows_affected: 1,
                returning: Some(rs),
                ..
            } => {
                assert_eq!(rs.columns, vec!["id", "user_id", "balance"]);
                assert!(!rs.columns.contains(&"secret_pin".to_string()));
                assert_eq!(rs.rows[0][2], Value::Ledger(1000));
            }
            other => panic!("Expected SqlOk with RETURNING *, got {other:?}"),
        }

        // 2. UPDATE ... CREDIT ... RETURNING balance, _version AS ver returns post-credit balance in 1 round-trip!
        let upd_out = db
            .apply_committed_batch(
                3,
                3_000,
                &[
                    StateMachineCmd {
                        idempotency_key: "cr-small-b".into(),
                        payload: CmdPayload::SqlMutation {
                            sql: "UPDATE wallets SET balance = CREDIT(balance, 50) WHERE id = $1 CONTEXT '{\"channel\":\"ach\"}' RETURNING balance, _version AS ver".into(),
                            params: SqlParams::new().push(wid_b),
                            base_read_lsn: None,
                        },
                    },
                    StateMachineCmd {
                        idempotency_key: "cr-large-a".into(),
                        payload: CmdPayload::SqlMutation {
                            sql: "UPDATE wallets SET balance = CREDIT(balance, 750) WHERE id = $1 CONTEXT '{\"channel\":\"wire\"}' RETURNING balance, _version AS ver".into(),
                            params: SqlParams::new().push(wid_a),
                            base_read_lsn: None,
                        },
                    },
                ],
            )
            .unwrap();
        match &upd_out[1] {
            CmdOutcome::SqlOk {
                returning: Some(rs),
                ..
            } => {
                assert_eq!(rs.columns, vec!["balance", "ver"]);
                assert_eq!(rs.rows[0], vec![Value::Ledger(1750), Value::BigInt(3)]);
            }
            other => panic!("Expected RETURNING balance, ver, got {other:?}"),
        }

        // 3. Server-filtered `.changes(WHERE ...)` pushes down SQL + JSON path predicates across historical & live!
        //    Also confirm subquery smuggling inside changefeed filter is rejected!
        assert!(
            db.read_events_since_filtered(
                Some("wallets"),
                0,
                Some("(SELECT COUNT(*) FROM wallets) > 0"),
            )
            .is_err()
        );

        let mut filtered_stream = db
            .watch_changes_filtered(
                Some("wallets".into()),
                0,
                Some("op = 'CREDIT' AND balance_delta >= 500 AND context->>'channel' = 'wire'"),
            )
            .unwrap();

        let matched_hist = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            filtered_stream.next(),
        )
        .await
        .expect("historical filtered event timeout")
        .unwrap();
        assert_eq!(matched_hist.pk, wid_a.to_string());
        assert_eq!(matched_hist.op, "CREDIT");

        // Emit 1 non-matching live CREDIT (+10) and 1 matching live CREDIT (+900 via wire) -> stream only yields the +900!
        db.apply_committed_batch(
            4,
            4_000,
            &[
                StateMachineCmd {
                    idempotency_key: "live-skip".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE wallets SET balance = CREDIT(balance, 10) WHERE id = $1 CONTEXT '{\"channel\":\"wire\"}'"
                            .into(),
                        params: SqlParams::new().push(wid_b),
                        base_read_lsn: None,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "live-match".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE wallets SET balance = CREDIT(balance, 900) WHERE id = $1 CONTEXT '{\"channel\":\"wire\"}'"
                            .into(),
                        params: SqlParams::new().push(wid_b),
                        base_read_lsn: None,
                    },
                },
            ],
        )
        .unwrap();

        let matched_live = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            filtered_stream.next(),
        )
        .await
        .expect("live filtered event timeout")
        .unwrap();
        assert_eq!(matched_live.pk, wid_b.to_string());
        assert_eq!(matched_live.ledger_deltas[0].1, 900);

        // 4. DELETE ... RETURNING id, balance returns the deleted row's pre-delete values!
        let del_out = db
            .apply_committed_batch(
                5,
                5_000,
                &[StateMachineCmd {
                    idempotency_key: "del-b".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "DELETE FROM wallets WHERE id = $1 RETURNING id, balance".into(),
                        params: SqlParams::new().push(wid_b),
                        base_read_lsn: None,
                    },
                }],
            )
            .unwrap();
        match &del_out[0] {
            CmdOutcome::SqlOk {
                returning: Some(rs),
                ..
            } => {
                assert_eq!(rs.rows[0], vec![Value::Uuid(wid_b), Value::Ledger(1160)]);
            }
            other => panic!("Expected DELETE RETURNING, got {other:?}"),
        }
    }

    #[test]
    fn timeseries_table_append_only_time_bucket_and_retention_pruning_verify() {
        let dir = tempdir().unwrap();
        let db = HeartwoodDatabase::open(dir.path().join("ts_db")).unwrap();
        let day_ms = 86_400_000i64;

        // 1. Create append-only TIME SERIES TABLE with automatic (series_id, ts) clustered PK & 30-day retention
        db.apply_committed_batch(
            1,
            1_000,
            &[StateMachineCmd {
                idempotency_key: "ts-ddl".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TIME SERIES TABLE sensor_ticks (
                        series_id TEXT NOT NULL,
                        ts TIMESTAMP NOT NULL,
                        price DOUBLE NOT NULL,
                        volume BIGINT NOT NULL
                    ) RETENTION 30 DAYS"
                        .into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            }],
        )
        .unwrap();

        let cat = db.catalog_snapshot();
        assert!(cat.tables.contains_key("sensor_ticks"));
        assert!(
            !cat.tables.contains_key("sensor_ticks_history"),
            "Time-series table must skip companion _history table double-writes"
        );
        let ts_tbl = &cat.tables["sensor_ticks"];
        assert!(ts_tbl.is_timeseries);
        assert_eq!(ts_tbl.pk_indices, vec![0, 1]);

        // 2. Insert old Day-1 ticks (expired after Day 31) and fresh Day-40 ticks across two 60s buckets
        let base_old = day_ms;
        let base_fresh = 40 * day_ms;
        let inserts = vec![
            ("BTC-USD", base_old + 10_000, 90_000.0f64, 5i64),
            ("BTC-USD", base_old + 20_000, 90_500.0f64, 3i64),
            ("ETH-USD", base_old + 15_000, 3_100.0f64, 12i64),
            ("BTC-USD", base_fresh + 5_000, 100_000.0f64, 10i64),
            ("BTC-USD", base_fresh + 30_000, 102_000.0f64, 20i64),
            ("BTC-USD", base_fresh + 65_000, 101_000.0f64, 7i64),
            ("BTC-USD", base_fresh + 90_000, 103_000.0f64, 13i64),
        ];
        let cmds: Vec<StateMachineCmd> = inserts
            .iter()
            .enumerate()
            .map(|(i, (sid, ts, price, vol))| StateMachineCmd {
                idempotency_key: format!("tick-{i}"),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO sensor_ticks (series_id, ts, price, volume) VALUES ($1, $2, $3, $4)".into(),
                    params: SqlParams::new()
                        .push(*sid)
                        .push(*ts)
                        .push(*price)
                        .push(*vol),
                    base_read_lsn: None,
                },
            })
            .collect();
        let ins_out = db
            .apply_committed_batch(2, base_fresh as u64, &cmds)
            .unwrap();
        assert_eq!(ins_out.len(), inserts.len());
        for (i, out) in ins_out.iter().enumerate() {
            assert!(
                matches!(out, CmdOutcome::SqlOk { rows_affected: 1, .. }),
                "insert {i} should succeed on append-only time-series table, got {out:?}"
            );
        }

        // 3. UPDATE and DELETE MUST be banned on append-only TIME SERIES TABLEs!
        let upd_res = db
            .apply_committed_batch(
                3,
                base_fresh as u64 + 1,
                &[StateMachineCmd {
                    idempotency_key: "bad-upd".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE sensor_ticks SET volume = 999 WHERE series_id = 'BTC-USD'".into(),
                        params: SqlParams::new(),
                        base_read_lsn: None,
                    },
                }],
            )
            .unwrap();
        assert!(matches!(upd_res[0], CmdOutcome::Rejected { .. }));

        let del_res = db
            .apply_committed_batch(
                4,
                base_fresh as u64 + 2,
                &[StateMachineCmd {
                    idempotency_key: "bad-del".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "DELETE FROM sensor_ticks WHERE series_id = 'BTC-USD'".into(),
                        params: SqlParams::new(),
                        base_read_lsn: None,
                    },
                }],
            )
            .unwrap();
        assert!(matches!(del_res[0], CmdOutcome::Rejected { .. }));

        // 4. Query TIME_BUCKET(60000, ts) with FIRST / LAST / MIN / MAX / AVG / SUM / COUNT!
        let (_, rs) = db
            .query_sql(
                "SELECT TIME_BUCKET(60000, ts) AS bucket, \
                        COUNT(*) AS cnt, \
                        SUM(volume) AS vol, \
                        MIN(price) AS lo, \
                        MAX(price) AS hi, \
                        FIRST(price) AS open_p, \
                        LAST(price) AS close_p \
                 FROM sensor_ticks \
                 WHERE series_id = $1 AND ts >= $2 \
                 GROUP BY TIME_BUCKET(60000, ts) \
                 ORDER BY bucket ASC",
                &SqlParams::new().push("BTC-USD").push(base_fresh),
            )
            .unwrap();
        assert_eq!(rs.rows.len(), 2);
        let jrows = rs.to_json_rows();
        assert_eq!(jrows[0]["cnt"], 2);
        assert_eq!(jrows[0]["vol"], 30);
        assert_eq!(jrows[0]["open_p"], 100_000.0);
        assert_eq!(jrows[0]["close_p"], 102_000.0);
        assert_eq!(jrows[1]["cnt"], 2);
        assert_eq!(jrows[1]["vol"], 20);
        assert_eq!(jrows[1]["open_p"], 101_000.0);
        assert_eq!(jrows[1]["close_p"], 103_000.0);

        // 5. Run deterministic retention compaction at Day 45 (30d retention => cutoff Day 15):
        //    all 3 Day-1 ticks MUST be pruned while all 4 Day-40 ticks survive!
        let ret_cmds = db.prepare_timeseries_retention_commands((45 * day_ms) as u64);
        assert_eq!(ret_cmds.len(), 1);
        let ret_out = db
            .apply_committed_batch(5, (45 * day_ms) as u64, &ret_cmds)
            .unwrap();
        assert!(matches!(
            ret_out[0],
            CmdOutcome::TimeSeriesPruned {
                rows_pruned: 3,
                ..
            }
        ));
        let (_, cnt_rs) = db
            .query_sql("SELECT COUNT(*) FROM sensor_ticks", &SqlParams::new())
            .unwrap();
        assert_eq!(cnt_rs.rows[0][0], Value::BigInt(4));
    }
}
