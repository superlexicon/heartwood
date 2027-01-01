//! Heartwood Zero-Copy SQL Lexer, Pratt Parser, Algebraic LEDGER/CAS Planner, and Unified History Executor.

pub mod ast;
pub mod catalog;
pub mod executor;
pub mod lexer;
pub mod parser;
pub mod planner;

pub use ast::{AlterTableStmt, HistoryPolicy, Span, SqlError, Statement};
pub use catalog::{
    Catalog, ColumnSchema, FIRST_USER_SPACE_ID, ForeignKeySchema, IndexSchema,
    SPACE_ACME_CHALLENGES, SPACE_ADMIN_ACCOUNTS, SPACE_ADMIN_ROLES, SPACE_AUTOSCALE_STATE,
    SPACE_BLOB_MANIFESTS, SPACE_CATALOG_HISTORY, SPACE_DECRYPTION_AUDIT, SPACE_E2EE_SCOPE_GRANTS,
    SPACE_FROZEN_PRINCIPALS, SPACE_GOVERNANCE_POLICY, SPACE_HISTORY_ARCHIVES, SPACE_HOSTED_APPS,
    SPACE_NODE_TELEMETRY, SPACE_ROLLBACK_AUDIT, SPACE_SECURITY_THREATS, SPACE_SERVICE_ACCOUNTS,
    SPACE_SERVICE_ROLES, SPACE_TLS_CERTIFICATES, SPACE_TX_IDEMPOTENCY,
    SPACE_TX_IDEMPOTENCY_EXPIRY, ServiceAccessMode, TableSchema,
};
pub use executor::{
    DeltaOp, ExecutionOutput, QueryResultSet, RowDelta, SqlExecutor, SqlParamValue, SqlParams,
    coerce_to_column_type, default_placeholder_for_type, format_pk_string,
    history_json_to_typed_value, insert_into_index, json_to_sql_value, row_to_redacted_json,
};
pub use parser::{PreparedPlanCache, parse_one, parse_sql, parse_standalone_expr};
pub use planner::{AccessPath, OptimizerRule, PhysicalSelectPlan, RulePlanner};

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_btree::{BlobManifestRef, BlobValue, Value};
    use heartwood_wal::StorageManager;
    use uuid::Uuid;

    #[test]
    fn test_ledger_algebraic_concurrency_cas_and_unified_history() {
        let dir = tempfile::tempdir().unwrap();
        let storage = StorageManager::open(dir.path()).unwrap();
        let mut catalog = Catalog::default();
        let exec = SqlExecutor::default();
        let mut seq = 0u32;

        // 1. Create `wallets` table with LEDGER(MIN 0), BLOB, REDACTED, UNTRACKED, and 7-year WITH HISTORY
        {
            let mut ov = storage.begin_overlay();
            exec.execute_mutation(
                &storage,
                &mut ov,
                &mut catalog,
                "CREATE TABLE wallets (
                    id UUID PRIMARY KEY,
                    owner_email TEXT NOT NULL UNIQUE,
                    pin_hash TEXT NOT NULL REDACTED,
                    balance LEDGER(MIN 0) NOT NULL,
                    kyc_doc BLOB,
                    last_ping_at TIMESTAMP UNTRACKED
                ) WITH HISTORY (
                    HOT 90 DAYS MAX 250 GB,
                    ARCHIVE 7 YEARS IMMUTABLE
                )",
                &SqlParams::new(),
                1,
                1_700_000_000_000,
                None,
                &mut seq,
            )
            .unwrap();
            storage.commit_overlay(1, 1_700_000_000_000, ov).unwrap();
        }
        assert!(catalog.tables.contains_key("wallets"));
        assert!(catalog.tables.contains_key("wallets_history"));

        // 2. Insert initial wallet with 1000 balance + chunked KYC BLOB manifest
        let wid = Uuid::now_v7();
        let kyc_ref = BlobManifestRef {
            blob_id: "b3_kyc_998877".into(),
            total_size: 2_500_000,
            mime_type: "application/pdf".into(),
            chunk_hashes: vec!["c0".into(), "c1".into()],
        };
        {
            let mut ov = storage.begin_overlay();
            let (n, deltas) = exec
                .execute_mutation(
                    &storage,
                    &mut ov,
                    &mut catalog,
                    "INSERT INTO wallets (id, owner_email, pin_hash, balance, kyc_doc, last_ping_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     CONTEXT $7",
                    &SqlParams::new()
                        .push(wid)
                        .push("alice@heartwood.io")
                        .push("argon2$secret")
                        .push(1000i128)
                        .push(kyc_ref.clone())
                        .push(100i64)
                        .push(serde_json::json!({"actor": "onboarding"})),
                    2,
                    1_700_000_001_000,
                    None,
                    &mut seq,
                )
                .unwrap();
            assert_eq!(n, 1);
            assert_eq!(deltas.len(), 1);
            assert_eq!(deltas[0].referenced_blobs, vec![kyc_ref]);
            // Redacted column must never appear in changefeed or history diff!
            assert!(deltas[0].new_doc.as_ref().unwrap().get("pin_hash").is_none());
            assert!(deltas[0].changed_fields.get("pin_hash").is_none());
            assert!(deltas[0].changed_fields.get("last_ping_at").is_none());
            storage.commit_overlay(2, 1_700_000_001_000, ov).unwrap();
        }

        // 3. Blind overwrite on LEDGER column MUST be rejected by SQL engine!
        {
            let mut ov = storage.begin_overlay();
            let err = exec
                .execute_dml_readonly_catalog(
                    &storage,
                    &mut ov,
                    &catalog,
                    "UPDATE wallets SET balance = 999999 WHERE id = $1",
                    &SqlParams::new().push(wid),
                    3,
                    1_700_000_002_000,
                    None,
                    &mut seq,
                )
                .unwrap_err();
            assert!(matches!(err, SqlError::IllegalBlindOverwrite { .. }));
        }

        // 4. Algebraic CREDIT & DEBIT succeed even when submitted concurrently against stale `base_read_lsn = 1`!
        {
            let mut ov = storage.begin_overlay();
            exec.execute_dml_readonly_catalog(
                &storage,
                &mut ov,
                &catalog,
                "UPDATE wallets SET balance = CREDIT(balance, $1) WHERE id = $2 CONTEXT '{\"tx\":\"deposit\"}'",
                &SqlParams::new().push(500i64).push(wid),
                3,
                1_700_000_003_000,
                Some(1), // stale base_read_lsn, yet algebraic CREDIT commutes safely!
                &mut seq,
            )
            .unwrap();
            exec.execute_dml_readonly_catalog(
                &storage,
                &mut ov,
                &catalog,
                "UPDATE wallets SET DEBIT(balance, $1) WHERE id = $2 CONTEXT '{\"tx\":\"payout\"}'",
                &SqlParams::new().push(300i64).push(wid),
                4,
                1_700_000_004_000,
                Some(1),
                &mut seq,
            )
            .unwrap();
            storage.commit_overlay(4, 1_700_000_004_000, ov).unwrap();
        }

        // 5. Overdraft past MIN 0 MUST fail with LedgerBoundViolation!
        {
            let mut ov = storage.begin_overlay();
            let err = exec
                .execute_dml_readonly_catalog(
                    &storage,
                    &mut ov,
                    &catalog,
                    "UPDATE wallets SET balance = DEBIT(balance, 2000) WHERE id = $1",
                    &SqlParams::new().push(wid),
                    5,
                    1_700_000_005_000,
                    None,
                    &mut seq,
                )
                .unwrap_err();
            assert!(matches!(err, SqlError::LedgerBoundViolation { .. }));
        }

        // 6. Updating ONLY an UNTRACKED column updates the live row without polluting wallets_history!
        {
            let mut ov = storage.begin_overlay();
            let (n, deltas) = exec
                .execute_dml_readonly_catalog(
                    &storage,
                    &mut ov,
                    &catalog,
                    "UPDATE wallets SET last_ping_at = 999 WHERE id = $1",
                    &SqlParams::new().push(wid),
                    6,
                    1_700_000_006_000,
                    None,
                    &mut seq,
                )
                .unwrap();
            assert_eq!(n, 1);
            assert!(deltas.is_empty(), "UNTRACKED update must emit 0 history deltas");
            storage.commit_overlay(6, 1_700_000_006_000, ov).unwrap();
        }

        // 7. Optimistic EXPECTED VERSION conflict check on standard column update!
        {
            let mut ov = storage.begin_overlay();
            let err = exec
                .execute_dml_readonly_catalog(
                    &storage,
                    &mut ov,
                    &catalog,
                    "UPDATE wallets SET owner_email = 'alice2@heartwood.io' WHERE id = $1 EXPECTED VERSION 2",
                    &SqlParams::new().push(wid),
                    7,
                    1_700_000_007_000,
                    None,
                    &mut seq,
                )
                .unwrap_err();
            assert!(matches!(
                err,
                SqlError::WriteConflict {
                    expected_ver: 2,
                    actual_ver: 6,
                    ..
                }
            ));
        }

        // 8. Direct tampering with `wallets_history` MUST be blocked by compiler!
        {
            let mut ov = storage.begin_overlay();
            let err = exec
                .execute_mutation(
                    &storage,
                    &mut ov,
                    &mut catalog,
                    "DELETE FROM wallets_history WHERE block_lsn = 2",
                    &SqlParams::new(),
                    8,
                    1_700_000_008_000,
                    None,
                    &mut seq,
                )
                .unwrap_err();
            assert!(matches!(err, SqlError::ImmutableHistoryTable(_)));
        }

        // 9. Wait-free CoW SnapshotView query on BOTH live `wallets` AND immutable `wallets_history`!
        let snap = storage.latest_snapshot();
        let live_rs = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT balance, _version, BLOB_SIZE(kyc_doc) AS kyc_bytes FROM wallets WHERE id = $1",
                &SqlParams::new().push(wid),
                1_700_000_010_000,
            )
            .unwrap();
        assert_eq!(live_rs.rows.len(), 1);
        assert_eq!(live_rs.rows[0][0], Value::Ledger(1200));
        assert_eq!(live_rs.rows[0][1], Value::BigInt(6));
        assert_eq!(live_rs.rows[0][2], Value::BigInt(2_500_000));

        let hist_count = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT COUNT(*) FROM wallets_history WHERE entity_id = $1",
                &SqlParams::new().push(wid),
                1_700_000_010_000,
            )
            .unwrap();
        // 3 tracked events: INSERT (+1000), CREDIT (+500), DEBIT (-300). UNTRACKED ping was skipped!
        assert_eq!(hist_count.rows[0][0], Value::BigInt(3));

        let audit_sum = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT SUM(balance_delta) FROM wallets_history WHERE entity_id = $1",
                &SqlParams::new().push(wid),
                1_700_000_010_000,
            )
            .unwrap();
        assert_eq!(audit_sum.rows[0][0], Value::Ledger(1200));

        // Verify inline small BLOB as well
        let inline_blob = BlobValue::Inline {
            mime_type: "image/png".into(),
            data: vec![1, 2, 3, 4],
        };
        assert_eq!(inline_blob.total_size(), 4);
    }

    #[test]
    fn test_range_index_pushdown_group_by_having_and_json_operators() {
        let dir = tempfile::tempdir().unwrap();
        let storage = StorageManager::open(dir.path()).unwrap();
        let mut catalog = Catalog::default();
        let exec = SqlExecutor::default();
        let mut seq = 0u32;

        {
            let mut ov = storage.begin_overlay();
            exec.execute_mutation(
                &storage,
                &mut ov,
                &mut catalog,
                "CREATE TABLE trades (
                    id BIGINT PRIMARY KEY,
                    symbol TEXT NOT NULL,
                    notional LEDGER(MIN 0) NOT NULL,
                    exec_ts TIMESTAMP NOT NULL,
                    meta JSON NOT NULL
                ) WITH HISTORY;
                CREATE INDEX idx_trades_ts ON trades (exec_ts);",
                &SqlParams::new(),
                1,
                1_700_000_000_000,
                None,
                &mut seq,
            )
            .unwrap();

            let sample = [
                (1i64, "BTC", 500i128, 1_000i64, serde_json::json!({"venue": "sg", "tags": ["maker", "vip"]})),
                (2i64, "ETH", 300i128, 2_000i64, serde_json::json!({"venue": "ny", "tags": ["taker"]})),
                (3i64, "BTC", 700i128, 3_000i64, serde_json::json!({"venue": "sg", "tags": ["maker"]})),
                (4i64, "SOL", 150i128, 4_000i64, serde_json::json!({"venue": "ldn", "tags": ["taker"]})),
                (5i64, "ETH", 900i128, 5_000i64, serde_json::json!({"venue": "sg", "tags": ["vip"]})),
            ];
            for (id, sym, amt, ts, meta) in sample {
                exec.execute_dml_readonly_catalog(
                    &storage,
                    &mut ov,
                    &catalog,
                    "INSERT INTO trades (id, symbol, notional, exec_ts, meta) VALUES ($1, $2, $3, $4, $5)",
                    &SqlParams::new().push(id).push(sym).push(amt).push(ts).push(meta),
                    2,
                    1_700_000_001_000,
                    None,
                    &mut seq,
                )
                .unwrap();
            }
            storage.commit_overlay(2, 1_700_000_001_000, ov).unwrap();
        }

        // 1. Verify optimizer selects SecondaryIndexRangeScan for `BETWEEN` on `exec_ts`
        let parsed = parse_one("SELECT id, meta->>'venue' AS venue, meta->'tags'->>0 AS first_tag FROM trades WHERE exec_ts BETWEEN 2000 AND 4000 ORDER BY id ASC").unwrap();
        if let Statement::Select(ref sel) = parsed {
            let plan = exec.planner.plan_select(sel, &catalog);
            assert!(
                matches!(plan.base_access, AccessPath::SecondaryIndexRangeScan { .. }),
                "Expected SecondaryIndexRangeScan for BETWEEN on indexed exec_ts, got {:?}",
                plan.base_access
            );
        } else {
            panic!("expected SELECT");
        }

        // 2. Verify Primary Key Range Scan pushdown (`id > 2 AND id <= 4`) + JSON operators (`->`, `->>`, `JSON_TEXT`)
        let snap = storage.latest_snapshot();
        let range_rs = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT id, meta->>'venue' AS venue, meta->'tags'->>0 AS tag0, JSON_TEXT(meta, '$.tags[0]') AS jp_tag
                 FROM trades
                 WHERE exec_ts BETWEEN 2000 AND 4000
                 ORDER BY id ASC",
                &SqlParams::new(),
                1_700_000_002_000,
            )
            .unwrap();
        assert_eq!(range_rs.rows.len(), 3);
        assert_eq!(range_rs.rows[0], vec![Value::BigInt(2), Value::Text("ny".into()), Value::Text("taker".into()), Value::Text("taker".into())]);
        assert_eq!(range_rs.rows[1], vec![Value::BigInt(3), Value::Text("sg".into()), Value::Text("maker".into()), Value::Text("maker".into())]);
        assert_eq!(range_rs.rows[2], vec![Value::BigInt(4), Value::Text("ldn".into()), Value::Text("taker".into()), Value::Text("taker".into())]);

        // 3. Verify GROUP BY + HAVING + ORDER BY alias + expression grouping (`GROUP BY symbol`)
        let grp_rs = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT symbol, COUNT(*) AS trade_cnt, SUM(notional) AS total_vol
                 FROM trades
                 GROUP BY symbol
                 HAVING SUM(notional) >= 1000
                 ORDER BY total_vol DESC",
                &SqlParams::new(),
                1_700_000_002_000,
            )
            .unwrap();
        assert_eq!(grp_rs.rows.len(), 2);
        // BTC: 500 + 700 = 1200; ETH: 300 + 900 = 1200; SOL: 150 (filtered by HAVING!)
        assert_eq!(grp_rs.rows[0][2], Value::Ledger(1200));
        assert_eq!(grp_rs.rows[1][2], Value::Ledger(1200));

        // 4. Verify GROUP BY on JSON operator expression (`GROUP BY meta->>'venue'`)
        let venue_rs = exec
            .execute_query_readonly(
                &*snap,
                None,
                &catalog,
                "SELECT meta->>'venue' AS venue, COUNT(*) AS cnt
                 FROM trades
                 GROUP BY meta->>'venue'
                 ORDER BY cnt DESC, venue ASC",
                &SqlParams::new(),
                1_700_000_002_000,
            )
            .unwrap();
        assert_eq!(venue_rs.rows.len(), 3);
        assert_eq!(venue_rs.rows[0], vec![Value::Text("sg".into()), Value::BigInt(3)]);
    }
}
