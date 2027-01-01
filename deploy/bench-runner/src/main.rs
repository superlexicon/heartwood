mod mariadb_ffi;
mod rethinkdb_client;
mod stats;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use heartwood::{
    ClusterPeer, GovernanceAuthority, NodeRuntimeConfig, NodeSigningIdentity, RunningNodeHandle,
    SqlParams,
};
use heartwood_mesh::PlatformRootCa;
use heartwood_sdk::SideAppClient;
use parking_lot::Mutex;
use reference_core_api::reference_heartwood_app;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::mariadb_ffi::MariaDbConn;
use crate::rethinkdb_client::{RethinkConn, create_rethink_cluster_table, reset_rethink_db};
use crate::stats::{LatencySummary, print_table_header};

const WARMUP: usize = 10;
const SEQ_SAMPLES: usize = 120;
const BURST_TOTAL: usize = 600;
const BURST_WORKERS: usize = 24;
const BATCH_ORGS: usize = 100;
const BATCH_USERS: usize = 5_000;
const BATCH_CHUNK: usize = 500;
const POINT_READ_SAMPLES: usize = 1_000;
const AGG_READ_SAMPLES: usize = 500;

#[derive(Debug, Default, Serialize)]
struct ClusterSuiteReport {
    environment: serde_json::Value,
    suite1_sequential_write_and_changefeed: Vec<LatencySummary>,
    suite2_concurrent_all_node_registration_burst: Vec<LatencySummary>,
    suite3_hot_wallet_all_node_contention: Vec<LatencySummary>,
    suite4_replicated_batch_ingestion_5k_users: Vec<LatencySummary>,
    suite5_distributed_reads_joins_and_audits: Vec<LatencySummary>,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn cluster_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/manage_competitor_clusters.sh")
}

fn run_cluster_ctl(action: &str) -> Result<()> {
    let script = cluster_script_path();
    let status = Command::new(&script)
        .arg(action)
        .status()
        .with_context(|| format!("Failed executing {} {action}", script.display()))?;
    if !status.success() {
        bail!("Cluster orchestration script failed on action '{action}'");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn".into()),
        )
        .init();

    println!("==========================================================================================================");
    println!("  Heartwood v0.3.0 (Latest Hardened) vs. 3-Node RethinkDB 2.4 vs. 3-Node MariaDB 12.1.2 Galera (--release)");
    println!("  Cluster Isolation: Each distributed cluster runs sequentially with competitor containers stopped.");
    println!("==========================================================================================================");

    let mut report = ClusterSuiteReport {
        environment: json!({
            "host_os": std::env::consts::OS,
            "host_arch": std::env::consts::ARCH,
            "rust_profile": "release (opt-level 3)",
            "heartwood_version": "0.3.0 (Mysticeti-BFT Ed25519 + SPIFFE mTLS 1.3 + ChaCha20-Poly1305 At-Rest + Unified WITH HISTORY)",
            "rethinkdb_cluster": "3-Node RethinkDB 2.4 (replicas=3, write_acks=majority [2/3], durability=hard)",
            "mariadb_galera_cluster": "3-Node MariaDB 12.1.2 Galera (wsrep_on=ON, wsrep_cluster_size=3, trx_commit=1, sync_binlog=1)",
            "workers_concurrent": BURST_WORKERS,
            "burst_ops": BURST_TOTAL,
            "batch_users": BATCH_USERS,
        }),
        ..Default::default()
    };

    // Ensure zero background competitor containers before running Heartwood
    run_cluster_ctl("cleanup")?;

    // 1. Benchmark Heartwood v0.3.0 across BOTH 5-Node BFT & 3-Node AND BOTH Strict Group-Commit `fdatasync` & `Mem-Quorum`!
    println!("\n>>> [1/3] Running Heartwood v0.3.0 (5-Node Mysticeti-BFT Q=4 & 3-Node Q=2 | Strict fdatasync & Mem-Quorum | Encrypted-at-Rest)...");
    benchmark_heartwood_cluster(
        5,
        true,
        false,
        "Heartwood v0.3.0 (5-Node BFT Q=4, Enc, Strict fdatasync)",
        &mut report,
    )
    .await?;
    benchmark_heartwood_cluster(
        5,
        false,
        true,
        "Heartwood v0.3.0 (5-Node BFT Q=4, Enc, Mem-Quorum)",
        &mut report,
    )
    .await?;
    benchmark_heartwood_cluster(
        3,
        true,
        false,
        "Heartwood v0.3.0 (3-Node Q=2, Enc, Strict fdatasync)",
        &mut report,
    )
    .await?;
    benchmark_heartwood_cluster(
        3,
        false,
        false,
        "Heartwood v0.3.0 (3-Node Q=2, Enc, Mem-Quorum)",
        &mut report,
    )
    .await?;

    // 2. Benchmark 3-Node RethinkDB 2.4 Cluster (isolated)
    println!("\n>>> [2/3] Provisioning & Benchmarking 3-Node RethinkDB 2.4 Cluster (replicas=3, majority, hard)...");
    run_cluster_ctl("start-rethinkdb")?;
    let rdb_res = benchmark_rethinkdb_3node(&mut report).await;
    let _ = run_cluster_ctl("stop-rethinkdb");
    rdb_res?;

    // 3. Benchmark 3-Node MariaDB 12.1.2 Galera Synchronous Multi-Master Cluster (isolated)
    println!("\n>>> [3/3] Provisioning & Benchmarking 3-Node MariaDB 12.1.2 Galera Cluster (wsrep_cluster_size=3)...");
    run_cluster_ctl("start-galera")?;
    let galera_res = benchmark_mariadb_galera_3node(&mut report).await;
    let _ = run_cluster_ctl("stop-galera");
    galera_res?;

    // Print Consolidated Head-to-Head Tables
    print_table_header("Suite 1: Sequential Distributed Quorum Write & Cross-Node Changefeed Latency");
    for r in &report.suite1_sequential_write_and_changefeed {
        r.print_row();
    }

    print_table_header("Suite 2: 24-Worker All-Node Load-Balanced Registration & Changefeed Burst (600 Users)");
    for r in &report.suite2_concurrent_all_node_registration_burst {
        r.print_row();
    }

    print_table_header("Suite 3: 24-Worker All-Node Hot-Wallet Contention (600 Credits on 1 Shared Row + Audit History)");
    for r in &report.suite3_hot_wallet_all_node_contention {
        r.print_row();
    }

    print_table_header("Suite 4: Replicated Multi-Row Batch Ingestion (5,000 Normalized Users + Secondary Indexes + History)");
    for r in &report.suite4_replicated_batch_ingestion_5k_users {
        r.print_row();
    }

    print_table_header("Suite 5: Distributed Cluster Read, Secondary Index, 2-Table INNER JOIN & 601-Row Audit SUM");
    for r in &report.suite5_distributed_reads_joins_and_audits {
        r.print_row();
    }

    let out_path = PathBuf::from(
        std::env::var("HW_BENCH_OUT")
            .unwrap_or_else(|_| "./bench_cluster_head_to_head.json".to_string()),
    );
    if let Some(parent) = out_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&out_path, serde_json::to_vec_pretty(&report)?)?;
    println!(
        "\nSaved head-to-head JSON benchmark report to {}",
        out_path.display()
    );

    Ok(())
}

// =============================================================================
// 1. HEARTWOOD v0.3.0 (LATEST: ISOLATED ED25519 + SIGNED GOV + ENCRYPTED-AT-REST)
// =============================================================================

async fn boot_hardened_heartwood_cluster(
    x_nodes: usize,
    sync_wal: bool,
    base_dir: &Path,
) -> Result<(Vec<RunningNodeHandle>, Vec<String>)> {
    let ca = PlatformRootCa::generate("heartwood-bench-v030")?;
    let gov_auth = GovernanceAuthority::generate()?;
    let secret = "heartwood-bench-v030-platform-secret";

    let mut members = Vec::with_capacity(x_nodes);
    let mut key_files = Vec::with_capacity(x_nodes);
    for i in 0..x_nodes {
        let id = (i + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        let key_path = base_dir.join(format!("node_{id}/ed25519.key"));
        let sign_id = NodeSigningIdentity::load_or_generate_keyfile(id, &key_path)?;
        key_files.push(key_path);
        members.push(ClusterPeer {
            node_id: id,
            mesh_addr: format!("127.0.0.1:{mp}"),
            http_addr: format!("http://127.0.0.1:{hp}"),
            ed25519_pubkey: sign_id.public_key_bytes(),
            failure_domain: format!("provider-{id}"),
        });
    }

    let mut handles = Vec::with_capacity(x_nodes);
    for (idx, m) in members.iter().enumerate() {
        let ident = ca.issue_node_identity(m.node_id, &[])?;
        let per_node_dek = blake3::derive_key(
            "heartwood-bench-per-node-chacha20poly1305-dek",
            format!("node-{}", m.node_id).as_bytes(),
        );
        let cfg = NodeRuntimeConfig {
            node_id: m.node_id,
            http_listen: m.http_addr.trim_start_matches("http://").parse()?,
            mesh_listen: m.mesh_addr.parse()?,
            advertise_http: m.http_addr.clone(),
            advertise_mesh: m.mesh_addr.clone(),
            data_dir: base_dir.join(format!("node_{}", m.node_id)),
            bootstrap_members: members.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: false,
            ed25519_key_file: Some(key_files[idx].clone()),
            governance_admin_pubkey: Some(gov_auth.public_key_bytes()),
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(per_node_dek),
            sync_wal,
        };
        handles.push(reference_heartwood_app().start_node(cfg).await?);
    }

    for h in &mut handles {
        h.wait_ready(Duration::from_secs(8)).await?;
        assert!(h.bft.db().storage().is_encrypted());
    }

    let endpoints = members.iter().map(|m| m.http_addr.clone()).collect();
    Ok((handles, endpoints))
}

async fn benchmark_heartwood_cluster(
    x_nodes: usize,
    sync_wal: bool,
    run_suite5: bool,
    tag_label: &str,
    report: &mut ClusterSuiteReport,
) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut handles, endpoints) =
        boot_hardened_heartwood_cluster(x_nodes, sync_wal, tmp.path()).await?;

    // Seed 100 organizations + 1 hot wallet across the cluster
    let org_ids: Vec<Uuid> = (0..BATCH_ORGS).map(|_| Uuid::now_v7()).collect();
    {
        let mut org_sql = String::from(
            "INSERT INTO organizations (id, slug, name, max_seats, created_at) VALUES ",
        );
        for (o, oid) in org_ids.iter().enumerate() {
            if o > 0 {
                org_sql.push_str(", ");
            }
            org_sql.push_str(&format!(
                "('{oid}', 'org-{o:03}', 'Enterprise Org {o:03}', 1000000, :hlc_now)"
            ));
        }
        handles[0].context.sql_write(&org_sql, SqlParams::new()).await?;
    }

    let treasury_uid = Uuid::now_v7();
    let hot_wallet_id = Uuid::now_v7();
    handles[0]
        .context
        .sql_write(
            "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
             VALUES ($1, $2, 'treasury@heartwood.io', 'argon2$redacted', NULL, :hlc_now, :hlc_now);
             INSERT INTO wallets (id, user_id, currency, balance, kyc_blob, last_ping_at)
             VALUES ($3, $1, 'USD', 1000000, NULL, :hlc_now);",
            SqlParams::new()
                .push(treasury_uid)
                .push(org_ids[0])
                .push(hot_wallet_id),
        )
        .await?;

    let sync_lsn = handles[0].bft.ensure_linearizable_lsn().await?;
    for h in &handles {
        h.bft.db().wait_for_lsn(sync_lsn, Duration::from_secs(3)).await?;
    }

    // Suite 1A: For 5-Node BFT, measure 1.0-RTT GuaranteedInclusion as well
    if x_nodes == 5 {
        let mut inc_durs = Vec::with_capacity(SEQ_SAMPLES);
        let t_wall = Instant::now();
        for i in 0..SEQ_SAMPLES {
            let uid = Uuid::now_v7();
            let t0 = Instant::now();
            let inc = handles[i % x_nodes]
                .context
                .sql_write_guaranteed_inclusion(
                    format!("hw5-inc-{i}"),
                    "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
                     VALUES ($1, $2, $3, 'argon2$redacted', NULL, :hlc_now, :hlc_now)",
                    SqlParams::new()
                        .push(uid)
                        .push(org_ids[i % BATCH_ORGS])
                        .push(format!("inc_{i}@hw.io")),
                )
                .await?;
            inc_durs.push(t0.elapsed());
            assert!(inc.quorum_signers >= 4);
        }
        report
            .suite1_sequential_write_and_changefeed
            .push(LatencySummary::from_durations(
                format!("{tag_label} 1.0-RTT Inclusion"),
                &inc_durs,
                Some(t_wall.elapsed()),
            ));
        let mut max_lsn = handles[0].bft.ensure_linearizable_lsn().await?;
        for h in &handles {
            max_lsn = max_lsn.max(h.bft.status().committed_wave_lsn);
        }
        for h in &handles {
            h.bft
                .db()
                .wait_for_lsn(max_lsn, Duration::from_secs(3))
                .await?;
        }
    }

    // Suite 1B: 1.5-RTT Executed Write (Round-Robin All Nodes) -> Cross-Node SSE `.changes()` on Last Node
    {
        let last_idx = x_nodes - 1;
        let start_lsn = handles
            .iter()
            .map(|h| h.bft.db().applied_lsn())
            .max()
            .unwrap_or(0);
        let tok = handles[0].context.issue_sideapp_token(
            "bench-seq-ws",
            vec!["changes:users".into()],
            3600,
        );
        let side_client = SideAppClient::new(vec![endpoints[last_idx].clone()], tok);
        let mut ws_stream = side_client.watch_changes_resilient("users", start_lsn + 1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        for i in 0..WARMUP {
            let warm_uid = Uuid::now_v7();
            handles[i % x_nodes]
                .context
                .sql_write(
                    "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
                     VALUES ($1, $2, $3, 'argon2$redacted', NULL, :hlc_now, :hlc_now)",
                    SqlParams::new()
                        .push(warm_uid)
                        .push(org_ids[i % BATCH_ORGS])
                        .push(format!("warm_{x_nodes}_{i}@hw.io")),
                )
                .await?;
            loop {
                let ev = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
                    .await?
                    .context("Heartwood WS warmup closed")?;
                if ev.pk == warm_uid.to_string() {
                    break;
                }
            }
        }

        let mut durs = Vec::with_capacity(SEQ_SAMPLES);
        let t_wall = Instant::now();
        for i in 0..SEQ_SAMPLES {
            let uid = Uuid::now_v7();
            let t0 = Instant::now();
            handles[i % x_nodes]
                .context
                .sql_write(
                    "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
                     VALUES ($1, $2, $3, 'argon2$redacted', NULL, :hlc_now, :hlc_now)",
                    SqlParams::new()
                        .push(uid)
                        .push(org_ids[i % BATCH_ORGS])
                        .push(format!("seq_{x_nodes}_{i}@hw.io")),
                )
                .await?;
            let ev = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
                .await?
                .context("Heartwood WS seq closed")?;
            durs.push(t0.elapsed());
            assert_eq!(ev.pk, uid.to_string());
        }
        report
            .suite1_sequential_write_and_changefeed
            .push(LatencySummary::from_durations(
                format!("{tag_label} 1.5-RTT -> WS .changes()"),
                &durs,
                Some(t_wall.elapsed()),
            ));
    }

    // Suite 2: 24-Worker All-Node Concurrent User Registration & Changefeed Burst (600 Users -> Last Node WS)
    {
        let max_lsn = handles
            .iter()
            .map(|h| h.bft.db().applied_lsn())
            .max()
            .unwrap_or(0);
        let tok = handles[0].context.issue_sideapp_token(
            "bench-burst-ws",
            vec!["changes:users".into()],
            3600,
        );
        let side_client =
            SideAppClient::new(vec![endpoints[x_nodes - 1].clone()], tok);
        let mut ws_stream = side_client.watch_changes_resilient("users", max_lsn + 1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        handles[0]
            .context
            .sql_write(
                "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
                 VALUES ($1, $2, $3, 'secret', NULL, :hlc_now, :hlc_now)",
                SqlParams::new()
                    .push(Uuid::now_v7())
                    .push(org_ids[0])
                    .push(format!("probe_{x_nodes}@hw.io")),
            )
            .await?;
        let _ = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
            .await?
            .context("Heartwood WS probe failed")?;

        let send_times: Arc<Mutex<Vec<Option<Instant>>>> =
            Arc::new(Mutex::new(vec![None; BURST_TOTAL]));
        let per_worker = BURST_TOTAL / BURST_WORKERS;
        let prefix = format!("burst{x_nodes}_idx_");
        let t_wall = Instant::now();
        let mut tasks = Vec::with_capacity(BURST_WORKERS);

        for w in 0..BURST_WORKERS {
            let ctx = handles[w % x_nodes].context.clone();
            let st = Arc::clone(&send_times);
            let org_c = org_ids[w % BATCH_ORGS];
            let pfx = prefix.clone();
            let s_i = w * per_worker;
            let e_i = if w + 1 == BURST_WORKERS {
                BURST_TOTAL
            } else {
                (w + 1) * per_worker
            };
            tasks.push(tokio::spawn(async move {
                for idx in s_i..e_i {
                    st.lock()[idx] = Some(Instant::now());
                    ctx.sql_write(
                        "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
                         VALUES ($1, $2, $3, 'argon2$redacted', NULL, :hlc_now, :hlc_now)",
                        SqlParams::new()
                            .push(Uuid::now_v7())
                            .push(org_c)
                            .push(format!("{pfx}{idx}@hw.io")),
                    )
                    .await?;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        let mut durs = Vec::with_capacity(BURST_TOTAL);
        for _ in 0..BURST_TOTAL {
            let ev = tokio::time::timeout(Duration::from_secs(12), ws_stream.next())
                .await?
                .context("Heartwood burst WS stream ended early")?;
            let now = Instant::now();
            if let Some(email) = ev
                .new_val
                .as_ref()
                .and_then(|v| v.get("email"))
                .and_then(|v| v.as_str())
            {
                if let Some(rest) = email.strip_prefix(&prefix) {
                    if let Some(num_s) = rest.split('@').next() {
                        if let Ok(idx) = num_s.parse::<usize>() {
                            if let Some(t0) = send_times.lock().get(idx).and_then(|x| *x) {
                                durs.push(now.saturating_duration_since(t0));
                            }
                        }
                    }
                }
            }
        }
        let wall_el = t_wall.elapsed();
        for t in tasks {
            t.await??;
        }
        report
            .suite2_concurrent_all_node_registration_burst
            .push(LatencySummary::from_durations(
                format!("{tag_label} -> WS .changes()"),
                &durs,
                Some(wall_el),
            ));
    }

    // Suite 3: 24-Worker All-Node Hot-Wallet Contention (`600` CREDIT +10 + `RETURNING balance` on 1 row!)
    {
        let per_worker = BURST_TOTAL / BURST_WORKERS;
        let durs_shared = Arc::new(Mutex::new(Vec::with_capacity(BURST_TOTAL)));
        let aborts = Arc::new(AtomicU64::new(0));
        let t_wall = Instant::now();
        let mut tasks = Vec::with_capacity(BURST_WORKERS);

        for w in 0..BURST_WORKERS {
            let ctx = handles[w % x_nodes].context.clone();
            let d_ref = Arc::clone(&durs_shared);
            let ab_ref = Arc::clone(&aborts);
            tasks.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let t0 = Instant::now();
                    match ctx
                        .sql_write(
                            "UPDATE wallets SET balance = CREDIT(balance, 10) WHERE id = $1 RETURNING balance",
                            SqlParams::new().push(hot_wallet_id),
                        )
                        .await
                    {
                        Ok(rec) => {
                            assert_eq!(rec.rows_affected, 1);
                            local.push(t0.elapsed());
                        }
                        Err(_) => {
                            ab_ref.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                d_ref.lock().extend(local);
                Ok::<(), anyhow::Error>(())
            }));
        }
        for t in tasks {
            t.await??;
        }
        let wall_el = t_wall.elapsed();
        let collected = std::mem::take(&mut *durs_shared.lock());

        let lin_lsn = handles[0].bft.ensure_linearizable_lsn().await?;
        handles[x_nodes - 1]
            .bft
            .db()
            .wait_for_lsn(lin_lsn, Duration::from_secs(3))
            .await?;
        let (_, bal_rs) = handles[x_nodes - 1].bft.db().query_sql(
            "SELECT balance FROM wallets WHERE id = $1",
            &SqlParams::new().push(hot_wallet_id),
        )?;
        assert_eq!(
            bal_rs.to_json_rows()[0]["balance"],
            1_000_000 + (BURST_TOTAL as i64) * 10
        );

        report
            .suite3_hot_wallet_all_node_contention
            .push(LatencySummary::from_durations_with_aborts(
                format!("{tag_label} Algebraic LEDGER + RETURNING"),
                &collected,
                Some(wall_el),
                aborts.load(Ordering::Relaxed),
            ));
    }

    // Suite 4: Replicated Multi-Row Batch Ingestion (`5,000` Normalized Users across `10 x 500`-row waves)
    let batch_user_ids: Vec<Uuid> = (0..BATCH_USERS).map(|_| Uuid::now_v7()).collect();
    let batch_emails: Vec<String> = (0..BATCH_USERS)
        .map(|i| format!("batch_{x_nodes}_{i:05}@org{:02}.hw.io", i % BATCH_ORGS))
        .collect();
    {
        let mut per_row_durs = Vec::with_capacity(BATCH_USERS);
        let t_wall = Instant::now();
        for (b_idx, chunk_start) in (0..BATCH_USERS).step_by(BATCH_CHUNK).enumerate() {
            let chunk_end = (chunk_start + BATCH_CHUNK).min(BATCH_USERS);
            let mut sql = String::with_capacity((chunk_end - chunk_start) * 140);
            sql.push_str(
                "INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at) VALUES ",
            );
            for i in chunk_start..chunk_end {
                if i > chunk_start {
                    sql.push_str(", ");
                }
                sql.push_str(&format!(
                    "('{}', '{}', '{}', 'argon2$redacted', NULL, :hlc_now, :hlc_now)",
                    batch_user_ids[i],
                    org_ids[i % BATCH_ORGS],
                    batch_emails[i]
                ));
            }
            let t0 = Instant::now();
            handles[b_idx % x_nodes]
                .context
                .sql_write(&sql, SqlParams::new())
                .await?;
            let per_row = t0.elapsed() / ((chunk_end - chunk_start) as u32);
            for _ in chunk_start..chunk_end {
                per_row_durs.push(per_row);
            }
        }
        let wall_el = t_wall.elapsed();
        let lin_lsn = handles[0].bft.ensure_linearizable_lsn().await?;
        for h in &handles {
            h.bft.db().wait_for_lsn(lin_lsn, Duration::from_secs(5)).await?;
        }
        report
            .suite4_replicated_batch_ingestion_5k_users
            .push(LatencySummary::from_durations(
                format!("{tag_label} (5k rows + History)"),
                &per_row_durs,
                Some(wall_el),
            ));
    }

    // Suite 5: Distributed Cluster Read, Secondary Index, 2-Table INNER JOIN, Org COUNT(*), & 601-Row Audit SUM
    // Run on 5-Node BFT cluster in BOTH Embedded Core-API CoW SnapshotView mode AND Networked Side-App HTTP RPC mode!
    if run_suite5 {
        // 5A. Embedded Core-API CoW `SnapshotView` Reads (Round-Robin across all 5 BFT nodes)
        {
            let sql = "SELECT id, email, org_id, created_at, _version FROM users WHERE id = $1";
            let mut durs = Vec::with_capacity(POINT_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..POINT_READ_SAMPLES {
                let uid = batch_user_ids[(q * 37) % BATCH_USERS];
                let params = SqlParams::new().push(uid);
                let t0 = Instant::now();
                let (_, rs) = handles[q % x_nodes].bft.db().query_sql(sql, &params)?;
                durs.push(t0.elapsed());
                assert_eq!(rs.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R1 PK Lookup — Heartwood v0.3.0 (Embedded CoW)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT id, email, org_id FROM users WHERE email = $1";
            let mut durs = Vec::with_capacity(POINT_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..POINT_READ_SAMPLES {
                let em = &batch_emails[(q * 53) % BATCH_USERS];
                let params = SqlParams::new().push(em);
                let t0 = Instant::now();
                let (_, rs) = handles[q % x_nodes].bft.db().query_sql(sql, &params)?;
                durs.push(t0.elapsed());
                assert_eq!(rs.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R2 UNIQUE(email) — Heartwood v0.3.0 (Embedded CoW)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT u.email, o.name, o.max_seats FROM users AS u INNER JOIN organizations AS o ON u.org_id = o.id WHERE u.id = $1";
            let mut durs = Vec::with_capacity(POINT_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..POINT_READ_SAMPLES {
                let uid = batch_user_ids[(q * 41) % BATCH_USERS];
                let params = SqlParams::new().push(uid);
                let t0 = Instant::now();
                let (_, rs) = handles[q % x_nodes].bft.db().query_sql(sql, &params)?;
                durs.push(t0.elapsed());
                assert_eq!(rs.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R3 2-Table Point JOIN — Heartwood v0.3.0 (Embedded CoW)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT COUNT(*) FROM users WHERE org_id = $1";
            let mut durs = Vec::with_capacity(AGG_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..AGG_READ_SAMPLES {
                let oid = org_ids[q % BATCH_ORGS];
                let params = SqlParams::new().push(oid);
                let t0 = Instant::now();
                let (_, rs) = handles[q % x_nodes].bft.db().query_sql(sql, &params)?;
                durs.push(t0.elapsed());
                assert_eq!(rs.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R4 Org COUNT(*) — Heartwood v0.3.0 (Embedded CoW)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT SUM(balance_delta) FROM wallets_history WHERE entity_id = $1";
            let mut durs = Vec::with_capacity(AGG_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..AGG_READ_SAMPLES {
                let params = SqlParams::new().push(hot_wallet_id);
                let t0 = Instant::now();
                let (_, rs) = handles[q % x_nodes].bft.db().query_sql(sql, &params)?;
                durs.push(t0.elapsed());
                assert_eq!(rs.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R5 601-Row Audit SUM — Heartwood v0.3.0 (Embedded CoW)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }

        // 5B. Networked Side-App HTTP RPC Reads via ONE multi-endpoint `SideAppClient` load-balancing across all 5 BFT nodes!
        let read_tok = handles[0].context.issue_sideapp_token(
            "bench-read-rpc",
            vec!["sql:read:*".into()],
            3600,
        );
        let lb_read_client = SideAppClient::new(endpoints.clone(), read_tok);

        {
            let sql = "SELECT id, email, org_id, created_at, _version FROM users WHERE id = $1";
            let mut durs = Vec::with_capacity(AGG_READ_SAMPLES);
            let mut served_mask = 0u64;
            let t_wall = Instant::now();
            for q in 0..AGG_READ_SAMPLES {
                let uid = batch_user_ids[(q * 37) % BATCH_USERS].to_string();
                let t0 = Instant::now();
                let out = lb_read_client.sql_query(sql, json!([uid]), false).await?;
                durs.push(t0.elapsed());
                assert_eq!(out.rows.len(), 1);
                if out.served_by_node >= 1 && out.served_by_node <= 63 {
                    served_mask |= 1u64 << out.served_by_node;
                }
            }
            assert_eq!(
                served_mask.count_ones() as usize,
                x_nodes,
                "Expected SideAppClient to round-robin queries across all {x_nodes} nodes"
            );
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R1 PK Lookup — Heartwood v0.3.0 (5-Node Side-App TCP)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT u.email, o.name, o.max_seats FROM users AS u INNER JOIN organizations AS o ON u.org_id = o.id WHERE u.id = $1";
            let mut durs = Vec::with_capacity(AGG_READ_SAMPLES);
            let t_wall = Instant::now();
            for q in 0..AGG_READ_SAMPLES {
                let uid = batch_user_ids[(q * 41) % BATCH_USERS].to_string();
                let t0 = Instant::now();
                let out = lb_read_client.sql_query(sql, json!([uid]), false).await?;
                durs.push(t0.elapsed());
                assert_eq!(out.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R3 2-Table Point JOIN — Heartwood v0.3.0 (Side-App TCP)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
        {
            let sql = "SELECT SUM(balance_delta) FROM wallets_history WHERE entity_id = $1";
            let wid_s = hot_wallet_id.to_string();
            let mut durs = Vec::with_capacity(AGG_READ_SAMPLES);
            let t_wall = Instant::now();
            for _ in 0..AGG_READ_SAMPLES {
                let t0 = Instant::now();
                let out = lb_read_client
                    .sql_query(sql, json!([wid_s]), false)
                    .await?;
                durs.push(t0.elapsed());
                assert_eq!(out.rows.len(), 1);
            }
            report
                .suite5_distributed_reads_joins_and_audits
                .push(LatencySummary::from_durations(
                    "R5 601-Row Audit SUM — Heartwood v0.3.0 (Side-App TCP)",
                    &durs,
                    Some(t_wall.elapsed()),
                ));
        }
    }

    for h in &mut handles {
        h.graceful_shutdown().await?;
    }
    Ok(())
}

// =============================================================================
// 2. 3-NODE RETHINKDB 2.4 CLUSTER (`replicas=3, write_acks=majority, durability=hard`)
// =============================================================================

async fn benchmark_rethinkdb_3node(report: &mut ClusterSuiteReport) -> Result<()> {
    let addrs = ["127.0.0.1:28015", "127.0.0.1:28016", "127.0.0.1:28017"];
    let db = "hwbench3";

    {
        let mut admin = RethinkConn::connect(addrs[0], "admin", "").await?;
        let srv_cnt = admin.cluster_server_count().await?;
        if srv_cnt != 3 {
            bail!("Expected 3-node RethinkDB cluster, found {srv_cnt} servers");
        }
    }

    reset_rethink_db(addrs[0], db).await?;
    create_rethink_cluster_table(addrs[0], db, "organizations", 3, "majority", &["slug"]).await?;
    create_rethink_cluster_table(addrs[0], db, "users", 3, "majority", &["email", "org_id"])
        .await?;
    create_rethink_cluster_table(addrs[0], db, "wallets", 3, "majority", &["user_id"]).await?;
    create_rethink_cluster_table(
        addrs[0],
        db,
        "wallets_history",
        3,
        "majority",
        &["entity_id"],
    )
    .await?;

    let org_ids: Vec<String> = (0..BATCH_ORGS).map(|_| Uuid::now_v7().to_string()).collect();
    let hot_wallet_id = Uuid::now_v7().to_string();
    {
        let mut c0 = RethinkConn::connect(addrs[0], "admin", "").await?;
        let org_docs: Vec<_> = org_ids
            .iter()
            .enumerate()
            .map(|(i, oid)| {
                json!({
                    "id": oid,
                    "slug": format!("org-{i:03}"),
                    "name": format!("Enterprise Org {i:03}"),
                    "max_seats": 1_000_000
                })
            })
            .collect();
        c0.insert_batch(db, "organizations", org_docs, "hard").await?;
        c0.insert_doc(
            db,
            "wallets",
            json!({"id": hot_wallet_id, "user_id": org_ids[0], "currency": "USD", "balance": 1_000_000}),
            "hard",
        )
        .await?;
        c0.insert_doc(
            db,
            "wallets_history",
            json!({"id": Uuid::now_v7().to_string(), "entity_id": hot_wallet_id, "op": "INSERT", "balance_delta": 1_000_000}),
            "hard",
        )
        .await?;
    }

    // Suite 1: Sequential Round-Robin Writes across Nodes 1..3 -> Cross-Node TCP `.changes()` on Node 3
    {
        let sub_conn = RethinkConn::connect(addrs[2], "admin", "").await?;
        let mut rx = sub_conn.subscribe_changes(db, "users").await?;
        let mut writers = vec![
            RethinkConn::connect(addrs[0], "admin", "").await?,
            RethinkConn::connect(addrs[1], "admin", "").await?,
            RethinkConn::connect(addrs[2], "admin", "").await?,
        ];

        for i in 0..WARMUP {
            writers[i % 3]
                .insert_doc(
                    db,
                    "users",
                    json!({
                        "id": Uuid::now_v7().to_string(),
                        "org_id": org_ids[i % BATCH_ORGS],
                        "email": format!("rdb_warm_{i}@bench.io")
                    }),
                    "hard",
                )
                .await?;
            let _ = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await?
                .context("RethinkDB warmup changefeed closed")?;
        }

        let mut durs = Vec::with_capacity(SEQ_SAMPLES);
        let t_wall = Instant::now();
        for i in 0..SEQ_SAMPLES {
            let uid = Uuid::now_v7().to_string();
            let t0 = Instant::now();
            writers[i % 3]
                .insert_doc(
                    db,
                    "users",
                    json!({
                        "id": uid,
                        "org_id": org_ids[i % BATCH_ORGS],
                        "email": format!("rdb_seq_{i}@bench.io")
                    }),
                    "hard",
                )
                .await?;
            let _ = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await?
                .context("RethinkDB seq changefeed closed")?;
            durs.push(t0.elapsed());
        }
        report
            .suite1_sequential_write_and_changefeed
            .push(LatencySummary::from_durations(
                "3-Node RethinkDB 2.4 (replicas=3, majority+hard -> .changes())",
                &durs,
                Some(t_wall.elapsed()),
            ));
    }

    // Suite 2: 24-Worker All-Node Concurrent Registration Burst (`600` Users across 3 nodes -> Node 3 `.changes()`)
    {
        let sub_conn = RethinkConn::connect(addrs[2], "admin", "").await?;
        let mut rx = sub_conn.subscribe_changes(db, "users").await?;
        let send_times: Arc<Mutex<Vec<Option<Instant>>>> =
            Arc::new(Mutex::new(vec![None; BURST_TOTAL]));
        let per_worker = BURST_TOTAL / BURST_WORKERS;
        let prefix = "rdb3_burst_idx_";

        // Pre-connect 24 dedicated TCP connections distributed evenly across all 3 RethinkDB nodes
        let mut worker_conns = Vec::with_capacity(BURST_WORKERS);
        for w in 0..BURST_WORKERS {
            worker_conns.push(RethinkConn::connect(addrs[w % 3], "admin", "").await?);
        }

        let t_wall = Instant::now();
        let mut tasks = Vec::with_capacity(BURST_WORKERS);
        for (w, mut conn) in worker_conns.into_iter().enumerate() {
            let st = Arc::clone(&send_times);
            let org_c = org_ids[w % BATCH_ORGS].clone();
            let s_i = w * per_worker;
            let e_i = if w + 1 == BURST_WORKERS {
                BURST_TOTAL
            } else {
                (w + 1) * per_worker
            };
            tasks.push(tokio::spawn(async move {
                for idx in s_i..e_i {
                    st.lock()[idx] = Some(Instant::now());
                    conn.insert_doc(
                        db,
                        "users",
                        json!({
                            "id": Uuid::now_v7().to_string(),
                            "org_id": org_c,
                            "email": format!("{prefix}{idx}@bench.io")
                        }),
                        "hard",
                    )
                    .await?;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        let mut durs = Vec::with_capacity(BURST_TOTAL);
        for _ in 0..BURST_TOTAL {
            let ev = tokio::time::timeout(Duration::from_secs(15), rx.recv())
                .await?
                .context("RethinkDB burst changefeed closed")?;
            let now = Instant::now();
            if let Some(email) = ev
                .get("new_val")
                .and_then(|v| v.get("email"))
                .and_then(serde_json::Value::as_str)
            {
                if let Some(rest) = email.strip_prefix(prefix) {
                    if let Some(num_s) = rest.split('@').next() {
                        if let Ok(idx) = num_s.parse::<usize>() {
                            if let Some(t0) = send_times.lock().get(idx).and_then(|x| *x) {
                                durs.push(now.saturating_duration_since(t0));
                            }
                        }
                    }
                }
            }
        }
        let wall_el = t_wall.elapsed();
        for t in tasks {
            t.await??;
        }
        report
            .suite2_concurrent_all_node_registration_burst
            .push(LatencySummary::from_durations(
                "3-Node RethinkDB 2.4 (replicas=3, majority+hard -> .changes())",
                &durs,
                Some(wall_el),
            ));
    }

    // Suite 3: 24-Worker All-Node Hot-Wallet Contention (`600` ReQL lambda balance +10 + `wallets_history` doc)
    {
        let per_worker = BURST_TOTAL / BURST_WORKERS;
        let mut worker_conns = Vec::with_capacity(BURST_WORKERS);
        for w in 0..BURST_WORKERS {
            worker_conns.push(RethinkConn::connect(addrs[w % 3], "admin", "").await?);
        }
        let durs_shared = Arc::new(Mutex::new(Vec::with_capacity(BURST_TOTAL)));
        let t_wall = Instant::now();
        let mut tasks = Vec::with_capacity(BURST_WORKERS);

        for mut conn in worker_conns {
            let wid = hot_wallet_id.clone();
            let d_ref = Arc::clone(&durs_shared);
            tasks.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let hid = Uuid::now_v7().to_string();
                    let t0 = Instant::now();
                    conn.credit_wallet_and_log(db, &wid, &hid, 10, "hard")
                        .await?;
                    local.push(t0.elapsed());
                }
                d_ref.lock().extend(local);
                Ok::<(), anyhow::Error>(())
            }));
        }
        for t in tasks {
            t.await??;
        }
        let wall_el = t_wall.elapsed();
        let collected = std::mem::take(&mut *durs_shared.lock());
        report
            .suite3_hot_wallet_all_node_contention
            .push(LatencySummary::from_durations(
                "3-Node RethinkDB 2.4 (Non-Tx Doc Lambda + History Insert)",
                &collected,
                Some(wall_el),
            ));
    }

    // Suite 4: Replicated Multi-Row Batch Ingestion (`5,000` Users across `10 x 500` batches)
    let batch_user_ids: Vec<String> = (0..BATCH_USERS).map(|_| Uuid::now_v7().to_string()).collect();
    let batch_emails: Vec<String> = (0..BATCH_USERS)
        .map(|i| format!("rdb_batch_{i:05}@org{:02}.io", i % BATCH_ORGS))
        .collect();
    {
        let mut conns = vec![
            RethinkConn::connect(addrs[0], "admin", "").await?,
            RethinkConn::connect(addrs[1], "admin", "").await?,
            RethinkConn::connect(addrs[2], "admin", "").await?,
        ];
        let mut per_row_durs = Vec::with_capacity(BATCH_USERS);
        let t_wall = Instant::now();
        for (b_idx, chunk_start) in (0..BATCH_USERS).step_by(BATCH_CHUNK).enumerate() {
            let chunk_end = (chunk_start + BATCH_CHUNK).min(BATCH_USERS);
            let mut docs = Vec::with_capacity(chunk_end - chunk_start);
            for i in chunk_start..chunk_end {
                docs.push(json!({
                    "id": batch_user_ids[i],
                    "org_id": org_ids[i % BATCH_ORGS],
                    "email": batch_emails[i],
                }));
            }
            let t0 = Instant::now();
            conns[b_idx % 3]
                .insert_batch(db, "users", docs, "hard")
                .await?;
            let per_row = t0.elapsed() / ((chunk_end - chunk_start) as u32);
            for _ in chunk_start..chunk_end {
                per_row_durs.push(per_row);
            }
        }
        report
            .suite4_replicated_batch_ingestion_5k_users
            .push(LatencySummary::from_durations(
                "3-Node RethinkDB 2.4 (5k docs, 2 SecIdx, majority+hard)",
                &per_row_durs,
                Some(t_wall.elapsed()),
            ));
    }

    // Suite 5: Distributed Cluster Reads, Secondary Index, ReQL `eq_join`, `count`, & 601-Row Audit `sum`
    {
        let mut readers = vec![
            RethinkConn::connect(addrs[0], "admin", "").await?,
            RethinkConn::connect(addrs[1], "admin", "").await?,
            RethinkConn::connect(addrs[2], "admin", "").await?,
        ];

        // R1: PK Point Lookup
        let mut r1 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r1 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let uid = &batch_user_ids[(q * 37) % BATCH_USERS];
            let t0 = Instant::now();
            let ok = readers[q % 3].get_by_pk(db, "users", uid).await?;
            r1.push(t0.elapsed());
            assert!(ok);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R1 PK Lookup — 3-Node RethinkDB 2.4 (TCP ReQL get)",
                &r1,
                Some(t_r1.elapsed()),
            ));

        // R2: Secondary Index Email Lookup
        let mut r2 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r2 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let em = &batch_emails[(q * 53) % BATCH_USERS];
            let t0 = Instant::now();
            let n = readers[q % 3]
                .get_by_index(db, "users", "email", em)
                .await?;
            r2.push(t0.elapsed());
            assert_eq!(n, 1);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R2 Email SecIdx — 3-Node RethinkDB 2.4 (TCP ReQL get_all)",
                &r2,
                Some(t_r2.elapsed()),
            ));

        // R3: 2-Table Point eq_join
        let mut r3 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r3 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let uid = &batch_user_ids[(q * 41) % BATCH_USERS];
            let t0 = Instant::now();
            let n = readers[q % 3]
                .eq_join_by_pk(db, "users", uid, "org_id", "organizations")
                .await?;
            r3.push(t0.elapsed());
            assert_eq!(n, 1);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R3 2-Table Point JOIN — 3-Node RethinkDB 2.4 (ReQL eq_join)",
                &r3,
                Some(t_r3.elapsed()),
            ));

        // R4: Filtered Org Count
        let mut r4 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r4 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let oid = &org_ids[q % BATCH_ORGS];
            let t0 = Instant::now();
            let cnt = readers[q % 3]
                .count_by_index(db, "users", "org_id", oid)
                .await?;
            r4.push(t0.elapsed());
            assert!(cnt >= 50);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R4 Org COUNT(*) — 3-Node RethinkDB 2.4 (SecIdx count)",
                &r4,
                Some(t_r4.elapsed()),
            ));

        // R5: 601-Row Wallet Audit SUM(balance_delta)
        let mut r5 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r5 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let t0 = Instant::now();
            let sum = readers[q % 3]
                .sum_by_index(db, "wallets_history", "entity_id", &hot_wallet_id, "balance_delta")
                .await?;
            r5.push(t0.elapsed());
            assert_eq!(sum, 1_000_000 + (BURST_TOTAL as i64) * 10);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R5 601-Row Audit SUM — 3-Node RethinkDB 2.4 (SecIdx sum)",
                &r5,
                Some(t_r5.elapsed()),
            ));
    }

    Ok(())
}

// =============================================================================
// 3. 3-NODE MARIADB 12.1.2 GALERA SYNCHRONOUS MULTI-MASTER CLUSTER
// =============================================================================

async fn benchmark_mariadb_galera_3node(report: &mut ClusterSuiteReport) -> Result<()> {
    let ports = [23306u16, 23307u16, 23308u16];
    let db = "benchdb";

    // Verify all 3 MariaDB Galera nodes report `wsrep_cluster_size = 3` and `wsrep_ready = ON`
    for &p in &ports {
        let conn = MariaDbConn::connect_tcp("127.0.0.1", p, "root", db)?;
        let sz = conn.query_status_value("wsrep_cluster_size")?.unwrap_or_default();
        let rdy = conn.query_status_value("wsrep_ready")?.unwrap_or_default();
        if sz != "3" || rdy != "ON" {
            bail!("Galera node on port {p} not ready: wsrep_cluster_size={sz}, wsrep_ready={rdy}");
        }
    }

    // Initialize normalized InnoDB schema + explicit history/outbox tables (replicated across all 3 Galera nodes)
    {
        let c0 = MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?;
        for ddl in [
            "DROP TABLE IF EXISTS wallets_history",
            "DROP TABLE IF EXISTS users_history",
            "DROP TABLE IF EXISTS wallets",
            "DROP TABLE IF EXISTS users",
            "DROP TABLE IF EXISTS organizations",
            "CREATE TABLE organizations (
                id CHAR(36) PRIMARY KEY,
                slug VARCHAR(128) NOT NULL UNIQUE,
                name VARCHAR(255) NOT NULL,
                max_seats BIGINT NOT NULL
            ) ENGINE=InnoDB",
            "CREATE TABLE users (
                id CHAR(36) PRIMARY KEY,
                org_id CHAR(36) NOT NULL,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                INDEX idx_users_org (org_id),
                CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES organizations(id)
            ) ENGINE=InnoDB",
            "CREATE TABLE users_history (
                seq_id BIGINT AUTO_INCREMENT PRIMARY KEY,
                entity_id CHAR(36) NOT NULL,
                email VARCHAR(255) NOT NULL,
                op VARCHAR(16) NOT NULL,
                INDEX idx_uh_entity (entity_id)
            ) ENGINE=InnoDB",
            "CREATE TABLE wallets (
                id CHAR(36) PRIMARY KEY,
                user_id CHAR(36) NOT NULL,
                currency VARCHAR(16) NOT NULL,
                balance BIGINT NOT NULL
            ) ENGINE=InnoDB",
            "CREATE TABLE wallets_history (
                id CHAR(36) PRIMARY KEY,
                entity_id CHAR(36) NOT NULL,
                op VARCHAR(16) NOT NULL,
                balance_delta BIGINT NOT NULL,
                INDEX idx_wh_entity (entity_id)
            ) ENGINE=InnoDB",
        ] {
            c0.exec(ddl)?;
        }
    }

    let org_ids: Vec<String> = (0..BATCH_ORGS).map(|_| Uuid::now_v7().to_string()).collect();
    let hot_wallet_id = Uuid::now_v7().to_string();
    {
        let c0 = MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?;
        let mut sql = String::from("INSERT INTO organizations (id, slug, name, max_seats) VALUES ");
        for (i, oid) in org_ids.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!(
                "('{oid}', 'org-{i:03}', 'Enterprise Org {i:03}', 1000000)"
            ));
        }
        c0.exec(&sql)?;
        c0.exec(&format!(
            "INSERT INTO wallets (id, user_id, currency, balance) VALUES ('{hot_wallet_id}', '{}', 'USD', 1000000)",
            org_ids[0]
        ))?;
        c0.exec(&format!(
            "INSERT INTO wallets_history (id, entity_id, op, balance_delta) VALUES ('{}', '{hot_wallet_id}', 'INSERT', 1000000)",
            Uuid::now_v7()
        ))?;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Suite 1A: Direct 3-Master Synchronous Galera Commit Latency (`users + users_history` across Nodes 1..3)
    // Suite 1B: 3-Master Synchronous Galera Commit -> Cross-Node Outbox Poll Delivery on Node 3
    {
        let (commit_durs, poll_durs, commit_wall) = tokio::task::spawn_blocking({
            let org_ids_c = org_ids.clone();
            move || -> Result<(Vec<Duration>, Vec<Duration>, Duration)> {
                let writers = [
                    MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?,
                    MariaDbConn::connect_tcp("127.0.0.1", ports[1], "root", db)?,
                    MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?,
                ];
                let poller_conn = MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?;

                for i in 0..WARMUP {
                    let uid = Uuid::now_v7();
                    let oid = &org_ids_c[i % BATCH_ORGS];
                    let em = format!("gal_warm_{i}@bench.io");
                    let w = &writers[i % 3];
                    w.exec("BEGIN")?;
                    w.exec(&format!(
                        "INSERT INTO users VALUES ('{uid}', '{oid}', '{em}', 'argon2$redacted')"
                    ))?;
                    w.exec(&format!(
                        "INSERT INTO users_history (entity_id, email, op) VALUES ('{uid}', '{em}', 'INSERT')"
                    ))?;
                    w.exec("COMMIT")?;
                }

                let (_, mut last_seq) =
                    poller_conn.query_count("SELECT COALESCE(MAX(seq_id), 0) FROM users_history")?;

                let mut c_durs = Vec::with_capacity(SEQ_SAMPLES);
                let mut p_durs = Vec::with_capacity(SEQ_SAMPLES);
                let t_wall = Instant::now();

                for i in 0..SEQ_SAMPLES {
                    let uid = Uuid::now_v7().to_string();
                    let oid = &org_ids_c[i % BATCH_ORGS];
                    let em = format!("gal_seq_{i}@bench.io");
                    let w = &writers[i % 3];

                    let t0 = Instant::now();
                    w.exec("BEGIN")?;
                    w.exec(&format!(
                        "INSERT INTO users VALUES ('{uid}', '{oid}', '{em}', 'argon2$redacted')"
                    ))?;
                    w.exec(&format!(
                        "INSERT INTO users_history (entity_id, email, op) VALUES ('{uid}', '{em}', 'INSERT')"
                    ))?;
                    w.exec("COMMIT")?;
                    c_durs.push(t0.elapsed());

                    // Poll outbox on Galera Node 3 until replicated row is visible
                    loop {
                        let rows = poller_conn.query_two_col_rows(&format!(
                            "SELECT seq_id, entity_id FROM users_history WHERE seq_id > {last_seq} ORDER BY seq_id ASC"
                        ))?;
                        let mut found = false;
                        for (sid, eid) in rows {
                            if sid > last_seq {
                                last_seq = sid;
                            }
                            if eid == uid {
                                found = true;
                            }
                        }
                        if found {
                            break;
                        }
                        std::thread::sleep(Duration::from_micros(250));
                    }
                    p_durs.push(t0.elapsed());
                }
                Ok((c_durs, p_durs, t_wall.elapsed()))
            }
        })
        .await??;

        report
            .suite1_sequential_write_and_changefeed
            .push(LatencySummary::from_durations(
                "3-Node MariaDB Galera (wsrep Sync Commit Only, No Push Feed)",
                &commit_durs,
                None,
            ));
        report
            .suite1_sequential_write_and_changefeed
            .push(LatencySummary::from_durations(
                "3-Node MariaDB Galera (wsrep Commit -> Node 3 Outbox Poll)",
                &poll_durs,
                Some(commit_wall),
            ));
    }

    // Suite 2: 24-Worker All-Node Concurrent User Registration Burst across all 3 Galera Masters (`600` Users)
    {
        let per_worker = BURST_TOTAL / BURST_WORKERS;
        let stop_poller = Arc::new(AtomicBool::new(false));
        let send_times: Arc<Mutex<Vec<Option<Instant>>>> =
            Arc::new(Mutex::new(vec![None; BURST_TOTAL]));
        let poll_latencies = Arc::new(Mutex::new(Vec::with_capacity(BURST_TOTAL)));
        let prefix = "gal3_burst_idx_";

        let init_seq = {
            let c = MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?;
            c.query_count("SELECT COALESCE(MAX(seq_id), 0) FROM users_history")?
                .1
        };

        // Background outbox consumer on Galera Node 3 (`1 ms` poll loop).
        // Note: In 3-master Galera, `AUTO_INCREMENT` (`wsrep_auto_increment_control`) commits strided
        // IDs (`1,4,7` vs `2,5,8` vs `3,6,9`) OUT OF `seq_id` ORDER across masters! Advancing a naive
        // `seq_id > max_seen` watermark permanently skips lower strided IDs still in certification flight,
        // so an accurate Galera outbox poller must scan from `init_seq` (or use gap-tracking) and deduplicate!
        let poller_handle = std::thread::spawn({
            let st = Arc::clone(&send_times);
            let pl = Arc::clone(&poll_latencies);
            let stop = Arc::clone(&stop_poller);
            move || -> Result<()> {
                let conn = MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?;
                let deadline = Instant::now() + Duration::from_secs(20);
                let mut seen = std::collections::HashSet::with_capacity(BURST_TOTAL);
                while seen.len() < BURST_TOTAL
                    && !stop.load(Ordering::Acquire)
                    && Instant::now() < deadline
                {
                    let rows = conn.query_two_col_rows(&format!(
                        "SELECT seq_id, email FROM users_history WHERE seq_id > {init_seq}"
                    ))?;
                    let now = Instant::now();
                    let mut added = 0usize;
                    for (_sid, em) in rows {
                        if let Some(rest) = em.strip_prefix(prefix) {
                            if let Some(num_s) = rest.split('@').next() {
                                if let Ok(idx) = num_s.parse::<usize>() {
                                    if seen.insert(idx) {
                                        added += 1;
                                        if let Some(t0) = st.lock().get(idx).and_then(|x| *x) {
                                            pl.lock().push(now.saturating_duration_since(t0));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if added == 0 && seen.len() < BURST_TOTAL {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                if seen.len() != BURST_TOTAL {
                    bail!(
                        "Galera outbox poller timed out at {}/{} events",
                        seen.len(),
                        BURST_TOTAL
                    );
                }
                Ok(())
            }
        });

        let aborts = Arc::new(AtomicU64::new(0));
        let t_wall = Instant::now();
        let mut worker_threads = Vec::with_capacity(BURST_WORKERS);
        for w in 0..BURST_WORKERS {
            let port = ports[w % 3];
            let oid = org_ids[w % BATCH_ORGS].clone();
            let st = Arc::clone(&send_times);
            let ab = Arc::clone(&aborts);
            let s_i = w * per_worker;
            let e_i = if w + 1 == BURST_WORKERS {
                BURST_TOTAL
            } else {
                (w + 1) * per_worker
            };
            worker_threads.push(std::thread::spawn(move || -> Result<()> {
                let conn = MariaDbConn::connect_tcp("127.0.0.1", port, "root", db)?;
                for idx in s_i..e_i {
                    st.lock()[idx] = Some(Instant::now());
                    let uid = Uuid::now_v7();
                    let em = format!("{prefix}{idx}@bench.io");
                    loop {
                        conn.exec("BEGIN")?;
                        let r1 = conn.exec_with_errno(&format!(
                            "INSERT INTO users VALUES ('{uid}', '{oid}', '{em}', 'argon2$redacted')"
                        ));
                        let r2 = r1.and_then(|_| {
                            conn.exec_with_errno(&format!(
                                "INSERT INTO users_history (entity_id, email, op) VALUES ('{uid}', '{em}', 'INSERT')"
                            ))
                        });
                        let r3 = r2.and_then(|_| conn.exec_with_errno("COMMIT"));
                        match r3 {
                            Ok(()) => break,
                            Err((errno, _)) if matches!(errno, 1213 | 1205 | 1180) => {
                                ab.fetch_add(1, Ordering::Relaxed);
                                let _ = conn.exec("ROLLBACK");
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err((errno, msg)) => bail!("Galera insert burst error ({errno}): {msg}"),
                        }
                    }
                }
                Ok(())
            }));
        }
        for th in worker_threads {
            th.join().expect("galera burst thread")?;
        }
        poller_handle.join().expect("galera poller thread")?;
        stop_poller.store(true, Ordering::Release);
        let wall_el = t_wall.elapsed();
        let collected = std::mem::take(&mut *poll_latencies.lock());

        report
            .suite2_concurrent_all_node_registration_burst
            .push(LatencySummary::from_durations_with_aborts(
                "3-Node MariaDB Galera (3-Master Commit -> Outbox Poll)",
                &collected,
                Some(wall_el),
                aborts.load(Ordering::Relaxed),
            ));
    }

    // Suite 3A: 24-Worker All-3-Masters Load-Balanced Hot-Wallet Contention (`600` credits on ONE shared row!)
    // Measures real Galera optimistic multi-master certification deadlocks (`errno = 1213`) + retry cost!
    {
        let (durs_multi, wall_multi, aborts_multi) = run_galera_hot_wallet_test(
            &ports,
            db,
            &hot_wallet_id,
            true, // round-robin across all 3 Galera master nodes!
        )?;
        report
            .suite3_hot_wallet_all_node_contention
            .push(LatencySummary::from_durations_with_aborts(
                "3-Node MariaDB Galera (Load-Balanced Across All 3 Masters)",
                &durs_multi,
                Some(wall_multi),
                aborts_multi,
            ));

        // Reset wallet history back to the 601-row post-Suite-3A state before testing single-master-pinned Galera on a second wallet
        let pinned_wallet_id = Uuid::now_v7().to_string();
        {
            let c0 = MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?;
            c0.exec(&format!(
                "INSERT INTO wallets (id, user_id, currency, balance) VALUES ('{pinned_wallet_id}', '{}', 'USD', 1000000)",
                org_ids[0]
            ))?;
            c0.exec(&format!(
                "INSERT INTO wallets_history (id, entity_id, op, balance_delta) VALUES ('{}', '{pinned_wallet_id}', 'INSERT', 1000000)",
                Uuid::now_v7()
            ))?;
        }
        let (durs_pinned, wall_pinned, aborts_pinned) = run_galera_hot_wallet_test(
            &ports,
            db,
            &pinned_wallet_id,
            false, // HAProxy-style single-writer pinned to Master 1, synchronously replicated to Nodes 2 & 3
        )?;
        report
            .suite3_hot_wallet_all_node_contention
            .push(LatencySummary::from_durations_with_aborts(
                "3-Node MariaDB Galera (Single-Master Pinned, 3-Node Sync)",
                &durs_pinned,
                Some(wall_pinned),
                aborts_pinned,
            ));
    }

    // Suite 4: Replicated Multi-Row Batch Ingestion (`5,000` Normalized Users + `users_history` across 3 Galera masters)
    let batch_user_ids: Vec<String> = (0..BATCH_USERS).map(|_| Uuid::now_v7().to_string()).collect();
    let batch_emails: Vec<String> = (0..BATCH_USERS)
        .map(|i| format!("gal_batch_{i:05}@org{:02}.io", i % BATCH_ORGS))
        .collect();
    {
        let conns = [
            MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?,
            MariaDbConn::connect_tcp("127.0.0.1", ports[1], "root", db)?,
            MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?,
        ];
        let mut per_row_durs = Vec::with_capacity(BATCH_USERS);
        let t_wall = Instant::now();
        for (b_idx, chunk_start) in (0..BATCH_USERS).step_by(BATCH_CHUNK).enumerate() {
            let chunk_end = (chunk_start + BATCH_CHUNK).min(BATCH_USERS);
            let mut u_sql = String::with_capacity((chunk_end - chunk_start) * 120);
            let mut h_sql = String::with_capacity((chunk_end - chunk_start) * 100);
            u_sql.push_str("INSERT INTO users (id, org_id, email, password_hash) VALUES ");
            h_sql.push_str("INSERT INTO users_history (entity_id, email, op) VALUES ");
            for i in chunk_start..chunk_end {
                if i > chunk_start {
                    u_sql.push_str(", ");
                    h_sql.push_str(", ");
                }
                u_sql.push_str(&format!(
                    "('{}', '{}', '{}', 'argon2$redacted')",
                    batch_user_ids[i],
                    org_ids[i % BATCH_ORGS],
                    batch_emails[i]
                ));
                h_sql.push_str(&format!(
                    "('{}', '{}', 'INSERT')",
                    batch_user_ids[i], batch_emails[i]
                ));
            }
            let c = &conns[b_idx % 3];
            let t0 = Instant::now();
            c.exec("BEGIN")?;
            c.exec(&u_sql)?;
            c.exec(&h_sql)?;
            c.exec("COMMIT")?;
            let per_row = t0.elapsed() / ((chunk_end - chunk_start) as u32);
            for _ in chunk_start..chunk_end {
                per_row_durs.push(per_row);
            }
        }
        report
            .suite4_replicated_batch_ingestion_5k_users
            .push(LatencySummary::from_durations(
                "3-Node MariaDB Galera (5k rows + FK + History, wsrep Sync)",
                &per_row_durs,
                Some(t_wall.elapsed()),
            ));
    }

    // Suite 5: Distributed Cluster Reads across all 3 MariaDB Galera Master Nodes
    {
        let readers = [
            MariaDbConn::connect_tcp("127.0.0.1", ports[0], "root", db)?,
            MariaDbConn::connect_tcp("127.0.0.1", ports[1], "root", db)?,
            MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?,
        ];

        // Ensure all 3 Galera nodes have applied the 5,000-user batch
        for r in &readers {
            let _ = r.exec("SET SESSION wsrep_sync_wait = 1");
            let (_, cnt) = r.query_count("SELECT COUNT(*) FROM users")?;
            assert!(cnt >= BATCH_USERS as i64);
            // Reset to fast local MVCC read (`wsrep_sync_wait = 0`, MariaDB Galera's default fast read mode)
            let _ = r.exec("SET SESSION wsrep_sync_wait = 0");
        }

        // R1: PK Point Lookup
        let mut r1 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r1 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let uid = &batch_user_ids[(q * 37) % BATCH_USERS];
            let sql = format!("SELECT id, email, org_id FROM users WHERE id = '{uid}'");
            let t0 = Instant::now();
            let (rows, _) = readers[q % 3].query_count(&sql)?;
            r1.push(t0.elapsed());
            assert_eq!(rows, 1);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R1 PK Lookup — 3-Node MariaDB Galera (3-Node TCP)",
                &r1,
                Some(t_r1.elapsed()),
            ));

        // R2: UNIQUE(email) Lookup
        let mut r2 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r2 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let em = &batch_emails[(q * 53) % BATCH_USERS];
            let sql = format!("SELECT id, email, org_id FROM users WHERE email = '{em}'");
            let t0 = Instant::now();
            let (rows, _) = readers[q % 3].query_count(&sql)?;
            r2.push(t0.elapsed());
            assert_eq!(rows, 1);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R2 UNIQUE(email) — 3-Node MariaDB Galera (3-Node TCP)",
                &r2,
                Some(t_r2.elapsed()),
            ));

        // R3: 2-Table Point INNER JOIN
        let mut r3 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r3 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let uid = &batch_user_ids[(q * 41) % BATCH_USERS];
            let sql = format!(
                "SELECT u.email, o.name, o.max_seats FROM users u INNER JOIN organizations o ON u.org_id = o.id WHERE u.id = '{uid}'"
            );
            let t0 = Instant::now();
            let (rows, _) = readers[q % 3].query_count(&sql)?;
            r3.push(t0.elapsed());
            assert_eq!(rows, 1);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R3 2-Table Point JOIN — 3-Node MariaDB Galera (3-Node TCP)",
                &r3,
                Some(t_r3.elapsed()),
            ));

        // R4: Filtered Org COUNT(*)
        let mut r4 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r4 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let oid = &org_ids[q % BATCH_ORGS];
            let sql = format!("SELECT COUNT(*) FROM users WHERE org_id = '{oid}'");
            let t0 = Instant::now();
            let (_, cnt) = readers[q % 3].query_count(&sql)?;
            r4.push(t0.elapsed());
            assert!(cnt >= 50);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R4 Org COUNT(*) — 3-Node MariaDB Galera (3-Node TCP)",
                &r4,
                Some(t_r4.elapsed()),
            ));

        // R5: 601-Row Wallet Audit SUM(balance_delta)
        let mut r5 = Vec::with_capacity(AGG_READ_SAMPLES);
        let t_r5 = Instant::now();
        for q in 0..AGG_READ_SAMPLES {
            let sql = format!(
                "SELECT SUM(balance_delta) FROM wallets_history WHERE entity_id = '{hot_wallet_id}'"
            );
            let t0 = Instant::now();
            let (_, sum) = readers[q % 3].query_count(&sql)?;
            r5.push(t0.elapsed());
            assert_eq!(sum, 1_000_000 + (BURST_TOTAL as i64) * 10);
        }
        report
            .suite5_distributed_reads_joins_and_audits
            .push(LatencySummary::from_durations(
                "R5 601-Row Audit SUM — 3-Node MariaDB Galera (3-Node TCP)",
                &r5,
                Some(t_r5.elapsed()),
            ));
    }

    Ok(())
}

fn run_galera_hot_wallet_test(
    ports: &[u16; 3],
    db: &str,
    wallet_id: &str,
    all_masters: bool,
) -> Result<(Vec<Duration>, Duration, u64)> {
    let per_worker = BURST_TOTAL / BURST_WORKERS;
    let durs_shared = Arc::new(Mutex::new(Vec::with_capacity(BURST_TOTAL)));
    let aborts = Arc::new(AtomicU64::new(0));

    let t_wall = Instant::now();
    let mut threads = Vec::with_capacity(BURST_WORKERS);
    for w in 0..BURST_WORKERS {
        let port = if all_masters { ports[w % 3] } else { ports[0] };
        let db_s = db.to_string();
        let wid = wallet_id.to_string();
        let d_ref = Arc::clone(&durs_shared);
        let ab_ref = Arc::clone(&aborts);

        threads.push(std::thread::spawn(move || -> Result<()> {
            let conn = MariaDbConn::connect_tcp("127.0.0.1", port, "root", &db_s)?;
            let mut local = Vec::with_capacity(per_worker);
            for step in 0..per_worker {
                let t0 = Instant::now();
                let mut attempts = 0u32;
                loop {
                    attempts += 1;
                    let hid = Uuid::now_v7();
                    let _ = conn.exec_with_errno("BEGIN");
                    let r1 = conn.exec_with_errno(&format!(
                        "UPDATE wallets SET balance = balance + 10 WHERE id = '{wid}'"
                    ));
                    let r2 = r1.and_then(|_| {
                        conn.exec_with_errno(&format!(
                            "INSERT INTO wallets_history (id, entity_id, op, balance_delta) VALUES ('{hid}', '{wid}', 'CREDIT', 10)"
                        ))
                    });
                    let r3 = r2.and_then(|_| conn.exec_with_errno("COMMIT"));
                    match r3 {
                        Ok(()) => {
                            local.push(t0.elapsed());
                            break;
                        }
                        Err((errno, _)) if matches!(errno, 1213 | 1205 | 1180) => {
                            ab_ref.fetch_add(1, Ordering::Relaxed);
                            let _ = conn.exec_with_errno("ROLLBACK");
                            let backoff_us = 400 + (((w * 31 + step + attempts as usize) % 9) as u64) * 300;
                            std::thread::sleep(Duration::from_micros(backoff_us));
                        }
                        Err((errno, msg)) => {
                            let _ = conn.exec_with_errno("ROLLBACK");
                            bail!("Galera hot-wallet unexpected SQL error ({errno}): {msg}");
                        }
                    }
                }
            }
            d_ref.lock().extend(local);
            Ok(())
        }));
    }

    for th in threads {
        th.join().expect("galera hot-wallet worker")?;
    }
    let wall_el = t_wall.elapsed();

    // Verify deterministic final balance (`1_000_000 + 600 * 10 = 1_006_000`) and 601 history rows on Node 3!
    let verify_conn = MariaDbConn::connect_tcp("127.0.0.1", ports[2], "root", db)?;
    let _ = verify_conn.exec("SET SESSION wsrep_sync_wait = 1");
    let (_, final_bal) = verify_conn.query_count(&format!(
        "SELECT balance FROM wallets WHERE id = '{wallet_id}'"
    ))?;
    let (_, hist_cnt) = verify_conn.query_count(&format!(
        "SELECT COUNT(*) FROM wallets_history WHERE entity_id = '{wallet_id}'"
    ))?;
    assert_eq!(final_bal, 1_000_000 + (BURST_TOTAL as i64) * 10);
    assert_eq!(hist_cnt, (BURST_TOTAL as i64) + 1);

    let collected = std::mem::take(&mut *durs_shared.lock());
    Ok((collected, wall_el, aborts.load(Ordering::Relaxed)))
}
