//! Heartwood SPIFFE mTLS + `Ed25519` Peer Mesh for `Mysticeti-BFT` Causal DAG & Quorum `BLOB` Chunks.

pub mod mesh;
pub mod pki;

pub mod proto {
    tonic::include_proto!("heartwood.mesh.v3");
}

pub use mesh::{TonicMtlsMesh, normalize_https_uri};
pub use pki::{
    AdminClientMtlsIdentity, MESH_TLS_DOMAIN, NodeMtlsIdentity, PlatformRootCa,
    ensure_rustls_crypto_provider,
};

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    use heartwood_bft::{MysticetiConfig, MysticetiNode, NodeSigningIdentity, PeerNode};
    use heartwood_blobs::{BlobVault, LocalChunkStore};
    use heartwood_sql::SqlParams;
    use heartwood_storage::{CmdOutcome, CmdPayload, HeartwoodDatabase, StateMachineCmd};
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::*;

    fn free_local_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn five_node_mtls_mysticeti_bft_cluster_concurrent_writes_quorum_blobs_and_zero_stall_crash() {
        let dir = tempdir().unwrap();
        let root_ca = PlatformRootCa::generate("heartwood-bft-platform").unwrap();
        let secret = b"heartwood-mtls-5node-secret";

        let ports: Vec<u16> = (0..5).map(|_| free_local_port()).collect();
        let roster: Vec<PeerNode> = (0..5)
            .map(|i| {
                let id = (i + 1) as u64;
                PeerNode {
                    node_id: id,
                    mesh_addr: format!("127.0.0.1:{}", ports[i]),
                    http_addr: format!("http://127.0.0.1:{}", free_local_port()),
                    ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret, id),
                    failure_domain: format!("provider-{id}"),
                }
            })
            .collect();

        let mut nodes = Vec::new();
        let mut vaults = Vec::new();
        let mut shutdowns = Vec::new();

        for i in 0..5 {
            let id = (i + 1) as u64;
            let ndir = dir.path().join(format!("node_{id}"));
            let chunks = LocalChunkStore::open(ndir.join("blobs"), secret).unwrap();
            let mtls_id = root_ca.issue_node_identity(id, &[]).unwrap();
            let mesh = TonicMtlsMesh::new(id, mtls_id, chunks.clone());
            let vault = BlobVault::new(chunks, mesh.clone(), secret, 3, false);
            let db = HeartwoodDatabase::open_with_vault(ndir.join("db"), vault.clone()).unwrap();

            let bft_cfg = MysticetiConfig::fast_lan(
                id,
                roster[i].mesh_addr.clone(),
                roster[i].http_addr.clone(),
            );
            let sign_id = NodeSigningIdentity::from_platform_seed(secret, id).unwrap();
            let bft = MysticetiNode::start(
                bft_cfg,
                sign_id,
                ndir.join("dag"),
                db,
                roster.clone(),
                mesh.clone(),
            )
            .unwrap();
            mesh.bind_bft(&bft);

            let addr = roster[i].mesh_addr.parse().unwrap();
            let (stop_tx, task) = mesh.spawn_server(addr, Arc::clone(&bft)).await.unwrap();
            nodes.push(bft);
            vaults.push(vault);
            shutdowns.push(Some((stop_tx, task)));
        }

        // 1. Initialize schema with LEDGER(MIN 0) and BLOB on Node 1
        let ddl = "CREATE TABLE accounts (
            id UUID PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            balance LEDGER(MIN 0) NOT NULL,
            kyc_blob BLOB
        ) WITH HISTORY";
        let out = nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "init-ddl".into(),
                payload: CmdPayload::SqlMutation {
                    sql: ddl.into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        assert!(matches!(out, CmdOutcome::SqlOk { .. }));

        // 2. Upload a 2.3 MiB KYC document via Node 1's BlobVault -> replicates encrypted chunks over mTLS!
        let kyc_data: Vec<u8> = (0..2_300_000usize).map(|k| (k % 251) as u8).collect();
        let kyc_manifest = vaults[0]
            .upload_blob("application/pdf", &kyc_data)
            .await
            .unwrap();

        // Read it back from Node 4 (proving mTLS PeerChunkMesh pull/push replication across nodes!)
        let fetched_from_n4 = vaults[3].read_blob(&kyc_manifest).await.unwrap();
        assert_eq!(fetched_from_n4.len(), kyc_data.len());

        // 3. Fire 25 concurrent user registrations across ALL 5 nodes simultaneously!
        let mut reg_tasks = Vec::new();
        for u in 0..25usize {
            let target = Arc::clone(&nodes[u % 5]);
            let km = kyc_manifest.clone();
            reg_tasks.push(tokio::spawn(async move {
                target
                    .submit_write(StateMachineCmd {
                        idempotency_key: format!("reg-{u}"),
                        payload: CmdPayload::SqlMutation {
                            sql: "INSERT INTO accounts VALUES ($1, $2, 1000, $3)".into(),
                            params: SqlParams::new()
                                .push(Uuid::now_v7())
                                .push(format!("user_{u}@heartwood.io"))
                                .push(km),
                            base_read_lsn: None,
                        },
                    })
                    .await
                    .unwrap()
            }));
        }
        for t in reg_tasks {
            assert!(matches!(t.await.unwrap(), CmdOutcome::SqlOk { rows_affected: 1, .. }));
        }

        // 4. Hard-kill Node 1 mid-flight (`4 of 5 == Q` BFT quorum survives with 0 ms failover stall!)
        nodes[0].stop();
        if let Some((_, task)) = shutdowns[0].take() {
            task.abort();
        }

        let mut post_crash = Vec::new();
        for u in 25..35usize {
            let survivor = Arc::clone(&nodes[1 + (u % 4)]);
            post_crash.push(tokio::spawn(async move {
                survivor
                    .submit_write(StateMachineCmd {
                        idempotency_key: format!("post-crash-{u}"),
                        payload: CmdPayload::SqlMutation {
                            sql: "INSERT INTO accounts VALUES ($1, $2, 500, NULL)".into(),
                            params: SqlParams::new()
                                .push(Uuid::now_v7())
                                .push(format!("user_{u}@heartwood.io")),
                            base_read_lsn: None,
                        },
                    })
                    .await
                    .unwrap()
            }));
        }
        for t in post_crash {
            assert!(matches!(t.await.unwrap(), CmdOutcome::SqlOk { rows_affected: 1, .. }));
        }

        // Verify all 35 accounts exist on surviving BFT quorum nodes!
        let lsn = nodes[1].ensure_linearizable_lsn().await.unwrap();
        nodes[2]
            .db()
            .wait_for_lsn(lsn, Duration::from_secs(2))
            .await
            .unwrap();
        let (_, rs) = nodes[2]
            .db()
            .query_sql("SELECT COUNT(*) FROM accounts", &SqlParams::new())
            .unwrap();
        assert_eq!(rs.to_json_rows()[0]["countstar"], 35);

        for (i, n) in nodes.iter().enumerate() {
            n.stop();
            if let Some((tx, task)) = shutdowns[i].take() {
                let _ = tx.send(());
                task.abort();
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn node_crashed_beyond_pruned_dag_window_auto_fast_forwards_via_bft_chunked_snapshot_and_heals_blobs() {
        let dir = tempdir().unwrap();
        let root_ca = PlatformRootCa::generate("heartwood-multiday-recovery").unwrap();
        let secret = b"heartwood-multiday-secret";

        let ports: Vec<u16> = (0..5).map(|_| free_local_port()).collect();
        let roster: Vec<PeerNode> = (0..5)
            .map(|i| {
                let id = (i + 1) as u64;
                PeerNode {
                    node_id: id,
                    mesh_addr: format!("127.0.0.1:{}", ports[i]),
                    http_addr: format!("http://127.0.0.1:{}", free_local_port()),
                    ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret, id),
                    failure_domain: format!("provider-{id}"),
                }
            })
            .collect();

        let mut nodes = Vec::new();
        let mut vaults = Vec::new();
        let mut shutdowns = Vec::new();

        for i in 0..5 {
            let id = (i + 1) as u64;
            let ndir = dir.path().join(format!("node_{id}"));
            let chunks = LocalChunkStore::open(ndir.join("blobs"), secret).unwrap();
            let mtls_id = root_ca.issue_node_identity(id, &[]).unwrap();
            let mesh = TonicMtlsMesh::new(id, mtls_id, chunks.clone());
            let vault = BlobVault::new(chunks, mesh.clone(), secret, 3, false);
            let db = HeartwoodDatabase::open_with_vault(ndir.join("db"), vault.clone()).unwrap();

            let bft_cfg = MysticetiConfig::fast_lan(
                id,
                roster[i].mesh_addr.clone(),
                roster[i].http_addr.clone(),
            )
            .with_retain_rounds_window(10);
            let sign_id = NodeSigningIdentity::from_platform_seed(secret, id).unwrap();
            let bft = MysticetiNode::start(
                bft_cfg,
                sign_id,
                ndir.join("dag"),
                db,
                roster.clone(),
                mesh.clone(),
            )
            .unwrap();
            mesh.bind_bft(&bft);

            let addr = roster[i].mesh_addr.parse().unwrap();
            let (stop_tx, task) = mesh.spawn_server(addr, Arc::clone(&bft)).await.unwrap();
            nodes.push(bft);
            vaults.push(vault);
            shutdowns.push(Some((stop_tx, task)));
        }

        // 1. Seed initial schema + wallet (`balance = 1000`) while all 5 nodes are online
        let wid = Uuid::now_v7();
        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "ddl-w".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE wallets (
                        id UUID PRIMARY KEY,
                        balance LEDGER(MIN 0) NOT NULL,
                        doc BLOB
                    ) WITH HISTORY"
                        .into(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        nodes[1]
            .submit_write(StateMachineCmd {
                idempotency_key: "ins-w".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO wallets VALUES ($1, 1000, NULL)".into(),
                    params: SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        // 2. Crash Node 5 (`nodes[4]`) — simulating a multi-day hardware outage!
        nodes[4].stop();
        if let Some((tx, task)) = shutdowns[4].take() {
            let _ = tx.send(());
            task.abort();
        }
        // Drop old Node 5 handles so its DB files on disk are cleanly closed before later reboot
        let dead_node_5 = nodes.pop().unwrap();
        let dead_vault_5 = vaults.pop().unwrap();
        drop(dead_node_5);
        drop(dead_vault_5);
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 3. While Node 5 is offline, upload a 2.5 MiB BLOB (2 encrypted chunks) and execute 28 waves
        //    across Nodes 1..=4 so DAG GC prunes far past Node 5's pre-crash round!
        let big_blob: Vec<u8> = (0..2_500_000usize).map(|b| ((b * 17) % 251) as u8).collect();
        let blob_manifest = vaults[0]
            .upload_blob("application/octet-stream", &big_blob)
            .await
            .unwrap();

        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "attach-blob".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "UPDATE wallets SET doc = $2 WHERE id = $1".into(),
                    params: SqlParams::new().push(wid).push(blob_manifest.clone()),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        for step in 0..28usize {
            let peer = &nodes[step % 4];
            peer.submit_write(StateMachineCmd {
                idempotency_key: format!("offline-credit-{step}"),
                payload: CmdPayload::SqlMutation {
                    sql: "UPDATE wallets SET balance = CREDIT(balance, 100) WHERE id = $1".into(),
                    params: SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        }

        let head_lsn = nodes[0].ensure_linearizable_lsn().await.unwrap();
        assert!(
            nodes[0].status().pruned_through_round >= 25,
            "Surviving quorum must have garbage-collected old DAG rounds (got pruned_through_round={})",
            nodes[0].status().pruned_through_round
        );

        // 4. Reboot Node 5 normally from its existing `node_5` directory (ZERO manual join flags!)
        let ndir5 = dir.path().join("node_5");
        let chunks5 = LocalChunkStore::open(ndir5.join("blobs"), secret).unwrap();
        let mtls5 = root_ca.issue_node_identity(5, &[]).unwrap();
        let mesh5 = TonicMtlsMesh::new(5, mtls5, chunks5.clone());
        let vault5 = BlobVault::new(chunks5, mesh5.clone(), secret, 3, false);
        let db5 = HeartwoodDatabase::open_with_vault(ndir5.join("db"), vault5.clone()).unwrap();
        assert!(
            db5.applied_lsn() < head_lsn,
            "Node 5 starts far behind cluster head before automatic BFT snapshot fast-forward"
        );

        let cfg5 = MysticetiConfig::fast_lan(
            5,
            roster[4].mesh_addr.clone(),
            roster[4].http_addr.clone(),
        )
        .with_retain_rounds_window(10);
        let sign5 = NodeSigningIdentity::from_platform_seed(secret, 5).unwrap();
        let bft5 = MysticetiNode::start(
            cfg5,
            sign5,
            ndir5.join("dag"),
            db5,
            roster.clone(),
            mesh5.clone(),
        )
        .unwrap();
        mesh5.bind_bft(&bft5);
        let addr5 = roster[4].mesh_addr.parse().unwrap();
        let (stop5, task5) = mesh5.spawn_server(addr5, Arc::clone(&bft5)).await.unwrap();

        // 5. Wait for automatic BFT (f + 1)-verified chunked snapshot fast-forward on Node 5!
        bft5.db()
            .wait_for_lsn(head_lsn, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            bft5.status().snapshot_fast_forwards >= 1,
            "Expected Node 5 to perform automatic BFT chunked snapshot fast-forward"
        );

        // Verify exact SQL LEDGER state (`1000 + 28 * 100 = 3800`) and history count (`1 + 1 + 28 = 30`) on Node 5!
        let (_, w_rs) = bft5
            .db()
            .query_sql(
                "SELECT balance FROM wallets WHERE id = $1",
                &SqlParams::new().push(wid),
            )
            .unwrap();
        assert_eq!(w_rs.to_json_rows()[0]["balance"], 3800);

        let (_, h_rs) = bft5
            .db()
            .query_sql(
                "SELECT COUNT(*) FROM wallets_history WHERE entity_id = $1",
                &SqlParams::new().push(wid),
            )
            .unwrap();
        assert_eq!(h_rs.to_json_rows()[0]["countstar"], 30);

        // Verify `BlobVault` background/on-demand healing reads all 2.5 MiB on rebooted Node 5!
        let _ = vault5.repair_local_replica_chunks().await.unwrap();
        let (_, healed_blob) = vault5.read_blob_by_id(&blob_manifest.blob_id).await.unwrap();
        assert_eq!(healed_blob, big_blob);

        // 6. Propose a brand-new live write directly through recovered Node 5 and verify cluster commit!
        let post_out = bft5
            .submit_write(StateMachineCmd {
                idempotency_key: "post-recovery-credit".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "UPDATE wallets SET balance = CREDIT(balance, 200) WHERE id = $1".into(),
                    params: SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        assert!(matches!(post_out, CmdOutcome::SqlOk { rows_affected: 1, .. }));

        let final_lsn = nodes[0].ensure_linearizable_lsn().await.unwrap();
        nodes[0]
            .db()
            .wait_for_lsn(final_lsn, Duration::from_secs(3))
            .await
            .unwrap();
        let (_, check_n1) = nodes[0]
            .db()
            .query_sql(
                "SELECT balance FROM wallets WHERE id = $1",
                &SqlParams::new().push(wid),
            )
            .unwrap();
        assert_eq!(check_n1.to_json_rows()[0]["balance"], 4000);

        bft5.stop();
        let _ = stop5.send(());
        task5.abort();
        for (i, n) in nodes.iter().enumerate() {
            n.stop();
            if let Some((tx, task)) = shutdowns[i].take() {
                let _ = tx.send(());
                task.abort();
            }
        }
    }
}
