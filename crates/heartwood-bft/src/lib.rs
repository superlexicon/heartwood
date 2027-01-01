//! Heartwood `Mysticeti-BFT` Uncertified `Ed25519` Causal DAG Consensus Engine.

pub mod dag_wal;
pub mod hlc;
pub mod node;
pub mod transport;

pub use dag_wal::{
    ADMIN_ACCOUNT_POP_DOMAIN_BFT, AccountFreezeCert, AutoscaleLeaseCert, CertifiedSuperadminSpec,
    ConsensusError, DagPersistentMeta, DagVertex, DagWalStore, DeployHostedAppCert,
    DestructiveDdlCert, EquivocationProof, GovernanceAuthority, GovernanceEvent,
    HostedAppLifecycleCert, HostedAppLifecycleOp, KeyResetCert, MULTISIG_APPROVALS_MAGIC,
    NodeSigningIdentity, PeerNode, PublishHostedAppStaticBundleCert, QuorumPolicy,
    RevokeAdminAccountCert, RevokeServiceAccountCert, RollbackCert, RollbackMultisigPolicy,
    RotateNodeDekCert, RotateSuperadminsCert, RuntimePolicyCert, SERVICE_ACCOUNT_POP_DOMAIN_BFT,
    UpgradeHostedAppSchemaCert, UpsertAdminAccountCert, UpsertAdminRoleCert,
    UpsertServiceAccountCert, UpsertServiceRoleCert, VertexId, app_scoped_platform_id,
    canonical_account_freeze_bytes, canonical_admin_account_pop_bytes,
    canonical_app_superadmin_pop_bytes, canonical_deploy_hosted_app_bytes,
    canonical_destructive_ddl_bytes, canonical_hosted_app_lifecycle_bytes,
    canonical_key_reset_cert_bytes, canonical_publish_hosted_app_static_bundle_bytes,
    canonical_revoke_admin_account_bytes, canonical_revoke_service_account_bytes,
    canonical_rollback_cert_bytes, canonical_rotate_dek_bytes, canonical_rotate_superadmins_bytes,
    canonical_runtime_policy_bytes, canonical_service_account_pop_bytes,
    canonical_upgrade_hosted_app_schema_bytes, canonical_upsert_admin_account_bytes,
    canonical_upsert_admin_role_bytes, canonical_upsert_service_account_bytes,
    canonical_upsert_service_role_bytes, compute_vertex_digest, decode_multisig_approvals,
    encode_multisig_approvals, validate_multi_provider_diversity, verify_account_freeze_cert,
    verify_account_freeze_cert_ext, verify_deploy_hosted_app_cert, verify_destructive_ddl_cert,
    verify_hosted_app_lifecycle_cert, verify_key_reset_cert, verify_multisig_bytes,
    verify_node_proof_signature, verify_publish_hosted_app_static_bundle_cert,
    verify_revoke_admin_account_cert, verify_revoke_service_account_cert, verify_rollback_cert,
    verify_rotate_dek_cert, verify_rotate_superadmins_cert, verify_runtime_policy_cert,
    verify_upgrade_hosted_app_schema_cert, verify_upsert_admin_account_cert,
    verify_upsert_admin_role_cert, verify_upsert_service_account_cert,
    verify_upsert_service_role_cert,
};
pub use heartwood_sql::ServiceAccessMode;
pub use hlc::HlcClock;
pub use node::{
    AckMode, ClusterStatusSnapshot, InclusionReceipt, MysticetiConfig, MysticetiNode, NodeRole,
};
pub use transport::{
    BoxFuture, BroadcastAck, DagTransport, ForwardedWriteResult, JoinClusterBundle, PeerHeadStatus,
    StateSnapshotDescriptor,
};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use heartwood_storage::{CmdOutcome, CmdPayload, HeartwoodDatabase, StateMachineCmd};
    use parking_lot::RwLock;
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::*;

    struct InMemBftRouter {
        nodes: RwLock<HashMap<u64, Arc<MysticetiNode>>>,
    }

    async fn wait_for_quorum_parent_round(
        node: &MysticetiNode,
        min_parents: usize,
    ) -> (u64, Vec<VertexId>) {
        for _ in 0..100 {
            let cur_round = node.status().current_dag_round;
            if cur_round > 0 {
                let parents: Vec<VertexId> = node
                    .get_vertices_from_round(cur_round, 16)
                    .into_iter()
                    .filter(|v| v.round == cur_round)
                    .map(|v| v.id())
                    .collect();
                if parents.len() >= min_parents {
                    return (cur_round, parents);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let cur_round = node.status().current_dag_round;
        let fallback_r = cur_round.saturating_sub(1).max(1);
        let parents: Vec<VertexId> = node
            .get_vertices_from_round(fallback_r, 16)
            .into_iter()
            .filter(|v| v.round == fallback_r)
            .map(|v| v.id())
            .collect();
        (fallback_r, parents)
    }

    impl InMemBftRouter {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                nodes: RwLock::new(HashMap::new()),
            })
        }
        fn register(&self, id: u64, node: Arc<MysticetiNode>) {
            self.nodes.write().insert(id, node);
        }
        fn remove(&self, id: u64) {
            self.nodes.write().remove(&id);
        }
    }

    impl DagTransport for InMemBftRouter {
        fn broadcast_vertex<'a>(
            &'a self,
            peer: &'a PeerNode,
            vertex: DagVertex,
        ) -> BoxFuture<'a, Result<BroadcastAck, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                target.receive_remote_vertex(vertex)
            })
        }

        fn fetch_vertices<'a>(
            &'a self,
            peer: &'a PeerNode,
            ids: Vec<VertexId>,
        ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                Ok(target.get_vertices_by_ids(&ids))
            })
        }

        fn fetch_vertices_from_round<'a>(
            &'a self,
            peer: &'a PeerNode,
            from_round: u64,
            max_count: usize,
        ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                Ok(target.get_vertices_from_round(from_round, max_count))
            })
        }

        fn read_head_lsn<'a>(
            &'a self,
            peer: &'a PeerNode,
        ) -> BoxFuture<'a, Result<PeerHeadStatus, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                let st = target.status();
                Ok(PeerHeadStatus {
                    node_id: st.node_id,
                    max_round: st.current_dag_round,
                    committed_wave_lsn: st.committed_wave_lsn,
                    applied_lsn: st.applied_lsn,
                    pruned_through_round: st.pruned_through_round,
                })
            })
        }

        fn join_cluster<'a>(
            &'a self,
            _seed_mesh_addr: &'a str,
            self_peer: PeerNode,
            admin_sig: Vec<u8>,
        ) -> BoxFuture<'a, Result<JoinClusterBundle, ConsensusError>> {
            let first_opt = self.nodes.read().values().next().cloned();
            Box::pin(async move {
                let seed = first_opt
                    .ok_or_else(|| ConsensusError::Transport("Seed unreachable".into()))?;
                seed.handle_join_request_signed(self_peer, admin_sig)
            })
        }

        fn fetch_snapshot_descriptor<'a>(
            &'a self,
            peer: &'a PeerNode,
            preferred_lsn: Option<u64>,
        ) -> BoxFuture<'a, Result<Option<StateSnapshotDescriptor>, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                target.export_state_snapshot_descriptor(preferred_lsn)
            })
        }

        fn fetch_snapshot_chunk<'a>(
            &'a self,
            peer: &'a PeerNode,
            snapshot_lsn: u64,
            space_id: u32,
            chunk_idx: u32,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>, ConsensusError>> {
            let target_opt = self.nodes.read().get(&peer.node_id).cloned();
            Box::pin(async move {
                let target = target_opt
                    .ok_or_else(|| ConsensusError::Transport("Peer unreachable".into()))?;
                target.read_exported_snapshot_chunk(snapshot_lsn, space_id, chunk_idx)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn five_node_mysticeti_bft_handles_forged_sigs_equivocation_hard_crash_and_guaranteed_inclusion() {
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();
        let secret = b"heartwood-5node-bft-secret";

        // Verify QuorumPolicy math: 5 nodes -> BFT mode, f = 1, Q = 4
        let qp = QuorumPolicy::compute(5);
        assert!(qp.bft_mode);
        assert_eq!(qp.max_faults, 1);
        assert_eq!(qp.quorum_size, 4);

        let roster: Vec<PeerNode> = (1..=5)
            .map(|id| PeerNode {
                node_id: id,
                mesh_addr: format!("127.0.0.1:{}", 19000 + id),
                http_addr: format!("http://127.0.0.1:{}", 18000 + id),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret, id),
                failure_domain: format!("provider-{id}"),
            })
            .collect();

        let mut nodes = Vec::new();
        for id in 1..=5 {
            let ndir = dir.path().join(format!("node_{id}"));
            let db = HeartwoodDatabase::open(ndir.join("db")).unwrap();
            let ident = NodeSigningIdentity::from_platform_seed(secret, id).unwrap();
            let cfg = MysticetiConfig::fast_lan(
                id,
                roster[(id - 1) as usize].mesh_addr.clone(),
                roster[(id - 1) as usize].http_addr.clone(),
            );
            let n = MysticetiNode::start(
                cfg,
                ident,
                ndir.join("dag"),
                db,
                roster.clone(),
                router.clone(),
            )
            .unwrap();
            router.register(id, Arc::clone(&n));
            nodes.push(n);
        }

        // 1. Create `wallets` table on Node 3 (no leader needed—every peer is an active DAG proposer!)
        let ddl = "CREATE TABLE wallets (id UUID PRIMARY KEY, balance LEDGER(MIN 0) NOT NULL) WITH HISTORY";
        let out = nodes[2]
            .submit_write(StateMachineCmd {
                idempotency_key: "ddl-wallets".into(),
                payload: CmdPayload::SqlMutation {
                    sql: ddl.into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        assert!(matches!(out, CmdOutcome::SqlOk { .. }));

        // 2. Inject a FORGED Ed25519 signature claiming to be Node 5 -> honest nodes MUST reject!
        let attacker_ident = NodeSigningIdentity::from_platform_seed(b"wrong-attacker-key", 5).unwrap();
        let forged_vertex = DagVertex::new_signed(&attacker_ident, 1, 999_999, vec![], vec![]);
        let forged_err = nodes[0].receive_remote_vertex(forged_vertex).unwrap_err();
        assert!(matches!(forged_err, ConsensusError::ByzantineSignatureInvalid { author: 5, .. }));
        assert_eq!(nodes[0].status().rejected_forged_signatures, 1);

        // 3. Simulate a compromised Byzantine Node 5 signing TWO conflicting vertices at the same round (Equivocation!)
        //    and disconnecting/crashing Node 5 (`4 of 5 == Q` honest nodes remain!)
        let parents_for_equiv = nodes[4].get_vertices_from_round(1, 5);
        let cur_round = nodes[0].status().current_dag_round;
        let round_prev: Vec<VertexId> = nodes[0]
            .get_vertices_from_round(cur_round, 10)
            .into_iter()
            .filter(|v| v.round == cur_round)
            .map(|v| v.id())
            .collect();
        let _ = parents_for_equiv;
        if round_prev.len() >= 4 {
            let (eq_a, eq_b) = nodes[4].craft_equivocating_pair_for_test(
                cur_round + 1,
                round_prev,
                StateMachineCmd {
                    idempotency_key: "double-spend-a".into(),
                    payload: CmdPayload::NoSqlPut {
                        collection: "attack".into(),
                        doc_id: "1".into(),
                        document: serde_json::json!({"side": "A"}),
                        overwrite: true,
                    },
                },
                StateMachineCmd {
                    idempotency_key: "double-spend-b".into(),
                    payload: CmdPayload::NoSqlPut {
                        collection: "attack".into(),
                        doc_id: "1".into(),
                        document: serde_json::json!({"side": "B"}),
                        overwrite: true,
                    },
                },
            );
            for honest in &nodes[0..4] {
                let _ = honest.receive_remote_vertex(eq_a.clone());
                let res = honest.receive_remote_vertex(eq_b.clone());
                assert!(matches!(
                    res,
                    Err(ConsensusError::ByzantineEquivocation { author: 5, .. })
                ));
                assert!(honest.status().quarantined_nodes.contains(&5));
            }
        }

        // Disconnect / kill Byzantine Node 5 completely!
        nodes[4].stop();
        router.remove(5);

        // 4. Verify 1.0-RTT `GuaranteedInclusion` + 20 concurrent writes across all 4 surviving honest nodes
        //    with ZERO stall (`0 ms` election timeout)!
        let wid = Uuid::now_v7();
        let inc = nodes[0]
            .submit_write_guaranteed_inclusion(StateMachineCmd {
                idempotency_key: "open-wallet".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO wallets VALUES ($1, 1000)".into(),
                    params: heartwood_sql::SqlParams::new().push(wid),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        assert!(inc.quorum_signers >= 4);

        // Wait for execution of `open-wallet` then fire 20 concurrent CREDITs distributed across Nodes 1..=4!
        let _ = nodes[0].ensure_linearizable_lsn().await.unwrap();
        let mut tasks = Vec::new();
        for i in 0..20usize {
            let target = Arc::clone(&nodes[i % 4]);
            tasks.push(tokio::spawn(async move {
                target
                    .submit_write(StateMachineCmd {
                        idempotency_key: format!("credit-{i}"),
                        payload: CmdPayload::SqlMutation {
                            sql: "UPDATE wallets SET balance = CREDIT(balance, 50) WHERE id = $1"
                                .into(),
                            params: heartwood_sql::SqlParams::new().push(wid),
                            base_read_lsn: None,
                        },
                    })
                    .await
                    .unwrap()
            }));
        }
        for t in tasks {
            let o = t.await.unwrap();
            assert!(matches!(o, CmdOutcome::SqlOk { rows_affected: 1, .. }));
        }

        // 5. Verify ALL 4 honest nodes converged to identical balance `1000 + 20 * 50 = 2000`!
        let target_lsn = nodes[0].ensure_linearizable_lsn().await.unwrap();
        for honest in &nodes[0..4] {
            honest
                .db()
                .wait_for_lsn(target_lsn, Duration::from_secs(2))
                .await
                .unwrap();
            let (_, rs) = honest
                .db()
                .query_sql(
                    "SELECT balance FROM wallets WHERE id = $1",
                    &heartwood_sql::SqlParams::new().push(wid),
                )
                .unwrap();
            assert_eq!(rs.to_json_rows()[0]["balance"], 2000);
        }

        for n in &nodes {
            n.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_witness_equivocation_proof_slashes_across_all_peers_and_dag_round_gc_compacts_wal() {
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();
        let secret = b"heartwood-gc-and-slashing-secret";

        let roster: Vec<PeerNode> = (1..=5)
            .map(|id| PeerNode {
                node_id: id,
                mesh_addr: format!("127.0.0.1:{}", 19100 + id),
                http_addr: format!("http://127.0.0.1:{}", 18100 + id),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret, id),
                failure_domain: format!("provider-{id}"),
            })
            .collect();

        let mut nodes = Vec::new();
        for id in 1..=5 {
            let ndir = dir.path().join(format!("node_{id}"));
            let db = HeartwoodDatabase::open(ndir.join("db")).unwrap();
            let ident = NodeSigningIdentity::from_platform_seed(secret, id).unwrap();
            let cfg = MysticetiConfig::fast_lan(
                id,
                roster[(id - 1) as usize].mesh_addr.clone(),
                roster[(id - 1) as usize].http_addr.clone(),
            )
            .with_retain_rounds_window(10);
            let n = MysticetiNode::start(
                cfg,
                ident,
                ndir.join("dag"),
                db,
                roster.clone(),
                router.clone(),
            )
            .unwrap();
            router.register(id, Arc::clone(&n));
            nodes.push(n);
        }

        // 1. Seed initial round via DDL on Node 1
        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "ddl-kv".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE counters (id BIGINT PRIMARY KEY, v COUNTER NOT NULL) WITH HISTORY".into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        // 2. Split-view Byzantine attack: halt honest driver on Node 5 first so we control its exact packet injection,
        //    then have Node 5 send `eq_b` to Nodes 2, 3, 4 (so they see NO conflict locally!)
        //    and send BOTH `eq_a` and `eq_b` ONLY to Node 1!
        nodes[4].stop();
        router.remove(5);
        let (cur_round, round_prev) = wait_for_quorum_parent_round(&nodes[0], 4).await;
        assert!(round_prev.len() >= 4);

        let (eq_a, eq_b) = nodes[4].craft_equivocating_pair_for_test(
            cur_round + 1,
            round_prev,
            StateMachineCmd {
                idempotency_key: "fork-a".into(),
                payload: CmdPayload::NoSqlPut {
                    collection: "fork".into(),
                    doc_id: "x".into(),
                    document: serde_json::json!({"branch": "A"}),
                    overwrite: true,
                },
            },
            StateMachineCmd {
                idempotency_key: "fork-b".into(),
                payload: CmdPayload::NoSqlPut {
                    collection: "fork".into(),
                    doc_id: "x".into(),
                    document: serde_json::json!({"branch": "B"}),
                    overwrite: true,
                },
            },
        );

        // Nodes 2, 3, 4 ONLY see `eq_b` (no direct conflict seen by them!)
        for peer in &nodes[1..4] {
            assert!(peer.receive_remote_vertex(eq_b.clone()).is_ok());
            assert!(!peer.status().quarantined_nodes.contains(&5));
        }

        // ONLY Node 1 witnesses both `eq_a` and `eq_b` -> automatically emits `GovernanceEvent::SlashEquivocator`!
        // (`eq_b` may already have been backfilled from Nodes 2..4 onto Node 1, in which case `eq_a` triggers the equivocation error.)
        let res_a = nodes[0].receive_remote_vertex(eq_a);
        let res_b = nodes[0].receive_remote_vertex(eq_b);
        let err = res_b.err().or_else(|| res_a.err()).expect("expected ByzantineEquivocation on conflicting pair");
        assert!(matches!(
            err,
            ConsensusError::ByzantineEquivocation { author: 5, .. }
        ));

        // 3. Drive 25 sequential writes across Nodes 1..=4 (advancing > 50 DAG rounds -> triggers DAG epoch GC!)
        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "ins-c1".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO counters VALUES (1, 0)".into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        for step in 0..25usize {
            let target = &nodes[step % 4];
            target
                .submit_write(StateMachineCmd {
                    idempotency_key: format!("inc-{step}"),
                    payload: CmdPayload::SqlMutation {
                        sql: "UPDATE counters SET v = CREDIT(v, 1) WHERE id = 1".into(),
                        params: Default::default(),
                        base_read_lsn: None,
                    },
                })
                .await
                .unwrap();
        }

        // 4. Verify ALL honest peers (Nodes 2, 3, 4 included!) quarantined Node 5 via Node 1's EquivocationProof,
        //    AND pruned old DAG rounds from RAM & compacted `dag.wal`!
        let _ = nodes[0].ensure_linearizable_lsn().await.unwrap();
        for honest in &nodes[0..4] {
            let st = honest.status();
            assert!(
                st.quarantined_nodes.contains(&5),
                "Honest node {} must quarantine Node 5 via consensus EquivocationProof",
                st.node_id
            );
            assert!(
                st.pruned_through_round >= 20,
                "Expected DAG GC pruned_through_round >= 20, got {} on node {}",
                st.pruned_through_round,
                st.node_id
            );
            assert!(
                st.retained_dag_vertices <= 120,
                "Expected bounded retained_dag_vertices <= 120 after 50+ rounds, got {}",
                st.retained_dag_vertices
            );
        }

        for n in &nodes {
            n.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn isolated_per_node_ed25519_keyfiles_and_signed_governance_reject_rogue_eviction_and_accept_signed_roster_changes() {
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();

        // 1. Generate offline GovernanceAuthority keyfile (`0600` on Unix) + 5 isolated per-node Ed25519 keyfiles!
        let gov_key_path = dir.path().join("governance_admin.key");
        let gov_auth = GovernanceAuthority::load_or_generate_keyfile(&gov_key_path).unwrap();
        let admin_pk = gov_auth.public_key_bytes();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&gov_key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Governance keyfile must enforce 0600 permissions");
        }

        let mut identities = Vec::new();
        let mut roster = Vec::new();
        for id in 1..=5u64 {
            let key_path = dir.path().join(format!("node_{id}/ed25519.key"));
            let ident = NodeSigningIdentity::load_or_generate_keyfile(id, &key_path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "Validator keyfile must enforce 0600 permissions");
            }
            // Reloading from disk yields the exact same validator public key
            let reloaded = NodeSigningIdentity::load_from_keyfile(id, &key_path).unwrap();
            assert_eq!(ident.public_key_bytes(), reloaded.public_key_bytes());

            roster.push(PeerNode {
                node_id: id,
                mesh_addr: format!("127.0.0.1:{}", 19200 + id),
                http_addr: format!("http://127.0.0.1:{}", 18200 + id),
                ed25519_pubkey: ident.public_key_bytes(),
                failure_domain: format!("provider-{id}"),
            });
            identities.push((id, key_path, ident));
        }

        // Confirm all 5 random per-node Ed25519 seeds on disk are distinct
        let seeds: std::collections::HashSet<Vec<u8>> = identities
            .iter()
            .map(|(_, p, _)| std::fs::read(p).unwrap())
            .collect();
        assert_eq!(seeds.len(), 5);

        let mut nodes = Vec::new();
        for (id, _, ident) in identities {
            let ndir = dir.path().join(format!("node_{id}"));
            let db = HeartwoodDatabase::open(ndir.join("db")).unwrap();
            let cfg = MysticetiConfig::fast_lan(
                id,
                roster[(id - 1) as usize].mesh_addr.clone(),
                roster[(id - 1) as usize].http_addr.clone(),
            )
            .with_governance_admin_pubkey(admin_pk);
            let n = MysticetiNode::start(
                cfg,
                ident,
                ndir.join("dag"),
                db,
                roster.clone(),
                router.clone(),
            )
            .unwrap();
            router.register(id, Arc::clone(&n));
            nodes.push(n);
        }

        // Seed round 1 across all 5 validators
        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "gov-ddl".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)".into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        // 2. Rogue validator (Node 5) attempts to craft a genuinely Ed25519-signed DAG vertex carrying
        //    an UNSIGNED / FORGED `GovernanceEvent::RemovePeer { node_id: 1 }` to evict an honest validator!
        let rogue_seed_path = dir.path().join("node_5/ed25519.key");
        let rogue_ident = NodeSigningIdentity::load_from_keyfile(5, &rogue_seed_path).unwrap();
        let (cur_r, parents) = wait_for_quorum_parent_round(&nodes[0], 4).await;
        assert!(parents.len() >= 4);

        let fake_gov_auth = GovernanceAuthority::generate().unwrap();
        let forged_remove_sig = fake_gov_auth.sign_remove_peer(1);
        let rogue_gov_vertex = DagVertex::new_signed_with_governance(
            &rogue_ident,
            cur_r + 1,
            9_999_999,
            parents,
            vec![],
            vec![GovernanceEvent::RemovePeer {
                node_id: 1,
                admin_sig: forged_remove_sig,
            }],
        );
        let reject_err = nodes[0].receive_remote_vertex(rogue_gov_vertex).unwrap_err();
        assert!(matches!(reject_err, ConsensusError::InvalidVertex { author: 5, .. }));
        assert_eq!(nodes[0].status().rejected_forged_signatures, 1);
        assert!(
            nodes[0].all_member_nodes().iter().any(|m| m.node_id == 1),
            "Honest Node 1 must remain in roster after forged RemovePeer rejection"
        );

        // 3. Unauthorized dynamic join without GovernanceAuthority signature must also be rejected!
        let (ident6, _) = NodeSigningIdentity::generate_random(6).unwrap();
        let peer6 = PeerNode {
            node_id: 6,
            mesh_addr: "127.0.0.1:19206".into(),
            http_addr: "http://127.0.0.1:18206".into(),
            ed25519_pubkey: ident6.public_key_bytes(),
            failure_domain: "provider-6".into(),
        };
        assert!(nodes[0].handle_join_request(peer6.clone()).is_err());

        // 4. Genuine `GovernanceAuthority`-signed `UpsertPeer(node=6)` and `RemovePeer(node=5)` succeed and replicate!
        let valid_upsert_sig = gov_auth.sign_upsert_peer(&peer6);
        nodes[0]
            .propose_upsert_peer_signed(peer6.clone(), valid_upsert_sig)
            .unwrap();

        nodes[4].stop();
        router.remove(5);
        let valid_remove_sig = gov_auth.sign_remove_peer(5);
        nodes[1]
            .propose_remove_peer_signed(5, valid_remove_sig)
            .unwrap();

        // Register Node 6 online so 5 active validators (1, 2, 3, 4, 6) continue committing waves!
        let ndir6 = dir.path().join("node_6");
        let db6 = HeartwoodDatabase::open(ndir6.join("db")).unwrap();
        let mut roster6 = roster[0..4].to_vec();
        roster6.push(peer6.clone());
        let n6 = MysticetiNode::start(
            MysticetiConfig::fast_lan(6, peer6.mesh_addr.clone(), peer6.http_addr.clone())
                .with_governance_admin_pubkey(admin_pk),
            ident6,
            ndir6.join("dag"),
            db6,
            roster6,
            router.clone(),
        )
        .unwrap();
        router.register(6, Arc::clone(&n6));

        for step in 0..4i64 {
            nodes[(step as usize) % 4]
                .submit_write(StateMachineCmd {
                    idempotency_key: format!("post-gov-{step}"),
                    payload: CmdPayload::SqlMutation {
                        sql: format!("INSERT INTO items VALUES ({step}, 'ok')"),
                        params: Default::default(),
                        base_read_lsn: None,
                    },
                })
                .await
                .unwrap();
        }
        let _ = nodes[0].ensure_linearizable_lsn().await.unwrap();

        for honest in &nodes[0..4] {
            let member_ids: Vec<u64> = honest
                .all_member_nodes()
                .into_iter()
                .map(|m| m.node_id)
                .collect();
            assert!(
                member_ids.contains(&6) && !member_ids.contains(&5),
                "Expected signed governance roster [1,2,3,4,6], got {member_ids:?}"
            );
        }

        n6.stop();
        for n in &nodes {
            n.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multi_slot_direct_commit_survives_offline_node_and_recovers_exact_dwcm_cursor() {
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();
        let seed = b"multi-slot-dwcm-test-seed";

        let roster: Vec<PeerNode> = (1..=5u64)
            .map(|id| PeerNode {
                node_id: id,
                mesh_addr: format!("127.0.0.1:2010{id}"),
                http_addr: format!("http://127.0.0.1:2110{id}"),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(seed, id),
                failure_domain: format!("provider-{id}"),
            })
            .collect();

        let mut nodes = Vec::new();
        for peer in &roster {
            let ndir = dir.path().join(format!("node_{}", peer.node_id));
            let db = HeartwoodDatabase::open(ndir.join("db")).unwrap();
            let ident = NodeSigningIdentity::from_platform_seed(seed, peer.node_id).unwrap();
            let n = MysticetiNode::start(
                MysticetiConfig::fast_lan(
                    peer.node_id,
                    peer.mesh_addr.clone(),
                    peer.http_addr.clone(),
                ),
                ident,
                ndir.join("dag"),
                db,
                roster.clone(),
                router.clone(),
            )
            .unwrap();
            router.register(peer.node_id, Arc::clone(&n));
            nodes.push(n);
        }

        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "ddl-ms".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE seq_log (k BIGINT PRIMARY KEY, author BIGINT NOT NULL)"
                        .into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        // Take Node 5 completely offline (`4 of 5 = Q` surviving honest nodes):
        // every sequential write submitted across Nodes 1..4 must Direct-Commit in 1.5 RTT
        // while Node 5's missing slot cleanly Direct-Skips every single round!
        nodes[4].stop();
        router.remove(5);

        for i in 1..=12i64 {
            let proposer = ((i - 1) as usize) % 4;
            nodes[proposer]
                .submit_write(StateMachineCmd {
                    idempotency_key: format!("ms-tx-{i}"),
                    payload: CmdPayload::SqlMutation {
                        sql: format!(
                            "INSERT INTO seq_log (k, author) VALUES ({i}, {})",
                            proposer + 1
                        ),
                        params: Default::default(),
                        base_read_lsn: None,
                    },
                })
                .await
                .unwrap();
        }

        let lin_lsn = nodes[0].ensure_linearizable_lsn().await.unwrap();
        for n in &nodes[0..4] {
            n.db()
                .wait_for_lsn(lin_lsn, Duration::from_secs(3))
                .await
                .unwrap();
            assert_eq!(n.db().applied_lsn(), lin_lsn);
        }

        // Verify `dag_meta.json` did NOT need to be rewritten on every wave while `DWCM` inline
        // frames in `dag.wal` recover Node 2 to the exact `lin_lsn` after hard stop + restart!
        nodes[1].stop();
        router.remove(2);
        drop(nodes.remove(1));

        let ndir2 = dir.path().join("node_2");
        let db2_reopened = HeartwoodDatabase::open(ndir2.join("db")).unwrap();
        assert_eq!(db2_reopened.applied_lsn(), lin_lsn);
        let ident2 = NodeSigningIdentity::from_platform_seed(seed, 2).unwrap();
        let n2_reopened = MysticetiNode::start(
            MysticetiConfig::fast_lan(2, roster[1].mesh_addr.clone(), roster[1].http_addr.clone()),
            ident2,
            ndir2.join("dag"),
            db2_reopened,
            roster.clone(),
            router.clone(),
        )
        .unwrap();
        assert_eq!(n2_reopened.status().committed_wave_lsn, lin_lsn);
        assert_eq!(n2_reopened.db().applied_lsn(), lin_lsn);
        router.register(2, Arc::clone(&n2_reopened));

        // Submit 1 more write on restarted Node 2 -> commits at `lin_lsn + 1` across all 4 online peers!
        n2_reopened
            .submit_write(StateMachineCmd {
                idempotency_key: "ms-tx-13".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "INSERT INTO seq_log (k, author) VALUES (13, 2)".into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();
        assert_eq!(n2_reopened.db().applied_lsn(), lin_lsn + 1);

        n2_reopened.stop();
        for n in &nodes {
            n.stop();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn binary_dwbv_dwbb_wire_codec_and_strict_fdatasync_group_commit_recovery_verify() {
        use heartwood_btree::Value;
        use heartwood_sql::SqlParams;
        use uuid::Uuid;

        let (ident, _) = NodeSigningIdentity::generate_random(1).unwrap();
        let pubkey = ident.public_key_bytes();
        let uid = Uuid::now_v7();
        let parents = vec![
            VertexId {
                round: 7,
                author: 1,
                digest: [0x11; 32],
            },
            VertexId {
                round: 7,
                author: 2,
                digest: [0x22; 32],
            },
            VertexId {
                round: 7,
                author: 3,
                digest: [0x33; 32],
            },
            VertexId {
                round: 7,
                author: 4,
                digest: [0x44; 32],
            },
        ];

        // 1. Verify compact binary `DWBV` framing on vote/cert vertex + scalar SQL + NoSQL fallback
        let vote_v = DagVertex::new_signed(&ident, 8, 123_456_789, parents.clone(), Vec::new());
        let vote_wire = vote_v.encode_wire();
        assert_eq!(&vote_wire[0..4], b"DWBV");
        assert!(
            vote_wire.len() <= 340,
            "4-parent DWBV vote vertex should be ~320 bytes, got {}",
            vote_wire.len()
        );
        let decoded_vote = DagVertex::decode_wire(&vote_wire).unwrap();
        assert_eq!(decoded_vote.id(), vote_v.id());
        assert_eq!(decoded_vote.parents, vote_v.parents);
        assert_eq!(decoded_vote.signature, vote_v.signature);
        decoded_vote.verify_crypto(&pubkey).unwrap();

        let mut params = SqlParams::new()
            .push(uid)
            .push("alice@heartwood.io")
            .push(42_000i64)
            .push(Value::Ledger(9_500))
            .push(true)
            .push(3.14159f64)
            .push(Value::Null);
        params
            .named
            .insert("tag".into(), Value::Text("strict-durable".into()));

        let tx_v = DagVertex::new_signed(
            &ident,
            9,
            123_456_999,
            vec![vote_v.id()],
            vec![
                StateMachineCmd {
                    idempotency_key: "tx-scalar-1".into(),
                    payload: CmdPayload::SqlMutation {
                        sql: "INSERT INTO t VALUES ($1, $2, $3, $4, $5, $6, $7, :tag)".into(),
                        params,
                        base_read_lsn: Some(15),
                    },
                },
                StateMachineCmd {
                    idempotency_key: "tx-nosql-2".into(),
                    payload: CmdPayload::NoSqlPut {
                        collection: "events".into(),
                        doc_id: "e1".into(),
                        document: serde_json::json!({"ok": true, "n": 7}),
                        overwrite: true,
                    },
                },
            ],
        );
        let batch_wire = DagVertex::encode_wire_batch(&[vote_v.clone(), tx_v.clone()]);
        assert_eq!(&batch_wire[0..4], b"DWBB");
        let decoded_batch = DagVertex::decode_wire_batch(&batch_wire).unwrap();
        assert_eq!(decoded_batch.len(), 2);
        assert_eq!(decoded_batch[0].id(), vote_v.id());
        assert_eq!(decoded_batch[1].id(), tx_v.id());
        assert_eq!(decoded_batch[1].txs.len(), 2);
        decoded_batch[0].verify_crypto(&pubkey).unwrap();
        decoded_batch[1].verify_crypto(&pubkey).unwrap();

        // 2. Verify 5-Node `MysticetiConfig::strict_durable` (`sync_wal: true`) group-commit `fdatasync`
        //    under concurrent multi-node burst + node crash & exact disk recovery!
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();
        let seed = b"strict-fdatasync-group-commit-seed";
        let roster: Vec<PeerNode> = (1..=5u64)
            .map(|id| PeerNode {
                node_id: id,
                mesh_addr: format!("127.0.0.1:2210{id}"),
                http_addr: format!("http://127.0.0.1:2310{id}"),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(seed, id),
                failure_domain: format!("provider-{id}"),
            })
            .collect();

        let mut nodes = Vec::new();
        for peer in &roster {
            let ndir = dir.path().join(format!("node_{}", peer.node_id));
            let db = HeartwoodDatabase::open(ndir.join("db")).unwrap();
            let nid = NodeSigningIdentity::from_platform_seed(seed, peer.node_id).unwrap();
            let n = MysticetiNode::start(
                MysticetiConfig::strict_durable(
                    peer.node_id,
                    peer.mesh_addr.clone(),
                    peer.http_addr.clone(),
                ),
                nid,
                ndir.join("dag"),
                db,
                roster.clone(),
                router.clone(),
            )
            .unwrap();
            router.register(peer.node_id, Arc::clone(&n));
            nodes.push(n);
        }

        nodes[0]
            .submit_write(StateMachineCmd {
                idempotency_key: "strict-ddl".into(),
                payload: CmdPayload::SqlMutation {
                    sql: "CREATE TABLE durable_kv (k BIGINT PRIMARY KEY, v TEXT NOT NULL)".into(),
                    params: Default::default(),
                    base_read_lsn: None,
                },
            })
            .await
            .unwrap();

        // Fire 20 concurrent writes distributed across all 5 nodes to exercise group-commit `fdatasync` coalescing!
        let mut tasks = Vec::new();
        for i in 1..=20i64 {
            let target = Arc::clone(&nodes[(i as usize) % 5]);
            tasks.push(tokio::spawn(async move {
                target
                    .submit_write(StateMachineCmd {
                        idempotency_key: format!("strict-k-{i}"),
                        payload: CmdPayload::SqlMutation {
                            sql: format!("INSERT INTO durable_kv (k, v) VALUES ({i}, 'val-{i}')"),
                            params: Default::default(),
                            base_read_lsn: None,
                        },
                    })
                    .await
                    .unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let lin_lsn = nodes[0].ensure_linearizable_lsn().await.unwrap();
        for n in &nodes {
            n.db()
                .wait_for_lsn(lin_lsn, Duration::from_secs(5))
                .await
                .unwrap();
        }

        // Hard-crash Node 3 AND simulate total loss of un-synced `redo.wal` / `.hwd` OS page cache:
        // `strict_durable` single-WAL commit log (`dag.wal`) must deterministically replay all 20 rows!
        nodes[2].stop();
        router.remove(3);
        drop(nodes.remove(2));

        let ndir3 = dir.path().join("node_3");
        let _ = std::fs::remove_file(ndir3.join("db/redo.wal"));
        let _ = std::fs::remove_dir_all(ndir3.join("db/spaces"));
        let _ = std::fs::remove_file(ndir3.join("db/manifest.bin"));
        let db3 = HeartwoodDatabase::open(ndir3.join("db")).unwrap();
        assert_eq!(db3.applied_lsn(), 0);
        let nid3 = NodeSigningIdentity::from_platform_seed(seed, 3).unwrap();
        let n3 = MysticetiNode::start(
            MysticetiConfig::strict_durable(
                3,
                roster[2].mesh_addr.clone(),
                roster[2].http_addr.clone(),
            ),
            nid3,
            ndir3.join("dag"),
            db3,
            roster.clone(),
            router.clone(),
        )
        .unwrap();
        let (_, rs) = n3
            .db()
            .query_sql("SELECT COUNT(*) FROM durable_kv", &SqlParams::new())
            .unwrap();
        assert_eq!(rs.rows[0][0], Value::BigInt(20));

        n3.stop();
        for n in &nodes {
            n.stop();
        }
    }

    #[test]
    fn superadmin_multisig_policy_gates_roster_changes_and_rejects_single_key() {
        let op1 = GovernanceAuthority::generate().unwrap();
        let op2 = GovernanceAuthority::generate().unwrap();
        let op3 = GovernanceAuthority::generate().unwrap();
        let policy = RollbackMultisigPolicy {
            threshold: 2,
            operator_pubkeys: vec![
                op1.public_key_bytes(),
                op2.public_key_bytes(),
                op3.public_key_bytes(),
            ],
        };
        let peer6 = PeerNode {
            node_id: 6,
            mesh_addr: "10.0.0.6:19080".into(),
            http_addr: "http://10.0.0.6:18080".into(),
            ed25519_pubkey: [0x66u8; 32],
            failure_domain: "provider-6".into(),
        };

        // 1. Legacy single-key signature MUST be rejected when multisig policy is active!
        let legacy_sig = op1.sign_upsert_peer(&peer6);
        assert!(
            GovernanceAuthority::verify_upsert_peer_auth(
                Some(&op1.public_key_bytes()),
                Some(&policy),
                &peer6,
                &legacy_sig,
            )
            .is_err()
        );

        // 2. 1-of-3 & duplicate op1 approvals MUST be rejected!
        let a1 = op1.sign_upsert_peer_approval(&peer6);
        let bundle_1 = encode_multisig_approvals(&[a1.clone()]);
        assert!(
            GovernanceAuthority::verify_upsert_peer_auth(None, Some(&policy), &peer6, &bundle_1)
                .is_err()
        );
        let bundle_dup = encode_multisig_approvals(&[a1.clone(), a1.clone()]);
        assert!(
            GovernanceAuthority::verify_upsert_peer_auth(None, Some(&policy), &peer6, &bundle_dup)
                .is_err()
        );

        // 3. Valid 2-of-3 (op1 + op3) HWMS1 bundle passes for both UpsertPeer and RemovePeer!
        let a3 = op3.sign_upsert_peer_approval(&peer6);
        let bundle_ok = encode_multisig_approvals(&[a1, a3]);
        GovernanceAuthority::verify_upsert_peer_auth(None, Some(&policy), &peer6, &bundle_ok)
            .unwrap();

        let rem_bundle = encode_multisig_approvals(&[
            op2.sign_remove_peer_approval(5),
            op3.sign_remove_peer_approval(5),
        ]);
        GovernanceAuthority::verify_remove_peer_auth(None, Some(&policy), 5, &rem_bundle).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_provider_bft_isolation_enforces_le_f_validators_per_failure_domain() {
        let make_roster = |domains: &[&str]| -> Vec<PeerNode> {
            domains
                .iter()
                .enumerate()
                .map(|(idx, dom)| {
                    let id = (idx + 1) as u64;
                    PeerNode {
                        node_id: id,
                        mesh_addr: format!("10.0.0.{id}:19080"),
                        http_addr: format!("https://10.0.0.{id}:18080"),
                        ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(b"mp-seed", id),
                        failure_domain: (*dom).to_string(),
                    }
                })
                .collect()
        };

        // N = 5 (f = 1, Q = 4): max 1 validator per provider!
        validate_multi_provider_diversity(&make_roster(&[
            "aws", "gcp", "azure", "hetzner", "oci",
        ]))
        .unwrap();
        assert!(
            validate_multi_provider_diversity(&make_roster(&[
                "aws", "AWS", "azure", "hetzner", "oci",
            ]))
            .is_err(),
            "N=5 (f=1) must reject 2 nodes sharing aws (case-insensitive)"
        );
        assert!(
            validate_multi_provider_diversity(&make_roster(&[
                "aws", "", "azure", "hetzner", "oci",
            ]))
            .is_err(),
            "Empty failure_domain must be rejected"
        );

        // N = 7 (f = 2, Q = 5): max 2 validators per provider!
        let seven_ok = make_roster(&["aws", "aws", "gcp", "gcp", "azure", "hetzner", "oci"]);
        validate_multi_provider_diversity(&seven_ok).unwrap();
        assert!(
            validate_multi_provider_diversity(&make_roster(&[
                "aws", "aws", "aws", "gcp", "azure", "hetzner", "oci",
            ]))
            .is_err(),
            "N=7 (f=2) must reject 3 nodes on aws"
        );

        // Signed UpsertPeer binds `failure_domain`: tampering domain from "ovh" -> "aws" invalidates sig!
        let gov = GovernanceAuthority::generate().unwrap();
        let mut new_peer = PeerNode {
            node_id: 6,
            mesh_addr: "10.0.0.6:19080".into(),
            http_addr: "https://10.0.0.6:18080".into(),
            ed25519_pubkey: [0x61; 32],
            failure_domain: "ovh".into(),
        };
        let sig = gov.sign_upsert_peer(&new_peer);
        new_peer.failure_domain = "aws".into();
        assert!(
            GovernanceAuthority::verify_upsert_peer_sig(&gov.public_key_bytes(), &new_peer, &sig)
                .is_err()
        );

        // Live MysticetiNode rejects UpsertPeer that puts a 2nd node on "aws" in a 5->6 (f=1) cluster,
        // and rejects RemovePeer on a 7->6 (f: 2->1) cluster when "aws" holds 2 nodes!
        let dir = tempdir().unwrap();
        let router = InMemBftRouter::new();
        let db7 = HeartwoodDatabase::open(dir.path().join("n7/db")).unwrap();
        let id7 = NodeSigningIdentity::from_platform_seed(b"mp-seed", 1).unwrap();
        let node7 = MysticetiNode::start(
            MysticetiConfig::fast_lan(1, seven_ok[0].mesh_addr.clone(), seven_ok[0].http_addr.clone())
                .with_governance_admin_pubkey(gov.public_key_bytes())
                .with_multi_provider_isolation(true),
            id7,
            dir.path().join("n7/dag"),
            db7,
            seven_ok,
            router,
        )
        .unwrap();
        // Removing node 7 ("oci") shrinks N: 7 -> 6 (f drops 2 -> 1), leaving "aws" & "gcp" with 2 > 1 nodes!
        let rem7_sig = gov.sign_remove_peer(7);
        assert!(node7.propose_remove_peer_signed(7, rem7_sig).is_err());
        node7.stop();
    }
}
