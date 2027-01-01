use std::net::SocketAddr;
use std::time::Duration;

use heartwood::{
    HeartwoodApp, NodeRuntimeConfig, derive_cluster_peer, generate_demo_ca,
};
use heartwood_sdk::{LoadBalancePolicy, SideAppClient};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;

fn reserve_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_client_load_balances_queries_across_all_three_nodes_with_causal_consistency() {
    let dir = tempdir().unwrap();
    let platform_secret = "lb-test-platform-secret-v3";
    let ca = generate_demo_ca("heartwood-lb-test").unwrap();

    let mut http_addrs = Vec::new();
    let mut mesh_addrs = Vec::new();
    let mut peers = Vec::new();

    for idx in 0..3u64 {
        let node_id = idx + 1;
        let hp = reserve_free_port();
        let mp = reserve_free_port();
        let h_sock: SocketAddr = format!("127.0.0.1:{hp}").parse().unwrap();
        let m_sock: SocketAddr = format!("127.0.0.1:{mp}").parse().unwrap();
        let h_url = format!("http://{h_sock}");
        let m_url = format!("https://{m_sock}");
        http_addrs.push((h_sock, h_url.clone()));
        mesh_addrs.push((m_sock, m_url.clone()));
        peers.push(derive_cluster_peer(platform_secret, node_id, m_url, h_url));
    }

    let migration = r#"
        CREATE TABLE wallets (
            id UUID PRIMARY KEY,
            owner TEXT NOT NULL,
            balance LEDGER(MIN 0) NOT NULL
        ) WITH HISTORY;
    "#;

    let mut handles = Vec::new();
    for idx in 0..3usize {
        let node_id = (idx + 1) as u64;
        let id_cert = ca
            .issue_node_identity(node_id, &["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
        let mut builder = HeartwoodApp::builder("heartwood-lb-test")
            .worm_compaction_interval(None);
        if idx == 0 {
            builder = builder.migration_sql(migration);
        }
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: http_addrs[idx].0,
            mesh_listen: mesh_addrs[idx].0,
            advertise_http: http_addrs[idx].1.clone(),
            advertise_mesh: mesh_addrs[idx].1.clone(),
            data_dir: dir.path().join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: id_cert,
            platform_secret: platform_secret.to_string(),
            require_signed_blob_urls: false,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: None,
            sync_wal: false,
        };
        handles.push(builder.start_node(cfg).await.unwrap());
    }

    for h in &mut handles {
        h.wait_ready(Duration::from_secs(6)).await.unwrap();
    }
    let boot_lsn = handles[0].bft.ensure_linearizable_lsn().await.unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(boot_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    let endpoints: Vec<String> = http_addrs.iter().map(|(_, u)| u.clone()).collect();
    let token = handles[0].context.issue_sideapp_token(
        "multi-node-app",
        vec!["sql:read:*".into(), "sql:write:*".into()],
        3600,
    );

    // One client connected to ALL THREE nodes simultaneously (default `LoadBalancePolicy::RoundRobin`)!
    let client = SideAppClient::new(endpoints, token);
    assert_eq!(client.load_balance_policy(), LoadBalancePolicy::RoundRobin);

    let wallet_id = Uuid::now_v7().to_string();
    client
        .sql_mutate(
            "",
            "INSERT INTO wallets (id, owner, balance) VALUES ($1, 'Alice', 1000)",
            json!([wallet_id]),
        )
        .await
        .unwrap();

    // 1. Interleave 9 algebraic CREDIT writes and 30 queries across all 3 nodes:
    //    - Every query MUST see Read-Your-Own-Writes causal consistency (`min_lsn = session_lsn`)
    //      even though each consecutive call hops to the next node (`1 -> 2 -> 3 -> 1...`)!
    //    - Across 30 sequential queries (with no interleaved writes in the pure read loop),
    //      each of the 3 nodes serves an exact 10/10/10 share!
    let mut expected_balance = 1000i64;
    for step in 0..9i64 {
        let delta = (step + 1) * 10;
        expected_balance += delta;
        client
            .sql_mutate(
                "",
                "UPDATE wallets SET balance = CREDIT(balance, $2) WHERE id = $1",
                json!([wallet_id, delta]),
            )
            .await
            .unwrap();

        let snap = client
            .sql_query(
                "SELECT balance FROM wallets WHERE id = $1",
                json!([wallet_id]),
                false,
            )
            .await
            .unwrap();
        assert_eq!(snap.rows[0]["balance"].as_i64(), Some(expected_balance));
    }

    let mut per_node_hits = [0usize; 3];
    for _ in 0..30 {
        let res = client
            .sql_query(
                "SELECT SUM(balance_delta) AS total_balance, COUNT(*) AS tx_cnt FROM wallets_history WHERE entity_id = $1",
                json!([wallet_id]),
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            res.rows[0]["total_balance"].as_i64(),
            Some(expected_balance)
        );
        assert_eq!(res.rows[0]["tx_cnt"].as_i64(), Some(10));
        assert!(
            (1..=3).contains(&res.served_by_node),
            "Unexpected served_by_node={}",
            res.served_by_node
        );
        per_node_hits[(res.served_by_node - 1) as usize] += 1;
    }
    assert_eq!(
        per_node_hits,
        [10, 10, 10],
        "Expected exact 10/10/10 round-robin query distribution across 3 nodes, got {per_node_hits:?}"
    );

    // 2. Kill Node 1 mid-flight while `client` still holds `[node1, node2, node3]`:
    //    `client` must automatically fail over dead Node 1 slots onto Node 2 & Node 3 with zero errors!
    handles[0].hard_crash_stop();
    let mut surviving_hits = [0usize; 3];
    for _ in 0..12 {
        let res = client
            .sql_query(
                "SELECT owner, balance FROM wallets WHERE id = $1",
                json!([wallet_id]),
                false,
            )
            .await
            .unwrap();
        assert_eq!(res.rows[0]["owner"].as_str(), Some("Alice"));
        assert_eq!(res.rows[0]["balance"].as_i64(), Some(expected_balance));
        surviving_hits[(res.served_by_node - 1) as usize] += 1;
    }
    assert_eq!(surviving_hits[0], 0);
    assert!(surviving_hits[1] >= 4 && surviving_hits[2] >= 4);

    handles[1].graceful_shutdown().await.unwrap();
    handles[2].graceful_shutdown().await.unwrap();
}
