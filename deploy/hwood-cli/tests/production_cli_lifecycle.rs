use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ChildProcessGuard(Vec<Option<Child>>);

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        for c_opt in &mut self.0 {
            if let Some(mut c) = c_opt.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

fn run_hwood_sync(args: &[&str]) -> serde_json::Value {
    let bin = env!("CARGO_BIN_EXE_hwood");
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("Failed to execute hwood CLI");
    if !out.status.success() {
        panic!(
            "hwood {:?} failed ({}):\nSTDOUT:\n{}\nSTDERR:\n{}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        serde_json::json!({ "raw_stdout": stdout.trim() })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_five_process_hwood_serve_airgapped_multisig_deploy_static_backup_and_sigterm_verify() {
    let temp = tempfile::tempdir().unwrap();
    let init_dir = temp.path().join("cluster-init");
    let bin = env!("CARGO_BIN_EXE_hwood");

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut http_ports = Vec::new();
    let mut mesh_ports = Vec::new();
    let mut peer_specs = Vec::new();
    for idx in 0..5usize {
        let nid = idx + 1;
        let hp = free_port();
        let mp = free_port();
        http_ports.push(hp);
        mesh_ports.push(mp);
        peer_specs.push(format!(
            "{nid},{},127.0.0.1:{mp},https://127.0.0.1:{hp}",
            PROVIDERS[idx]
        ));
    }

    // 1. Run `hwood init` with real multi-VM `--peer` overrides + `--standby-node-id 101`
    let mut init_cmd = Command::new(bin);
    init_cmd.args([
        "init",
        "--platform",
        "hw-prod-cli-e2e",
        "--nodes",
        "5",
        "--superadmins",
        "3",
        "--rollback-threshold",
        "2",
        "--generate-demo-superadmins",
        "--sync-wal",
        "false",
        "--standby-node-id",
        "101",
        "--out-dir",
        init_dir.to_str().unwrap(),
    ]);
    for spec in &peer_specs {
        init_cmd.args(["--peer", spec]);
    }
    let init_out = init_cmd.output().unwrap();
    assert!(
        init_out.status.success(),
        "hwood init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Verify `platform_secret.key`, `offline_root_ca.key` (`0600`), `systemd/` units, and standby certs were emitted
    assert!(init_dir.join("platform_secret.key").exists());
    assert!(init_dir.join("offline_root_ca.key").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ca_key_mode = std::fs::metadata(init_dir.join("offline_root_ca.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            ca_key_mode, 0o600,
            "offline_root_ca.key must be 0600 on Unix"
        );
    }
    assert!(init_dir.join("node_101.crt").exists());
    assert!(init_dir.join("node_101_ed25519.key").exists());

    // Day-2 Root CA ceremony check: issue a brand-new Standby Replica cert (`node_102.crt`) and
    // admin mTLS cert using ONLY `ca.crt` + `offline_root_ca.key`, and verify `rustls` mTLS trust!
    let day2_cert_dir = temp.path().join("day2_node_102");
    let issue_node_resp = run_hwood_sync(&[
        "issue-node-cert",
        "--platform",
        "hw-prod-cli-e2e",
        "--ca-cert-pem",
        init_dir.join("ca.crt").to_str().unwrap(),
        "--ca-key-pem",
        init_dir.join("offline_root_ca.key").to_str().unwrap(),
        "--node-id",
        "102",
        "--san",
        "rep102.apps.localhost",
        "--san",
        "127.0.0.1",
        "--out-dir",
        day2_cert_dir.to_str().unwrap(),
    ]);
    assert_eq!(issue_node_resp["ok"], true);
    assert_eq!(issue_node_resp["node_id"], 102);
    assert!(day2_cert_dir.join("node_102.crt").exists());
    assert!(day2_cert_dir.join("node_102_ed25519.key").exists());

    let issue_adm_resp = run_hwood_sync(&[
        "issue-admin-cert",
        "--platform",
        "hw-prod-cli-e2e",
        "--ca-cert-pem",
        init_dir.join("ca.crt").to_str().unwrap(),
        "--ca-key-pem",
        init_dir.join("offline_root_ca.key").to_str().unwrap(),
        "--admin-label",
        "day2-secops",
        "--out-dir",
        day2_cert_dir.to_str().unwrap(),
    ]);
    assert_eq!(issue_adm_resp["ok"], true);
    assert!(day2_cert_dir.join("day2-secops.tls.crt").exists());

    // Prove a real TLS 1.3 server booting `node_102.crt` is cryptographically trusted by a client
    // pinned strictly to the original `init_dir/ca.crt`!
    {
        let n102_ident = heartwood_mesh::NodeMtlsIdentity {
            platform_name: "hw-prod-cli-e2e".into(),
            node_id: 102,
            ca_pem: std::fs::read_to_string(init_dir.join("ca.crt")).unwrap(),
            cert_pem: std::fs::read_to_string(day2_cert_dir.join("node_102.crt")).unwrap(),
            key_pem: std::fs::read_to_string(day2_cert_dir.join("node_102.key")).unwrap(),
        };
        let tls_srv_cfg =
            heartwood::envelope::build_rustls_server_config(&n102_ident, false).unwrap();
        let tls_listener = heartwood::envelope::RustlsAxumListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            tls_srv_cfg,
        )
        .await
        .unwrap();
        let probe_addr = axum::serve::Listener::local_addr(&tls_listener).unwrap();
        let srv_task = tokio::spawn(async move {
            let app = axum::Router::new()
                .route("/ping", axum::routing::get(|| async { "pong-102" }));
            let _ = axum::serve(tls_listener, app).await;
        });
        let ca_only_client = reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(&std::fs::read(init_dir.join("ca.crt")).unwrap())
                    .unwrap(),
            )
            .build()
            .unwrap();
        let body = ca_only_client
            .get(format!("https://127.0.0.1:{}/ping", probe_addr.port()))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "pong-102");
        srv_task.abort();
    }
    let validator_unit =
        std::fs::read_to_string(init_dir.join("systemd/heartwood-validator@.service")).unwrap();
    assert!(validator_unit.contains("hwood serve"));
    assert!(validator_unit.contains("KillSignal=SIGTERM"));
    assert!(validator_unit.contains("LimitCORE=0"));

    // 2. Spawn 5 real OS `hwood serve` daemon processes!
    let genesis_path = init_dir.join("cluster_genesis.json");
    let ca_path = init_dir.join("ca.crt");
    let plat_secret_path = init_dir.join("platform_secret.key");

    let mut guard = ChildProcessGuard(Vec::with_capacity(5));
    for idx in 0..5usize {
        let nid = idx + 1;
        let node_data = temp.path().join(format!("node-{nid}"));
        let child = Command::new(bin)
            .args([
                "serve",
                "--node-id",
                &nid.to_string(),
                "--genesis",
                genesis_path.to_str().unwrap(),
                "--data-dir",
                node_data.to_str().unwrap(),
                "--http-listen",
                &format!("127.0.0.1:{}", http_ports[idx]),
                "--mesh-listen",
                &format!("127.0.0.1:{}", mesh_ports[idx]),
                "--ca-cert-pem",
                ca_path.to_str().unwrap(),
                "--node-cert-pem",
                init_dir.join(format!("node_{nid}.crt")).to_str().unwrap(),
                "--node-key-pem",
                init_dir.join(format!("node_{nid}.key")).to_str().unwrap(),
                "--ed25519-key-file",
                init_dir
                    .join(format!("node_{nid}_ed25519.key"))
                    .to_str()
                    .unwrap(),
                "--disk-key-file",
                init_dir
                    .join(format!("node_{nid}_disk.key"))
                    .to_str()
                    .unwrap(),
                "--platform-secret-file",
                plat_secret_path.to_str().unwrap(),
                "--drain-grace-ms",
                "250",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Failed spawning hwood serve daemon");
        guard.0.push(Some(child));
    }

    let sa1_key = init_dir.join("superadmins/superadmin-1.key");
    let sa2_key = init_dir.join("superadmins/superadmin-2.key");

    // Poll `hwood gov status` over PFS until Mysticeti-BFT quorum is active across the 5 daemons!
    let boot_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let out = Command::new(bin)
            .args([
                "gov",
                "status",
                "--genesis",
                genesis_path.to_str().unwrap(),
                "--ca-cert-pem",
                ca_path.to_str().unwrap(),
                "--admin-key",
                sa1_key.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        if out.status.success() {
            if let Ok(st_json) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if st_json["bft_active"] == true && st_json["quorum_size"] == 4 {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < boot_deadline,
            "Timed out waiting for 5-process hwood serve cluster quorum"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // 3. Execute an AIR-GAPPED 2-of-3 `hwood app deploy` ceremony (`step1.json` -> `step2.json` -> submit)!
    let hws_path = temp.path().join("fintech_pay.hws");
    std::fs::write(
        &hws_path,
        r#"
schema fintech_pay v1;

service_role ledger_writer {
    mode: query_and_mutate
    query_tables: [LedgerEntry]
    permissions: ["ledger:write"]
}

principal Account {
    id: UUID @pk @default(uuid_v7),
    email: TEXT @unique @validate(email),
    auth_key: PUBKEY,
    secret_note: TEXT @e2ee
} with history;

entity LedgerEntry {
    id: TEXT @pk @validate(len: 1..=32),
    amount: LEDGER(min: 0) @default(0)
} with history;

endpoint POST "/service/v1/ledger/init" {
    auth: service(permission: "ledger:write")
    request {
        entry_id: TEXT @validate(len: 1..=32),
        initial_amount: BIGINT @validate(range: 0..=1_000_000)
    }
    response {
        commit_lsn: BIGINT
    }
    atomic {
        INSERT INTO LedgerEntry (id, amount)
            VALUES (@req.entry_id, @req.initial_amount);
    }
}

endpoint POST "/service/v1/ledger/credit" {
    auth: service(permission: "ledger:write")
    request {
        entry_id: TEXT @validate(len: 1..=32),
        delta: BIGINT @validate(range: 1..=1_000_000)
    }
    response {
        commit_lsn: BIGINT,
        new_amount: LEDGER
    }
    atomic {
        UPDATE LedgerEntry
            SET amount = CREDIT(amount, @req.delta)
            WHERE id == @req.entry_id
            RETURNING amount AS new_amount;
    }
}
"#,
    )
    .unwrap();

    let app_sa1 = temp.path().join("app_sa1.key");
    let app_sa2 = temp.path().join("app_sa2.key");
    let cert_step1 = temp.path().join("deploy_step1.json");
    let cert_step2 = temp.path().join("deploy_step2.json");

    // Air-gapped Operator 1 creates & signs partial cert (`1-of-3`, not yet submitted)
    let _ = run_hwood_sync(&[
        "app",
        "deploy",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--new-app-id",
        "fintech_pay",
        "--display-name",
        "Fintech Pay Vault",
        "--domain",
        "pay.apps.localhost",
        "--hws-file",
        hws_path.to_str().unwrap(),
        "--app-superadmin-threshold",
        "2",
        "--app-superadmin-keyfile",
        &format!("app-sa1:{}", app_sa1.display()),
        "--app-superadmin-keyfile",
        &format!("app-sa2:{}", app_sa2.display()),
        "--signer-key",
        sa1_key.to_str().unwrap(),
        "--emit-cert-only",
        "--cert-out",
        cert_step1.to_str().unwrap(),
    ]);

    // Air-gapped Operator 2 co-signs `deploy_step1.json` -> `deploy_step2.json` (`2-of-3`)
    let _ = run_hwood_sync(&[
        "app",
        "deploy",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--append-cert-file",
        cert_step1.to_str().unwrap(),
        "--signer-key",
        sa2_key.to_str().unwrap(),
        "--emit-cert-only",
        "--cert-out",
        cert_step2.to_str().unwrap(),
    ]);

    // Operator submits `deploy_step2.json` over PFS with ZERO private keys needed on the deployer host!
    let deploy_resp = run_hwood_sync(&[
        "app",
        "deploy",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--submit-cert-file",
        cert_step2.to_str().unwrap(),
    ]);
    assert_eq!(deploy_resp["app_id"], "fintech_pay");

    // 4. Publish a static web + WASM build directory via `hwood app publish-static`
    let web_dir = temp.path().join("web_dist");
    std::fs::create_dir_all(&web_dir).unwrap();
    let index_bytes = b"<!doctype html><html><body>Heartwood Fintech Pay SPA</body></html>";
    let wasm_bytes = b"\0asm\x01\x00\x00\x00mock_wasm_payload";
    std::fs::write(web_dir.join("index.html"), index_bytes).unwrap();
    std::fs::write(web_dir.join("core.wasm"), wasm_bytes).unwrap();

    let pub_resp = run_hwood_sync(&[
        "app",
        "publish-static",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--app-id",
        "fintech_pay",
        "--dir",
        web_dir.to_str().unwrap(),
        "--release-epoch",
        "1",
        "--signer-key",
        app_sa1.to_str().unwrap(),
        "--signer-key",
        app_sa2.to_str().unwrap(),
    ]);
    assert_eq!(pub_resp["file_count"], 2);

    // Verify static asset is served directly from Node 3 with `x-hw-asset-blake3`!
    let ca_pem_bytes = std::fs::read(&ca_path).unwrap();
    let http_client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem_bytes).unwrap())
        .build()
        .unwrap();
    let spa_resp = http_client
        .get(format!("https://127.0.0.1:{}/index.html", http_ports[2]))
        .header("Host", "pay.apps.localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(spa_resp.status().as_u16(), 200);
    let expected_b3 = blake3::hash(index_bytes).to_hex().to_string();
    assert_eq!(
        spa_resp
            .headers()
            .get("x-hw-asset-blake3")
            .and_then(|v| v.to_str().ok()),
        Some(expected_b3.as_str())
    );

    // 5. Onboard a Side-App ServicePrincipal via `hwood gov` on `fintech_pay`, write SQL ledger
    //    mutations so `fintech_pay` advances past LSN 1, and rotate Node 1's disk DEK online!
    let svc_key = temp.path().join("ledger_worker.key");
    let _ = run_hwood_sync(&[
        "gov",
        "upsert-service-role",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--app-id",
        "fintech_pay",
        "--role-name",
        "ledger_writer",
        "--mode",
        "query_and_mutate",
        "--query-table",
        "LedgerEntry",
        "--permission",
        "ledger:write",
        "--signer-key",
        app_sa1.to_str().unwrap(),
        "--signer-key",
        app_sa2.to_str().unwrap(),
    ]);
    let _ = run_hwood_sync(&[
        "gov",
        "upsert-service",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--app-id",
        "fintech_pay",
        "--service-id",
        "svc_ledger_1",
        "--service-key-file",
        svc_key.to_str().unwrap(),
        "--service-role",
        "ledger_writer",
        "--signer-key",
        app_sa1.to_str().unwrap(),
        "--signer-key",
        app_sa2.to_str().unwrap(),
    ]);

    // Write 2 SQL mutations into `fintech_pay` via `HeartwoodServiceClient` so we can verify
    // `hwood export-as-of --app-id fintech_pay` rewinds post-cutoff mutations!
    let mut roster_map = std::collections::BTreeMap::new();
    let gen_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&genesis_path).unwrap()).unwrap();
    for m in gen_json["members"].as_array().unwrap() {
        let nid = m["node_id"].as_u64().unwrap();
        let pk_arr: Vec<u8> = m["ed25519_pubkey"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect();
        roster_map.insert(nid, hex::encode(pk_arr));
    }
    let eps: Vec<String> = http_ports
        .iter()
        .map(|p| format!("https://127.0.0.1:{p}"))
        .collect();
    let svc_seed_raw = std::fs::read(&svc_key).unwrap();
    let mut svc_seed = [0u8; 32];
    svc_seed.copy_from_slice(&svc_seed_raw);
    let svc_cfg =
        heartwood_sdk::ServiceClientConfig::new("hw-prod-cli-e2e", eps, roster_map)
            .with_app_id("fintech_pay")
            .with_ca_pem(std::fs::read_to_string(&ca_path).unwrap());
    let svc_ident = heartwood_sdk::ServiceIdentity::from_seeds("svc_ledger_1", svc_seed, None);
    let svc_client = heartwood_sdk::HeartwoodServiceClient::connect(svc_cfg, svc_ident)
        .await
        .unwrap();
    let _ = svc_client
        .call_endpoint_json(
            reqwest::Method::POST,
            "/service/v1/ledger/init",
            None,
            Some(&serde_json::json!({
                "entry_id": "treasury",
                "initial_amount": 100
            })),
        )
        .await
        .unwrap();
    let app_status_1 = run_hwood_sync(&[
        "app",
        "status",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--app-id",
        "fintech_pay",
        "--admin-key",
        app_sa1.to_str().unwrap(),
    ]);
    let cutoff_app_lsn = app_status_1["app_lsn"].as_u64().unwrap();

    let credit_out = svc_client
        .call_endpoint_json(
            reqwest::Method::POST,
            "/service/v1/ledger/credit",
            None,
            Some(&serde_json::json!({
                "entry_id": "treasury",
                "delta": 400
            })),
        )
        .await
        .unwrap();
    assert_eq!(credit_out["new_amount"], 500);

    // Rotate Node 1's physical disk DEK online via `hwood gov rotate-dek`!
    let rotated_n1_dek = temp.path().join("node_1_rotated_disk.key");
    let rot_resp = run_hwood_sync(&[
        "gov",
        "rotate-dek",
        "--genesis",
        genesis_path.to_str().unwrap(),
        "--ca-cert-pem",
        ca_path.to_str().unwrap(),
        "--node-id",
        "1",
        "--new-disk-key-file",
        rotated_n1_dek.to_str().unwrap(),
        "--signer-key",
        sa1_key.to_str().unwrap(),
        "--signer-key",
        sa2_key.to_str().unwrap(),
    ]);
    assert_eq!(rot_resp["ok"], true);
    assert_eq!(rot_resp["node_id"], 1);

    // 6. Send real Unix `SIGTERM` to Node 1 (`hwood serve`), verifying clean exit code 0 + checkpoint!
    let mut n1_child = guard.0[0].take().unwrap();
    let n1_pid = n1_child.id();
    let kill_status = Command::new("kill")
        .args(["-s", "TERM", &n1_pid.to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());
    let exit_status = n1_child.wait().unwrap();
    assert!(
        exit_status.success(),
        "hwood serve must exit cleanly with code 0 on SIGTERM (got {exit_status})"
    );

    // 7. Run offline Multi-Vault `hwood backup create` & `hwood backup verify` on Node 1's rotated disk!
    let n1_data_dir = temp.path().join("node-1");
    let backup_dir = temp.path().join("n1_full_backup");
    let bkp_create = run_hwood_sync(&[
        "backup",
        "create",
        "--data-dir",
        n1_data_dir.to_str().unwrap(),
        "--node-id",
        "1",
        "--disk-key-file",
        rotated_n1_dek.to_str().unwrap(),
        "--out",
        backup_dir.to_str().unwrap(),
    ]);
    assert_eq!(bkp_create["ok"], true);
    assert_eq!(bkp_create["hosted_vaults_backed_up"], 1);

    let bkp_verify = run_hwood_sync(&[
        "backup",
        "verify",
        "--backup-dir",
        backup_dir.to_str().unwrap(),
    ]);
    assert_eq!(bkp_verify["verified"], true);
    assert_eq!(bkp_verify["verified_hosted_vaults"], 1);

    // 8. Run `hwood export-as-of --app-id fintech_pay --lsn <cutoff_app_lsn>` using rotated root DEK!
    let forensic_out = temp.path().join("fintech_pay_forensic_as_of");
    let exp_report = run_hwood_sync(&[
        "export-as-of",
        "--data-dir",
        n1_data_dir.to_str().unwrap(),
        "--node-id",
        "1",
        "--disk-key-file",
        rotated_n1_dek.to_str().unwrap(),
        "--app-id",
        "fintech_pay",
        "--lsn",
        &cutoff_app_lsn.to_string(),
        "--out",
        forensic_out.to_str().unwrap(),
    ]);
    assert!(
        exp_report["reversed_sql_events"].as_u64().unwrap_or(0) >= 1,
        "Expected post-cutoff +400 LEDGER mutation reversed in hosted vault AS-OF export: {exp_report}"
    );
    let rewound_app_db = heartwood_storage::HeartwoodDatabase::open(&forensic_out).unwrap();
    let (_, rs) = rewound_app_db
        .query_sql(
            "SELECT amount FROM ledger_entry WHERE id = $1",
            &heartwood::SqlParams::new().push("treasury"),
        )
        .unwrap();
    assert_eq!(
        rs.to_json_rows()[0]["amount"],
        100,
        "Hosted vault AS-OF export must rewind treasury amount from 500 back to 100!"
    );

    // 9. Black-swan cold disaster recovery (`hwood backup restore`): restore Node 1's multi-vault
    //    backup (`rotated_n1_dek`, source_node_id=1) into a brand-new Node 2 directory encrypted
    //    under Node 2's completely distinct `node_2_disk.key` (`node_id=2`), verifying BOTH SQL
    //    rows (`treasury == 500`) AND re-encrypted per-vault `.chk` static web blobs!
    let restored_n2_dir = temp.path().join("restored-node-2");
    let n2_dek_file = init_dir.join("node_2_disk.key");
    let restore_resp = run_hwood_sync(&[
        "backup",
        "restore",
        "--backup-dir",
        backup_dir.to_str().unwrap(),
        "--out-data-dir",
        restored_n2_dir.to_str().unwrap(),
        "--node-id",
        "2",
        "--disk-key-file",
        n2_dek_file.to_str().unwrap(),
        "--source-node-id",
        "1",
        "--source-disk-key-file",
        rotated_n1_dek.to_str().unwrap(),
    ]);
    assert_eq!(restore_resp["restored"], true);
    assert_eq!(restore_resp["restored_hosted_vaults"], 1);
    assert!(
        restore_resp["verified_and_resealed_blob_chunks"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "Expected >= 2 static web .chk blobs verified and re-encrypted under Node 2 sub-DEK: {restore_resp}"
    );

    // Open restored `restored-node-2` Platform DB & `fintech_pay` vault using ONLY `node_2_disk.key`!
    let mut n2_root_dek = [0u8; 32];
    n2_root_dek.copy_from_slice(&std::fs::read(&n2_dek_file).unwrap());
    let n2_plat_chunks = heartwood_blobs::LocalChunkStore::open_with_node_dek(
        restored_n2_dir.join("blobs"),
        &n2_root_dek,
    )
    .unwrap();
    let n2_plat_vault = heartwood_blobs::BlobVault::new(
        n2_plat_chunks,
        std::sync::Arc::new(heartwood_blobs::LocalOnlyChunkMesh::default()),
        b"verify",
        1,
        false,
    );
    let n2_plat_db = heartwood_storage::HeartwoodDatabase::open_with_vault_and_dek(
        restored_n2_dir.join("db"),
        n2_plat_vault,
        Some(n2_root_dek),
    )
    .unwrap();
    let pay_rec = n2_plat_db
        .get_hosted_app("fintech_pay")
        .expect("Restored Platform DB must contain fintech_pay record");
    let n2_pay_sub_dek = heartwood::derive_hosted_app_sub_dek(
        n2_root_dek,
        2,
        "fintech_pay",
        pay_rec.app_slot_id,
    );
    let pay_vault_dir = restored_n2_dir.join("apps/fintech_pay");
    let n2_pay_chunks =
        heartwood_blobs::LocalChunkStore::open_with_node_dek(&pay_vault_dir, &n2_pay_sub_dek)
            .unwrap();
    let n2_pay_blobs = heartwood_blobs::BlobVault::new(
        n2_pay_chunks,
        std::sync::Arc::new(heartwood_blobs::LocalOnlyChunkMesh::default()),
        b"verify",
        1,
        false,
    );
    let n2_pay_db = heartwood_storage::HeartwoodDatabase::open_with_vault_and_dek(
        &pay_vault_dir,
        n2_pay_blobs,
        Some(n2_pay_sub_dek),
    )
    .unwrap();

    let (_, restored_rs) = n2_pay_db
        .query_sql(
            "SELECT amount FROM ledger_entry WHERE id = $1",
            &heartwood::SqlParams::new().push("treasury"),
        )
        .unwrap();
    assert_eq!(restored_rs.to_json_rows()[0]["amount"], 500);

    // Verify restored static web bundle `.chk` blobs decrypt & BLAKE3-verify under Node 2's sub-DEK!
    let index_entry = &pay_rec
        .static_web_bundle
        .as_ref()
        .unwrap()
        .files["/index.html"];
    let decrypted_index = n2_pay_db
        .blob_vault()
        .read_blob_range(
            &index_entry.blob_manifest,
            0,
            index_entry.size_bytes - 1,
        )
        .await
        .unwrap();
    assert_eq!(decrypted_index.as_slice(), index_bytes);
}
