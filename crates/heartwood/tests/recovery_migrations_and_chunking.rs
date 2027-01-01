use std::sync::Arc;
use std::time::Duration;

use heartwood::heartwood_schema::{
    HwsCompiledSchema, canonical_dual_key_proof_bytes, canonical_request_digest,
    pubkey_hex_from_seed, sign_digest_with_seed,
};
use heartwood::{
    ClusterPeer, HeartwoodApp, NodeRuntimeConfig, NodeSigningIdentity, SqlParams, generate_demo_ca,
};
use heartwood_storage::{CmdPayload, StateMachineCmd};
use uuid::Uuid;

const DUAL_KEY_HWS: &str = r#"
    schema dual_key_test v1;

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        auth_key: PUBKEY
    } with history;
"#;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn current_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn signed_headers(
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    nonce: &str,
    ts: u64,
    body_bytes: &[u8],
    seed: &[u8; 32],
) -> Vec<(&'static str, String)> {
    let digest = canonical_request_digest(endpoint_id, principal_id, key_id, nonce, ts, body_bytes);
    let (_, sig) = sign_digest_with_seed(seed, &digest);
    vec![
        ("x-hw-principal-id", principal_id.to_string()),
        ("x-hw-key-id", key_id.to_string()),
        ("x-hw-nonce", nonce.to_string()),
        ("x-hw-timestamp-ms", ts.to_string()),
        ("x-hw-signature", hex::encode(sig)),
    ]
}

fn build_dual_key_register_body(
    principal_id: Uuid,
    email: &str,
    device_key_id: &str,
    device_seed: &[u8; 32],
    recovery_key_id: &str,
    recovery_seed: &[u8; 32],
    nonce: &str,
    ts: u64,
) -> serde_json::Value {
    let pid_str = principal_id.to_string();
    let dev_pk = pubkey_hex_from_seed(device_seed);
    let rec_pk = pubkey_hex_from_seed(recovery_seed);
    let proof = canonical_dual_key_proof_bytes(&pid_str, device_key_id, &dev_pk, recovery_key_id, &rec_pk);
    let dev_d = canonical_request_digest("POST /auth/v1/register", &pid_str, device_key_id, nonce, ts, &proof);
    let rec_d = canonical_request_digest("POST /auth/v1/register", &pid_str, recovery_key_id, nonce, ts, &proof);
    let (_, dev_sig) = sign_digest_with_seed(device_seed, &dev_d);
    let (_, rec_sig) = sign_digest_with_seed(recovery_seed, &rec_d);

    serde_json::json!({
        "principal_id": pid_str,
        "device_key_id": device_key_id,
        "device_pubkey": dev_pk,
        "device_label": "Primary Phone",
        "device_sig": hex::encode(dev_sig),
        "recovery_key_id": recovery_key_id,
        "recovery_pubkey": rec_pk,
        "recovery_label": "Offline Paper Backup",
        "recovery_sig": hex::encode(rec_sig),
        "nonce": nonce,
        "timestamp_ms": ts,
        "principal_fields": {
            "email": email
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_dual_key_auth_role_guards_migrations_and_chunked_blob_limits_verify() {
    let compiled = Arc::new(HwsCompiledSchema::compile(DUAL_KEY_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca("hw-dk-test").unwrap();
    let secret = "hw-dk-secret-2026";

    let mut peers = Vec::new();
    let mut http_urls = Vec::new();
    let mut mesh_addrs = Vec::new();
    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("http://127.0.0.1:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i),
            failure_domain: format!("provider-{i}"),
        });
        http_urls.push(h_url);
        mesh_addrs.push(m_addr);
    }

    let mut handles = Vec::new();
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
        let app = HeartwoodApp::builder("hw-dk")
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled));

        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: http_urls[idx].trim_start_matches("http://").parse().unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: http_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: dir.path().join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.to_string(),
            require_signed_blob_urls: false,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: None,
            sync_wal: false,
        };
        handles.push(app.start_node(cfg).await.unwrap());
    }

    for h in &mut handles {
        h.wait_ready(Duration::from_secs(8)).await.unwrap();
    }
    let head = handles[0].bft.ensure_linearizable_lsn().await.unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(head, Duration::from_secs(5))
            .await
            .unwrap();
    }

    let http = reqwest::Client::new();

    // 1. Verify `/readyz` returns 200 OK AND `_schema_migrations` recorded applied DDL migration
    let ready: serde_json::Value = http
        .get(format!("{}/readyz", http_urls[0]))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ready["ready"], true);

    let (_, mig_rs) = handles[2]
        .context
        .sql_query(
            "SELECT version, blake3_hash FROM _schema_migrations",
            SqlParams::new(),
            heartwood::ReadMode::LocalFast,
        )
        .await
        .unwrap();
    assert!(!mig_rs.rows.is_empty());

    // 2. Verify halt-free size limits (`1 MiB` JSON limit + `max_vertex_bytes` DAG admission reject)
    let huge_json = format!(r#"{{"pad":"{}"}}"#, "x".repeat(1_200_000));
    let too_big_resp = http
        .post(format!("{}/auth/v1/register", http_urls[0]))
        .header("content-type", "application/json")
        .body(huge_json)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big_resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    let oversized_dag_err = handles[0]
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: "huge-dag".into(),
            payload: CmdPayload::NoSqlPut {
                collection: "big".into(),
                doc_id: "1".into(),
                document: serde_json::json!({"blob": "z".repeat(1_200_000)}),
                overwrite: true,
            },
        })
        .await;
    assert!(oversized_dag_err.is_err());

    // 3. Verify resumable chunked blob upload (`init` -> `2 MiB` chunk 0 -> `512 KiB` chunk 1 -> `complete`)
    //    and cross-node byte-identical download from Node 3!
    let full_payload: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024))
        .map(|i| (i % 241) as u8)
        .collect();
    let init_resp: serde_json::Value = http
        .post(format!("{}/blobs/upload/init", http_urls[0]))
        .json(&serde_json::json!({"mime_type": "application/octet-stream", "expected_chunks": 2}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let upload_id = init_resp["upload_id"].as_str().unwrap();

    http.put(format!("{}/blobs/upload/{upload_id}/0", http_urls[0]))
        .body(full_payload[0..2 * 1024 * 1024].to_vec())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    http.put(format!("{}/blobs/upload/{upload_id}/1", http_urls[0]))
        .body(full_payload[2 * 1024 * 1024..].to_vec())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let manifest: serde_json::Value = http
        .post(format!("{}/blobs/upload/{upload_id}/complete", http_urls[0]))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let manifest_ref: heartwood::BlobManifestRef = serde_json::from_value(manifest).unwrap();
    let blob_id = manifest_ref.blob_id.clone();

    handles[0]
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: format!("pin-{blob_id}"),
            payload: CmdPayload::PinBlobManifest {
                manifest: manifest_ref,
                retain_until_hlc: 0,
            },
        })
        .await
        .unwrap();

    let downloaded = http
        .get(format!("{}/blobs/{blob_id}", http_urls[2]))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(downloaded.as_ref(), full_payload.as_slice());

    // 4. Dual-key registration (`POST /auth/v1/register`) — zero SMS, zero email, zero Shamir!
    let alice_id = Uuid::now_v7();
    let alice_pid = alice_id.to_string();
    let phone_seed = [0x11u8; 32];
    let recovery_seed = [0x99u8; 32];
    let new_phone_seed = [0x22u8; 32];
    let new_recovery_seed = [0x88u8; 32];

    // 4a. Identical device & recovery keys MUST be rejected (400)!
    let bad_same = build_dual_key_register_body(
        alice_id,
        "alice@hw.io",
        "phone",
        &phone_seed,
        "backup",
        &phone_seed,
        "reg-same",
        current_ms(),
    );
    let same_status = http
        .post(format!("{}/auth/v1/register", http_urls[0]))
        .json(&bad_same)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(same_status, reqwest::StatusCode::BAD_REQUEST);

    // 4b. Bad recovery signature MUST be rejected (401)!
    let mut bad_sig = build_dual_key_register_body(
        alice_id,
        "alice@hw.io",
        "phone",
        &phone_seed,
        "paper-backup",
        &recovery_seed,
        "reg-bad-sig",
        current_ms(),
    );
    bad_sig["recovery_sig"] = serde_json::Value::String(hex::encode([0xAAu8; 64]));
    let bad_sig_status = http
        .post(format!("{}/auth/v1/register", http_urls[0]))
        .json(&bad_sig)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(bad_sig_status, reqwest::StatusCode::UNAUTHORIZED);

    // 4c. Valid dual-key registration succeeds atomically across all 5 BFT validators!
    let reg_body = build_dual_key_register_body(
        alice_id,
        "alice@hw.io",
        "phone",
        &phone_seed,
        "paper-backup",
        &recovery_seed,
        "reg-alice-1",
        current_ms(),
    );
    let reg_resp: serde_json::Value = http
        .post(format!("{}/auth/v1/register", http_urls[0]))
        .json(&reg_body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_lsn = reg_resp["commit_lsn"].as_u64().unwrap();
    assert_eq!(reg_resp["rows_affected"], 3); // 1 account + 1 device key + 1 recovery key

    // Re-registering the same principal MUST be rejected (409 Conflict — no account hijacking!)
    let hijacked = build_dual_key_register_body(
        alice_id,
        "attacker@hw.io",
        "evil-phone",
        &new_phone_seed,
        "evil-backup",
        &new_recovery_seed,
        "reg-hijack",
        current_ms(),
    );
    let hijack_status = http
        .post(format!("{}/auth/v1/register", http_urls[1]))
        .json(&hijacked)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(hijack_status, reqwest::StatusCode::CONFLICT);

    // 5. Role-protection guards: a compromised/stolen `device` key MUST NOT lock out the `recovery` key!
    // 5a. `phone` (device) tries to revoke `paper-backup` (recovery) -> 403 Forbidden!
    let rev_rec_bytes = serde_json::to_vec(&serde_json::json!({
        "revoke_key_id": "paper-backup"
    }))
    .unwrap();
    let mut rev_rec_req = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[1]))
        .header("content-type", "application/json")
        .header("x-hw-min-lsn", reg_lsn.to_string())
        .body(rev_rec_bytes.clone());
    for (k, v) in signed_headers(
        "POST /auth/v1/keys/revoke",
        &alice_pid,
        "phone",
        "steal-rev-rec",
        current_ms(),
        &rev_rec_bytes,
        &phone_seed,
    ) {
        rev_rec_req = rev_rec_req.header(k, v);
    }
    assert_eq!(
        rev_rec_req.send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 5b. `phone` (device) tries to plant a rogue `recovery` key -> 403 Forbidden!
    let rogue_pk = pubkey_hex_from_seed(&new_recovery_seed);
    let ts_r = current_ms();
    let pop_d = canonical_request_digest(
        "POST /auth/v1/keys/add",
        &alice_pid,
        "rogue-rec",
        "add-rogue-rec",
        ts_r,
        rogue_pk.as_bytes(),
    );
    let (_, rogue_pop_sig) = sign_digest_with_seed(&new_recovery_seed, &pop_d);
    let add_rogue_bytes = serde_json::to_vec(&serde_json::json!({
        "new_key_id": "rogue-rec",
        "new_pubkey": rogue_pk,
        "key_role": "recovery",
        "new_key_sig": hex::encode(rogue_pop_sig),
        "label": "Evil Backup"
    }))
    .unwrap();
    let mut add_rogue_req = http
        .post(format!("{}/auth/v1/keys/add", http_urls[2]))
        .header("content-type", "application/json")
        .body(add_rogue_bytes.clone());
    for (k, v) in signed_headers(
        "POST /auth/v1/keys/add",
        &alice_pid,
        "phone",
        "add-rogue-rec",
        ts_r,
        &add_rogue_bytes,
        &phone_seed,
    ) {
        add_rogue_req = add_rogue_req.header(k, v);
    }
    assert_eq!(
        add_rogue_req.send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 5c. Even `paper-backup` (recovery) CANNOT revoke the last active `recovery` key -> 422!
    let mut self_rev_rec = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[2]))
        .header("content-type", "application/json")
        .body(rev_rec_bytes.clone());
    for (k, v) in signed_headers(
        "POST /auth/v1/keys/revoke",
        &alice_pid,
        "paper-backup",
        "self-rev-last-rec",
        current_ms(),
        &rev_rec_bytes,
        &recovery_seed,
    ) {
        self_rev_rec = self_rev_rec.header(k, v);
    }
    assert_eq!(
        self_rev_rec.send().await.unwrap().status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 6. Lost-phone recovery using ONLY the offline `paper-backup` key (zero SMS/email/Shamir!):
    //    6a. Add `new-phone` (`device` role) signed by `paper-backup`
    let add_np_bytes = serde_json::to_vec(&serde_json::json!({
        "new_key_id": "new-phone",
        "new_pubkey": pubkey_hex_from_seed(&new_phone_seed),
        "key_role": "device",
        "label": "Replacement Phone"
    }))
    .unwrap();
    let mut add_np_req = http
        .post(format!("{}/auth/v1/keys/add", http_urls[3]))
        .header("content-type", "application/json")
        .body(add_np_bytes.clone());
    for (k, v) in signed_headers(
        "POST /auth/v1/keys/add",
        &alice_pid,
        "paper-backup",
        "recover-add-phone",
        current_ms(),
        &add_np_bytes,
        &recovery_seed,
    ) {
        add_np_req = add_np_req.header(k, v);
    }
    add_np_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    //    6b. Revoke lost `phone` signed by `paper-backup`
    let rev_old_bytes = serde_json::to_vec(&serde_json::json!({
        "revoke_key_id": "phone"
    }))
    .unwrap();
    let mut rev_old_req = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[4]))
        .header("content-type", "application/json")
        .body(rev_old_bytes.clone());
    for (k, v) in signed_headers(
        "POST /auth/v1/keys/revoke",
        &alice_pid,
        "paper-backup",
        "recover-rev-old",
        current_ms(),
        &rev_old_bytes,
        &recovery_seed,
    ) {
        rev_old_req = rev_old_req.header(k, v);
    }
    let rev_old_resp: serde_json::Value = rev_old_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let final_lsn = rev_old_resp["commit_lsn"].as_u64().unwrap();

    // 6c. Confirm GET /auth/v1/keys via `new-phone` on Node 1 lists `paper-backup` (recovery) + `new-phone` (device) active, `phone` revoked!
    let ts_lk = current_ms();
    let lk_hdrs = signed_headers(
        "GET /auth/v1/keys",
        &alice_pid,
        "new-phone",
        "list-after-recover",
        ts_lk,
        b"",
        &new_phone_seed,
    );
    let mut lk_req = http
        .get(format!("{}/auth/v1/keys", http_urls[0]))
        .header("x-hw-min-lsn", final_lsn.to_string());
    for (k, v) in lk_hdrs {
        lk_req = lk_req.header(k, v);
    }
    let lk_resp: serde_json::Value = lk_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let active_roles: Vec<(&str, &str)> = lk_resp["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["revoked_at"].as_i64().unwrap_or(0) == 0)
        .map(|k| {
            (
                k["key_id"].as_str().unwrap(),
                k["key_role"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(active_roles.len(), 2);
    assert!(active_roles.contains(&("paper-backup", "recovery")));
    assert!(active_roles.contains(&("new-phone", "device")));

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}
