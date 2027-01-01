use std::sync::Arc;
use std::time::Duration;

use heartwood::heartwood_schema::{
    HwsCompiledSchema, canonical_admin_request_digest, canonical_dual_key_proof_bytes,
    canonical_request_digest, pubkey_hex_from_seed, sign_digest_with_seed,
};
use heartwood::{
    ClusterPeer, GovernanceAuthority, HeartwoodApp, KeyResetCert, NodeRuntimeConfig,
    NodeSigningIdentity, ReadMode, RollbackCert, RollbackMultisigPolicy, SqlParams,
    generate_demo_ca,
};
use heartwood_storage::{CmdOutcome, CmdPayload, RejectCode, StateMachineCmd};
use uuid::Uuid;

const MINIMAL_HWS: &str = r#"
    schema sec_test v1;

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

fn assert_security_headers(headers: &reqwest::header::HeaderMap) {
    assert!(headers.get("strict-transport-security").is_some());
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers.get("content-security-policy").is_some());
    assert!(headers.get("permissions-policy").is_some());
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_multisig_rollback_port_split_headers_cors_ratelimit_and_ts_verify() {
    let compiled = Arc::new(HwsCompiledSchema::compile(MINIMAL_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca("hw-sec-test").unwrap();
    let secret = "hw-sec-secret-2027";

    // 3 offline operator GovernanceAuthority keys -> 2-of-3 multisig required for rollback!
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
        let app = HeartwoodApp::builder("hw-sec")
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .allow_superadmin_key_reset(true)
            .allowed_cors_origins(vec!["https://app.heartwood.io".to_string()])
            .public_rate_limit_rps(Some(50)); // sensitive register burst = 10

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
    let http = reqwest::Client::new();

    // 1. Security headers on BOTH public and admin listeners
    let pub_health = http
        .get(format!("{}/healthz", http_urls[0]))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_health.status(), reqwest::StatusCode::OK);
    assert_security_headers(pub_health.headers());

    // 2. Unified Single Port Signed Ops Reads:
    //    Unauthenticated /metrics, /cluster/status, /admin/v1/rollbacks MUST return 401 Unauthorized,
    //    while Ed25519-signed admin requests succeed (200 OK)!
    let op1_id = hex::encode(op1.public_key_bytes());
    for (idx_p, internal_path) in ["/metrics", "/cluster/status", "/admin/v1/rollbacks"]
        .iter()
        .enumerate()
    {
        let pub_resp = http
            .get(format!("{}{internal_path}", http_urls[0]))
            .send()
            .await
            .unwrap();
        assert_eq!(
            pub_resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "Admin/ops route {internal_path} must reject unauthenticated callers!"
        );
        let ts_adm = current_ms();
        let nonce_adm = format!("ops-read-{idx_p}");
        let ep_id = format!("GET {internal_path}");
        let dig = canonical_admin_request_digest(&ep_id, &op1_id, &nonce_adm, ts_adm, b"");
        let sig_hex = hex::encode(op1.sign_bytes(&dig));
        let adm_resp = http
            .get(format!("{}{internal_path}", http_urls[0]))
            .header("x-hw-admin-id", &op1_id)
            .header("x-hw-nonce", &nonce_adm)
            .header("x-hw-timestamp-ms", ts_adm.to_string())
            .header("x-hw-signature", sig_hex)
            .send()
            .await
            .unwrap();
        assert_eq!(adm_resp.status(), reqwest::StatusCode::OK);
        assert_security_headers(adm_resp.headers());
    }

    // 3. Default-deny CORS preflight check
    let evil_preflight = http
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/schema/contract.json", http_urls[0]),
        )
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(evil_preflight.status(), reqwest::StatusCode::FORBIDDEN);

    let good_preflight = http
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/schema/contract.json", http_urls[0]),
        )
        .header("origin", "https://app.heartwood.io")
        .send()
        .await
        .unwrap();
    assert_eq!(good_preflight.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        good_preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://app.heartwood.io")
    );

    // 4. Mandatory `timestamp_ms > 0` check on signed registration (zero-timestamp bypass closed!)
    let pid = Uuid::now_v7();
    let pid_str = pid.to_string();
    let dev_seed = [0x11u8; 32];
    let rec_seed = [0x22u8; 32];
    let dev_pk = pubkey_hex_from_seed(&dev_seed);
    let rec_pk = pubkey_hex_from_seed(&rec_seed);
    let proof = canonical_dual_key_proof_bytes(&pid_str, "phone", &dev_pk, "paper", &rec_pk);
    let (_, dev_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("POST /auth/v1/register", &pid_str, "phone", "z-ts", 0, &proof),
    );
    let (_, rec_sig) = sign_digest_with_seed(
        &rec_seed,
        &canonical_request_digest("POST /auth/v1/register", &pid_str, "paper", "z-ts", 0, &proof),
    );
    let zero_ts_resp = http
        .post(format!("{}/auth/v1/register", http_urls[0]))
        .json(&serde_json::json!({
            "principal_id": pid_str,
            "device_key_id": "phone",
            "device_pubkey": dev_pk,
            "device_sig": hex::encode(dev_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": rec_pk,
            "recovery_sig": hex::encode(rec_sig),
            "nonce": "z-ts",
            "timestamp_ms": 0,
            "principal_fields": { "email": "zero@hw.io" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(zero_ts_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 5. Rate limiter triggers 429 Too Many Requests on bursty public /auth/v1/register while /readyz stays 200!
    let mut saw_429 = false;
    for _ in 0..18 {
        let r = http
            .post(format!("{}/auth/v1/register", http_urls[1]))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(
                r.headers().get("retry-after").and_then(|v| v.to_str().ok()),
                Some("1")
            );
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "Expected rate limiter to return 429 on /auth/v1/register burst");
    assert_eq!(
        http.get(format!("{}/readyz", http_urls[1]))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // 6. m-of-n (2-of-3) GovernanceAuthority authorized compensating RollbackToLsn!
    handles[0]
        .context
        .sql_write(
            "CREATE TABLE wallets (id TEXT PRIMARY KEY, owner TEXT NOT NULL, balance LEDGER(MIN 0) NOT NULL) WITH HISTORY;",
            SqlParams::new(),
        )
        .await
        .unwrap();
    let good_rec = handles[0]
        .context
        .sql_write(
            "INSERT INTO wallets (id, owner, balance) VALUES ('w1', 'alice', 1000);",
            SqlParams::new(),
        )
        .await
        .unwrap();
    let good_lsn = good_rec.lsn;

    // Simulate bad app deployment debiting 950 & inserting a bogus row!
    let bad_rec = handles[0]
        .context
        .sql_write(
            "UPDATE wallets SET balance = DEBIT(balance, 950) WHERE id = 'w1'; \
             INSERT INTO wallets (id, owner, balance) VALUES ('w-bogus', 'mallory', 99999);",
            SqlParams::new(),
        )
        .await
        .unwrap();
    let head_lsn = bad_rec.lsn;
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(head_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // 6a. Single-superadmin policy (threshold = 1 or duplicate [op1, op1]) MUST ALWAYS be rejected!
    let bad_single_policy = RollbackMultisigPolicy {
        threshold: 1,
        operator_pubkeys: vec![op1.public_key_bytes()],
    };
    let bad_dup_policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![op1.public_key_bytes(), op1.public_key_bytes()],
    };
    let probe_exp = current_ms() + 60_000;
    let probe_cert = RollbackCert {
        target_lsn: good_lsn,
        expected_head_lsn: head_lsn,
        reason: "attempt single superadmin".into(),
        nonce: "rb-1admin".into(),
        expires_at_ms: probe_exp,
        approvals: vec![op1.sign_rollback_cert(
            good_lsn,
            head_lsn,
            "attempt single superadmin",
            "rb-1admin",
            probe_exp,
        )],
    };
    assert!(heartwood_bft::verify_rollback_cert(&bad_single_policy, &probe_cert, current_ms()).is_err());
    assert!(heartwood_bft::verify_rollback_cert(&bad_dup_policy, &probe_cert, current_ms()).is_err());

    // 6b. Signed dry-run preview on unified port must report 2 events without mutating data!
    let dry_body = serde_json::to_vec(&serde_json::json!({ "target_lsn": good_lsn })).unwrap();
    let ts_dry = current_ms();
    let dry_dig = canonical_admin_request_digest(
        "POST /admin/v1/rollback/dry-run",
        &op1_id,
        "dry-1",
        ts_dry,
        &dry_body,
    );
    let dry: serde_json::Value = http
        .post(format!("{}/admin/v1/rollback/dry-run", http_urls[0]))
        .header("content-type", "application/json")
        .header("x-hw-admin-id", &op1_id)
        .header("x-hw-nonce", "dry-1")
        .header("x-hw-timestamp-ms", ts_dry.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&dry_dig)))
        .body(dry_body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry["events_to_reverse"], 2);
    assert_eq!(dry["rows_affected"], 2);

    let expires = current_ms() + 60_000;
    let reason = "Revert faulty release v2.4.1 double-debit bug";

    // 6b. 1-of-3 signature MUST be rejected (403 Forbidden)!
    let single_cert = RollbackCert {
        target_lsn: good_lsn,
        expected_head_lsn: head_lsn,
        reason: reason.into(),
        nonce: "rb-single".into(),
        expires_at_ms: expires,
        approvals: vec![op1.sign_rollback_cert(good_lsn, head_lsn, reason, "rb-single", expires)],
    };
    assert_eq!(
        http.post(format!("{}/admin/v1/rollback/execute", http_urls[0]))
            .json(&serde_json::json!({ "cert": single_cert }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 6c. Duplicate same-operator signatures (2x op1) MUST be rejected (403 Forbidden)!
    let dup_sig = op1.sign_rollback_cert(good_lsn, head_lsn, reason, "rb-dup", expires);
    let dup_cert = RollbackCert {
        target_lsn: good_lsn,
        expected_head_lsn: head_lsn,
        reason: reason.into(),
        nonce: "rb-dup".into(),
        expires_at_ms: expires,
        approvals: vec![dup_sig.clone(), dup_sig],
    };
    assert_eq!(
        http.post(format!("{}/admin/v1/rollback/execute", http_urls[0]))
            .json(&serde_json::json!({ "cert": dup_cert }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 6d. Expired cert MUST be rejected (403 Forbidden)!
    let past_exp = current_ms().saturating_sub(10_000);
    let exp_cert = RollbackCert {
        target_lsn: good_lsn,
        expected_head_lsn: head_lsn,
        reason: reason.into(),
        nonce: "rb-expired".into(),
        expires_at_ms: past_exp,
        approvals: vec![
            op1.sign_rollback_cert(good_lsn, head_lsn, reason, "rb-expired", past_exp),
            op2.sign_rollback_cert(good_lsn, head_lsn, reason, "rb-expired", past_exp),
        ],
    };
    assert_eq!(
        http.post(format!("{}/admin/v1/rollback/execute", http_urls[0]))
            .json(&serde_json::json!({ "cert": exp_cert }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 6e. Compromised Node 5 injecting forged RollbackToLsn directly into BFT DAG MUST fail!
    let rogue_out = handles[4]
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: "rogue-rb-node5".into(),
            payload: CmdPayload::RollbackToLsn {
                cert_bytes: serde_json::to_vec(&single_cert).unwrap(),
                skip_tables: vec![],
            },
        })
        .await
        .unwrap();
    assert!(matches!(
        rogue_out,
        CmdOutcome::Rejected {
            code: RejectCode::Unauthorized,
            ..
        }
    ));

    // Wait for rogue rejection wave to converge so head_lsn reflects current wave
    let cur_head = handles[0].bft.ensure_linearizable_lsn().await.unwrap();

    // 6f. Valid 2-of-3 (op1 + op3) RollbackCert succeeds across ALL 5 BFT nodes!
    let valid_cert = RollbackCert {
        target_lsn: good_lsn,
        expected_head_lsn: cur_head,
        reason: reason.into(),
        nonce: "rb-valid-2of3".into(),
        expires_at_ms: expires,
        approvals: vec![
            op1.sign_rollback_cert(good_lsn, cur_head, reason, "rb-valid-2of3", expires),
            op3.sign_rollback_cert(good_lsn, cur_head, reason, "rb-valid-2of3", expires),
        ],
    };
    let rb_resp: serde_json::Value = http
        .post(format!("{}/admin/v1/rollback/execute", http_urls[2]))
        .json(&serde_json::json!({ "cert": valid_cert }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let rb_lsn = rb_resp["commit_lsn"].as_u64().unwrap();
    assert_eq!(rb_resp["events_reversed"], 2);
    assert_eq!(rb_resp["rows_affected"], 2);

    // Wait for Node 4 & Node 1 convergence and verify restored live state + preserved WORM history!
    for idx in [0usize, 3usize] {
        handles[idx]
            .bft
            .db()
            .wait_for_lsn(rb_lsn, Duration::from_secs(5))
            .await
            .unwrap();
        let (_, rs) = handles[idx]
            .context
            .sql_query(
                "SELECT id, balance FROM wallets ORDER BY id ASC",
                SqlParams::new(),
                ReadMode::LocalFast,
            )
            .await
            .unwrap();
        let rows = rs.to_json_rows();
        assert_eq!(rows.len(), 1, "Bogus row must be removed after rollback");
        assert_eq!(rows[0]["id"], "w1");
        assert_eq!(rows[0]["balance"], 1000);

        // Immutable wallets_history MUST retain ALL 3 historical records (never rewritten!)
        let (_, hist_rs) = handles[idx]
            .context
            .sql_query(
                "SELECT COUNT(*) AS cnt FROM wallets_history",
                SqlParams::new(),
                ReadMode::LocalFast,
            )
            .await
            .unwrap();
        assert_eq!(hist_rs.to_json_rows()[0]["cnt"], 3);
    }

    // Verify immutable rollback audit trail via signed admin read on Node 3!
    let ts_aud = current_ms();
    let aud_dig = canonical_admin_request_digest(
        "GET /admin/v1/rollbacks",
        &op1_id,
        "aud-read-1",
        ts_aud,
        b"",
    );
    let audit_resp: serde_json::Value = http
        .get(format!("{}/admin/v1/rollbacks", http_urls[2]))
        .header("x-hw-admin-id", &op1_id)
        .header("x-hw-nonce", "aud-read-1")
        .header("x-hw-timestamp-ms", ts_aud.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&aud_dig)))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let rollbacks = audit_resp["rollbacks"].as_array().unwrap();
    assert_eq!(rollbacks.len(), 1);
    assert_eq!(rollbacks[0]["rollback_lsn"], rb_lsn);
    assert_eq!(rollbacks[0]["target_lsn"], good_lsn);
    assert_eq!(rollbacks[0]["reason"], reason);
    assert_eq!(rollbacks[0]["authorized_by"].as_array().unwrap().len(), 2);

    // 7. Opt-in M-of-N superadmin lost-both-keys reset (`POST /admin/v1/keys/reset`)!
    //    First enroll Alice on Node 3 with `old-phone` + `old-paper`.
    let alice_id = Uuid::now_v7();
    let alice_pid = alice_id.to_string();
    let old_dev = [0x41u8; 32];
    let old_rec = [0x42u8; 32];
    let new_dev = [0x51u8; 32];
    let new_rec = [0x52u8; 32];
    let ts_reg = current_ms();
    let old_dev_pk = pubkey_hex_from_seed(&old_dev);
    let old_rec_pk = pubkey_hex_from_seed(&old_rec);
    let reg_proof =
        canonical_dual_key_proof_bytes(&alice_pid, "old-phone", &old_dev_pk, "old-paper", &old_rec_pk);
    let (_, old_dev_sig) = sign_digest_with_seed(
        &old_dev,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "old-phone", "alice-kr-reg", ts_reg, &reg_proof),
    );
    let (_, old_rec_sig) = sign_digest_with_seed(
        &old_rec,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "old-paper", "alice-kr-reg", ts_reg, &reg_proof),
    );
    http.post(format!("{}/auth/v1/register", http_urls[2]))
        .json(&serde_json::json!({
            "principal_id": alice_pid,
            "device_key_id": "old-phone",
            "device_pubkey": old_dev_pk,
            "device_sig": hex::encode(old_dev_sig),
            "recovery_key_id": "old-paper",
            "recovery_pubkey": old_rec_pk,
            "recovery_sig": hex::encode(old_rec_sig),
            "nonce": "alice-kr-reg",
            "timestamp_ms": ts_reg,
            "principal_fields": { "email": "alice-reset@hw.io" }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 7a. Unified port rejects unsigned/malformed /admin/v1/keys/reset (422)!
    assert_eq!(
        http.post(format!("{}/admin/v1/keys/reset", http_urls[0]))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // Build replacement key pair PoPs bound to POST /admin/v1/keys/reset
    let kr_exp = current_ms() + 60_000;
    let kr_nonce = "kr-alice-1";
    let kr_reason = "Verified in-person KYC after loss of phone & paper backup";
    let new_dev_pk = pubkey_hex_from_seed(&new_dev);
    let new_rec_pk = pubkey_hex_from_seed(&new_rec);
    let kr_proof =
        canonical_dual_key_proof_bytes(&alice_pid, "new-phone", &new_dev_pk, "new-paper", &new_rec_pk);
    let (_, new_dev_sig) = sign_digest_with_seed(
        &new_dev,
        &canonical_request_digest("POST /admin/v1/keys/reset", &alice_pid, "new-phone", kr_nonce, kr_exp, &kr_proof),
    );
    let (_, new_rec_sig) = sign_digest_with_seed(
        &new_rec,
        &canonical_request_digest("POST /admin/v1/keys/reset", &alice_pid, "new-paper", kr_nonce, kr_exp, &kr_proof),
    );

    // 7b. 1-of-3 superadmin cert MUST be rejected (403)!
    let kr_1of3 = KeyResetCert {
        principal_id: alice_pid.clone(),
        device_key_id: "new-phone".into(),
        device_pubkey: new_dev_pk.clone(),
        device_label: "New Phone".into(),
        device_sig: hex::encode(new_dev_sig),
        recovery_key_id: "new-paper".into(),
        recovery_pubkey: new_rec_pk.clone(),
        recovery_label: "New Paper".into(),
        recovery_sig: hex::encode(new_rec_sig),
        device_wrapped_udk: None,
        recovery_wrapped_udk: None,
        reason: kr_reason.into(),
        nonce: kr_nonce.into(),
        expires_at_ms: kr_exp,
        approvals: vec![op1.sign_key_reset_cert(
            &alice_pid,
            "new-phone",
            &new_dev_pk,
            "new-paper",
            &new_rec_pk,
            kr_reason,
            kr_nonce,
            kr_exp,
        )],
    };
    assert_eq!(
        http.post(format!("{}/admin/v1/keys/reset", http_urls[0]))
            .json(&serde_json::json!({ "cert": kr_1of3 }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 7c. Valid 2-of-3 superadmin cert with BAD new-key PoP MUST be rejected (400)!
    let mut kr_bad_pop = kr_1of3.clone();
    kr_bad_pop.approvals.push(op2.sign_key_reset_cert(
        &alice_pid,
        "new-phone",
        &new_dev_pk,
        "new-paper",
        &new_rec_pk,
        kr_reason,
        kr_nonce,
        kr_exp,
    ));
    kr_bad_pop.recovery_sig = hex::encode([0xBBu8; 64]);
    assert_eq!(
        http.post(format!("{}/admin/v1/keys/reset", http_urls[0]))
            .json(&serde_json::json!({ "cert": kr_bad_pop }))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );

    // 7d. Valid 2-of-3 (op1 + op2) + valid dual new-key PoPs succeeds atomically!
    let mut kr_valid = kr_1of3;
    kr_valid.approvals.push(op2.sign_key_reset_cert(
        &alice_pid,
        "new-phone",
        &new_dev_pk,
        "new-paper",
        &new_rec_pk,
        kr_reason,
        kr_nonce,
        kr_exp,
    ));
    let kr_resp: serde_json::Value = http
        .post(format!("{}/admin/v1/keys/reset", http_urls[1]))
        .json(&serde_json::json!({ "cert": kr_valid }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let kr_lsn = kr_resp["commit_lsn"].as_u64().unwrap();

    // 7e. Confirm old key is immediately revoked (401) and BOTH new keys are active on Node 4!
    let ts_chk = current_ms();
    let (_, old_chk_sig) = sign_digest_with_seed(
        &old_dev,
        &canonical_request_digest("GET /auth/v1/keys", &alice_pid, "old-phone", "chk-old", ts_chk, b""),
    );
    assert_eq!(
        http.get(format!("{}/auth/v1/keys", http_urls[3]))
            .header("x-hw-principal-id", &alice_pid)
            .header("x-hw-key-id", "old-phone")
            .header("x-hw-nonce", "chk-old")
            .header("x-hw-timestamp-ms", ts_chk.to_string())
            .header("x-hw-signature", hex::encode(old_chk_sig))
            .header("x-hw-min-lsn", kr_lsn.to_string())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    let (_, new_chk_sig) = sign_digest_with_seed(
        &new_dev,
        &canonical_request_digest("GET /auth/v1/keys", &alice_pid, "new-phone", "chk-new", ts_chk, b""),
    );
    let keys_after: serde_json::Value = http
        .get(format!("{}/auth/v1/keys", http_urls[3]))
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "new-phone")
        .header("x-hw-nonce", "chk-new")
        .header("x-hw-timestamp-ms", ts_chk.to_string())
        .header("x-hw-signature", hex::encode(new_chk_sig))
        .header("x-hw-min-lsn", kr_lsn.to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let active_after: Vec<&str> = keys_after["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["revoked_at"].as_i64().unwrap_or(0) == 0)
        .map(|k| k["key_id"].as_str().unwrap())
        .collect();
    assert_eq!(active_after.len(), 2);
    assert!(active_after.contains(&"new-phone"));
    assert!(active_after.contains(&"new-paper"));

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}
