use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use heartwood::heartwood_schema::{
    HwsCompiledSchema, canonical_admin_request_digest, canonical_dual_key_proof_bytes,
    canonical_request_digest, pubkey_hex_from_seed, sign_digest_with_seed,
};
use heartwood::{
    AccountFreezeCert, CertifiedSuperadminSpec, ClientPfsSession, ClusterPeer, DestructiveDdlCert,
    GovernanceAuthority, HDR_ENC_QUERY, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_SSE, HDR_ENVELOPE_TICKET,
    HandshakeResponse, HeartwoodApp, NodeRuntimeConfig, NodeSigningIdentity, RotateNodeDekCert,
    RotateSuperadminsCert, RuntimePolicyCert, SqlParams, UpsertAdminAccountCert,
    UpsertAdminRoleCert, canonical_admin_account_pop_bytes, canonical_superadmin_pop_bytes,
    generate_demo_ca,
};
use uuid::Uuid;

const AON_HWS: &str = r#"
    schema aon_fintech v1;

    principal User {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        auth_key: PUBKEY
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        user_id: UUID @owner(User.id) @index,
        note: TEXT,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection WalletDoc on Wallet {
        id,
        note,
        balance,
        user: User { email }
    }

    stream my_wallets -> WalletDoc
        auth: principal
        where: Wallet.user_id == @principal.id;

    endpoint POST "/api/v1/wallets/create" {
        auth: principal
        request {
            wallet_id: UUID,
            note: TEXT,
            initial_balance: BIGINT @validate(range: 0..=1_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, user_id, note, balance)
                VALUES (@req.wallet_id, @principal.id, @req.note, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/wallets/credit" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=1_000_000)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND user_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet SET balance = CREDIT(balance, @req.amount) WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {
            min_bal: BIGINT?
        }
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE user_id == @principal.id;
    }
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

fn make_certified_sa(platform: &str, label: &str, gov: &GovernanceAuthority) -> CertifiedSuperadminSpec {
    let pk_hex = hex::encode(gov.public_key_bytes());
    let msg = canonical_superadmin_pop_bytes(platform, label, &pk_hex);
    let sig_hex = hex::encode(gov.sign_bytes(&msg));
    CertifiedSuperadminSpec {
        label: label.to_string(),
        pubkey_hex: pk_hex,
        pop_sig_hex: sig_hex,
    }
}

fn scan_dir_contains_bytes(dir: &Path, needle: &[u8]) -> Option<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return None;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(hit) = scan_dir_contains_bytes(&p, needle) {
                return Some(hit);
            }
        } else if let Ok(raw) = std::fs::read(&p) {
            if raw.windows(needle.len()).any(|w| w == needle) {
                return Some(p.display().to_string());
            }
        }
    }
    None
}

struct RawSseFrame {
    event: String,
    data: String,
}

async fn next_raw_sse(
    stream: &mut (impl futures_util::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Unpin),
    buf: &mut String,
) -> RawSseFrame {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Some(idx) = buf.find("\n\n") {
                let block = buf[..idx].to_string();
                buf.drain(..idx + 2);
                let mut ev = String::from("message");
                let mut data = Vec::new();
                for line in block.lines() {
                    if let Some(r) = line.strip_prefix("event:") {
                        ev = r.trim().to_string();
                    } else if let Some(r) = line.strip_prefix("data:") {
                        data.push(r.trim().to_string());
                    }
                }
                if !data.is_empty() {
                    return RawSseFrame {
                        event: ev,
                        data: data.join("\n"),
                    };
                }
            }
            let chunk = stream.next().await.expect("SSE ended").unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .expect("SSE frame timeout")
}

async fn pfs_post_json(
    client: &reqwest::Client,
    pfs: &ClientPfsSession,
    base_url: &str,
    path: &str,
    payload: &serde_json::Value,
    extra_headers: &[(&str, String)],
) -> (reqwest::StatusCode, serde_json::Value) {
    let raw = serde_json::to_vec(payload).unwrap();
    let enc = pfs.encrypt_request("POST", path, None, &raw).unwrap();
    let mut req = client
        .post(format!("{base_url}{path}"))
        .header(HDR_ENVELOPE_TICKET, &enc.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc.nonce_hex.as_ref().unwrap());
    for (k, v) in extra_headers {
        req = req.header(*k, v);
    }
    let resp = req.body(enc.ciphertext_body).send().await.unwrap();
    let status = resp.status();
    let nonce_opt = resp
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body_bytes = resp.bytes().await.unwrap();
    let dec = match nonce_opt {
        Some(nonce) => pfs
            .decrypt_response(status.as_u16(), &nonce, &body_bytes)
            .unwrap(),
        None => body_bytes.to_vec(),
    };
    let json = serde_json::from_slice(&dec).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_stack_all_or_nothing_pki_pfs_envelopes_encrypted_dag_and_governance_verify() {
    let platform = "aon-fintech";
    let compiled = Arc::new(HwsCompiledSchema::compile(AON_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca(platform).unwrap();
    let secret = "aon-platform-secret-2027";

    let op1 = GovernanceAuthority::generate().unwrap();
    let op2 = GovernanceAuthority::generate().unwrap();
    let op3 = GovernanceAuthority::generate().unwrap();
    let op4 = GovernanceAuthority::generate().unwrap();
    let policy = heartwood::RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            op1.public_key_bytes(),
            op2.public_key_bytes(),
            op3.public_key_bytes(),
        ],
    };

    // 0. Fail-Closed AllOrNothing Gate: refusing to boot if disk encryption key is missing!
    let bad_ident = ca
        .issue_node_identity(99, &["127.0.0.1".into(), "localhost".into()])
        .unwrap();
    let bad_app = HeartwoodApp::builder(platform)
        .rollback_multisig_policy(policy.clone())
        .all_or_nothing_security();
    let bad_cfg = NodeRuntimeConfig {
        node_id: 99,
        http_listen: "127.0.0.1:0".parse().unwrap(),
        mesh_listen: "127.0.0.1:0".parse().unwrap(),
        advertise_http: "http://127.0.0.1:1".into(),
        advertise_mesh: "127.0.0.1:2".into(),
        data_dir: dir.path().join("bad-node"),
        bootstrap_members: vec![],
        join_seed_mesh: None,
        identity: bad_ident,
        platform_secret: secret.into(),
        require_signed_blob_urls: true,
        ed25519_key_file: None,
        governance_admin_pubkey: None,
        join_governance_sig: Vec::new(),
        disk_encryption_key: None, // MISSING -> MUST FAIL CLOSED!
        sync_wal: false,
    };
    assert!(
        bad_app.start_node(bad_cfg).await.is_err(),
        "AllOrNothing must refuse to boot without disk_encryption_key"
    );

    // 1. Boot 5-node Full-Stack All-or-Nothing cluster on Unified Single HTTPS Port across 5 providers!
    let mut peers = Vec::new();
    let mut https_urls = Vec::new();
    let mut mesh_addrs = Vec::new();
    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
    }

    let mut handles = Vec::new();
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["localhost".to_string()])
            .unwrap();
        let dek = blake3::derive_key("aon-test-node-dek", format!("node-{node_id}").as_bytes());
        let app = HeartwoodApp::builder(platform)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .public_enable_tls(true)
            .allowed_cors_origins(vec!["https://vault.aon.io".into()])
            .all_or_nothing_security();

        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_urls[idx].rsplit(':').next().unwrap())
                .parse()
                .unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: dir.path().join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(dek),
            sync_wal: true,
        };
        let h = app.start_node(cfg).await.unwrap();
        assert!(h.bft.is_dag_encrypted());
        assert!(h.bft.db().storage().is_encrypted());
        handles.push(h);
    }

    for h in &mut handles {
        h.wait_ready(Duration::from_secs(10)).await.unwrap();
    }

    let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
    let pub_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // 2. All-or-Nothing Plaintext Payload Block on Unified Single HTTPS Port:
    //    Unencrypted requests to `/auth/v1/register`, `/metrics`, AND `/admin/v1/*` MUST return 403!
    for plain_path in ["/auth/v1/register", "/metrics", "/admin/v1/accounts/freeze"] {
        let res = if plain_path == "/metrics" {
            pub_client
                .get(format!("{}{plain_path}", https_urls[0]))
                .send()
                .await
                .unwrap()
        } else {
            pub_client
                .post(format!("{}{plain_path}", https_urls[0]))
                .json(&serde_json::json!({"hello": "plaintext"}))
                .send()
                .await
                .unwrap()
        };
        assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // 4. PFS X25519 + Ed25519-Pinned Handshake on Node 1 -> Stateless Encrypted Ops Across Nodes 2, 3, 4, 5!
    let (esk, hs_req) = ClientPfsSession::initiate("hs-nonce-1").unwrap();
    let hs_resp: HandshakeResponse = pub_client
        .post(format!("{}/auth/v1/pki/handshake", https_urls[0]))
        .json(&hs_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Verify MITM check catches wrong validator Ed25519 pubkey!
    let (esk_mitm, _) = ClientPfsSession::initiate("mitm").unwrap();
    assert!(
        ClientPfsSession::complete(platform, esk_mitm, &hs_req, &hs_resp, &[0xFFu8; 32]).is_err()
    );

    let pfs = ClientPfsSession::complete(
        platform,
        esk,
        &hs_req,
        &hs_resp,
        &peers[0].ed25519_pubkey,
    )
    .unwrap();

    // Verify signed `/metrics` over PFS envelope succeeds for superadmin `op1`, and fails without signature!
    let enc_m_unauth = pfs.encrypt_request("GET", "/metrics", None, b"").unwrap();
    let unauth_m = pub_client
        .get(format!("{}/metrics", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_m_unauth.ticket_hex)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_m.status(), reqwest::StatusCode::UNAUTHORIZED);

    let op1_id_hex = hex::encode(op1.public_key_bytes());
    let ts_m = current_ms();
    let m_dig = canonical_admin_request_digest("GET /metrics", &op1_id_hex, "aon-m1", ts_m, b"");
    let enc_m_ok = pfs.encrypt_request("GET", "/metrics", None, b"").unwrap();
    let ok_m = pub_client
        .get(format!("{}/metrics", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_m_ok.ticket_hex)
        .header("x-hw-admin-id", &op1_id_hex)
        .header("x-hw-nonce", "aon-m1")
        .header("x-hw-timestamp-ms", ts_m.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&m_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_m.status(), reqwest::StatusCode::OK);
    let ok_m_nonce = ok_m
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let adm_metrics = String::from_utf8(
        pfs.decrypt_response(200, &ok_m_nonce, &ok_m.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(adm_metrics.contains("heartwood_storage_encrypted_at_rest 1"));

    // 4a. Encrypted Dual-Key Registration of Alice on Node 2 (stateless ticket across nodes!)
    let alice_id = Uuid::now_v7();
    let alice_pid = alice_id.to_string();
    let alice_email = "alice-secret-pii@aon.io";
    let secret_note = "TOP_SECRET_WALLET_NOTE_778899";
    let dev_seed = [0x21u8; 32];
    let rec_seed = [0x22u8; 32];
    let dev_pk = pubkey_hex_from_seed(&dev_seed);
    let rec_pk = pubkey_hex_from_seed(&rec_seed);
    let ts1 = current_ms();
    let reg_proof = canonical_dual_key_proof_bytes(&alice_pid, "phone", &dev_pk, "paper", &rec_pk);
    let (_, dev_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "phone", "aon-reg-1", ts1, &reg_proof),
    );
    let (_, rec_sig) = sign_digest_with_seed(
        &rec_seed,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "paper", "aon-reg-1", ts1, &reg_proof),
    );
    let reg_plain = serde_json::to_vec(&serde_json::json!({
        "principal_id": alice_pid,
        "device_key_id": "phone",
        "device_pubkey": dev_pk,
        "device_sig": hex::encode(dev_sig),
        "recovery_key_id": "paper",
        "recovery_pubkey": rec_pk,
        "recovery_sig": hex::encode(rec_sig),
        "nonce": "aon-reg-1",
        "timestamp_ms": ts1,
        "principal_fields": { "email": alice_email }
    }))
    .unwrap();
    let enc_reg = pfs
        .encrypt_request("POST", "/auth/v1/register", None, &reg_plain)
        .unwrap();
    assert!(
        !enc_reg
            .ciphertext_body
            .windows(alice_email.len())
            .any(|w| w == alice_email.as_bytes()),
        "Wire request body must contain zero plaintext PII!"
    );
    let reg_http = pub_client
        .post(format!("{}/auth/v1/register", https_urls[1]))
        .header(HDR_ENVELOPE_TICKET, &enc_reg.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_reg.nonce_hex.as_ref().unwrap())
        .body(enc_reg.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reg_http.status(), reqwest::StatusCode::OK);
    let resp_nonce = reg_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let reg_ct = reg_http.bytes().await.unwrap();
    assert!(
        !reg_ct
            .windows(alice_pid.len())
            .any(|w| w == alice_pid.as_bytes()),
        "Wire response body must be AEAD-encrypted!"
    );
    let reg_dec: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &resp_nonce, &reg_ct).unwrap(),
    )
    .unwrap();
    let reg_lsn = reg_dec["commit_lsn"].as_u64().unwrap();

    // 4b. Encrypted Wallet Creation on Node 3
    let wallet_id = Uuid::now_v7();
    let create_plain = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "note": secret_note,
        "initial_balance": 5000
    }))
    .unwrap();
    let ts2 = current_ms();
    let (_, create_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest(
            "POST /api/v1/wallets/create",
            &alice_pid,
            "phone",
            "w-create-1",
            ts2,
            &create_plain,
        ),
    );
    let enc_create = pfs
        .encrypt_request("POST", "/api/v1/wallets/create", None, &create_plain)
        .unwrap();
    let create_http = pub_client
        .post(format!("{}/api/v1/wallets/create", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_create.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_create.nonce_hex.as_ref().unwrap())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "w-create-1")
        .header("x-hw-timestamp-ms", ts2.to_string())
        .header("x-hw-signature", hex::encode(create_sig))
        .body(enc_create.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(create_http.status(), reqwest::StatusCode::OK);
    let c_nonce = create_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let c_dec: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &c_nonce, &create_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let create_lsn = c_dec["commit_lsn"].as_u64().unwrap().max(reg_lsn);

    // 4c. Open Encrypted SSE Stream on Node 3, then fire Encrypted Credit on Node 4!
    let ts_sse = current_ms();
    let (_, sse_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("GET /realtime/v1/my_wallets", &alice_pid, "phone", "sse-enc-1", ts_sse, b""),
    );
    let enc_sse_req = pfs
        .encrypt_request("GET", "/realtime/v1/my_wallets", None, b"")
        .unwrap();
    let sse_http = pub_client
        .get(format!("{}/realtime/v1/my_wallets", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_sse_req.ticket_hex)
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "sse-enc-1")
        .header("x-hw-timestamp-ms", ts_sse.to_string())
        .header("x-hw-signature", hex::encode(sse_sig))
        .header("x-hw-min-lsn", create_lsn.to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        sse_http.headers().get(HDR_ENVELOPE_SSE).unwrap().to_str().unwrap(),
        "v1"
    );
    let mut sse_stream = Box::pin(sse_http.bytes_stream());
    let mut sse_buf = String::new();
    let ready_frame = next_raw_sse(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(ready_frame.event, "ready");
    assert!(ready_frame.data.contains("enc_v1"));

    // Credit +2,500 encrypted on Node 4 -> Node 3 encrypted SSE emits AEAD-sealed change frame!
    let cred_plain = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 2500
    }))
    .unwrap();
    let ts3 = current_ms();
    let (_, cred_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest(
            "POST /api/v1/wallets/credit",
            &alice_pid,
            "phone",
            "w-cred-1",
            ts3,
            &cred_plain,
        ),
    );
    let enc_cred = pfs
        .encrypt_request("POST", "/api/v1/wallets/credit", None, &cred_plain)
        .unwrap();
    let cred_http = pub_client
        .post(format!("{}/api/v1/wallets/credit", https_urls[3]))
        .header(HDR_ENVELOPE_TICKET, &enc_cred.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_cred.nonce_hex.as_ref().unwrap())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "w-cred-1")
        .header("x-hw-timestamp-ms", ts3.to_string())
        .header("x-hw-signature", hex::encode(cred_sig))
        .body(enc_cred.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(cred_http.status(), reqwest::StatusCode::OK);

    let chg_frame = next_raw_sse(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(chg_frame.event, "change");
    assert!(
        !chg_frame.data.contains(secret_note) && !chg_frame.data.contains(alice_email),
        "Encrypted SSE frame leaked plaintext over the wire!"
    );
    let dec_sse_str = pfs
        .decrypt_sse_data("/realtime/v1/my_wallets", &chg_frame.data)
        .unwrap();
    let dec_sse_json: serde_json::Value = serde_json::from_str(&dec_sse_str).unwrap();
    assert_eq!(dec_sse_json["doc"]["balance"], 7500);
    assert_eq!(dec_sse_json["doc"]["note"], secret_note);
    assert_eq!(dec_sse_json["doc"]["user"]["email"], alice_email);
    let cred_lsn = dec_sse_json["lsn"].as_u64().unwrap();

    // 4d. Encrypted Query (`x-hw-enc-query`) on Node 5!
    let ts_q = current_ms();
    let (_, q_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("GET /api/v1/wallets", &alice_pid, "phone", "q-enc-1", ts_q, b"min_bal=100"),
    );
    let enc_q = pfs
        .encrypt_request("GET", "/api/v1/wallets", Some("min_bal=100"), b"")
        .unwrap();
    let q_http = pub_client
        .get(format!("{}/api/v1/wallets", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_q.ticket_hex)
        .header(HDR_ENC_QUERY, enc_q.enc_query_header.as_ref().unwrap())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "q-enc-1")
        .header("x-hw-timestamp-ms", ts_q.to_string())
        .header("x-hw-signature", hex::encode(q_sig))
        .header("x-hw-min-lsn", cred_lsn.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(q_http.status(), reqwest::StatusCode::OK);
    let q_nonce = q_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let q_dec: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &q_nonce, &q_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(q_dec["items"][0]["balance"], 7500);

    // 5. FULL-DISK FORENSICS AUDIT: Force checkpoint & scan EVERY file under node-1/
    //    (`.hwd`, `redo.wal`, `checkpoint.manifest`, `dag/dag.wal`, `dag/dag_meta.json`)!
    handles[0].bft.db().storage().checkpoint().unwrap();
    let node1_dir = dir.path().join("node-1");
    assert_eq!(
        scan_dir_contains_bytes(&node1_dir, alice_email.as_bytes()),
        None,
        "Disk forensics found plaintext email on disk!"
    );
    assert_eq!(
        scan_dir_contains_bytes(&node1_dir, secret_note.as_bytes()),
        None,
        "Disk forensics found plaintext wallet note on disk (including dag.wal)!"
    );

    // 6. ALL 4 NEW SUPERADMIN GOVERNANCE POWERS OVER STRICT mTLS ADMIN PORT:

    // 6a. Emergency Account Freeze (`1`-of-`3` freeze severs SSE immediately; `2`-of-`3` required to unfreeze!)
    let exp = current_ms() + 60_000;
    let freeze_cert = AccountFreezeCert {
        principal_id: alice_pid.clone(),
        freeze: true,
        reason: "AI anomaly detector flagged credential stuffing".into(),
        nonce: "fz-1".into(),
        expires_at_ms: exp,
        approvals: vec![op1.sign_account_freeze_cert(
            &alice_pid,
            true,
            "AI anomaly detector flagged credential stuffing",
            "fz-1",
            exp,
        )],
    };
    let (fz_status, fz_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/accounts/freeze",
        &serde_json::json!({ "cert": freeze_cert }),
        &[],
    )
    .await;
    assert_eq!(fz_status, reqwest::StatusCode::OK);
    let fz_lsn = fz_resp["commit_lsn"].as_u64().unwrap();

    // Open SSE stream on Node 3 MUST immediately receive `event: frozen`!
    let frozen_sse = next_raw_sse(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(frozen_sse.event, "frozen");

    // Alice's signed query on Node 5 MUST now be blocked while frozen!
    for h in &handles {
        h.bft.db().wait_for_lsn(fz_lsn, Duration::from_secs(5)).await.unwrap();
    }
    let ts_qf = current_ms();
    let (_, qf_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("GET /api/v1/wallets", &alice_pid, "phone", "q-while-frozen", ts_qf, b""),
    );
    let enc_qf = pfs
        .encrypt_request("GET", "/api/v1/wallets", None, b"")
        .unwrap();
    let qf_status = pub_client
        .get(format!("{}/api/v1/wallets", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_qf.ticket_hex)
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "q-while-frozen")
        .header("x-hw-timestamp-ms", ts_qf.to_string())
        .header("x-hw-signature", hex::encode(qf_sig))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(qf_status, reqwest::StatusCode::UNAUTHORIZED);

    // 1-of-3 unfreeze MUST be rejected (403); 2-of-3 unfreeze succeeds!
    let unfreeze_1of3 = AccountFreezeCert {
        principal_id: alice_pid.clone(),
        freeze: false,
        reason: "Cleared by security team".into(),
        nonce: "ufz-bad".into(),
        expires_at_ms: exp,
        approvals: vec![op1.sign_account_freeze_cert(
            &alice_pid,
            false,
            "Cleared by security team",
            "ufz-bad",
            exp,
        )],
    };
    let (ufz_bad_status, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/accounts/freeze",
        &serde_json::json!({ "cert": unfreeze_1of3 }),
        &[],
    )
    .await;
    assert_eq!(ufz_bad_status, reqwest::StatusCode::FORBIDDEN);

    let unfreeze_2of3 = AccountFreezeCert {
        principal_id: alice_pid.clone(),
        freeze: false,
        reason: "Cleared by security team".into(),
        nonce: "ufz-ok".into(),
        expires_at_ms: exp,
        approvals: vec![
            op1.sign_account_freeze_cert(&alice_pid, false, "Cleared by security team", "ufz-ok", exp),
            op2.sign_account_freeze_cert(&alice_pid, false, "Cleared by security team", "ufz-ok", exp),
        ],
    };
    let (ufz_ok_status, ufz_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/accounts/freeze",
        &serde_json::json!({ "cert": unfreeze_2of3 }),
        &[],
    )
    .await;
    assert_eq!(ufz_ok_status, reqwest::StatusCode::OK);
    let ufz_lsn = ufz_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(ufz_lsn, Duration::from_secs(5)).await.unwrap();
    }

    // 6b. Destructive DDL Gate (`DROP TABLE` blocked directly, succeeds with 2-of-3 DestructiveDdlCert!)
    let scratch_rec = handles[0]
        .context
        .sql_write(
            "CREATE TABLE scratch_tmp (id TEXT PRIMARY KEY, v TEXT NOT NULL) WITH HISTORY;",
            SqlParams::new(),
        )
        .await
        .unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(scratch_rec.lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }
    assert!(
        handles[0]
            .context
            .sql_write("DROP TABLE scratch_tmp;", SqlParams::new())
            .await
            .is_err(),
        "Uncertified DROP TABLE must be rejected when governance is active!"
    );
    let head_before_drop = handles[0].bft.ensure_linearizable_lsn().await.unwrap();
    let drop_sql = "DROP TABLE scratch_tmp;";
    let ddl_cert = DestructiveDdlCert {
        sql: drop_sql.into(),
        expected_head_lsn: head_before_drop,
        reason: "Contract-phase cleanup of scratch_tmp".into(),
        nonce: "ddl-drop-1".into(),
        expires_at_ms: exp,
        approvals: vec![
            op1.sign_destructive_ddl_cert(
                drop_sql,
                head_before_drop,
                "Contract-phase cleanup of scratch_tmp",
                "ddl-drop-1",
                exp,
            ),
            op3.sign_destructive_ddl_cert(
                drop_sql,
                head_before_drop,
                "Contract-phase cleanup of scratch_tmp",
                "ddl-drop-1",
                exp,
            ),
        ],
    };
    let (ddl_st, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[2],
        "/admin/v1/ddl/destructive",
        &serde_json::json!({ "cert": ddl_cert }),
        &[],
    )
    .await;
    assert_eq!(ddl_st, reqwest::StatusCode::OK);

    // 6c. Live Runtime Policy Update (dynamically allow CORS origin `https://partner.aon.io` across all 5 nodes!)
    assert_eq!(
        pub_client
            .request(
                reqwest::Method::OPTIONS,
                format!("{}/schema/contract.json", https_urls[3])
            )
            .header("origin", "https://partner.aon.io")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let new_origins = vec![
        "https://vault.aon.io".to_string(),
        "https://partner.aon.io".to_string(),
    ];
    let pol_cert = RuntimePolicyCert {
        epoch: 1,
        allowed_cors_origins: new_origins.clone(),
        public_rate_limit_rps: Some(500),
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        reason: "Onboard partner portal origin".into(),
        nonce: "pol-1".into(),
        expires_at_ms: exp,
        approvals: vec![
            op2.sign_runtime_policy_cert(
                1,
                &new_origins,
                Some(500),
                false,
                true,
                "Onboard partner portal origin",
                "pol-1",
                exp,
            ),
            op3.sign_runtime_policy_cert(
                1,
                &new_origins,
                Some(500),
                false,
                true,
                "Onboard partner portal origin",
                "pol-1",
                exp,
            ),
        ],
    };
    let (pol_st, pol_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/policy/update",
        &serde_json::json!({ "cert": pol_cert }),
        &[],
    )
    .await;
    assert_eq!(pol_st, reqwest::StatusCode::OK);
    let pol_lsn = pol_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(pol_lsn, Duration::from_secs(5)).await.unwrap();
    }
    assert_eq!(
        pub_client
            .request(
                reqwest::Method::OPTIONS,
                format!("{}/schema/contract.json", https_urls[3])
            )
            .header("origin", "https://partner.aon.io")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::NO_CONTENT
    );

    // 6d. Live Superadmin Rotation (evict op1, add op4 with PoP) + Live Local Disk DEK Rotation!
    let new_sa_specs = vec![
        make_certified_sa(platform, "op2", &op2),
        make_certified_sa(platform, "op3", &op3),
        make_certified_sa(platform, "op4", &op4),
    ];
    let rot_sa_cert = RotateSuperadminsCert {
        epoch: 1,
        platform: platform.into(),
        new_threshold: 2,
        new_superadmins: new_sa_specs.clone(),
        reason: "Offboard op1 and onboard op4 hardware token".into(),
        nonce: "rot-sa-1".into(),
        expires_at_ms: exp,
        approvals: vec![
            op1.sign_rotate_superadmins_cert(
                1,
                platform,
                2,
                &new_sa_specs,
                "Offboard op1 and onboard op4 hardware token",
                "rot-sa-1",
                exp,
            ),
            op2.sign_rotate_superadmins_cert(
                1,
                platform,
                2,
                &new_sa_specs,
                "Offboard op1 and onboard op4 hardware token",
                "rot-sa-1",
                exp,
            ),
        ],
    };
    let (rot_st, rot_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/governance/rotate-superadmins",
        &serde_json::json!({ "cert": rot_sa_cert }),
        &[],
    )
    .await;
    assert_eq!(rot_st, reqwest::StatusCode::OK);
    let rot_lsn = rot_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(rot_lsn, Duration::from_secs(5)).await.unwrap();
    }

    // Rotate Node 1's local ChaCha20-Poly1305 disk DEK:
    // - Evicted `op1` + `op2` MUST be rejected (403)!
    // - New quorum `op3` + `op4` SUCCEEDS (200) and re-encrypts `.hwd`, `redo.wal`, `checkpoint.manifest`, `dag.wal`, `dag_meta.json`!
    let rotated_dek = [0xE7u8; 32];
    let rotated_dek_b3 = blake3::hash(&rotated_dek).to_hex().to_string();
    let bad_dek_cert = RotateNodeDekCert {
        node_id: 1,
        new_dek_blake3_hex: rotated_dek_b3.clone(),
        reason: "Quarterly DEK rotation".into(),
        nonce: "dek-bad-op1".into(),
        expires_at_ms: exp,
        approvals: vec![
            op1.sign_rotate_dek_cert(1, &rotated_dek_b3, "Quarterly DEK rotation", "dek-bad-op1", exp),
            op2.sign_rotate_dek_cert(1, &rotated_dek_b3, "Quarterly DEK rotation", "dek-bad-op1", exp),
        ],
    };
    let (bad_dek_st, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/storage/rotate-dek",
        &serde_json::json!({
            "cert": bad_dek_cert,
            "new_dek_hex": hex::encode(rotated_dek)
        }),
        &[],
    )
    .await;
    assert_eq!(bad_dek_st, reqwest::StatusCode::FORBIDDEN);

    let good_dek_cert = RotateNodeDekCert {
        node_id: 1,
        new_dek_blake3_hex: rotated_dek_b3.clone(),
        reason: "Quarterly DEK rotation".into(),
        nonce: "dek-ok-op34".into(),
        expires_at_ms: exp,
        approvals: vec![
            op3.sign_rotate_dek_cert(1, &rotated_dek_b3, "Quarterly DEK rotation", "dek-ok-op34", exp),
            op4.sign_rotate_dek_cert(1, &rotated_dek_b3, "Quarterly DEK rotation", "dek-ok-op34", exp),
        ],
    };
    let (good_dek_st, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/storage/rotate-dek",
        &serde_json::json!({
            "cert": good_dek_cert,
            "new_dek_hex": hex::encode(rotated_dek)
        }),
        &[],
    )
    .await;
    assert_eq!(good_dek_st, reqwest::StatusCode::OK);

    // Confirm Node 1 still serves encrypted queries after live DEK re-encryption and has zero plaintext on disk!
    assert_eq!(
        scan_dir_contains_bytes(&node1_dir, secret_note.as_bytes()),
        None
    );
    let ts_q2 = current_ms();
    let (_, q2_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("GET /api/v1/wallets", &alice_pid, "phone", "q-after-dek", ts_q2, b""),
    );
    let enc_q2 = pfs
        .encrypt_request("GET", "/api/v1/wallets", None, b"")
        .unwrap();
    let q2_http = pub_client
        .get(format!("{}/api/v1/wallets", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_q2.ticket_hex)
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "q-after-dek")
        .header("x-hw-timestamp-ms", ts_q2.to_string())
        .header("x-hw-signature", hex::encode(q2_sig))
        .send()
        .await
        .unwrap();
    assert_eq!(q2_http.status(), reqwest::StatusCode::OK);
    let q2_nonce = q2_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let q2_dec: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &q2_nonce, &q2_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(q2_dec["items"][0]["balance"], 7500);

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}

const E2EE_AON_HWS: &str = r#"
    schema aon_zk_vault v1;

    principal User {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee
    } with history;

    entity VaultRecord {
        id: UUID @pk @default(uuid_v7),
        user_id: UUID @owner(User.id) @index,
        category: TEXT,
        secret_memo: TEXT @e2ee,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection VaultRecordDoc on VaultRecord {
        id,
        category,
        secret_memo,
        balance,
        user: User { email, tax_id }
    }

    endpoint POST "/api/v1/vault/create" {
        auth: principal
        request {
            record_id: UUID,
            category: TEXT,
            secret_memo: TEXT @e2ee,
            initial_balance: BIGINT @validate(range: 0..=1_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO VaultRecord (id, user_id, category, secret_memo, balance)
                VALUES (@req.record_id, @principal.id, @req.category, @req.secret_memo, @req.initial_balance);
        }
    }

    endpoint GET "/api/v1/vault/records" {
        auth: principal
        request {}
        response {
            items: list<VaultRecordDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM VaultRecord WHERE user_id == @principal.id;
    }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_e2ee_zero_knowledge_columns_dual_key_udk_recovery_and_multi_provider_isolation_verify() {
    use heartwood::heartwood_schema::{DevicePairingReceiver, UserDataKey};

    let platform = "aon-zk-vault";
    let compiled = Arc::new(HwsCompiledSchema::compile(E2EE_AON_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca(platform).unwrap();
    let secret = "aon-zk-multi-provider-secret-2027";

    let op1 = GovernanceAuthority::generate().unwrap();
    let op2 = GovernanceAuthority::generate().unwrap();
    let op3 = GovernanceAuthority::generate().unwrap();
    let policy = heartwood::RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            op1.public_key_bytes(),
            op2.public_key_bytes(),
            op3.public_key_bytes(),
        ],
    };

    // 1. Multi-Provider Isolation Fail-Closed Gate:
    //    In a 5-node BFT cluster (f = 1), placing 2 nodes on "aws" MUST refuse to boot!
    let colocated_peers: Vec<ClusterPeer> = ["aws", "aws", "azure", "hetzner", "oci"]
        .iter()
        .enumerate()
        .map(|(idx, dom)| {
            let id = (idx + 1) as u64;
            ClusterPeer {
                node_id: id,
                mesh_addr: format!("127.0.0.1:{}", free_port()),
                http_addr: format!("https://localhost:{}", free_port()),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), id),
                failure_domain: (*dom).to_string(),
            }
        })
        .collect();
    let bad_mp_ident = ca
        .issue_node_identity(1, &["localhost".to_string()])
        .unwrap();
    let bad_mp_app = HeartwoodApp::builder(platform)
        .rollback_multisig_policy(policy.clone())
        .all_or_nothing_security();
    let bad_mp_cfg = NodeRuntimeConfig {
        node_id: 1,
        http_listen: "127.0.0.1:0".parse().unwrap(),
        mesh_listen: "127.0.0.1:0".parse().unwrap(),
        advertise_http: colocated_peers[0].http_addr.clone(),
        advertise_mesh: colocated_peers[0].mesh_addr.clone(),
        data_dir: dir.path().join("colocated-reject"),
        bootstrap_members: colocated_peers,
        join_seed_mesh: None,
        identity: bad_mp_ident,
        platform_secret: secret.into(),
        require_signed_blob_urls: true,
        ed25519_key_file: None,
        governance_admin_pubkey: None,
        join_governance_sig: Vec::new(),
        disk_encryption_key: Some([0x77u8; 32]),
        sync_wal: false,
    };
    assert!(
        bad_mp_app.start_node(bad_mp_cfg).await.is_err(),
        "AllOrNothing 5-node cluster (f=1) must refuse to boot when 2 validators share provider 'aws'"
    );

    // 2. Boot 5-node cluster across 5 independent cloud/host providers: aws, gcp, azure, hetzner, oci!
    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::new();
    let mut https_urls = Vec::new();
    let mut mesh_addrs = Vec::new();
    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
    }

    let mut handles = Vec::new();
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["localhost".to_string()])
            .unwrap();
        let dek = blake3::derive_key("zk-e2ee-node-dek", format!("node-{node_id}").as_bytes());
        let app = HeartwoodApp::builder(platform)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .public_enable_tls(true)
            .all_or_nothing_security();
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_urls[idx].rsplit(':').next().unwrap())
                .parse()
                .unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: dir.path().join(format!("zk-node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(dek),
            sync_wal: false,
        };
        handles.push(app.start_node(cfg).await.unwrap());
    }
    for h in &mut handles {
        h.wait_ready(Duration::from_secs(10)).await.unwrap();
    }

    let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
    let pub_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // Establish PFS X25519 envelope session against Node 1 (aws)
    let (esk, hs_req) = ClientPfsSession::initiate("zk-hs-1").unwrap();
    let hs_resp: HandshakeResponse = pub_client
        .post(format!("{}/auth/v1/pki/handshake", https_urls[0]))
        .json(&hs_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pfs = ClientPfsSession::complete(
        platform,
        esk,
        &hs_req,
        &hs_resp,
        &peers[0].ed25519_pubkey,
    )
    .unwrap();

    // 3. Generate Alice's dual Ed25519 keys + client-side 32-byte UserDataKey (UDK)
    let alice_pid = Uuid::now_v7().to_string();
    let phone_seed = [0x31u8; 32];
    let paper_seed = [0x32u8; 32];
    let phone_pk = pubkey_hex_from_seed(&phone_seed);
    let paper_pk = pubkey_hex_from_seed(&paper_seed);
    let alice_udk = UserDataKey::generate().unwrap();
    let phone_wrapped_udk = alice_udk
        .wrap_for_seed(&alice_pid, "phone", &phone_seed)
        .unwrap();
    let paper_wrapped_udk = alice_udk
        .wrap_for_seed(&alice_pid, "paper", &paper_seed)
        .unwrap();

    let raw_tax_id = "SSN-999-88-7777-TOP-SECRET";
    let raw_memo = "SWISS-VAULT-SEED-ALPHA-2027";
    let enc_tax_id = alice_udk
        .encrypt_column_str(&alice_pid, "user", "tax_id", raw_tax_id)
        .unwrap();
    let enc_memo = alice_udk
        .encrypt_column_str(&alice_pid, "vault_record", "secret_memo", raw_memo)
        .unwrap();

    // 3a. Registering WITHOUT wrapped_udk OR with PLAINTEXT tax_id MUST be rejected (400)!
    for (bad_nonce, bad_tax, include_udk) in [
        ("reg-no-udk", enc_tax_id.as_str(), false),
        ("reg-plain-tax", raw_tax_id, true),
    ] {
        let ts_bad = current_ms();
        let proof = canonical_dual_key_proof_bytes(&alice_pid, "phone", &phone_pk, "paper", &paper_pk);
        let (_, d_sig) = sign_digest_with_seed(
            &phone_seed,
            &canonical_request_digest("POST /auth/v1/register", &alice_pid, "phone", bad_nonce, ts_bad, &proof),
        );
        let (_, r_sig) = sign_digest_with_seed(
            &paper_seed,
            &canonical_request_digest("POST /auth/v1/register", &alice_pid, "paper", bad_nonce, ts_bad, &proof),
        );
        let mut body = serde_json::json!({
            "principal_id": alice_pid,
            "device_key_id": "phone",
            "device_pubkey": phone_pk,
            "device_sig": hex::encode(d_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": paper_pk,
            "recovery_sig": hex::encode(r_sig),
            "nonce": bad_nonce,
            "timestamp_ms": ts_bad,
            "principal_fields": {
                "email": "alice@zkvault.io",
                "tax_id": bad_tax
            }
        });
        if include_udk {
            body["device_wrapped_udk"] = serde_json::json!(phone_wrapped_udk);
            body["recovery_wrapped_udk"] = serde_json::json!(paper_wrapped_udk);
        }
        let enc_req = pfs
            .encrypt_request("POST", "/auth/v1/register", None, &serde_json::to_vec(&body).unwrap())
            .unwrap();
        let res = pub_client
            .post(format!("{}/auth/v1/register", https_urls[0]))
            .header(HDR_ENVELOPE_TICKET, &enc_req.ticket_hex)
            .header(HDR_ENVELOPE_NONCE, enc_req.nonce_hex.as_ref().unwrap())
            .body(enc_req.ciphertext_body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    // 3b. Valid zero-knowledge registration with dual wrapped UDKs + @e2ee tax_id succeeds on Node 1 (aws)!
    let ts_reg = current_ms();
    let reg_proof = canonical_dual_key_proof_bytes(&alice_pid, "phone", &phone_pk, "paper", &paper_pk);
    let (_, d_sig) = sign_digest_with_seed(
        &phone_seed,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "phone", "reg-ok", ts_reg, &reg_proof),
    );
    let (_, r_sig) = sign_digest_with_seed(
        &paper_seed,
        &canonical_request_digest("POST /auth/v1/register", &alice_pid, "paper", "reg-ok", ts_reg, &reg_proof),
    );
    let reg_body = serde_json::to_vec(&serde_json::json!({
        "principal_id": alice_pid,
        "device_key_id": "phone",
        "device_pubkey": phone_pk,
        "device_wrapped_udk": phone_wrapped_udk,
        "device_sig": hex::encode(d_sig),
        "recovery_key_id": "paper",
        "recovery_pubkey": paper_pk,
        "recovery_wrapped_udk": paper_wrapped_udk,
        "recovery_sig": hex::encode(r_sig),
        "nonce": "reg-ok",
        "timestamp_ms": ts_reg,
        "principal_fields": {
            "email": "alice@zkvault.io",
            "tax_id": enc_tax_id
        }
    }))
    .unwrap();
    let enc_reg = pfs
        .encrypt_request("POST", "/auth/v1/register", None, &reg_body)
        .unwrap();
    let reg_http = pub_client
        .post(format!("{}/auth/v1/register", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_reg.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_reg.nonce_hex.as_ref().unwrap())
        .body(enc_reg.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reg_http.status(), reqwest::StatusCode::OK);

    // 4. Create VaultRecord on Node 3 (azure):
    //    - Plaintext `secret_memo` is rejected (400) at HTTP ingress AND rejected at raw SQL engine level!
    let rec_id = Uuid::now_v7();
    assert!(
        handles[2]
            .context
            .sql_write(
                "INSERT INTO vault_record (id, user_id, category, secret_memo, balance) VALUES ($1, $2, 'treasury', $3, 100)",
                SqlParams::new()
                    .push(rec_id)
                    .push(Uuid::parse_str(&alice_pid).unwrap())
                    .push(raw_memo),
            )
            .await
            .is_err(),
        "SQL engine itself must block raw plaintext writes into an E2EE column"
    );

    let create_body = serde_json::to_vec(&serde_json::json!({
        "record_id": rec_id,
        "category": "treasury",
        "secret_memo": enc_memo,
        "initial_balance": 25_000
    }))
    .unwrap();
    let ts_c = current_ms();
    let (_, c_sig) = sign_digest_with_seed(
        &phone_seed,
        &canonical_request_digest(
            "POST /api/v1/vault/create",
            &alice_pid,
            "phone",
            "vault-c1",
            ts_c,
            &create_body,
        ),
    );
    let enc_c = pfs
        .encrypt_request("POST", "/api/v1/vault/create", None, &create_body)
        .unwrap();
    let c_http = pub_client
        .post(format!("{}/api/v1/vault/create", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_c.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_c.nonce_hex.as_ref().unwrap())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "vault-c1")
        .header("x-hw-timestamp-ms", ts_c.to_string())
        .header("x-hw-signature", hex::encode(c_sig))
        .body(enc_c.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(c_http.status(), reqwest::StatusCode::OK);
    let c_nonce = c_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let c_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &c_nonce, &c_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let vault_lsn = c_json["commit_lsn"].as_u64().unwrap();

    // 5. Compromised-Host Memory Proof on Node 2 (gcp):
    //    Even a `root` attacker dumping decrypted live B+Tree tuples in DBMS RAM sees ONLY `hw_e2ee_v1:...`!
    handles[1]
        .bft
        .db()
        .wait_for_lsn(vault_lsn, Duration::from_secs(5))
        .await
        .unwrap();
    let (_, raw_ram_rs) = handles[1]
        .bft
        .db()
        .query_sql("SELECT secret_memo, balance FROM vault_record", &SqlParams::new())
        .unwrap();
    let ram_row = &raw_ram_rs.to_json_rows()[0];
    let ram_memo = ram_row["secret_memo"].as_str().unwrap();
    assert!(ram_memo.starts_with("hw_e2ee_v1:"));
    assert!(!ram_memo.contains(raw_memo));
    assert_eq!(ram_row["balance"], 25_000);
    assert_eq!(
        scan_dir_contains_bytes(&dir.path().join("zk-node-2"), raw_memo.as_bytes()),
        None
    );
    assert_eq!(
        scan_dir_contains_bytes(&dir.path().join("zk-node-2"), raw_tax_id.as_bytes()),
        None
    );

    // 6. Cross-Device X25519 Pairing (`POST /auth/v1/keys/add` on Node 4 / hetzner):
    //    `phone` provisions `tablet` without ever touching `tablet`'s private Ed25519 seed!
    let tablet_seed = [0x33u8; 32];
    let tablet_pk = pubkey_hex_from_seed(&tablet_seed);
    let tablet_pairing = DevicePairingReceiver::generate("tablet").unwrap();
    let sealed_for_tablet = alice_udk
        .seal_for_device_x25519(&alice_pid, "tablet", &tablet_pairing.x25519_pubkey_bytes())
        .unwrap();
    let add_body = serde_json::to_vec(&serde_json::json!({
        "new_key_id": "tablet",
        "new_pubkey": tablet_pk,
        "key_role": "device",
        "label": "Alice iPad",
        "wrapped_udk": sealed_for_tablet
    }))
    .unwrap();
    let ts_add = current_ms();
    let (_, add_sig) = sign_digest_with_seed(
        &phone_seed,
        &canonical_request_digest(
            "POST /auth/v1/keys/add",
            &alice_pid,
            "phone",
            "add-tablet-1",
            ts_add,
            &add_body,
        ),
    );
    let enc_add = pfs
        .encrypt_request("POST", "/auth/v1/keys/add", None, &add_body)
        .unwrap();
    let add_http = pub_client
        .post(format!("{}/auth/v1/keys/add", https_urls[3]))
        .header(HDR_ENVELOPE_TICKET, &enc_add.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_add.nonce_hex.as_ref().unwrap())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "add-tablet-1")
        .header("x-hw-timestamp-ms", ts_add.to_string())
        .header("x-hw-signature", hex::encode(add_sig))
        .body(enc_add.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(add_http.status(), reqwest::StatusCode::OK);
    let add_nonce = add_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let add_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &add_nonce, &add_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let add_lsn = add_json["commit_lsn"].as_u64().unwrap();

    // 7. Lost-Phone Recovery on Node 5 (oci) using ONLY offline `paper` recovery seed + tablet unseal!
    let ts_keys = current_ms();
    let (_, keys_sig) = sign_digest_with_seed(
        &paper_seed,
        &canonical_request_digest("GET /auth/v1/keys", &alice_pid, "paper", "fetch-udk-1", ts_keys, b""),
    );
    let enc_keys = pfs
        .encrypt_request("GET", "/auth/v1/keys", None, b"")
        .unwrap();
    let keys_http = pub_client
        .get(format!("{}/auth/v1/keys", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_keys.ticket_hex)
        .header("x-hw-min-lsn", add_lsn.to_string())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "paper")
        .header("x-hw-nonce", "fetch-udk-1")
        .header("x-hw-timestamp-ms", ts_keys.to_string())
        .header("x-hw-signature", hex::encode(keys_sig))
        .send()
        .await
        .unwrap();
    assert_eq!(keys_http.status(), reqwest::StatusCode::OK);
    let keys_nonce = keys_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let keys_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &keys_nonce, &keys_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let key_rows = keys_json["keys"].as_array().unwrap();
    assert_eq!(key_rows.len(), 3);

    let fetched_paper_wrap = key_rows
        .iter()
        .find(|r| r["key_id"] == "paper")
        .unwrap()["wrapped_udk"]
        .as_str()
        .unwrap();
    let fetched_tablet_wrap = key_rows
        .iter()
        .find(|r| r["key_id"] == "tablet")
        .unwrap()["wrapped_udk"]
        .as_str()
        .unwrap();

    let recovered_udk =
        UserDataKey::unwrap_with_seed(fetched_paper_wrap, &alice_pid, "paper", &paper_seed)
            .unwrap();
    let tablet_udk = tablet_pairing
        .open_sealed_udk(&alice_pid, fetched_tablet_wrap)
        .unwrap();
    assert_eq!(recovered_udk, alice_udk);
    assert_eq!(tablet_udk, alice_udk);

    // Fetch encrypted VaultRecordDoc projection from Node 5 (oci) and decrypt client-side with recovered UDK!
    let ts_q = current_ms();
    let (_, q_sig) = sign_digest_with_seed(
        &paper_seed,
        &canonical_request_digest(
            "GET /api/v1/vault/records",
            &alice_pid,
            "paper",
            "q-vault-1",
            ts_q,
            b"",
        ),
    );
    let enc_q = pfs
        .encrypt_request("GET", "/api/v1/vault/records", None, b"")
        .unwrap();
    let q_http = pub_client
        .get(format!("{}/api/v1/vault/records", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_q.ticket_hex)
        .header("x-hw-min-lsn", add_lsn.to_string())
        .header("x-hw-principal-id", &alice_pid)
        .header("x-hw-key-id", "paper")
        .header("x-hw-nonce", "q-vault-1")
        .header("x-hw-timestamp-ms", ts_q.to_string())
        .header("x-hw-signature", hex::encode(q_sig))
        .send()
        .await
        .unwrap();
    assert_eq!(q_http.status(), reqwest::StatusCode::OK);
    let q_nonce = q_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let q_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &q_nonce, &q_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let item = &q_json["items"][0];
    let server_memo_ct = item["secret_memo"].as_str().unwrap();
    let server_tax_ct = item["user"]["tax_id"].as_str().unwrap();
    assert_eq!(
        recovered_udk
            .decrypt_column_str(&alice_pid, "vault_record", "secret_memo", server_memo_ct)
            .unwrap(),
        raw_memo
    );
    assert_eq!(
        tablet_udk
            .decrypt_column_str(&alice_pid, "user", "tax_id", server_tax_ct)
            .unwrap(),
        raw_tax_id
    );
    // Cross-column ciphertext swap attempt MUST fail AEAD AAD authentication!
    assert!(
        recovered_udk
            .decrypt_column_str(&alice_pid, "vault_record", "secret_memo", server_tax_ct)
            .is_err()
    );

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}

const MULTI_ROLE_KYC_HWS: &str = r#"
    schema multi_role_kyc_aon v1;

    role kyc_admin {
        permissions: ["kyc:read", "kyc:approve", "kyc:decrypt"]
    }

    role support_admin {
        permissions: ["tickets:read"]
    }

    principal User {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
        private_diary: TEXT @e2ee,
        kyc_status: TEXT @default("PENDING"),
        reviewed_by: TEXT?
    } with history;

    projection KycUserDoc on User {
        id,
        email,
        tax_id,
        private_diary,
        kyc_status,
        reviewed_by
    }

    endpoint GET "/api/v1/admin/kyc/queue" {
        auth: admin(perm: "kyc:read")
        request {}
        response {
            items: list<KycUserDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM User;
    }

    endpoint POST "/api/v1/admin/kyc/approve" {
        auth: admin(perm: "kyc:approve")
        request {
            user_id: UUID
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            UPDATE User SET kyc_status = 'APPROVED', reviewed_by = @admin.id WHERE id == @req.user_id;
        }
    }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_unified_port_multi_role_admins_kyc_vs_superadmin_decryption_and_velocity_circuit_breaker_verify() {
    use std::collections::BTreeMap;
    use heartwood::heartwood_schema::{
        UserDataKey, decrypt_scoped_column_str_with_scope_key,
        derive_admin_x25519_keypair_from_seed, generate_x25519_keypair, open_role_secret_as_admin,
        open_subrole_secret_with_superadmin_role, open_user_scope_grant_with_role_secret,
        seal_role_secret_for_admin, seal_subrole_secret_for_superadmin_role,
    };

    let platform = "multi-role-kyc-aon";
    let compiled = Arc::new(HwsCompiledSchema::compile(MULTI_ROLE_KYC_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca(platform).unwrap();
    let secret = "multi-role-kyc-secret-2027";

    let op1 = GovernanceAuthority::generate().unwrap();
    let op2 = GovernanceAuthority::generate().unwrap();
    let op3 = GovernanceAuthority::generate().unwrap();
    let policy = heartwood::RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            op1.public_key_bytes(),
            op2.public_key_bytes(),
            op3.public_key_bytes(),
        ],
    };

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::new();
    let mut https_urls = Vec::new();
    let mut mesh_addrs = Vec::new();
    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
    }

    let mut handles = Vec::new();
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["localhost".to_string()])
            .unwrap();
        let dek = blake3::derive_key("mr-kyc-node-dek", format!("node-{node_id}").as_bytes());
        let app = HeartwoodApp::builder(platform)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .public_enable_tls(true)
            .all_or_nothing_security();
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_urls[idx].rsplit(':').next().unwrap())
                .parse()
                .unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: dir.path().join(format!("mr-node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(dek),
            sync_wal: false,
        };
        handles.push(app.start_node(cfg).await.unwrap());
    }
    for h in &mut handles {
        h.wait_ready(Duration::from_secs(10)).await.unwrap();
    }

    let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
    let pub_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    let (esk, hs_req) = ClientPfsSession::initiate("mr-hs-1").unwrap();
    let hs_resp: HandshakeResponse = pub_client
        .post(format!("{}/auth/v1/pki/handshake", https_urls[0]))
        .json(&hs_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pfs = ClientPfsSession::complete(
        platform,
        esk,
        &hs_req,
        &hs_resp,
        &peers[0].ed25519_pubkey,
    )
    .unwrap();

    // 1. M-of-N (2-of-3) Superadmin RBAC Setup on Unified Single Port:
    //    - Provision `superadmin` role encryption key (wrapped to `superadmin-1` == `op1`)
    //    - Provision `kyc_admin` role encryption key (wrapped to `superadmin` role!)
    //    - Onboard `kyc_bob` with MULTIPLE roles `["kyc_admin", "support_admin"]` + fine-grained
    //      direct permission `["ops:metrics"]` and velocity cap `max_decrypt_grants_per_min = 2`!
    //    - Onboard `support_carol` with ONLY `["support_admin"]`!
    let exp = current_ms() + 120_000;
    let (super_role_sec, super_role_pub) = generate_x25519_keypair().unwrap();
    let (kyc_role_sec, kyc_role_pub) = generate_x25519_keypair().unwrap();
    let (_, support_role_pub) = generate_x25519_keypair().unwrap();

    let (op1_x_sec, op1_x_pub) = derive_admin_x25519_keypair_from_seed(&op1.seed_bytes());
    let mut super_wrapped_admins = BTreeMap::new();
    super_wrapped_admins.insert(
        "superadmin-1".to_string(),
        seal_role_secret_for_admin("superadmin", 1, "superadmin-1", &super_role_sec, &op1_x_pub)
            .unwrap(),
    );
    let mut super_role_cert = UpsertAdminRoleCert {
        role_name: "superadmin".into(),
        permissions: vec!["*".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(super_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: super_wrapped_admins,
        reason: "Initialize superadmin encryption key".into(),
        nonce: "role-super-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    super_role_cert
        .approvals
        .push(op1.sign_upsert_admin_role_cert(&super_role_cert));
    // 1-of-3 superadmin attempt MUST be rejected (403)!
    let (st_1of3, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/rbac/roles/upsert",
        &serde_json::json!({ "cert": super_role_cert }),
        &[],
    )
    .await;
    assert_eq!(st_1of3, reqwest::StatusCode::FORBIDDEN);

    super_role_cert
        .approvals
        .push(op2.sign_upsert_admin_role_cert(&super_role_cert));
    let (st_sup_ok, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/rbac/roles/upsert",
        &serde_json::json!({ "cert": super_role_cert }),
        &[],
    )
    .await;
    assert_eq!(st_sup_ok, reqwest::StatusCode::OK);

    let kyc_wrapped_for_super = seal_subrole_secret_for_superadmin_role(
        "kyc_admin",
        1,
        1,
        &kyc_role_sec,
        &super_role_pub,
    )
    .unwrap();
    let mut kyc_role_cert = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec![
            "kyc:read".into(),
            "kyc:approve".into(),
            "kyc:decrypt".into(),
        ],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(kyc_role_pub),
        wrapped_for_superadmin_role: Some(kyc_wrapped_for_super),
        wrapped_for_admins: BTreeMap::new(),
        reason: "Provision kyc_admin role".into(),
        nonce: "role-kyc-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    kyc_role_cert
        .approvals
        .push(op1.sign_upsert_admin_role_cert(&kyc_role_cert));
    kyc_role_cert
        .approvals
        .push(op3.sign_upsert_admin_role_cert(&kyc_role_cert));
    let (st_kyc_ok, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/rbac/roles/upsert",
        &serde_json::json!({ "cert": kyc_role_cert }),
        &[],
    )
    .await;
    assert_eq!(st_kyc_ok, reqwest::StatusCode::OK);

    let mut sup_role_cert = UpsertAdminRoleCert {
        role_name: "support_admin".into(),
        permissions: vec!["tickets:read".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(support_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Provision support_admin role".into(),
        nonce: "role-support-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    sup_role_cert
        .approvals
        .push(op2.sign_upsert_admin_role_cert(&sup_role_cert));
    sup_role_cert
        .approvals
        .push(op3.sign_upsert_admin_role_cert(&sup_role_cert));
    let (st_s_ok, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[2],
        "/admin/v1/rbac/roles/upsert",
        &serde_json::json!({ "cert": sup_role_cert }),
        &[],
    )
    .await;
    assert_eq!(st_s_ok, reqwest::StatusCode::OK);

    // Onboard `kyc_bob` (multi-role: `["kyc_admin", "support_admin"]` + fine-grained `["ops:metrics"]`, cap = 2/min)
    let bob_seed = [0xB1u8; 32];
    let bob_gov = GovernanceAuthority::from_seed_bytes(&bob_seed).unwrap();
    let bob_ed_hex = hex::encode(bob_gov.public_key_bytes());
    let (bob_x_sec, bob_x_pub) = derive_admin_x25519_keypair_from_seed(&bob_seed);
    let bob_x_hex = hex::encode(bob_x_pub);
    let bob_pop = hex::encode(bob_gov.sign_bytes(&canonical_admin_account_pop_bytes(
        "kyc_bob",
        &bob_ed_hex,
        &bob_x_hex,
    )));
    let mut bob_wrapped_roles = BTreeMap::new();
    bob_wrapped_roles.insert(
        "kyc_admin".to_string(),
        seal_role_secret_for_admin("kyc_admin", 1, "kyc_bob", &kyc_role_sec, &bob_x_pub).unwrap(),
    );
    let mut bob_cert = UpsertAdminAccountCert {
        admin_id: "kyc_bob".into(),
        label: "Bob (Senior KYC & Support)".into(),
        ed25519_pubkey_hex: bob_ed_hex,
        x25519_pubkey_hex: bob_x_hex,
        admin_pop_sig_hex: bob_pop,
        roles: vec!["kyc_admin".into(), "support_admin".into()],
        direct_permissions: vec!["ops:metrics".into()],
        max_decrypt_grants_per_min: Some(2),
        wrapped_role_keys: bob_wrapped_roles,
        reason: "Onboard Bob to KYC + Support".into(),
        nonce: "adm-bob-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    bob_cert
        .approvals
        .push(op1.sign_upsert_admin_account_cert(&bob_cert));
    bob_cert
        .approvals
        .push(op2.sign_upsert_admin_account_cert(&bob_cert));
    let (st_bob, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/rbac/admins/upsert",
        &serde_json::json!({ "cert": bob_cert }),
        &[],
    )
    .await;
    assert_eq!(st_bob, reqwest::StatusCode::OK);

    // Onboard `support_carol` (`["support_admin"]` only — NO KYC access!)
    let carol_seed = [0xC1u8; 32];
    let carol_gov = GovernanceAuthority::from_seed_bytes(&carol_seed).unwrap();
    let carol_ed_hex = hex::encode(carol_gov.public_key_bytes());
    let (_, carol_x_pub) = derive_admin_x25519_keypair_from_seed(&carol_seed);
    let carol_x_hex = hex::encode(carol_x_pub);
    let carol_pop = hex::encode(carol_gov.sign_bytes(&canonical_admin_account_pop_bytes(
        "support_carol",
        &carol_ed_hex,
        &carol_x_hex,
    )));
    let mut carol_cert = UpsertAdminAccountCert {
        admin_id: "support_carol".into(),
        label: "Carol (Tier-1 Support)".into(),
        ed25519_pubkey_hex: carol_ed_hex,
        x25519_pubkey_hex: carol_x_hex,
        admin_pop_sig_hex: carol_pop,
        roles: vec!["support_admin".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: Some(5),
        wrapped_role_keys: BTreeMap::new(),
        reason: "Onboard Carol to Support".into(),
        nonce: "adm-carol-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    carol_cert
        .approvals
        .push(op2.sign_upsert_admin_account_cert(&carol_cert));
    carol_cert
        .approvals
        .push(op3.sign_upsert_admin_account_cert(&carol_cert));
    let (st_carol, carol_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[3],
        "/admin/v1/rbac/admins/upsert",
        &serde_json::json!({ "cert": carol_cert }),
        &[],
    )
    .await;
    assert_eq!(st_carol, reqwest::StatusCode::OK);
    let rbac_lsn = carol_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(rbac_lsn, Duration::from_secs(5)).await.unwrap();
    }

    // 2. Client fetches public role X25519 keys (`GET /auth/v1/e2ee/role-keys`) and registers two users (Alice & Dave)
    //    with compartmentalized `tax_id` (`kyc_admin` scope) AND user-only `private_diary` (bare `@e2ee`)!
    let enc_rk = pfs
        .encrypt_request("GET", "/auth/v1/e2ee/role-keys", None, b"")
        .unwrap();
    let rk_http = pub_client
        .get(format!("{}/auth/v1/e2ee/role-keys", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_rk.ticket_hex)
        .send()
        .await
        .unwrap();
    assert_eq!(rk_http.status(), reqwest::StatusCode::OK);
    let rk_nonce = rk_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let rk_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &rk_nonce, &rk_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let fetched_kyc_pub_hex = rk_json["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["role_name"] == "kyc_admin")
        .unwrap()["role_x25519_pubkey_hex"]
        .as_str()
        .unwrap();
    assert_eq!(fetched_kyc_pub_hex, hex::encode(kyc_role_pub));

    let register_user = |uid: Uuid, email: &str, ssn: &str, diary: &str, d_seed: [u8; 32], r_seed: [u8; 32]| {
        let pid = uid.to_string();
        let d_pk = pubkey_hex_from_seed(&d_seed);
        let r_pk = pubkey_hex_from_seed(&r_seed);
        let udk = UserDataKey::generate().unwrap();
        let d_wrap = udk.wrap_for_seed(&pid, "phone", &d_seed).unwrap();
        let r_wrap = udk.wrap_for_seed(&pid, "paper", &r_seed).unwrap();
        let enc_ssn = udk
            .encrypt_scoped_column_str("kyc_admin", 1, &pid, "user", "tax_id", ssn)
            .unwrap();
        let enc_diary = udk
            .encrypt_column_str(&pid, "user", "private_diary", diary)
            .unwrap();
        let grant = udk
            .seal_scope_grant_for_role(&pid, "kyc_admin", 1, &kyc_role_pub)
            .unwrap();
        let ts = current_ms();
        let nonce = format!("reg-{pid}");
        let proof = canonical_dual_key_proof_bytes(&pid, "phone", &d_pk, "paper", &r_pk);
        let (_, d_sig) = sign_digest_with_seed(
            &d_seed,
            &canonical_request_digest("POST /auth/v1/register", &pid, "phone", &nonce, ts, &proof),
        );
        let (_, r_sig) = sign_digest_with_seed(
            &r_seed,
            &canonical_request_digest("POST /auth/v1/register", &pid, "paper", &nonce, ts, &proof),
        );
        serde_json::json!({
            "principal_id": pid,
            "device_key_id": "phone",
            "device_pubkey": d_pk,
            "device_wrapped_udk": d_wrap,
            "device_sig": hex::encode(d_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": r_pk,
            "recovery_wrapped_udk": r_wrap,
            "recovery_sig": hex::encode(r_sig),
            "scope_grants": {
                "kyc_admin": {
                    "key_epoch": 1,
                    "wrapped_scope_key": grant
                }
            },
            "nonce": nonce,
            "timestamp_ms": ts,
            "principal_fields": {
                "email": email,
                "tax_id": enc_ssn,
                "private_diary": enc_diary
            }
        })
    };

    let alice_uid = Uuid::now_v7();
    let alice_pid = alice_uid.to_string();
    let alice_ssn = "SSN-777-66-5555-KYC";
    let alice_diary = "USER-ONLY-PRIVATE-DIARY-999";
    let mut missing_grant_reg = register_user(
        alice_uid,
        "alice@mr.io",
        alice_ssn,
        alice_diary,
        [0x51; 32],
        [0x52; 32],
    );
    missing_grant_reg.as_object_mut().unwrap().remove("scope_grants");
    let (st_no_grant, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/auth/v1/register",
        &missing_grant_reg,
        &[],
    )
    .await;
    assert_eq!(st_no_grant, reqwest::StatusCode::BAD_REQUEST);

    let alice_reg = register_user(
        alice_uid,
        "alice@mr.io",
        alice_ssn,
        alice_diary,
        [0x51; 32],
        [0x52; 32],
    );
    let (st_alice, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/auth/v1/register",
        &alice_reg,
        &[],
    )
    .await;
    assert_eq!(st_alice, reqwest::StatusCode::OK);

    let dave_uid = Uuid::now_v7();
    let dave_pid = dave_uid.to_string();
    let dave_reg = register_user(
        dave_uid,
        "dave@mr.io",
        "SSN-888-11-2222-KYC",
        "DAVE-DIARY",
        [0x53; 32],
        [0x54; 32],
    );
    let (st_dave, dave_resp) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/auth/v1/register",
        &dave_reg,
        &[],
    )
    .await;
    assert_eq!(st_dave, reqwest::StatusCode::OK);
    let reg_lsn = dave_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(reg_lsn, Duration::from_secs(5)).await.unwrap();
    }

    // 3. Fine-Grained Permission Enforcement on Operational Sub-Admins (`1`-of-Admin):
    //    - `kyc_bob` has direct permission `"ops:metrics"` -> `GET /metrics` succeeds (200),
    //      but lacks `"ops:status"` -> `GET /cluster/status` returns 403 Forbidden!
    let ts_bm = current_ms();
    let bm_dig = canonical_admin_request_digest("GET /metrics", "kyc_bob", "bob-m1", ts_bm, b"");
    let enc_bm = pfs.encrypt_request("GET", "/metrics", None, b"").unwrap();
    let bm_resp = pub_client
        .get(format!("{}/metrics", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_bm.ticket_hex)
        .header("x-hw-admin-id", "kyc_bob")
        .header("x-hw-nonce", "bob-m1")
        .header("x-hw-timestamp-ms", ts_bm.to_string())
        .header("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bm_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(bm_resp.status(), reqwest::StatusCode::OK);

    let ts_bs = current_ms();
    let bs_dig = canonical_admin_request_digest("GET /cluster/status", "kyc_bob", "bob-s1", ts_bs, b"");
    let enc_bs = pfs.encrypt_request("GET", "/cluster/status", None, b"").unwrap();
    let bs_resp = pub_client
        .get(format!("{}/cluster/status", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_bs.ticket_hex)
        .header("x-hw-admin-id", "kyc_bob")
        .header("x-hw-nonce", "bob-s1")
        .header("x-hw-timestamp-ms", ts_bs.to_string())
        .header("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bs_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(bs_resp.status(), reqwest::StatusCode::FORBIDDEN);

    //    - `support_carol` (`support_admin` only) CANNOT approve KYC or request a KYC decrypt grant (`403`)!
    let approve_payload = serde_json::json!({ "user_id": alice_pid });
    let approve_bytes = serde_json::to_vec(&approve_payload).unwrap();
    let ts_ca = current_ms();
    let ca_dig = canonical_admin_request_digest(
        "POST /api/v1/admin/kyc/approve",
        "support_carol",
        "carol-app-1",
        ts_ca,
        &approve_bytes,
    );
    let (st_carol_app, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/api/v1/admin/kyc/approve",
        &approve_payload,
        &[
            ("x-hw-admin-id", "support_carol".into()),
            ("x-hw-nonce", "carol-app-1".into()),
            ("x-hw-timestamp-ms", ts_ca.to_string()),
            ("x-hw-signature", hex::encode(carol_gov.sign_bytes(&ca_dig))),
        ],
    )
    .await;
    assert_eq!(st_carol_app, reqwest::StatusCode::FORBIDDEN);

    let dec_req_alice = serde_json::json!({
        "target_principal_id": alice_pid,
        "scope": "kyc_admin",
        "reason": "KYC onboarding review #101"
    });
    let dec_req_bytes = serde_json::to_vec(&dec_req_alice).unwrap();
    let ts_cd = current_ms();
    let cd_dig = canonical_admin_request_digest(
        "POST /admin/v1/e2ee/decrypt-grant",
        "support_carol",
        "carol-dec-1",
        ts_cd,
        &dec_req_bytes,
    );
    let (st_carol_dec, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/e2ee/decrypt-grant",
        &dec_req_alice,
        &[
            ("x-hw-admin-id", "support_carol".into()),
            ("x-hw-nonce", "carol-dec-1".into()),
            ("x-hw-timestamp-ms", ts_cd.to_string()),
            ("x-hw-signature", hex::encode(carol_gov.sign_bytes(&cd_dig))),
        ],
    )
    .await;
    assert_eq!(st_carol_dec, reqwest::StatusCode::FORBIDDEN);

    // 4. `1`-of-Admin Operational Execution & Audited Client-Side Decryption by `kyc_bob` (NO M-of-N needed!):
    let ts_ba = current_ms();
    let ba_dig = canonical_admin_request_digest(
        "POST /api/v1/admin/kyc/approve",
        "kyc_bob",
        "bob-app-1",
        ts_ba,
        &approve_bytes,
    );
    let (st_bob_app, bob_app_json) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/api/v1/admin/kyc/approve",
        &approve_payload,
        &[
            ("x-hw-admin-id", "kyc_bob".into()),
            ("x-hw-nonce", "bob-app-1".into()),
            ("x-hw-timestamp-ms", ts_ba.to_string()),
            ("x-hw-signature", hex::encode(bob_gov.sign_bytes(&ba_dig))),
        ],
    )
    .await;
    assert_eq!(st_bob_app, reqwest::StatusCode::OK);
    let app_lsn = bob_app_json["commit_lsn"].as_u64().unwrap();

    // `kyc_bob` reads `/api/v1/admin/kyc/queue` on Node 3 (`azure`)
    let ts_bq = current_ms();
    let bq_dig = canonical_admin_request_digest(
        "GET /api/v1/admin/kyc/queue",
        "kyc_bob",
        "bob-q-1",
        ts_bq,
        b"",
    );
    let enc_bq = pfs
        .encrypt_request("GET", "/api/v1/admin/kyc/queue", None, b"")
        .unwrap();
    let bq_http = pub_client
        .get(format!("{}/api/v1/admin/kyc/queue", https_urls[2]))
        .header(HDR_ENVELOPE_TICKET, &enc_bq.ticket_hex)
        .header("x-hw-min-lsn", app_lsn.to_string())
        .header("x-hw-admin-id", "kyc_bob")
        .header("x-hw-nonce", "bob-q-1")
        .header("x-hw-timestamp-ms", ts_bq.to_string())
        .header("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bq_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(bq_http.status(), reqwest::StatusCode::OK);
    let bq_nonce = bq_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let queue_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &bq_nonce, &bq_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let alice_doc = queue_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == alice_pid)
        .unwrap();
    assert_eq!(alice_doc["kyc_status"], "APPROVED");
    assert_eq!(alice_doc["reviewed_by"], "kyc_bob");
    let alice_tax_ct = alice_doc["tax_id"].as_str().unwrap();
    let alice_diary_ct = alice_doc["private_diary"].as_str().unwrap();

    // `kyc_bob` requests audited decrypt-grant #1 (1/2 allowed per minute) and decrypts `tax_id`!
    let ts_bd1 = current_ms();
    let bd1_dig = canonical_admin_request_digest(
        "POST /admin/v1/e2ee/decrypt-grant",
        "kyc_bob",
        "bob-dec-1",
        ts_bd1,
        &dec_req_bytes,
    );
    let (st_bd1, bd1_json) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[2],
        "/admin/v1/e2ee/decrypt-grant",
        &dec_req_alice,
        &[
            ("x-hw-admin-id", "kyc_bob".into()),
            ("x-hw-nonce", "bob-dec-1".into()),
            ("x-hw-timestamp-ms", ts_bd1.to_string()),
            ("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bd1_dig))),
        ],
    )
    .await;
    assert_eq!(st_bd1, reqwest::StatusCode::OK);
    let bob_role_sec = open_role_secret_as_admin(
        "kyc_admin",
        1,
        "kyc_bob",
        bd1_json["role_wrapped_for_admin"].as_str().unwrap(),
        &bob_x_sec,
    )
    .unwrap();
    let bob_alice_sdk = open_user_scope_grant_with_role_secret(
        &alice_pid,
        "kyc_admin",
        1,
        bd1_json["wrapped_scope_key"].as_str().unwrap(),
        &bob_role_sec,
    )
    .unwrap();
    assert_eq!(
        decrypt_scoped_column_str_with_scope_key(&bob_alice_sdk, &alice_pid, "user", "tax_id", alice_tax_ct)
            .unwrap(),
        alice_ssn
    );
    // Compartmentalization proof: `kyc_bob` CANNOT decrypt Alice's user-only `private_diary`!
    assert!(
        UserDataKey::from_bytes(bob_alice_sdk)
            .decrypt_column_str(&alice_pid, "user", "private_diary", alice_diary_ct)
            .is_err()
    );

    // 5. `1`-of-Superadmin (`superadmin-1` == `op1`, WITHOUT needing `op2`!) decrypts Alice's `tax_id`
    //    via 2-hop role hierarchy inheritance (`op1` -> `superadmin` role -> `kyc_admin` role -> `SDK`)!
    let ts_sd = current_ms();
    let sd_dig = canonical_admin_request_digest(
        "POST /admin/v1/e2ee/decrypt-grant",
        "superadmin-1",
        "super-dec-1",
        ts_sd,
        &dec_req_bytes,
    );
    let (st_sd, sd_json) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[3],
        "/admin/v1/e2ee/decrypt-grant",
        &dec_req_alice,
        &[
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "super-dec-1".into()),
            ("x-hw-timestamp-ms", ts_sd.to_string()),
            ("x-hw-signature", hex::encode(op1.sign_bytes(&sd_dig))),
        ],
    )
    .await;
    assert_eq!(st_sd, reqwest::StatusCode::OK);
    let op1_super_sec = open_role_secret_as_admin(
        "superadmin",
        1,
        "superadmin-1",
        sd_json["superadmin_wrapped_for_admin"].as_str().unwrap(),
        &op1_x_sec,
    )
    .unwrap();
    let op1_kyc_sec = open_subrole_secret_with_superadmin_role(
        "kyc_admin",
        1,
        1,
        sd_json["role_wrapped_for_superadmin"].as_str().unwrap(),
        &op1_super_sec,
    )
    .unwrap();
    let op1_alice_sdk = open_user_scope_grant_with_role_secret(
        &alice_pid,
        "kyc_admin",
        1,
        sd_json["wrapped_scope_key"].as_str().unwrap(),
        &op1_kyc_sec,
    )
    .unwrap();
    assert_eq!(
        decrypt_scoped_column_str_with_scope_key(&op1_alice_sdk, &alice_pid, "user", "tax_id", alice_tax_ct)
            .unwrap(),
        alice_ssn
    );

    // 6. Consensus Decryption-Velocity Circuit Breaker:
    //    `kyc_bob` (cap = 2/min) performs grant #2 (Dave -> OK), then attempts bulk-scrape grant #3
    //    -> TRIPS CIRCUIT BREAKER (`429`, `auto_frozen: true`) and permanently freezes `kyc_bob` across ALL 5 clouds!
    let dec_req_dave = serde_json::json!({
        "target_principal_id": dave_pid,
        "scope": "kyc_admin",
        "reason": "KYC onboarding review #102"
    });
    let dec_dave_bytes = serde_json::to_vec(&dec_req_dave).unwrap();
    let ts_bd2 = current_ms();
    let bd2_dig = canonical_admin_request_digest(
        "POST /admin/v1/e2ee/decrypt-grant",
        "kyc_bob",
        "bob-dec-2",
        ts_bd2,
        &dec_dave_bytes,
    );
    let (st_bd2, _) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[0],
        "/admin/v1/e2ee/decrypt-grant",
        &dec_req_dave,
        &[
            ("x-hw-admin-id", "kyc_bob".into()),
            ("x-hw-nonce", "bob-dec-2".into()),
            ("x-hw-timestamp-ms", ts_bd2.to_string()),
            ("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bd2_dig))),
        ],
    )
    .await;
    assert_eq!(st_bd2, reqwest::StatusCode::OK);

    // Grant #3 within the same minute -> AUTO-FROZEN across all 5 BFT validators!
    let ts_bd3 = current_ms();
    let bd3_dig = canonical_admin_request_digest(
        "POST /admin/v1/e2ee/decrypt-grant",
        "kyc_bob",
        "bob-dec-3-scrape",
        ts_bd3,
        &dec_dave_bytes,
    );
    let (st_bd3, bd3_json) = pfs_post_json(
        &pub_client,
        &pfs,
        &https_urls[1],
        "/admin/v1/e2ee/decrypt-grant",
        &dec_req_dave,
        &[
            ("x-hw-admin-id", "kyc_bob".into()),
            ("x-hw-nonce", "bob-dec-3-scrape".into()),
            ("x-hw-timestamp-ms", ts_bd3.to_string()),
            ("x-hw-signature", hex::encode(bob_gov.sign_bytes(&bd3_dig))),
        ],
    )
    .await;
    assert_eq!(st_bd3, reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(bd3_json["auto_frozen"], true);
    let trip_lsn = bd3_json["audit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(trip_lsn, Duration::from_secs(5)).await.unwrap();
    }

    // Confirm `kyc_bob` is now FROZEN (`403 Forbidden`) even on Node 5 (`oci`) for normal operational endpoints!
    let ts_frozen_q = current_ms();
    let fq_dig = canonical_admin_request_digest(
        "GET /api/v1/admin/kyc/queue",
        "kyc_bob",
        "bob-after-freeze",
        ts_frozen_q,
        b"",
    );
    let enc_fq = pfs
        .encrypt_request("GET", "/api/v1/admin/kyc/queue", None, b"")
        .unwrap();
    let fq_http = pub_client
        .get(format!("{}/api/v1/admin/kyc/queue", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_fq.ticket_hex)
        .header("x-hw-admin-id", "kyc_bob")
        .header("x-hw-nonce", "bob-after-freeze")
        .header("x-hw-timestamp-ms", ts_frozen_q.to_string())
        .header("x-hw-signature", hex::encode(bob_gov.sign_bytes(&fq_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(fq_http.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Verify immutable WORM Decryption Audit Log (`GET /admin/v1/e2ee/audit`) signed by `superadmin-1`!
    let ts_aud = current_ms();
    let aud_dig = canonical_admin_request_digest(
        "GET /admin/v1/e2ee/audit",
        "superadmin-1",
        "aud-e2ee-1",
        ts_aud,
        b"",
    );
    let enc_aud = pfs
        .encrypt_request("GET", "/admin/v1/e2ee/audit", None, b"")
        .unwrap();
    let aud_http = pub_client
        .get(format!("{}/admin/v1/e2ee/audit", https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_aud.ticket_hex)
        .header("x-hw-admin-id", "superadmin-1")
        .header("x-hw-nonce", "aud-e2ee-1")
        .header("x-hw-timestamp-ms", ts_aud.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&aud_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(aud_http.status(), reqwest::StatusCode::OK);
    let aud_nonce = aud_http
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let aud_json: serde_json::Value = serde_json::from_slice(
        &pfs.decrypt_response(200, &aud_nonce, &aud_http.bytes().await.unwrap())
            .unwrap(),
    )
    .unwrap();
    let entries = aud_json["audit_entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[3]["outcome"], "CIRCUIT_BREAKER_AUTO_FROZEN");
    assert_eq!(entries[3]["admin_id"], "kyc_bob");

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_preemptive_cross_node_threat_sharing_pow_penalty_box_and_multi_validator_hard_drop_verify() {
    use heartwood::{HDR_POW_CHALLENGE, HDR_POW_SOLUTION, solve_blake3_pow_challenge};

    let platform = "preemptive-shield-aon";
    let compiled = Arc::new(HwsCompiledSchema::compile(AON_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca(platform).unwrap();
    let secret = "preemptive-shield-secret-2027";

    let op1 = GovernanceAuthority::generate().unwrap();
    let op2 = GovernanceAuthority::generate().unwrap();
    let op3 = GovernanceAuthority::generate().unwrap();
    let policy = heartwood::RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            op1.public_key_bytes(),
            op2.public_key_bytes(),
            op3.public_key_bytes(),
        ],
    };

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::new();
    let mut https_urls = Vec::new();
    let mut mesh_addrs = Vec::new();
    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
    }

    let mut handles = Vec::new();
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["localhost".to_string()])
            .unwrap();
        let dek = blake3::derive_key("shield-dek", format!("node-{node_id}").as_bytes());
        let app = HeartwoodApp::builder(platform)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .trusted_proxy_cidrs(vec!["127.0.0.1/32".into(), "::1/128".into()])
            .pow_difficulty_bits(10)
            .public_enable_tls(true)
            .all_or_nothing_security();
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_urls[idx].rsplit(':').next().unwrap())
                .parse()
                .unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: dir.path().join(format!("sh-node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(dek),
            sync_wal: false,
        };
        handles.push(app.start_node(cfg).await.unwrap());
    }
    for h in &mut handles {
        h.wait_ready(Duration::from_secs(10)).await.unwrap();
    }

    let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
    let http = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // Admin PFS session from benign admin IP `198.51.100.10`
    let (esk, hs_req) = ClientPfsSession::initiate("shield-admin-hs").unwrap();
    let hs_resp: HandshakeResponse = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[0]))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&hs_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_pfs = ClientPfsSession::complete(
        platform,
        esk,
        &hs_req,
        &hs_resp,
        &peers[0].ed25519_pubkey,
    )
    .unwrap();

    // 1. Attacker (`198.51.100.77`) attacks Node 1 (`aws`) ONLY with forged/tampered PFS tickets
    //    (even trying to spoof a left-hand X-Forwarded-For `1.1.1.1, 198.51.100.77`!)
    for _ in 0..2 {
        let r = http
            .get(format!("{}/api/v1/wallets", https_urls[0]))
            .header("x-forwarded-for", "1.1.1.1, 198.51.100.77")
            .header(HDR_ENVELOPE_TICKET, "deadbeef00112233445566778899aabbccddeeff00112233445566778899")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    // Wait briefly (~150 ms) for Node 1's coalesced validator-signed threat wave to replicate to Nodes 2..=5
    let mut replicated_to_node5 = false;
    for _ in 0..30 {
        if handles[4]
            .bft
            .db()
            .list_security_threats(current_ms())
            .unwrap()
            .iter()
            .any(|t| t.subject == "ip:198.51.100.77")
        {
            replicated_to_node5 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        replicated_to_node5,
        "Node 1 attack strike must preemptively replicate to Node 5!"
    );

    // 2. Attacker (`198.51.100.77`) pivots for the VERY FIRST TIME to Node 4 (`hetzner`) and Node 5 (`oci`):
    //    - Unsigned `/admin/v1/rollbacks` probe on Node 4 is PREEMPTIVELY BLOCKED (`403`, `penalty_box`)!
    let pre_adm = http
        .get(format!("{}/admin/v1/rollbacks", https_urls[3]))
        .header("x-forwarded-for", "198.51.100.77")
        .send()
        .await
        .unwrap();
    assert_eq!(pre_adm.status(), reqwest::StatusCode::FORBIDDEN);
    let pre_adm_json: serde_json::Value = pre_adm.json().await.unwrap();
    assert_eq!(pre_adm_json["enforcement"], "penalty_box");

    //    - Unauthenticated `/auth/v1/pki/handshake` on Node 5 is PREEMPTIVELY CHALLENGED (`428` BLAKE3 PoW)!
    let (_, atk_hs_req) = ClientPfsSession::initiate("atk-hs-1").unwrap();
    let pow_gate = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[4]))
        .header("x-forwarded-for", "198.51.100.77")
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(pow_gate.status(), reqwest::StatusCode::PRECONDITION_REQUIRED);
    let challenge = pow_gate
        .headers()
        .get(HDR_POW_CHALLENGE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    //    - Legitimate client sharing CGNAT IP solves the stateless BLAKE3 PoW puzzle -> `200 OK`,
    //      while replaying the exact same PoW solution is rejected (`428`)!
    let solution = solve_blake3_pow_challenge(&challenge).unwrap();
    let pow_ok = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[4]))
        .header("x-forwarded-for", "198.51.100.77")
        .header(HDR_POW_SOLUTION, &solution)
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(pow_ok.status(), reqwest::StatusCode::OK);

    let pow_replay = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[4]))
        .header("x-forwarded-for", "198.51.100.77")
        .header(HDR_POW_SOLUTION, &solution)
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(pow_replay.status(), reqwest::StatusCode::PRECONDITION_REQUIRED);

    // 3. Multi-Validator (`>= f + 1 = 2` independent providers) Auto-Escalation to `HardDrop`:
    //    Attacker now also sends tampered PFS tickets to Node 2 (`gcp`) -> escalates to `HardDrop` across ALL 5 nodes!
    for _ in 0..2 {
        let _ = http
            .get(format!("{}/api/v1/wallets", https_urls[1]))
            .header("x-forwarded-for", "198.51.100.77")
            .header(HDR_ENVELOPE_TICKET, "deadbeef00112233445566778899aabbccddeeff00112233445566778899")
            .send()
            .await
            .unwrap();
    }
    let mut escalated = false;
    for _ in 0..40 {
        if handles[2]
            .bft
            .db()
            .list_security_threats(current_ms())
            .unwrap()
            .iter()
            .any(|t| {
                t.subject == "ip:198.51.100.77"
                    && t.action == heartwood::ThreatEnforcementAction::HardDrop
                    && t.reporters == vec![1, 2]
            })
        {
            escalated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        escalated,
        "2-validator observation across AWS + GCP must escalate ip:198.51.100.77 to HardDrop!"
    );

    // Node 3 (`azure`) now drops 100% of traffic from `198.51.100.77` at `< 50 ns` (`403 hard_drop`)!
    let hard_blocked = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[2]))
        .header("x-forwarded-for", "198.51.100.77")
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(hard_blocked.status(), reqwest::StatusCode::FORBIDDEN);
    let hb_json: serde_json::Value = hard_blocked.json().await.unwrap();
    assert_eq!(hb_json["enforcement"], "hard_drop");

    // 4. Signed Admin Threat Inspection (`GET /admin/v1/security/threats`), `/24` Subnet Ban, & Live Unban!
    let ts_list = current_ms();
    let list_dig = canonical_admin_request_digest(
        "GET /admin/v1/security/threats",
        "superadmin-1",
        "sec-list-1",
        ts_list,
        b"",
    );
    let enc_list = admin_pfs
        .encrypt_request("GET", "/admin/v1/security/threats", None, b"")
        .unwrap();
    let list_http = http
        .get(format!("{}/admin/v1/security/threats", https_urls[4]))
        .header("x-forwarded-for", "198.51.100.10")
        .header(HDR_ENVELOPE_TICKET, &enc_list.ticket_hex)
        .header("x-hw-admin-id", "superadmin-1")
        .header("x-hw-nonce", "sec-list-1")
        .header("x-hw-timestamp-ms", ts_list.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&list_dig)))
        .send()
        .await
        .unwrap();
    assert_eq!(list_http.status(), reqwest::StatusCode::OK);

    // Ban CIDR `203.0.113.0/24` on Node 1 -> immediately blocks `203.0.113.200` on Node 5!
    let ban_payload = serde_json::json!({
        "subject": "cidr:203.0.113.0/24",
        "action": "hard_drop",
        "ttl_ms": 3_600_000,
        "reason": "Malicious botnet /24 ASN block"
    });
    let ban_bytes = serde_json::to_vec(&ban_payload).unwrap();
    let ts_ban = current_ms();
    let ban_dig = canonical_admin_request_digest(
        "POST /admin/v1/security/threats/ban",
        "superadmin-1",
        "sec-ban-1",
        ts_ban,
        &ban_bytes,
    );
    let (st_ban, ban_resp) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/admin/v1/security/threats/ban",
        &ban_payload,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "sec-ban-1".into()),
            ("x-hw-timestamp-ms", ts_ban.to_string()),
            ("x-hw-signature", hex::encode(op1.sign_bytes(&ban_dig))),
        ],
    )
    .await;
    assert_eq!(st_ban, reqwest::StatusCode::OK);
    let ban_lsn = ban_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(ban_lsn, Duration::from_secs(5)).await.unwrap();
    }

    let cidr_blocked = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[4]))
        .header("x-forwarded-for", "203.0.113.200")
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(cidr_blocked.status(), reqwest::StatusCode::FORBIDDEN);

    // Unban `ip:198.51.100.77` on Node 2 -> `198.51.100.77` can handshake cleanly again on Node 4!
    let unban_payload = serde_json::json!({
        "subject": "ip:198.51.100.77",
        "reason": "Cleared after incident remediation"
    });
    let unban_bytes = serde_json::to_vec(&unban_payload).unwrap();
    let ts_ub = current_ms();
    let ub_dig = canonical_admin_request_digest(
        "POST /admin/v1/security/threats/unban",
        "superadmin-1",
        "sec-unban-1",
        ts_ub,
        &unban_bytes,
    );
    let (st_ub, ub_resp) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[1],
        "/admin/v1/security/threats/unban",
        &unban_payload,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "sec-unban-1".into()),
            ("x-hw-timestamp-ms", ts_ub.to_string()),
            ("x-hw-signature", hex::encode(op1.sign_bytes(&ub_dig))),
        ],
    )
    .await;
    assert_eq!(st_ub, reqwest::StatusCode::OK);
    let ub_lsn = ub_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft.db().wait_for_lsn(ub_lsn, Duration::from_secs(5)).await.unwrap();
    }

    let restored = http
        .post(format!("{}/auth/v1/pki/handshake", https_urls[3]))
        .header("x-forwarded-for", "198.51.100.77")
        .json(&atk_hs_req)
        .send()
        .await
        .unwrap();
    assert_eq!(restored.status(), reqwest::StatusCode::OK);

    // 5. Verify Authenticated `/blobs` Gate + Default 16 MiB Encrypted KYC Document / Selfie Blob Cap!
    // 5a. Unauthenticated `/blobs/upload/init` over PFS MUST now be rejected (`401 Unauthorized`)!
    let (st_unauth_blob, _) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/blobs/upload/init",
        &serde_json::json!({
            "mime_type": "image/jpeg",
            "expected_chunks": 1,
            "total_size_bytes": 1024
        }),
        &[("x-forwarded-for", "198.51.100.10".into())],
    )
    .await;
    assert_eq!(st_unauth_blob, reqwest::StatusCode::UNAUTHORIZED);

    // 5b. Authenticated `> 16 MiB` upload is rejected (`413 Payload Too Large`)!
    let too_big_json = serde_json::json!({
        "mime_type": "video/mp4",
        "expected_chunks": 10,
        "total_size_bytes": 20 * 1024 * 1024
    });
    let too_big_bytes = serde_json::to_vec(&too_big_json).unwrap();
    let ts_tb = current_ms();
    let tb_dig = canonical_admin_request_digest(
        "POST /blobs/upload/init",
        "superadmin-1",
        "blob-tb-1",
        ts_tb,
        &too_big_bytes,
    );
    let (st_too_big, _) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/blobs/upload/init",
        &too_big_json,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "blob-tb-1".into()),
            ("x-hw-timestamp-ms", ts_tb.to_string()),
            ("x-hw-signature", hex::encode(op1.sign_bytes(&tb_dig))),
        ],
    )
    .await;
    assert_eq!(st_too_big, reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // 5c. Authenticated `3 MiB` KYC selfie init succeeds (`201 Created`) AND replaying the exact
    //     same signed `x-hw-nonce` ("blob-ok-1") is rejected by `SignedNonceReplayGuard` (`401`)!
    let selfie_json = serde_json::json!({
        "mime_type": "image/jpeg",
        "expected_chunks": 2,
        "total_size_bytes": 3 * 1024 * 1024
    });
    let selfie_bytes = serde_json::to_vec(&selfie_json).unwrap();
    let ts_sf = current_ms();
    let sf_dig = canonical_admin_request_digest(
        "POST /blobs/upload/init",
        "superadmin-1",
        "blob-ok-1",
        ts_sf,
        &selfie_bytes,
    );
    let sf_sig_hex = hex::encode(op1.sign_bytes(&sf_dig));
    let (st_selfie_ok, selfie_init) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/blobs/upload/init",
        &selfie_json,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "blob-ok-1".into()),
            ("x-hw-timestamp-ms", ts_sf.to_string()),
            ("x-hw-signature", sf_sig_hex.clone()),
        ],
    )
    .await;
    assert_eq!(st_selfie_ok, reqwest::StatusCode::CREATED);
    assert_eq!(
        selfie_init["max_blob_bytes"].as_u64(),
        Some(heartwood::DEFAULT_MAX_BLOB_SIZE_BYTES)
    );

    let (st_nonce_replay, _) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/blobs/upload/init",
        &selfie_json,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "blob-ok-1".into()),
            ("x-hw-timestamp-ms", ts_sf.to_string()),
            ("x-hw-signature", sf_sig_hex),
        ],
    )
    .await;
    assert_eq!(
        st_nonce_replay,
        reqwest::StatusCode::UNAUTHORIZED,
        "Replayed x-hw-nonce on non-BFT route must be rejected!"
    );

    // 6. Verify WireGuard 64-Packet Sliding PFS Anti-Replay Window AND Cross-Session Signature Transplant Block!
    let replay_enc = admin_pfs
        .encrypt_request("POST", "/blobs/upload/init", None, &selfie_bytes)
        .unwrap();
    let ts_pfs_rep = current_ms();
    let d_rep1 = canonical_admin_request_digest(
        "POST /blobs/upload/init",
        "superadmin-1",
        "pfs-pkt-1",
        ts_pfs_rep,
        &selfie_bytes,
    );
    let r_first = http
        .post(format!("{}/blobs/upload/init", https_urls[0]))
        .header("x-forwarded-for", "198.51.100.10")
        .header(HDR_ENVELOPE_TICKET, &replay_enc.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, replay_enc.nonce_hex.as_ref().unwrap())
        .header("x-hw-admin-id", "superadmin-1")
        .header("x-hw-nonce", "pfs-pkt-1")
        .header("x-hw-timestamp-ms", ts_pfs_rep.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&d_rep1)))
        .body(replay_enc.ciphertext_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_first.status(), reqwest::StatusCode::CREATED);

    // Replaying the exact same PFS encrypted wire frame `(nonce, ciphertext)` — EVEN with a fresh
    // outer `x-hw-nonce` — MUST be blocked at the PFS envelope layer (`401`)!
    let d_rep2 = canonical_admin_request_digest(
        "POST /blobs/upload/init",
        "superadmin-1",
        "pfs-pkt-2",
        ts_pfs_rep,
        &selfie_bytes,
    );
    let r_pfs_replay = http
        .post(format!("{}/blobs/upload/init", https_urls[0]))
        .header("x-forwarded-for", "198.51.100.10")
        .header(HDR_ENVELOPE_TICKET, &replay_enc.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, replay_enc.nonce_hex.as_ref().unwrap())
        .header("x-hw-admin-id", "superadmin-1")
        .header("x-hw-nonce", "pfs-pkt-2")
        .header("x-hw-timestamp-ms", ts_pfs_rep.to_string())
        .header("x-hw-signature", hex::encode(op1.sign_bytes(&d_rep2)))
        .body(replay_enc.ciphertext_body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_pfs_replay.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Replayed PFS envelope sequence number must be rejected by 64-packet sliding window!"
    );

    // Cross-session `x-hw-pfs-session` transplant MUST be rejected (`401`)!
    let (st_transplant, _) = pfs_post_json(
        &http,
        &admin_pfs,
        &https_urls[0],
        "/blobs/upload/init",
        &selfie_json,
        &[
            ("x-forwarded-for", "198.51.100.10".into()),
            ("x-hw-pfs-session", "forged-other-pfs-session-id".into()),
            ("x-hw-admin-id", "superadmin-1".into()),
            ("x-hw-nonce", "pfs-transplant-1".into()),
            ("x-hw-timestamp-ms", ts_pfs_rep.to_string()),
            ("x-hw-signature", hex::encode(op1.sign_bytes(&d_rep2))),
        ],
    )
    .await;
    assert_eq!(
        st_transplant,
        reqwest::StatusCode::UNAUTHORIZED,
        "Transplanting a session-bound signature across PFS sessions must fail!"
    );

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}
