use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use heartwood::heartwood_schema::{
    HwsCompiledSchema, canonical_request_digest, pubkey_hex_from_seed, sign_digest_with_seed,
};
use heartwood::{
    ClusterPeer, FrameworkError, HeartwoodApp, NodeRuntimeConfig, NodeSigningIdentity, SqlParams,
    generate_demo_ca,
};
use heartwood_storage::{CmdOutcome, CmdPayload, RejectCode, StateMachineCmd};
use uuid::Uuid;

struct SseEvent {
    id: Option<String>,
    event: String,
    data: String,
}

async fn next_sse_event(
    stream: &mut (impl futures_util::Stream<Item = Result<axum::body::Bytes, reqwest::Error>> + Unpin),
    buf: &mut String,
) -> SseEvent {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Some(idx) = buf.find("\n\n") {
                let raw_block = buf[..idx].to_string();
                buf.drain(..idx + 2);
                let mut id = None;
                let mut event = String::from("message");
                let mut data_lines = Vec::new();
                for line in raw_block.lines() {
                    if line.starts_with(':') || line.is_empty() {
                        continue;
                    }
                    if let Some(rest) = line.strip_prefix("id:") {
                        id = Some(rest.trim().to_string());
                    } else if let Some(rest) = line.strip_prefix("event:") {
                        event = rest.trim().to_string();
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim());
                    }
                }
                if !data_lines.is_empty() {
                    return SseEvent {
                        id,
                        event,
                        data: data_lines.join("\n"),
                    };
                }
            }
            let chunk = stream.next().await.expect("SSE stream ended").unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .expect("timed out waiting for SSE event")
}

const FINTECH_HWS: &str = r#"
    schema fintech_core v1;

    entity Organization {
        id: UUID @pk @default(uuid_v7),
        slug: TEXT @unique,
        name: TEXT
    } with history;

    principal User {
        id: UUID @pk @default(uuid_v7),
        org_id: UUID @ref(Organization.id) @index,
        email: TEXT @unique @validate(email),
        auth_key: PUBKEY,
        pin_hash: TEXT @redacted,
        fraud_score: BIGINT @default(0) @internal
    } with history(hot: 90d, archive: 7y immutable);

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        user_id: UUID @owner(User.id) @index,
        currency: TEXT @validate(len: 3..=3),
        balance: LEDGER(min: 0) @default(0)
    } with history(hot: 90d, archive: 7y immutable);

    projection WalletDoc on Wallet {
        id,
        currency,
        balance,
        user: User {
            email,
            org: Organization { slug, name }
        }
    }

    stream my_wallets -> WalletDoc
        auth: principal
        ack: required
        where: Wallet.user_id == @principal.id;

    endpoint POST "/api/v1/onboarding" {
        auth: public
        request {
            org_id: UUID,
            email: TEXT @validate(email),
            device_pubkey: PUBKEY,
            initial_balance: BIGINT @validate(range: 0..=1_000_000)
        }
        response {
            user_id: UUID,
            wallet_id: UUID,
            commit_lsn: BIGINT
        }
        handler: rust("onboard_user")
    }

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {
            currency: TEXT? @validate(len: 3..=3)
        }
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE user_id == @principal.id;
    }

    endpoint POST "/api/v1/wallets/transfer" {
        auth: principal
        request {
            from_wallet_id: UUID,
            to_wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=1_000_000)
        }
        response {
            commit_lsn: BIGINT,
            remaining_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.from_wallet_id AND user_id == @principal.id)
                else 403 "Source wallet does not belong to authenticated principal";
            UPDATE Wallet SET balance = DEBIT(balance, @req.amount) WHERE id == @req.from_wallet_id
                RETURNING balance AS remaining_balance;
            UPDATE Wallet SET balance = CREDIT(balance, @req.amount) WHERE id == @req.to_wallet_id;
        }
    }
"#;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn current_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn signed_post_headers(
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    nonce: &str,
    body_bytes: &[u8],
    seed: &[u8; 32],
) -> Vec<(&'static str, String)> {
    let ts = current_ms();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hws_five_node_bft_signed_mutations_projections_and_instant_revocation_verify() {
    let compiled = Arc::new(HwsCompiledSchema::compile(FINTECH_HWS).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_demo_ca("hws-bft-test").unwrap();
    let secret = "hws-five-node-secret-2026";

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
        let app = HeartwoodApp::builder("hws-fintech")
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .hws_handler("onboard_user", |ctx, _principal, req| async move {
                let user_id = ctx.new_uuid_v7();
                let wallet_id = ctx.new_uuid_v7();
                let key_row_id = ctx.new_uuid_v7();
                let org_id = Uuid::parse_str(req["org_id"].as_str().unwrap())
                    .map_err(|e| FrameworkError::BadRequest(e.to_string()))?;
                let email = req["email"].as_str().unwrap();
                let pubkey = req["device_pubkey"].as_str().unwrap();
                let init_bal = req["initial_balance"].as_i64().unwrap() as i128;

                let scoped_key = format!("{user_id}:laptop");
                let sql = "
                    INSERT INTO user (id, org_id, email, auth_key, pin_hash, fraud_score)
                        VALUES ($1, $2, $3, $4, 'argon2$secret', 87);
                    INSERT INTO user_keys (id, principal_id, key_id, scoped_key, pubkey, key_role, label, created_at, revoked_at)
                        VALUES ($5, $1, 'laptop', $8, $4, 'device', 'primary-laptop', :hlc_now, 0);
                    INSERT INTO wallet (id, user_id, currency, balance)
                        VALUES ($6, $1, 'USD', $7);
                ";
                let rec = ctx
                    .sql_write(
                        sql,
                        SqlParams::new()
                            .push(user_id)
                            .push(org_id)
                            .push(email)
                            .push(pubkey)
                            .push(key_row_id)
                            .push(wallet_id)
                            .push(init_bal)
                            .push(&scoped_key),
                    )
                    .await?;
                Ok(serde_json::json!({
                    "user_id": user_id,
                    "wallet_id": wallet_id,
                    "commit_lsn": rec.lsn
                }))
            });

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

    // Wait for schema DDL wave to converge across all 5 BFT nodes
    let ddl_lsn = handles[0].bft.ensure_linearizable_lsn().await.unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(ddl_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    let http = reqwest::Client::new();

    // 1. Verify language-agnostic GET /schema/contract.json
    let contract: serde_json::Value = http
        .get(format!("{}/schema/contract.json", http_urls[0]))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(contract["schema"], "fintech_core");
    assert_eq!(contract["signing"]["algorithm"], "Ed25519");
    assert_eq!(contract["signing"]["key_roles"], serde_json::json!(["device", "recovery"]));
    assert_eq!(contract["streams"][0]["sse_path"], "/realtime/v1/my_wallets");
    assert_eq!(contract["streams"][0]["ack_path"], "/realtime/v1/my_wallets/ack");
    assert_eq!(contract["streams"][0]["ack_required"], true);
    assert_eq!(contract["streams"][0]["transport"], "sse");
    assert!(contract["signing"].get("ws_challenge_domain").is_none());

    // Seed one Organization
    let org_id = Uuid::now_v7();
    let org_rec = handles[0]
        .context
        .sql_write(
            "INSERT INTO organization (id, slug, name) VALUES ($1, 'acme', 'Acme Corp')",
            SqlParams::new().push(org_id),
        )
        .await
        .unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(org_rec.lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // 2. Onboard Alice (laptop key) and Bob via .hws Rust handler escape hatch
    let alice_laptop_seed = [0x11u8; 32];
    let alice_phone_seed = [0x22u8; 32];
    let bob_seed = [0x33u8; 32];

    let alice_resp: serde_json::Value = http
        .post(format!("{}/api/v1/onboarding", http_urls[0]))
        .json(&serde_json::json!({
            "org_id": org_id,
            "email": "alice@acme.io",
            "device_pubkey": pubkey_hex_from_seed(&alice_laptop_seed),
            "initial_balance": 1000
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_id = alice_resp["user_id"].as_str().unwrap().to_string();
    let alice_wallet = alice_resp["wallet_id"].as_str().unwrap().to_string();

    let bob_resp: serde_json::Value = http
        .post(format!("{}/api/v1/onboarding", http_urls[2]))
        .json(&serde_json::json!({
            "org_id": org_id,
            "email": "bob@acme.io",
            "device_pubkey": pubkey_hex_from_seed(&bob_seed),
            "initial_balance": 200
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_id = bob_resp["user_id"].as_str().unwrap().to_string();
    let bob_wallet = bob_resp["wallet_id"].as_str().unwrap().to_string();
    let bob_lsn = bob_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(bob_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // 3. Reject mass-assignment extra field & invalid range before BFT admission
    let extra_body = serde_json::json!({
        "from_wallet_id": alice_wallet,
        "to_wallet_id": bob_wallet,
        "amount": 10,
        "balance": 999999
    });
    let extra_bytes = serde_json::to_vec(&extra_body).unwrap();
    let mut req = http
        .post(format!("{}/api/v1/wallets/transfer", http_urls[1]))
        .header("content-type", "application/json")
        .body(extra_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /api/v1/wallets/transfer",
        &alice_id,
        "laptop",
        "bad-extra-1",
        &extra_bytes,
        &alice_laptop_seed,
    ) {
        req = req.header(k, v);
    }
    assert_eq!(req.send().await.unwrap().status(), reqwest::StatusCode::BAD_REQUEST);

    // 4. Reject ownership spoofing: Bob signs a valid transfer FROM Alice's wallet -> 403 Forbidden!
    let steal_bytes = serde_json::to_vec(&serde_json::json!({
        "from_wallet_id": alice_wallet,
        "to_wallet_id": bob_wallet,
        "amount": 50
    }))
    .unwrap();
    let mut steal_req = http
        .post(format!("{}/api/v1/wallets/transfer", http_urls[1]))
        .header("content-type", "application/json")
        .body(steal_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /api/v1/wallets/transfer",
        &bob_id,
        "laptop",
        "bob-steal-1",
        &steal_bytes,
        &bob_seed,
    ) {
        steal_req = steal_req.header(k, v);
    }
    assert_eq!(
        steal_req.send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );

    // 5. Simulate a COMPROMISED Node 5 injecting a forged SignedEndpointCall directly into BFT DAG
    //    (bypassing HTTP ingress completely!) -> honest Nodes 1–4 MUST reject it!
    let forged_bytes = serde_json::to_vec(&serde_json::json!({
        "from_wallet_id": alice_wallet,
        "to_wallet_id": bob_wallet,
        "amount": 900
    }))
    .unwrap();
    let forged_out = handles[4]
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: "hws:forged:node5".into(),
            payload: CmdPayload::SignedEndpointCall {
                endpoint_id: "POST /api/v1/wallets/transfer".into(),
                principal_id: alice_id.clone(),
                key_id: "laptop".into(),
                nonce: "forged-node5-1".into(),
                timestamp_ms: current_ms(),
                req_bytes: forged_bytes,
                client_sig: vec![0xAAu8; 64], // invalid signature!
                pfs_session_id: None,
            },
        })
        .await
        .unwrap();
    assert!(
        matches!(
            forged_out,
            CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                ..
            }
        ),
        "Honest BFT validators must reject forged pass-through client signature! got {forged_out:?}"
    );

    // 6. Add Alice's second device key ("phone") via signed built-in POST /auth/v1/keys/add
    let add_phone_bytes = serde_json::to_vec(&serde_json::json!({
        "new_key_id": "phone",
        "new_pubkey": pubkey_hex_from_seed(&alice_phone_seed),
        "label": "Alice iPhone"
    }))
    .unwrap();
    let mut add_req = http
        .post(format!("{}/auth/v1/keys/add", http_urls[0]))
        .header("content-type", "application/json")
        .body(add_phone_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /auth/v1/keys/add",
        &alice_id,
        "laptop",
        "add-phone-1",
        &add_phone_bytes,
        &alice_laptop_seed,
    ) {
        add_req = add_req.header(k, v);
    }
    let add_resp: serde_json::Value = add_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let add_lsn = add_resp["commit_lsn"].as_u64().unwrap();
    for h in &handles {
        h.bft
            .db()
            .wait_for_lsn(add_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // 7. Connect Alice's "phone" to Node 2's O(1) /realtime/v1/my_wallets SSE stream
    //    using the SINGLE unified x-hw-* Ed25519 signing scheme (HW_HWS_REQ_V1\0)!
    let bad_sse = http
        .get(format!("{}/realtime/v1/my_wallets", http_urls[1]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "sse-bad-1")
        .header("x-hw-timestamp-ms", current_ms().to_string())
        .header("x-hw-signature", hex::encode([0x55u8; 64]))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sse.status(), reqwest::StatusCode::UNAUTHORIZED);

    let sse_ts = current_ms();
    let sse_digest = canonical_request_digest(
        "GET /realtime/v1/my_wallets",
        &alice_id,
        "phone",
        "sse-phone-1",
        sse_ts,
        b"",
    );
    let (_, sse_sig) = sign_digest_with_seed(&alice_phone_seed, &sse_digest);
    let sse_resp = http
        .get(format!("{}/realtime/v1/my_wallets", http_urls[1]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "sse-phone-1")
        .header("x-hw-timestamp-ms", sse_ts.to_string())
        .header("x-hw-signature", hex::encode(sse_sig))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert!(
        sse_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/event-stream")
    );
    let mut sse_stream = Box::pin(sse_resp.bytes_stream());
    let mut sse_buf = String::new();
    let ready_ev = next_sse_event(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(ready_ev.event, "ready");

    // 8. Execute legitimate signed transfer (Alice laptop -> Node 3, 250 units) + test replay idempotency on Node 4!
    let tx_bytes = serde_json::to_vec(&serde_json::json!({
        "from_wallet_id": alice_wallet,
        "to_wallet_id": bob_wallet,
        "amount": 250
    }))
    .unwrap();
    let tx_headers = signed_post_headers(
        "POST /api/v1/wallets/transfer",
        &alice_id,
        "laptop",
        "tx-legit-1",
        &tx_bytes,
        &alice_laptop_seed,
    );
    let mut tx_req = http
        .post(format!("{}/api/v1/wallets/transfer", http_urls[2]))
        .header("content-type", "application/json")
        .body(tx_bytes.clone());
    for (k, v) in &tx_headers {
        tx_req = tx_req.header(*k, v.as_str());
    }
    let tx_http_resp = tx_req.send().await.unwrap().error_for_status().unwrap();
    let tx_lsn_hdr = tx_http_resp
        .headers()
        .get("x-commit-lsn")
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let tx_resp: serde_json::Value = tx_http_resp.json().await.unwrap();
    assert_eq!(tx_resp["remaining_balance"], 750);
    assert_eq!(tx_resp["commit_lsn"].as_u64().unwrap(), tx_lsn_hdr);

    // Replay the EXACT same signed transfer to Node 4 -> MUST NOT double-debit!
    let mut replay_req = http
        .post(format!("{}/api/v1/wallets/transfer", http_urls[3]))
        .header("content-type", "application/json")
        .body(tx_bytes);
    for (k, v) in &tx_headers {
        replay_req = replay_req.header(*k, v.as_str());
    }
    let replay_resp: serde_json::Value = replay_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay_resp["remaining_balance"], 750);

    // 9. Verify Alice's phone SSE stream on Node 2 receives hydrated WalletDoc (with ZERO @redacted/@internal leak!)
    let ev_sse = next_sse_event(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(ev_sse.event, "change");
    assert_eq!(ev_sse.id.as_deref(), Some(tx_lsn_hdr.to_string().as_str()));
    let ev_frame: serde_json::Value = serde_json::from_str(&ev_sse.data).unwrap();
    assert_eq!(ev_frame["doc"]["balance"], 750);
    assert_eq!(ev_frame["doc"]["user"]["email"], "alice@acme.io");
    assert_eq!(ev_frame["doc"]["user"]["org"]["slug"], "acme");
    let ev_hash = ev_frame["event_hash"].as_str().unwrap();
    assert_eq!(ev_hash.len(), 64);
    assert!(ev_frame["doc"]["user"].get("pin_hash").is_none());
    assert!(ev_frame["doc"]["user"].get("fraud_score").is_none());

    // 9a. Record durable signed ACK receipt (`acked_lsn = tx_lsn_hdr - 1`) on Node 4
    //     so a brand-new stateless client with NO Last-Event-ID auto-resumes from `_stream_acks`!
    let ack_lsn = tx_lsn_hdr.saturating_sub(1);
    let ack_body = serde_json::to_vec(&serde_json::json!({
        "acked_lsn": ack_lsn,
        "acked_seq": 0,
        "event_hash": ev_hash
    }))
    .unwrap();
    let mut ack_req = http
        .post(format!("{}/realtime/v1/my_wallets/ack", http_urls[3]))
        .header("content-type", "application/json")
        .body(ack_body.clone());
    for (k, v) in signed_post_headers(
        "POST /realtime/v1/my_wallets/ack",
        &alice_id,
        "phone",
        "ack-phone-1",
        &ack_body,
        &alice_phone_seed,
    ) {
        ack_req = ack_req.header(k, v);
    }
    let ack_resp: serde_json::Value = ack_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ack_commit_lsn = ack_resp["commit_lsn"].as_u64().unwrap();

    // 9b. Stateless reconnect on Node 3 with NO Last-Event-ID & NO ?since_lsn= ->
    //     MUST auto-resume from `_stream_acks` and replay tx_lsn_hdr!
    let re_ts = current_ms();
    let re_digest = canonical_request_digest(
        "GET /realtime/v1/my_wallets",
        &alice_id,
        "phone",
        "sse-resume-1",
        re_ts,
        b"",
    );
    let (_, re_sig) = sign_digest_with_seed(&alice_phone_seed, &re_digest);
    let re_resp = http
        .get(format!("{}/realtime/v1/my_wallets", http_urls[2]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", "sse-resume-1")
        .header("x-hw-timestamp-ms", re_ts.to_string())
        .header("x-hw-signature", hex::encode(re_sig))
        .header("x-hw-min-lsn", ack_commit_lsn.to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut re_stream = Box::pin(re_resp.bytes_stream());
    let mut re_buf = String::new();
    let re_ready = next_sse_event(&mut re_stream, &mut re_buf).await;
    assert_eq!(re_ready.event, "ready");
    let re_ready_json: serde_json::Value = serde_json::from_str(&re_ready.data).unwrap();
    assert_eq!(re_ready_json["resumed_from_lsn"], ack_lsn);
    assert_eq!(re_ready_json["ack_required"], true);
    let replayed = next_sse_event(&mut re_stream, &mut re_buf).await;
    assert_eq!(replayed.event, "change");
    assert_eq!(replayed.id.as_deref(), Some(tx_lsn_hdr.to_string().as_str()));
    drop(re_stream);

    // 10. Revoke Alice's "phone" key via "laptop" on Node 4 -> Node 2's open SSE stream MUST emit `revoked` & close!
    let revoke_bytes = serde_json::to_vec(&serde_json::json!({
        "revoke_key_id": "phone"
    }))
    .unwrap();
    let mut rev_req = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[3]))
        .header("content-type", "application/json")
        .body(revoke_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /auth/v1/keys/revoke",
        &alice_id,
        "laptop",
        "revoke-phone-1",
        &revoke_bytes,
        &alice_laptop_seed,
    ) {
        rev_req = rev_req.header(k, v);
    }
    let rev_http_resp = rev_req.send().await.unwrap();
    let rev_status = rev_http_resp.status();
    let rev_body = rev_http_resp.text().await.unwrap();
    assert!(
        rev_status.is_success(),
        "keys/revoke failed with {rev_status}: {rev_body}"
    );

    let revoked_ev = next_sse_event(&mut sse_stream, &mut sse_buf).await;
    assert_eq!(revoked_ev.event, "revoked");

    // Verify revoked "phone" key can no longer sign transfers anywhere!
    let post_rev_bytes = serde_json::to_vec(&serde_json::json!({
        "from_wallet_id": alice_wallet,
        "to_wallet_id": bob_wallet,
        "amount": 10
    }))
    .unwrap();
    let mut post_rev_req = http
        .post(format!("{}/api/v1/wallets/transfer", http_urls[0]))
        .header("content-type", "application/json")
        .body(post_rev_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /api/v1/wallets/transfer",
        &alice_id,
        "phone",
        "phone-after-revoke",
        &post_rev_bytes,
        &alice_phone_seed,
    ) {
        post_rev_req = post_rev_req.header(k, v);
    }
    let post_rev_status = post_rev_req.send().await.unwrap().status();
    assert!(
        post_rev_status == reqwest::StatusCode::UNAUTHORIZED
            || post_rev_status == reqwest::StatusCode::FORBIDDEN,
        "Revoked phone key must be rejected (401 at ingress or 403 deterministically at BFT commit if Node 1 lagged by 1 wave), got {post_rev_status}"
    );

    // 11. Verify signed GET /api/v1/wallets hydrates WalletDoc cleanly
    let q_ts = current_ms();
    let q_digest = canonical_request_digest(
        "GET /api/v1/wallets",
        &alice_id,
        "laptop",
        "q-wallets-1",
        q_ts,
        b"",
    );
    let (_, q_sig) = sign_digest_with_seed(&alice_laptop_seed, &q_digest);
    let q_http_resp = http
        .get(format!("{}/api/v1/wallets", http_urls[4]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "laptop")
        .header("x-hw-nonce", "q-wallets-1")
        .header("x-hw-timestamp-ms", q_ts.to_string())
        .header("x-hw-signature", hex::encode(q_sig))
        .header("x-hw-min-lsn", tx_lsn_hdr.to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let applied_lsn_hdr = q_http_resp
        .headers()
        .get("x-applied-lsn")
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(applied_lsn_hdr >= tx_lsn_hdr);
    let q_resp: serde_json::Value = q_http_resp.json().await.unwrap();
    assert_eq!(q_resp["items"].as_array().unwrap().len(), 1);
    assert_eq!(q_resp["items"][0]["balance"], 750);
    assert_eq!(q_resp["items"][0]["user"]["org"]["name"], "Acme Corp");
    assert!(q_resp["items"][0]["user"].get("pin_hash").is_none());
    assert!(q_resp["items"][0]["user"].get("fraud_score").is_none());

    // 12. Multi-device last-key lockout protection:
    //     Now only "laptop" is active (phone was revoked). Revoking "laptop" directly MUST FAIL!
    let self_rev_bytes = serde_json::to_vec(&serde_json::json!({
        "revoke_key_id": "laptop"
    }))
    .unwrap();
    let mut self_rev_req = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[0]))
        .header("content-type", "application/json")
        .body(self_rev_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /auth/v1/keys/revoke",
        &alice_id,
        "laptop",
        "self-rev-blocked",
        &self_rev_bytes,
        &alice_laptop_seed,
    ) {
        self_rev_req = self_rev_req.header(k, v);
    }
    assert_eq!(
        self_rev_req.send().await.unwrap().status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 13. Replace single key using the standard 2-step pattern: add "tablet", then revoke "laptop"!
    let alice_tablet_seed = [0x44u8; 32];
    let add_tab_bytes = serde_json::to_vec(&serde_json::json!({
        "new_key_id": "tablet",
        "new_pubkey": pubkey_hex_from_seed(&alice_tablet_seed),
        "label": "Alice iPad"
    }))
    .unwrap();
    let mut add_tab_req = http
        .post(format!("{}/auth/v1/keys/add", http_urls[1]))
        .header("content-type", "application/json")
        .body(add_tab_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /auth/v1/keys/add",
        &alice_id,
        "laptop",
        "add-tablet-1",
        &add_tab_bytes,
        &alice_laptop_seed,
    ) {
        add_tab_req = add_tab_req.header(k, v);
    }
    let add_tab_resp: serde_json::Value = add_tab_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let add_tab_lsn = add_tab_resp["commit_lsn"].as_u64().unwrap();

    // Now revoke old "laptop" key (signed by new "tablet" key!) -> allowed since 2 keys exist!
    let rev_lap_bytes = serde_json::to_vec(&serde_json::json!({
        "revoke_key_id": "laptop"
    }))
    .unwrap();
    let mut rev_lap_req = http
        .post(format!("{}/auth/v1/keys/revoke", http_urls[1]))
        .header("content-type", "application/json")
        .header("x-hw-min-lsn", add_tab_lsn.to_string())
        .body(rev_lap_bytes.clone());
    for (k, v) in signed_post_headers(
        "POST /auth/v1/keys/revoke",
        &alice_id,
        "tablet",
        "revoke-laptop-after-add",
        &rev_lap_bytes,
        &alice_tablet_seed,
    ) {
        rev_lap_req = rev_lap_req.header(k, v);
    }
    let rot_resp: serde_json::Value = rev_lap_req
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let rot_lsn = rot_resp["commit_lsn"].as_u64().unwrap();

    // 14. Verify GET /auth/v1/keys with new "tablet" key shows 3 keys (only "tablet" active!)
    let lk_ts = current_ms();
    let lk_digest = canonical_request_digest(
        "GET /auth/v1/keys",
        &alice_id,
        "tablet",
        "list-keys-1",
        lk_ts,
        b"",
    );
    let (_, lk_sig) = sign_digest_with_seed(&alice_tablet_seed, &lk_digest);
    let lk_resp: serde_json::Value = http
        .get(format!("{}/auth/v1/keys", http_urls[2]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "tablet")
        .header("x-hw-nonce", "list-keys-1")
        .header("x-hw-timestamp-ms", lk_ts.to_string())
        .header("x-hw-signature", hex::encode(lk_sig))
        .header("x-hw-min-lsn", rot_lsn.to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = lk_resp["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    let active_ids: Vec<&str> = keys
        .iter()
        .filter(|k| k["revoked_at"].as_i64().unwrap_or(0) == 0)
        .map(|k| k["key_id"].as_str().unwrap())
        .collect();
    assert_eq!(active_ids, vec!["tablet"]);

    // Confirm old "laptop" key can no longer sign requests!
    let old_ts = current_ms();
    let old_digest = canonical_request_digest(
        "GET /auth/v1/keys",
        &alice_id,
        "laptop",
        "old-laptop-after-rotate",
        old_ts,
        b"",
    );
    let (_, old_sig) = sign_digest_with_seed(&alice_laptop_seed, &old_digest);
    let old_status = http
        .get(format!("{}/auth/v1/keys", http_urls[2]))
        .header("x-hw-principal-id", &alice_id)
        .header("x-hw-key-id", "laptop")
        .header("x-hw-nonce", "old-laptop-after-rotate")
        .header("x-hw-timestamp-ms", old_ts.to_string())
        .header("x-hw-signature", hex::encode(old_sig))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(old_status, reqwest::StatusCode::UNAUTHORIZED);

    for h in &mut handles {
        h.graceful_shutdown().await.unwrap();
    }
}
