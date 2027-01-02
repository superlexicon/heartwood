use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post};
use axum::{Json, Router};
use heartwood::{
    AcmeClusterOptions, ClusterPeer, GovernanceAuthority, HeartwoodApp, NodeRuntimeConfig,
    NodeSigningIdentity, RollbackMultisigPolicy, SqlParams, base64url_decode,
    compute_acme_backoff_delay, generate_demo_ca, parse_x509_pem_validity_ms,
};
use heartwood_wal::ENCRYPTED_MANIFEST_MAGIC;
use rcgen::{CertificateParams, KeyPair, date_time_ymd};

/// Howard Hinnant inverse civil-from-days helper so X.509 `not_before`/`not_after` tests remain
/// 100% clock-independent across any wall-clock year.
fn civil_ymd_from_unix_ms(unix_ms: u64) -> (i32, u8, u8) {
    let z = ((unix_ms / 1_000) / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

struct CsrP256PublicKey([u8; 65]);

impl rcgen::PublicKeyData for CsrP256PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

fn extract_p256_pubkey_from_csr_der(csr_der: &[u8]) -> Result<CsrP256PublicKey, String> {
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let pos = csr_der
        .windows(P256_SPKI_PREFIX.len())
        .position(|w| w == P256_SPKI_PREFIX)
        .ok_or_else(|| "PKCS#10 CSR missing P-256 SPKI header".to_string())?;
    let start = pos + P256_SPKI_PREFIX.len();
    let mut key = [0u8; 65];
    key.copy_from_slice(&csr_der[start..start + 65]);
    Ok(CsrP256PublicKey(key))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[derive(Clone)]
struct BackoffMockAcmeState {
    base_url: String,
    fail_validation: Arc<AtomicBool>,
    new_account_calls: Arc<AtomicUsize>,
    new_order_calls: Arc<AtomicUsize>,
    issued_ca_cert_pem: String,
    issued_ca_key_pem: String,
}

fn with_nonce(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        "replay-nonce",
        HeaderValue::from_static("hw-mock-acme-nonce-v1"),
    );
    resp
}

async fn start_backoff_mock_acme_server(
    fail_validation: Arc<AtomicBool>,
) -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["Mock ACME Root".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

    let new_account_calls = Arc::new(AtomicUsize::new(0));
    let new_order_calls = Arc::new(AtomicUsize::new(0));
    let chall_done = Arc::new(AtomicBool::new(false));
    let chall_done_authz = Arc::clone(&chall_done);
    let chall_done_order = Arc::clone(&chall_done);
    let chall_done_ch = Arc::clone(&chall_done);
    let leaf_pem_holder: Arc<parking_lot::Mutex<String>> =
        Arc::new(parking_lot::Mutex::new(String::new()));
    let leaf_fin = Arc::clone(&leaf_pem_holder);
    let leaf_cert = Arc::clone(&leaf_pem_holder);

    let st2 = BackoffMockAcmeState {
        base_url: base_url.clone(),
        fail_validation: fail_validation.clone(),
        new_account_calls: Arc::clone(&new_account_calls),
        new_order_calls: Arc::clone(&new_order_calls),
        issued_ca_cert_pem: ca_cert.pem(),
        issued_ca_key_pem: ca_kp.serialize_pem(),
    };

    let full_router = Router::new()
        .route(
            "/directory",
            get(|State(s): State<BackoffMockAcmeState>| async move {
                Json(serde_json::json!({
                    "newNonce": format!("{}/new-nonce", s.base_url),
                    "newAccount": format!("{}/new-account", s.base_url),
                    "newOrder": format!("{}/new-order", s.base_url),
                }))
            }),
        )
        .route(
            "/new-nonce",
            head(|| async { with_nonce(StatusCode::OK.into_response()) })
                .get(|| async { with_nonce(StatusCode::NO_CONTENT.into_response()) }),
        )
        .route(
            "/new-account",
            post(|State(s): State<BackoffMockAcmeState>| async move {
                s.new_account_calls.fetch_add(1, Ordering::SeqCst);
                let mut r = (StatusCode::CREATED, Json(serde_json::json!({"status": "valid"})))
                    .into_response();
                r.headers_mut().insert(
                    "location",
                    HeaderValue::from_str(&format!("{}/acct/1", s.base_url)).unwrap(),
                );
                with_nonce(r)
            }),
        )
        .route(
            "/new-order",
            post(move |State(s): State<BackoffMockAcmeState>| {
                let cd = Arc::clone(&chall_done_order);
                async move {
                    cd.store(false, Ordering::SeqCst);
                    s.new_order_calls.fetch_add(1, Ordering::SeqCst);
                    let mut r = (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "status": "pending",
                            "authorizations": [format!("{}/authz/1", s.base_url)],
                            "finalize": format!("{}/finalize/1", s.base_url),
                        })),
                    )
                        .into_response();
                    r.headers_mut().insert(
                        "location",
                        HeaderValue::from_str(&format!("{}/order/1", s.base_url)).unwrap(),
                    );
                    with_nonce(r)
                }
            }),
        )
        .route(
            "/authz/1",
            post(move |State(s): State<BackoffMockAcmeState>| {
                let cd = Arc::clone(&chall_done_authz);
                async move {
                    let status = if !cd.load(Ordering::SeqCst) {
                        "pending"
                    } else if s.fail_validation.load(Ordering::SeqCst) {
                        "invalid"
                    } else {
                        "valid"
                    };
                    with_nonce(
                        Json(serde_json::json!({
                            "status": status,
                            "identifier": { "type": "dns", "value": "localhost" },
                            "challenges": [{
                                "type": "tls-alpn-01",
                                "url": format!("{}/chall/1", s.base_url),
                                "token": "mocktoken123456",
                                "status": status
                            }]
                        }))
                        .into_response(),
                    )
                }
            }),
        )
        .route(
            "/chall/1",
            post(move || {
                let cd = Arc::clone(&chall_done_ch);
                async move {
                    cd.store(true, Ordering::SeqCst);
                    with_nonce(Json(serde_json::json!({"status": "processing"})).into_response())
                }
            }),
        )
        .route(
            "/finalize/1",
            post(
                move |State(s): State<BackoffMockAcmeState>, body: axum::body::Bytes| {
                    let lf = Arc::clone(&leaf_fin);
                    async move {
                        let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let payload_b64 = jws["payload"].as_str().unwrap();
                        let payload: serde_json::Value =
                            serde_json::from_slice(&base64url_decode(payload_b64).unwrap())
                                .unwrap();
                        let csr_der =
                            base64url_decode(payload["csr"].as_str().unwrap()).unwrap();
                        let csr_pubkey = extract_p256_pubkey_from_csr_der(&csr_der).unwrap();
                        let ca_key = KeyPair::from_pem(&s.issued_ca_key_pem).unwrap();
                        let mut ca_p =
                            CertificateParams::new(vec!["Mock ACME Root".into()]).unwrap();
                        ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                        let ca_c = ca_p.self_signed(&ca_key).unwrap();
                        // Issue a CA/B Forum SC-081 47-DAY leaf certificate (while `AcmeClusterOptions`
                        // intentionally leaves `cert_validity_hint_ms = 90 days`!) to prove Heartwood
                        // parses the real ASN.1 DER X.509 `Validity.notAfter`!
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64;
                        let (nb_y, nb_m, nb_d) = civil_ymd_from_unix_ms(now_ms - 86_400_000);
                        let (na_y, na_m, na_d) =
                            civil_ymd_from_unix_ms(now_ms + 47 * 86_400_000);
                        let mut leaf_p = CertificateParams::new(vec!["localhost".into()]).unwrap();
                        leaf_p.not_before = date_time_ymd(nb_y, nb_m, nb_d);
                        leaf_p.not_after = date_time_ymd(na_y, na_m, na_d);
                        let signed_leaf = leaf_p.signed_by(&csr_pubkey, &ca_c, &ca_key).unwrap();
                        *lf.lock() = format!("{}{}", signed_leaf.pem(), s.issued_ca_cert_pem);
                        with_nonce(
                            Json(serde_json::json!({
                                "status": "valid",
                                "certificate": format!("{}/cert/1", s.base_url)
                            }))
                            .into_response(),
                        )
                    }
                },
            ),
        )
        .route(
            "/cert/1",
            post(move || {
                let lc = Arc::clone(&leaf_cert);
                async move {
                    let pem = lc.lock().clone();
                    with_nonce(
                        (
                            StatusCode::OK,
                            [("content-type", "application/pem-certificate-chain")],
                            pem,
                        )
                            .into_response(),
                    )
                }
            }),
        )
        .with_state(st2);

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, full_router).await;
    });
    (
        format!("{base_url}/directory"),
        new_account_calls,
        new_order_calls,
        task,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acme_exponential_backoff_encrypted_account_cache_and_p2c_drain_grace_verify() {
    // 1. Verify production & test backoff curve bounds deterministically
    let prod_b1 = compute_acme_backoff_delay(Duration::from_secs(60), 1, 1, "_platform");
    let prod_b2 = compute_acme_backoff_delay(Duration::from_secs(60), 2, 1, "_platform");
    let prod_cap = compute_acme_backoff_delay(Duration::from_secs(60), 10, 1, "_platform");
    assert!(prod_b1 >= Duration::from_secs(30) && prod_b1 <= Duration::from_secs(36));
    assert!(prod_b2 >= Duration::from_secs(60) && prod_b2 <= Duration::from_secs(72));
    assert_eq!(prod_cap, Duration::from_secs(15 * 60));

    // 2. Boot a 4-node encrypted-at-rest AllOrNothing cluster against a failing ACME validator
    let fail_flag = Arc::new(AtomicBool::new(true));
    let (dir_url, acct_calls, order_calls, mock_task) =
        start_backoff_mock_acme_server(Arc::clone(&fail_flag)).await;

    let temp = tempfile::tempdir().unwrap();
    let platform = "hw-acme-backoff-test";
    let secret = "hw-acme-backoff-secret-2027";
    let ca = generate_demo_ca(platform).unwrap();
    let sa1 = GovernanceAuthority::generate().unwrap();
    let sa2 = GovernanceAuthority::generate().unwrap();
    let policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![sa1.public_key_bytes(), sa2.public_key_bytes()],
    };

    const PROVIDERS: [&str; 4] = ["aws", "gcp", "azure", "hetzner"];
    let mut ports = Vec::new();
    let mut meshes = Vec::new();
    let mut peers = Vec::new();
    for idx in 0..4usize {
        let nid = (idx + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        ports.push(hp);
        meshes.push(format!("127.0.0.1:{mp}"));
        let kp = temp.path().join(format!("n{nid}_ed.key"));
        let ident = NodeSigningIdentity::load_or_generate_keyfile(nid, &kp).unwrap();
        peers.push(ClusterPeer {
            node_id: nid,
            mesh_addr: format!("127.0.0.1:{mp}"),
            http_addr: format!("https://127.0.0.1:{hp}"),
            ed25519_pubkey: ident.public_key_bytes(),
            failure_domain: PROVIDERS[idx].into(),
        });
    }

    let mut handles = Vec::new();
    for idx in 0..4usize {
        let nid = (idx + 1) as u64;
        let tls_id = ca
            .issue_node_identity(nid, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let dek = blake3::derive_key("HW_BACKOFF_NODE_DEK", format!("node-{nid}").as_bytes());
        let acme_opts = AcmeClusterOptions {
            directory_url: dir_url.clone(),
            domains: vec!["localhost".into()],
            contact_emails: vec!["secops@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: None,
            check_interval: Duration::from_millis(120), // backoff >= 960 ms
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: Some(1),
            proposer_failover_step_ms: 20_000,
        };
        let app = HeartwoodApp::builder(platform)
            .worm_compaction_interval(None)
            .migration_sql(
                "CREATE TABLE probe_waves (id INT PRIMARY KEY, v INT) WITH HISTORY;",
            )
            .rollback_multisig_policy(policy.clone())
            .all_or_nothing_security()
            .drain_grace_period(Duration::from_millis(300))
            .acme_tls(acme_opts);
        let cfg = NodeRuntimeConfig {
            node_id: nid,
            http_listen: format!("127.0.0.1:{}", ports[idx]).parse().unwrap(),
            mesh_listen: meshes[idx].parse().unwrap(),
            advertise_http: format!("https://127.0.0.1:{}", ports[idx]),
            advertise_mesh: meshes[idx].clone(),
            data_dir: temp.path().join(format!("node-{nid}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: tls_id,
            platform_secret: secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: Some(temp.path().join(format!("n{nid}_ed.key"))),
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

    // Wait for initial ACME order attempt #1 to fail
    let wait_first = Instant::now() + Duration::from_secs(5);
    while order_calls.load(Ordering::SeqCst) == 0 && Instant::now() < wait_first {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        acct_calls.load(Ordering::SeqCst),
        1,
        "Expected exactly 1 ACME newAccount registration"
    );
    assert_eq!(
        order_calls.load(Ordering::SeqCst),
        1,
        "Expected exactly 1 initial failed ACME newOrder"
    );
    // Verify failed order cleaned up `SPACE_ACME_CHALLENGES` immediately!
    assert_eq!(
        handles[0]
            .bft
            .db()
            .active_acme_challenges(u64::MAX / 4)
            .len(),
        0,
        "Failed ACME authorization must clean up SPACE_ACME_CHALLENGES immediately"
    );

    // Verify encrypted-at-rest `.hwsec` ACME account key file was persisted on Node 1!
    let n1_db_dir = temp.path().join("node-1/db");
    let hwsec_files: Vec<_> = std::fs::read_dir(&n1_db_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".hwsec"))
        .collect();
    assert_eq!(
        hwsec_files.len(),
        1,
        "Expected encrypted ACME P-256 account key .hwsec file in node-1/db"
    );
    let raw_hwsec = std::fs::read(hwsec_files[0].path()).unwrap();
    assert!(
        raw_hwsec.starts_with(&ENCRYPTED_MANIFEST_MAGIC),
        "ACME account key file on disk MUST be ChaCha20-Poly1305 encrypted under node DEK!"
    );

    // 3. Fire 10 consecutive BFT SQL waves (`lsn_rx.changed()`) during the backoff window and
    //    verify `order_calls` stays strictly at 1 (ZERO retry storm!).
    for i in 1..=10i64 {
        handles[0]
            .context
            .sql_write(
                "INSERT INTO probe_waves (id, v) VALUES ($1, $2)",
                SqlParams::new().push(i).push(i * 10),
            )
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        order_calls.load(Ordering::SeqCst),
        1,
        "Exponential backoff must suppress wave-triggered ACME retry storms!"
    );

    // 4. Flip ACME validation to succeed and invoke manual renewal trigger (`POST /admin/v1/tls/renew`):
    //    Backoff clears immediately, cert epoch 1 seals across all 4 nodes, and `acct_calls` stays 1!
    fail_flag.store(false, Ordering::SeqCst);
    handles[0].trigger_acme_renewal();

    let cert_deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let all_epoch_1 = handles.iter().all(|h| {
            h.tls_resolver()
                .map(|r| r.active_bundle_epoch() == 1)
                .unwrap_or(false)
        });
        if all_epoch_1 {
            break;
        }
        assert!(
            Instant::now() < cert_deadline,
            "Timed out waiting for manual ACME renewal after clearing failure"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(
        acct_calls.load(Ordering::SeqCst),
        1,
        "Cached ACME account client must be reused across retries & renewals (0 extra newAccount calls)!"
    );

    // 4b. Verify real ASN.1 DER X.509 `Validity.notAfter` parsing on 6-day AND 47-day certificates!
    {
        let short_kp = KeyPair::generate().unwrap();
        let mut short_p = CertificateParams::new(vec!["short.heartwood.io".into()]).unwrap();
        short_p.not_before = date_time_ymd(2027, 1, 1);
        short_p.not_after = date_time_ymd(2027, 1, 7); // 6-day Let's Encrypt short-lived profile
        let short_cert = short_p.self_signed(&short_kp).unwrap();
        let (nb, na) = parse_x509_pem_validity_ms(&short_cert.pem()).unwrap();
        assert_eq!(
            na - nb,
            6 * 86_400_000,
            "6-day short-lived X.509 DER validity must parse to exact 6 days in ms"
        );

        // Even though `acme_opts.cert_validity_hint_ms` was 90 days, the issued leaf cert has a
        // 47-day X.509 `notAfter`, so `persisted_bundle` MUST schedule `not_after_ms <= 48d` and
        // `renew_after_ms <= 33d` (NEVER Day 60!).
        let persisted = handles[0]
            .bft
            .db()
            .latest_cluster_tls_bundle()
            .expect("persisted 47-day TLS bundle");
        let actual_lifetime_ms = persisted.not_after_ms - persisted.issued_at_ms;
        let renew_lead_ms = persisted.renew_after_ms - persisted.issued_at_ms;
        assert!(
            actual_lifetime_ms >= 45 * 86_400_000 && actual_lifetime_ms <= 48 * 86_400_000,
            "Expected ~47-day X.509 DER lifetime (not 90-day hint), got {} days",
            actual_lifetime_ms / 86_400_000
        );
        assert!(
            renew_lead_ms >= 30 * 86_400_000 && renew_lead_ms <= 33 * 86_400_000,
            "47-day certificate must auto-renew at ~Day 31 (2/3 lifetime), got Day {}",
            renew_lead_ms / 86_400_000
        );
    }

    // 5. Verify P2C `drain_grace_period`: while Node 1 drains for 300 ms, `/readyz` returns 503
    //    AND responses carry `x-hw-node-draining: 1` before closing listeners and checkpointing!
    let mut n1 = handles.remove(0);
    let n1_url = format!("https://127.0.0.1:{}/readyz", ports[0]);
    let drain_task = tokio::spawn(async move {
        n1.graceful_shutdown().await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let probe_http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let drain_resp = probe_http.get(&n1_url).send().await.unwrap();
    assert_eq!(drain_resp.status().as_u16(), 503);
    assert_eq!(
        drain_resp
            .headers()
            .get("x-hw-node-draining")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "Draining validator must advertise x-hw-node-draining: 1 during drain_grace_period"
    );
    drain_task.await.unwrap();
    assert!(
        temp.path().join("node-1/db/checkpoint.manifest").exists(),
        "Graceful shutdown must flush encrypted checkpoint.manifest on exit"
    );

    for mut h in handles {
        h.hard_crash_stop();
    }
    mock_task.abort();
}
