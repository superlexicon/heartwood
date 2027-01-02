//! Live 5-to-6-Node Multi-App Virtual Hosting, Three-Tier Cryptographic Governance,
//! SNI Multi-Cert ACME (`DNS-01` Wildcard + `TLS-ALPN-01` Custom Domain), RFC 9110 `421`
//! Anti-Domain-Fronting, Surgical Per-App Rollback, Live `.hws` Upgrade, Same-Origin `BLAKE3`
//! Static Web / WASM Hosting, Elastic Replica Hydration, and Cryptographic Tenant Shredding.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post, put};
use axum::{Json, Router};
use heartwood::heartwood_schema::{
    UserDataKey, canonical_admin_request_digest_with_pfs, canonical_dual_key_proof_bytes,
    canonical_request_digest, canonical_request_digest_with_pfs,
    decrypt_scoped_column_str_with_scope_key, derive_admin_x25519_keypair_from_seed,
    generate_x25519_keypair, open_role_secret_as_admin, open_user_scope_grant_with_role_secret,
    pubkey_hex_from_seed, seal_role_secret_for_admin, sign_digest_with_seed,
};
use heartwood::{
    AcmeClusterOptions, AutoscaleClusterOptions, AutoscalePolicyConfig, BlobManifestRef,
    CertifiedSuperadminSpec, ClientPfsSession, ClusterPeer, DeployHostedAppCert,
    GovernanceAuthority, HDR_ASSET_BLAKE3, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_TICKET,
    HDR_PFS_SESSION_BIND, HandshakeResponse, HeartwoodApp, HostedAppLifecycleCert,
    HostedAppLifecycleOp, NodeRole, NodeRuntimeConfig, NodeSigningIdentity,
    PublishHostedAppStaticBundleCert, ReplicaLauncherFn, RollbackCert, RollbackMultisigPolicy,
    Route53CredentialsMode, Route53Dns01Config, RunningNodeHandle, StandbyAgentConfig,
    StandbyHostSpec, StaticAssetEntry, StaticWebBundleManifest, UpgradeHostedAppSchemaCert,
    UpsertAdminAccountCert, UpsertAdminRoleCert, base64url_decode, base64url_encode,
    canonical_admin_account_pop_bytes, canonical_app_superadmin_pop_bytes,
    canonical_deploy_hosted_app_bytes, canonical_hosted_app_lifecycle_bytes,
    canonical_publish_hosted_app_static_bundle_bytes, canonical_upgrade_hosted_app_schema_bytes,
    generate_demo_ca, spawn_standby_host_agent,
};
use heartwood_bft::{
    canonical_rollback_cert_bytes, canonical_upsert_admin_account_bytes,
    canonical_upsert_admin_role_bytes,
};
use parking_lot::Mutex;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use uuid::Uuid;

const MULTIAPP_PLATFORM: &str = "heartwood-multiapp-paas-v1";
const MULTIAPP_SECRET: &str = "heartwood-multiapp-paas-cluster-secret-2027";

/// App A (`fintech_pay` on `pay.apps.localhost` — reuses Platform `*.apps.localhost` wildcard cert!).
const FINTECH_PAY_HWS_V1: &str = r#"
    schema fintech_pay v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:status",
            "blobs:write"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
        private_note: TEXT @e2ee
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection WalletDoc on Wallet {
        id,
        label,
        balance
    }

    endpoint POST "/api/v1/wallets/create" {
        auth: principal
        request {
            wallet_id: UUID,
            label: TEXT @validate(len: 1..=48),
            initial_balance: BIGINT @validate(range: 0..=10_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, account_id, label, balance)
                VALUES (@req.wallet_id, @principal.id, @req.label, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/wallets/debit" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=10_000_000)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET balance = DEBIT(balance, @req.amount)
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint POST "/api/v1/wallets/attach-kyc" {
        auth: principal
        request {
            wallet_id: UUID,
            kyc_blob: BLOB
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET kyc_blob = @req.kyc_blob
                WHERE id == @req.wallet_id;
        }
    }

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {}
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }
"#;

/// App A v2 live zero-downtime `.hws` upgrade adding `GET /api/v1/wallets/labels`!
const FINTECH_PAY_HWS_V2: &str = r#"
    schema fintech_pay v2;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:status",
            "blobs:write"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
        private_note: TEXT @e2ee
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection WalletDoc on Wallet {
        id,
        label,
        balance
    }

    endpoint POST "/api/v1/wallets/create" {
        auth: principal
        request {
            wallet_id: UUID,
            label: TEXT @validate(len: 1..=48),
            initial_balance: BIGINT @validate(range: 0..=10_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, account_id, label, balance)
                VALUES (@req.wallet_id, @principal.id, @req.label, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/wallets/debit" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=10_000_000)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET balance = DEBIT(balance, @req.amount)
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint POST "/api/v1/wallets/attach-kyc" {
        auth: principal
        request {
            wallet_id: UUID,
            kyc_blob: BLOB
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET kyc_blob = @req.kyc_blob
                WHERE id == @req.wallet_id;
        }
    }

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {}
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }

    endpoint GET "/api/v1/wallets/v2-ping" {
        auth: principal
        request {}
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }
"#;

/// App B (`med_clinic` on custom external domain `clinic.custom.test` -> dedicated `TLS-ALPN-01` cert!).
/// Intentionally ALSO declares `principal Account` to prove zero SQL catalog collision across vaults!
const MED_CLINIC_HWS: &str = r#"
    schema med_clinic v1;

    role hipaa_doctor {
        permissions: [
            "hipaa:read",
            "hipaa:decrypt",
            "ops:status"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        patient_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        diagnosis: TEXT @e2ee(decrypt_by: [hipaa_doctor])
    } with history;

    entity MedicalRecord {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        visit_code: TEXT @validate(len: 1..=32)
    } with history;

    projection RecordDoc on MedicalRecord {
        id,
        visit_code
    }

    endpoint POST "/api/v1/records/add" {
        auth: principal
        request {
            record_id: UUID,
            visit_code: TEXT @validate(len: 1..=32)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO MedicalRecord (id, account_id, visit_code)
                VALUES (@req.record_id, @principal.id, @req.visit_code);
        }
    }

    endpoint GET "/api/v1/records" {
        auth: principal
        request {}
        response {
            items: list<RecordDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM MedicalRecord WHERE account_id == @principal.id;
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

fn sign_multisig(ops: &[&GovernanceAuthority], msg: &[u8]) -> Vec<([u8; 32], Vec<u8>)> {
    ops.iter()
        .map(|op| (op.public_key_bytes(), op.sign_bytes(msg).to_vec()))
        .collect()
}

fn make_app_sa_spec(
    platform: &str,
    app_id: &str,
    label: &str,
    op: &GovernanceAuthority,
) -> CertifiedSuperadminSpec {
    let pk_hex = hex::encode(op.public_key_bytes());
    let pop_msg = canonical_app_superadmin_pop_bytes(platform, app_id, label, &pk_hex);
    CertifiedSuperadminSpec {
        label: label.to_string(),
        pubkey_hex: pk_hex,
        pop_sig_hex: hex::encode(op.sign_bytes(&pop_msg)),
    }
}

// =============================================================================
// Embedded Route 53 (`Z_ACME_ONLY`) + ACME v2 CA (`DNS-01` + Port-443 `TLS-ALPN-01`)
// =============================================================================

#[derive(Default)]
struct MockRoute53Inner {
    active_txt_records: HashMap<String, Vec<String>>,
    change_polls: HashMap<String, u64>,
}

struct MockRoute53Handle {
    base_url: String,
    state: Arc<Mutex<MockRoute53Inner>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

fn extract_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].trim())
}

impl MockRoute53Handle {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockRoute53Inner::default()));
        let st4 = Arc::clone(&state);
        let st5 = Arc::clone(&state);
        let router = Router::new()
            .route(
                "/latest/api/token",
                put(|| async { (StatusCode::OK, "imds-v2-tok") }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/",
                get(|| async { (StatusCode::OK, "heartwood-z-acme-only-role\n") }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/heartwood-z-acme-only-role",
                get(|| async {
                    Json(serde_json::json!({
                        "AccessKeyId": "ASIAHEARTWOODACME01",
                        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHEARTWOODKEY",
                        "Token": "IQoJb3JpZ2luX2VjEHeartwoodScopedZAcmeOnlySessionToken"
                    }))
                }),
            )
            .route(
                "/2013-04-01/hostedzone/{zone_id}/rrset",
                post(move |AxumPath(zone_id): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st4);
                    async move {
                        if zone_id != "Z_ACME_ONLY" {
                            return (StatusCode::FORBIDDEN, "Wrong zone").into_response();
                        }
                        let xml = String::from_utf8_lossy(&body);
                        let action = extract_tag(&xml, "Action").unwrap_or("");
                        let name = extract_tag(&xml, "Name")
                            .unwrap_or("")
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        let mut vals = Vec::new();
                        let mut rest = xml.as_ref();
                        while let Some(pos) = rest.find("<Value>\"") {
                            let after = &rest[pos + 8..];
                            if let Some(end) = after.find("\"</Value>") {
                                vals.push(after[..end].to_string());
                                rest = &after[end + 9..];
                            } else {
                                break;
                            }
                        }
                        let cid = format!("C{}", Uuid::now_v7().simple());
                        {
                            let mut g = st.lock();
                            if action == "UPSERT" {
                                g.active_txt_records.insert(name, vals);
                            } else if action == "DELETE" {
                                g.active_txt_records.remove(&name);
                            }
                            g.change_polls.insert(cid.clone(), 0);
                        }
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/xml")],
                            format!("<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/{cid}</Id><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>"),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/2013-04-01/change/{change_id}",
                get(move |AxumPath(cid): AxumPath<String>| {
                    let _ = Arc::clone(&st5);
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/xml")],
                            format!("<GetChangeResponse><ChangeInfo><Id>/change/{cid}</Id><Status>INSYNC</Status></ChangeInfo></GetChangeResponse>"),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
            stop_tx: Some(stop_tx),
        }
    }

    fn shutdown(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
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
        .ok_or_else(|| "CSR missing P-256 SPKI".to_string())?;
    let start = pos + P256_SPKI_PREFIX.len();
    let mut key = [0u8; 65];
    key.copy_from_slice(&csr_der[start..start + 65]);
    Ok(CsrP256PublicKey(key))
}

#[derive(Debug)]
struct AcmeAlpnProbeVerifier {
    captured_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for AcmeAlpnProbeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.captured_der.lock() = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[allow(deprecated)]
async fn probe_port443_tls_alpn01(
    target_addr: SocketAddr,
    sni_domain: &str,
    expected_sha256: &[u8; 32],
) -> Result<(), String> {
    heartwood_mesh::ensure_rustls_crypto_provider();
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(AcmeAlpnProbeVerifier {
        captured_der: Arc::clone(&captured),
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(target_addr)
        .await
        .map_err(|e| e.to_string())?;
    let sni = rustls::pki_types::ServerName::try_from(sni_domain.to_string())
        .map_err(|e| e.to_string())?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| e.to_string())?;
    if tls_stream.get_ref().1.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return Err("Missing acme-tls/1 ALPN".into());
    }
    let cert_der = captured.lock().clone().ok_or("No cert")?;
    let mut inner_octet = vec![0x04, 0x20];
    inner_octet.extend_from_slice(expected_sha256);
    if !cert_der
        .windows(inner_octet.len())
        .any(|w| w == inner_octet.as_slice())
    {
        return Err("Digest mismatch".into());
    }
    Ok(())
}

#[derive(Clone)]
struct AcmeAccountRec {
    pubkey_sec1: [u8; 65],
    jwk_thumbprint: String,
}

#[derive(Clone)]
struct AcmeAuthzRec {
    domain: String,
    wildcard: bool,
    status: String,
    dns_token: String,
    alpn_token: String,
}

#[derive(Clone)]
struct AcmeOrderRec {
    domains: Vec<String>,
    #[allow(dead_code)]
    authz_ids: Vec<String>,
    status: String,
    cert_pem: Option<String>,
}

struct MockAcmeCaState {
    base_url: String,
    ca_key: KeyPair,
    ca_cert: Certificate,
    ca_pem: String,
    route53: Arc<Mutex<MockRoute53Inner>>,
    cname_fqdn: String,
    tls_alpn_probe_target: SocketAddr,
    issued_certs_count: AtomicU64,
    nonces: Mutex<Vec<String>>,
    accounts: Mutex<HashMap<String, AcmeAccountRec>>,
    authzs: Mutex<HashMap<String, AcmeAuthzRec>>,
    orders: Mutex<HashMap<String, AcmeOrderRec>>,
}

struct MockAcmeCaHandle {
    directory_url: String,
    ca_pem: String,
    state: Arc<MockAcmeCaState>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockAcmeCaHandle {
    async fn start(
        route53: Arc<Mutex<MockRoute53Inner>>,
        cname_fqdn: String,
        tls_alpn_probe_target: SocketAddr,
    ) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "MultiAppWebPkiRootCA-2027");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(MockAcmeCaState {
            base_url: base_url.clone(),
            ca_key,
            ca_cert,
            ca_pem: ca_pem.clone(),
            route53,
            cname_fqdn,
            tls_alpn_probe_target,
            issued_certs_count: AtomicU64::new(0),
            nonces: Mutex::new(Vec::new()),
            accounts: Mutex::new(HashMap::new()),
            authzs: Mutex::new(HashMap::new()),
            orders: Mutex::new(HashMap::new()),
        });

        let router = Router::new()
            .route(
                "/directory",
                get(|State(st): State<Arc<MockAcmeCaState>>| async move {
                    let b = &st.base_url;
                    Json(serde_json::json!({
                        "newNonce": format!("{b}/new-nonce"),
                        "newAccount": format!("{b}/new-account"),
                        "newOrder": format!("{b}/new-order"),
                    }))
                }),
            )
            .route(
                "/new-nonce",
                head(|State(st): State<Arc<MockAcmeCaState>>| async move {
                    with_nonce(&st, StatusCode::NO_CONTENT, ().into_response())
                })
                .get(|State(st): State<Arc<MockAcmeCaState>>| async move {
                    with_nonce(&st, StatusCode::NO_CONTENT, ().into_response())
                }),
            )
            .route("/new-account", post(acme_new_account))
            .route("/new-order", post(acme_new_order))
            .route("/order/{id}", post(acme_get_order))
            .route("/authz/{id}", post(acme_get_authz))
            .route("/chall/{id}/{kind}", post(acme_trigger_challenge))
            .route("/finalize/{id}", post(acme_finalize_order))
            .route("/cert/{id}", post(acme_download_cert))
            .with_state(Arc::clone(&state));

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        Self {
            directory_url: format!("{base_url}/directory"),
            ca_pem,
            state,
            stop_tx: Some(stop_tx),
        }
    }

    fn issued_count(&self) -> u64 {
        self.state.issued_certs_count.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn with_nonce(st: &MockAcmeCaState, status: StatusCode, mut resp: Response) -> Response {
    *resp.status_mut() = status;
    let n = format!("n-{}", Uuid::now_v7().simple());
    st.nonces.lock().push(n.clone());
    resp.headers_mut().insert("replay-nonce", n.parse().unwrap());
    resp
}

fn verify_jws(
    st: &MockAcmeCaState,
    raw: &[u8],
    expect_jwk: bool,
) -> Result<(Option<AcmeAccountRec>, Vec<u8>), Response> {
    let env: serde_json::Value = serde_json::from_slice(raw).unwrap();
    let prot_b64 = env["protected"].as_str().unwrap();
    let pay_b64 = env["payload"].as_str().unwrap();
    let sig_b64 = env["signature"].as_str().unwrap();
    let prot: serde_json::Value =
        serde_json::from_slice(&base64url_decode(prot_b64).unwrap()).unwrap();
    let nonce = prot["nonce"].as_str().unwrap_or("");
    {
        let mut nonces = st.nonces.lock();
        if let Some(pos) = nonces.iter().position(|n| n == nonce) {
            nonces.remove(pos);
        } else {
            return Err(with_nonce(
                st,
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"type": "urn:ietf:params:acme:error:badNonce"}))
                    .into_response(),
            ));
        }
    }
    let acct = if expect_jwk {
        let jwk = &prot["jwk"];
        let x = base64url_decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = base64url_decode(jwk["y"].as_str().unwrap()).unwrap();
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap()
        );
        let mut sha = Sha256::new();
        sha.update(canonical.as_bytes());
        AcmeAccountRec {
            pubkey_sec1: sec1,
            jwk_thumbprint: base64url_encode(&sha.finalize()),
        }
    } else {
        let kid = prot["kid"].as_str().unwrap();
        st.accounts.lock().get(kid).cloned().unwrap()
    };
    let signing_input = format!("{prot_b64}.{pay_b64}");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &acct.pubkey_sec1)
        .verify(
            signing_input.as_bytes(),
            &base64url_decode(sig_b64).unwrap(),
        )
        .unwrap();
    let pay = if pay_b64.is_empty() {
        Vec::new()
    } else {
        base64url_decode(pay_b64).unwrap()
    };
    Ok((Some(acct), pay))
}

async fn acme_new_account(State(st): State<Arc<MockAcmeCaState>>, body: Bytes) -> Response {
    let (acct, _) = match verify_jws(&st, &body, true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let kid = format!("{}/acct/{}", st.base_url, Uuid::now_v7().simple());
    st.accounts.lock().insert(kid.clone(), acct.unwrap());
    let mut r = with_nonce(
        &st,
        StatusCode::CREATED,
        Json(serde_json::json!({"status": "valid"})).into_response(),
    );
    r.headers_mut().insert(header::LOCATION, kid.parse().unwrap());
    r
}

async fn acme_new_order(State(st): State<Arc<MockAcmeCaState>>, body: Bytes) -> Response {
    let (_, pay) = match verify_jws(&st, &body, false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let req: serde_json::Value = serde_json::from_slice(&pay).unwrap();
    let mut domains = Vec::new();
    let mut authz_ids = Vec::new();
    let mut authz_urls = Vec::new();
    for ident in req["identifiers"].as_array().unwrap() {
        let raw_dom = ident["value"].as_str().unwrap().to_string();
        let is_wc = raw_dom.starts_with("*.");
        let base_dom = raw_dom.trim_start_matches("*.").to_string();
        let aid = Uuid::now_v7().simple().to_string();
        st.authzs.lock().insert(
            aid.clone(),
            AcmeAuthzRec {
                domain: base_dom,
                wildcard: is_wc,
                status: "pending".into(),
                dns_token: format!("dnstok{}", Uuid::now_v7().simple()),
                alpn_token: format!("alpntok{}", Uuid::now_v7().simple()),
            },
        );
        domains.push(raw_dom);
        authz_urls.push(format!("{}/authz/{aid}", st.base_url));
        authz_ids.push(aid);
    }
    let oid = Uuid::now_v7().simple().to_string();
    st.orders.lock().insert(
        oid.clone(),
        AcmeOrderRec {
            domains,
            authz_ids,
            status: "pending".into(),
            cert_pem: None,
        },
    );
    let mut r = with_nonce(
        &st,
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "pending",
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{oid}", st.base_url),
        }))
        .into_response(),
    );
    r.headers_mut().insert(
        header::LOCATION,
        format!("{}/order/{oid}", st.base_url).parse().unwrap(),
    );
    r
}

async fn acme_get_order(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = verify_jws(&st, &body, false) {
        return r;
    }
    let ord = st.orders.lock().get(&oid).cloned().unwrap();
    let cert_url = ord
        .cert_pem
        .as_ref()
        .map(|_| format!("{}/cert/{oid}", st.base_url));
    with_nonce(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({
            "status": ord.status,
            "finalize": format!("{}/finalize/{oid}", st.base_url),
            "certificate": cert_url,
        }))
        .into_response(),
    )
}

async fn acme_get_authz(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(aid): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = verify_jws(&st, &body, false) {
        return r;
    }
    let az = st.authzs.lock().get(&aid).cloned().unwrap();
    let mut challenges = vec![serde_json::json!({
        "type": "dns-01",
        "url": format!("{}/chall/{aid}/dns-01", st.base_url),
        "token": az.dns_token,
        "status": az.status,
    })];
    if !az.wildcard {
        challenges.push(serde_json::json!({
            "type": "tls-alpn-01",
            "url": format!("{}/chall/{aid}/tls-alpn-01", st.base_url),
            "token": az.alpn_token,
            "status": az.status,
        }));
    }
    with_nonce(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({
            "status": az.status,
            "identifier": { "type": "dns", "value": az.domain },
            "wildcard": az.wildcard,
            "challenges": challenges,
        }))
        .into_response(),
    )
}

async fn acme_trigger_challenge(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath((aid, kind)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let (acct_opt, _) = match verify_jws(&st, &body, false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let acct = acct_opt.unwrap();
    let az = st.authzs.lock().get(&aid).cloned().unwrap();

    if kind == "dns-01" {
        let key_auth = format!("{}.{}", az.dns_token, acct.jwk_thumbprint);
        let mut sha = Sha256::new();
        sha.update(key_auth.as_bytes());
        let expected_txt = base64url_encode(&sha.finalize());
        let fqdn = st.cname_fqdn.trim_end_matches('.').to_ascii_lowercase();
        let found = st
            .route53
            .lock()
            .active_txt_records
            .get(&fqdn)
            .is_some_and(|vals| vals.contains(&expected_txt));
        if !found {
            st.authzs.lock().get_mut(&aid).unwrap().status = "invalid".into();
            return with_nonce(&st, StatusCode::BAD_REQUEST, "missing txt".into_response());
        }
    } else if kind == "tls-alpn-01" {
        let key_auth = format!("{}.{}", az.alpn_token, acct.jwk_thumbprint);
        let mut sha = Sha256::new();
        sha.update(key_auth.as_bytes());
        let expected_sha256: [u8; 32] = sha.finalize().into();
        if let Err(e) =
            probe_port443_tls_alpn01(st.tls_alpn_probe_target, &az.domain, &expected_sha256).await
        {
            st.authzs.lock().get_mut(&aid).unwrap().status = "invalid".into();
            return with_nonce(&st, StatusCode::BAD_REQUEST, e.into_response());
        }
    }
    st.authzs.lock().get_mut(&aid).unwrap().status = "valid".into();
    with_nonce(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({"status": "valid"})).into_response(),
    )
}

async fn acme_finalize_order(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let (_, pay) = match verify_jws(&st, &body, false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let req: serde_json::Value = serde_json::from_slice(&pay).unwrap();
    let csr_der = base64url_decode(req["csr"].as_str().unwrap()).unwrap();
    let csr_pubkey = extract_p256_pubkey_from_csr_der(&csr_der).unwrap();
    let ord = st.orders.lock().get(&oid).cloned().unwrap();
    let mut params = CertificateParams::new(ord.domains.clone()).unwrap();
    let serial = st.issued_certs_count.fetch_add(1, Ordering::AcqRel) + 1;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("multiapp-acme-cert-{serial}"));
    let leaf = params
        .signed_by(&csr_pubkey, &st.ca_cert, &st.ca_key)
        .unwrap();
    let chain = format!("{}{}", leaf.pem(), st.ca_pem);
    {
        let mut orders = st.orders.lock();
        let o = orders.get_mut(&oid).unwrap();
        o.status = "valid".into();
        o.cert_pem = Some(chain);
    }
    with_nonce(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "valid",
            "certificate": format!("{}/cert/{oid}", st.base_url),
        }))
        .into_response(),
    )
}

async fn acme_download_cert(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = verify_jws(&st, &body, false) {
        return r;
    }
    let pem = st.orders.lock().get(&oid).unwrap().cert_pem.clone().unwrap();
    with_nonce(
        &st,
        StatusCode::OK,
        ([(header::CONTENT_TYPE, "application/pem-certificate-chain")], pem).into_response(),
    )
}

// =============================================================================
// Browser WebPKI + PFS Client Helpers
// =============================================================================

fn browser_client_for_port(acme_ca_pem: &str, port: u16) -> reqwest::Client {
    let root = reqwest::Certificate::from_pem(acme_ca_pem.as_bytes()).unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    reqwest::Client::builder()
        .add_root_certificate(root)
        .resolve("localhost", addr)
        .resolve("pay.apps.localhost", addr)
        .resolve("clinic.custom.test", addr)
        .build()
        .unwrap()
}

async fn handshake_with_domain(
    http: &reqwest::Client,
    base_url: &str,
    expected_node_pk: &[u8; 32],
    pin_to_responder_node: bool,
) -> ClientPfsSession {
    let (esk, mut hs_req) = ClientPfsSession::initiate(format!("hs-{}", Uuid::now_v7())).unwrap();
    hs_req.pin_to_responder_node = pin_to_responder_node;
    let hs_resp: HandshakeResponse = http
        .post(format!("{base_url}/auth/v1/pki/handshake"))
        .json(&hs_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    ClientPfsSession::complete(
        MULTIAPP_PLATFORM,
        esk,
        &hs_req,
        &hs_resp,
        expected_node_pk,
    )
    .unwrap()
}

async fn pfs_send_bytes(
    http: &reqwest::Client,
    pfs: &ClientPfsSession,
    method: reqwest::Method,
    base_url: &str,
    path: &str,
    raw_body: &[u8],
    extra_headers: &[(&str, String)],
) -> (reqwest::StatusCode, HeaderMap, Vec<u8>) {
    let enc = pfs
        .encrypt_request(method.as_str(), path, None, raw_body)
        .unwrap();
    let mut req = http
        .request(method, format!("{base_url}{path}"))
        .header(HDR_ENVELOPE_TICKET, &enc.ticket_hex);
    if let Some(ref nh) = enc.nonce_hex {
        req = req.header(HDR_ENVELOPE_NONCE, nh);
    }
    for (k, v) in extra_headers {
        req = req.header(*k, v);
    }
    let resp = req.body(enc.ciphertext_body).send().await.unwrap();
    let status = resp.status();
    let resp_hdrs = resp.headers().clone();
    let nonce_opt = resp_hdrs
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
    (status, resp_hdrs, dec)
}

async fn pfs_send_json(
    http: &reqwest::Client,
    pfs: &ClientPfsSession,
    method: reqwest::Method,
    base_url: &str,
    path: &str,
    payload: Option<&serde_json::Value>,
    extra_headers: &[(&str, String)],
) -> (reqwest::StatusCode, serde_json::Value) {
    let raw = match payload {
        Some(v) => serde_json::to_vec(v).unwrap(),
        None => Vec::new(),
    };
    let (status, _, dec) =
        pfs_send_bytes(http, pfs, method, base_url, path, &raw, extra_headers).await;
    let json = serde_json::from_slice(&dec).unwrap_or(serde_json::Value::Null);
    (status, json)
}

struct TestUser {
    account_id: String,
    key_id: String,
    dev_seed: [u8; 32],
    #[allow(dead_code)]
    udk: UserDataKey,
}

impl TestUser {
    fn sign_pfs_headers(
        &self,
        pfs: &ClientPfsSession,
        endpoint_id: &str,
        body: &[u8],
    ) -> Vec<(&'static str, String)> {
        let ts = current_ms();
        let nonce = format!("n-{}", Uuid::now_v7());
        let dig = canonical_request_digest_with_pfs(
            Some(&pfs.session_id),
            endpoint_id,
            &self.account_id,
            &self.key_id,
            &nonce,
            ts,
            body,
        );
        let (_, sig) = sign_digest_with_seed(&self.dev_seed, &dig);
        vec![
            (HDR_PFS_SESSION_BIND, pfs.session_id.clone()),
            ("x-hw-principal-id", self.account_id.clone()),
            ("x-hw-key-id", self.key_id.clone()),
            ("x-hw-nonce", nonce),
            ("x-hw-timestamp-ms", ts.to_string()),
            ("x-hw-signature", hex::encode(sig)),
        ]
    }
}

fn sign_admin_headers(
    pfs: &ClientPfsSession,
    endpoint_id: &str,
    admin_id: &str,
    admin_gov: &GovernanceAuthority,
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let ts = current_ms();
    let nonce = format!("adm-{}", Uuid::now_v7());
    let dig = canonical_admin_request_digest_with_pfs(
        Some(&pfs.session_id),
        endpoint_id,
        admin_id,
        &nonce,
        ts,
        body,
    );
    vec![
        (HDR_PFS_SESSION_BIND, pfs.session_id.clone()),
        ("x-hw-admin-id", admin_id.to_string()),
        ("x-hw-nonce", nonce),
        ("x-hw-timestamp-ms", ts.to_string()),
        ("x-hw-signature", hex::encode(admin_gov.sign_bytes(&dig))),
    ]
}

// =============================================================================
// Full 5-to-6-Node Multi-App Virtual Hosting & Same-Origin Static Web E2E Suite
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn five_node_multi_app_virtual_hosting_three_tier_governance_surgical_rollback_sni_acme_and_static_web_verify()
{
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let mesh_ca = Arc::new(generate_demo_ca(MULTIAPP_PLATFORM).unwrap());

    // Tier-1 Platform Superadmins (`2-of-3`: plat_op1..3)
    let plat_op1 = GovernanceAuthority::from_seed_bytes(&[0x11u8; 32]).unwrap();
    let plat_op2 = GovernanceAuthority::from_seed_bytes(&[0x12u8; 32]).unwrap();
    let plat_op3 = GovernanceAuthority::from_seed_bytes(&[0x13u8; 32]).unwrap();
    let plat_policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            plat_op1.public_key_bytes(),
            plat_op2.public_key_bytes(),
            plat_op3.public_key_bytes(),
        ],
    };

    // Tier-2 App A (`fintech_pay`) Sovereign Superadmins (`2-of-3`: pay_op1..3 — distinct from Platform!)
    let pay_op1 = GovernanceAuthority::from_seed_bytes(&[0x21u8; 32]).unwrap();
    let pay_op2 = GovernanceAuthority::from_seed_bytes(&[0x22u8; 32]).unwrap();
    let pay_op3 = GovernanceAuthority::from_seed_bytes(&[0x23u8; 32]).unwrap();

    // Tier-2 App B (`med_clinic`) Superadmins (`2-of-3`: clinic_op1..3 — distinct from Platform & App A!)
    let clinic_op1 = GovernanceAuthority::from_seed_bytes(&[0x31u8; 32]).unwrap();
    let clinic_op2 = GovernanceAuthority::from_seed_bytes(&[0x32u8; 32]).unwrap();
    let clinic_op3 = GovernanceAuthority::from_seed_bytes(&[0x33u8; 32]).unwrap();

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::with_capacity(5);
    let mut https_ports = Vec::with_capacity(5);
    let mut https_urls = Vec::with_capacity(5);
    let mut mesh_addrs = Vec::with_capacity(5);
    let node_deks: [[u8; 32]; 5] = [
        [0x81u8; 32],
        [0x82u8; 32],
        [0x83u8; 32],
        [0x84u8; 32],
        [0x85u8; 32],
    ];
    for i in 0..5usize {
        let nid = (i + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        https_ports.push(hp);
        https_urls.push(h_url.clone());
        mesh_addrs.push(m_addr.clone());
        peers.push(ClusterPeer {
            node_id: nid,
            mesh_addr: m_addr,
            http_addr: h_url,
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(MULTIAPP_SECRET.as_bytes(), nid),
            failure_domain: PROVIDERS[i].to_string(),
        });
    }

    let mut mock_r53 = MockRoute53Handle::start().await;
    let cname_fqdn = "_acme-challenge.acme-zone.localhost".to_string();
    // Probe TLS-ALPN-01 on Node 2 (`https_ports[1]`) while Node 3 (`prefer_proposer_node_id = Some(3)`) proposes!
    let mut mock_acme = MockAcmeCaHandle::start(
        Arc::clone(&mock_r53.state),
        cname_fqdn.clone(),
        SocketAddr::from(([127, 0, 0, 1], https_ports[1])),
    )
    .await;

    // Zero-secret Standby Agent `101` (`scaleway`)
    let rep101_https_port = free_port();
    let rep101_mesh_port = free_port();
    let rep101_https_url = format!("https://localhost:{rep101_https_port}");
    let rep101_mesh_addr = format!("127.0.0.1:{rep101_mesh_port}");
    let rep101_key_path = data_root.join("standby_101.ed25519");
    let rep101_sign =
        NodeSigningIdentity::load_or_generate_keyfile(101, &rep101_key_path).unwrap();
    let rep101_pubkey = rep101_sign.public_key_bytes();
    let standby_101_dir = data_root.join("standby-work-101");
    let rep101_active_dir: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));

    let launcher_ca = Arc::clone(&mesh_ca);
    let launcher_pol = plat_policy.clone();
    let launcher_peers = peers.clone();
    let launcher_key_path = rep101_key_path.clone();
    let launcher_dir_slot = Arc::clone(&rep101_active_dir);
    let launcher: ReplicaLauncherFn = Arc::new(move |params| {
        let ca_i = Arc::clone(&launcher_ca);
        let pol = launcher_pol.clone();
        let peers_i = launcher_peers.clone();
        let kp = launcher_key_path.clone();
        let dir_slot = Arc::clone(&launcher_dir_slot);
        Box::pin(async move {
            *dir_slot.lock() = Some(params.data_dir.clone());
            let ident = ca_i.issue_node_identity(
                params.replica_node_id,
                &["localhost".into(), "127.0.0.1".into()],
            )?;
            let port: u16 = params
                .replica_https_addr
                .rsplit(':')
                .next()
                .unwrap()
                .parse()?;
            let app = HeartwoodApp::builder(MULTIAPP_PLATFORM)
                .node_role(NodeRole::ElasticReplica)
                .worm_compaction_interval(None)
                .rollback_multisig_policy(pol)
                .all_or_nothing_security()
                .public_enable_tls(true)
                .autoscale(AutoscaleClusterOptions {
                    policy: AutoscalePolicyConfig::default(),
                    standby_hosts: Vec::new(),
                    telemetry_interval: Duration::from_millis(110),
                    target_rps_per_node: 500,
                    target_sse_per_node: 1_000,
                });
            let cfg = NodeRuntimeConfig {
                node_id: params.replica_node_id,
                http_listen: format!("127.0.0.1:{port}").parse()?,
                mesh_listen: params.replica_mesh_addr.parse()?,
                advertise_http: params.replica_https_addr,
                advertise_mesh: params.replica_mesh_addr,
                data_dir: params.data_dir,
                bootstrap_members: peers_i,
                join_seed_mesh: None,
                identity: ident,
                platform_secret: MULTIAPP_SECRET.into(),
                require_signed_blob_urls: true,
                ed25519_key_file: Some(kp),
                governance_admin_pubkey: None,
                join_governance_sig: Vec::new(),
                disk_encryption_key: Some(params.ephemeral_ram_dek),
                sync_wal: false,
            };
            let h = app.start_node(cfg).await?;
            h.set_synthetic_load_override(Some(5));
            Ok(h)
        })
    });

    let mut agent_101 = spawn_standby_host_agent(
        StandbyAgentConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            platform_name: MULTIAPP_PLATFORM.into(),
            core_validators: peers.clone(),
            quorum_size: 4,
            work_dir: standby_101_dir.clone(),
        },
        launcher,
    )
    .await
    .unwrap();

    let autoscale_opts = AutoscaleClusterOptions {
        policy: AutoscalePolicyConfig {
            min_core_validators: 5,
            max_elastic_replicas: 1,
            scale_up_threshold_pct: 70,
            scale_down_threshold_pct: 25,
            scale_up_sustain_ms: 250,
            scale_down_cooldown_ms: 300,
            sample_stale_ms: 10_000,
            telemetry_retention_ms: 60_000,
            lease_ttl_ms: 60_000,
        },
        standby_hosts: vec![StandbyHostSpec {
            replica_node_id: 101,
            standby_agent_url: format!("http://{}", agent_101.listen_addr),
            replica_https_addr: rep101_https_url.clone(),
            replica_mesh_addr: rep101_mesh_addr,
            replica_ed25519_pubkey: rep101_pubkey,
            failure_domain: "scaleway".into(),
        }],
        telemetry_interval: Duration::from_millis(120),
        target_rps_per_node: 500,
        target_sse_per_node: 1_000,
    };

    let mut handles: Vec<RunningNodeHandle> = Vec::with_capacity(5);
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = mesh_ca
            .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let r53_opt = if node_id == 1 {
            Some(Route53Dns01Config {
                challenge_hosted_zone_id: "Z_ACME_ONLY".into(),
                cname_record_fqdn: Some(cname_fqdn.clone()),
                endpoint_base_url: mock_r53.base_url.clone(),
                region: "us-east-1".into(),
                credentials: Route53CredentialsMode::Ec2ImdsV2 {
                    imds_base_url: mock_r53.base_url.clone(),
                },
            })
        } else {
            None
        };
        let acme_opts = AcmeClusterOptions {
            directory_url: mock_acme.directory_url.clone(),
            domains: vec!["*.apps.localhost".into(), "localhost".into()],
            contact_emails: vec!["infra@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: r53_opt,
            check_interval: Duration::from_millis(100),
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: Some(3),
            proposer_failover_step_ms: 15_000,
        };
        let app = HeartwoodApp::builder(MULTIAPP_PLATFORM)
            .worm_compaction_interval(None)
            .rollback_multisig_policy(plat_policy.clone())
            .all_or_nothing_security()
            .autoscale(autoscale_opts.clone())
            .acme_tls(acme_opts);
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_ports[idx]).parse().unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: data_root.join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: MULTIAPP_SECRET.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(node_deks[idx]),
            sync_wal: false,
        };
        let h = app.start_node(cfg).await.unwrap();
        h.set_synthetic_load_override(Some(10));
        handles.push(h);
    }
    for h in &mut handles {
        h.wait_ready(Duration::from_secs(12)).await.unwrap();
    }

    // Wait for Platform wildcard cert (`*.apps.localhost` + `localhost`) on all 5 Core Validators!
    let wait_plat_cert = Instant::now();
    loop {
        if handles
            .iter()
            .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 1)
        {
            break;
        }
        assert!(wait_plat_cert.elapsed() < Duration::from_secs(12));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(mock_acme.issued_count(), 1);

    let http_n1 = browser_client_for_port(&mock_acme.ca_pem, https_ports[0]);
    let http_n4 = browser_client_for_port(&mock_acme.ca_pem, https_ports[3]);

    // Onboard a Tier-1 Platform Ops Admin (`plat-ops`) on `https://localhost:<p0>`
    let pfs_plat_n1 =
        handshake_with_domain(&http_n1, &https_urls[0], &peers[0].ed25519_pubkey, true).await;
    let exp = current_ms() + 180_000;
    let (_, plat_ops_xpub) = derive_admin_x25519_keypair_from_seed(&[0x19u8; 32]);
    let plat_ops_gov = GovernanceAuthority::from_seed_bytes(&[0x19u8; 32]).unwrap();
    let mut plat_role = UpsertAdminRoleCert {
        role_name: "plat_ops_role".into(),
        permissions: vec!["ops:status".into(), "ops:metrics".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(plat_ops_xpub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Platform ops".into(),
        nonce: "plat-role-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    plat_role.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_upsert_admin_role_bytes(&plat_role),
    );
    let (st, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": plat_role })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let plat_ops_ed_hex = hex::encode(plat_ops_gov.public_key_bytes());
    let plat_ops_x_hex = hex::encode(plat_ops_xpub);
    let plat_ops_pop = canonical_admin_account_pop_bytes("plat-ops", &plat_ops_ed_hex, &plat_ops_x_hex);
    let mut plat_adm = UpsertAdminAccountCert {
        admin_id: "plat-ops".into(),
        label: "Platform SRE".into(),
        ed25519_pubkey_hex: plat_ops_ed_hex,
        x25519_pubkey_hex: plat_ops_x_hex,
        admin_pop_sig_hex: hex::encode(plat_ops_gov.sign_bytes(&plat_ops_pop)),
        roles: vec!["plat_ops_role".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: None,
        wrapped_role_keys: BTreeMap::new(),
        reason: "Onboard SRE".into(),
        nonce: "plat-adm-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    plat_adm.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_upsert_admin_account_bytes(&plat_adm),
    );
    let (st, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/admin/v1/rbac/admins/upsert",
        Some(&serde_json::json!({ "cert": plat_adm })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // =========================================================================
    // Phase 1: Zero-Downtime Dynamic Deployment of 2 Unrelated Apps (`fintech_pay` & `med_clinic`)
    // =========================================================================
    let mut deploy_pay = DeployHostedAppCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "fintech_pay".into(),
        shared_vault_id: None,
        display_name: "FinTech Pay".into(),
        domains: vec!["pay.apps.localhost".into()], // Covered by `*.apps.localhost` -> 0 extra ACME orders!
        hws_source: FINTECH_PAY_HWS_V1.into(),
        sovereign_governance: true,
        max_rps_quota: Some(500),
        allowed_cors_origins: vec!["https://pay.apps.localhost".into()],
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-sa-1", &pay_op1),
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-sa-2", &pay_op2),
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-sa-3", &pay_op3),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy Sovereign FinTech App".into(),
        nonce: "deploy-pay-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_pay.approvals = sign_multisig(
        &[&plat_op1, &plat_op3],
        &canonical_deploy_hosted_app_bytes(&deploy_pay),
    );
    let (st_dp, dp_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        Some(&serde_json::json!({ "cert": deploy_pay })),
        &[],
    )
    .await;
    assert_eq!(st_dp, StatusCode::OK, "Deploy fintech_pay failed: {dp_json}");
    assert_eq!(dp_json["app_id"], "fintech_pay");
    assert_eq!(dp_json["app_commit_lsn"], 1);

    let mut deploy_clinic = DeployHostedAppCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "med_clinic".into(),
        shared_vault_id: None,
        display_name: "Med Clinic".into(),
        domains: vec!["clinic.custom.test".into()], // Custom external domain -> auto port-443 TLS-ALPN-01!
        hws_source: MED_CLINIC_HWS.into(),
        sovereign_governance: true,
        max_rps_quota: Some(500),
        allowed_cors_origins: vec!["https://clinic.custom.test".into()],
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(MULTIAPP_PLATFORM, "med_clinic", "clinic-sa-1", &clinic_op1),
            make_app_sa_spec(MULTIAPP_PLATFORM, "med_clinic", "clinic-sa-2", &clinic_op2),
            make_app_sa_spec(MULTIAPP_PLATFORM, "med_clinic", "clinic-sa-3", &clinic_op3),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy Sovereign Clinic App".into(),
        nonce: "deploy-clinic-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_clinic.approvals = sign_multisig(
        &[&plat_op2, &plat_op3],
        &canonical_deploy_hosted_app_bytes(&deploy_clinic),
    );
    let (st_dc, dc_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        Some(&serde_json::json!({ "cert": deploy_clinic })),
        &[],
    )
    .await;
    assert_eq!(st_dc, StatusCode::OK, "Deploy med_clinic failed: {dc_json}");
    assert_eq!(dc_json["app_commit_lsn"], 1);

    // Wait for `slot = "app:med_clinic"` dedicated `TLS-ALPN-01` SNI cert to provision & hot-swap on all 5 nodes!
    let wait_clinic_ssl = Instant::now();
    loop {
        if handles
            .iter()
            .all(|h| h.tls_resolver().unwrap().slot_bundle_epoch("app:med_clinic") == 1)
        {
            break;
        }
        assert!(
            wait_clinic_ssl.elapsed() < Duration::from_secs(12),
            "Timed out waiting for custom-domain TLS-ALPN-01 SNI cert for clinic.custom.test"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    // Exactly 2 ACME certs issued across the entire cluster:
    // #1: Platform `*.apps.localhost` (reused by `pay.apps.localhost` -> 0 extra orders!)
    // #2: Custom external domain `clinic.custom.test` via port-443 `TLS-ALPN-01`!
    assert_eq!(
        mock_acme.issued_count(),
        2,
        "pay.apps.localhost MUST reuse *.apps.localhost (0 extra orders), while clinic.custom.test gets 1 dedicated TLS-ALPN-01 cert!"
    );

    // Verify physical isolated vault directories exist on all 5 Core Validators!
    for nid in 1..=5 {
        assert!(data_root.join(format!("node-{nid}/apps/fintech_pay")).exists());
        assert!(data_root.join(format!("node-{nid}/apps/med_clinic")).exists());
    }

    // =========================================================================
    // Phase 2: SNI Multi-Cert Handshakes + RFC 9110 `421 Misdirected Request`
    //          + Cross-App PFS Session-Ticket Replay Rejection
    // =========================================================================
    let pay_n1_url = format!("https://pay.apps.localhost:{}", https_ports[0]);
    let pay_n4_url = format!("https://pay.apps.localhost:{}", https_ports[3]);
    let clinic_n1_url = format!("https://clinic.custom.test:{}", https_ports[0]);
    let clinic_n4_url = format!("https://clinic.custom.test:{}", https_ports[3]);

    // Both virtual hosts pass WebPKI TLS 1.3 + Ed25519-pinned X.509 PFS handshake simultaneously!
    let pfs_pay_n1 =
        handshake_with_domain(&http_n1, &pay_n1_url, &peers[0].ed25519_pubkey, true).await;
    let pfs_pay_n4 =
        handshake_with_domain(&http_n4, &pay_n4_url, &peers[3].ed25519_pubkey, true).await;
    let pfs_clinic_n1 =
        handshake_with_domain(&http_n1, &clinic_n1_url, &peers[0].ed25519_pubkey, true).await;
    let pfs_clinic_n4 =
        handshake_with_domain(&http_n4, &clinic_n4_url, &peers[3].ed25519_pubkey, true).await;

    // Attack 2a — RFC 9110 `421 Misdirected Request` Domain-Fronting Attack:
    // Connect over TLS with `SNI = clinic.custom.test` (`clinic_n1_url`) and spoof `Host: pay.apps.localhost`!
    let fronted_resp = http_n1
        .get(format!("{clinic_n1_url}/healthz"))
        .header(header::HOST, "pay.apps.localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(
        fronted_resp.status(),
        StatusCode::MISDIRECTED_REQUEST,
        "Domain-fronting (SNI=clinic.custom.test, Host=pay.apps.localhost) MUST fail closed with 421 Misdirected Request!"
    );

    // Attack 2b — Cross-App PFS Session-Ticket Replay Attack:
    // Replay `pfs_pay_n1`'s valid session ticket (`app_scope = "app:fintech_pay"`) against Platform `localhost`!
    let enc_cross = pfs_pay_n1
        .encrypt_request("GET", "/platform/v1/apps", None, b"")
        .unwrap();
    let cross_ticket_resp = http_n1
        .get(format!("{}/platform/v1/apps", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_cross.ticket_hex)
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_ticket_resp.status(),
        StatusCode::UNAUTHORIZED,
        "PFS session ticket from App A MUST fail closed with 401 when replayed against Platform or App B!"
    );

    // Per-App Isolated CORS Check: `pay.apps.localhost` allows `https://pay.apps.localhost`, denies `https://clinic.custom.test`!
    let cors_ok = http_n1
        .request(reqwest::Method::OPTIONS, format!("{pay_n1_url}/api/v1/wallets"))
        .header(header::ORIGIN, "https://pay.apps.localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(cors_ok.status(), StatusCode::NO_CONTENT);
    let cors_deny = http_n1
        .request(reqwest::Method::OPTIONS, format!("{pay_n1_url}/api/v1/wallets"))
        .header(header::ORIGIN, "https://clinic.custom.test")
        .send()
        .await
        .unwrap();
    assert_eq!(cors_deny.status(), StatusCode::FORBIDDEN);

    // =========================================================================
    // Phase 3: Three-Tier Governance, Per-App Operational Sub-Admins, & `@e2ee` Zero-Knowledge Isolation
    // =========================================================================
    // Attack 3a — Platform Tier-1 Superadmins attempt `RecoverAppSuperadmins` on sovereign `fintech_pay` -> `403`!
    let mut illegal_recover = HostedAppLifecycleCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "fintech_pay".into(),
        operation: HostedAppLifecycleOp::RecoverAppSuperadmins {
            new_threshold: 2,
            new_superadmins: vec![
                make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "rogue-1", &plat_op1),
                make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "rogue-2", &plat_op2),
            ],
        },
        reason: "Attempted hostile takeover by infra owners".into(),
        nonce: "illegal-rec-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    illegal_recover.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_hosted_app_lifecycle_bytes(&illegal_recover),
    );
    let (st_ir, ir_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/lifecycle",
        Some(&serde_json::json!({ "cert": illegal_recover })),
        &[],
    )
    .await;
    assert_eq!(
        st_ir,
        StatusCode::FORBIDDEN,
        "Sovereign app MUST block Platform Superadmin key takeover: {ir_json}"
    );

    // Attack 3b — Platform Superadmins attempt to create a rogue role inside `fintech_pay` -> `403`!
    let mut rogue_role = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec!["kyc:decrypt".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(plat_ops_xpub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Rogue platform injection".into(),
        nonce: "app:fintech_pay:rogue-role".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    rogue_role.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_upsert_admin_role_bytes(&rogue_role),
    );
    let (st_rr, _) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": rogue_role })),
        &[],
    )
    .await;
    assert_eq!(st_rr, StatusCode::FORBIDDEN);

    // App A (`fintech_pay`) Superadmins provision `kyc_admin` + operational admin `bob-kyc`!
    let (pay_kyc_role_sec, pay_kyc_role_pub) = generate_x25519_keypair().unwrap();
    let bob_kyc_seed = [0x41u8; 32];
    let bob_kyc_gov = GovernanceAuthority::from_seed_bytes(&bob_kyc_seed).unwrap();
    let (bob_kyc_xsec, bob_kyc_xpub) = derive_admin_x25519_keypair_from_seed(&bob_kyc_seed);
    let mut bob_wrapped = BTreeMap::new();
    bob_wrapped.insert(
        "bob-kyc".into(),
        seal_role_secret_for_admin("kyc_admin", 1, "bob-kyc", &pay_kyc_role_sec, &bob_kyc_xpub)
            .unwrap(),
    );
    let mut pay_role_cert = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec![
            "kyc:read".into(),
            "kyc:decrypt".into(),
            "ops:status".into(),
            "blobs:write".into(),
        ],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(pay_kyc_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: bob_wrapped,
        reason: "FinTech KYC role".into(),
        nonce: "app:fintech_pay:role-kyc-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    pay_role_cert.approvals = sign_multisig(
        &[&pay_op1, &pay_op2],
        &canonical_upsert_admin_role_bytes(&pay_role_cert),
    );
    let (st_pr, pr_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": pay_role_cert })),
        &[],
    )
    .await;
    assert_eq!(st_pr, StatusCode::OK, "Pay role upsert failed: {pr_json}");

    let bob_ed_hex = hex::encode(bob_kyc_gov.public_key_bytes());
    let bob_x_hex = hex::encode(bob_kyc_xpub);
    let bob_pop = canonical_admin_account_pop_bytes("bob-kyc", &bob_ed_hex, &bob_x_hex);
    let mut bob_adm_cert = UpsertAdminAccountCert {
        admin_id: "bob-kyc".into(),
        label: "Bob FinTech KYC".into(),
        ed25519_pubkey_hex: bob_ed_hex,
        x25519_pubkey_hex: bob_x_hex,
        admin_pop_sig_hex: hex::encode(bob_kyc_gov.sign_bytes(&bob_pop)),
        roles: vec!["kyc_admin".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: Some(20),
        wrapped_role_keys: BTreeMap::new(),
        reason: "Onboard Bob KYC".into(),
        nonce: "app:fintech_pay:adm-bob-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    bob_adm_cert.approvals = sign_multisig(
        &[&pay_op2, &pay_op3],
        &canonical_upsert_admin_account_bytes(&bob_adm_cert),
    );
    let (st_ba, _) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/rbac/admins/upsert",
        Some(&serde_json::json!({ "cert": bob_adm_cert })),
        &[],
    )
    .await;
    assert_eq!(st_ba, StatusCode::OK);

    // App B (`med_clinic`) Superadmins provision `hipaa_doctor` + operational admin `dr-chen`!
    let (clinic_role_sec, clinic_role_pub) = generate_x25519_keypair().unwrap();
    let chen_seed = [0x51u8; 32];
    let chen_gov = GovernanceAuthority::from_seed_bytes(&chen_seed).unwrap();
    let (chen_xsec, chen_xpub) = derive_admin_x25519_keypair_from_seed(&chen_seed);
    let mut chen_wrapped = BTreeMap::new();
    chen_wrapped.insert(
        "dr-chen".into(),
        seal_role_secret_for_admin(
            "hipaa_doctor",
            1,
            "dr-chen",
            &clinic_role_sec,
            &chen_xpub,
        )
        .unwrap(),
    );
    let mut clinic_role_cert = UpsertAdminRoleCert {
        role_name: "hipaa_doctor".into(),
        permissions: vec![
            "hipaa:read".into(),
            "hipaa:decrypt".into(),
            "ops:status".into(),
        ],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(clinic_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: chen_wrapped,
        reason: "Clinic HIPAA Doctor role".into(),
        nonce: "app:med_clinic:role-hipaa-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    clinic_role_cert.approvals = sign_multisig(
        &[&clinic_op1, &clinic_op2],
        &canonical_upsert_admin_role_bytes(&clinic_role_cert),
    );
    let (st_cr, _) = pfs_send_json(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": clinic_role_cert })),
        &[],
    )
    .await;
    assert_eq!(st_cr, StatusCode::OK);

    let chen_ed_hex = hex::encode(chen_gov.public_key_bytes());
    let chen_x_hex = hex::encode(chen_xpub);
    let chen_pop = canonical_admin_account_pop_bytes("dr-chen", &chen_ed_hex, &chen_x_hex);
    let mut chen_adm_cert = UpsertAdminAccountCert {
        admin_id: "dr-chen".into(),
        label: "Dr. Chen".into(),
        ed25519_pubkey_hex: chen_ed_hex,
        x25519_pubkey_hex: chen_x_hex,
        admin_pop_sig_hex: hex::encode(chen_gov.sign_bytes(&chen_pop)),
        roles: vec!["hipaa_doctor".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: Some(20),
        wrapped_role_keys: BTreeMap::new(),
        reason: "Onboard Dr Chen".into(),
        nonce: "app:med_clinic:adm-chen-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    chen_adm_cert.approvals = sign_multisig(
        &[&clinic_op1, &clinic_op3],
        &canonical_upsert_admin_account_bytes(&chen_adm_cert),
    );
    let (st_ca, _) = pfs_send_json(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/admin/v1/rbac/admins/upsert",
        Some(&serde_json::json!({ "cert": chen_adm_cert })),
        &[],
    )
    .await;
    assert_eq!(st_ca, StatusCode::OK);

    // Attack 3c — App A admin `bob-kyc` attempts to call Tier-1 Platform `/admin/v1/security/threats/ban` -> `403`!
    let ban_body = serde_json::to_vec(&serde_json::json!({
        "subject": "ip:198.51.100.99",
        "action": "hard_drop",
        "reason": "Per-app admin trying global ban"
    }))
    .unwrap();
    let ban_hdrs = sign_admin_headers(
        &pfs_pay_n1,
        "POST /admin/v1/security/threats/ban",
        "bob-kyc",
        &bob_kyc_gov,
        &ban_body,
    );
    let (st_ban, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/security/threats/ban",
        &ban_body,
        &ban_hdrs,
    )
    .await;
    assert_eq!(st_ban, StatusCode::FORBIDDEN);

    // Register Alice on `App A` (`fintech_pay`) and Patient Zoe on `App B` (`med_clinic`) — both into `Account`!
    let alice_id = Uuid::now_v7().to_string();
    let alice_dev_seed = [0x61u8; 32];
    let alice_rec_seed = [0x62u8; 32];
    let alice_dev_pub = pubkey_hex_from_seed(&alice_dev_seed);
    let alice_rec_pub = pubkey_hex_from_seed(&alice_rec_seed);
    let alice_udk = UserDataKey::generate().unwrap();
    let alice_ts = current_ms();
    let alice_nonce = format!("reg-alice-{}", Uuid::now_v7());
    let alice_dual = canonical_dual_key_proof_bytes(
        &alice_id,
        "phone",
        &alice_dev_pub,
        "paper",
        &alice_rec_pub,
    );
    let (_, a_dev_sig) = sign_digest_with_seed(
        &alice_dev_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "phone",
            &alice_nonce,
            alice_ts,
            &alice_dual,
        ),
    );
    let (_, a_rec_sig) = sign_digest_with_seed(
        &alice_rec_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "paper",
            &alice_nonce,
            alice_ts,
            &alice_dual,
        ),
    );
    let alice_enc_tax = alice_udk
        .encrypt_scoped_column_str("kyc_admin", 1, &alice_id, "account", "tax_id", "FIN-TAX-7788")
        .unwrap();
    let (st_ra, _) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/auth/v1/register",
        Some(&serde_json::json!({
            "principal_id": alice_id,
            "device_key_id": "phone",
            "device_pubkey": alice_dev_pub,
            "device_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "phone", &alice_dev_seed).unwrap(),
            "device_sig": hex::encode(a_dev_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": alice_rec_pub,
            "recovery_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "paper", &alice_rec_seed).unwrap(),
            "recovery_sig": hex::encode(a_rec_sig),
            "scope_grants": {
                "kyc_admin": {
                    "key_epoch": 1,
                    "wrapped_scope_key": alice_udk.seal_scope_grant_for_role(&alice_id, "kyc_admin", 1, &pay_kyc_role_pub).unwrap()
                }
            },
            "nonce": alice_nonce,
            "timestamp_ms": alice_ts,
            "principal_fields": {
                "email": "alice@shared-email.org",
                "display_name": "Alice FinTech",
                "tax_id": alice_enc_tax,
                "private_note": alice_udk.encrypt_column_str(&alice_id, "account", "private_note", "secret").unwrap()
            }
        })),
        &[],
    )
    .await;
    assert_eq!(st_ra, StatusCode::OK);
    let alice = TestUser {
        account_id: alice_id.clone(),
        key_id: "phone".into(),
        dev_seed: alice_dev_seed,
        udk: alice_udk,
    };

    // Register Zoe on `App B` (`med_clinic`) using the EXACT SAME EMAIL `"alice@shared-email.org"`
    // to prove `Account.email @unique` is 100% isolated in separate B+Tree vaults!
    let zoe_id = Uuid::now_v7().to_string();
    let zoe_dev_seed = [0x71u8; 32];
    let zoe_rec_seed = [0x72u8; 32];
    let zoe_dev_pub = pubkey_hex_from_seed(&zoe_dev_seed);
    let zoe_rec_pub = pubkey_hex_from_seed(&zoe_rec_seed);
    let zoe_udk = UserDataKey::generate().unwrap();
    let zoe_ts = current_ms();
    let zoe_nonce = format!("reg-zoe-{}", Uuid::now_v7());
    let zoe_dual =
        canonical_dual_key_proof_bytes(&zoe_id, "phone", &zoe_dev_pub, "paper", &zoe_rec_pub);
    let (_, z_dev_sig) = sign_digest_with_seed(
        &zoe_dev_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &zoe_id,
            "phone",
            &zoe_nonce,
            zoe_ts,
            &zoe_dual,
        ),
    );
    let (_, z_rec_sig) = sign_digest_with_seed(
        &zoe_rec_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &zoe_id,
            "paper",
            &zoe_nonce,
            zoe_ts,
            &zoe_dual,
        ),
    );
    let zoe_enc_diag = zoe_udk
        .encrypt_scoped_column_str(
            "hipaa_doctor",
            1,
            &zoe_id,
            "account",
            "diagnosis",
            "ICD10-J00-Healthy",
        )
        .unwrap();
    let (st_rz, rz_json) = pfs_send_json(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/auth/v1/register",
        Some(&serde_json::json!({
            "principal_id": zoe_id,
            "device_key_id": "phone",
            "device_pubkey": zoe_dev_pub,
            "device_wrapped_udk": zoe_udk.wrap_for_seed(&zoe_id, "phone", &zoe_dev_seed).unwrap(),
            "device_sig": hex::encode(z_dev_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": zoe_rec_pub,
            "recovery_wrapped_udk": zoe_udk.wrap_for_seed(&zoe_id, "paper", &zoe_rec_seed).unwrap(),
            "recovery_sig": hex::encode(z_rec_sig),
            "scope_grants": {
                "hipaa_doctor": {
                    "key_epoch": 1,
                    "wrapped_scope_key": zoe_udk.seal_scope_grant_for_role(&zoe_id, "hipaa_doctor", 1, &clinic_role_pub).unwrap()
                }
            },
            "nonce": zoe_nonce,
            "timestamp_ms": zoe_ts,
            "principal_fields": {
                "email": "alice@shared-email.org",
                "patient_name": "Zoe Patient",
                "diagnosis": zoe_enc_diag
            }
        })),
        &[],
    )
    .await;
    assert_eq!(st_rz, StatusCode::OK, "Zoe registration on med_clinic failed: {rz_json}");
    let zoe = TestUser {
        account_id: zoe_id.clone(),
        key_id: "phone".into(),
        dev_seed: zoe_dev_seed,
        udk: zoe_udk,
    };

    // Attack 3d — Clinic admin `dr-chen` attempts to request decryption grant on `fintech_pay` -> `401`!
    let cross_dec_body = serde_json::to_vec(&serde_json::json!({
        "target_principal_id": alice.account_id,
        "scope": "kyc_admin",
        "reason": "Cross-app snooping"
    }))
    .unwrap();
    let cross_dec_hdrs = sign_admin_headers(
        &pfs_pay_n1,
        "POST /admin/v1/e2ee/decrypt-grant",
        "dr-chen",
        &chen_gov,
        &cross_dec_body,
    );
    let (st_cd, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/e2ee/decrypt-grant",
        &cross_dec_body,
        &cross_dec_hdrs,
    )
    .await;
    assert_eq!(st_cd, StatusCode::UNAUTHORIZED);

    // Authorized `bob-kyc` decrypts Alice's `tax_id` on `fintech_pay`, and `dr-chen` decrypts Zoe's `diagnosis` on `med_clinic`!
    let bob_dec_body = serde_json::to_vec(&serde_json::json!({
        "target_principal_id": alice.account_id,
        "scope": "kyc_admin",
        "reason": "Annual AML review"
    }))
    .unwrap();
    let bob_dec_hdrs = sign_admin_headers(
        &pfs_pay_n1,
        "POST /admin/v1/e2ee/decrypt-grant",
        "bob-kyc",
        &bob_kyc_gov,
        &bob_dec_body,
    );
    let (st_bd, _, bd_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/e2ee/decrypt-grant",
        &bob_dec_body,
        &bob_dec_hdrs,
    )
    .await;
    assert_eq!(st_bd, StatusCode::OK);
    let bd_json: serde_json::Value = serde_json::from_slice(&bd_raw).unwrap();
    let unw_role = open_role_secret_as_admin(
        "kyc_admin",
        1,
        "bob-kyc",
        bd_json["role_wrapped_for_admin"].as_str().unwrap(),
        &bob_kyc_xsec,
    )
    .unwrap();
    let unw_scope = open_user_scope_grant_with_role_secret(
        &alice.account_id,
        "kyc_admin",
        1,
        bd_json["wrapped_scope_key"].as_str().unwrap(),
        &unw_role,
    )
    .unwrap();
    let plain_tax = decrypt_scoped_column_str_with_scope_key(
        &unw_scope,
        &alice.account_id,
        "account",
        "tax_id",
        &alice_enc_tax,
    )
    .unwrap();
    assert_eq!(plain_tax, "FIN-TAX-7788");

    let chen_dec_body = serde_json::to_vec(&serde_json::json!({
        "target_principal_id": zoe.account_id,
        "scope": "hipaa_doctor",
        "reason": "Outpatient consultation"
    }))
    .unwrap();
    let chen_dec_hdrs = sign_admin_headers(
        &pfs_clinic_n1,
        "POST /admin/v1/e2ee/decrypt-grant",
        "dr-chen",
        &chen_gov,
        &chen_dec_body,
    );
    let (st_chd, _, chd_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/admin/v1/e2ee/decrypt-grant",
        &chen_dec_body,
        &chen_dec_hdrs,
    )
    .await;
    assert_eq!(st_chd, StatusCode::OK);
    let chd_json: serde_json::Value = serde_json::from_slice(&chd_raw).unwrap();
    let unw_c_role = open_role_secret_as_admin(
        "hipaa_doctor",
        1,
        "dr-chen",
        chd_json["role_wrapped_for_admin"].as_str().unwrap(),
        &chen_xsec,
    )
    .unwrap();
    let unw_c_scope = open_user_scope_grant_with_role_secret(
        &zoe.account_id,
        "hipaa_doctor",
        1,
        chd_json["wrapped_scope_key"].as_str().unwrap(),
        &unw_c_role,
    )
    .unwrap();
    let plain_diag = decrypt_scoped_column_str_with_scope_key(
        &unw_c_scope,
        &zoe.account_id,
        "account",
        "diagnosis",
        &zoe_enc_diag,
    )
    .unwrap();
    assert_eq!(plain_diag, "ICD10-J00-Healthy");

    // =========================================================================
    // Phase 4: Surgical Per-App Rollback (`App A` Rewinds `250 -> 1000`, `App B` Untouched!)
    //          + Live Zero-Downtime `.hws` Schema Upgrade (`v1 -> v2`)
    // =========================================================================
    let wallet_id = Uuid::now_v7();
    let cw_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "label": "Main Vault",
        "initial_balance": 1000
    }))
    .unwrap();
    let cw_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "POST /api/v1/wallets/create", &cw_body);
    let (st_cw, _, cw_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/api/v1/wallets/create",
        &cw_body,
        &cw_hdrs,
    )
    .await;
    assert_eq!(st_cw, StatusCode::OK);
    let good_pay_lsn = serde_json::from_slice::<serde_json::Value>(&cw_raw).unwrap()["commit_lsn"]
        .as_u64()
        .unwrap();

    // Zoe adds 2 medical records on `med_clinic` AFTER `good_pay_lsn`!
    for code in ["VISIT-101", "VISIT-102"] {
        let rec_body = serde_json::to_vec(&serde_json::json!({
            "record_id": Uuid::now_v7(),
            "visit_code": code
        }))
        .unwrap();
        let rec_hdrs =
            zoe.sign_pfs_headers(&pfs_clinic_n1, "POST /api/v1/records/add", &rec_body);
        let (st_mr, _, _) = pfs_send_bytes(
            &http_n1,
            &pfs_clinic_n1,
            reqwest::Method::POST,
            &clinic_n1_url,
            "/api/v1/records/add",
            &rec_body,
            &rec_hdrs,
        )
        .await;
        assert_eq!(st_mr, StatusCode::OK);
    }

    // Buggy debit (`-750` -> `balance = 250`) on `fintech_pay`!
    let deb_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 750
    }))
    .unwrap();
    let deb_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "POST /api/v1/wallets/debit", &deb_body);
    let (st_deb, _, deb_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/api/v1/wallets/debit",
        &deb_body,
        &deb_hdrs,
    )
    .await;
    assert_eq!(st_deb, StatusCode::OK);
    let bad_pay_lsn = serde_json::from_slice::<serde_json::Value>(&deb_raw).unwrap()["commit_lsn"]
        .as_u64()
        .unwrap();
    assert!(bad_pay_lsn > good_pay_lsn);

    // Zoe adds a 3rd medical record on `med_clinic` (`VISIT-103`) — notices `expected_head_lsn`
    // on `fintech_pay` (`bad_pay_lsn`) is COMPLETELY UNAFFECTED by `med_clinic`'s concurrent writes!
    let rec3_body = serde_json::to_vec(&serde_json::json!({
        "record_id": Uuid::now_v7(),
        "visit_code": "VISIT-103"
    }))
    .unwrap();
    let rec3_hdrs = zoe.sign_pfs_headers(&pfs_clinic_n1, "POST /api/v1/records/add", &rec3_body);
    let (st_mr3, _, mr3_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/api/v1/records/add",
        &rec3_body,
        &rec3_hdrs,
    )
    .await;
    assert_eq!(st_mr3, StatusCode::OK);
    let clinic_head_before_pay_rb =
        serde_json::from_slice::<serde_json::Value>(&mr3_raw).unwrap()["commit_lsn"]
            .as_u64()
            .unwrap();

    // `fintech_pay`'s `2-of-3` App Superadmins execute surgical rollback to `good_pay_lsn`!
    let rb_nonce = "app:fintech_pay:rb-buggy-debit-1".to_string();
    let rb_msg = canonical_rollback_cert_bytes(
        good_pay_lsn,
        bad_pay_lsn,
        "Revert buggy 750 debit",
        &rb_nonce,
        exp,
    );
    let pay_rb_cert = RollbackCert {
        target_lsn: good_pay_lsn,
        expected_head_lsn: bad_pay_lsn,
        reason: "Revert buggy 750 debit".into(),
        nonce: rb_nonce,
        expires_at_ms: exp,
        approvals: sign_multisig(&[&pay_op1, &pay_op3], &rb_msg),
    };
    let (st_rb, rb_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/rollback/execute",
        Some(&serde_json::json!({ "cert": pay_rb_cert })),
        &[],
    )
    .await;
    assert_eq!(st_rb, StatusCode::OK, "Surgical per-app rollback failed: {rb_json}");
    let post_rb_pay_lsn = rb_json["commit_lsn"].as_u64().unwrap();

    // Verify on Node 4 (`pay_n4_url`) that Alice's wallet balance is restored to `1000`!
    let mut w_hdrs = alice.sign_pfs_headers(&pfs_pay_n4, "GET /api/v1/wallets", b"");
    w_hdrs.push(("x-hw-min-lsn", post_rb_pay_lsn.to_string()));
    let (st_gw, gw_json) = pfs_send_json(
        &http_n4,
        &pfs_pay_n4,
        reqwest::Method::GET,
        &pay_n4_url,
        "/api/v1/wallets",
        None,
        &w_hdrs,
    )
    .await;
    assert_eq!(st_gw, StatusCode::OK);
    assert_eq!(gw_json["items"][0]["balance"].as_i64().unwrap(), 1000);

    // Verify on Node 4 (`clinic_n4_url`) that ALL 3 of Zoe's `med_clinic` records (`VISIT-101..103`)
    // and `clinic_head_before_pay_rb` are 100% UNTOUCHED!
    let mut r_hdrs = zoe.sign_pfs_headers(&pfs_clinic_n4, "GET /api/v1/records", b"");
    r_hdrs.push(("x-hw-min-lsn", clinic_head_before_pay_rb.to_string()));
    let (st_gr, gr_json) = pfs_send_json(
        &http_n4,
        &pfs_clinic_n4,
        reqwest::Method::GET,
        &clinic_n4_url,
        "/api/v1/records",
        None,
        &r_hdrs,
    )
    .await;
    assert_eq!(st_gr, StatusCode::OK);
    assert_eq!(gr_json["items"].as_array().unwrap().len(), 3);
    assert_eq!(gr_json["applied_lsn"].as_u64().unwrap(), clinic_head_before_pay_rb);

    // Live Zero-Downtime `.hws` Schema Upgrade (`v1 -> v2`) on `fintech_pay` adding `/api/v1/wallets/v2-ping`!
    let mut upg_cert = UpgradeHostedAppSchemaCert {
        app_id: "fintech_pay".into(),
        next_schema_epoch: 2,
        new_hws_source: FINTECH_PAY_HWS_V2.into(),
        migration_sql: Vec::new(),
        reason: "Add v2-ping endpoint".into(),
        nonce: "upg-v2-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    upg_cert.approvals = sign_multisig(
        &[&pay_op1, &pay_op2],
        &canonical_upgrade_hosted_app_schema_bytes(&upg_cert),
    );
    let (st_upg, upg_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/app/schema/upgrade",
        Some(&serde_json::json!({ "cert": upg_cert })),
        &[],
    )
    .await;
    assert_eq!(st_upg, StatusCode::OK, "Live .hws upgrade failed: {upg_json}");

    // Immediately call the brand-new `/api/v1/wallets/v2-ping` endpoint on Node 1!
    let v2_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "GET /api/v1/wallets/v2-ping", b"");
    let (st_v2, v2_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::GET,
        &pay_n1_url,
        "/api/v1/wallets/v2-ping",
        None,
        &v2_hdrs,
    )
    .await;
    assert_eq!(st_v2, StatusCode::OK);
    assert_eq!(v2_json["items"][0]["balance"].as_i64().unwrap(), 1000);

    // =========================================================================
    // Phase 5: Same-Origin `BLAKE3` Static Web / WASM Frontend Hosting + Elastic Replica (`5 -> 6`)
    //          Full Multi-App Hydration + Per-App RPS Quota + Cryptographic Tenant Shredding
    // =========================================================================
    let html_bytes = b"<!doctype html><html><body><script type=\"module\" src=\"/app.js\"></script>FinTech Pay SPA</body></html>";
    let wasm_bytes = b"\0asm\x01\x00\x00\x00HEARTWOOD_RUST_FLUTTER_CORE_WASM_PAYLOAD";

    let upload_asset = |mime: &'static str, content: &'static [u8]| {
        let http = http_n1.clone();
        let pfs = pfs_pay_n1.clone();
        let url = pay_n1_url.clone();
        let gov = GovernanceAuthority::from_seed_bytes(&bob_kyc_seed).unwrap();
        async move {
            let mut hdrs = sign_admin_headers(&pfs, "POST /blobs", "bob-kyc", &gov, content);
            hdrs.push(("content-type", mime.to_string()));
            let (st, _, raw) =
                pfs_send_bytes(&http, &pfs, reqwest::Method::POST, &url, "/blobs", content, &hdrs)
                    .await;
            assert_eq!(st, StatusCode::CREATED, "Blob upload failed: {}", String::from_utf8_lossy(&raw));
            let manifest: BlobManifestRef = serde_json::from_slice(&raw).unwrap();
            StaticAssetEntry {
                content_type: mime.to_string(),
                size_bytes: content.len() as u64,
                blake3_hex: blake3::hash(content).to_hex().to_string(),
                cache_control: if mime == "text/html; charset=utf-8" {
                    "no-cache".into()
                } else {
                    "public, max-age=31536000, immutable".into()
                },
                blob_manifest: manifest,
            }
        }
    };

    let index_entry = upload_asset("text/html; charset=utf-8", html_bytes).await;
    let wasm_entry = upload_asset("application/wasm", wasm_bytes).await;
    let mut bundle_files = BTreeMap::new();
    bundle_files.insert("/index.html".into(), index_entry.clone());
    bundle_files.insert("/core.wasm".into(), wasm_entry.clone());

    let mut pub_static = PublishHostedAppStaticBundleCert {
        app_id: "fintech_pay".into(),
        bundle: StaticWebBundleManifest {
            release_epoch: 1,
            files: bundle_files,
            spa_fallback_path: Some("/index.html".into()),
            content_security_policy: None,
            published_at_ms: current_ms(),
        },
        reason: "Deploy v1 Flutter Web + Rust WASM bundle".into(),
        nonce: "static-v1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    pub_static.approvals = sign_multisig(
        &[&pay_op1, &pay_op3],
        &canonical_publish_hosted_app_static_bundle_bytes(&pub_static),
    );
    let (st_ps, ps_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/app/static/publish",
        Some(&serde_json::json!({ "cert": pub_static })),
        &[],
    )
    .await;
    assert_eq!(st_ps, StatusCode::OK, "Publish static bundle failed: {ps_json}");

    // Browser fetches `GET https://pay.apps.localhost:<p4>/dashboard/overview` (SPA route -> `/index.html`)
    // and `GET https://pay.apps.localhost:<p4>/core.wasm` WITHOUT any PFS ticket on sibling Node 4!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let spa_resp = http_n4
        .get(format!("{pay_n4_url}/dashboard/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert_eq!(
        spa_resp
            .headers()
            .get(HDR_ASSET_BLAKE3)
            .unwrap()
            .to_str()
            .unwrap(),
        index_entry.blake3_hex
    );
    let etag = spa_resp.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
    assert_eq!(spa_resp.bytes().await.unwrap().as_ref(), html_bytes);

    // `If-None-Match` returns instant `304 Not Modified`!
    let cached_resp = http_n4
        .get(format!("{pay_n4_url}/"))
        .header(header::IF_NONE_MATCH, &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(cached_resp.status(), StatusCode::NOT_MODIFIED);

    let wasm_resp = http_n4
        .get(format!("{pay_n4_url}/core.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(wasm_resp.status(), StatusCode::OK);
    assert_eq!(
        wasm_resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "application/wasm"
    );
    assert_eq!(
        wasm_resp.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(wasm_resp.bytes().await.unwrap().as_ref(), wasm_bytes);

    // Unencrypted API call on the SAME domain `GET https://pay.apps.localhost:<p4>/api/v1/wallets` MUST STILL return `403`!
    let unenc_api = http_n4
        .get(format!("{pay_n4_url}/api/v1/wallets"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unenc_api.status(),
        StatusCode::FORBIDDEN,
        "Static web exemption MUST NEVER weaken AllOrNothing PFS enforcement on /api/* routes!"
    );

    // Spike load (`88%`) -> Elastic Replica `101` wakes up and hydrates BOTH hosted app vaults,
    // custom SNI SSL cert `clinic.custom.test`, AND `BLAKE3` static WASM bundle!
    for h in &handles {
        h.set_synthetic_load_override(Some(88));
    }
    let wake_wait = Instant::now();
    loop {
        if agent_101.status().active
            && handles[0]
                .bft
                .db()
                .list_latest_node_telemetry()
                .iter()
                .any(|s| s.node_id == 101)
        {
            break;
        }
        assert!(
            wake_wait.elapsed() < Duration::from_secs(25),
            "wake_wait timed out: agent_status={:?}, autoscale_state={:?}, telemetry={:?}",
            agent_101.status(),
            handles[0].bft.db().autoscale_state().map(|s| (s.desired_elastic_replicas, s.active_replica_ids, s.last_trimmed_median_load_pct)),
            handles[0].bft.db().list_latest_node_telemetry().iter().map(|t| (t.node_id, t.load_pct, t.applied_lsn)).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(90)).await;
    }

    let http_rep101 = browser_client_for_port(&mock_acme.ca_pem, rep101_https_port);
    let pay_rep101_url = format!("https://pay.apps.localhost:{rep101_https_port}");
    let clinic_rep101_url = format!("https://clinic.custom.test:{rep101_https_port}");

    // Replica 101 serves `fintech_pay`'s static WASM bundle + `1000` wallet read AND `clinic.custom.test`'s 3 records!
    let rep_wasm = http_rep101
        .get(format!("{pay_rep101_url}/core.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_wasm.status(), StatusCode::OK);
    assert_eq!(rep_wasm.bytes().await.unwrap().as_ref(), wasm_bytes);

    let pfs_pay_rep =
        handshake_with_domain(&http_rep101, &pay_rep101_url, &rep101_pubkey, true).await;
    let rep_w_hdrs = alice.sign_pfs_headers(&pfs_pay_rep, "GET /api/v1/wallets", b"");
    let (st_rw, rw_json) = pfs_send_json(
        &http_rep101,
        &pfs_pay_rep,
        reqwest::Method::GET,
        &pay_rep101_url,
        "/api/v1/wallets",
        None,
        &rep_w_hdrs,
    )
    .await;
    assert_eq!(st_rw, StatusCode::OK);
    assert_eq!(rw_json["items"][0]["balance"].as_i64().unwrap(), 1000);

    let pfs_clinic_rep =
        handshake_with_domain(&http_rep101, &clinic_rep101_url, &rep101_pubkey, true).await;
    let rep_r_hdrs = zoe.sign_pfs_headers(&pfs_clinic_rep, "GET /api/v1/records", b"");
    let (st_rr_rep, rr_rep_json) = pfs_send_json(
        &http_rep101,
        &pfs_clinic_rep,
        reqwest::Method::GET,
        &clinic_rep101_url,
        "/api/v1/records",
        None,
        &rep_r_hdrs,
    )
    .await;
    assert_eq!(st_rr_rep, StatusCode::OK);
    assert_eq!(rr_rep_json["items"].as_array().unwrap().len(), 3);

    // Noisy-Neighbor Per-App RPS Quota Test: throttle `med_clinic` to `max_rps_quota = Some(2)`!
    let mut cap_clinic = HostedAppLifecycleCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "med_clinic".into(),
        operation: HostedAppLifecycleOp::UpdateQuotaAndDomains {
            domains: vec!["clinic.custom.test".into()],
            max_rps_quota: Some(2),
        },
        reason: "Throttle noisy tenant".into(),
        nonce: "quota-clinic-2".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    cap_clinic.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_hosted_app_lifecycle_bytes(&cap_clinic),
    );
    let (st_qc, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/lifecycle",
        Some(&serde_json::json!({ "cert": cap_clinic })),
        &[],
    )
    .await;
    assert_eq!(st_qc, StatusCode::OK);

    let mut saw_clinic_429 = false;
    for _ in 0..6 {
        let r = http_n1
            .get(format!("{clinic_n1_url}/healthz"))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_clinic_429 = true;
            break;
        }
    }
    assert!(
        saw_clinic_429,
        "Throttled med_clinic (2 RPS) MUST hit 429 Too Many Requests under burst!"
    );
    // Meanwhile `fintech_pay` on the EXACT SAME node returns `200 OK` without interruption!
    for _ in 0..6 {
        let ok_pay = http_n1
            .get(format!("{pay_n1_url}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_pay.status(), StatusCode::OK);
    }

    // Cryptographic Tenant Shredding (`RetireAndZeroWipe`) of `med_clinic`!
    let mut retire_clinic = HostedAppLifecycleCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "med_clinic".into(),
        operation: HostedAppLifecycleOp::RetireAndZeroWipe,
        reason: "Tenant contract ended - GDPR cryptographic erasure".into(),
        nonce: "retire-clinic-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    retire_clinic.approvals = sign_multisig(
        &[&plat_op1, &plat_op3],
        &canonical_hosted_app_lifecycle_bytes(&retire_clinic),
    );
    let (st_ret, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/lifecycle",
        Some(&serde_json::json!({ "cert": retire_clinic })),
        &[],
    )
    .await;
    assert_eq!(st_ret, StatusCode::OK);

    // Wait briefly for all 5 Core Validators + Elastic Replica 101 to apply the wave and zero-wipe `apps/med_clinic`!
    let wipe_wait = Instant::now();
    loop {
        let rep101_wiped = rep101_active_dir
            .lock()
            .as_ref()
            .is_some_and(|d| !d.join("apps/med_clinic").exists());
        let all_wiped = (1..=5).all(|nid| {
            !data_root
                .join(format!("node-{nid}/apps/med_clinic"))
                .exists()
        }) && rep101_wiped
            && handles
                .iter()
                .all(|h| h.tls_resolver().unwrap().slot_bundle_epoch("app:med_clinic") == 0);
        if all_wiped {
            break;
        }
        assert!(
            wipe_wait.elapsed() < Duration::from_secs(8),
            "Timed out waiting for RetireAndZeroWipe across all 5 Core Validators + Replica 101"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Platform `/platform/v1/apps` lists ONLY `fintech_pay`, and `fintech_pay` stays 100% online!
    let list_hdrs = sign_admin_headers(
        &pfs_plat_n1,
        "GET /platform/v1/apps",
        "plat-ops",
        &plat_ops_gov,
        b"",
    );
    let (st_la, la_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::GET,
        &https_urls[0],
        "/platform/v1/apps",
        None,
        &list_hdrs,
    )
    .await;
    assert_eq!(st_la, StatusCode::OK);
    assert_eq!(la_json["hosted_app_count"], 1);
    assert_eq!(la_json["apps"][0]["app_id"], "fintech_pay");

    // Clean shutdown
    agent_101.shutdown().await;
    for mut h in handles {
        let _ = h.graceful_shutdown().await;
    }
    mock_acme.shutdown();
    mock_r53.shutdown();
}

// =============================================================================
// Shared-Vault Subdomain APIs (`shared_vault_id`), Per-Vault `/blobs` Isolation,
// Multi-Vault Online DEK Rotation + Cold Restart, & Multi-Host `:443` P2C Suite
// =============================================================================

const PRIMARY_PAY_SHARED_HWS: &str = r#"
    schema fintech_pay v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:status",
            "blobs:write"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        compliance_memo: TEXT @redacted,
        kyc_blob: BLOB?,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection WalletDoc on Wallet {
        id,
        label,
        balance
    }

    stream my_wallets -> WalletDoc
        auth: principal
        where: Wallet.account_id == @principal.id;

    endpoint POST "/api/v1/wallets/create" {
        auth: principal
        request {
            wallet_id: UUID,
            label: TEXT @validate(len: 1..=48),
            compliance_memo: TEXT @validate(len: 1..=64),
            initial_balance: BIGINT @validate(range: 0..=10_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, account_id, label, compliance_memo, balance)
                VALUES (@req.wallet_id, @principal.id, @req.label, @req.compliance_memo, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/wallets/debit" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=10_000_000)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET balance = DEBIT(balance, @req.amount)
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint POST "/api/v1/wallets/attach-kyc" {
        auth: principal
        request {
            wallet_id: UUID,
            kyc_blob: BLOB
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET kyc_blob = @req.kyc_blob
                WHERE id == @req.wallet_id;
        }
    }

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {}
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }
"#;

/// Rogue partner `.hws` attempting to strip `@e2ee` from `Account.tax_id`!
const ROGUE_STRIP_E2EE_PARTNER_HWS: &str = r#"
    schema partner_pay v1;

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT
    } with history;
"#;

/// Rogue partner `.hws` attempting to strip `@redacted` from `Wallet.compliance_memo`!
const ROGUE_STRIP_REDACTED_PARTNER_HWS: &str = r#"
    schema partner_pay v1;

    role kyc_admin {
        permissions: ["kyc:decrypt"]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        compliance_memo: TEXT,
        balance: LEDGER(min: 0) @default(0)
    } with history;
"#;

/// Rogue partner `.hws` attempting to mutate `Wallet.balance` from `LEDGER` to `TEXT`!
const ROGUE_TYPE_CHANGE_PARTNER_HWS: &str = r#"
    schema partner_pay v1;

    role kyc_admin {
        permissions: ["kyc:decrypt"]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        compliance_memo: TEXT @redacted,
        balance: TEXT
    } with history;
"#;

/// Valid Shared-Vault Subdomain API (`partner_pay` on `partner-pay.apps.localhost`):
/// - Preserves `@e2ee` & `@redacted` invariants on `Account` & `Wallet`
/// - Adds nullable additive column `partner_ref: TEXT?` on shared `Wallet`
/// - Exposes ONLY `POST /api/v1/partner/topup` (does NOT expose `/api/v1/wallets/debit`!)
const PARTNER_PAY_SHARED_HWS_V1: &str = r#"
    schema partner_pay v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:status"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        compliance_memo: TEXT @redacted,
        kyc_blob: BLOB?,
        balance: LEDGER(min: 0) @default(0),
        partner_ref: TEXT?
    } with history;

    endpoint POST "/api/v1/partner/topup" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=5_000_000),
            partner_ref: TEXT @validate(len: 1..=48)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET balance = CREDIT(balance, @req.amount),
                    partner_ref = @req.partner_ref
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }
"#;

/// Live v2 hot upgrade of `partner_pay` adding `GET /api/v1/partner/wallets` without touching `fintech_pay`!
const PARTNER_PAY_SHARED_HWS_V2: &str = r#"
    schema partner_pay v2;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:status"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        compliance_memo: TEXT @redacted,
        kyc_blob: BLOB?,
        balance: LEDGER(min: 0) @default(0),
        partner_ref: TEXT?
    } with history;

    projection PartnerWalletDoc on Wallet {
        id,
        label,
        balance,
        partner_ref
    }

    endpoint POST "/api/v1/partner/topup" {
        auth: principal
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=5_000_000),
            partner_ref: TEXT @validate(len: 1..=48)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
                else 403 "Not wallet owner";
            UPDATE Wallet
                SET balance = CREDIT(balance, @req.amount),
                    partner_ref = @req.partner_ref
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint GET "/api/v1/partner/wallets" {
        auth: principal
        request {}
        response {
            items: list<PartnerWalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn five_node_shared_vault_subdomain_apis_blob_isolation_multi_vault_dek_rotation_and_vhost_p2c_verify()
{
    use futures_util::StreamExt;
    use heartwood_bft::{RotateNodeDekCert, canonical_rotate_dek_bytes};
    use heartwood_client_core::PfsClusterTransport;

    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let mesh_ca = Arc::new(generate_demo_ca(MULTIAPP_PLATFORM).unwrap());

    let plat_op1 = GovernanceAuthority::from_seed_bytes(&[0xA1u8; 32]).unwrap();
    let plat_op2 = GovernanceAuthority::from_seed_bytes(&[0xA2u8; 32]).unwrap();
    let plat_op3 = GovernanceAuthority::from_seed_bytes(&[0xA3u8; 32]).unwrap();
    let plat_policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            plat_op1.public_key_bytes(),
            plat_op2.public_key_bytes(),
            plat_op3.public_key_bytes(),
        ],
    };

    let pay_op1 = GovernanceAuthority::from_seed_bytes(&[0xB1u8; 32]).unwrap();
    let pay_op2 = GovernanceAuthority::from_seed_bytes(&[0xB2u8; 32]).unwrap();
    let pay_op3 = GovernanceAuthority::from_seed_bytes(&[0xB3u8; 32]).unwrap();

    let clinic_op1 = GovernanceAuthority::from_seed_bytes(&[0xC1u8; 32]).unwrap();
    let clinic_op2 = GovernanceAuthority::from_seed_bytes(&[0xC2u8; 32]).unwrap();

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::with_capacity(5);
    let mut https_ports = Vec::with_capacity(5);
    let mut https_urls = Vec::with_capacity(5);
    let mut mesh_addrs = Vec::with_capacity(5);
    let mut roster_hex = BTreeMap::new();
    let node_deks: [[u8; 32]; 5] = [
        [0x81u8; 32],
        [0x82u8; 32],
        [0x83u8; 32],
        [0x84u8; 32],
        [0x85u8; 32],
    ];
    for i in 0..5usize {
        let nid = (i + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        let pk = NodeSigningIdentity::derive_peer_pubkey(MULTIAPP_SECRET.as_bytes(), nid);
        https_ports.push(hp);
        https_urls.push(h_url.clone());
        mesh_addrs.push(m_addr.clone());
        roster_hex.insert(nid, hex::encode(pk));
        peers.push(ClusterPeer {
            node_id: nid,
            mesh_addr: m_addr,
            http_addr: h_url,
            ed25519_pubkey: pk,
            failure_domain: PROVIDERS[i].to_string(),
        });
    }

    let mut mock_r53 = MockRoute53Handle::start().await;
    let cname_fqdn = "_acme-challenge.acme-zone.localhost".to_string();
    let mut mock_acme = MockAcmeCaHandle::start(
        Arc::clone(&mock_r53.state),
        cname_fqdn.clone(),
        SocketAddr::from(([127, 0, 0, 1], https_ports[1])),
    )
    .await;

    let build_and_start_node = |idx: usize, dek: [u8; 32]| {
        let node_id = (idx + 1) as u64;
        let ident = mesh_ca
            .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let r53_opt = if node_id == 1 {
            Some(Route53Dns01Config {
                challenge_hosted_zone_id: "Z_ACME_ONLY".into(),
                cname_record_fqdn: Some(cname_fqdn.clone()),
                endpoint_base_url: mock_r53.base_url.clone(),
                region: "us-east-1".into(),
                credentials: Route53CredentialsMode::Ec2ImdsV2 {
                    imds_base_url: mock_r53.base_url.clone(),
                },
            })
        } else {
            None
        };
        let acme_opts = AcmeClusterOptions {
            directory_url: mock_acme.directory_url.clone(),
            domains: vec!["*.apps.localhost".into(), "localhost".into()],
            contact_emails: vec!["infra@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: r53_opt,
            check_interval: Duration::from_millis(100),
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: Some(1),
            proposer_failover_step_ms: 15_000,
        };
        let app = HeartwoodApp::builder(MULTIAPP_PLATFORM)
            .worm_compaction_interval(None)
            .rollback_multisig_policy(plat_policy.clone())
            .all_or_nothing_security()
            .acme_tls(acme_opts);
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", https_ports[idx]).parse().unwrap(),
            mesh_listen: mesh_addrs[idx].parse().unwrap(),
            advertise_http: https_urls[idx].clone(),
            advertise_mesh: mesh_addrs[idx].clone(),
            data_dir: data_root.join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: MULTIAPP_SECRET.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(dek),
            sync_wal: false,
        };
        async move { app.start_node(cfg).await.unwrap() }
    };

    let mut handles: Vec<Option<RunningNodeHandle>> = Vec::with_capacity(5);
    for idx in 0..5usize {
        handles.push(Some(build_and_start_node(idx, node_deks[idx]).await));
    }
    for h in handles.iter_mut().flatten() {
        h.wait_ready(Duration::from_secs(12)).await.unwrap();
    }

    let wait_cert = Instant::now();
    while !handles
        .iter()
        .flatten()
        .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 1)
    {
        assert!(wait_cert.elapsed() < Duration::from_secs(12));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let build_browser = |port: u16| {
        let root = reqwest::Certificate::from_pem(mock_acme.ca_pem.as_bytes()).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        reqwest::Client::builder()
            .add_root_certificate(root)
            .resolve("localhost", addr)
            .resolve("pay.apps.localhost", addr)
            .resolve("partner-pay.apps.localhost", addr)
            .resolve("clinic.apps.localhost", addr)
            .build()
            .unwrap()
    };
    let http_n1 = build_browser(https_ports[0]);
    let http_n5 = build_browser(https_ports[4]);
    let pfs_plat_n1 =
        handshake_with_domain(&http_n1, &https_urls[0], &peers[0].ed25519_pubkey, true).await;
    let exp = current_ms() + 180_000;

    // 1. Deploy primary vault `fintech_pay` (`pay.apps.localhost`) + isolated `med_clinic` (`clinic.apps.localhost`)
    let mut deploy_pay = DeployHostedAppCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "fintech_pay".into(),
        shared_vault_id: None,
        display_name: "FinTech Mobile Pay".into(),
        domains: vec!["pay.apps.localhost".into()],
        hws_source: PRIMARY_PAY_SHARED_HWS.into(),
        sovereign_governance: true,
        max_rps_quota: Some(1_000),
        allowed_cors_origins: vec!["https://pay.apps.localhost".into()],
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-1", &pay_op1),
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-2", &pay_op2),
            make_app_sa_spec(MULTIAPP_PLATFORM, "fintech_pay", "pay-3", &pay_op3),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy primary FinTech vault".into(),
        nonce: "sv-dep-pay-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_pay.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_deploy_hosted_app_bytes(&deploy_pay),
    );
    let (st_dp, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        Some(&serde_json::json!({ "cert": deploy_pay })),
        &[],
    )
    .await;
    assert_eq!(st_dp, StatusCode::OK);

    let mut deploy_clinic = DeployHostedAppCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "med_clinic".into(),
        shared_vault_id: None,
        display_name: "Isolated Med Clinic".into(),
        domains: vec!["clinic.apps.localhost".into()],
        hws_source: MED_CLINIC_HWS.into(),
        sovereign_governance: true,
        max_rps_quota: Some(1_000),
        allowed_cors_origins: vec!["https://clinic.apps.localhost".into()],
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(MULTIAPP_PLATFORM, "med_clinic", "cl-1", &clinic_op1),
            make_app_sa_spec(MULTIAPP_PLATFORM, "med_clinic", "cl-2", &clinic_op2),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy isolated Med Clinic vault".into(),
        nonce: "sv-dep-clinic-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_clinic.approvals = sign_multisig(
        &[&plat_op2, &plat_op3],
        &canonical_deploy_hosted_app_bytes(&deploy_clinic),
    );
    let (st_dc, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        Some(&serde_json::json!({ "cert": deploy_clinic })),
        &[],
    )
    .await;
    assert_eq!(st_dc, StatusCode::OK);

    let pay_n1_url = format!("https://pay.apps.localhost:{}", https_ports[0]);
    let partner_n1_url = format!("https://partner-pay.apps.localhost:{}", https_ports[0]);
    let clinic_n1_url = format!("https://clinic.apps.localhost:{}", https_ports[0]);
    let pfs_pay_n1 =
        handshake_with_domain(&http_n1, &pay_n1_url, &peers[0].ed25519_pubkey, true).await;
    let pfs_clinic_n1 =
        handshake_with_domain(&http_n1, &clinic_n1_url, &peers[0].ed25519_pubkey, true).await;

    // Seed `kyc_admin` role on `fintech_pay` and `hipaa_doctor` role on `med_clinic` so users can register
    let (_, pay_role_pub) = generate_x25519_keypair().unwrap();
    let mut pay_role = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec!["kyc:read".into(), "kyc:decrypt".into(), "ops:status".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(pay_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Init kyc_admin".into(),
        nonce: "app:fintech_pay:sv-role-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    pay_role.approvals = sign_multisig(
        &[&pay_op1, &pay_op2],
        &canonical_upsert_admin_role_bytes(&pay_role),
    );
    let (st_pr, _) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": pay_role })),
        &[],
    )
    .await;
    assert_eq!(st_pr, StatusCode::OK);

    let (_, cl_role_pub) = generate_x25519_keypair().unwrap();
    let mut cl_role = UpsertAdminRoleCert {
        role_name: "hipaa_doctor".into(),
        permissions: vec!["hipaa:read".into(), "hipaa:decrypt".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(cl_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Init hipaa_doctor".into(),
        nonce: "app:med_clinic:sv-role-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    cl_role.approvals = sign_multisig(
        &[&clinic_op1, &clinic_op2],
        &canonical_upsert_admin_role_bytes(&cl_role),
    );
    let (st_cr, _) = pfs_send_json(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": cl_role })),
        &[],
    )
    .await;
    assert_eq!(st_cr, StatusCode::OK);

    // Register Alice on `fintech_pay` and Zoe on `med_clinic`
    let register_on_app = |uid: String,
                           dev_seed: [u8; 32],
                           rec_seed: [u8; 32],
                           email: &str,
                           name_field: &str,
                           scope_name: &str,
                           role_pub: [u8; 32],
                           e2ee_field: &str| {
        let dev_pub = pubkey_hex_from_seed(&dev_seed);
        let rec_pub = pubkey_hex_from_seed(&rec_seed);
        let udk = UserDataKey::generate().unwrap();
        let ts = current_ms();
        let nonce = format!("reg-{}", Uuid::now_v7());
        let dual =
            canonical_dual_key_proof_bytes(&uid, "phone", &dev_pub, "paper", &rec_pub);
        let (_, dev_sig) = sign_digest_with_seed(
            &dev_seed,
            &canonical_request_digest(
                "POST /auth/v1/register",
                &uid,
                "phone",
                &nonce,
                ts,
                &dual,
            ),
        );
        let (_, rec_sig) = sign_digest_with_seed(
            &rec_seed,
            &canonical_request_digest(
                "POST /auth/v1/register",
                &uid,
                "paper",
                &nonce,
                ts,
                &dual,
            ),
        );
        let enc_col = udk
            .encrypt_scoped_column_str(scope_name, 1, &uid, "account", e2ee_field, "SECRET-ID-99")
            .unwrap();
        let body = serde_json::json!({
            "principal_id": uid,
            "device_key_id": "phone",
            "device_pubkey": dev_pub,
            "device_wrapped_udk": udk.wrap_for_seed(&uid, "phone", &dev_seed).unwrap(),
            "device_sig": hex::encode(dev_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": rec_pub,
            "recovery_wrapped_udk": udk.wrap_for_seed(&uid, "paper", &rec_seed).unwrap(),
            "recovery_sig": hex::encode(rec_sig),
            "scope_grants": {
                scope_name: {
                    "key_epoch": 1,
                    "wrapped_scope_key": udk.seal_scope_grant_for_role(&uid, scope_name, 1, &role_pub).unwrap()
                }
            },
            "nonce": nonce,
            "timestamp_ms": ts,
            "principal_fields": {
                "email": email,
                name_field: "Test User",
                e2ee_field: enc_col
            }
        });
        (
            TestUser {
                account_id: uid,
                key_id: "phone".into(),
                dev_seed,
                udk,
            },
            body,
        )
    };

    let (alice, alice_reg_body) = register_on_app(
        Uuid::now_v7().to_string(),
        [0xD1u8; 32],
        [0xD2u8; 32],
        "alice@pay.test",
        "display_name",
        "kyc_admin",
        pay_role_pub,
        "tax_id",
    );
    let (st_ra, ra_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/auth/v1/register",
        Some(&alice_reg_body),
        &[],
    )
    .await;
    assert_eq!(st_ra, StatusCode::OK, "Alice register failed: {ra_json}");

    let (zoe, zoe_reg_body) = register_on_app(
        Uuid::now_v7().to_string(),
        [0xE1u8; 32],
        [0xE2u8; 32],
        "zoe@clinic.test",
        "patient_name",
        "hipaa_doctor",
        cl_role_pub,
        "diagnosis",
    );
    let (st_rz, rz_json) = pfs_send_json(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::POST,
        &clinic_n1_url,
        "/auth/v1/register",
        Some(&zoe_reg_body),
        &[],
    )
    .await;
    assert_eq!(st_rz, StatusCode::OK, "Zoe register failed: {rz_json}");

    // Create Alice's primary wallet (`balance = 1_000`) on `fintech_pay`
    let wallet_id = Uuid::now_v7();
    let create_w_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "label": "Main SGD",
        "compliance_memo": "MAS-SENSITIVE-MEMO-01",
        "initial_balance": 1_000
    }))
    .unwrap();
    let cw_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "POST /api/v1/wallets/create", &create_w_body);
    let (st_cw, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/api/v1/wallets/create",
        &create_w_body,
        &cw_hdrs,
    )
    .await;
    assert_eq!(st_cw, StatusCode::OK);

    // =========================================================================
    // 2. Per-Vault Physical `BlobVault` Isolation (`data/apps/<vault>/blob_chunks/`)
    //    & Cross-Vault `/blobs` Read BOLA Rejection (`404 Not Found`)
    // =========================================================================
    let alice_kyc_scan = b"ENCRYPTED-ALICE-PASSPORT-SCAN-FINTECH-VAULT-ONLY-2027";
    let mut up_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "POST /blobs", alice_kyc_scan);
    up_hdrs.push(("content-type", "application/octet-stream".into()));
    let (st_up, _, up_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/blobs",
        alice_kyc_scan,
        &up_hdrs,
    )
    .await;
    assert_eq!(st_up, StatusCode::CREATED);
    let alice_blob: BlobManifestRef = serde_json::from_slice(&up_raw).unwrap();

    // Commit `alice_blob` into Alice's `Wallet.kyc_blob` so BFT persists `SPACE_BLOB_MANIFESTS`
    // across all 5 validators inside `fintech_pay`'s isolated vault!
    let attach_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "kyc_blob": alice_blob,
    }))
    .unwrap();
    let att_hdrs =
        alice.sign_pfs_headers(&pfs_pay_n1, "POST /api/v1/wallets/attach-kyc", &attach_body);
    let (st_att, _, att_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/api/v1/wallets/attach-kyc",
        &attach_body,
        &att_hdrs,
    )
    .await;
    assert_eq!(
        st_att,
        StatusCode::OK,
        "Attach KYC blob failed: {}",
        String::from_utf8_lossy(&att_raw)
    );

    // Verify `.chk` chunk files live inside `apps/fintech_pay/blob_chunks/<prefix>/*.chk`
    // (and NEVER in `apps/med_clinic/blob_chunks`)!
    let count_chk_files = |p: &std::path::Path| -> usize {
        let mut count = 0usize;
        if let Ok(entries) = std::fs::read_dir(p) {
            for e in entries.flatten() {
                let ep = e.path();
                if ep.is_dir() {
                    if let Ok(sub) = std::fs::read_dir(&ep) {
                        count += sub
                            .flatten()
                            .filter(|f| f.path().extension().is_some_and(|ext| ext == "chk"))
                            .count();
                    }
                } else if ep.extension().is_some_and(|ext| ext == "chk") {
                    count += 1;
                }
            }
        }
        count
    };
    let total_pay_chks: usize = (1..=5)
        .map(|nid| count_chk_files(&data_root.join(format!("node-{nid}/apps/fintech_pay/blob_chunks"))))
        .sum();
    let total_clinic_chks: usize = (1..=5)
        .map(|nid| count_chk_files(&data_root.join(format!("node-{nid}/apps/med_clinic/blob_chunks"))))
        .sum();
    assert!(
        total_pay_chks >= 3,
        "fintech_pay per-vault blob_chunks MUST store quorum-replicated .chk files (got {total_pay_chks})"
    );
    assert_eq!(
        total_clinic_chks, 0,
        "med_clinic per-vault blob_chunks MUST contain 0 chunks from fintech_pay!"
    );

    // Cross-Vault BOLA Probe: Zoe (`med_clinic` user) tries `GET /blobs/<alice_blob.blob_id>` on `clinic.apps.localhost` -> `404`!
    let blob_get_path = format!("/blobs/{}", alice_blob.blob_id);
    let zoe_bola_hdrs =
        zoe.sign_pfs_headers(&pfs_clinic_n1, &format!("GET {blob_get_path}"), b"");
    let (st_bola, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_clinic_n1,
        reqwest::Method::GET,
        &clinic_n1_url,
        &blob_get_path,
        b"",
        &zoe_bola_hdrs,
    )
    .await;
    assert_eq!(
        st_bola,
        StatusCode::NOT_FOUND,
        "Cross-vault GET /blobs/{{id}} MUST fail closed with 404 Not Found due to physical per-vault BlobVault isolation!"
    );

    // Meanwhile Alice on `pay.apps.localhost` downloads her blob cleanly (`200 OK`)!
    let alice_dl_hdrs =
        alice.sign_pfs_headers(&pfs_pay_n1, &format!("GET {blob_get_path}"), b"");
    let (st_adl, _, adl_bytes) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::GET,
        &pay_n1_url,
        &blob_get_path,
        b"",
        &alice_dl_hdrs,
    )
    .await;
    assert_eq!(st_adl, StatusCode::OK);
    assert_eq!(adl_bytes, alice_kyc_scan);

    // =========================================================================
    // 3. Opt-In Shared-Vault Subdomain API (`shared_vault_id: Some("fintech_pay")`)
    //    & All 4 Safety Rules
    // =========================================================================
    // Safety Rule 2 Checks: stripping `@e2ee`, stripping `@redacted`, or altering column types MUST fail closed!
    for (idx, bad_hws, label) in [
        (1, ROGUE_STRIP_E2EE_PARTNER_HWS, "strip @e2ee"),
        (2, ROGUE_STRIP_REDACTED_PARTNER_HWS, "strip @redacted"),
        (3, ROGUE_TYPE_CHANGE_PARTNER_HWS, "change LEDGER to TEXT"),
    ] {
        let mut bad_deploy = DeployHostedAppCert {
            platform: MULTIAPP_PLATFORM.into(),
            app_id: format!("rogue_partner_{idx}"),
            shared_vault_id: Some("fintech_pay".into()),
            display_name: "Rogue Partner".into(),
            domains: vec![format!("rogue-{idx}.apps.localhost")],
            hws_source: bad_hws.into(),
            sovereign_governance: true,
            max_rps_quota: Some(100),
            allowed_cors_origins: Vec::new(),
            app_superadmin_threshold: 0,
            app_superadmins: Vec::new(),
            allow_superadmin_key_reset: false,
            require_encrypted_payloads: true,
            online_rollback_max_events: None,
            reason: format!("Attempt {label}"),
            nonce: format!("sv-bad-{idx}"),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        bad_deploy.approvals = sign_multisig(
            &[&plat_op1, &plat_op2],
            &canonical_deploy_hosted_app_bytes(&bad_deploy),
        );
        let (st_bad, bad_json) = pfs_send_json(
            &http_n1,
            &pfs_plat_n1,
            reqwest::Method::POST,
            &https_urls[0],
            "/platform/v1/apps/deploy",
            Some(&serde_json::json!({ "cert": bad_deploy })),
            &[],
        )
        .await;
        assert!(
            !st_bad.is_success(),
            "Shared-vault safety firewall MUST reject '{label}' (got {st_bad}: {bad_json})!"
        );
    }

    // Deploy valid secondary subdomain API `partner_pay` (`partner-pay.apps.localhost`, `shared_vault_id = Some("fintech_pay")`)
    // inheriting `fintech_pay`'s `2-of-3` Superadmins (`app_superadmin_threshold = 0`, `app_superadmins = []`)!
    let mut deploy_partner = DeployHostedAppCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "partner_pay".into(),
        shared_vault_id: Some("fintech_pay".into()),
        display_name: "Partner Top-Up Gateway".into(),
        domains: vec!["partner-pay.apps.localhost".into()],
        hws_source: PARTNER_PAY_SHARED_HWS_V1.into(),
        sovereign_governance: true,
        max_rps_quota: Some(300),
        allowed_cors_origins: vec!["https://partner-pay.apps.localhost".into()],
        app_superadmin_threshold: 0,
        app_superadmins: Vec::new(),
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: None,
        reason: "Attach partner top-up API to fintech_pay vault".into(),
        nonce: "sv-dep-partner-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_partner.approvals = sign_multisig(
        &[&plat_op1, &plat_op3],
        &canonical_deploy_hosted_app_bytes(&deploy_partner),
    );
    let (st_dpart, dpart_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        Some(&serde_json::json!({ "cert": deploy_partner })),
        &[],
    )
    .await;
    assert_eq!(st_dpart, StatusCode::OK, "Deploy partner_pay failed: {dpart_json}");
    assert!(
        !data_root.join("node-1/apps/partner_pay").exists(),
        "Secondary shared-vault API MUST attach in RAM without creating a duplicate disk vault directory!"
    );

    let pfs_partner_n1 =
        handshake_with_domain(&http_n1, &partner_n1_url, &peers[0].ed25519_pubkey, true).await;

    // Safety Rule 1: `app_id`-Scoped Endpoint Isolation!
    // - `partner-pay.apps.localhost` CANNOT call `fintech_pay`'s `/api/v1/wallets/debit` (`404`)!
    // - `pay.apps.localhost` CANNOT call `partner_pay`'s `/api/v1/partner/topup` (`404`)!
    let debit_probe = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 10
    }))
    .unwrap();
    let dp_hdrs =
        alice.sign_pfs_headers(&pfs_partner_n1, "POST /api/v1/wallets/debit", &debit_probe);
    let (st_no_debit, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_partner_n1,
        reqwest::Method::POST,
        &partner_n1_url,
        "/api/v1/wallets/debit",
        &debit_probe,
        &dp_hdrs,
    )
    .await;
    assert_eq!(st_no_debit, StatusCode::NOT_FOUND);

    let topup_probe = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 10,
        "partner_ref": "WRONG_HOST"
    }))
    .unwrap();
    let tp_hdrs =
        alice.sign_pfs_headers(&pfs_pay_n1, "POST /api/v1/partner/topup", &topup_probe);
    let (st_no_topup, _, _) = pfs_send_bytes(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::POST,
        &pay_n1_url,
        "/api/v1/partner/topup",
        &topup_probe,
        &tp_hdrs,
    )
    .await;
    assert_eq!(st_no_topup, StatusCode::NOT_FOUND);

    // Open live PFS-encrypted `SSE` stream `GET /realtime/v1/my_wallets` on `pay.apps.localhost` (`fintech_pay`),
    // then mutate the shared `Wallet` via `partner-pay.apps.localhost` (`POST /api/v1/partner/topup` `+750`)!
    // Also exercises Step 3 Multi-Host P2C Routing (`node1.apps.localhost..node5.apps.localhost` -> zero URL collapse!):
    let multi_host_urls: Vec<String> = (0..5)
        .map(|i| format!("https://node{}.apps.localhost:{}", i + 1, https_ports[i]))
        .collect();
    let multi_host_dns: Vec<(String, std::net::IpAddr)> = (1..=5)
        .map(|nid| {
            (
                format!("node{nid}.apps.localhost"),
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            )
        })
        .collect();
    let pay_p2c_transport = PfsClusterTransport::connect_with_app_options(
        MULTIAPP_PLATFORM.into(),
        Some(&mock_acme.ca_pem),
        multi_host_urls.clone(),
        roster_hex.clone(),
        None,
        Some("pay.apps.localhost".into()),
        None,
        &multi_host_dns,
    )
    .await
    .unwrap();
    assert_eq!(
        pay_p2c_transport.active_endpoints().len(),
        5,
        "Multi-host virtual_host_domain P2C MUST preserve all 5 distinct node endpoints without URL collapse!"
    );

    let sse_path = "/realtime/v1/my_wallets";
    let alice_id_sse = alice.account_id.clone();
    let alice_kid_sse = alice.key_id.clone();
    let alice_seed_sse = alice.dev_seed;
    let sse_signer = move |pfs_sid: &str| {
        let ts = current_ms();
        let nonce = format!("sse-{}", Uuid::now_v7());
        let dig = canonical_request_digest_with_pfs(
            Some(pfs_sid),
            "GET /realtime/v1/my_wallets",
            &alice_id_sse,
            &alice_kid_sse,
            &nonce,
            ts,
            b"",
        );
        let (_, sig) = sign_digest_with_seed(&alice_seed_sse, &dig);
        vec![
            (HDR_PFS_SESSION_BIND.to_string(), pfs_sid.to_string()),
            ("x-hw-principal-id".to_string(), alice_id_sse.clone()),
            ("x-hw-key-id".to_string(), alice_kid_sse.clone()),
            ("x-hw-nonce".to_string(), nonce),
            ("x-hw-timestamp-ms".to_string(), ts.to_string()),
            ("x-hw-signature".to_string(), hex::encode(sig)),
        ]
    };
    let (sse_resp, sse_sess, _) = pay_p2c_transport
        .open_encrypted_sse_with_signer(sse_path, &[], Some(&sse_signer))
        .await
        .unwrap();

    // Execute `+750` credit on `partner-pay.apps.localhost`!
    let topup_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 750,
        "partner_ref": "PARTNER_PROMO_750"
    }))
    .unwrap();
    let topup_hdrs =
        alice.sign_pfs_headers(&pfs_partner_n1, "POST /api/v1/partner/topup", &topup_body);
    let (st_tu, _, tu_raw) = pfs_send_bytes(
        &http_n1,
        &pfs_partner_n1,
        reqwest::Method::POST,
        &partner_n1_url,
        "/api/v1/partner/topup",
        &topup_body,
        &topup_hdrs,
    )
    .await;
    assert_eq!(st_tu, StatusCode::OK, "Partner topup failed: {}", String::from_utf8_lossy(&tu_raw));
    let tu_json: serde_json::Value = serde_json::from_slice(&tu_raw).unwrap();
    assert_eq!(tu_json["new_balance"].as_i64(), Some(1_750));

    // Verify `pay.apps.localhost`'s live `SSE` stream receives the `1_750` update written by `partner-pay.apps.localhost`!
    let mut byte_stream = sse_resp.bytes_stream();
    let mut sse_buf = String::new();
    let mut saw_1750_sse = false;
    let sse_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < sse_deadline && !saw_1750_sse {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(500), byte_stream.next()).await
        {
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = sse_buf.find('\n') {
                let line = sse_buf[..pos].trim_end_matches('\r').to_string();
                sse_buf.drain(..=pos);
                if let Some(d) = line.strip_prefix("data:") {
                    let dt = d.trim();
                    if let Ok(plain) = sse_sess.decrypt_sse_data(sse_path, dt) {
                        if let Ok(ev) = serde_json::from_str::<serde_json::Value>(&plain) {
                            if ev["doc"]["balance"].as_i64() == Some(1_750)
                                || ev["new_val"]["balance"].as_i64() == Some(1_750)
                            {
                                saw_1750_sse = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_1750_sse,
        "fintech_pay live SSE stream MUST immediately receive 1_750 mutation committed through sibling shared-vault API partner_pay!"
    );
    drop(byte_stream);

    // Safety Rule 3 & Rule 4: Hot-upgrade `partner_pay` (v1 -> v2) signed by inherited `fintech_pay` Superadmins (`pay_op1` & `pay_op2`)!
    let mut upg_partner = UpgradeHostedAppSchemaCert {
        app_id: "partner_pay".into(),
        next_schema_epoch: 2,
        new_hws_source: PARTNER_PAY_SHARED_HWS_V2.into(),
        migration_sql: Vec::new(),
        reason: "Add GET /api/v1/partner/wallets without disrupting pay.apps.localhost".into(),
        nonce: "sv-upg-partner-v2".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    upg_partner.approvals = sign_multisig(
        &[&pay_op1, &pay_op2],
        &canonical_upgrade_hosted_app_schema_bytes(&upg_partner),
    );
    let (st_upgp, upgp_json) = pfs_send_json(
        &http_n1,
        &pfs_partner_n1,
        reqwest::Method::POST,
        &partner_n1_url,
        "/admin/v1/app/schema/upgrade",
        Some(&serde_json::json!({ "cert": upg_partner })),
        &[],
    )
    .await;
    assert_eq!(st_upgp, StatusCode::OK, "Upgrade partner_pay v2 failed: {upgp_json}");

    let pw_hdrs =
        alice.sign_pfs_headers(&pfs_partner_n1, "GET /api/v1/partner/wallets", b"");
    let (st_pw, pw_json) = pfs_send_json(
        &http_n1,
        &pfs_partner_n1,
        reqwest::Method::GET,
        &partner_n1_url,
        "/api/v1/partner/wallets",
        None,
        &pw_hdrs,
    )
    .await;
    assert_eq!(st_pw, StatusCode::OK);
    assert_eq!(pw_json["items"][0]["balance"].as_i64(), Some(1_750));
    assert_eq!(
        pw_json["items"][0]["partner_ref"].as_str(),
        Some("PARTNER_PROMO_750")
    );

    // Attempting `RetireAndZeroWipe` on primary `fintech_pay` while `partner_pay` is attached MUST fail closed!
    let mut premature_retire = HostedAppLifecycleCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "fintech_pay".into(),
        operation: HostedAppLifecycleOp::RetireAndZeroWipe,
        reason: "Accidental retire of primary vault while secondary API still attached".into(),
        nonce: "sv-premature-retire".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    premature_retire.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_hosted_app_lifecycle_bytes(&premature_retire),
    );
    let (st_prem, prem_json) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/lifecycle",
        Some(&serde_json::json!({ "cert": premature_retire })),
        &[],
    )
    .await;
    assert!(
        !st_prem.is_success(),
        "RetireAndZeroWipe on primary vault MUST fail closed while partner_pay is still attached (got {st_prem}: {prem_json})!"
    );

    // Retiring secondary `partner_pay` detaches `partner-pay.apps.localhost` WITHOUT wiping `fintech_pay`'s shared vault!
    let mut retire_partner = HostedAppLifecycleCert {
        platform: MULTIAPP_PLATFORM.into(),
        app_id: "partner_pay".into(),
        operation: HostedAppLifecycleOp::RetireAndZeroWipe,
        reason: "Retire partner API subdomain only".into(),
        nonce: "sv-retire-partner".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    retire_partner.approvals = sign_multisig(
        &[&plat_op2, &plat_op3],
        &canonical_hosted_app_lifecycle_bytes(&retire_partner),
    );
    let (st_retp, _) = pfs_send_json(
        &http_n1,
        &pfs_plat_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/platform/v1/apps/lifecycle",
        Some(&serde_json::json!({ "cert": retire_partner })),
        &[],
    )
    .await;
    assert_eq!(st_retp, StatusCode::OK);

    // Verify `fintech_pay` wallet (`1_750`) and blob remain 100% intact after detaching `partner_pay`!
    let w_hdrs = alice.sign_pfs_headers(&pfs_pay_n1, "GET /api/v1/wallets", b"");
    let (st_w, w_json) = pfs_send_json(
        &http_n1,
        &pfs_pay_n1,
        reqwest::Method::GET,
        &pay_n1_url,
        "/api/v1/wallets",
        None,
        &w_hdrs,
    )
    .await;
    assert_eq!(st_w, StatusCode::OK);
    assert_eq!(w_json["items"][0]["balance"].as_i64(), Some(1_750));

    // =========================================================================
    // 4. Online Multi-Vault DEK Rotation (`POST /admin/v1/storage/rotate-dek`)
    //    + Cold Validator Restart with `new_dek`
    // =========================================================================
    let pfs_plat_n5 =
        handshake_with_domain(&http_n5, &https_urls[4], &peers[4].ed25519_pubkey, true).await;
    let new_node5_dek = [0xF5u8; 32];
    let new_dek_b3 = blake3::hash(&new_node5_dek).to_hex().to_string();
    let rot_nonce = "sv-rot-dek-node5".to_string();
    let rot_msg = canonical_rotate_dek_bytes(
        5,
        &new_dek_b3,
        "Quarterly multi-vault NVMe + .chk DEK rotation",
        &rot_nonce,
        exp,
    );
    let rot_cert = RotateNodeDekCert {
        node_id: 5,
        new_dek_blake3_hex: new_dek_b3.clone(),
        reason: "Quarterly multi-vault NVMe + .chk DEK rotation".into(),
        nonce: rot_nonce,
        expires_at_ms: exp,
        approvals: sign_multisig(&[&plat_op1, &plat_op3], &rot_msg),
    };
    let (st_rot, rot_json) = pfs_send_json(
        &http_n5,
        &pfs_plat_n5,
        reqwest::Method::POST,
        &https_urls[4],
        "/admin/v1/storage/rotate-dek",
        Some(&serde_json::json!({
            "cert": rot_cert,
            "new_dek_hex": hex::encode(new_node5_dek),
        })),
        &[],
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "Multi-vault DEK rotation failed: {rot_json}");

    // Gracefully stop Node 5 and cold-restart it configured ONLY with `new_node5_dek`!
    let mut old_h5 = handles[4].take().unwrap();
    let _ = old_h5.graceful_shutdown().await;

    let mut restarted_n5 = build_and_start_node(4, new_node5_dek).await;
    restarted_n5
        .wait_ready(Duration::from_secs(12))
        .await
        .unwrap();
    let wait_n5_ssl = Instant::now();
    while restarted_n5.tls_resolver().unwrap().active_bundle_epoch() == 0 {
        assert!(wait_n5_ssl.elapsed() < Duration::from_secs(8));
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let pay_n5_url = format!("https://pay.apps.localhost:{}", https_ports[4]);
    let pfs_pay_n5 =
        handshake_with_domain(&http_n5, &pay_n5_url, &peers[4].ed25519_pubkey, true).await;
    let w5_hdrs = alice.sign_pfs_headers(&pfs_pay_n5, "GET /api/v1/wallets", b"");
    let (st_w5, w5_json) = pfs_send_json(
        &http_n5,
        &pfs_pay_n5,
        reqwest::Method::GET,
        &pay_n5_url,
        "/api/v1/wallets",
        None,
        &w5_hdrs,
    )
    .await;
    assert_eq!(st_w5, StatusCode::OK);
    assert_eq!(
        w5_json["items"][0]["balance"].as_i64(),
        Some(1_750),
        "Cold-restarted Node 5 with new_dek MUST decrypt and mount hosted vault fintech_pay cleanly!"
    );

    let dl5_hdrs =
        alice.sign_pfs_headers(&pfs_pay_n5, &format!("GET {blob_get_path}"), b"");
    let (st_dl5, _, dl5_bytes) = pfs_send_bytes(
        &http_n5,
        &pfs_pay_n5,
        reqwest::Method::GET,
        &pay_n5_url,
        &blob_get_path,
        b"",
        &dl5_hdrs,
    )
    .await;
    assert_eq!(st_dl5, StatusCode::OK);
    assert_eq!(dl5_bytes, alice_kyc_scan);

    handles[4] = Some(restarted_n5);
    for mut h in handles.into_iter().flatten() {
        let _ = h.graceful_shutdown().await;
    }
    mock_acme.shutdown();
    mock_r53.shutdown();
}
