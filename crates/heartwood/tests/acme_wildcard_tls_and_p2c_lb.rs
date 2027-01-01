//! Live End-to-End Verification of:
//! 1. **BFT-Delegated AWS SigV4 Route 53 `DNS-01` Wildcard ACME v2 (`*.localhost` + `localhost`)**
//!    with keyless EC2 `IMDSv2` IAM Role on Node 1 (`aws`) ONLY, cross-cloud order proposal from
//!    Node 3 (`azure`, zero AWS keys), `X25519`-sealed `SPACE_TLS_CERTIFICATES` (zero plaintext
//!    private keys in state or on disk), `0 ms` Elastic Replica wildcard HTTPS readiness on wake,
//!    zero-downtime live renewal (`bundle_epoch: 1 -> 2`) while encrypted `SSE` streams stay open,
//!    and **automatic zero-polling `x-hw-topology-epoch` + Power-of-Two-Choices (P2C) client LB**!
//! 2. **Port-`443`-Only RFC 8737 `TLS-ALPN-01` (`acme-tls/1`) Multi-Node ACME Issuance**
//!    validated across sibling BFT nodes with **port `80` closed and zero DNS/cloud credentials**!

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use heartwood::heartwood_schema::{
    HwsCompiledSchema, UserDataKey, canonical_admin_request_digest_with_pfs,
    canonical_dual_key_proof_bytes, canonical_request_digest, canonical_request_digest_with_pfs,
    derive_admin_x25519_keypair_from_seed, generate_x25519_keypair, pubkey_hex_from_seed,
    seal_role_secret_for_admin, seal_subrole_secret_for_superadmin_role, sign_digest_with_seed,
};
use heartwood::{
    AcmeClusterOptions, AutoscaleClusterOptions, AutoscalePolicyConfig, ClientPfsSession,
    ClusterPeer, GovernanceAuthority, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_SSE, HDR_ENVELOPE_TICKET,
    HDR_PFS_SESSION_BIND, HandshakeResponse, HeartwoodApp, NodeRole, NodeRuntimeConfig,
    NodeSigningIdentity, ReplicaLauncherFn, RollbackMultisigPolicy, Route53CredentialsMode,
    Route53Dns01Config, RunningNodeHandle, StandbyAgentConfig, StandbyHostSpec,
    UpsertAdminAccountCert, UpsertAdminRoleCert, base64url_decode, base64url_encode,
    canonical_admin_account_pop_bytes, generate_demo_ca, spawn_standby_host_agent,
};
use heartwood_client_core::HeartwoodClientCore;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use uuid::Uuid;

const ACME_TEST_PLATFORM: &str = "heartwood-acme-lb-v1";
const ACME_TEST_SECRET: &str = "heartwood-acme-lb-cluster-secret-2027";

const ACME_LB_HWS: &str = r#"
    schema heartwood_acme_lb v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:metrics",
            "ops:status",
            "ops:tls"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
        private_vault_note: TEXT @e2ee
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        memo: TEXT @e2ee,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection WalletDoc on Wallet {
        id,
        label,
        memo,
        balance
    }

    stream my_wallets -> WalletDoc
        auth: principal
        ack: required
        where: Wallet.account_id == @principal.id;

    endpoint POST "/api/v1/wallets/create" {
        auth: principal
        request {
            wallet_id: UUID,
            label: TEXT @validate(len: 1..=48),
            memo: TEXT @e2ee,
            initial_balance: BIGINT @validate(range: 0..=10_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, account_id, label, memo, balance)
                VALUES (@req.wallet_id, @principal.id, @req.label, @req.memo, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/wallets/credit" {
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
                SET balance = CREDIT(balance, @req.amount)
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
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

// =============================================================================
// Embedded AWS EC2 `IMDSv2` + AWS SigV4 Route 53 (`Z_ACME_ONLY`) Mock Server
// =============================================================================

#[derive(Default)]
struct MockRoute53Inner {
    imds_token_issued: bool,
    iam_creds_fetched: u64,
    upsert_calls: u64,
    delete_calls: u64,
    get_change_calls: u64,
    active_txt_records: HashMap<String, Vec<String>>,
    change_polls: HashMap<String, u64>,
}

struct MockRoute53Handle {
    base_url: String,
    state: Arc<Mutex<MockRoute53Inner>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockRoute53Handle {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockRoute53Inner::default()));
        let st1 = Arc::clone(&state);
        let st2 = Arc::clone(&state);
        let st3 = Arc::clone(&state);
        let st4 = Arc::clone(&state);
        let st5 = Arc::clone(&state);

        let router = Router::new()
            // EC2 IMDSv2 token endpoint
            .route(
                "/latest/api/token",
                put(move |headers: HeaderMap| {
                    let st = Arc::clone(&st1);
                    async move {
                        let ttl_ok = headers
                            .get("x-aws-ec2-metadata-token-ttl-seconds")
                            .is_some();
                        if !ttl_ok {
                            return (StatusCode::BAD_REQUEST, "missing ttl").into_response();
                        }
                        st.lock().imds_token_issued = true;
                        (StatusCode::OK, "imds-v2-ephemeral-token-2027").into_response()
                    }
                }),
            )
            // EC2 IMDSv2 role list
            .route(
                "/latest/meta-data/iam/security-credentials/",
                get(move |headers: HeaderMap| {
                    let _ = Arc::clone(&st2);
                    async move {
                        if headers
                            .get("x-aws-ec2-metadata-token")
                            .and_then(|v| v.to_str().ok())
                            != Some("imds-v2-ephemeral-token-2027")
                        {
                            return (StatusCode::UNAUTHORIZED, "bad imds token").into_response();
                        }
                        (StatusCode::OK, "heartwood-z-acme-only-role\n").into_response()
                    }
                }),
            )
            // EC2 IMDSv2 temporary role credentials
            .route(
                "/latest/meta-data/iam/security-credentials/heartwood-z-acme-only-role",
                get(move |headers: HeaderMap| {
                    let st = Arc::clone(&st3);
                    async move {
                        if headers
                            .get("x-aws-ec2-metadata-token")
                            .and_then(|v| v.to_str().ok())
                            != Some("imds-v2-ephemeral-token-2027")
                        {
                            return (StatusCode::UNAUTHORIZED, "bad imds token").into_response();
                        }
                        st.lock().iam_creds_fetched += 1;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "Code": "Success",
                                "AccessKeyId": "ASIAHEARTWOODACME01",
                                "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHEARTWOODKEY",
                                "Token": "IQoJb3JpZ2luX2VjEHeartwoodScopedZAcmeOnlySessionToken"
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            // Route 53 ChangeResourceRecordSets (`Z_ACME_ONLY` ONLY!)
            .route(
                "/2013-04-01/hostedzone/{zone_id}/rrset",
                post(
                    move |AxumPath(zone_id): AxumPath<String>, headers: HeaderMap, body: Bytes| {
                        let st = Arc::clone(&st4);
                        async move {
                            if zone_id != "Z_ACME_ONLY" {
                                return (StatusCode::FORBIDDEN, "Wrong hosted zone").into_response();
                            }
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let sec_tok = headers
                                .get("x-amz-security-token")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if !auth.starts_with(
                                "AWS4-HMAC-SHA256 Credential=ASIAHEARTWOODACME01/",
                            ) || !auth.contains("/us-east-1/route53/aws4_request")
                                || sec_tok != "IQoJb3JpZ2luX2VjEHeartwoodScopedZAcmeOnlySessionToken"
                            {
                                return (StatusCode::FORBIDDEN, "Invalid AWS SigV4").into_response();
                            }
                            let xml = String::from_utf8_lossy(&body);
                            if !xml.contains("<Type>TXT</Type>") {
                                return (
                                    StatusCode::FORBIDDEN,
                                    "IAM policy restricts Z_ACME_ONLY to TXT records only",
                                )
                                    .into_response();
                            }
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
                            let change_id = format!("C{}", Uuid::now_v7().simple());
                            {
                                let mut g = st.lock();
                                if action == "UPSERT" {
                                    g.upsert_calls += 1;
                                    g.active_txt_records.insert(name, vals);
                                } else if action == "DELETE" {
                                    g.delete_calls += 1;
                                    g.active_txt_records.remove(&name);
                                }
                                g.change_polls.insert(change_id.clone(), 0);
                            }
                            let resp_xml = format!(
                                r#"<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsResponse>
  <ChangeInfo>
    <Id>/change/{change_id}</Id>
    <Status>PENDING</Status>
  </ChangeInfo>
</ChangeResourceRecordSetsResponse>"#
                            );
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/xml")],
                                resp_xml,
                            )
                                .into_response()
                        }
                    },
                ),
            )
            // Route 53 GetChange (`PENDING` -> `INSYNC`)
            .route(
                "/2013-04-01/change/{change_id}",
                get(
                    move |AxumPath(change_id): AxumPath<String>, headers: HeaderMap| {
                        let st = Arc::clone(&st5);
                        async move {
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=ASIAHEARTWOODACME01/")
                            {
                                return (StatusCode::FORBIDDEN, "Invalid SigV4").into_response();
                            }
                            let status_str = {
                                let mut g = st.lock();
                                g.get_change_calls += 1;
                                let cnt = g.change_polls.entry(change_id.clone()).or_insert(0);
                                *cnt += 1;
                                if *cnt >= 1 { "INSYNC" } else { "PENDING" }
                            };
                            let resp_xml = format!(
                                r#"<?xml version="1.0" encoding="UTF-8"?>
<GetChangeResponse>
  <ChangeInfo>
    <Id>/change/{change_id}</Id>
    <Status>{status_str}</Status>
  </ChangeInfo>
</GetChangeResponse>"#
                            );
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/xml")],
                                resp_xml,
                            )
                                .into_response()
                        }
                    },
                ),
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

fn extract_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].trim())
}

// =============================================================================
// Embedded RFC 8555 ACME v2 Certificate Authority (`ES256` JWS + `DNS-01` + `TLS-ALPN-01`)
// =============================================================================

struct CsrP256PublicKey([u8; 65]);

impl rcgen::PublicKeyData for CsrP256PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// Extracts the 65-byte uncompressed SEC1 P-256 public key from a PKCS#10 CSR DER buffer.
fn extract_p256_pubkey_from_csr_der(csr_der: &[u8]) -> Result<CsrP256PublicKey, String> {
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let pos = csr_der
        .windows(P256_SPKI_PREFIX.len())
        .position(|w| w == P256_SPKI_PREFIX)
        .ok_or_else(|| "PKCS#10 CSR missing P-256 SubjectPublicKeyInfo header".to_string())?;
    let start = pos + P256_SPKI_PREFIX.len();
    if start + 65 > csr_der.len() || csr_der[start] != 0x04 {
        return Err("Invalid SEC1 uncompressed P-256 point in CSR".into());
    }
    let mut key = [0u8; 65];
    key.copy_from_slice(&csr_der[start..start + 65]);
    Ok(CsrP256PublicKey(key))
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
    authz_ids: Vec<String>,
    status: String,
    cert_pem: Option<String>,
}

struct MockAcmeCaState {
    base_url: String,
    ca_key: KeyPair,
    ca_cert: Certificate,
    ca_pem: String,
    route53: Option<Arc<Mutex<MockRoute53Inner>>>,
    cname_fqdn: Option<String>,
    /// Target port `443` listener (`127.0.0.1:<port>`) to probe during real `TLS-ALPN-01` validation!
    tls_alpn_probe_target: Option<SocketAddr>,
    issued_certs_count: AtomicU64,
    nonces: Mutex<Vec<String>>,
    accounts: Mutex<HashMap<String, AcmeAccountRec>>,
    authzs: Mutex<HashMap<String, AcmeAuthzRec>>,
    orders: Mutex<HashMap<String, AcmeOrderRec>>,
}

/// Custom certificate verifier used by the ACME CA's `TLS-ALPN-01` probe to capture and verify
/// the self-signed `acme-tls/1` X.509 certificate presented on port `443`!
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
        .map_err(|e| format!("TLS-ALPN-01 TCP connect failed: {e}"))?;
    let sni = rustls::pki_types::ServerName::try_from(sni_domain.to_string())
        .map_err(|e| format!("Invalid SNI: {e}"))?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS-ALPN-01 handshake failed: {e}"))?;
    let (_, conn) = tls_stream.get_ref();
    if conn.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return Err(format!(
            "Server did not negotiate acme-tls/1 ALPN: {:?}",
            conn.alpn_protocol()
        ));
    }
    let cert_der = captured
        .lock()
        .clone()
        .ok_or_else(|| "No X.509 certificate presented during acme-tls/1".to_string())?;

    // RFC 8737 §3: OID `1.3.6.1.5.5.7.1.31` (`06 08 2b 06 01 05 05 07 01 1f`), critical `01 01 ff`,
    // OCTET STRING wrapping 32-byte DER OCTET STRING (`04 22 04 20 <32-byte-sha256>`)!
    const PE_ACME_OID_DER: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
    if !cert_der
        .windows(PE_ACME_OID_DER.len())
        .any(|w| w == PE_ACME_OID_DER)
    {
        return Err("Presented certificate missing critical id-pe-acmeIdentifier OID".into());
    }
    let mut inner_octet = Vec::with_capacity(34);
    inner_octet.extend_from_slice(&[0x04, 0x20]);
    inner_octet.extend_from_slice(expected_sha256);
    if !cert_der
        .windows(inner_octet.len())
        .any(|w| w == inner_octet.as_slice())
    {
        return Err(
            "Presented acme-tls/1 certificate digest did not match expected SHA-256(keyAuth)"
                .into(),
        );
    }
    Ok(())
}

struct MockAcmeCaHandle {
    directory_url: String,
    ca_pem: String,
    state: Arc<MockAcmeCaState>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockAcmeCaHandle {
    async fn start(
        route53: Option<Arc<Mutex<MockRoute53Inner>>>,
        cname_fqdn: Option<String>,
        tls_alpn_probe_target: Option<SocketAddr>,
    ) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "AcmePublicWebPkiRootCA-2027");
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
            .route("/directory", get(acme_get_directory))
            .route("/new-nonce", head(acme_new_nonce).get(acme_new_nonce))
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

fn mint_acme_nonce(st: &MockAcmeCaState) -> String {
    let n = format!("nonce-{}", Uuid::now_v7().simple());
    st.nonces.lock().push(n.clone());
    n
}

fn with_nonce_resp(st: &MockAcmeCaState, status: StatusCode, body: Response) -> Response {
    let mut resp = body;
    *resp.status_mut() = status;
    let next_n = mint_acme_nonce(st);
    resp.headers_mut()
        .insert("replay-nonce", next_n.parse().unwrap());
    resp
}

fn verify_acme_jws(
    st: &MockAcmeCaState,
    raw_body: &[u8],
    expect_jwk: bool,
) -> Result<(Option<String>, Option<AcmeAccountRec>, Vec<u8>), Response> {
    let env: serde_json::Value = serde_json::from_slice(raw_body).map_err(|_| {
        with_nonce_resp(
            st,
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"type": "urn:ietf:params:acme:error:malformed"})).into_response(),
        )
    })?;
    let prot_b64 = env["protected"].as_str().unwrap_or("");
    let pay_b64 = env["payload"].as_str().unwrap_or("");
    let sig_b64 = env["signature"].as_str().unwrap_or("");

    let prot_bytes = base64url_decode(prot_b64).unwrap_or_default();
    let prot: serde_json::Value = serde_json::from_slice(&prot_bytes).unwrap_or_default();
    let nonce = prot["nonce"].as_str().unwrap_or("");
    {
        let mut nonces = st.nonces.lock();
        if let Some(pos) = nonces.iter().position(|n| n == nonce) {
            nonces.remove(pos);
        } else {
            return Err(with_nonce_resp(
                st,
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"type": "urn:ietf:params:acme:error:badNonce"}))
                    .into_response(),
            ));
        }
    }

    let (kid_opt, acct) = if expect_jwk {
        let jwk = &prot["jwk"];
        let x = base64url_decode(jwk["x"].as_str().unwrap_or("")).unwrap_or_default();
        let y = base64url_decode(jwk["y"].as_str().unwrap_or("")).unwrap_or_default();
        if x.len() != 32 || y.len() != 32 {
            return Err(with_nonce_resp(
                st,
                StatusCode::BAD_REQUEST,
                "invalid P-256 JWK".into_response(),
            ));
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        let canonical_jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap_or(""),
            jwk["y"].as_str().unwrap_or("")
        );
        let mut sha = Sha256::new();
        sha.update(canonical_jwk.as_bytes());
        let thumb = base64url_encode(&sha.finalize());
        (
            None,
            AcmeAccountRec {
                pubkey_sec1: sec1,
                jwk_thumbprint: thumb,
            },
        )
    } else {
        let kid = prot["kid"].as_str().unwrap_or("").to_string();
        let Some(rec) = st.accounts.lock().get(&kid).cloned() else {
            return Err(with_nonce_resp(
                st,
                StatusCode::UNAUTHORIZED,
                "unknown ACME account kid".into_response(),
            ));
        };
        (Some(kid), rec)
    };

    let signing_input = format!("{prot_b64}.{pay_b64}");
    let sig_bytes = base64url_decode(sig_b64).unwrap_or_default();
    if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &acct.pubkey_sec1)
        .verify(signing_input.as_bytes(), &sig_bytes)
        .is_err()
    {
        return Err(with_nonce_resp(
            st,
            StatusCode::UNAUTHORIZED,
            "ES256 JWS signature verification failed".into_response(),
        ));
    }

    let pay_bytes = if pay_b64.is_empty() {
        Vec::new()
    } else {
        base64url_decode(pay_b64).unwrap_or_default()
    };
    Ok((kid_opt, Some(acct), pay_bytes))
}

async fn acme_get_directory(State(st): State<Arc<MockAcmeCaState>>) -> Response {
    let b = &st.base_url;
    Json(serde_json::json!({
        "newNonce": format!("{b}/new-nonce"),
        "newAccount": format!("{b}/new-account"),
        "newOrder": format!("{b}/new-order"),
    }))
    .into_response()
}

async fn acme_new_nonce(State(st): State<Arc<MockAcmeCaState>>) -> Response {
    with_nonce_resp(&st, StatusCode::NO_CONTENT, ().into_response())
}

async fn acme_new_account(State(st): State<Arc<MockAcmeCaState>>, body: Bytes) -> Response {
    let (_, acct_opt, _) = match verify_acme_jws(&st, &body, true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let acct = acct_opt.unwrap();
    let kid = format!("{}/acct/{}", st.base_url, Uuid::now_v7().simple());
    st.accounts.lock().insert(kid.clone(), acct);
    let mut resp = with_nonce_resp(
        &st,
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "valid" })).into_response(),
    );
    resp.headers_mut()
        .insert(header::LOCATION, kid.parse().unwrap());
    resp
}

async fn acme_new_order(State(st): State<Arc<MockAcmeCaState>>, body: Bytes) -> Response {
    let (_, _, pay) = match verify_acme_jws(&st, &body, false) {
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
    let order_url = format!("{}/order/{oid}", st.base_url);
    let mut resp = with_nonce_resp(
        &st,
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "pending",
            "authorizations": authz_urls,
            "finalize": format!("{}/finalize/{oid}", st.base_url),
        }))
        .into_response(),
    );
    resp.headers_mut()
        .insert(header::LOCATION, order_url.parse().unwrap());
    resp
}

async fn acme_get_order(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = verify_acme_jws(&st, &body, false) {
        return r;
    }
    let ord = st.orders.lock().get(&oid).cloned().unwrap();
    let authz_urls: Vec<String> = ord
        .authz_ids
        .iter()
        .map(|a| format!("{}/authz/{a}", st.base_url))
        .collect();
    let cert_url = ord
        .cert_pem
        .as_ref()
        .map(|_| format!("{}/cert/{oid}", st.base_url));
    with_nonce_resp(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({
            "status": ord.status,
            "authorizations": authz_urls,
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
    if let Err(r) = verify_acme_jws(&st, &body, false) {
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
        // Per RFC 8555, non-wildcard authorizations also offer `tls-alpn-01`
        challenges.push(serde_json::json!({
            "type": "tls-alpn-01",
            "url": format!("{}/chall/{aid}/tls-alpn-01", st.base_url),
            "token": az.alpn_token,
            "status": az.status,
        }));
    }
    with_nonce_resp(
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
    let (_, acct_opt, _) = match verify_acme_jws(&st, &body, false) {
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
        let fqdn = st
            .cname_fqdn
            .clone()
            .unwrap_or_else(|| format!("_acme-challenge.{}", az.domain))
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let found = st
            .route53
            .as_ref()
            .and_then(|r53| r53.lock().active_txt_records.get(&fqdn).cloned())
            .is_some_and(|vals| vals.contains(&expected_txt));
        if !found {
            st.authzs.lock().get_mut(&aid).unwrap().status = "invalid".into();
            return with_nonce_resp(
                &st,
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "DNS-01 TXT record missing in Route 53 Z_ACME_ONLY"}))
                    .into_response(),
            );
        }
    } else if kind == "tls-alpn-01" {
        let key_auth = format!("{}.{}", az.alpn_token, acct.jwk_thumbprint);
        let mut sha = Sha256::new();
        sha.update(key_auth.as_bytes());
        let expected_sha256: [u8; 32] = sha.finalize().into();
        let target = st
            .tls_alpn_probe_target
            .expect("tls_alpn_probe_target configured for TLS-ALPN-01 test");
        if let Err(err) = probe_port443_tls_alpn01(target, &az.domain, &expected_sha256).await {
            st.authzs.lock().get_mut(&aid).unwrap().status = "invalid".into();
            return with_nonce_resp(
                &st,
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": err})).into_response(),
            );
        }
    } else {
        return with_nonce_resp(
            &st,
            StatusCode::BAD_REQUEST,
            "unsupported challenge".into_response(),
        );
    }

    st.authzs.lock().get_mut(&aid).unwrap().status = "valid".into();
    with_nonce_resp(
        &st,
        StatusCode::OK,
        Json(serde_json::json!({ "status": "valid" })).into_response(),
    )
}

async fn acme_finalize_order(
    State(st): State<Arc<MockAcmeCaState>>,
    AxumPath(oid): AxumPath<String>,
    body: Bytes,
) -> Response {
    let (_, _, pay) = match verify_acme_jws(&st, &body, false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let req: serde_json::Value = serde_json::from_slice(&pay).unwrap();
    let csr_der = base64url_decode(req["csr"].as_str().unwrap_or("")).unwrap_or_default();
    let csr_pubkey = match extract_p256_pubkey_from_csr_der(&csr_der) {
        Ok(pk) => pk,
        Err(e) => {
            return with_nonce_resp(&st, StatusCode::BAD_REQUEST, e.into_response());
        }
    };

    let ord = st.orders.lock().get(&oid).cloned().unwrap();
    let all_valid = ord.authz_ids.iter().all(|aid| {
        st.authzs
            .lock()
            .get(aid)
            .is_some_and(|a| a.status == "valid")
    });
    if !all_valid {
        return with_nonce_resp(
            &st,
            StatusCode::FORBIDDEN,
            "Not all authorizations valid".into_response(),
        );
    }

    let mut params = CertificateParams::new(ord.domains.clone()).unwrap();
    let serial_num = st.issued_certs_count.fetch_add(1, Ordering::AcqRel) + 1;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("heartwood-acme-epoch-{serial_num}"));
    let leaf_cert = params
        .signed_by(&csr_pubkey, &st.ca_cert, &st.ca_key)
        .unwrap();
    let full_chain_pem = format!("{}{}", leaf_cert.pem(), st.ca_pem);

    {
        let mut orders = st.orders.lock();
        let o = orders.get_mut(&oid).unwrap();
        o.status = "valid".into();
        o.cert_pem = Some(full_chain_pem);
    }

    with_nonce_resp(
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
    if let Err(r) = verify_acme_jws(&st, &body, false) {
        return r;
    }
    let pem = st
        .orders
        .lock()
        .get(&oid)
        .and_then(|o| o.cert_pem.clone())
        .unwrap();
    with_nonce_resp(
        &st,
        StatusCode::OK,
        ([(header::CONTENT_TYPE, "application/pem-certificate-chain")], pem).into_response(),
    )
}

// =============================================================================
// PFS Helpers
// =============================================================================

async fn handshake_with_node(
    http: &reqwest::Client,
    base_url: &str,
    expected_node_pk: &[u8; 32],
    pin_to_responder_node: bool,
) -> ClientPfsSession {
    let (esk, mut hs_req) =
        ClientPfsSession::initiate(format!("hs-{}", Uuid::now_v7())).unwrap();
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
        ACME_TEST_PLATFORM,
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
) -> (reqwest::StatusCode, Vec<u8>) {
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
    (status, dec)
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
    let (status, dec) =
        pfs_send_bytes(http, pfs, method, base_url, path, &raw, extra_headers).await;
    let json = serde_json::from_slice(&dec).unwrap_or(serde_json::Value::Null);
    (status, json)
}

// =============================================================================
// Test 1: 5-Cloud BFT-Delegated Route 53 Wildcard ACME + Elastic 0 ms TLS +
//         Live Zero-Downtime Hot-Swap Renewal + Zero-Polling P2C Client LB
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn five_node_bft_delegated_route53_wildcard_acme_hot_swap_elastic_zero_ms_tls_and_p2c_lb_verify()
{
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let compiled = Arc::new(HwsCompiledSchema::compile(ACME_LB_HWS).unwrap());
    // Private internal SPIFFE mesh Root CA (distinct from public WebPKI ACME Root CA!)
    let mesh_ca = Arc::new(generate_demo_ca(ACME_TEST_PLATFORM).unwrap());

    let mut mock_r53 = MockRoute53Handle::start().await;
    let cname_fqdn = "_acme-challenge.acme-zone.localhost".to_string();
    let mut mock_acme =
        MockAcmeCaHandle::start(Some(Arc::clone(&mock_r53.state)), Some(cname_fqdn.clone()), None)
            .await;

    let s1 = [0xC1u8; 32];
    let s2 = [0xC2u8; 32];
    let s3 = [0xC3u8; 32];
    let op1 = GovernanceAuthority::from_seed_bytes(&s1).unwrap();
    let op2 = GovernanceAuthority::from_seed_bytes(&s2).unwrap();
    let op3 = GovernanceAuthority::from_seed_bytes(&s3).unwrap();
    let policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            op1.public_key_bytes(),
            op2.public_key_bytes(),
            op3.public_key_bytes(),
        ],
    };

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::with_capacity(5);
    let mut https_ports = Vec::with_capacity(5);
    let mut https_urls = Vec::with_capacity(5);
    let mut mesh_addrs = Vec::with_capacity(5);
    let mut node_deks = Vec::with_capacity(5);

    for i in 1..=5u64 {
        let hp = free_port();
        let mp = free_port();
        // Wildcard subdomain `*.localhost` (`n1.localhost` .. `n5.localhost` or `localhost`)!
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        let dek = blake3::derive_key(
            "HW_ACME_WILDCARD_CORE_DEK_V1",
            format!("validator-{i}").as_bytes(),
        );
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(
                ACME_TEST_SECRET.as_bytes(),
                i,
            ),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_ports.push(hp);
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
        node_deks.push(dek);
    }

    // Prepare dormant zero-secret StandbyHostAgent (`replica_node_id = 101`)
    let rep101_port = free_port();
    let rep101_mesh_port = free_port();
    let rep101_https_url = format!("https://localhost:{rep101_port}");
    let rep101_mesh_addr = format!("127.0.0.1:{rep101_mesh_port}");
    let rep101_pubkey =
        NodeSigningIdentity::derive_peer_pubkey(ACME_TEST_SECRET.as_bytes(), 101);
    let standby_101_dir = data_root.join("standby-101");

    let launcher: ReplicaLauncherFn = {
        let ca_c = Arc::clone(&mesh_ca);
        let comp_c = Arc::clone(&compiled);
        let pol_c = policy.clone();
        let peers_c = peers.clone();
        Arc::new(move |params| {
            let ca_i = Arc::clone(&ca_c);
            let comp_i = Arc::clone(&comp_c);
            let pol_i = pol_c.clone();
            let peers_i = peers_c.clone();
            Box::pin(async move {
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
                let app = HeartwoodApp::builder(ACME_TEST_PLATFORM)
                    .node_role(NodeRole::ElasticReplica)
                    .worm_compaction_interval(None)
                    .schema_hws(comp_i)
                    .rollback_multisig_policy(pol_i)
                    .allow_superadmin_key_reset(true)
                    .public_enable_tls(true)
                    .all_or_nothing_security()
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
                    platform_secret: ACME_TEST_SECRET.into(),
                    require_signed_blob_urls: true,
                    ed25519_key_file: None,
                    governance_admin_pubkey: None,
                    join_governance_sig: Vec::new(),
                    disk_encryption_key: Some(params.ephemeral_ram_dek),
                    sync_wal: false,
                };
                let h = app.start_node(cfg).await?;
                h.set_synthetic_load_override(Some(5));
                Ok(h)
            })
        })
    };

    let mut agent_101 = spawn_standby_host_agent(
        StandbyAgentConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            platform_name: ACME_TEST_PLATFORM.into(),
            core_validators: peers.clone(),
            quorum_size: 4,
            work_dir: standby_101_dir,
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
            scale_up_sustain_ms: 160,
            scale_down_cooldown_ms: 400,
            sample_stale_ms: 5_000,
            lease_ttl_ms: 120_000,
            telemetry_retention_ms: 60_000,
        },
        standby_hosts: vec![StandbyHostSpec {
            replica_node_id: 101,
            standby_agent_url: format!("http://{}", agent_101.listen_addr),
            replica_https_addr: rep101_https_url.clone(),
            replica_mesh_addr: rep101_mesh_addr,
            replica_ed25519_pubkey: rep101_pubkey,
            failure_domain: "scaleway".into(),
        }],
        telemetry_interval: Duration::from_millis(110),
        target_rps_per_node: 500,
        target_sse_per_node: 1_000,
    };

    // Boot 5 Core Validators:
    // - ONLY Node 1 (`aws`) gets `Route53Dns01Config` (via keyless EC2 IMDSv2!)
    // - Node 3 (`azure`, `route53_dns01 = None` -> ZERO AWS keys!) is set as `prefer_proposer_node_id = Some(3)`!
    let mut handles: Vec<RunningNodeHandle> = Vec::with_capacity(5);
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = mesh_ca
            .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let r53_for_this_node = if node_id == 1 {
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
            domains: vec!["*.localhost".into(), "localhost".into()],
            contact_emails: vec!["secops@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: r53_for_this_node,
            check_interval: Duration::from_millis(100),
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: Some(3), // Node 3 on Azure proposes; Node 1 on AWS publishes TXT!
            proposer_failover_step_ms: 15_000,
        };
        let app = HeartwoodApp::builder(ACME_TEST_PLATFORM)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .allow_superadmin_key_reset(true)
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
            platform_secret: ACME_TEST_SECRET.into(),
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

    // Wait for `bundle_epoch == 1` wildcard certificate to hot-swap into RAM on ALL 5 Core Validators!
    let wait_cert = Instant::now();
    loop {
        let all_hot_swapped = handles
            .iter()
            .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 1);
        let cleaned_r53 = mock_r53.state.lock().delete_calls >= 1;
        if all_hot_swapped && cleaned_r53 {
            break;
        }
        assert!(
            wait_cert.elapsed() < Duration::from_secs(12),
            "Timed out waiting for 5-node BFT-delegated Route 53 wildcard ACME issuance & hot-swap"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Verify ONLY 1 ACME order was placed for the entire 5-node cluster, proposed by Node 3 (Azure)
    // and DNS-published via keyless EC2 IMDSv2 + AWS SigV4 by Node 1 (AWS), then cleaned up!
    assert_eq!(mock_acme.issued_count(), 1);
    let bundle_ep1 = handles[0].bft.db().latest_cluster_tls_bundle().unwrap();
    assert_eq!(bundle_ep1.bundle_epoch, 1);
    assert_eq!(
        bundle_ep1.issued_by_node_id, 3,
        "Azure Node 3 (with zero AWS keys!) MUST have proposed & finalized the wildcard order via BFT delegation"
    );
    assert!(bundle_ep1.wrapped_cert_deks.contains_key(&101));
    {
        let r53_st = mock_r53.state.lock();
        assert!(r53_st.imds_token_issued);
        assert!(r53_st.iam_creds_fetched >= 1);
        assert!(r53_st.upsert_calls >= 1);
        assert!(r53_st.get_change_calls >= 1);
        assert!(r53_st.delete_calls >= 1);
        assert!(
            r53_st.active_txt_records.is_empty(),
            "Route 53 Z_ACME_ONLY temporary TXT record MUST be deleted after validation"
        );
    }

    // Verify ZERO plaintext TLS private keys exist in `PersistedClusterTlsBundle` or anywhere on disk!
    let serialized_bundle = serde_json::to_vec(&bundle_ep1).unwrap();
    assert!(
        !String::from_utf8_lossy(&serialized_bundle).contains("PRIVATE KEY"),
        "PersistedClusterTlsBundle MUST NEVER contain plaintext PEM private key headers!"
    );
    assert!(
        scan_dir_contains_bytes(&data_root, b"-----BEGIN PRIVATE KEY-----").is_none(),
        "No disk file in any validator directory may contain plaintext TLS private keys!"
    );

    // Build a browser-equivalent HTTPS client trusting ONLY `AcmePublicWebPkiRootCA` (NOT `PlatformRootCa`!)
    let webpki_root = reqwest::Certificate::from_pem(mock_acme.ca_pem.as_bytes()).unwrap();
    let browser_http = reqwest::Client::builder()
        .add_root_certificate(webpki_root)
        .build()
        .unwrap();

    // Every single one of the 5 Core Validators MUST now pass browser WebPKI TLS 1.3 verification!
    for url in &https_urls {
        let hz: serde_json::Value = browser_http
            .get(format!("{url}/healthz"))
            .send()
            .await
            .expect("Browser trusting ONLY AcmePublicWebPkiRootCA must connect to all 5 validators")
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hz["ok"], true);
    }

    // Provision `superadmin` & `kyc_admin` roles over the new WebPKI ACME certificate + inner PFS!
    let pfs_n1 =
        handshake_with_node(&browser_http, &https_urls[0], &peers[0].ed25519_pubkey, false).await;
    let epoch1_x509_hash = handles[0].tls_resolver().unwrap().active_x509_blake3_hex();
    let exp = current_ms() + 120_000;
    let (super_role_sec, super_role_pub) = generate_x25519_keypair().unwrap();
    let (kyc_role_sec, kyc_role_pub) = generate_x25519_keypair().unwrap();

    let mut super_wrapped = BTreeMap::new();
    for (aid, seed) in [("sa-1", &s1), ("sa-2", &s2), ("sa-3", &s3)] {
        let (_, x_pub) = derive_admin_x25519_keypair_from_seed(seed);
        super_wrapped.insert(
            aid.to_string(),
            seal_role_secret_for_admin("superadmin", 1, aid, &super_role_sec, &x_pub).unwrap(),
        );
    }
    let mut sup_cert = UpsertAdminRoleCert {
        role_name: "superadmin".into(),
        permissions: vec!["*".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(super_role_pub),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: super_wrapped,
        reason: "Genesis superadmin".into(),
        nonce: "acme-sup-role".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    sup_cert
        .approvals
        .push(op1.sign_upsert_admin_role_cert(&sup_cert));
    sup_cert
        .approvals
        .push(op2.sign_upsert_admin_role_cert(&sup_cert));
    let (st_sup, _) = pfs_send_json(
        &browser_http,
        &pfs_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": sup_cert })),
        &[],
    )
    .await;
    assert_eq!(st_sup, reqwest::StatusCode::OK);

    let ops_seed = [0xE4u8; 32];
    let ops_gov = GovernanceAuthority::from_seed_bytes(&ops_seed).unwrap();
    let (_, ops_x_pub) = derive_admin_x25519_keypair_from_seed(&ops_seed);
    let ops_id = "secops_alice".to_string();
    let mut kyc_wrapped = BTreeMap::new();
    kyc_wrapped.insert(
        ops_id.clone(),
        seal_role_secret_for_admin("kyc_admin", 1, &ops_id, &kyc_role_sec, &ops_x_pub).unwrap(),
    );
    let mut kyc_cert = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec![
            "kyc:read".into(),
            "kyc:decrypt".into(),
            "ops:metrics".into(),
            "ops:status".into(),
            "ops:tls".into(),
        ],
        key_epoch: 1,
        role_x25519_pubkey_hex: hex::encode(kyc_role_pub),
        wrapped_for_superadmin_role: Some(
            seal_subrole_secret_for_superadmin_role(
                "kyc_admin",
                1,
                1,
                &kyc_role_sec,
                &super_role_pub,
            )
            .unwrap(),
        ),
        wrapped_for_admins: kyc_wrapped,
        reason: "Genesis kyc+tls role".into(),
        nonce: "acme-kyc-role".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    kyc_cert
        .approvals
        .push(op1.sign_upsert_admin_role_cert(&kyc_cert));
    kyc_cert
        .approvals
        .push(op2.sign_upsert_admin_role_cert(&kyc_cert));
    let (st_kyc, _) = pfs_send_json(
        &browser_http,
        &pfs_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/admin/v1/rbac/roles/upsert",
        Some(&serde_json::json!({ "cert": kyc_cert })),
        &[],
    )
    .await;
    assert_eq!(st_kyc, reqwest::StatusCode::OK);

    let ops_ed_hex = hex::encode(ops_gov.public_key_bytes());
    let ops_x_hex = hex::encode(ops_x_pub);
    let ops_pop = canonical_admin_account_pop_bytes(&ops_id, &ops_ed_hex, &ops_x_hex);
    let mut ops_wrapped = BTreeMap::new();
    ops_wrapped.insert(
        "kyc_admin".into(),
        seal_role_secret_for_admin("kyc_admin", 1, &ops_id, &kyc_role_sec, &ops_x_pub).unwrap(),
    );
    let mut ops_adm = UpsertAdminAccountCert {
        admin_id: ops_id.clone(),
        label: "SecOps Alice".into(),
        ed25519_pubkey_hex: ops_ed_hex,
        x25519_pubkey_hex: ops_x_hex,
        admin_pop_sig_hex: hex::encode(ops_gov.sign_bytes(&ops_pop)),
        roles: vec!["kyc_admin".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: Some(15),
        wrapped_role_keys: ops_wrapped,
        reason: "Provision SecOps admin".into(),
        nonce: "acme-ops-adm".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    ops_adm
        .approvals
        .push(op1.sign_upsert_admin_account_cert(&ops_adm));
    ops_adm
        .approvals
        .push(op2.sign_upsert_admin_account_cert(&ops_adm));
    let (st_adm, _) = pfs_send_json(
        &browser_http,
        &pfs_n1,
        reqwest::Method::POST,
        &https_urls[0],
        "/admin/v1/rbac/admins/upsert",
        Some(&serde_json::json!({ "cert": ops_adm })),
        &[],
    )
    .await;
    assert_eq!(st_adm, reqwest::StatusCode::OK);

    // Connect `HeartwoodClientCore` trusting ONLY `AcmePublicWebPkiRootCA` (browser trust store!)
    let mut roster_map = serde_json::Map::new();
    for p in &peers {
        roster_map.insert(
            p.node_id.to_string(),
            serde_json::Value::String(hex::encode(p.ed25519_pubkey)),
        );
    }
    let client_core = HeartwoodClientCore::new();
    let conn_res = client_core
        .invoke_json(serde_json::json!({
            "action": "connect_cluster",
            "platform": ACME_TEST_PLATFORM,
            "ca_pem": mock_acme.ca_pem,
            "endpoints": https_urls,
            "roster_pubkeys": roster_map,
            "superadmin_threshold": 2,
            "superadmin_pubkeys": [
                hex::encode(op1.public_key_bytes()),
                hex::encode(op2.public_key_bytes()),
                hex::encode(op3.public_key_bytes()),
            ],
        }))
        .await;
    assert_eq!(conn_res["ok"], true, "Client connect failed: {conn_res}");
    let ch = conn_res["data"]["cluster_handle"].as_u64().unwrap();

    // Register user via `HeartwoodClientCore` & create initial wallet
    let hw_key_hex = hex::encode([0x77u8; 32]);
    let reg_res = client_core
        .invoke_json(serde_json::json!({
            "action": "register_account",
            "cluster_handle": ch,
            "email": "user@wildcard.heartwood.io",
            "display_name": "Wildcard User",
            "tax_id": "SG-WILDCARD-01",
            "private_vault_note": "acme-hot-reload",
            "hardware_wrapping_key_hex": hw_key_hex,
        }))
        .await;
    assert_eq!(reg_res["ok"], true, "SDK register failed: {reg_res}");
    let sh = reg_res["data"]["session_handle"].as_u64().unwrap();

    // Also register a direct test principal so we can hold an active long-lived SSE stream on Node 2
    // across a live ACME certificate renewal (`bundle_epoch: 1 -> 2`)!
    let pfs_n2 =
        handshake_with_node(&browser_http, &https_urls[1], &peers[1].ed25519_pubkey, true).await;
    let sse_user_id = Uuid::now_v7().to_string();
    let sse_dev_seed = [0x61u8; 32];
    let sse_rec_seed = [0x62u8; 32];
    let sse_dev_pub = pubkey_hex_from_seed(&sse_dev_seed);
    let sse_rec_pub = pubkey_hex_from_seed(&sse_rec_seed);
    let sse_udk = UserDataKey::generate().unwrap();
    let r_ts = current_ms();
    let r_nonce = format!("reg-{}", Uuid::now_v7());
    let dual_p =
        canonical_dual_key_proof_bytes(&sse_user_id, "phone", &sse_dev_pub, "paper", &sse_rec_pub);
    let (_, d_sig) = sign_digest_with_seed(
        &sse_dev_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &sse_user_id,
            "phone",
            &r_nonce,
            r_ts,
            &dual_p,
        ),
    );
    let (_, rc_sig) = sign_digest_with_seed(
        &sse_rec_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &sse_user_id,
            "paper",
            &r_nonce,
            r_ts,
            &dual_p,
        ),
    );
    let (st_r2, _) = pfs_send_json(
        &browser_http,
        &pfs_n2,
        reqwest::Method::POST,
        &https_urls[1],
        "/auth/v1/register",
        Some(&serde_json::json!({
            "principal_id": sse_user_id,
            "device_key_id": "phone",
            "device_pubkey": sse_dev_pub,
            "device_label": "Phone",
            "device_wrapped_udk": sse_udk.wrap_for_seed(&sse_user_id, "phone", &sse_dev_seed).unwrap(),
            "device_sig": hex::encode(d_sig),
            "recovery_key_id": "paper",
            "recovery_pubkey": sse_rec_pub,
            "recovery_label": "Paper",
            "recovery_wrapped_udk": sse_udk.wrap_for_seed(&sse_user_id, "paper", &sse_rec_seed).unwrap(),
            "recovery_sig": hex::encode(rc_sig),
            "scope_grants": {
                "kyc_admin": {
                    "key_epoch": 1,
                    "wrapped_scope_key": sse_udk.seal_scope_grant_for_role(&sse_user_id, "kyc_admin", 1, &kyc_role_pub).unwrap()
                }
            },
            "nonce": r_nonce,
            "timestamp_ms": r_ts,
            "principal_fields": {
                "email": "sse@wildcard.heartwood.io",
                "display_name": "SSE Watcher",
                "tax_id": sse_udk.encrypt_scoped_column_str("kyc_admin", 1, &sse_user_id, "account", "tax_id", "SG-02").unwrap(),
                "private_vault_note": sse_udk.encrypt_column_str(&sse_user_id, "account", "private_vault_note", "note").unwrap()
            }
        })),
        &[],
    )
    .await;
    assert_eq!(st_r2, reqwest::StatusCode::OK);

    // Open persistent encrypted SSE stream on Node 2 BEFORE elastic scale-up and BEFORE cert renewal!
    let sse_ts = current_ms();
    let sse_nonce = format!("sse-{}", Uuid::now_v7());
    let sse_dig = canonical_request_digest_with_pfs(
        Some(&pfs_n2.session_id),
        "GET /realtime/v1/my_wallets",
        &sse_user_id,
        "phone",
        &sse_nonce,
        sse_ts,
        b"",
    );
    let (_, sse_sig) = sign_digest_with_seed(&sse_dev_seed, &sse_dig);
    let sse_resp = browser_http
        .get(format!("{}/realtime/v1/my_wallets", https_urls[1]))
        .header(HDR_ENVELOPE_TICKET, &pfs_n2.session_ticket_hex)
        .header(HDR_ENVELOPE_SSE, "v1")
        .header(HDR_PFS_SESSION_BIND, &pfs_n2.session_id)
        .header("x-hw-principal-id", &sse_user_id)
        .header("x-hw-key-id", "phone")
        .header("x-hw-nonce", sse_nonce)
        .header("x-hw-timestamp-ms", sse_ts.to_string())
        .header("x-hw-signature", hex::encode(sse_sig))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let mut sse_stream = sse_resp.bytes_stream();
    let first_sse = tokio::time::timeout(Duration::from_secs(3), sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first_sse).contains("ready"));

    // =========================================================================
    // Spike load on Core Validators (`88%`) -> Elastic Replica `101` wakes up with
    // `0 ms` WebPKI Wildcard HTTPS readiness (`0` new ACME orders!) & Client SDK
    // auto-discovers Replica `101` via `x-hw-topology-epoch` + steers reads via P2C!
    // =========================================================================
    for h in &handles {
        h.set_synthetic_load_override(Some(88));
    }

    let wake_start = Instant::now();
    loop {
        if agent_101.status().active {
            let latest = handles[0].bft.db().list_latest_node_telemetry();
            if latest.iter().any(|s| s.node_id == 101 && s.load_pct <= 10) {
                break;
            }
        }
        assert!(
            wake_start.elapsed() < Duration::from_secs(15),
            "Timed out waiting for Elastic Replica 101 to wake and report 5% load telemetry"
        );
        tokio::time::sleep(Duration::from_millis(90)).await;
    }

    // `0` new ACME orders were placed, yet Replica `101` immediately serves the `AcmePublicWebPkiRootCA` wildcard cert!
    assert_eq!(
        mock_acme.issued_count(),
        1,
        "Awakened Elastic Replica 101 MUST serve the BFT-replicated wildcard cert with 0 extra ACME orders!"
    );
    let rep_hz: serde_json::Value = browser_http
        .get(format!("{rep101_https_url}/healthz"))
        .send()
        .await
        .expect("Browser trusting ONLY AcmePublicWebPkiRootCA must connect to awakened Elastic Replica 101 immediately!")
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rep_hz["node_id"], 101);

    // Fire 16 normal signed `GET /api/v1/wallets` calls through `HeartwoodClientCore` WITHOUT ever
    // calling `"refresh_cluster_endpoints"`!
    // - Call 1 sees the new `x-hw-topology-epoch` header on a Core Validator response.
    // - Calls 2..16 automatically sync `/auth/v1/cluster/endpoints` (verifying `4-of-5` signatures!)
    //   and Power-of-Two-Choices (`load_pct = 5%` on Replica 101 vs `88%` on Core Validators) steers
    //   reads onto Elastic Replica `101`!
    let mut served_by_101 = 0usize;
    for _ in 0..16 {
        let res = client_core
            .invoke_json(serde_json::json!({
                "action": "list_wallets",
                "session_handle": sh,
            }))
            .await;
        assert_eq!(res["ok"], true, "Signed GET failed: {res}");
        if res["data"]["_served_by_endpoint"].as_str() == Some(rep101_https_url.as_str()) {
            served_by_101 += 1;
        }
    }

    let lb_stats = client_core
        .invoke_json(serde_json::json!({
            "action": "cluster_lb_stats",
            "cluster_handle": ch,
        }))
        .await;
    assert_eq!(lb_stats["ok"], true);
    assert_eq!(
        lb_stats["data"]["elastic_endpoint_count"], 1,
        "Client SDK MUST auto-discover Elastic Replica 101 via piggybacked x-hw-topology-epoch with ZERO manual refresh calls!"
    );
    assert!(
        served_by_101 >= 5,
        "Power-of-Two-Choices LB MUST steer disproportionate read traffic to 5%-load Replica 101 over 88%-load Core Validators (got {served_by_101}/16, expected >= 5 vs 2.6 random uniform)!"
    );

    // =========================================================================
    // Live Zero-Downtime Certificate Renewal (`POST /admin/v1/tls/renew` -> `bundle_epoch = 2`)
    // Across All 6 Nodes (`Nodes 1..=5` + Elastic Replica `101`) While SSE Stays Connected!
    // =========================================================================
    let renew_ts = current_ms();
    let renew_nonce = format!("tls-renew-{}", Uuid::now_v7());
    let renew_dig = canonical_admin_request_digest_with_pfs(
        Some(&pfs_n1.session_id),
        "POST /admin/v1/tls/renew",
        &ops_id,
        &renew_nonce,
        renew_ts,
        b"{}",
    );
    let renew_hdrs = vec![
        (HDR_PFS_SESSION_BIND, pfs_n1.session_id.clone()),
        ("x-hw-admin-id", ops_id.clone()),
        ("x-hw-nonce", renew_nonce),
        ("x-hw-timestamp-ms", renew_ts.to_string()),
        ("x-hw-signature", hex::encode(ops_gov.sign_bytes(&renew_dig))),
    ];
    // Trigger renewal on Node 3 (`prefer_proposer_node_id = 3`)
    let pfs_n3 =
        handshake_with_node(&browser_http, &https_urls[2], &peers[2].ed25519_pubkey, false).await;
    let r3_ts = current_ms();
    let r3_nonce = format!("tls-renew3-{}", Uuid::now_v7());
    let r3_dig = canonical_admin_request_digest_with_pfs(
        Some(&pfs_n3.session_id),
        "POST /admin/v1/tls/renew",
        &ops_id,
        &r3_nonce,
        r3_ts,
        b"{}",
    );
    let r3_hdrs = vec![
        (HDR_PFS_SESSION_BIND, pfs_n3.session_id.clone()),
        ("x-hw-admin-id", ops_id.clone()),
        ("x-hw-nonce", r3_nonce),
        ("x-hw-timestamp-ms", r3_ts.to_string()),
        ("x-hw-signature", hex::encode(ops_gov.sign_bytes(&r3_dig))),
    ];
    let _ = renew_hdrs;
    let (st_ren, _) = pfs_send_bytes(
        &browser_http,
        &pfs_n3,
        reqwest::Method::POST,
        &https_urls[2],
        "/admin/v1/tls/renew",
        b"{}",
        &r3_hdrs,
    )
    .await;
    assert_eq!(st_ren, reqwest::StatusCode::OK);

    // Wait for `bundle_epoch == 2` to hot-swap across all 5 Core Validators AND Elastic Replica `101`!
    let renew_wait = Instant::now();
    loop {
        let cores_ep2 = handles
            .iter()
            .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 2);
        if cores_ep2 {
            // Check Elastic Replica 101's `/admin/v1/tls/status`!
            let pfs_rep_adm =
                handshake_with_node(&browser_http, &rep101_https_url, &rep101_pubkey, true).await;
            let st_ts = current_ms();
            let st_n = format!("tls-st-{}", Uuid::now_v7());
            let st_dig = canonical_admin_request_digest_with_pfs(
                Some(&pfs_rep_adm.session_id),
                "GET /admin/v1/tls/status",
                &ops_id,
                &st_n,
                st_ts,
                b"",
            );
            let st_hdrs = vec![
                (HDR_PFS_SESSION_BIND, pfs_rep_adm.session_id.clone()),
                ("x-hw-admin-id", ops_id.clone()),
                ("x-hw-nonce", st_n),
                ("x-hw-timestamp-ms", st_ts.to_string()),
                ("x-hw-signature", hex::encode(ops_gov.sign_bytes(&st_dig))),
            ];
            let (code, rep_tls_json) = pfs_send_json(
                &browser_http,
                &pfs_rep_adm,
                reqwest::Method::GET,
                &rep101_https_url,
                "/admin/v1/tls/status",
                None,
                &st_hdrs,
            )
            .await;
            if code == reqwest::StatusCode::OK && rep_tls_json["live_bundle_epoch"] == 2 {
                break;
            }
        }
        assert!(
            renew_wait.elapsed() < Duration::from_secs(12),
            "Timed out waiting for live zero-downtime TLS bundle_epoch=2 hot-swap across all 6 nodes"
        );
        tokio::time::sleep(Duration::from_millis(90)).await;
    }

    let epoch2_x509_hash = handles[0].tls_resolver().unwrap().active_x509_blake3_hex();
    assert_ne!(
        epoch1_x509_hash, epoch2_x509_hash,
        "Renewed X.509 certificate chain MUST have a new BLAKE3 digest in RAM"
    );

    // Mutate `sse_user_id`'s wallet AFTER the TLS certificate hot-swap and prove the pre-existing
    // open SSE stream on Node 2 receives the live encrypted event with ZERO connection drop!
    let wid = Uuid::now_v7();
    let cw_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wid,
        "label": "HotSwap Wallet",
        "memo": sse_udk.encrypt_column_str(&sse_user_id, "wallet", "memo", "post-renew").unwrap(),
        "initial_balance": 777
    }))
    .unwrap();
    let cw_ts = current_ms();
    let cw_n = format!("cw-{}", Uuid::now_v7());
    let cw_dig = canonical_request_digest_with_pfs(
        Some(&pfs_n2.session_id),
        "POST /api/v1/wallets/create",
        &sse_user_id,
        "phone",
        &cw_n,
        cw_ts,
        &cw_body,
    );
    let (_, cw_sig) = sign_digest_with_seed(&sse_dev_seed, &cw_dig);
    let cw_hdrs = vec![
        (HDR_PFS_SESSION_BIND, pfs_n2.session_id.clone()),
        ("x-hw-principal-id", sse_user_id.clone()),
        ("x-hw-key-id", "phone".into()),
        ("x-hw-nonce", cw_n),
        ("x-hw-timestamp-ms", cw_ts.to_string()),
        ("x-hw-signature", hex::encode(cw_sig)),
    ];
    let (st_cw, _) = pfs_send_bytes(
        &browser_http,
        &pfs_n2,
        reqwest::Method::POST,
        &https_urls[1],
        "/api/v1/wallets/create",
        &cw_body,
        &cw_hdrs,
    )
    .await;
    assert_eq!(st_cw, reqwest::StatusCode::OK);

    let mut received_post_renew_sse = false;
    let sse_wait = Instant::now() + Duration::from_secs(4);
    while Instant::now() < sse_wait {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(500), sse_stream.next()).await
        {
            let txt = String::from_utf8_lossy(&chunk);
            for line in txt.lines() {
                if let Some(d_str) = line.strip_prefix("data: ") {
                    if let Ok(dec) = pfs_n2.decrypt_sse_data("/realtime/v1/my_wallets", d_str) {
                        if dec.contains("777") {
                            received_post_renew_sse = true;
                            break;
                        }
                    }
                }
            }
            if received_post_renew_sse {
                break;
            }
        }
    }
    assert!(
        received_post_renew_sse,
        "Pre-existing encrypted SSE stream MUST stay unbroken across live TLS certificate hot-swap!"
    );
    drop(sse_stream);

    agent_101.shutdown().await;
    for mut h in handles {
        let _ = h.graceful_shutdown().await;
    }
    mock_acme.shutdown();
    mock_r53.shutdown();
}

// =============================================================================
// Test 2: Port-`443`-Only RFC 8737 `TLS-ALPN-01` (`acme-tls/1`) Multi-Node
//         ACME Issuance (Port `80` Closed, Zero AWS/DNS Credentials Anywhere!)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_443_tls_alpn_01_multi_node_acme_validation_without_port_80_or_dns_keys_verify() {
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let mesh_ca = Arc::new(generate_demo_ca(ACME_TEST_PLATFORM).unwrap());

    let s1 = [0xD1u8; 32];
    let s2 = [0xD2u8; 32];
    let op1 = GovernanceAuthority::from_seed_bytes(&s1).unwrap();
    let op2 = GovernanceAuthority::from_seed_bytes(&s2).unwrap();
    let policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![op1.public_key_bytes(), op2.public_key_bytes()],
    };

    const PROVIDERS: [&str; 4] = ["aws", "gcp", "azure", "hetzner"];
    let mut peers = Vec::with_capacity(4);
    let mut ports = Vec::with_capacity(4);
    let mut urls = Vec::with_capacity(4);
    let mut meshes = Vec::with_capacity(4);

    for i in 1..=4u64 {
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(
                ACME_TEST_SECRET.as_bytes(),
                i,
            ),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        ports.push(hp);
        urls.push(h_url);
        meshes.push(m_addr);
    }

    // Node 1 proposes the ACME order, while the ACME CA's `TLS-ALPN-01` validator connects to
    // **Node 4's port `443`** (`127.0.0.1:ports[3]`) — proving multi-node DNS round-robin compatibility!
    let node4_tls_addr: SocketAddr = format!("127.0.0.1:{}", ports[3]).parse().unwrap();
    let mut mock_acme = MockAcmeCaHandle::start(None, None, Some(node4_tls_addr)).await;

    let mut handles = Vec::with_capacity(4);
    for idx in 0..4usize {
        let node_id = (idx + 1) as u64;
        let ident = mesh_ca
            .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let dek = blake3::derive_key("HW_ALPN_TEST_DEK", format!("n-{node_id}").as_bytes());
        let acme_opts = AcmeClusterOptions {
            directory_url: mock_acme.directory_url.clone(),
            domains: vec!["localhost".into()], // Non-wildcard -> auto-selects `TLS-ALPN-01` on port 443!
            contact_emails: vec!["tls@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: None, // ZERO DNS/AWS credentials on ANY node!
            check_interval: Duration::from_millis(100),
            cert_validity_hint_ms: 47 * 86_400_000, // 47-day cert ready!
            prefer_proposer_node_id: Some(1),
            proposer_failover_step_ms: 5_000,
        };
        let app = HeartwoodApp::builder(ACME_TEST_PLATFORM)
            .worm_compaction_interval(None)
            .rollback_multisig_policy(policy.clone())
            .all_or_nothing_security()
            .acme_tls(acme_opts);
        let cfg = NodeRuntimeConfig {
            node_id,
            http_listen: format!("127.0.0.1:{}", ports[idx]).parse().unwrap(),
            mesh_listen: meshes[idx].parse().unwrap(),
            advertise_http: urls[idx].clone(),
            advertise_mesh: meshes[idx].clone(),
            data_dir: data_root.join(format!("node-{node_id}")),
            bootstrap_members: peers.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: ACME_TEST_SECRET.into(),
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

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if handles
            .iter()
            .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 1)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for multi-node port-443 TLS-ALPN-01 ACME issuance"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let webpki_root = reqwest::Certificate::from_pem(mock_acme.ca_pem.as_bytes()).unwrap();
    let browser_http = reqwest::Client::builder()
        .add_root_certificate(webpki_root)
        .build()
        .unwrap();
    for url in &urls {
        let hz: serde_json::Value = browser_http
            .get(format!("{url}/healthz"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hz["ok"], true);
    }

    for mut h in handles {
        let _ = h.graceful_shutdown().await;
    }
    mock_acme.shutdown();
}
