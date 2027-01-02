//! Live 5-to-6-Node `AllOrNothing` Side-App `/sideapp/v1` Lockdown, Dedicated `.hws`
//! `service_role` + `ServicePrincipal` (`query_only` | `mutate_only` | `query_and_mutate`),
//! & Pure-Rust `HeartwoodServiceClient` SDK Verification Suite (`f = 1` Host-Compromise Safe).
//!
//! Empirically proves across 5 Core Validators (`aws`, `gcp`, `azure`, `hetzner`, `oci`) +
//! dynamically awakened zero-secret Elastic Edge-Replica `101` (`scaleway`) + two isolated
//! virtual-hosted `.hws` apps (`fintech_pay` on `pay.apps.localhost` & `med_clinic` on `clinic.custom.test`):
//!
//! 1. **Total Lockdown of Legacy Symmetric-`HMAC` `/sideapp/v1` & `/blobs` Bearer Tokens (`f = 1`):**
//!    Even if Validator Node 5 is root-compromised and an attacker extracts `platform_secret` from RAM
//!    to forge a `CapabilityTokenAuthority` `HMAC` token with `scopes: ["*"]`, ALL `/sideapp/v1/*`
//!    routes (`sql/mutate`, `sql/query`, `changes/sse`, `nosql`) AND `/blobs` `Authorization: Bearer`
//!    uploads fail closed with `403 Forbidden` inside a valid PFS session!
//! 2. **Dedicated Machine Identity (`service_role` + `ServicePrincipal`) & 3 Structural Access Modes:**
//!    - **`bi-reader` (`mode: query_only`)**: Can execute `POST /service/v1/sql/query` (`SELECT`) and
//!      stream/checkpoint `/service/v1/changes/*`, while consensus hard-blocks (`403`) `.hws` mutations,
//!      `/blobs` uploads, and `@e2ee` decryption grants (`max_decrypt_grants_per_min == 0` default!).
//!    - **`stripe-webhook` (`mode: mutate_only`)**: Can invoke `POST /service/v1/webhooks/deposit` to
//!      credit wallets, while hard-blocked (`403`) from `POST /service/v1/sql/query`, changefeeds,
//!      and `@e2ee` decryption so a compromised DMZ webhook listener can NEVER dump tables!
//!    - **`settlement-svc` (`mode: query_and_mutate`)**: Can execute allowlisted `query_tables`,
//!      `stream_tables`, `settlement:credit` `.hws` mutations, `/blobs` uploads, and circuit-breaker-
//!      audited `@e2ee` decryption (`POST /service/v1/e2ee/decrypt-grant`), while hard-blocked (`403`)
//!      from human `/admin/v1/*` and `/cluster/status` routes AND isolated (`401`) from sibling apps!
//! 3. **Recursive `SELECT` AST Firewall + `@redacted` Scrubbing:**
//!    Rejects (`403 Forbidden`) ALL 8 adversarial SQL query attacks: raw `UPDATE`, raw `DELETE`,
//!    `DROP TABLE`, `INSERT`, multi-statement `;` batch, unauthorized table `secret_risk_note`,
//!    nested `Expr::ScalarSubquery` (`WHERE (SELECT COUNT(*) FROM secret_risk_note) >= 0`), and
//!    internal system table `_schema_migrations`, while scrubbing `@redacted` columns to `"[REDACTED]"`.
//! 4. **Elastic Replica (`5 -> 6`) Auto-Discovery (`x-hw-topology-epoch`) & P2C Query Steering:**
//!    Wakes dormant Elastic Replica `101` and proves `HeartwoodServiceClient` auto-discovers
//!    `https://pay.apps.localhost:<rep101_port>` (verifying `4-of-5` Core Validator `AutoscaleLeaseCert`
//!    signatures offline!) and steers `POST /service/v1/sql/query` reads onto 5%-load Replica `101`!
//! 5. **PFS-Encrypted `_stream_acks`-Durable `SSE` Changefeeds + Emergency Freeze Kill-Switch:**
//!    Streams encrypted wallet events over `/service/v1/changes/sse`, commits `ack_changes` to
//!    `_stream_acks`, reconnects with `since_lsn = None` (`RPO = 0` auto-resume!), and proves
//!    `1`-of-Superadmin `AccountFreezeCert` (and `2-of-3` `RevokeServiceAccountCert`) immediately
//!    blocks queries, mutations, AND terminates open `/service/v1/changes/sse` streams!

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, post, put};
use futures_util::StreamExt;
use heartwood::acme::{
    AcmeClusterOptions, Route53CredentialsMode, Route53Dns01Config, base64url_decode,
    base64url_encode,
};
use heartwood::autoscale::{
    AutoscaleClusterOptions, ReplicaLauncherFn, StandbyAgentConfig, spawn_standby_host_agent,
};
use heartwood::envelope::{
    ClientPfsSession, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_TICKET, HandshakeResponse,
};
use heartwood::{
    AccountFreezeCert, CertifiedSuperadminSpec, ClusterPeer, DeployHostedAppCert,
    GovernanceAuthority, HeartwoodApp, NodeRole, NodeRuntimeConfig, NodeSigningIdentity,
    RevokeServiceAccountCert, RollbackMultisigPolicy, RunningNodeHandle, ServiceAccessMode,
    UpsertServiceAccountCert, UpsertServiceRoleCert, canonical_account_freeze_bytes,
    canonical_app_superadmin_pop_bytes, canonical_deploy_hosted_app_bytes,
    canonical_revoke_service_account_bytes, canonical_upsert_service_account_bytes,
    canonical_upsert_service_role_bytes, generate_demo_ca,
};
use heartwood_gateway::{CapabilityClaims, CapabilityTokenAuthority};
use heartwood_schema::{
    HDR_PFS_SESSION_BIND, UserDataKey, canonical_dual_key_proof_bytes, canonical_request_digest,
    canonical_request_digest_with_pfs, generate_x25519_keypair, parse_hws, pubkey_hex_from_seed,
    seal_role_secret_for_admin, sign_digest_with_seed,
};
use heartwood_sdk::{HeartwoodServiceClient, ServiceClientConfig, ServiceIdentity, SideAppSdkError};
use heartwood_storage::{AutoscalePolicyConfig, StandbyHostSpec};
use parking_lot::Mutex;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair};
use reqwest::{Method, StatusCode, header};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use uuid::Uuid;

const SVC_TEST_PLATFORM: &str = "heartwood-service-sdk-cluster";
const SVC_TEST_SECRET: &str = "svc-sdk-compromised-node5-extracted-secret-2027";

const FINTECH_SERVICE_HWS: &str = r#"
    schema fintech_pay v1;

    role human_secops {
        permissions: [
            "rbac:read",
            "security:read"
        ]
    }

    service_role bi_analytics {
        mode: query_only
        query_tables: [Wallet, SettlementLedger]
        stream_tables: [Wallet]
    }

    service_role webhook_ingestor {
        mode: mutate_only
        permissions: ["webhook:deposit"]
    }

    service_role settlement_worker {
        mode: query_and_mutate
        query_tables: [Wallet, Account, SettlementLedger]
        stream_tables: [Wallet]
        permissions: [
            "settlement:credit",
            "blobs:write",
            "settlement_worker:decrypt"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        bank_iban: TEXT @e2ee(decrypt_by: [settlement_worker])
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        internal_memo: TEXT @redacted,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    entity SettlementLedger {
        id: UUID @pk @default(uuid_v7),
        wallet_id: UUID @index,
        amount: BIGINT,
        receipt_blob: BLOB
    } with history;

    entity SecretRiskNote {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @index,
        note: TEXT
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
            internal_memo: TEXT @validate(len: 1..=64),
            initial_balance: BIGINT @validate(range: 0..=10_000_000)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO Wallet (id, account_id, label, internal_memo, balance)
                VALUES (@req.wallet_id, @principal.id, @req.label, @req.internal_memo, @req.initial_balance);
        }
    }

    endpoint POST "/api/v1/risk-notes/seed" {
        auth: principal
        request {
            note_id: UUID,
            note: TEXT @validate(len: 1..=64)
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            INSERT INTO SecretRiskNote (id, account_id, note)
                VALUES (@req.note_id, @principal.id, @req.note);
        }
    }

    endpoint POST "/service/v1/webhooks/deposit" {
        auth: service(permission: "webhook:deposit")
        request {
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=1_000_000)
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id)
                else 404 "Target wallet does not exist";
            UPDATE Wallet
                SET balance = CREDIT(balance, @req.amount)
                WHERE id == @req.wallet_id
                RETURNING balance AS new_balance;
        }
    }

    endpoint POST "/service/v1/settlements/credit" {
        auth: service(role: settlement_worker, permission: "settlement:credit")
        request {
            settlement_id: UUID,
            wallet_id: UUID,
            amount: BIGINT @validate(range: 1..=5_000_000),
            receipt_blob: BLOB
        }
        response {
            commit_lsn: BIGINT,
            new_balance: LEDGER
        }
        atomic {
            assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id)
                else 404 "Target wallet does not exist";
            INSERT INTO SettlementLedger (id, wallet_id, amount, receipt_blob)
                VALUES (@req.settlement_id, @req.wallet_id, @req.amount, @req.receipt_blob);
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

const SIBLING_CLINIC_HWS: &str = r#"
    schema med_clinic v1;

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sign_multisig(ops: &[&GovernanceAuthority], msg: &[u8]) -> Vec<([u8; 32], Vec<u8>)> {
    ops.iter()
        .map(|op| (op.public_key_bytes(), op.sign_bytes(msg)))
        .collect()
}

fn make_app_sa_spec(
    platform: &str,
    app_id: &str,
    label: &str,
    op: &GovernanceAuthority,
) -> CertifiedSuperadminSpec {
    let pk_hex = hex::encode(op.public_key_bytes());
    let pop = op.sign_bytes(&canonical_app_superadmin_pop_bytes(
        platform, app_id, label, &pk_hex,
    ));
    CertifiedSuperadminSpec {
        label: label.to_string(),
        pubkey_hex: pk_hex,
        pop_sig_hex: hex::encode(pop),
    }
}

// =============================================================================
// Minimal In-Process Mock Route 53 + ACME v2 WebPKI CA (`DNS-01` + `TLS-ALPN-01`)
// =============================================================================

#[derive(Default)]
struct MockR53Inner {
    txts: std::collections::HashMap<String, Vec<String>>,
}

struct MockR53 {
    base_url: String,
    state: Arc<Mutex<MockR53Inner>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockR53 {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockR53Inner::default()));
        let st = Arc::clone(&state);
        let router = Router::new()
            .route(
                "/latest/api/token",
                put(|| async { (StatusCode::OK, "imds-tok") }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/",
                get(|| async { (StatusCode::OK, "hw-acme-role") }),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/hw-acme-role",
                get(|| async {
                    Json(serde_json::json!({
                        "AccessKeyId": "ASIAHEARTWOODTEST01",
                        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                        "Token": "FwoGZXIvYXdzEDMaDHTestToken"
                    }))
                }),
            )
            .route(
                "/2013-04-01/hostedzone/{zone}/rrset",
                post(move |body: Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let xml = String::from_utf8_lossy(&body);
                        let action = xml
                            .split("<Action>")
                            .nth(1)
                            .and_then(|s| s.split("</Action>").next())
                            .unwrap_or("");
                        let name = xml
                            .split("<Name>")
                            .nth(1)
                            .and_then(|s| s.split("</Name>").next())
                            .unwrap_or("")
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        let mut vals = Vec::new();
                        let mut rem = xml.as_ref();
                        while let Some(s) = rem.find("<Value>") {
                            let after = &rem[s + 7..];
                            let Some(e) = after.find("</Value>") else { break };
                            vals.push(after[..e].trim().trim_matches('"').to_string());
                            rem = &after[e + 8..];
                        }
                        if action == "DELETE" {
                            st.lock().txts.remove(&name);
                        } else {
                            st.lock().txts.insert(name, vals);
                        }
                        (
                            StatusCode::OK,
                            "<?xml version=\"1.0\"?><ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>INSYNC</Status></ChangeInfo></ChangeResourceRecordSetsResponse>",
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

#[derive(Clone)]
struct AcmeAcct {
    pk: [u8; 65],
    thumb: String,
}

#[derive(Clone)]
struct AcmeAuthz {
    domain: String,
    wildcard: bool,
    status: String,
    dns_tok: String,
    alpn_tok: String,
}

#[derive(Clone)]
struct AcmeOrd {
    domains: Vec<String>,
    status: String,
    cert_pem: Option<String>,
}

struct MockAcmeState {
    base_url: String,
    ca_key: KeyPair,
    ca_cert: Certificate,
    ca_pem: String,
    r53: Arc<Mutex<MockR53Inner>>,
    cname_fqdn: String,
    alpn_target: SocketAddr,
    nonces: Mutex<Vec<String>>,
    accts: Mutex<std::collections::HashMap<String, AcmeAcct>>,
    authzs: Mutex<std::collections::HashMap<String, AcmeAuthz>>,
    orders: Mutex<std::collections::HashMap<String, AcmeOrd>>,
}

struct MockAcme {
    directory_url: String,
    ca_pem: String,
    stop_tx: Option<oneshot::Sender<()>>,
}

fn with_acme_nonce(st: &MockAcmeState, code: StatusCode, mut resp: Response) -> Response {
    *resp.status_mut() = code;
    let n = format!("n-{}", Uuid::now_v7().simple());
    st.nonces.lock().push(n.clone());
    resp.headers_mut().insert("replay-nonce", n.parse().unwrap());
    resp
}

fn verify_acme_jws(
    st: &MockAcmeState,
    raw: &[u8],
    expect_jwk: bool,
) -> Result<(AcmeAcct, Vec<u8>), Response> {
    let env: serde_json::Value = serde_json::from_slice(raw).unwrap();
    let prot_b64 = env["protected"].as_str().unwrap();
    let pay_b64 = env["payload"].as_str().unwrap();
    let sig_b64 = env["signature"].as_str().unwrap();
    let prot: serde_json::Value =
        serde_json::from_slice(&base64url_decode(prot_b64).unwrap()).unwrap();
    let nonce = prot["nonce"].as_str().unwrap_or("");
    {
        let mut ns = st.nonces.lock();
        if let Some(p) = ns.iter().position(|x| x == nonce) {
            ns.remove(p);
        } else {
            return Err(with_acme_nonce(
                st,
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"type":"urn:ietf:params:acme:error:badNonce"}))
                    .into_response(),
            ));
        }
    }
    let acct = if expect_jwk {
        let jwk = &prot["jwk"];
        let x = base64url_decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = base64url_decode(jwk["y"].as_str().unwrap()).unwrap();
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        pk[1..33].copy_from_slice(&x);
        pk[33..65].copy_from_slice(&y);
        let can = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap()
        );
        let mut sha = Sha256::new();
        sha.update(can.as_bytes());
        AcmeAcct {
            pk,
            thumb: base64url_encode(&sha.finalize()),
        }
    } else {
        st.accts
            .lock()
            .get(prot["kid"].as_str().unwrap())
            .cloned()
            .unwrap()
    };
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &acct.pk)
        .verify(
            format!("{prot_b64}.{pay_b64}").as_bytes(),
            &base64url_decode(sig_b64).unwrap(),
        )
        .unwrap();
    let pay = if pay_b64.is_empty() {
        Vec::new()
    } else {
        base64url_decode(pay_b64).unwrap()
    };
    Ok((acct, pay))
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

fn parse_csr_pubkey(csr_der: &[u8]) -> CsrP256PublicKey {
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let pos = csr_der
        .windows(P256_SPKI_PREFIX.len())
        .position(|w| w == P256_SPKI_PREFIX)
        .unwrap();
    let start = pos + P256_SPKI_PREFIX.len();
    let mut key = [0u8; 65];
    key.copy_from_slice(&csr_der[start..start + 65]);
    CsrP256PublicKey(key)
}

#[derive(Debug)]
struct NoVerifyAlpn;
#[allow(deprecated)]
impl rustls::client::danger::ServerCertVerifier for NoVerifyAlpn {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
async fn verify_alpn_probe(target: SocketAddr, domain: &str, expected: &[u8; 32]) -> bool {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifyAlpn))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let Ok(tcp) = tokio::net::TcpStream::connect(target).await else {
        return false;
    };
    let sni = rustls::pki_types::ServerName::try_from(domain.to_string()).unwrap();
    let Ok(tls) = connector.connect(sni, tcp).await else {
        return false;
    };
    let (_, conn) = tls.get_ref();
    if conn.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return false;
    }
    let Some(certs) = conn.peer_certificates() else {
        return false;
    };
    let mut pat = vec![
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F, 0x01, 0x01, 0xFF, 0x04, 0x22,
        0x04, 0x20,
    ];
    pat.extend_from_slice(expected);
    certs[0].as_ref().windows(pat.len()).any(|w| w == pat.as_slice())
}

impl MockAcme {
    async fn start(
        r53: Arc<Mutex<MockR53Inner>>,
        cname_fqdn: String,
        alpn_target: SocketAddr,
    ) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "ServiceSdkWebPkiRootCA-2027");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(MockAcmeState {
            base_url: base_url.clone(),
            ca_key,
            ca_cert,
            ca_pem: ca_pem.clone(),
            r53,
            cname_fqdn,
            alpn_target,
            nonces: Mutex::new(Vec::new()),
            accts: Mutex::new(std::collections::HashMap::new()),
            authzs: Mutex::new(std::collections::HashMap::new()),
            orders: Mutex::new(std::collections::HashMap::new()),
        });

        let router = Router::new()
            .route(
                "/directory",
                get(|State(st): State<Arc<MockAcmeState>>| async move {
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
                head(|State(st): State<Arc<MockAcmeState>>| async move {
                    with_acme_nonce(&st, StatusCode::NO_CONTENT, ().into_response())
                })
                .get(|State(st): State<Arc<MockAcmeState>>| async move {
                    with_acme_nonce(&st, StatusCode::NO_CONTENT, ().into_response())
                }),
            )
            .route(
                "/new-account",
                post(|State(st): State<Arc<MockAcmeState>>, body: Bytes| async move {
                    let (acct, _) = match verify_acme_jws(&st, &body, true) {
                        Ok(v) => v,
                        Err(r) => return r,
                    };
                    let kid = format!("{}/acct/{}", st.base_url, Uuid::now_v7().simple());
                    st.accts.lock().insert(kid.clone(), acct);
                    let mut resp = with_acme_nonce(
                        &st,
                        StatusCode::CREATED,
                        Json(serde_json::json!({"status":"valid"})).into_response(),
                    );
                    resp.headers_mut()
                        .insert(header::LOCATION, kid.parse().unwrap());
                    resp
                }),
            )
            .route(
                "/new-order",
                post(|State(st): State<Arc<MockAcmeState>>, body: Bytes| async move {
                    let (_, pay) = match verify_acme_jws(&st, &body, false) {
                        Ok(v) => v,
                        Err(r) => return r,
                    };
                    let req: serde_json::Value = serde_json::from_slice(&pay).unwrap();
                    let mut domains = Vec::new();
                    let mut authz_urls = Vec::new();
                    for ident in req["identifiers"].as_array().unwrap() {
                        let d = ident["value"].as_str().unwrap().to_string();
                        let wc = d.starts_with("*.");
                        let base = d.trim_start_matches("*.").to_string();
                        let aid = Uuid::now_v7().simple().to_string();
                        st.authzs.lock().insert(
                            aid.clone(),
                            AcmeAuthz {
                                domain: base,
                                wildcard: wc,
                                status: "pending".into(),
                                dns_tok: format!("dt{}", Uuid::now_v7().simple()),
                                alpn_tok: format!("at{}", Uuid::now_v7().simple()),
                            },
                        );
                        domains.push(d);
                        authz_urls.push(format!("{}/authz/{aid}", st.base_url));
                    }
                    let oid = Uuid::now_v7().simple().to_string();
                    st.orders.lock().insert(
                        oid.clone(),
                        AcmeOrd {
                            domains,
                            status: "pending".into(),
                            cert_pem: None,
                        },
                    );
                    let mut resp = with_acme_nonce(
                        &st,
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "status":"pending",
                            "authorizations": authz_urls,
                            "finalize": format!("{}/finalize/{oid}", st.base_url),
                        }))
                        .into_response(),
                    );
                    resp.headers_mut().insert(
                        header::LOCATION,
                        format!("{}/order/{oid}", st.base_url).parse().unwrap(),
                    );
                    resp
                }),
            )
            .route(
                "/order/{oid}",
                post(
                    |State(st): State<Arc<MockAcmeState>>,
                     AxumPath(oid): AxumPath<String>,
                     body: Bytes| async move {
                        if let Err(r) = verify_acme_jws(&st, &body, false) {
                            return r;
                        }
                        let o = st.orders.lock().get(&oid).cloned().unwrap();
                        let cert_url = o
                            .cert_pem
                            .as_ref()
                            .map(|_| format!("{}/cert/{oid}", st.base_url));
                        with_acme_nonce(
                            &st,
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": o.status,
                                "finalize": format!("{}/finalize/{oid}", st.base_url),
                                "certificate": cert_url,
                            }))
                            .into_response(),
                        )
                    },
                ),
            )
            .route(
                "/authz/{aid}",
                post(
                    |State(st): State<Arc<MockAcmeState>>,
                     AxumPath(aid): AxumPath<String>,
                     body: Bytes| async move {
                        if let Err(r) = verify_acme_jws(&st, &body, false) {
                            return r;
                        }
                        let az = st.authzs.lock().get(&aid).cloned().unwrap();
                        let mut chs = vec![serde_json::json!({
                            "type": "dns-01",
                            "url": format!("{}/chall/{aid}/dns-01", st.base_url),
                            "token": az.dns_tok,
                            "status": az.status,
                        })];
                        if !az.wildcard {
                            chs.push(serde_json::json!({
                                "type": "tls-alpn-01",
                                "url": format!("{}/chall/{aid}/tls-alpn-01", st.base_url),
                                "token": az.alpn_tok,
                                "status": az.status,
                            }));
                        }
                        with_acme_nonce(
                            &st,
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status": az.status,
                                "identifier": {"type":"dns","value":az.domain},
                                "wildcard": az.wildcard,
                                "challenges": chs,
                            }))
                            .into_response(),
                        )
                    },
                ),
            )
            .route(
                "/chall/{aid}/{kind}",
                post(
                    |State(st): State<Arc<MockAcmeState>>,
                     AxumPath((aid, kind)): AxumPath<(String, String)>,
                     body: Bytes| async move {
                        let (acct, _) = match verify_acme_jws(&st, &body, false) {
                            Ok(v) => v,
                            Err(r) => return r,
                        };
                        let az = st.authzs.lock().get(&aid).cloned().unwrap();
                        if kind == "dns-01" {
                            let mut sha = Sha256::new();
                            sha.update(format!("{}.{}", az.dns_tok, acct.thumb).as_bytes());
                            let exp_txt = base64url_encode(&sha.finalize());
                            let fqdn = st.cname_fqdn.trim_end_matches('.').to_ascii_lowercase();
                            let ok = st
                                .r53
                                .lock()
                                .txts
                                .get(&fqdn)
                                .is_some_and(|v| v.contains(&exp_txt));
                            if !ok {
                                return with_acme_nonce(
                                    &st,
                                    StatusCode::BAD_REQUEST,
                                    "missing txt".into_response(),
                                );
                            }
                        } else {
                            let mut sha = Sha256::new();
                            sha.update(format!("{}.{}", az.alpn_tok, acct.thumb).as_bytes());
                            let exp: [u8; 32] = sha.finalize().into();
                            if !verify_alpn_probe(st.alpn_target, &az.domain, &exp).await {
                                return with_acme_nonce(
                                    &st,
                                    StatusCode::BAD_REQUEST,
                                    "alpn probe failed".into_response(),
                                );
                            }
                        }
                        st.authzs.lock().get_mut(&aid).unwrap().status = "valid".into();
                        with_acme_nonce(
                            &st,
                            StatusCode::OK,
                            Json(serde_json::json!({"status":"valid"})).into_response(),
                        )
                    },
                ),
            )
            .route(
                "/finalize/{oid}",
                post(
                    |State(st): State<Arc<MockAcmeState>>,
                     AxumPath(oid): AxumPath<String>,
                     body: Bytes| async move {
                        let (_, pay) = match verify_acme_jws(&st, &body, false) {
                            Ok(v) => v,
                            Err(r) => return r,
                        };
                        let req: serde_json::Value = serde_json::from_slice(&pay).unwrap();
                        let csr_der = base64url_decode(req["csr"].as_str().unwrap()).unwrap();
                        let pk = parse_csr_pubkey(&csr_der);
                        let ord = st.orders.lock().get(&oid).cloned().unwrap();
                        let params = CertificateParams::new(ord.domains).unwrap();
                        let leaf = params.signed_by(&pk, &st.ca_cert, &st.ca_key).unwrap();
                        let chain = format!("{}{}", leaf.pem(), st.ca_pem);
                        {
                            let mut os = st.orders.lock();
                            let o = os.get_mut(&oid).unwrap();
                            o.status = "valid".into();
                            o.cert_pem = Some(chain);
                        }
                        with_acme_nonce(
                            &st,
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "status":"valid",
                                "certificate": format!("{}/cert/{oid}", st.base_url),
                            }))
                            .into_response(),
                        )
                    },
                ),
            )
            .route(
                "/cert/{oid}",
                post(
                    |State(st): State<Arc<MockAcmeState>>,
                     AxumPath(oid): AxumPath<String>,
                     body: Bytes| async move {
                        if let Err(r) = verify_acme_jws(&st, &body, false) {
                            return r;
                        }
                        let pem = st.orders.lock().get(&oid).unwrap().cert_pem.clone().unwrap();
                        with_acme_nonce(
                            &st,
                            StatusCode::OK,
                            ([(header::CONTENT_TYPE, "application/pem-certificate-chain")], pem)
                                .into_response(),
                        )
                    },
                ),
            )
            .with_state(state);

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
            stop_tx: Some(stop_tx),
        }
    }

    fn shutdown(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

// =============================================================================
// Direct Raw PFS Helpers for User Onboarding & Adversarial Forged-HMAC Probes
// =============================================================================

fn browser_client_for_acme(acme_ca_pem: &str) -> reqwest::Client {
    let root = reqwest::Certificate::from_pem(acme_ca_pem.as_bytes()).unwrap();
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    reqwest::Client::builder()
        .add_root_certificate(root)
        .resolve("localhost", lo)
        .resolve("pay.apps.localhost", lo)
        .resolve("clinic.custom.test", lo)
        .build()
        .unwrap()
}

async fn pfs_handshake(
    http: &reqwest::Client,
    base_url: &str,
    expected_node_pk: &[u8; 32],
) -> ClientPfsSession {
    let (esk, mut req) = ClientPfsSession::initiate(format!("hs-{}", Uuid::now_v7())).unwrap();
    req.pin_to_responder_node = true;
    let resp: HandshakeResponse = http
        .post(format!("{base_url}/auth/v1/pki/handshake"))
        .json(&req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    ClientPfsSession::complete(SVC_TEST_PLATFORM, esk, &req, &resp, expected_node_pk).unwrap()
}

async fn pfs_raw(
    http: &reqwest::Client,
    pfs: &ClientPfsSession,
    method: Method,
    base_url: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, String)],
) -> (StatusCode, Vec<u8>) {
    let enc = pfs
        .encrypt_request(method.as_str(), path, None, body)
        .unwrap();
    let mut rb = http
        .request(method, format!("{base_url}{path}"))
        .header(HDR_ENVELOPE_TICKET, &enc.ticket_hex);
    if let Some(ref nh) = enc.nonce_hex {
        rb = rb.header(HDR_ENVELOPE_NONCE, nh);
    }
    for (k, v) in extra {
        rb = rb.header(*k, v);
    }
    let resp = rb.body(enc.ciphertext_body).send().await.unwrap();
    let status = resp.status();
    let nh = resp
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let raw = resp.bytes().await.unwrap();
    let dec = match nh {
        Some(n) => pfs
            .decrypt_response(status.as_u16(), &n, &raw)
            .unwrap_or_else(|_| raw.to_vec()),
        None => raw.to_vec(),
    };
    (status, dec)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn five_node_all_or_nothing_sideapp_lockdown_three_service_access_modes_and_service_sdk_verify()
{
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();

    // 0. Compile-time `.hws` validation checks on `service_role` access-mode invariants!
    let bad_q_only = r#"
        schema bad1 v1;
        service_role bad_reader {
            mode: query_only
            permissions: ["blobs:write"]
        }
        principal Account { id: UUID @pk @default(uuid_v7), auth_key: PUBKEY } with history;
    "#;
    assert!(
        heartwood_schema::compile_schema_ast(parse_hws(bad_q_only).unwrap()).is_err(),
        "Compiler MUST reject query_only service_role declaring mutation/blob permissions!"
    );

    let bad_m_only = r#"
        schema bad2 v1;
        service_role bad_writer {
            mode: mutate_only
            query_tables: [Account]
            permissions: ["w:run"]
        }
        principal Account { id: UUID @pk @default(uuid_v7), auth_key: PUBKEY } with history;
    "#;
    assert!(
        heartwood_schema::compile_schema_ast(parse_hws(bad_m_only).unwrap()).is_err(),
        "Compiler MUST reject mutate_only service_role declaring query_tables!"
    );

    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let mesh_ca = Arc::new(generate_demo_ca(SVC_TEST_PLATFORM).unwrap());

    // Tier-1 Platform Superadmins (`2-of-3`)
    let plat_op1 = GovernanceAuthority::from_seed_bytes(&[0x41u8; 32]).unwrap();
    let plat_op2 = GovernanceAuthority::from_seed_bytes(&[0x42u8; 32]).unwrap();
    let plat_op3 = GovernanceAuthority::from_seed_bytes(&[0x43u8; 32]).unwrap();
    let plat_policy = RollbackMultisigPolicy {
        threshold: 2,
        operator_pubkeys: vec![
            plat_op1.public_key_bytes(),
            plat_op2.public_key_bytes(),
            plat_op3.public_key_bytes(),
        ],
    };

    // Tier-2 `fintech_pay` App Superadmins (`2-of-3`, sovereign)
    let pay_op1 = GovernanceAuthority::from_seed_bytes(&[0x51u8; 32]).unwrap();
    let pay_op2 = GovernanceAuthority::from_seed_bytes(&[0x52u8; 32]).unwrap();
    let pay_op3 = GovernanceAuthority::from_seed_bytes(&[0x53u8; 32]).unwrap();

    // Tier-2 `med_clinic` App Superadmins (`2-of-3`, sovereign)
    let clinic_op1 = GovernanceAuthority::from_seed_bytes(&[0x61u8; 32]).unwrap();
    let clinic_op2 = GovernanceAuthority::from_seed_bytes(&[0x62u8; 32]).unwrap();

    const PROVIDERS: [&str; 5] = ["aws", "gcp", "azure", "hetzner", "oci"];
    let mut peers = Vec::with_capacity(5);
    let mut https_ports = Vec::with_capacity(5);
    let mut https_urls = Vec::with_capacity(5);
    let mut mesh_addrs = Vec::with_capacity(5);
    let mut roster_hex = BTreeMap::new();
    let node_deks: [[u8; 32]; 5] = [
        [0x91u8; 32],
        [0x92u8; 32],
        [0x93u8; 32],
        [0x94u8; 32],
        [0x95u8; 32],
    ];
    for i in 0..5usize {
        let nid = (i + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        let h_url = format!("https://localhost:{hp}");
        let m_addr = format!("127.0.0.1:{mp}");
        let pk = NodeSigningIdentity::derive_peer_pubkey(SVC_TEST_SECRET.as_bytes(), nid);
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

    let mut mock_r53 = MockR53::start().await;
    let cname_fqdn = "_acme-challenge.acme-zone.localhost".to_string();
    let mut mock_acme = MockAcme::start(
        Arc::clone(&mock_r53.state),
        cname_fqdn.clone(),
        SocketAddr::from(([127, 0, 0, 1], https_ports[1])),
    )
    .await;

    // Dormant Elastic Replica `101` (`scaleway`)
    let rep101_https_port = free_port();
    let rep101_mesh_port = free_port();
    let rep101_https_url = format!("https://localhost:{rep101_https_port}");
    let rep101_mesh_addr = format!("127.0.0.1:{rep101_mesh_port}");
    let rep101_key_path = data_root.join("standby_101.ed25519");
    let rep101_sign =
        NodeSigningIdentity::load_or_generate_keyfile(101, &rep101_key_path).unwrap();
    let rep101_pubkey = rep101_sign.public_key_bytes();

    let launcher_ca = Arc::clone(&mesh_ca);
    let launcher_pol = plat_policy.clone();
    let launcher_peers = peers.clone();
    let launcher_kp = rep101_key_path.clone();
    let launcher: ReplicaLauncherFn = Arc::new(move |params| {
        let ca_i = Arc::clone(&launcher_ca);
        let pol_i = launcher_pol.clone();
        let peers_i = launcher_peers.clone();
        let kp_i = launcher_kp.clone();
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
            let app = HeartwoodApp::builder(SVC_TEST_PLATFORM)
                .node_role(NodeRole::ElasticReplica)
                .worm_compaction_interval(None)
                .rollback_multisig_policy(pol_i)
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
                platform_secret: SVC_TEST_SECRET.into(),
                require_signed_blob_urls: true,
                ed25519_key_file: Some(kp_i),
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
            platform_name: SVC_TEST_PLATFORM.into(),
            core_validators: peers.clone(),
            quorum_size: 4,
            work_dir: data_root.join("standby-101"),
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
            scale_up_sustain_ms: 200,
            scale_down_cooldown_ms: 400,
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
        telemetry_interval: Duration::from_millis(110),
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
            contact_emails: vec!["secops@heartwood.io".into()],
            acme_ca_root_pem: None,
            route53_dns01: r53_opt,
            check_interval: Duration::from_millis(100),
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: Some(3),
            proposer_failover_step_ms: 15_000,
        };
        let app = HeartwoodApp::builder(SVC_TEST_PLATFORM)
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
            platform_secret: SVC_TEST_SECRET.into(),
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

    let wait_ssl = Instant::now();
    while !handles
        .iter()
        .all(|h| h.tls_resolver().unwrap().active_bundle_epoch() == 1)
    {
        assert!(wait_ssl.elapsed() < Duration::from_secs(12));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let raw_http = browser_client_for_acme(&mock_acme.ca_pem);
    let pfs_plat_n1 = pfs_handshake(&raw_http, &https_urls[0], &peers[0].ed25519_pubkey).await;
    let exp = current_ms() + 180_000;

    // Deploy `fintech_pay` (`pay.apps.localhost`) + `med_clinic` (`clinic.custom.test`)
    let mut deploy_pay = DeployHostedAppCert {
        platform: SVC_TEST_PLATFORM.into(),
        app_id: "fintech_pay".into(),
        shared_vault_id: None,
        display_name: "FinTech Pay".into(),
        domains: vec!["pay.apps.localhost".into()],
        hws_source: FINTECH_SERVICE_HWS.into(),
        sovereign_governance: true,
        max_rps_quota: Some(1_000),
        allowed_cors_origins: Vec::new(),
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(SVC_TEST_PLATFORM, "fintech_pay", "pay-sa-1", &pay_op1),
            make_app_sa_spec(SVC_TEST_PLATFORM, "fintech_pay", "pay-sa-2", &pay_op2),
            make_app_sa_spec(SVC_TEST_PLATFORM, "fintech_pay", "pay-sa-3", &pay_op3),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy FinTech Pay".into(),
        nonce: "dep-pay-svc-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_pay.approvals = sign_multisig(
        &[&plat_op1, &plat_op2],
        &canonical_deploy_hosted_app_bytes(&deploy_pay),
    );
    let (st_dp, _) = pfs_raw(
        &raw_http,
        &pfs_plat_n1,
        Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        &serde_json::to_vec(&serde_json::json!({ "cert": deploy_pay })).unwrap(),
        &[],
    )
    .await;
    assert_eq!(st_dp, StatusCode::OK);

    let mut deploy_clinic = DeployHostedAppCert {
        platform: SVC_TEST_PLATFORM.into(),
        app_id: "med_clinic".into(),
        shared_vault_id: None,
        display_name: "Med Clinic".into(),
        domains: vec!["clinic.custom.test".into()],
        hws_source: SIBLING_CLINIC_HWS.into(),
        sovereign_governance: true,
        max_rps_quota: Some(1_000),
        allowed_cors_origins: Vec::new(),
        app_superadmin_threshold: 2,
        app_superadmins: vec![
            make_app_sa_spec(SVC_TEST_PLATFORM, "med_clinic", "clinic-sa-1", &clinic_op1),
            make_app_sa_spec(SVC_TEST_PLATFORM, "med_clinic", "clinic-sa-2", &clinic_op2),
        ],
        allow_superadmin_key_reset: false,
        require_encrypted_payloads: true,
        online_rollback_max_events: Some(50_000),
        reason: "Deploy Med Clinic".into(),
        nonce: "dep-clinic-svc-1".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    deploy_clinic.approvals = sign_multisig(
        &[&plat_op2, &plat_op3],
        &canonical_deploy_hosted_app_bytes(&deploy_clinic),
    );
    let (st_dc, _) = pfs_raw(
        &raw_http,
        &pfs_plat_n1,
        Method::POST,
        &https_urls[0],
        "/platform/v1/apps/deploy",
        &serde_json::to_vec(&serde_json::json!({ "cert": deploy_clinic })).unwrap(),
        &[],
    )
    .await;
    assert_eq!(st_dc, StatusCode::OK);

    let wait_clinic = Instant::now();
    while !handles
        .iter()
        .all(|h| h.tls_resolver().unwrap().slot_bundle_epoch("app:med_clinic") == 1)
    {
        assert!(wait_clinic.elapsed() < Duration::from_secs(12));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let pay_n1_url = format!("https://pay.apps.localhost:{}", https_ports[0]);
    let pfs_pay_n1 = pfs_handshake(&raw_http, &pay_n1_url, &peers[0].ed25519_pubkey).await;

    // =========================================================================
    // Phase 1: `f = 1` Compromised Validator Forged-`HMAC` `/sideapp/v1` Lockdown Proof!
    // =========================================================================
    let stolen_hmac_authority = CapabilityTokenAuthority::new(SVC_TEST_SECRET.as_bytes());
    let forged_wildcard_hmac = stolen_hmac_authority.issue_token(&CapabilityClaims {
        service_name: "rogue-compromised-node5-token".into(),
        scopes: vec!["*".into()],
        exp_unix_secs: 0,
    });
    let authz_hdr = [("authorization", format!("Bearer {forged_wildcard_hmac}"))];

    for (m, p, b) in [
        (
            Method::POST,
            "/sideapp/v1/sql/mutate",
            br#"{"sql":"DELETE FROM _schema_migrations"}"#.as_slice(),
        ),
        (
            Method::POST,
            "/sideapp/v1/sql/query",
            br#"{"sql":"SELECT 1"}"#.as_slice(),
        ),
        (Method::GET, "/sideapp/v1/changes/poll", b"".as_slice()),
        (Method::POST, "/blobs", b"forged-hmac-blob".as_slice()),
    ] {
        let (st1, _) =
            pfs_raw(&raw_http, &pfs_plat_n1, m.clone(), &https_urls[0], p, b, &authz_hdr).await;
        assert_eq!(st1, StatusCode::FORBIDDEN, "Platform {p} MUST lock down HMAC!");
        let (st2, _) = pfs_raw(&raw_http, &pfs_pay_n1, m, &pay_n1_url, p, b, &authz_hdr).await;
        assert_eq!(st2, StatusCode::FORBIDDEN, "Hosted app {p} MUST lock down HMAC!");
    }

    // =========================================================================
    // Phase 2: Onboard 3 Dedicated `ServicePrincipal`s (`query_only`, `mutate_only`, `query_and_mutate`)
    // =========================================================================
    let bi_ident = ServiceIdentity::from_seeds("bi-reader", [0xA1u8; 32], None);
    let wh_ident = ServiceIdentity::from_seeds("stripe-webhook", [0xA2u8; 32], None);
    let svc_ident = ServiceIdentity::from_seeds("settlement-svc", [0xA7u8; 32], Some([0xB7u8; 32]));

    let (_, bi_role_xpub) = generate_x25519_keypair().unwrap();
    let (_, wh_role_xpub) = generate_x25519_keypair().unwrap();
    let (settle_role_xsec, settle_role_xpub) = generate_x25519_keypair().unwrap();
    let wrapped_role_for_svc = seal_role_secret_for_admin(
        "settlement_worker",
        1,
        "settlement-svc",
        &settle_role_xsec,
        &svc_ident.x25519_pubkey_bytes(),
    )
    .unwrap();

    // Provision all 3 `service_role`s in `SPACE_SERVICE_ROLES`
    let srole_certs = [
        UpsertServiceRoleCert {
            role_name: "bi_analytics".into(),
            mode: ServiceAccessMode::QueryOnly,
            query_tables: vec!["wallet".into(), "settlement_ledger".into()],
            stream_tables: vec!["wallet".into()],
            permissions: Vec::new(),
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(bi_role_xpub),
            wrapped_for_services: BTreeMap::new(),
            reason: "BI QueryOnly role".into(),
            nonce: "app:fintech_pay:srole-bi-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
        UpsertServiceRoleCert {
            role_name: "webhook_ingestor".into(),
            mode: ServiceAccessMode::MutateOnly,
            query_tables: Vec::new(),
            stream_tables: Vec::new(),
            permissions: vec!["webhook:deposit".into()],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(wh_role_xpub),
            wrapped_for_services: BTreeMap::new(),
            reason: "DMZ Webhook MutateOnly role".into(),
            nonce: "app:fintech_pay:srole-wh-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
        UpsertServiceRoleCert {
            role_name: "settlement_worker".into(),
            mode: ServiceAccessMode::QueryAndMutate,
            query_tables: vec![
                "wallet".into(),
                "account".into(),
                "settlement_ledger".into(),
            ],
            stream_tables: vec!["wallet".into()],
            permissions: vec![
                "settlement:credit".into(),
                "blobs:write".into(),
                "settlement_worker:decrypt".into(),
            ],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(settle_role_xpub),
            wrapped_for_services: BTreeMap::from([(
                "settlement-svc".into(),
                wrapped_role_for_svc.clone(),
            )]),
            reason: "Settlement QueryAndMutate role".into(),
            nonce: "app:fintech_pay:srole-settle-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
    ];
    for mut sc in srole_certs {
        sc.approvals = sign_multisig(
            &[&pay_op1, &pay_op2],
            &canonical_upsert_service_role_bytes(&sc),
        );
        let (st, raw) = pfs_raw(
            &raw_http,
            &pfs_pay_n1,
            Method::POST,
            &pay_n1_url,
            "/admin/v1/rbac/service-roles/upsert",
            &serde_json::to_vec(&serde_json::json!({ "cert": sc })).unwrap(),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "srole upsert failed: {}", String::from_utf8_lossy(&raw));
    }

    // Provision all 3 `ServicePrincipal`s in `SPACE_SERVICE_ACCOUNTS`
    let sacct_certs = [
        UpsertServiceAccountCert {
            service_id: "bi-reader".into(),
            label: "Metabase Analytics Reader".into(),
            ed25519_pubkey_hex: bi_ident.ed25519_pubkey_hex(),
            x25519_pubkey_hex: bi_ident.x25519_pubkey_hex(),
            service_pop_sig_hex: bi_ident.sign_onboarding_pop(),
            mode_override: Some(ServiceAccessMode::QueryOnly),
            service_roles: vec!["bi_analytics".into()],
            extra_query_tables: Vec::new(),
            extra_stream_tables: Vec::new(),
            extra_permissions: Vec::new(),
            max_decrypt_grants_per_min: 0, // Disabled by default!
            wrapped_role_keys: BTreeMap::new(),
            reason: "Onboard bi-reader".into(),
            nonce: "app:fintech_pay:sacct-bi-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
        UpsertServiceAccountCert {
            service_id: "stripe-webhook".into(),
            label: "DMZ Stripe Webhook Receiver".into(),
            ed25519_pubkey_hex: wh_ident.ed25519_pubkey_hex(),
            x25519_pubkey_hex: wh_ident.x25519_pubkey_hex(),
            service_pop_sig_hex: wh_ident.sign_onboarding_pop(),
            mode_override: Some(ServiceAccessMode::MutateOnly),
            service_roles: vec!["webhook_ingestor".into()],
            extra_query_tables: Vec::new(),
            extra_stream_tables: Vec::new(),
            extra_permissions: Vec::new(),
            max_decrypt_grants_per_min: 0,
            wrapped_role_keys: BTreeMap::new(),
            reason: "Onboard stripe-webhook".into(),
            nonce: "app:fintech_pay:sacct-wh-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
        UpsertServiceAccountCert {
            service_id: "settlement-svc".into(),
            label: "Bank Settlement Worker".into(),
            ed25519_pubkey_hex: svc_ident.ed25519_pubkey_hex(),
            x25519_pubkey_hex: svc_ident.x25519_pubkey_hex(),
            service_pop_sig_hex: svc_ident.sign_onboarding_pop(),
            mode_override: None,
            service_roles: vec!["settlement_worker".into()],
            extra_query_tables: Vec::new(),
            extra_stream_tables: Vec::new(),
            extra_permissions: Vec::new(),
            max_decrypt_grants_per_min: 25, // Explicitly opted in for IBAN settlement decrypt!
            wrapped_role_keys: BTreeMap::from([(
                "settlement_worker".into(),
                wrapped_role_for_svc,
            )]),
            reason: "Onboard settlement-svc".into(),
            nonce: "app:fintech_pay:sacct-settle-1".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        },
    ];
    for mut ac in sacct_certs {
        ac.approvals = sign_multisig(
            &[&pay_op1, &pay_op3],
            &canonical_upsert_service_account_bytes(&ac),
        );
        let (st, raw) = pfs_raw(
            &raw_http,
            &pfs_pay_n1,
            Method::POST,
            &pay_n1_url,
            "/admin/v1/rbac/services/upsert",
            &serde_json::to_vec(&serde_json::json!({ "cert": ac })).unwrap(),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "sacct upsert failed: {}", String::from_utf8_lossy(&raw));
    }

    // Seed customer `alice` + wallet (`balance = 1000`, `@redacted` `internal_memo`) + `SecretRiskNote`!
    let alice_id = Uuid::now_v7().to_string();
    let alice_dev = [0xD1u8; 32];
    let alice_rec = [0xD2u8; 32];
    let alice_dev_pub = pubkey_hex_from_seed(&alice_dev);
    let alice_rec_pub = pubkey_hex_from_seed(&alice_rec);
    let alice_udk = UserDataKey::generate().unwrap();
    let enc_iban = alice_udk
        .encrypt_scoped_column_str(
            "settlement_worker",
            1,
            &alice_id,
            "account",
            "bank_iban",
            "SG99-HEARTWOOD-0001-8899",
        )
        .unwrap();
    let wrapped_iban_grant = alice_udk
        .seal_scope_grant_for_role(&alice_id, "settlement_worker", 1, &settle_role_xpub)
        .unwrap();
    let ts_reg = current_ms();
    let n_reg = format!("reg-{}", Uuid::now_v7());
    let alice_dual =
        canonical_dual_key_proof_bytes(&alice_id, "dev-1", &alice_dev_pub, "rec-1", &alice_rec_pub);
    let (_, dsig) = sign_digest_with_seed(
        &alice_dev,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "dev-1",
            &n_reg,
            ts_reg,
            &alice_dual,
        ),
    );
    let (_, rsig) = sign_digest_with_seed(
        &alice_rec,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "rec-1",
            &n_reg,
            ts_reg,
            &alice_dual,
        ),
    );
    let reg_body = serde_json::to_vec(&serde_json::json!({
        "principal_id": alice_id,
        "device_key_id": "dev-1",
        "device_pubkey": alice_dev_pub,
        "device_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "dev-1", &alice_dev).unwrap(),
        "device_sig": hex::encode(dsig),
        "recovery_key_id": "rec-1",
        "recovery_pubkey": alice_rec_pub,
        "recovery_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "rec-1", &alice_rec).unwrap(),
        "recovery_sig": hex::encode(rsig),
        "scope_grants": {
            "settlement_worker": {
                "key_epoch": 1,
                "wrapped_scope_key": wrapped_iban_grant,
            }
        },
        "nonce": n_reg,
        "timestamp_ms": ts_reg,
        "principal_fields": {
            "email": "alice@fintech.test",
            "display_name": "Alice Tan",
            "bank_iban": enc_iban,
        }
    }))
    .unwrap();
    let (st_reg, reg_resp_bytes) = pfs_raw(
        &raw_http,
        &pfs_pay_n1,
        Method::POST,
        &pay_n1_url,
        "/auth/v1/register",
        &reg_body,
        &[],
    )
    .await;
    assert_eq!(
        st_reg,
        StatusCode::OK,
        "Alice register failed: {}",
        String::from_utf8_lossy(&reg_resp_bytes)
    );

    let sign_alice =
        |pfs: &ClientPfsSession, ep: &str, body: &[u8]| -> Vec<(&'static str, String)> {
            let ts = current_ms();
            let n = format!("al-{}", Uuid::now_v7());
            let dig = canonical_request_digest_with_pfs(
                Some(&pfs.session_id),
                ep,
                &alice_id,
                "dev-1",
                &n,
                ts,
                body,
            );
            let (_, sig) = sign_digest_with_seed(&alice_dev, &dig);
            vec![
                (HDR_PFS_SESSION_BIND, pfs.session_id.clone()),
                ("x-hw-principal-id", alice_id.clone()),
                ("x-hw-key-id", "dev-1".into()),
                ("x-hw-nonce", n),
                ("x-hw-timestamp-ms", ts.to_string()),
                ("x-hw-signature", hex::encode(sig)),
            ]
        };

    let wallet_id = Uuid::now_v7();
    let cw_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "label": "Treasury SGD",
        "internal_memo": "TOP-SECRET-REDACTED-TREASURY-CODE-99",
        "initial_balance": 1_000,
    }))
    .unwrap();
    let cw_hdrs = sign_alice(&pfs_pay_n1, "POST /api/v1/wallets/create", &cw_body);
    let (st_cw, _) = pfs_raw(
        &raw_http,
        &pfs_pay_n1,
        Method::POST,
        &pay_n1_url,
        "/api/v1/wallets/create",
        &cw_body,
        &cw_hdrs,
    )
    .await;
    assert_eq!(st_cw, StatusCode::OK);

    let rn_body = serde_json::to_vec(&serde_json::json!({
        "note_id": Uuid::now_v7(),
        "note": "Classified fraud score",
    }))
    .unwrap();
    let rn_hdrs = sign_alice(&pfs_pay_n1, "POST /api/v1/risk-notes/seed", &rn_body);
    let (st_rn, _) = pfs_raw(
        &raw_http,
        &pfs_pay_n1,
        Method::POST,
        &pay_n1_url,
        "/api/v1/risk-notes/seed",
        &rn_body,
        &rn_hdrs,
    )
    .await;
    assert_eq!(st_rn, StatusCode::OK);

    // Connect all 3 Side-App SDK clients (`bi_client`, `wh_client`, `svc_client`)!
    let base_cfg =
        ServiceClientConfig::new(SVC_TEST_PLATFORM, https_urls.clone(), roster_hex.clone())
            .with_ca_pem(mock_acme.ca_pem.clone())
            .with_virtual_host_domain("pay.apps.localhost")
            .with_dns_override("pay.apps.localhost", IpAddr::V4(Ipv4Addr::LOCALHOST));

    let bi_client = HeartwoodServiceClient::connect(base_cfg.clone(), bi_ident)
        .await
        .unwrap();
    let wh_client = HeartwoodServiceClient::connect(base_cfg.clone(), wh_ident)
        .await
        .unwrap();
    let svc_client = HeartwoodServiceClient::connect(
        base_cfg.with_consumer_group("settlement-workers-v1"),
        svc_ident,
    )
    .await
    .unwrap();

    // =========================================================================
    // Phase 3: Prove All 3 `ServiceAccessMode` Blast-Radius Boundaries + Admin/App Isolation!
    // =========================================================================

    // 3A. `stripe-webhook` (`mode: mutate_only`):
    //     - CAN invoke `POST /service/v1/webhooks/deposit` (`+200` -> `balance = 1200`)!
    //     - CANNOT run `sql_query` (`403`), CANNOT poll/stream changefeeds (`403`), CANNOT upload blobs (`403`)!
    let wh_credit = wh_client
        .call_endpoint_json(
            Method::POST,
            "/service/v1/webhooks/deposit",
            None,
            Some(&serde_json::json!({
                "wallet_id": wallet_id,
                "amount": 200,
            })),
        )
        .await
        .unwrap();
    assert_eq!(wh_credit["new_balance"].as_i64(), Some(1_200));

    assert!(matches!(
        wh_client
            .sql_query("SELECT id FROM wallet", serde_json::json!([]), false)
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));
    assert!(matches!(
        wh_client
            .poll_changes("wallet", Some(0), None, None)
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));
    assert!(matches!(
        wh_client
            .upload_blob("text/plain", b"blocked")
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));

    // 3B. `bi-reader` (`mode: query_only`):
    //     - CAN run `sql_query` on `wallet` (`balance == 1200`, `internal_memo == "[REDACTED]"`)!
    //     - CANNOT query `account` (`403`, not in `bi_analytics.query_tables`)!
    //     - CANNOT invoke `POST /service/v1/webhooks/deposit` or `POST /service/v1/settlements/credit` (`403`)!
    //     - CANNOT upload blobs (`403`) or request `@e2ee` decryption grants (`403`, `max_decrypt_grants_per_min == 0`)!
    let bi_q = bi_client
        .sql_query(
            "SELECT id, balance, internal_memo FROM wallet WHERE id = $1",
            serde_json::json!([wallet_id.to_string()]),
            false,
        )
        .await
        .unwrap();
    assert_eq!(bi_q.rows[0]["balance"].as_i64(), Some(1_200));
    assert_eq!(bi_q.rows[0]["internal_memo"].as_str(), Some("[REDACTED]"));

    assert!(matches!(
        bi_client
            .sql_query("SELECT id FROM account", serde_json::json!([]), false)
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));
    assert!(matches!(
        bi_client
            .call_endpoint_json(
                Method::POST,
                "/service/v1/webhooks/deposit",
                None,
                Some(&serde_json::json!({ "wallet_id": wallet_id, "amount": 50 })),
            )
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));
    assert!(matches!(
        bi_client
            .upload_blob("application/pdf", b"bi-cannot-write")
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));
    assert!(matches!(
        bi_client
            .decrypt_e2ee_column(
                &alice_id,
                "settlement_worker",
                "unauthorized probe",
                "account",
                "bank_iban",
                "hw_e2ee_role_v1:dummy"
            )
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));

    // 3C. `settlement-svc` (`mode: query_and_mutate`):
    //     - Hard-blocked (`403`) from ALL human `/admin/v1/*` routes (`/admin/v1/rbac/admins`, `/admin/v1/security/threats`)!
    //     - Hard-blocked (`401`) on sibling app `clinic.custom.test`!
    //     - CAN upload settlement receipt blob, execute `POST /service/v1/settlements/credit` (`+800` -> `2000`),
    //       run `INNER JOIN` `sql_query`, and decrypt `@e2ee` `bank_iban` via `POST /service/v1/e2ee/decrypt-grant`!
    for human_admin_path in ["/admin/v1/rbac/admins", "/admin/v1/security/threats"] {
        assert!(
            matches!(
                svc_client
                    .call_endpoint_json(Method::GET, human_admin_path, None, None)
                    .await
                    .unwrap_err(),
                SideAppSdkError::ApiRejected { status: 403, .. }
            ),
            "ServicePrincipal MUST be structurally blocked (403) from human admin endpoint {human_admin_path}!"
        );
    }

    let cross_app_client = HeartwoodServiceClient::connect(
        ServiceClientConfig::new(SVC_TEST_PLATFORM, https_urls.clone(), roster_hex.clone())
            .with_ca_pem(mock_acme.ca_pem.clone())
            .with_virtual_host_domain("clinic.custom.test")
            .with_dns_override("clinic.custom.test", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ServiceIdentity::from_seeds("settlement-svc", [0xA7u8; 32], Some([0xB7u8; 32])),
    )
    .await
    .unwrap();
    assert!(matches!(
        cross_app_client
            .sql_query("SELECT id FROM account", serde_json::json!([]), false)
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 401, .. }
    ));

    let mut receipt_bytes = b"%PDF-1.7-HEARTWOOD-SETTLEMENT-RECEIPT-800-SGD\n".to_vec();
    receipt_bytes.extend((0..2_350_000usize).map(|i| ((i * 31 + 17) & 0xFF) as u8));
    let receipt_blob = svc_client
        .upload_blob("application/pdf", &receipt_bytes)
        .await
        .unwrap();
    assert!(
        receipt_blob.chunk_hashes.len() >= 2,
        "2.35 MiB settlement PDF MUST span >= 2 encrypted chunks"
    );
    let credit_resp = svc_client
        .call_endpoint_json(
            Method::POST,
            "/service/v1/settlements/credit",
            None,
            Some(&serde_json::json!({
                "settlement_id": Uuid::now_v7(),
                "wallet_id": wallet_id,
                "amount": 800,
                "receipt_blob": receipt_blob,
            })),
        )
        .await
        .unwrap();
    assert_eq!(credit_resp["new_balance"].as_i64(), Some(2_000));

    let join_res = svc_client
        .sql_query(
            "SELECT w.id, w.balance, w.internal_memo, a.email, a.bank_iban \
             FROM wallet w INNER JOIN account a ON w.account_id = a.id \
             WHERE w.balance >= $1",
            serde_json::json!([1500]),
            false,
        )
        .await
        .unwrap();
    assert_eq!(join_res.rows.len(), 1);
    assert_eq!(join_res.rows[0]["balance"].as_i64(), Some(2_000));
    assert_eq!(join_res.rows[0]["internal_memo"].as_str(), Some("[REDACTED]"));
    let cipher_iban = join_res.rows[0]["bank_iban"].as_str().unwrap().to_string();
    assert!(!cipher_iban.contains("SG99-HEARTWOOD"));

    let decrypted_iban = svc_client
        .decrypt_e2ee_column(
            &alice_id,
            "settlement_worker",
            "MAS Wire Settlement Reconciliation #800",
            "account",
            "bank_iban",
            &cipher_iban,
        )
        .await
        .unwrap();
    assert_eq!(decrypted_iban, "SG99-HEARTWOOD-0001-8899");

    // 3D. All 8 Adversarial SQL Attacks Against `POST /service/v1/sql/query` -> ALL `403 Forbidden`!
    for bad_sql in [
        "UPDATE wallet SET balance = 99999999",
        "DELETE FROM wallet",
        "DROP TABLE wallet",
        "INSERT INTO wallet (id, account_id, label, internal_memo, balance) VALUES ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001', 'x', 'x', 1)",
        "SELECT id FROM wallet; DELETE FROM wallet",
        "SELECT id, note FROM secret_risk_note",
        "SELECT id FROM wallet WHERE (SELECT COUNT(*) FROM secret_risk_note) >= 0",
        "SELECT version FROM _schema_migrations",
    ] {
        assert!(
            matches!(
                svc_client
                    .sql_query(bad_sql, serde_json::json!([]), false)
                    .await
                    .unwrap_err(),
                SideAppSdkError::ApiRejected { status: 403, .. }
            ),
            "Adversarial SQL '{bad_sql}' MUST fail closed with 403 Forbidden!"
        );
    }

    // =========================================================================
    // Phase 4: Elastic Replica (`5 -> 6`) Auto-Discovery & P2C Analytical Query Offloading
    // =========================================================================
    for h in &handles {
        h.set_synthetic_load_override(Some(88));
    }
    let scale_wait = Instant::now();
    loop {
        let active_101 = handles[0]
            .context
            .db()
            .autoscale_state()
            .is_some_and(|s| s.active_replica_ids.contains(&101));
        let tel_101 = handles[0]
            .context
            .db()
            .list_latest_node_telemetry()
            .iter()
            .any(|t| t.node_id == 101);
        if active_101 && tel_101 {
            break;
        }
        assert!(scale_wait.elapsed() < Duration::from_secs(12));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let expected_rep101_vhost = format!("https://pay.apps.localhost:{rep101_https_port}");
    let mut queries_served_by_rep101 = 0usize;
    for _ in 0..16 {
        let q = bi_client
            .sql_query(
                "SELECT id, balance FROM wallet WHERE id = $1",
                serde_json::json!([wallet_id.to_string()]),
                false,
            )
            .await
            .unwrap();
        assert_eq!(q.rows[0]["balance"].as_i64(), Some(2_000));
        if q.served_by_node == 101 || q.served_by_endpoint == expected_rep101_vhost {
            queries_served_by_rep101 += 1;
        }
    }
    assert!(bi_client.active_endpoints().contains(&expected_rep101_vhost));
    assert!(
        queries_served_by_rep101 >= 5,
        "P2C MUST steer BI query_only analytical reads onto 5%-load Elastic Replica 101 (got {queries_served_by_rep101}/16)!"
    );

    // Verify both SDK `download_blob` (streaming >2.35 MiB across multiple <= 2 MiB HTTP `206 Range` chunks!),
    // Browser WASM / node-hostname `.with_app_id("fintech_pay")` P2C routing across `5 + 1` nodes,
    // AND direct Elastic Replica `101` signed PFS download (plus forged-Bearer rejection!)
    assert_eq!(
        svc_client
            .download_blob(&receipt_blob.blob_id)
            .await
            .unwrap(),
        receipt_bytes
    );

    // Connect a second `bi-reader` client using `.with_app_id("fintech_pay")` directly against
    // the node wildcard URLs (`https://localhost:<port>`) with ZERO `virtual_host_domain` or DNS overrides!
    let app_id_bi_client = HeartwoodServiceClient::connect(
        ServiceClientConfig::new(SVC_TEST_PLATFORM, https_urls.clone(), roster_hex.clone())
            .with_ca_pem(mock_acme.ca_pem.clone())
            .with_app_id("fintech_pay"),
        ServiceIdentity::from_seeds("bi-reader", [0xA1u8; 32], None),
    )
    .await
    .unwrap();
    let mut app_id_rep101_hits = 0usize;
    for _ in 0..12 {
        let q = app_id_bi_client
            .sql_query_with_limit(
                "SELECT id, balance FROM wallet WHERE id = $1",
                serde_json::json!([wallet_id.to_string()]),
                false,
                Some(1),
            )
            .await
            .unwrap();
        assert_eq!(q.rows.len(), 1);
        assert!(!q.truncated);
        assert_eq!(q.rows[0]["balance"].as_i64(), Some(2_000));
        if q.served_by_node == 101 {
            app_id_rep101_hits += 1;
        }
    }
    assert_eq!(
        app_id_bi_client.active_endpoints().len(),
        6,
        "with_app_id P2C client MUST track all 5 Core Validators + 1 Elastic Replica as 6 distinct endpoints!"
    );
    assert!(
        app_id_rep101_hits >= 3,
        "with_app_id P2C client MUST steer analytical reads onto Elastic Replica 101 (got {app_id_rep101_hits}/12)!"
    );

    let dl_bytes = cross_check_blob_on_replica(
        &raw_http,
        &expected_rep101_vhost,
        &rep101_pubkey,
        &ServiceIdentity::from_seeds("settlement-svc", [0xA7u8; 32], Some([0xB7u8; 32])),
        &receipt_blob.blob_id,
    )
    .await;
    assert_eq!(dl_bytes, receipt_bytes);

    // =========================================================================
    // Phase 5: PFS-Encrypted `_stream_acks`-Durable `SSE` Changefeeds + Freeze & Revoke Kill-Switches
    // =========================================================================
    let mut sse_1 = svc_client
        .subscribe_changes_sse("wallet", Some(0), None)
        .await
        .unwrap();
    let ev1 = tokio::time::timeout(Duration::from_secs(4), sse_1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ev2 = tokio::time::timeout(Duration::from_secs(4), sse_1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ev3 = tokio::time::timeout(Duration::from_secs(4), sse_1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ev1_new = ev1.new_val.as_ref().unwrap();
    assert!(
        !ev1_new.to_string().contains("TOP-SECRET-REDACTED-TREASURY-CODE-99"),
        "@redacted column MUST NEVER leak in SSE changefeeds!"
    );
    assert!(
        ev1_new["internal_memo"].is_null()
            || ev1_new["internal_memo"].as_str() == Some("[REDACTED]")
    );

    // Commit durable `_stream_acks` checkpoint at `ev3.lsn` and drop `sse_1`
    svc_client
        .ack_changes("wallet", ev3.lsn, ev3.seq as u64, "b3_ckpt")
        .await
        .unwrap();
    assert_eq!(
        svc_client.get_durable_cursor("wallet").await.unwrap().acked_lsn,
        ev3.lsn
    );
    drop(sse_1);

    // Apply `+350` offline credit (`balance = 2350`) while Side App is disconnected!
    let offline_credit = wh_client
        .call_endpoint_json(
            Method::POST,
            "/service/v1/webhooks/deposit",
            None,
            Some(&serde_json::json!({ "wallet_id": wallet_id, "amount": 350 })),
        )
        .await
        .unwrap();
    let offline_lsn = offline_credit["commit_lsn"].as_u64().unwrap();

    // Reconnect with `since_lsn = None` -> auto-resumes from `ev3.lsn` (`RPO = 0`)!
    let mut sse_2 = svc_client
        .subscribe_changes_sse("wallet", None, None)
        .await
        .unwrap();
    let ev4 = tokio::time::timeout(Duration::from_secs(4), sse_2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ev4.lsn, offline_lsn);
    assert_eq!(
        ev4.new_val.as_ref().unwrap()["balance"].as_i64(),
        Some(2_350)
    );

    // 5A. `1`-of-Superadmin Emergency Freeze on `settlement-svc` -> closes `sse_2` + blocks queries/mutations!
    let freeze_nonce = "app:fintech_pay:freeze-svc-1".to_string();
    let freeze_msg = canonical_account_freeze_bytes(
        "settlement-svc",
        true,
        "Compromised side-app container",
        &freeze_nonce,
        exp,
    );
    let freeze_cert = AccountFreezeCert {
        principal_id: "settlement-svc".into(),
        freeze: true,
        reason: "Compromised side-app container".into(),
        nonce: freeze_nonce,
        expires_at_ms: exp,
        approvals: sign_multisig(&[&pay_op1], &freeze_msg),
    };
    let (st_frz, _) = pfs_raw(
        &raw_http,
        &pfs_pay_n1,
        Method::POST,
        &pay_n1_url,
        "/admin/v1/accounts/freeze",
        &serde_json::to_vec(&serde_json::json!({ "cert": freeze_cert })).unwrap(),
        &[],
    )
    .await;
    assert_eq!(st_frz, StatusCode::OK);

    let closed = tokio::time::timeout(Duration::from_millis(1_500), sse_2.next())
        .await
        .expect("Frozen service principal SSE stream MUST close immediately!");
    assert!(closed.is_none());
    assert!(matches!(
        svc_client
            .sql_query("SELECT id FROM wallet", serde_json::json!([]), true)
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));

    // 5B. `2-of-3` Superadmin permanent `RevokeServiceAccountCert` on `stripe-webhook`!
    let rev_nonce = "app:fintech_pay:rev-wh-1".to_string();
    let rev_msg = canonical_revoke_service_account_bytes(
        "stripe-webhook",
        "Rotated DMZ webhook key",
        &rev_nonce,
        exp,
    );
    let rev_cert = RevokeServiceAccountCert {
        service_id: "stripe-webhook".into(),
        reason: "Rotated DMZ webhook key".into(),
        nonce: rev_nonce,
        expires_at_ms: exp,
        approvals: sign_multisig(&[&pay_op2, &pay_op3], &rev_msg),
    };
    let (st_rev, _) = pfs_raw(
        &raw_http,
        &pfs_pay_n1,
        Method::POST,
        &pay_n1_url,
        "/admin/v1/rbac/services/revoke",
        &serde_json::to_vec(&serde_json::json!({ "cert": rev_cert })).unwrap(),
        &[],
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK);
    assert!(matches!(
        wh_client
            .call_endpoint_json(
                Method::POST,
                "/service/v1/webhooks/deposit",
                None,
                Some(&serde_json::json!({ "wallet_id": wallet_id, "amount": 10 })),
            )
            .await
            .unwrap_err(),
        SideAppSdkError::ApiRejected { status: 403, .. }
    ));

    agent_101.shutdown().await;
    for mut h in handles {
        let _ = h.graceful_shutdown().await;
    }
    mock_acme.shutdown();
    mock_r53.shutdown();
}

async fn cross_check_blob_on_replica(
    http: &reqwest::Client,
    rep_vhost_url: &str,
    rep_pk: &[u8; 32],
    svc_ident: &ServiceIdentity,
    blob_id: &str,
) -> Vec<u8> {
    let pfs = pfs_handshake(http, rep_vhost_url, rep_pk).await;
    let blob_path = format!("/blobs/{blob_id}");
    // Forged `Authorization: Bearer` header on `GET /blobs/{blob_id}` MUST fail closed (`403 Forbidden`)!
    let (st_forged, _) = pfs_raw(
        http,
        &pfs,
        Method::GET,
        rep_vhost_url,
        &blob_path,
        b"",
        &[("authorization", "Bearer forged-hmac-token".into())],
    )
    .await;
    assert_eq!(
        st_forged,
        StatusCode::FORBIDDEN,
        "Forged Bearer header on GET /blobs/{{id}} MUST fail closed (403) under AllOrNothing!"
    );

    let ep_id = format!("GET {blob_path}");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let owned_hdrs = svc_ident.sign_pfs_headers(&pfs.session_id, &ep_id, b"");
        let hdr_refs: Vec<(&str, String)> = owned_hdrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let (st, bytes) = pfs_raw(
            http,
            &pfs,
            Method::GET,
            rep_vhost_url,
            &blob_path,
            b"",
            &hdr_refs,
        )
        .await;
        if st == StatusCode::OK {
            return bytes;
        }
        assert!(
            Instant::now() < deadline,
            "Replica blob download returned status {st}: {}",
            String::from_utf8_lossy(&bytes)
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}
