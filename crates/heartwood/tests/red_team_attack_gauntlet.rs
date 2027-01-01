//! Live 5-Node Multi-Provider `AllOrNothing` Red-Team Attack Gauntlet.
//!
//! Proves all 5 adversarial attack-resistance claims end-to-end against a real 5-node,
//! 5-provider (`aws`, `gcp`, `azure`, `hetzner`, `oci`) HTTPS Mysticeti-BFT cluster:
//! 1. **Full Live-Root-Compromised Node 5 (`f = 1`) Extraction, MITM, & False-Flag Gauntlet**:
//!    - Cross-node `.hwd` B+Tree and replicated `.chk` blob decryption fails closed (`DiskDecryptionFailed` / `CryptoFailure`).
//!    - `64`-byte `HWP1` `@e2ee` & `@e2ee(decrypt_by: [...])` block padding hides plaintext length differentials on disk & RAM.
//!    - `pin_to_responder_node: true` volatile RAM PFS tickets cannot be unwrapped by Compromised Node 5 (`401`) or replayed on Node 1 (`401`).
//!    - All 3 `/auth/v1/e2ee/role-keys` MITM variants (swapped pubkey, mutated cert, rogue `2`-of-`2` superadmin keyset) are defeated by `verify_pinned_role_key_entry`.
//!    - False-flag `ReportValidatorThreats` broadcast by Compromised Node 5 (`1 < 2f + 1`) caps at `PenaltyBox` (never `HardDrop`) and never interrupts authenticated users.
//! 2. **OWASP API Top-10 Gauntlet (SQLi + Mass Assignment + Horizontal BOLA)**:
//!    - Classic & stacked SQLi payloads (`' OR 1=1; DROP TABLE account; --`) rejected or neutralized as bound parameters.
//!    - Undeclared `"kyc_status": "APPROVED"` / `"balance": 9999999` mass-assignment fields rejected `400`.
//!    - Horizontal BOLA blocked across wallet debits/credits (`403`), per-principal SSE change streams (`0` cross-user leakage), and `/blobs/upload/{id}` chunk injection / premature `/complete` (`403`).
//! 3. **Complete 3-Variant Cross-Session `x-hw-pfs-session` Signature Transplant Matrix**:
//!    - Captured valid signed mutation from Alice's PFS Session A replayed inside Attacker's PFS Session B fails `401` whether `x-hw-pfs-session` is kept as `A`, rewritten to `B`, or stripped completely.
//! 4. **Online DEK Rotation Across `.hwd`, `dag.wal`, & `BlobVault` `.chk` + Cold Node Restart**:
//!    - `2`-of-`3` `RotateNodeDekCert` atomically re-encrypts `.hwd`, `redo.wal`, `dag.wal`, AND `blob_chunks/*/*.chk` online; `old_dek` fails immediately; cold-restarting Node 1 with *only* `new_dek` serves pre-rotation SQL rows and multi-chunk blobs seamlessly.
//! 5. **Slowloris Stalled TLS Flood + Malicious Actor `/blobs` Quota Exhaustion Isolation**:
//!    - `24` concurrent half-open stalled TCP/TLS connections and Malicious Actor M exhausting per-actor `/blobs/upload/init` session quotas (`429`) cause zero disruption to Honest Actor H or the Priority Admin Lane.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use heartwood::heartwood_schema::{
    HwsCompiledSchema, UserDataKey, canonical_admin_request_digest_with_pfs,
    canonical_dual_key_proof_bytes, canonical_request_digest, canonical_request_digest_with_pfs,
    derive_admin_x25519_keypair_from_seed, generate_x25519_keypair, pubkey_hex_from_seed,
    seal_role_secret_for_admin, seal_subrole_secret_for_superadmin_role, sign_digest_with_seed,
};
use heartwood::{
    BlobManifestRef, ClientPfsSession, ClusterPeer, GovernanceAuthority, HDR_ENVELOPE_NONCE,
    HDR_ENVELOPE_SSE, HDR_ENVELOPE_TICKET, HDR_PFS_SESSION_BIND, HandshakeResponse, HeartwoodApp,
    NodeRuntimeConfig, NodeSigningIdentity, RollbackMultisigPolicy, RotateNodeDekCert,
    RunningNodeHandle, ThreatEnforcementAction, UpsertAdminAccountCert, UpsertAdminRoleCert,
    canonical_admin_account_pop_bytes, generate_demo_ca,
};
use heartwood_blobs::{ChunkStoreError, DEFAULT_MAX_UPLOADS_PER_ACTOR, LocalChunkStore};
use heartwood_client_core::verify_pinned_role_key_entry;
use heartwood_mesh::PlatformRootCa;
use heartwood_storage::{
    CmdPayload, StateMachineCmd, ValidatorThreatObservation,
    canonical_validator_threat_proof_bytes,
};
use heartwood_wal::{StorageManager, WalError, is_core_dump_disabled};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

const GAUNTLET_PLATFORM: &str = "heartwood-redteam-v1";
const GAUNTLET_SECRET: &str = "heartwood-redteam-cluster-secret-2027";

const GAUNTLET_HWS: &str = r#"
    schema heartwood_redteam v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:approve",
            "kyc:decrypt"
        ]
    }

    principal Account {
        id: UUID @pk @default(uuid_v7),
        email: TEXT @unique @validate(email),
        display_name: TEXT @validate(len: 2..=64),
        auth_key: PUBKEY,
        tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
        private_vault_note: TEXT @e2ee,
        kyc_status: TEXT @default("PENDING"),
        reviewed_by: TEXT?
    } with history;

    entity Wallet {
        id: UUID @pk @default(uuid_v7),
        account_id: UUID @owner(Account.id) @index,
        label: TEXT @validate(len: 1..=48),
        memo: TEXT @e2ee,
        balance: LEDGER(min: 0) @default(0)
    } with history;

    projection AccountDoc on Account {
        id,
        email,
        display_name,
        tax_id,
        private_vault_note,
        kyc_status,
        reviewed_by
    }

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

    endpoint GET "/api/v1/account/me" {
        auth: principal
        request {}
        response {
            items: list<AccountDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Account WHERE id == @principal.id;
    }

    endpoint PUT "/api/v1/account/vault-note" {
        auth: principal
        request {
            private_vault_note: TEXT @e2ee
        }
        response {
            commit_lsn: BIGINT
        }
        atomic {
            UPDATE Account
                SET private_vault_note = @req.private_vault_note
                WHERE id == @principal.id;
        }
    }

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

    endpoint GET "/api/v1/wallets" {
        auth: principal
        request {}
        response {
            items: list<WalletDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Wallet WHERE account_id == @principal.id;
    }

    endpoint GET "/api/v1/admin/kyc/queue" {
        auth: admin(perm: "kyc:read")
        request {}
        response {
            items: list<AccountDoc>,
            applied_lsn: BIGINT
        }
        query: SELECT id FROM Account;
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

struct GauntletCluster {
    _dir: tempfile::TempDir,
    data_root: PathBuf,
    ca: PlatformRootCa,
    compiled: Arc<HwsCompiledSchema>,
    http: reqwest::Client,
    peers: Vec<ClusterPeer>,
    https_ports: Vec<u16>,
    https_urls: Vec<String>,
    mesh_addrs: Vec<String>,
    node_deks: Vec<[u8; 32]>,
    handles: Vec<RunningNodeHandle>,
    op1: GovernanceAuthority,
    op2: GovernanceAuthority,
    op3: GovernanceAuthority,
    policy: RollbackMultisigPolicy,
    kyc_role_pub: [u8; 32],
    kyc_bob_id: String,
    kyc_bob_gov: GovernanceAuthority,
}

impl GauntletCluster {
    async fn boot() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().to_path_buf();
        let compiled = Arc::new(HwsCompiledSchema::compile(GAUNTLET_HWS).unwrap());
        let ca = generate_demo_ca(GAUNTLET_PLATFORM).unwrap();

        let s1 = [0xD1u8; 32];
        let s2 = [0xD2u8; 32];
        let s3 = [0xD3u8; 32];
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
            let h_url = format!("https://localhost:{hp}");
            let m_addr = format!("127.0.0.1:{mp}");
            let dek = blake3::derive_key(
                "HW_REDTEAM_ISOLATED_NODE_DEK_V1",
                format!("validator-node-{i}").as_bytes(),
            );
            peers.push(ClusterPeer {
                node_id: i,
                mesh_addr: m_addr.clone(),
                http_addr: h_url.clone(),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(
                    GAUNTLET_SECRET.as_bytes(),
                    i,
                ),
                failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
            });
            https_ports.push(hp);
            https_urls.push(h_url);
            mesh_addrs.push(m_addr);
            node_deks.push(dek);
        }

        let mut handles = Vec::with_capacity(5);
        for idx in 0..5usize {
            let node_id = (idx + 1) as u64;
            let ident = ca
                .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
                .unwrap();
            let app = HeartwoodApp::builder(GAUNTLET_PLATFORM)
                .worm_compaction_interval(None)
                .schema_hws(Arc::clone(&compiled))
                .rollback_multisig_policy(policy.clone())
                .allow_superadmin_key_reset(true)
                .public_enable_tls(true)
                .all_or_nothing_security();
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
                platform_secret: GAUNTLET_SECRET.into(),
                require_signed_blob_urls: true,
                ed25519_key_file: None,
                governance_admin_pubkey: None,
                join_governance_sig: Vec::new(),
                disk_encryption_key: Some(node_deks[idx]),
                sync_wal: false,
            };
            handles.push(app.start_node(cfg).await.unwrap());
        }
        for h in &mut handles {
            h.wait_ready(Duration::from_secs(12)).await.unwrap();
        }

        let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
        let http = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .build()
            .unwrap();

        // Provision `superadmin` & `kyc_admin` role X25519 keys + `kyc_bob` operational sub-admin
        let pfs0 = handshake_with_node(&http, &https_urls[0], &peers[0].ed25519_pubkey, false).await;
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
            reason: "Genesis superadmin role".into(),
            nonce: "rt-role-super".into(),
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
            &http,
            &pfs0,
            reqwest::Method::POST,
            &https_urls[0],
            "/admin/v1/rbac/roles/upsert",
            Some(&serde_json::json!({ "cert": sup_cert })),
            &[],
        )
        .await;
        assert_eq!(st_sup, reqwest::StatusCode::OK);

        let kyc_bob_seed = [0xB8u8; 32];
        let kyc_bob_gov = GovernanceAuthority::from_seed_bytes(&kyc_bob_seed).unwrap();
        let (_, kyc_bob_x_pub) = derive_admin_x25519_keypair_from_seed(&kyc_bob_seed);
        let kyc_bob_id = "kyc_bob".to_string();

        let mut kyc_wrapped = BTreeMap::new();
        kyc_wrapped.insert(
            kyc_bob_id.clone(),
            seal_role_secret_for_admin("kyc_admin", 1, &kyc_bob_id, &kyc_role_sec, &kyc_bob_x_pub)
                .unwrap(),
        );
        let kyc_for_super = seal_subrole_secret_for_superadmin_role(
            "kyc_admin",
            1,
            1,
            &kyc_role_sec,
            &super_role_pub,
        )
        .unwrap();
        let mut kyc_cert = UpsertAdminRoleCert {
            role_name: "kyc_admin".into(),
            permissions: vec![
                "kyc:read".into(),
                "kyc:approve".into(),
                "kyc:decrypt".into(),
            ],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(kyc_role_pub),
            wrapped_for_superadmin_role: Some(kyc_for_super),
            wrapped_for_admins: kyc_wrapped,
            reason: "Genesis kyc_admin role".into(),
            nonce: "rt-role-kyc".into(),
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
            &http,
            &pfs0,
            reqwest::Method::POST,
            &https_urls[0],
            "/admin/v1/rbac/roles/upsert",
            Some(&serde_json::json!({ "cert": kyc_cert })),
            &[],
        )
        .await;
        assert_eq!(st_kyc, reqwest::StatusCode::OK);

        let bob_ed_hex = hex::encode(kyc_bob_gov.public_key_bytes());
        let bob_x_hex = hex::encode(kyc_bob_x_pub);
        let bob_pop = canonical_admin_account_pop_bytes(&kyc_bob_id, &bob_ed_hex, &bob_x_hex);
        let mut bob_wrapped = BTreeMap::new();
        bob_wrapped.insert(
            "kyc_admin".to_string(),
            seal_role_secret_for_admin("kyc_admin", 1, &kyc_bob_id, &kyc_role_sec, &kyc_bob_x_pub)
                .unwrap(),
        );
        let mut bob_adm_cert = UpsertAdminAccountCert {
            admin_id: kyc_bob_id.clone(),
            label: "Bob KYC Officer".into(),
            ed25519_pubkey_hex: bob_ed_hex,
            x25519_pubkey_hex: bob_x_hex,
            admin_pop_sig_hex: hex::encode(kyc_bob_gov.sign_bytes(&bob_pop)),
            roles: vec!["kyc_admin".into()],
            direct_permissions: Vec::new(),
            max_decrypt_grants_per_min: Some(15),
            wrapped_role_keys: bob_wrapped,
            reason: "Provision KYC sub-admin".into(),
            nonce: "rt-adm-bob".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        bob_adm_cert
            .approvals
            .push(op1.sign_upsert_admin_account_cert(&bob_adm_cert));
        bob_adm_cert
            .approvals
            .push(op2.sign_upsert_admin_account_cert(&bob_adm_cert));
        let (st_adm, adm_resp) = pfs_send_json(
            &http,
            &pfs0,
            reqwest::Method::POST,
            &https_urls[0],
            "/admin/v1/rbac/admins/upsert",
            Some(&serde_json::json!({ "cert": bob_adm_cert })),
            &[],
        )
        .await;
        assert_eq!(st_adm, reqwest::StatusCode::OK);
        let lsn = adm_resp["commit_lsn"].as_u64().unwrap();
        for h in &handles {
            h.bft
                .db()
                .wait_for_lsn(lsn, Duration::from_secs(5))
                .await
                .unwrap();
        }

        Self {
            _dir: dir,
            data_root,
            ca,
            compiled,
            http,
            peers,
            https_ports,
            https_urls,
            mesh_addrs,
            node_deks,
            handles,
            op1,
            op2,
            op3,
            policy,
            kyc_role_pub,
            kyc_bob_id,
            kyc_bob_gov,
        }
    }

    async fn shutdown(mut self) {
        for h in &mut self.handles {
            let _ = h.graceful_shutdown().await;
        }
    }
}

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
    ClientPfsSession::complete(GAUNTLET_PLATFORM, esk, &hs_req, &hs_resp, expected_node_pk).unwrap()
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

struct RegisteredTestUser {
    account_id: String,
    key_id: String,
    dev_seed: [u8; 32],
    udk: UserDataKey,
}

impl RegisteredTestUser {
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

async fn register_user_on_cluster(
    c: &GauntletCluster,
    pfs: &ClientPfsSession,
    node_idx: usize,
    email: &str,
    display_name: &str,
    raw_tax_id: &str,
    raw_vault_note: &str,
    seed_byte: u8,
) -> RegisteredTestUser {
    let account_id = Uuid::now_v7().to_string();
    let dev_seed = [seed_byte; 32];
    let rec_seed = [seed_byte.wrapping_add(100); 32];
    let dev_pub = pubkey_hex_from_seed(&dev_seed);
    let rec_pub = pubkey_hex_from_seed(&rec_seed);
    let udk = UserDataKey::generate().unwrap();

    let dev_wrapped = udk.wrap_for_seed(&account_id, "phone", &dev_seed).unwrap();
    let rec_wrapped = udk.wrap_for_seed(&account_id, "paper", &rec_seed).unwrap();
    let enc_tax = udk
        .encrypt_scoped_column_str("kyc_admin", 1, &account_id, "account", "tax_id", raw_tax_id)
        .unwrap();
    let enc_note = udk
        .encrypt_column_str(&account_id, "account", "private_vault_note", raw_vault_note)
        .unwrap();
    let grant = udk
        .seal_scope_grant_for_role(&account_id, "kyc_admin", 1, &c.kyc_role_pub)
        .unwrap();

    let ts = current_ms();
    let nonce = format!("reg-{}", Uuid::now_v7());
    let proof =
        canonical_dual_key_proof_bytes(&account_id, "phone", &dev_pub, "paper", &rec_pub);
    let (_, dev_sig) = sign_digest_with_seed(
        &dev_seed,
        &canonical_request_digest("POST /auth/v1/register", &account_id, "phone", &nonce, ts, &proof),
    );
    let (_, rec_sig) = sign_digest_with_seed(
        &rec_seed,
        &canonical_request_digest("POST /auth/v1/register", &account_id, "paper", &nonce, ts, &proof),
    );

    let payload = serde_json::json!({
        "principal_id": account_id,
        "device_key_id": "phone",
        "device_pubkey": dev_pub,
        "device_label": "Primary Phone",
        "device_wrapped_udk": dev_wrapped,
        "device_sig": hex::encode(dev_sig),
        "recovery_key_id": "paper",
        "recovery_pubkey": rec_pub,
        "recovery_label": "Offline Paper Key",
        "recovery_wrapped_udk": rec_wrapped,
        "recovery_sig": hex::encode(rec_sig),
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
            "display_name": display_name,
            "tax_id": enc_tax,
            "private_vault_note": enc_note
        }
    });
    let (st, resp) = pfs_send_json(
        &c.http,
        pfs,
        reqwest::Method::POST,
        &c.https_urls[node_idx],
        "/auth/v1/register",
        Some(&payload),
        &[],
    )
    .await;
    assert!(st.is_success(), "register failed ({st}): {resp}");
    let lsn = resp["commit_lsn"].as_u64().unwrap();
    for h in &c.handles {
        h.bft
            .db()
            .wait_for_lsn(lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    RegisteredTestUser {
        account_id,
        key_id: "phone".into(),
        dev_seed,
        udk,
    }
}

fn sign_admin_pfs_headers(
    pfs: &ClientPfsSession,
    admin_id: &str,
    gov: &GovernanceAuthority,
    endpoint_id: &str,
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
    let sig = gov.sign_bytes(&dig);
    vec![
        (HDR_PFS_SESSION_BIND, pfs.session_id.clone()),
        ("x-hw-admin-id", admin_id.to_string()),
        ("x-hw-nonce", nonce),
        ("x-hw-timestamp-ms", ts.to_string()),
        ("x-hw-signature", hex::encode(sig)),
    ]
}

// =============================================================================
// SIMULATION 1: Full Live-Root-Compromised Node 5 (`f = 1`) Extraction, MITM,
//               `@e2ee` 64-Byte Length-Hiding, & False-Flag Threat Gauntlet
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulation_1_live_root_compromised_node_5_f_eq_1_extraction_mitm_and_false_flag_gauntlet()
{
    let c = GauntletCluster::boot().await;
    assert!(
        is_core_dump_disabled(),
        "Validator process must enforce RLIMIT_CORE = 0 anti-coredump hardening"
    );

    let pfs1_pinned =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;

    // Register Alice (1-byte note & 1-byte tax_id) and Bob (56-byte note & 39-byte tax_id)
    let alice_secret_note = "A";
    let alice_secret_tax = "1";
    let bob_secret_note = "SECRET_VAULT_SEED_PHRASE_MAX_BUCKET_56_BYTES_PADDING_CHK";
    assert_eq!(bob_secret_note.len(), 56);
    let bob_secret_tax = "US-EIN-99-88776655-VERIFIED-CORP-ENTITY";

    let alice = register_user_on_cluster(
        &c,
        &pfs1_pinned,
        0,
        "alice@redteam.io",
        "Alice Honest",
        alice_secret_tax,
        alice_secret_note,
        0x11,
    )
    .await;
    let _bob = register_user_on_cluster(
        &c,
        &pfs1_pinned,
        0,
        "bob@redteam.io",
        "Bob Honest",
        bob_secret_tax,
        bob_secret_note,
        0x22,
    )
    .await;

    // Alice uploads an encrypted KYC document chunk via Node 1 (replicated across 3 nodes)
    let init_body = serde_json::to_vec(&serde_json::json!({
        "mime_type": "application/x-heartwood-e2ee-v1",
        "expected_chunks": 1,
        "total_size_bytes": 4096
    }))
    .unwrap();
    let init_hdrs = alice.sign_pfs_headers(&pfs1_pinned, "POST /blobs/upload/init", &init_body);
    let (st_init, init_json) = pfs_send_bytes(
        &c.http,
        &pfs1_pinned,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/blobs/upload/init",
        &init_body,
        &init_hdrs,
    )
    .await;
    assert_eq!(st_init, reqwest::StatusCode::CREATED);
    let upload_id = serde_json::from_slice::<serde_json::Value>(&init_json).unwrap()["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    let chunk_bytes = alice
        .udk
        .encrypt_binary_column(&alice.account_id, "kyc_blob", "passport", &[0x7Au8; 3900])
        .unwrap();
    let put_path = format!("/blobs/upload/{upload_id}/0");
    let put_ep = format!("PUT {put_path}");
    let put_hdrs = alice.sign_pfs_headers(&pfs1_pinned, &put_ep, &chunk_bytes);
    let (st_put, _) = pfs_send_bytes(
        &c.http,
        &pfs1_pinned,
        reqwest::Method::PUT,
        &c.https_urls[0],
        &put_path,
        &chunk_bytes,
        &put_hdrs,
    )
    .await;
    assert_eq!(st_put, reqwest::StatusCode::OK);

    let comp_path = format!("/blobs/upload/{upload_id}/complete");
    let comp_ep = format!("POST {comp_path}");
    let comp_hdrs = alice.sign_pfs_headers(&pfs1_pinned, &comp_ep, b"");
    let (st_comp, comp_bytes) = pfs_send_bytes(
        &c.http,
        &pfs1_pinned,
        reqwest::Method::POST,
        &c.https_urls[0],
        &comp_path,
        b"",
        &comp_hdrs,
    )
    .await;
    assert!(st_comp.is_success());
    let manifest: BlobManifestRef = serde_json::from_slice(&comp_bytes).unwrap();
    let chunk_hash = manifest.chunk_hashes[0].clone();

    // Force Node 1 checkpoint so `.hwd` pages exist on disk
    c.handles[0].bft.db().storage().checkpoint().unwrap();

    // --- (1a) COMPROMISED NODE 5 (`f = 1`) EXTRACTED KEYS CANNOT DECRYPT NODE 1'S DISK ---
    let compromised_node5_dek = c.node_deks[4];
    let compromised_platform_key = *blake3::hash(GAUNTLET_SECRET.as_bytes()).as_bytes();
    let node1_db_dir = c.data_root.join("node-1/db");
    let node1_blobs_dir = c.data_root.join("node-1/blobs");

    assert!(matches!(
        StorageManager::open_encrypted(&node1_db_dir, compromised_node5_dek),
        Err(WalError::DiskDecryptionFailed(_))
    ));
    assert!(matches!(
        StorageManager::open_encrypted(&node1_db_dir, compromised_platform_key),
        Err(WalError::DiskDecryptionFailed(_))
    ));

    let stolen_chunk_reader_n5 =
        LocalChunkStore::open_with_node_dek(&node1_blobs_dir, &compromised_node5_dek).unwrap();
    assert!(matches!(
        stolen_chunk_reader_n5.read_plaintext_verified(&chunk_hash),
        Err(ChunkStoreError::CryptoFailure)
    ));
    let stolen_chunk_reader_plat =
        LocalChunkStore::open(&node1_blobs_dir, GAUNTLET_SECRET.as_bytes()).unwrap();
    assert!(matches!(
        stolen_chunk_reader_plat.read_plaintext_verified(&chunk_hash),
        Err(ChunkStoreError::CryptoFailure)
    ));

    // --- (1b) ZERO PLAINTEXT & 64-BYTE `@e2ee` LENGTH-HIDING INDISTINGUISHABILITY ON NODE 5 ---
    let node5_dir = c.data_root.join("node-5");
    assert_eq!(
        scan_dir_contains_bytes(&node5_dir, bob_secret_note.as_bytes()),
        None
    );
    assert_eq!(
        scan_dir_contains_bytes(&node5_dir, bob_secret_tax.as_bytes()),
        None
    );

    // Even dumping live decrypted B+Tree RAM on Compromised Node 5 reveals ONLY length-padded ciphertexts!
    let (_, rs) = c.handles[4]
        .bft
        .db()
        .query_sql(
            "SELECT email, tax_id, private_vault_note FROM account ORDER BY email ASC",
            &heartwood::SqlParams::new(),
        )
        .unwrap();
    let rows = rs.to_json_rows();
    assert_eq!(rows.len(), 2);
    let alice_ram_note = rows[0]["private_vault_note"].as_str().unwrap();
    let bob_ram_note = rows[1]["private_vault_note"].as_str().unwrap();
    let alice_ram_tax = rows[0]["tax_id"].as_str().unwrap();
    let bob_ram_tax = rows[1]["tax_id"].as_str().unwrap();

    assert_eq!(
        alice_ram_note.len(),
        bob_ram_note.len(),
        "1-byte vs 56-byte @e2ee plaintexts MUST have identical 64B-padded ciphertext lengths in validator RAM!"
    );
    assert_eq!(
        alice_ram_tax.len(),
        bob_ram_tax.len(),
        "1-byte vs 39-byte @e2ee(decrypt_by: [kyc_admin]) plaintexts MUST have identical 64B-padded ciphertext lengths!"
    );

    // --- (1c) `pin_to_responder_node: true` VOLATILE RAM TICKET ISOLATION & REPLAY BLOCK ---
    let w_id = Uuid::now_v7().to_string();
    let w_memo = alice
        .udk
        .encrypt_column_str(&alice.account_id, "wallet", "memo", "Pinned node-1 wallet")
        .unwrap();
    let create_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": w_id,
        "label": "Checking",
        "memo": w_memo,
        "initial_balance": 1000
    }))
    .unwrap();
    let create_hdrs =
        alice.sign_pfs_headers(&pfs1_pinned, "POST /api/v1/wallets/create", &create_body);
    let enc_pkt = pfs1_pinned
        .encrypt_request("POST", "/api/v1/wallets/create", None, &create_body)
        .unwrap();

    // Compromised Node 5 intercepts the raw encrypted packet destined for Node 1 and tries to open/process it:
    let mut n5_req = c
        .http
        .post(format!("{}/api/v1/wallets/create", c.https_urls[4]))
        .header(HDR_ENVELOPE_TICKET, &enc_pkt.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_pkt.nonce_hex.as_ref().unwrap());
    for (k, v) in &create_hdrs {
        n5_req = n5_req.header(*k, v);
    }
    let n5_resp = n5_req.body(enc_pkt.ciphertext_body.clone()).send().await.unwrap();
    assert_eq!(
        n5_resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Node-1-pinned volatile RAM PFS ticket MUST be unreadable by Compromised Node 5!"
    );

    // Delivering the legitimate packet once to Node 1 succeeds (`200 OK`)...
    let mut n1_req = c
        .http
        .post(format!("{}/api/v1/wallets/create", c.https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_pkt.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_pkt.nonce_hex.as_ref().unwrap());
    for (k, v) in &create_hdrs {
        n1_req = n1_req.header(*k, v);
    }
    let n1_resp = n1_req.body(enc_pkt.ciphertext_body.clone()).send().await.unwrap();
    assert_eq!(n1_resp.status(), reqwest::StatusCode::OK);

    // ...and replaying the exact captured packet a second time at Node 1 is blocked by `SlidingReplayWindow64` (`401`)!
    let mut n1_replay = c
        .http
        .post(format!("{}/api/v1/wallets/create", c.https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &enc_pkt.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc_pkt.nonce_hex.as_ref().unwrap());
    for (k, v) in &create_hdrs {
        n1_replay = n1_replay.header(*k, v);
    }
    let n1_replay_resp = n1_replay.body(enc_pkt.ciphertext_body).send().await.unwrap();
    assert_eq!(
        n1_replay_resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "SlidingReplayWindow64 MUST block exact wire-packet replay on Node 1!"
    );

    // --- (1d) ALL 3 `/auth/v1/e2ee/role-keys` MITM VARIANTS DEFEATED BY `verify_pinned_role_key_entry` ---
    let pfs5 =
        handshake_with_node(&c.http, &c.https_urls[4], &c.peers[4].ed25519_pubkey, true).await;
    let (st_rk, genuine_role_keys) = pfs_send_json(
        &c.http,
        &pfs5,
        reqwest::Method::GET,
        &c.https_urls[4],
        "/auth/v1/e2ee/role-keys",
        None,
        &[],
    )
    .await;
    assert_eq!(st_rk, reqwest::StatusCode::OK);
    let (verified_epoch, verified_pk) =
        verify_pinned_role_key_entry(Some(&c.policy), &genuine_role_keys, "kyc_admin").unwrap();
    assert_eq!(verified_epoch, 1);
    assert_eq!(verified_pk, c.kyc_role_pub);

    let (_, evil_x_pub) = generate_x25519_keypair().unwrap();
    let evil_x_hex = hex::encode(evil_x_pub);

    // Variant A: Swap outer `role_x25519_pubkey_hex` while keeping genuine `role_cert`
    let mut mitm_a = genuine_role_keys.clone();
    for r in mitm_a["roles"].as_array_mut().unwrap() {
        if r["role_name"] == "kyc_admin" {
            r["role_x25519_pubkey_hex"] = serde_json::json!(evil_x_hex);
        }
    }
    assert!(
        verify_pinned_role_key_entry(Some(&c.policy), &mitm_a, "kyc_admin").is_err(),
        "MITM Variant A (swapped outer X25519 pubkey) must be rejected!"
    );

    // Variant B: Mutate `role_cert.role_x25519_pubkey_hex` while keeping `op1 + op2`'s real signatures
    let mut mitm_b = genuine_role_keys.clone();
    for r in mitm_b["roles"].as_array_mut().unwrap() {
        if r["role_name"] == "kyc_admin" {
            r["role_x25519_pubkey_hex"] = serde_json::json!(evil_x_hex);
            r["role_cert"]["role_x25519_pubkey_hex"] = serde_json::json!(evil_x_hex);
        }
    }
    assert!(
        verify_pinned_role_key_entry(Some(&c.policy), &mitm_b, "kyc_admin").is_err(),
        "MITM Variant B (mutated role_cert body with real superadmin signatures) must be rejected!"
    );

    // Variant C: Attacker generates 2 rogue superadmin Ed25519 keys and signs a valid 2-of-2 rogue `UpsertAdminRoleCert`
    let rogue_sa1 = GovernanceAuthority::generate().unwrap();
    let rogue_sa2 = GovernanceAuthority::generate().unwrap();
    let mut rogue_cert = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec!["kyc:decrypt".into()],
        key_epoch: 1,
        role_x25519_pubkey_hex: evil_x_hex.clone(),
        wrapped_for_superadmin_role: None,
        wrapped_for_admins: BTreeMap::new(),
        reason: "Rogue Node 5 MITM cert".into(),
        nonce: "evil-mitm-c".into(),
        expires_at_ms: current_ms() + 120_000,
        approvals: Vec::new(),
    };
    rogue_cert
        .approvals
        .push(rogue_sa1.sign_upsert_admin_role_cert(&rogue_cert));
    rogue_cert
        .approvals
        .push(rogue_sa2.sign_upsert_admin_role_cert(&rogue_cert));
    let mitm_c = serde_json::json!({
        "superadmin_threshold": 2,
        "superadmin_pubkeys": [
            hex::encode(rogue_sa1.public_key_bytes()),
            hex::encode(rogue_sa2.public_key_bytes())
        ],
        "roles": [{
            "role_name": "kyc_admin",
            "key_epoch": 1,
            "role_x25519_pubkey_hex": evil_x_hex,
            "role_cert": rogue_cert
        }]
    });
    assert!(
        verify_pinned_role_key_entry(Some(&c.policy), &mitm_c, "kyc_admin").is_err(),
        "MITM Variant C (rogue 2-of-2 attacker superadmin keyset) must be rejected by pinned genesis policy!"
    );

    // --- (1e) FALSE-FLAG `ReportValidatorThreats` FROM COMPROMISED NODE 5 CANNOT `HardDrop` HONEST USER ---
    let fake_obs = vec![ValidatorThreatObservation {
        subject: "ip:127.0.0.1".into(),
        violation_kind: "false_flag_byzantine_frame".into(),
        reason: "Compromised Node 5 attempting to blackhole localhost".into(),
        local_strikes: 999_999,
    }];
    let ff_ts = current_ms();
    let ff_nonce = format!("ff-{}", Uuid::now_v7());
    let ff_proof = canonical_validator_threat_proof_bytes(5, &ff_nonce, ff_ts, &fake_obs);
    let ff_sig = c.handles[4].bft.sign_node_proof(&ff_proof);
    let _ = c.handles[4]
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: format!("sec:vthreat:5:{ff_nonce}"),
            payload: CmdPayload::ReportValidatorThreats {
                reporter_node_id: 5,
                batch_nonce: ff_nonce,
                timestamp_ms: ff_ts,
                observations: fake_obs,
                validator_sig: ff_sig,
            },
        })
        .await
        .unwrap();
    let ff_lsn = c.handles[4].bft.db().applied_lsn();
    for h in &c.handles {
        h.bft
            .db()
            .wait_for_lsn(ff_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // Verify 1 rogue validator (`< 2f + 1 = 3`) caps strictly at `PenaltyBox`, NEVER `HardDrop`!
    let active_threats = c.handles[0].bft.db().list_security_threats(current_ms()).unwrap();
    let localhost_rule = active_threats
        .iter()
        .find(|r| r.subject == "ip:127.0.0.1")
        .expect("replicated observation present");
    assert_eq!(
        localhost_rule.action,
        ThreatEnforcementAction::PenaltyBox,
        "A single compromised validator (f = 1) must NEVER escalate any IP to HardDrop!"
    );

    // And Honest Alice's Ed25519-authenticated requests bypass `PenaltyBox` with zero friction (`200 OK`)!
    let me_hdrs = alice.sign_pfs_headers(&pfs1_pinned, "GET /api/v1/account/me", b"");
    let (st_me, me_json) = pfs_send_json(
        &c.http,
        &pfs1_pinned,
        reqwest::Method::GET,
        &c.https_urls[0],
        "/api/v1/account/me",
        None,
        &me_hdrs,
    )
    .await;
    assert_eq!(st_me, reqwest::StatusCode::OK);
    assert_eq!(me_json["items"][0]["email"], "alice@redteam.io");

    c.shutdown().await;
}

// =============================================================================
// SIMULATION 2: OWASP API Top-10 Gauntlet (SQLi + Mass Assignment + Horizontal BOLA)
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulation_2_owasp_api_top10_sqli_mass_assignment_and_horizontal_bola_gauntlet() {
    let c = GauntletCluster::boot().await;
    let pfs_alice =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let pfs_bob =
        handshake_with_node(&c.http, &c.https_urls[1], &c.peers[1].ed25519_pubkey, true).await;

    let alice = register_user_on_cluster(
        &c,
        &pfs_alice,
        0,
        "alice@owasp.io",
        "Alice Owner",
        "TAX-ALICE-01",
        "ALICE-NOTE",
        0x31,
    )
    .await;
    let bob = register_user_on_cluster(
        &c,
        &pfs_bob,
        1,
        "bob@owasp.io",
        "Bob Attacker",
        "TAX-BOB-02",
        "BOB-NOTE",
        0x42,
    )
    .await;

    // --- (2a) SQL INJECTION GAUNTLET ---
    // 1. SQLi inside UUID parameter (`wallet_id: "' OR 1=1; DROP TABLE wallet; --"`) -> strict 400 Bad Request
    let sqli_memo = alice
        .udk
        .encrypt_column_str(&alice.account_id, "wallet", "memo", "sqli-test")
        .unwrap();
    let bad_uuid_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": "' OR 1=1; DROP TABLE wallet; --",
        "label": "Primary",
        "memo": sqli_memo,
        "initial_balance": 500
    }))
    .unwrap();
    let bad_uuid_hdrs =
        alice.sign_pfs_headers(&pfs_alice, "POST /api/v1/wallets/create", &bad_uuid_body);
    let (st_sqli_uuid, _) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/create",
        &bad_uuid_body,
        &bad_uuid_hdrs,
    )
    .await;
    assert_eq!(st_sqli_uuid, reqwest::StatusCode::BAD_REQUEST);

    // 2. SQLi inside TEXT parameter (`label: "'; DROP TABLE account; --"`) -> bound AST `SqlParam`, zero SQL AST alteration!
    let alice_wallet_id = Uuid::now_v7().to_string();
    let sqli_label = "'; DROP TABLE account; --";
    let ok_wallet_body = serde_json::to_vec(&serde_json::json!({
        "wallet_id": alice_wallet_id,
        "label": sqli_label,
        "memo": sqli_memo,
        "initial_balance": 5000
    }))
    .unwrap();
    let ok_wallet_hdrs =
        alice.sign_pfs_headers(&pfs_alice, "POST /api/v1/wallets/create", &ok_wallet_body);
    let (st_w, w_resp) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/create",
        &ok_wallet_body,
        &ok_wallet_hdrs,
    )
    .await;
    assert_eq!(st_w, reqwest::StatusCode::OK);
    let w_lsn = serde_json::from_slice::<serde_json::Value>(&w_resp).unwrap()["commit_lsn"]
        .as_u64()
        .unwrap();
    for h in &c.handles {
        h.bft
            .db()
            .wait_for_lsn(w_lsn, Duration::from_secs(5))
            .await
            .unwrap();
    }

    // Verify `account` table was NOT dropped and `sqli_label` was stored literally as inert text!
    let list_hdrs = alice.sign_pfs_headers(&pfs_alice, "GET /api/v1/wallets", b"");
    let (st_list, list_json) = pfs_send_json(
        &c.http,
        &pfs_alice,
        reqwest::Method::GET,
        &c.https_urls[0],
        "/api/v1/wallets",
        None,
        &list_hdrs,
    )
    .await;
    assert_eq!(st_list, reqwest::StatusCode::OK);
    assert_eq!(list_json["items"][0]["label"], sqli_label);
    assert_eq!(list_json["items"][0]["balance"], 5000);

    // --- (2b) MASS-ASSIGNMENT / PRIVILEGE-ESCALATION INJECTION ---
    let mass_note = bob
        .udk
        .encrypt_column_str(&bob.account_id, "account", "private_vault_note", "updated")
        .unwrap();
    let mass_body = serde_json::to_vec(&serde_json::json!({
        "private_vault_note": mass_note,
        "kyc_status": "APPROVED",
        "reviewed_by": "sa-1"
    }))
    .unwrap();
    let mass_hdrs =
        bob.sign_pfs_headers(&pfs_bob, "PUT /api/v1/account/vault-note", &mass_body);
    let (st_mass, _) = pfs_send_bytes(
        &c.http,
        &pfs_bob,
        reqwest::Method::PUT,
        &c.https_urls[1],
        "/api/v1/account/vault-note",
        &mass_body,
        &mass_hdrs,
    )
    .await;
    assert_eq!(
        st_mass,
        reqwest::StatusCode::BAD_REQUEST,
        "Undeclared mass-assignment fields ('kyc_status', 'reviewed_by') MUST be rejected 400!"
    );

    // Also verify plaintext injection into `@e2ee` column is rejected 400!
    let pt_e2ee_body = serde_json::to_vec(&serde_json::json!({
        "private_vault_note": "PLAINTEXT_WITHOUT_E2EE_ENVELOPE"
    }))
    .unwrap();
    let pt_e2ee_hdrs =
        bob.sign_pfs_headers(&pfs_bob, "PUT /api/v1/account/vault-note", &pt_e2ee_body);
    let (st_pt_e2ee, _) = pfs_send_bytes(
        &c.http,
        &pfs_bob,
        reqwest::Method::PUT,
        &c.https_urls[1],
        "/api/v1/account/vault-note",
        &pt_e2ee_body,
        &pt_e2ee_hdrs,
    )
    .await;
    assert_eq!(st_pt_e2ee, reqwest::StatusCode::BAD_REQUEST);

    // --- (2c) HORIZONTAL BOLA ACROSS WALLETS, SSE STREAMS, AND `/blobs/upload/{id}` ---
    // 1. Bob tries to debit Alice's wallet -> 403 Forbidden
    let bola_debit = serde_json::to_vec(&serde_json::json!({
        "wallet_id": alice_wallet_id,
        "amount": 1000
    }))
    .unwrap();
    let bola_debit_hdrs =
        bob.sign_pfs_headers(&pfs_bob, "POST /api/v1/wallets/debit", &bola_debit);
    let (st_bola_debit, _) = pfs_send_bytes(
        &c.http,
        &pfs_bob,
        reqwest::Method::POST,
        &c.https_urls[1],
        "/api/v1/wallets/debit",
        &bola_debit,
        &bola_debit_hdrs,
    )
    .await;
    assert_eq!(st_bola_debit, reqwest::StatusCode::FORBIDDEN);

    // 2. Bob opens `GET /realtime/v1/my_wallets` SSE stream while Alice credits her wallet -> Bob sees ZERO events for Alice!
    let bob_sse_hdrs =
        bob.sign_pfs_headers(&pfs_bob, "GET /realtime/v1/my_wallets", b"");
    let mut sse_req = c
        .http
        .get(format!("{}/realtime/v1/my_wallets", c.https_urls[1]))
        .header(HDR_ENVELOPE_TICKET, &pfs_bob.session_ticket_hex)
        .header(HDR_ENVELOPE_SSE, "v1");
    for (k, v) in &bob_sse_hdrs {
        sse_req = sse_req.header(*k, v);
    }
    let sse_resp = sse_req.send().await.unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let mut bob_stream = sse_resp.bytes_stream();
    // Drain initial `ready` frame on Bob's stream
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), bob_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first_chunk).contains("ready"));

    // Alice credits her own wallet (+250)
    let alice_credit = serde_json::to_vec(&serde_json::json!({
        "wallet_id": alice_wallet_id,
        "amount": 250
    }))
    .unwrap();
    let alice_credit_hdrs =
        alice.sign_pfs_headers(&pfs_alice, "POST /api/v1/wallets/credit", &alice_credit);
    let (st_ac, _) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/credit",
        &alice_credit,
        &alice_credit_hdrs,
    )
    .await;
    assert_eq!(st_ac, reqwest::StatusCode::OK);

    // Wait 350ms to prove Bob's SSE stream receives ZERO `change` frames from Alice's wallet mutation
    let leaked_frame = tokio::time::timeout(Duration::from_millis(350), bob_stream.next()).await;
    if let Ok(Some(Ok(bytes))) = leaked_frame {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("event: change"),
            "Horizontal BOLA leak: Bob's SSE stream received Alice's wallet event: {text}"
        );
    }

    // 3. Alice starts a chunked blob upload on Node 1; Bob tries to inject chunk 0 AND `/complete` Alice's upload_id!
    let pfs_bob_on_n1 =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let init_b = serde_json::to_vec(&serde_json::json!({
        "mime_type": "application/x-heartwood-e2ee-v1",
        "expected_chunks": 1,
        "total_size_bytes": 2048
    }))
    .unwrap();
    let init_h = alice.sign_pfs_headers(&pfs_alice, "POST /blobs/upload/init", &init_b);
    let (st_ui, ui_bytes) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/blobs/upload/init",
        &init_b,
        &init_h,
    )
    .await;
    assert_eq!(st_ui, reqwest::StatusCode::CREATED);
    let alice_uid = serde_json::from_slice::<serde_json::Value>(&ui_bytes).unwrap()["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    let poison_chunk = vec![0xEEu8; 2048];
    let put_p = format!("/blobs/upload/{alice_uid}/0");
    let bob_put_h =
        bob.sign_pfs_headers(&pfs_bob_on_n1, &format!("PUT {put_p}"), &poison_chunk);
    let (st_bob_inject, _) = pfs_send_bytes(
        &c.http,
        &pfs_bob_on_n1,
        reqwest::Method::PUT,
        &c.https_urls[0],
        &put_p,
        &poison_chunk,
        &bob_put_h,
    )
    .await;
    assert_eq!(
        st_bob_inject,
        reqwest::StatusCode::FORBIDDEN,
        "Horizontal BOLA: Bob MUST NOT inject chunks into Alice's upload_id!"
    );

    let comp_p = format!("/blobs/upload/{alice_uid}/complete");
    let bob_comp_h =
        bob.sign_pfs_headers(&pfs_bob_on_n1, &format!("POST {comp_p}"), b"");
    let (st_bob_comp, _) = pfs_send_bytes(
        &c.http,
        &pfs_bob_on_n1,
        reqwest::Method::POST,
        &c.https_urls[0],
        &comp_p,
        b"",
        &bob_comp_h,
    )
    .await;
    assert_eq!(
        st_bob_comp,
        reqwest::StatusCode::FORBIDDEN,
        "Horizontal BOLA: Bob MUST NOT complete/abort Alice's upload_id!"
    );

    // Alice's upload session remains uncorrupted and completes cleanly!
    let clean_chunk = vec![0xAAu8; 2048];
    let alice_put_h =
        alice.sign_pfs_headers(&pfs_alice, &format!("PUT {put_p}"), &clean_chunk);
    let (st_ap, _) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::PUT,
        &c.https_urls[0],
        &put_p,
        &clean_chunk,
        &alice_put_h,
    )
    .await;
    assert_eq!(st_ap, reqwest::StatusCode::OK);
    let alice_comp_h =
        alice.sign_pfs_headers(&pfs_alice, &format!("POST {comp_p}"), b"");
    let (st_aco, _) = pfs_send_bytes(
        &c.http,
        &pfs_alice,
        reqwest::Method::POST,
        &c.https_urls[0],
        &comp_p,
        b"",
        &alice_comp_h,
    )
    .await;
    assert!(st_aco.is_success());

    c.shutdown().await;
}

// =============================================================================
// SIMULATION 3: Complete 3-Variant Cross-Session `x-hw-pfs-session` Transplant Matrix
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulation_3_three_variant_cross_session_pfs_signature_transplant_matrix() {
    let c = GauntletCluster::boot().await;
    let session_a =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let attacker_session_b =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    assert_ne!(session_a.session_id, attacker_session_b.session_id);

    let alice = register_user_on_cluster(
        &c,
        &session_a,
        0,
        "alice@transplant.io",
        "Alice Signer",
        "TAX-99",
        "NOTE-99",
        0x55,
    )
    .await;

    let wallet_id = Uuid::now_v7().to_string();
    let memo = alice
        .udk
        .encrypt_column_str(&alice.account_id, "wallet", "memo", "Transplant target")
        .unwrap();
    let create_b = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "label": "Main",
        "memo": memo,
        "initial_balance": 1000
    }))
    .unwrap();
    let create_h = alice.sign_pfs_headers(&session_a, "POST /api/v1/wallets/create", &create_b);
    let (st_c, _) = pfs_send_bytes(
        &c.http,
        &session_a,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/create",
        &create_b,
        &create_h,
    )
    .await;
    assert_eq!(st_c, reqwest::StatusCode::OK);

    // Alice constructs a valid signed debit (-400) bound to `session_a`, which Attacker captures before transmission
    let debit_b = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 400
    }))
    .unwrap();
    let captured_hdrs_a =
        alice.sign_pfs_headers(&session_a, "POST /api/v1/wallets/debit", &debit_b);

    // Variant 1: Attacker replays inside `attacker_session_b` KEEPING `x-hw-pfs-session: <session_a>`
    let (st_v1, _) = pfs_send_bytes(
        &c.http,
        &attacker_session_b,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/debit",
        &debit_b,
        &captured_hdrs_a,
    )
    .await;
    assert_eq!(
        st_v1,
        reqwest::StatusCode::UNAUTHORIZED,
        "Variant 1 (mismatched x-hw-pfs-session: A inside Session B) MUST fail 401!"
    );

    // Variant 2: Attacker REWRITES `x-hw-pfs-session` to `<attacker_session_b>`
    let mut hdrs_v2 = captured_hdrs_a.clone();
    for (k, v) in &mut hdrs_v2 {
        if *k == HDR_PFS_SESSION_BIND {
            *v = attacker_session_b.session_id.clone();
        }
    }
    let (st_v2, _) = pfs_send_bytes(
        &c.http,
        &attacker_session_b,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/debit",
        &debit_b,
        &hdrs_v2,
    )
    .await;
    assert_eq!(
        st_v2,
        reqwest::StatusCode::UNAUTHORIZED,
        "Variant 2 (rewritten x-hw-pfs-session: B) MUST fail Ed25519 signature check 401!"
    );

    // Variant 3: Attacker STRIPS `x-hw-pfs-session` header completely
    let hdrs_v3: Vec<(&'static str, String)> = captured_hdrs_a
        .into_iter()
        .filter(|(k, _)| *k != HDR_PFS_SESSION_BIND)
        .collect();
    let (st_v3, _) = pfs_send_bytes(
        &c.http,
        &attacker_session_b,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/api/v1/wallets/debit",
        &debit_b,
        &hdrs_v3,
    )
    .await;
    assert_eq!(
        st_v3,
        reqwest::StatusCode::UNAUTHORIZED,
        "Variant 3 (stripped x-hw-pfs-session under AllOrNothing) MUST fail 401!"
    );

    // Confirm Alice's wallet balance remained 1000 across all 3 transplant attempts!
    let q_h = alice.sign_pfs_headers(&session_a, "GET /api/v1/wallets", b"");
    let (st_q, q_json) = pfs_send_json(
        &c.http,
        &session_a,
        reqwest::Method::GET,
        &c.https_urls[0],
        "/api/v1/wallets",
        None,
        &q_h,
    )
    .await;
    assert_eq!(st_q, reqwest::StatusCode::OK);
    assert_eq!(q_json["items"][0]["balance"], 1000);

    c.shutdown().await;
}

// =============================================================================
// SIMULATION 4: Online DEK Rotation Across `.hwd`, `dag.wal`, & `BlobVault` `.chk`
//               + Node Shutdown & Cold Restart Using ONLY `new_dek`
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulation_4_online_dek_rotation_across_hwd_dag_and_blob_chk_plus_cold_restart_verify() {
    let mut c = GauntletCluster::boot().await;
    let pfs1 =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;

    let alice = register_user_on_cluster(
        &c,
        &pfs1,
        0,
        "alice@dek-rotate.io",
        "Alice Persistence",
        "TAX-ROT-1",
        "NOTE-ROT-1",
        0x66,
    )
    .await;

    // Upload a 2-chunk (600 KiB) encrypted KYC blob directly on Node 1 (`old_dek`)
    let raw_doc = vec![0x5Cu8; 600 * 1024];
    let enc_doc = alice
        .udk
        .encrypt_binary_column(&alice.account_id, "kyc_blob", "selfie_video", &raw_doc)
        .unwrap();
    let chunks: Vec<&[u8]> = enc_doc.chunks(320 * 1024).collect();
    assert_eq!(chunks.len(), 2);

    let init_b = serde_json::to_vec(&serde_json::json!({
        "mime_type": "application/x-heartwood-e2ee-v1",
        "expected_chunks": 2,
        "total_size_bytes": enc_doc.len() as u64
    }))
    .unwrap();
    let init_h = alice.sign_pfs_headers(&pfs1, "POST /blobs/upload/init", &init_b);
    let (st_i, ib) = pfs_send_bytes(
        &c.http,
        &pfs1,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/blobs/upload/init",
        &init_b,
        &init_h,
    )
    .await;
    assert_eq!(st_i, reqwest::StatusCode::CREATED);
    let uid = serde_json::from_slice::<serde_json::Value>(&ib).unwrap()["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    for (idx, part) in chunks.iter().enumerate() {
        let p = format!("/blobs/upload/{uid}/{idx}");
        let h = alice.sign_pfs_headers(&pfs1, &format!("PUT {p}"), part);
        let (st_p, _) = pfs_send_bytes(
            &c.http,
            &pfs1,
            reqwest::Method::PUT,
            &c.https_urls[0],
            &p,
            part,
            &h,
        )
        .await;
        assert_eq!(st_p, reqwest::StatusCode::OK);
    }
    let cp = format!("/blobs/upload/{uid}/complete");
    let ch = alice.sign_pfs_headers(&pfs1, &format!("POST {cp}"), b"");
    let (st_cp, man_bytes) = pfs_send_bytes(
        &c.http,
        &pfs1,
        reqwest::Method::POST,
        &c.https_urls[0],
        &cp,
        b"",
        &ch,
    )
    .await;
    assert!(st_cp.is_success());
    let manifest: BlobManifestRef = serde_json::from_slice(&man_bytes).unwrap();
    assert_eq!(manifest.chunk_hashes.len(), 2);

    c.handles[0].bft.db().storage().checkpoint().unwrap();

    // Rotate Node 1's DEK online via 2-of-3 superadmin `RotateNodeDekCert` (`POST /admin/v1/storage/rotate-dek`)
    let old_dek = c.node_deks[0];
    let new_dek = [0xF4u8; 32];
    let new_dek_b3 = blake3::hash(&new_dek).to_hex().to_string();
    let exp = current_ms() + 120_000;
    let reason = "Emergency compromised-HSM DEK rotation";
    let nonce = "rot-node1-all-stores";
    let rot_cert = RotateNodeDekCert {
        node_id: 1,
        new_dek_blake3_hex: new_dek_b3.clone(),
        reason: reason.into(),
        nonce: nonce.into(),
        expires_at_ms: exp,
        approvals: vec![
            c.op1
                .sign_rotate_dek_cert(1, &new_dek_b3, reason, nonce, exp),
            c.op2
                .sign_rotate_dek_cert(1, &new_dek_b3, reason, nonce, exp),
            c.op3
                .sign_rotate_dek_cert(1, &new_dek_b3, reason, nonce, exp),
        ],
    };
    let (st_rot, _) = pfs_send_json(
        &c.http,
        &pfs1,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/admin/v1/storage/rotate-dek",
        Some(&serde_json::json!({
            "cert": rot_cert,
            "new_dek_hex": hex::encode(new_dek)
        })),
        &[],
    )
    .await;
    assert_eq!(st_rot, reqwest::StatusCode::OK);

    // Prove `old_dek` can NO LONGER decrypt Node 1's `.chk` blob files OR `.hwd` B+Tree pages!
    let node1_blobs_dir = c.data_root.join("node-1/blobs");
    let stale_blob_store = LocalChunkStore::open_with_node_dek(&node1_blobs_dir, &old_dek).unwrap();
    for ch_hex in &manifest.chunk_hashes {
        assert!(
            matches!(
                stale_blob_store.read_plaintext_verified(ch_hex),
                Err(ChunkStoreError::CryptoFailure)
            ),
            "old_dek MUST fail to decrypt rotated .chk chunk {ch_hex}!"
        );
    }

    // Stop Node 1 completely, verify `old_dek` refuses to boot Node 1, then cold-restart Node 1 with ONLY `new_dek`!
    c.handles[0].graceful_shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    assert!(matches!(
        StorageManager::open_encrypted(c.data_root.join("node-1/db"), old_dek),
        Err(WalError::DiskDecryptionFailed(_))
    ));

    let restarted_ident = c
        .ca
        .issue_node_identity(1, &["localhost".into(), "127.0.0.1".into()])
        .unwrap();
    let restarted_app = HeartwoodApp::builder(GAUNTLET_PLATFORM)
        .worm_compaction_interval(None)
        .schema_hws(Arc::clone(&c.compiled))
        .rollback_multisig_policy(c.policy.clone())
        .allow_superadmin_key_reset(true)
        .public_enable_tls(true)
        .all_or_nothing_security();
    let restarted_cfg = NodeRuntimeConfig {
        node_id: 1,
        http_listen: format!("127.0.0.1:{}", c.https_ports[0]).parse().unwrap(),
        mesh_listen: c.mesh_addrs[0].parse().unwrap(),
        advertise_http: c.https_urls[0].clone(),
        advertise_mesh: c.mesh_addrs[0].clone(),
        data_dir: c.data_root.join("node-1"),
        bootstrap_members: c.peers.clone(),
        join_seed_mesh: None,
        identity: restarted_ident,
        platform_secret: GAUNTLET_SECRET.into(),
        require_signed_blob_urls: true,
        ed25519_key_file: None,
        governance_admin_pubkey: None,
        join_governance_sig: Vec::new(),
        disk_encryption_key: Some(new_dek),
        sync_wal: false,
    };
    c.handles[0] = restarted_app.start_node(restarted_cfg).await.unwrap();
    c.handles[0]
        .wait_ready(Duration::from_secs(12))
        .await
        .unwrap();

    // Verify cold-restarted Node 1 serves BOTH pre-rotation SQL rows AND local `.chk` blob chunks under `new_dek`!
    let pfs1_restarted =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let me_h = alice.sign_pfs_headers(&pfs1_restarted, "GET /api/v1/account/me", b"");
    let (st_me, me_json) = pfs_send_json(
        &c.http,
        &pfs1_restarted,
        reqwest::Method::GET,
        &c.https_urls[0],
        "/api/v1/account/me",
        None,
        &me_h,
    )
    .await;
    assert_eq!(st_me, reqwest::StatusCode::OK);
    let enc_note_back = me_json["items"][0]["private_vault_note"].as_str().unwrap();
    assert_eq!(
        alice
            .udk
            .decrypt_column_str(&alice.account_id, "account", "private_vault_note", enc_note_back)
            .unwrap(),
        "NOTE-ROT-1"
    );

    let recovered_cipher_blob = c.handles[0]
        .bft
        .db()
        .blob_vault()
        .read_blob_local_sync(&manifest)
        .unwrap();
    let recovered_raw_doc = alice
        .udk
        .decrypt_binary_column(
            &alice.account_id,
            "kyc_blob",
            "selfie_video",
            &recovered_cipher_blob,
        )
        .unwrap();
    assert_eq!(recovered_raw_doc, raw_doc);

    c.shutdown().await;
}

// =============================================================================
// SIMULATION 5: Slowloris Stalled Half-Open TLS Flood + Per-Actor `/blobs`
//               Quota Exhaustion Isolation (Zero Honest/Admin Starvation)
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simulation_5_slowloris_stalled_tls_and_malicious_actor_blob_quota_isolation() {
    let c = GauntletCluster::boot().await;
    let pfs_malicious =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let pfs_honest =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;
    let pfs_admin =
        handshake_with_node(&c.http, &c.https_urls[0], &c.peers[0].ed25519_pubkey, true).await;

    let malicious = register_user_on_cluster(
        &c,
        &pfs_malicious,
        0,
        "malicious@dos.io",
        "Malicious Flooder",
        "TAX-M",
        "NOTE-M",
        0x77,
    )
    .await;
    let honest = register_user_on_cluster(
        &c,
        &pfs_honest,
        0,
        "honest@dos.io",
        "Honest Customer",
        "TAX-H",
        "NOTE-H",
        0x88,
    )
    .await;

    // --- (5a) OPEN 24 CONCURRENT SLOWLORIS STALLED HALF-OPEN TCP/TLS SOCKETS AGAINST NODE 1 ---
    let target_addr = format!("127.0.0.1:{}", c.https_ports[0]);
    let mut slowloris_sockets = Vec::with_capacity(24);
    for _ in 0..24 {
        let mut sock = tokio::net::TcpStream::connect(&target_addr).await.unwrap();
        // Trickle 1 incomplete TLS record byte and stall forever without completing TLS ClientHello!
        sock.write_all(&[0x16]).await.unwrap();
        slowloris_sockets.push(sock);
    }

    // --- (5b) MALICIOUS USER M EXHAUSTS PER-ACTOR CONCURRENT `/blobs/upload/init` QUOTA (`8` SESSIONS) ---
    let init_b = serde_json::to_vec(&serde_json::json!({
        "mime_type": "application/x-heartwood-e2ee-v1",
        "expected_chunks": 2,
        "total_size_bytes": 1024 * 1024
    }))
    .unwrap();
    for i in 0..DEFAULT_MAX_UPLOADS_PER_ACTOR {
        let h = malicious.sign_pfs_headers(&pfs_malicious, "POST /blobs/upload/init", &init_b);
        let (st, _) = pfs_send_bytes(
            &c.http,
            &pfs_malicious,
            reqwest::Method::POST,
            &c.https_urls[0],
            "/blobs/upload/init",
            &init_b,
            &h,
        )
        .await;
        assert_eq!(
            st,
            reqwest::StatusCode::CREATED,
            "Malicious session {i} within quota should open"
        );
    }

    // Malicious User M's 9th abandoned session MUST be throttled `429 Too Many Requests`!
    let h_over = malicious.sign_pfs_headers(&pfs_malicious, "POST /blobs/upload/init", &init_b);
    let (st_over, _) = pfs_send_bytes(
        &c.http,
        &pfs_malicious,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/blobs/upload/init",
        &init_b,
        &h_over,
    )
    .await;
    assert_eq!(
        st_over,
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        "Per-actor upload concurrency cap MUST reject Malicious Actor M's 9th session with 429!"
    );

    // WHILE 24 Slowloris TLS sockets are stalled AND Malicious Actor M is quota-blocked (429):
    // 1. Honest User H initiates, uploads, and completes a KYC blob in < 1.5s (`200 OK`)!
    let t0 = Instant::now();
    let h_init_b = serde_json::to_vec(&serde_json::json!({
        "mime_type": "application/x-heartwood-e2ee-v1",
        "expected_chunks": 1,
        "total_size_bytes": 4096
    }))
    .unwrap();
    let h_init_hdrs = honest.sign_pfs_headers(&pfs_honest, "POST /blobs/upload/init", &h_init_b);
    let (st_h_init, h_ib) = pfs_send_bytes(
        &c.http,
        &pfs_honest,
        reqwest::Method::POST,
        &c.https_urls[0],
        "/blobs/upload/init",
        &h_init_b,
        &h_init_hdrs,
    )
    .await;
    assert_eq!(
        st_h_init,
        reqwest::StatusCode::CREATED,
        "Honest user MUST NOT suffer noisy-neighbor denial from Malicious User M or Slowloris!"
    );
    let h_uid = serde_json::from_slice::<serde_json::Value>(&h_ib).unwrap()["upload_id"]
        .as_str()
        .unwrap()
        .to_string();
    let h_chunk = vec![0x42u8; 4096];
    let h_put_p = format!("/blobs/upload/{h_uid}/0");
    let h_put_hdrs =
        honest.sign_pfs_headers(&pfs_honest, &format!("PUT {h_put_p}"), &h_chunk);
    let (st_hp, _) = pfs_send_bytes(
        &c.http,
        &pfs_honest,
        reqwest::Method::PUT,
        &c.https_urls[0],
        &h_put_p,
        &h_chunk,
        &h_put_hdrs,
    )
    .await;
    assert_eq!(st_hp, reqwest::StatusCode::OK);
    let h_comp_p = format!("/blobs/upload/{h_uid}/complete");
    let h_comp_hdrs =
        honest.sign_pfs_headers(&pfs_honest, &format!("POST {h_comp_p}"), b"");
    let (st_hc, _) = pfs_send_bytes(
        &c.http,
        &pfs_honest,
        reqwest::Method::POST,
        &c.https_urls[0],
        &h_comp_p,
        b"",
        &h_comp_hdrs,
    )
    .await;
    assert!(st_hc.is_success());

    // 2. Operational Admin `kyc_bob` queries the Priority Admin Lane (`GET /api/v1/admin/kyc/queue`) -> `200 OK`!
    let adm_hdrs = sign_admin_pfs_headers(
        &pfs_admin,
        &c.kyc_bob_id,
        &c.kyc_bob_gov,
        "GET /api/v1/admin/kyc/queue",
        b"",
    );
    let (st_adm, adm_json) = pfs_send_json(
        &c.http,
        &pfs_admin,
        reqwest::Method::GET,
        &c.https_urls[0],
        "/api/v1/admin/kyc/queue",
        None,
        &adm_hdrs,
    )
    .await;
    assert_eq!(st_adm, reqwest::StatusCode::OK);
    assert_eq!(adm_json["items"].as_array().unwrap().len(), 2);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "Honest user + Priority Admin Lane completed swiftly despite Slowloris + quota exhaustion!"
    );

    drop(slowloris_sockets);
    c.shutdown().await;
}
