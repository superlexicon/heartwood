//! Reference 5-Node `AllOrNothing` Mysticeti-BFT Showcase Cluster for the Flutter UI + Rust Core App.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use heartwood::heartwood_schema::{
    HwsCompiledSchema, derive_admin_x25519_keypair_from_seed, generate_x25519_keypair,
    seal_role_secret_for_admin, seal_subrole_secret_for_superadmin_role,
};
use heartwood::{
    ClientPfsSession, ClusterPeer, GovernanceAuthority, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_TICKET,
    HandshakeResponse, HeartwoodApp, NodeRuntimeConfig, NodeSigningIdentity,
    RollbackMultisigPolicy, RunningNodeHandle, UpsertAdminAccountCert, UpsertAdminRoleCert,
    canonical_admin_account_pop_bytes, generate_demo_ca,
};
use serde::{Deserialize, Serialize};

pub const SHOWCASE_PLATFORM: &str = "heartwood-showcase";
pub const SHOWCASE_HWS: &str = include_str!("../schema/showcase.hws");

/// Serializable connection & demo-credential bundle consumed by the Flutter + Rust reference app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowcaseConnectionBundle {
    pub platform: String,
    pub ca_pem: String,
    pub endpoints: Vec<String>,
    /// `node_id -> 64-char hex Ed25519 validator identity pubkey`
    pub roster_pubkeys: BTreeMap<u64, String>,
    /// Pinned genesis `M`-of-`N` superadmin `Ed25519` public keys for offline `role-keys` MITM verification
    #[serde(default)]
    pub superadmin_threshold: usize,
    #[serde(default)]
    pub superadmin_pubkeys: Vec<String>,
    /// Demo `2`-of-`3` superadmin seeds (64-char hex) for testing `M`-of-`N` governance & 2-hop decryption
    pub demo_superadmin_1_seed_hex: String,
    pub demo_superadmin_2_seed_hex: String,
    pub demo_superadmin_3_seed_hex: String,
    /// Demo operational `kyc_bob` (`["kyc_admin", "support_admin"]`) seed for testing `1`-of-admin flows
    pub demo_kyc_bob_admin_id: String,
    pub demo_kyc_bob_seed_hex: String,
}

pub struct RunningShowcaseCluster {
    pub bundle: ShowcaseConnectionBundle,
    pub handles: Vec<RunningNodeHandle>,
}

impl RunningShowcaseCluster {
    /// Boots a live 5-node multi-provider (`aws`, `gcp`, `azure`, `hetzner`, `oci`) `AllOrNothing`
    /// HTTPS Mysticeti-BFT cluster on `127.0.0.1` (`base_https_port`, or ephemeral ports if `None`)
    /// and provisions `superadmin` (`2`-of-`3`), `kyc_admin`, `support_admin`, and `kyc_bob`.
    pub async fn start(data_root: &Path, base_https_port: Option<u16>) -> Result<Self> {
        let compiled = Arc::new(HwsCompiledSchema::compile(SHOWCASE_HWS)?);
        let ca = generate_demo_ca(SHOWCASE_PLATFORM)?;
        let secret = "heartwood-showcase-cluster-secret-2027";

        let s1_seed = [0xA1u8; 32];
        let s2_seed = [0xA2u8; 32];
        let s3_seed = [0xA3u8; 32];
        let op1 = GovernanceAuthority::from_seed_bytes(&s1_seed)?;
        let op2 = GovernanceAuthority::from_seed_bytes(&s2_seed)?;
        let op3 = GovernanceAuthority::from_seed_bytes(&s3_seed)?;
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
        let mut endpoints = Vec::with_capacity(5);
        let mut mesh_addrs = Vec::with_capacity(5);
        let mut roster_pubkeys = BTreeMap::new();

        for i in 1..=5u64 {
            let hp = match base_https_port {
                Some(base) => base + (i as u16 - 1),
                None => free_port(),
            };
            let mp = free_port();
            let h_url = format!("https://localhost:{hp}");
            let m_addr = format!("127.0.0.1:{mp}");
            let pk = NodeSigningIdentity::derive_peer_pubkey(secret.as_bytes(), i);
            roster_pubkeys.insert(i, hex::encode(pk));
            peers.push(ClusterPeer {
                node_id: i,
                mesh_addr: m_addr.clone(),
                http_addr: h_url.clone(),
                ed25519_pubkey: pk,
                failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
            });
            endpoints.push(h_url);
            mesh_addrs.push(m_addr);
        }

        let mut handles = Vec::with_capacity(5);
        for idx in 0..5usize {
            let node_id = (idx + 1) as u64;
            let ident = ca.issue_node_identity(node_id, &["localhost".to_string()])?;
            let dek = blake3::derive_key(
                "heartwood-showcase-node-dek-v1",
                format!("node-{node_id}").as_bytes(),
            );
            let app = HeartwoodApp::builder(SHOWCASE_PLATFORM)
                .worm_compaction_interval(None)
                .schema_hws(Arc::clone(&compiled))
                .rollback_multisig_policy(policy.clone())
                .allow_superadmin_key_reset(true)
                .public_enable_tls(true)
                .all_or_nothing_security();
            let hp_num: u16 = endpoints[idx].rsplit(':').next().unwrap().parse()?;
            let cfg = NodeRuntimeConfig {
                node_id,
                http_listen: format!("127.0.0.1:{hp_num}").parse()?,
                mesh_listen: mesh_addrs[idx].parse()?,
                advertise_http: endpoints[idx].clone(),
                advertise_mesh: mesh_addrs[idx].clone(),
                data_dir: data_root.join(format!("node-{node_id}")),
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
            handles.push(app.start_node(cfg).await?);
        }
        for h in &mut handles {
            h.wait_ready(Duration::from_secs(12)).await?;
        }

        // Provision `superadmin`, `kyc_admin`, `support_admin` roles & `kyc_bob` sub-admin via 2-of-3 multisig
        let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes())?;
        let http = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .build()?;
        let (esk, hs_req) = ClientPfsSession::initiate("showcase-boot-hs")
            .map_err(|e| anyhow::anyhow!(e))?;
        let hs_resp: HandshakeResponse = http
            .post(format!("{}/auth/v1/pki/handshake", endpoints[0]))
            .json(&hs_req)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let pfs = ClientPfsSession::complete(
            SHOWCASE_PLATFORM,
            esk,
            &hs_req,
            &hs_resp,
            &peers[0].ed25519_pubkey,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        let exp = current_ms() + 120_000;
        let (super_role_sec, super_role_pub) =
            generate_x25519_keypair().map_err(|e| anyhow::anyhow!(e))?;
        let (kyc_role_sec, kyc_role_pub) =
            generate_x25519_keypair().map_err(|e| anyhow::anyhow!(e))?;
        let (_, support_role_pub) =
            generate_x25519_keypair().map_err(|e| anyhow::anyhow!(e))?;

        let mut super_wrapped = BTreeMap::new();
        for (aid, seed) in [
            ("superadmin-1", &s1_seed),
            ("superadmin-2", &s2_seed),
            ("superadmin-3", &s3_seed),
        ] {
            let (_, x_pub) = derive_admin_x25519_keypair_from_seed(seed);
            super_wrapped.insert(
                aid.to_string(),
                seal_role_secret_for_admin("superadmin", 1, aid, &super_role_sec, &x_pub)?,
            );
        }

        let mut sup_cert = UpsertAdminRoleCert {
            role_name: "superadmin".into(),
            permissions: vec!["*".into()],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(super_role_pub),
            wrapped_for_superadmin_role: None,
            wrapped_for_admins: super_wrapped,
            reason: "Bootstrap superadmin role key".into(),
            nonce: "boot-role-super".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        sup_cert
            .approvals
            .push(op1.sign_upsert_admin_role_cert(&sup_cert));
        sup_cert
            .approvals
            .push(op2.sign_upsert_admin_role_cert(&sup_cert));
        pfs_post(&http, &pfs, &endpoints[0], "/admin/v1/rbac/roles/upsert", &serde_json::json!({ "cert": sup_cert })).await?;

        let kyc_for_super = seal_subrole_secret_for_superadmin_role(
            "kyc_admin",
            1,
            1,
            &kyc_role_sec,
            &super_role_pub,
        )?;
        let mut kyc_cert = UpsertAdminRoleCert {
            role_name: "kyc_admin".into(),
            permissions: vec![
                "kyc:read".into(),
                "kyc:approve".into(),
                "kyc:decrypt".into(),
                "ops:metrics".into(),
            ],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(kyc_role_pub),
            wrapped_for_superadmin_role: Some(kyc_for_super),
            wrapped_for_admins: BTreeMap::new(),
            reason: "Bootstrap kyc_admin role key".into(),
            nonce: "boot-role-kyc".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        kyc_cert
            .approvals
            .push(op1.sign_upsert_admin_role_cert(&kyc_cert));
        kyc_cert
            .approvals
            .push(op3.sign_upsert_admin_role_cert(&kyc_cert));
        pfs_post(&http, &pfs, &endpoints[1], "/admin/v1/rbac/roles/upsert", &serde_json::json!({ "cert": kyc_cert })).await?;

        let mut s_cert = UpsertAdminRoleCert {
            role_name: "support_admin".into(),
            permissions: vec![
                "tickets:read".into(),
                "accounts:read".into(),
                "accounts:freeze".into(),
            ],
            key_epoch: 1,
            role_x25519_pubkey_hex: hex::encode(support_role_pub),
            wrapped_for_superadmin_role: None,
            wrapped_for_admins: BTreeMap::new(),
            reason: "Bootstrap support_admin role".into(),
            nonce: "boot-role-support".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        s_cert
            .approvals
            .push(op2.sign_upsert_admin_role_cert(&s_cert));
        s_cert
            .approvals
            .push(op3.sign_upsert_admin_role_cert(&s_cert));
        pfs_post(&http, &pfs, &endpoints[2], "/admin/v1/rbac/roles/upsert", &serde_json::json!({ "cert": s_cert })).await?;

        let bob_seed = [0xB7u8; 32];
        let bob_gov = GovernanceAuthority::from_seed_bytes(&bob_seed)?;
        let bob_ed_hex = hex::encode(bob_gov.public_key_bytes());
        let (_, bob_x_pub) = derive_admin_x25519_keypair_from_seed(&bob_seed);
        let bob_x_hex = hex::encode(bob_x_pub);
        let bob_pop = hex::encode(bob_gov.sign_bytes(&canonical_admin_account_pop_bytes(
            "kyc_bob",
            &bob_ed_hex,
            &bob_x_hex,
        )));
        let mut bob_wrapped = BTreeMap::new();
        bob_wrapped.insert(
            "kyc_admin".to_string(),
            seal_role_secret_for_admin("kyc_admin", 1, "kyc_bob", &kyc_role_sec, &bob_x_pub)?,
        );
        let mut bob_cert = UpsertAdminAccountCert {
            admin_id: "kyc_bob".into(),
            label: "Bob (KYC & Support Sub-Admin)".into(),
            ed25519_pubkey_hex: bob_ed_hex,
            x25519_pubkey_hex: bob_x_hex,
            admin_pop_sig_hex: bob_pop,
            roles: vec!["kyc_admin".into(), "support_admin".into()],
            direct_permissions: Vec::new(),
            max_decrypt_grants_per_min: Some(15),
            wrapped_role_keys: bob_wrapped,
            reason: "Bootstrap kyc_bob sub-admin".into(),
            nonce: "boot-adm-bob".into(),
            expires_at_ms: exp,
            approvals: Vec::new(),
        };
        bob_cert
            .approvals
            .push(op1.sign_upsert_admin_account_cert(&bob_cert));
        bob_cert
            .approvals
            .push(op2.sign_upsert_admin_account_cert(&bob_cert));
        let bob_resp = pfs_post(
            &http,
            &pfs,
            &endpoints[0],
            "/admin/v1/rbac/admins/upsert",
            &serde_json::json!({ "cert": bob_cert }),
        )
        .await?;
        let boot_lsn = bob_resp["commit_lsn"].as_u64().unwrap_or(0);
        for h in &handles {
            h.bft.db().wait_for_lsn(boot_lsn, Duration::from_secs(5)).await?;
        }

        let bundle = ShowcaseConnectionBundle {
            platform: SHOWCASE_PLATFORM.to_string(),
            ca_pem: ca.ca_pem().to_string(),
            endpoints,
            roster_pubkeys,
            superadmin_threshold: policy.threshold,
            superadmin_pubkeys: policy.operator_pubkeys.iter().map(hex::encode).collect(),
            demo_superadmin_1_seed_hex: hex::encode(s1_seed),
            demo_superadmin_2_seed_hex: hex::encode(s2_seed),
            demo_superadmin_3_seed_hex: hex::encode(s3_seed),
            demo_kyc_bob_admin_id: "kyc_bob".to_string(),
            demo_kyc_bob_seed_hex: hex::encode(bob_seed),
        };
        Ok(Self { bundle, handles })
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        for h in &mut self.handles {
            h.graceful_shutdown().await?;
        }
        Ok(())
    }
}

async fn pfs_post(
    http: &reqwest::Client,
    pfs: &ClientPfsSession,
    base: &str,
    path: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value> {
    let plain = serde_json::to_vec(payload)?;
    let enc = pfs
        .encrypt_request("POST", path, None, &plain)
        .map_err(|e| anyhow::anyhow!(e))?;
    let resp = http
        .post(format!("{base}{path}"))
        .header(HDR_ENVELOPE_TICKET, &enc.ticket_hex)
        .header(HDR_ENVELOPE_NONCE, enc.nonce_hex.as_deref().unwrap_or(""))
        .body(enc.ciphertext_body)
        .send()
        .await?;
    let status = resp.status();
    let nonce = resp
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ct = resp.bytes().await?;
    let dec = pfs
        .decrypt_response(status.as_u16(), &nonce, &ct)
        .map_err(|e| anyhow::anyhow!(e))?;
    if !status.is_success() {
        anyhow::bail!(
            "Bootstrap POST {path} failed ({status}): {}",
            String::from_utf8_lossy(&dec)
        );
    }
    Ok(serde_json::from_slice(&dec)?)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn current_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
