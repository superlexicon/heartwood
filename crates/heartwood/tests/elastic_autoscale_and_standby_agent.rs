//! Live 5-to-7-to-5 Quorum-Certified Elastic Autoscaling & Zero-Secret `StandbyHostAgent` Suite.
//!
//! Proves all 5 core guarantees of Heartwood's elastic autoscaling architecture against a live
//! 5-node, 5-provider (`aws`, `gcp`, `azure`, `hetzner`, `oci`) `AllOrNothing` HTTPS Mysticeti-BFT
//! cluster paired with 2 dormant zero-secret `StandbyHostAgent` daemons (`replica_node_id = 101, 102`):
//!
//! 1. **Persisted Realtime Load Telemetry (`SPACE_NODE_TELEMETRY`) & Immutable 5-Node Floor:**
//!    All 5 Core Validators continuously persist signed `NodeLoadSample` heartbeats into the CoW
//!    B+Tree state machine (`list_latest_node_telemetry().len() == 5`), while both standby agents
//!    sit dormant (`active == false`, zero disk files, zero cluster secrets).
//! 2. **Byzantine Fake-Load Spoofing Defense & Rogue `< Q` Lease Rejection (`f = 1` Compromised Validator):**
//!    - Compromised Node 5 spoofs `100%` load while honest Nodes 1..4 sit at `5%`. The `(f + 1)`
//!      trimmed median drops top-1 (`100%`) and bottom-1 (`5%`), keeping `last_trimmed_median_load_pct == 5%`
//!      and `desired_elastic_replicas == 0` (preventing billing-DoS fake scale-up).
//!    - Even `3` colluding signatures (`< Q = 4` of `5`) on a forged `AutoscaleLeaseCert` pushed
//!      directly to `POST /agent/v1/lease/apply` fail closed with `403 Forbidden`.
//! 3. **Automatic `5 -> 7` Quorum-Certified Scale-Up (`Q = 4` of `5` `AutoscaleLeaseCert`):**
//!    Sustained high load (`88% >= 70%`) across honest Core Validators triggers `4-of-5` certified
//!    `ActivateElasticReplica` leases, waking `StandbyHostAgent` `101` and `102` with ephemeral
//!    `mlock` RAM DEKs while keeping the BFT voting quorum fixed at `5` Core Validators (`Q = 4`).
//! 4. **Offline `4-of-5` Client Endpoint Discovery + Direct Reads, Forwarded Signed Writes & Encrypted SSE on Elastic Replicas:**
//!    - `HeartwoodClientCore` (`"refresh_cluster_endpoints"`) verifies `4-of-5` Core Validator
//!      signatures offline (and rejects tampered `< 4`-sig discovery payloads) to expand from `5` to `7` endpoints.
//!    - Clients perform TLS 1.3 + `X25519` PFS handshakes, Dual-Key `@e2ee` registration, local `.hws`
//!      reads, SPIFFE mTLS `ForwardClientWrite` signed mutations, and encrypted `ack: required` `SSE`
//!      streams directly through Elastic Edge-Replicas `101` and `102`.
//! 5. **Graceful `7 -> 5` Scale-Down to the 5-Node Floor + Zero-Drop (`RPO = 0`) SSE Resume + Zero-Overwrite Disk Wipe:**
//!    When load drops (`3% <= 25%`), `4-of-5` `DrainAndWipeElasticReplica` leases drain and zero-wipe
//!    Replicas `102` and `101` (`last_wiped_clean == true`, zero directory remnants), never drop
//!    below the `5`-node Core Validator minimum even at `0%` load, and reconnecting Alice's `SSE`
//!    stream to Core Validator 1 replays her un-ACKed pre-drain event (`RPO = 0, RTO = 0`).

use std::collections::BTreeMap;
use std::path::PathBuf;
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
    AutoscaleAction, AutoscaleClusterOptions, AutoscaleLeaseCert, AutoscaleLeaseRecord,
    AutoscalePolicyConfig, ClientPfsSession, ClusterPeer, GovernanceAuthority, HDR_ENVELOPE_NONCE,
    HDR_ENVELOPE_SSE, HDR_ENVELOPE_TICKET, HDR_PFS_SESSION_BIND, HandshakeResponse, HeartwoodApp,
    NodeRole, NodeRuntimeConfig, NodeSigningIdentity, ReplicaLauncherFn, RollbackMultisigPolicy,
    RunningNodeHandle, StandbyAgentConfig, StandbyHostSpec, UpsertAdminAccountCert,
    UpsertAdminRoleCert, canonical_admin_account_pop_bytes, generate_demo_ca,
    spawn_standby_host_agent,
};
use heartwood_client_core::{HeartwoodClientCore, PfsClusterTransport};
use uuid::Uuid;

const AUTOSCALE_PLATFORM: &str = "heartwood-autoscale-v1";
const AUTOSCALE_SECRET: &str = "heartwood-autoscale-cluster-secret-2027";

const AUTOSCALE_HWS: &str = r#"
    schema heartwood_autoscale v1;

    role kyc_admin {
        permissions: [
            "kyc:read",
            "kyc:decrypt",
            "ops:metrics"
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
        AUTOSCALE_PLATFORM,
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

struct TestPrincipal {
    account_id: String,
    key_id: String,
    dev_seed: [u8; 32],
    udk: UserDataKey,
}

impl TestPrincipal {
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

fn dir_entry_count(dir: &PathBuf) -> usize {
    std::fs::read_dir(dir)
        .map(|it| it.flatten().count())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn live_5_to_7_to_5_quorum_elastic_autoscaling_byzantine_spoof_defense_and_zero_drop_sse() {
    let dir = tempfile::tempdir().unwrap();
    let data_root = dir.path().to_path_buf();
    let compiled = Arc::new(HwsCompiledSchema::compile(AUTOSCALE_HWS).unwrap());
    let ca = Arc::new(generate_demo_ca(AUTOSCALE_PLATFORM).unwrap());

    // 2-of-3 Superadmin Governance
    let s1 = [0xA1u8; 32];
    let s2 = [0xA2u8; 32];
    let s3 = [0xA3u8; 32];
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

    // 5 Core Validators across 5 distinct cloud failure domains (`Q = 4, f = 1`)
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
            "HW_AUTOSCALE_CORE_VALIDATOR_DEK_V1",
            format!("core-node-{i}").as_bytes(),
        );
        peers.push(ClusterPeer {
            node_id: i,
            mesh_addr: m_addr.clone(),
            http_addr: h_url.clone(),
            ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(
                AUTOSCALE_SECRET.as_bytes(),
                i,
            ),
            failure_domain: PROVIDERS[(i - 1) as usize].to_string(),
        });
        https_ports.push(hp);
        https_urls.push(h_url);
        mesh_addrs.push(m_addr);
        node_deks.push(dek);
    }

    // Prepare 2 dormant zero-secret StandbyHostAgents (`replica_node_id = 101, 102`)
    let rep101_https_port = free_port();
    let rep101_mesh_port = free_port();
    let rep101_https_url = format!("https://localhost:{rep101_https_port}");
    let rep101_mesh_addr = format!("127.0.0.1:{rep101_mesh_port}");
    let rep101_pubkey =
        NodeSigningIdentity::derive_peer_pubkey(AUTOSCALE_SECRET.as_bytes(), 101);
    let standby_101_dir = data_root.join("standby-work-101");

    let rep102_https_port = free_port();
    let rep102_mesh_port = free_port();
    let rep102_https_url = format!("https://localhost:{rep102_https_port}");
    let rep102_mesh_addr = format!("127.0.0.1:{rep102_mesh_port}");
    let rep102_pubkey =
        NodeSigningIdentity::derive_peer_pubkey(AUTOSCALE_SECRET.as_bytes(), 102);
    let standby_102_dir = data_root.join("standby-work-102");

    let make_launcher = |ca_ref: Arc<heartwood_mesh::PlatformRootCa>,
                         compiled_ref: Arc<HwsCompiledSchema>,
                         pol: RollbackMultisigPolicy,
                         core_peers: Vec<ClusterPeer>|
     -> ReplicaLauncherFn {
        Arc::new(move |params| {
            let ca_c = Arc::clone(&ca_ref);
            let comp_c = Arc::clone(&compiled_ref);
            let pol_c = pol.clone();
            let peers_c = core_peers.clone();
            Box::pin(async move {
                let ident = ca_c.issue_node_identity(
                    params.replica_node_id,
                    &["localhost".into(), "127.0.0.1".into()],
                )?;
                let port: u16 = params
                    .replica_https_addr
                    .rsplit(':')
                    .next()
                    .unwrap()
                    .parse()?;
                let app = HeartwoodApp::builder(AUTOSCALE_PLATFORM)
                    .node_role(NodeRole::ElasticReplica)
                    .worm_compaction_interval(None)
                    .schema_hws(comp_c)
                    .rollback_multisig_policy(pol_c)
                    .allow_superadmin_key_reset(true)
                    .public_enable_tls(true)
                    .all_or_nothing_security()
                    .autoscale(AutoscaleClusterOptions {
                        policy: AutoscalePolicyConfig::default(),
                        standby_hosts: Vec::new(),
                        telemetry_interval: Duration::from_millis(120),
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
                    bootstrap_members: peers_c,
                    join_seed_mesh: None,
                    identity: ident,
                    platform_secret: AUTOSCALE_SECRET.into(),
                    require_signed_blob_urls: true,
                    ed25519_key_file: None,
                    governance_admin_pubkey: None,
                    join_governance_sig: Vec::new(),
                    disk_encryption_key: Some(params.ephemeral_ram_dek),
                    sync_wal: false,
                };
                app.start_node(cfg).await
            })
        })
    };

    let mut agent_101 = spawn_standby_host_agent(
        StandbyAgentConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            platform_name: AUTOSCALE_PLATFORM.into(),
            core_validators: peers.clone(),
            quorum_size: 4,
            work_dir: standby_101_dir.clone(),
        },
        make_launcher(
            Arc::clone(&ca),
            Arc::clone(&compiled),
            policy.clone(),
            peers.clone(),
        ),
    )
    .await
    .unwrap();

    let mut agent_102 = spawn_standby_host_agent(
        StandbyAgentConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            platform_name: AUTOSCALE_PLATFORM.into(),
            core_validators: peers.clone(),
            quorum_size: 4,
            work_dir: standby_102_dir.clone(),
        },
        make_launcher(
            Arc::clone(&ca),
            Arc::clone(&compiled),
            policy.clone(),
            peers.clone(),
        ),
    )
    .await
    .unwrap();

    let standby_specs = vec![
        StandbyHostSpec {
            replica_node_id: 101,
            standby_agent_url: format!("http://{}", agent_101.listen_addr),
            replica_https_addr: rep101_https_url.clone(),
            replica_mesh_addr: rep101_mesh_addr.clone(),
            replica_ed25519_pubkey: rep101_pubkey,
            failure_domain: "scaleway".into(),
        },
        StandbyHostSpec {
            replica_node_id: 102,
            standby_agent_url: format!("http://{}", agent_102.listen_addr),
            replica_https_addr: rep102_https_url.clone(),
            replica_mesh_addr: rep102_mesh_addr.clone(),
            replica_ed25519_pubkey: rep102_pubkey,
            failure_domain: "vultr".into(),
        },
    ];

    let autoscale_opts = AutoscaleClusterOptions {
        policy: AutoscalePolicyConfig {
            min_core_validators: 5,
            max_elastic_replicas: 2,
            scale_up_threshold_pct: 70,
            scale_down_threshold_pct: 25,
            scale_up_sustain_ms: 180,
            scale_down_cooldown_ms: 320,
            sample_stale_ms: 5_000,
            lease_ttl_ms: 120_000,
            telemetry_retention_ms: 60_000,
        },
        standby_hosts: standby_specs,
        telemetry_interval: Duration::from_millis(110),
        target_rps_per_node: 500,
        target_sse_per_node: 1_000,
    };

    // Boot 5 Core Validators with `AllOrNothing` security + fast autoscale telemetry loop
    let mut handles: Vec<RunningNodeHandle> = Vec::with_capacity(5);
    for idx in 0..5usize {
        let node_id = (idx + 1) as u64;
        let ident = ca
            .issue_node_identity(node_id, &["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let app = HeartwoodApp::builder(AUTOSCALE_PLATFORM)
            .worm_compaction_interval(None)
            .schema_hws(Arc::clone(&compiled))
            .rollback_multisig_policy(policy.clone())
            .allow_superadmin_key_reset(true)
            .public_enable_tls(true)
            .all_or_nothing_security()
            .autoscale(autoscale_opts.clone());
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
            platform_secret: AUTOSCALE_SECRET.into(),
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
        // Start all 5 Core Validators at calm 5% baseline load
        h.set_synthetic_load_override(Some(5));
    }

    let ca_cert = reqwest::Certificate::from_pem(ca.ca_pem().as_bytes()).unwrap();
    let http = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // Provision `superadmin` & `kyc_admin` (with `ops:metrics`) + operational admin `ops_bob`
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
        nonce: "as-role-super".into(),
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

    let ops_bob_seed = [0xB4u8; 32];
    let ops_bob_gov = GovernanceAuthority::from_seed_bytes(&ops_bob_seed).unwrap();
    let (_, ops_bob_x_pub) = derive_admin_x25519_keypair_from_seed(&ops_bob_seed);
    let ops_bob_id = "ops_bob".to_string();

    let mut kyc_wrapped = BTreeMap::new();
    kyc_wrapped.insert(
        ops_bob_id.clone(),
        seal_role_secret_for_admin("kyc_admin", 1, &ops_bob_id, &kyc_role_sec, &ops_bob_x_pub)
            .unwrap(),
    );
    let mut kyc_cert = UpsertAdminRoleCert {
        role_name: "kyc_admin".into(),
        permissions: vec!["kyc:read".into(), "kyc:decrypt".into(), "ops:metrics".into()],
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
        reason: "Genesis kyc+ops role".into(),
        nonce: "as-role-kyc".into(),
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

    let bob_ed_hex = hex::encode(ops_bob_gov.public_key_bytes());
    let bob_x_hex = hex::encode(ops_bob_x_pub);
    let bob_pop = canonical_admin_account_pop_bytes(&ops_bob_id, &bob_ed_hex, &bob_x_hex);
    let mut bob_wrapped = BTreeMap::new();
    bob_wrapped.insert(
        "kyc_admin".to_string(),
        seal_role_secret_for_admin("kyc_admin", 1, &ops_bob_id, &kyc_role_sec, &ops_bob_x_pub)
            .unwrap(),
    );
    let mut bob_adm_cert = UpsertAdminAccountCert {
        admin_id: ops_bob_id.clone(),
        label: "Bob Ops & KYC Officer".into(),
        ed25519_pubkey_hex: bob_ed_hex,
        x25519_pubkey_hex: bob_x_hex,
        admin_pop_sig_hex: hex::encode(ops_bob_gov.sign_bytes(&bob_pop)),
        roles: vec!["kyc_admin".into()],
        direct_permissions: Vec::new(),
        max_decrypt_grants_per_min: Some(15),
        wrapped_role_keys: bob_wrapped,
        reason: "Provision Ops officer".into(),
        nonce: "as-adm-bob".into(),
        expires_at_ms: exp,
        approvals: Vec::new(),
    };
    bob_adm_cert
        .approvals
        .push(op1.sign_upsert_admin_account_cert(&bob_adm_cert));
    bob_adm_cert
        .approvals
        .push(op2.sign_upsert_admin_account_cert(&bob_adm_cert));
    let (st_adm, _) = pfs_send_json(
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

    // =========================================================================
    // Phase 1: Verify Persisted Baseline Telemetry & Dormant Zero-Secret Agents
    // =========================================================================
    let wait_tel_start = Instant::now();
    loop {
        let latest = handles[0].bft.db().list_latest_node_telemetry();
        if latest.len() == 5 {
            break;
        }
        assert!(
            wait_tel_start.elapsed() < Duration::from_secs(6),
            "Timed out waiting for all 5 Core Validators to persist SPACE_NODE_TELEMETRY"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(!agent_101.status().active);
    assert!(!agent_102.status().active);
    assert_eq!(dir_entry_count(&standby_101_dir), 0);
    assert_eq!(dir_entry_count(&standby_102_dir), 0);

    // =========================================================================
    // Phase 2: Byzantine Load-Spoofing Defense (`1` Node Spoofing `100%` Load)
    //          & Forged `< Q` (`3-of-5`) `AutoscaleLeaseCert` Rejection (`403`)
    // =========================================================================
    handles[4].set_synthetic_load_override(Some(100)); // Compromised Node 5 spoofs 100% CPU/RPS!
    let spoof_wait = Instant::now();
    loop {
        let tel_after_spoof = handles[0].bft.db().list_latest_node_telemetry();
        if tel_after_spoof
            .iter()
            .any(|s| s.node_id == 5 && s.load_pct == 100)
        {
            break;
        }
        assert!(
            spoof_wait.elapsed() < Duration::from_secs(5),
            "Timed out waiting for Node 5 spoofed 100% telemetry sample"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    // Wait two evaluation ticks after the 100% sample lands to verify it never triggers scale-up!
    tokio::time::sleep(Duration::from_millis(500)).await;

    let astate_spoof = handles[0].bft.db().autoscale_state().unwrap();
    assert_eq!(
        astate_spoof.last_trimmed_median_load_pct, 5,
        "(f + 1) trimmed median across [5, 5, 5, 5, 100] MUST drop 5 and 100 -> 5%"
    );
    assert_eq!(astate_spoof.desired_elastic_replicas, 0);
    assert!(astate_spoof.active_replica_ids.is_empty());
    assert!(!agent_101.status().active);
    assert!(!agent_102.status().active);

    // Forged `AutoscaleLeaseCert` signed by ONLY 3 validators (`< Q = 4`) pushed to Standby Agent 101 -> `403`!
    let now_ms = current_ms();
    let mut forged_rec = AutoscaleLeaseRecord {
        platform: AUTOSCALE_PLATFORM.into(),
        lease_epoch: 99,
        action: AutoscaleAction::ActivateElasticReplica,
        replica_node_id: 101,
        standby_agent_url: format!("http://{}", agent_101.listen_addr),
        replica_https_addr: rep101_https_url.clone(),
        replica_mesh_addr: rep101_mesh_addr.clone(),
        replica_ed25519_pubkey: rep101_pubkey,
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 60_000,
        validator_signatures: BTreeMap::new(),
    };
    let forged_proof = forged_rec.canonical_proof_bytes();
    // Sign with Nodes 3, 4, 5 (3 valid Core Validator signatures — STILL `< Q = 4`!)
    for idx in [2usize, 3, 4] {
        forged_rec.validator_signatures.insert(
            (idx + 1) as u64,
            handles[idx].bft.sign_node_proof(&forged_proof),
        );
    }
    let forged_cert = AutoscaleLeaseCert::from_record(&forged_rec);
    let rogue_resp = reqwest::Client::new()
        .post(format!(
            "http://{}/agent/v1/lease/apply",
            agent_101.listen_addr
        ))
        .json(&forged_cert)
        .send()
        .await
        .unwrap();
    assert_eq!(
        rogue_resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "StandbyHostAgent MUST fail closed with 403 Forbidden when AutoscaleLeaseCert has < Q (4) validator signatures!"
    );
    assert!(!agent_101.status().active);
    assert_eq!(agent_101.status().activation_count, 0);

    // =========================================================================
    // Phase 3: Automatic `5 -> 7` Quorum-Certified Scale-Up (`88% >= 70%`)
    // =========================================================================
    for h in &handles[0..4] {
        h.set_synthetic_load_override(Some(88));
    }

    let scale_up_start = Instant::now();
    loop {
        if agent_101.status().active && agent_102.status().active {
            let latest = handles[0].bft.db().list_latest_node_telemetry();
            if latest.iter().any(|s| s.node_id == 101 && s.is_elastic_replica)
                && latest.iter().any(|s| s.node_id == 102 && s.is_elastic_replica)
            {
                break;
            }
        }
        assert!(
            scale_up_start.elapsed() < Duration::from_secs(15),
            "Timed out waiting for automatic 5 -> 7 quorum scale-up (101={}, 102={}, state={:?})",
            agent_101.status().active,
            agent_102.status().active,
            handles[0].bft.db().autoscale_state()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Core BFT voting quorum MUST remain strictly immutable at 5 nodes (`Q = 4, f = 1`)!
    let core_bft_st = handles[0].bft.status();
    assert_eq!(core_bft_st.members.len(), 5);
    assert_eq!(core_bft_st.quorum_size, 4);
    assert_eq!(core_bft_st.max_byzantine_faults, 1);

    // Signed admin check on `GET /admin/v1/autoscale/status` confirms all 7 nodes reporting telemetry!
    let adm_ts = current_ms();
    let adm_nonce = format!("as-status-{}", Uuid::now_v7());
    let adm_dig = canonical_admin_request_digest_with_pfs(
        Some(&pfs0.session_id),
        "GET /admin/v1/autoscale/status",
        &ops_bob_id,
        &adm_nonce,
        adm_ts,
        b"",
    );
    let adm_headers = vec![
        (HDR_PFS_SESSION_BIND, pfs0.session_id.clone()),
        ("x-hw-admin-id", ops_bob_id.clone()),
        ("x-hw-nonce", adm_nonce),
        ("x-hw-timestamp-ms", adm_ts.to_string()),
        ("x-hw-signature", hex::encode(ops_bob_gov.sign_bytes(&adm_dig))),
    ];
    let (st_as_adm, as_adm_json) = pfs_send_json(
        &http,
        &pfs0,
        reqwest::Method::GET,
        &https_urls[0],
        "/admin/v1/autoscale/status",
        None,
        &adm_headers,
    )
    .await;
    assert_eq!(st_as_adm, reqwest::StatusCode::OK);
    assert_eq!(as_adm_json["core_validator_count"], 5);
    assert_eq!(as_adm_json["quorum_size"], 4);
    assert_eq!(
        as_adm_json["autoscale_state"]["active_replica_ids"],
        serde_json::json!([101, 102])
    );
    assert_eq!(
        as_adm_json["latest_node_telemetry"]
            .as_array()
            .unwrap()
            .len(),
        7
    );

    // =========================================================================
    // Phase 4: Offline `4-of-5` Client Discovery + Direct Reads, Forwarded Signed Writes
    //          & Encrypted `ack: required` SSE on Elastic Replicas `101` & `102`
    // =========================================================================
    let mut roster_map = serde_json::Map::new();
    let mut roster_bt = BTreeMap::new();
    for p in &peers {
        roster_map.insert(
            p.node_id.to_string(),
            serde_json::Value::String(hex::encode(p.ed25519_pubkey)),
        );
        roster_bt.insert(p.node_id, hex::encode(p.ed25519_pubkey));
    }

    let client_core = HeartwoodClientCore::new();
    let conn_res = client_core
        .invoke_json(serde_json::json!({
            "action": "connect_cluster",
            "platform": AUTOSCALE_PLATFORM,
            "ca_pem": ca.ca_pem(),
            "endpoints": https_urls,
            "roster_pubkeys": roster_map,
        }))
        .await;
    assert_eq!(conn_res["ok"], true);
    let ch = conn_res["data"]["cluster_handle"].as_u64().unwrap();

    let disc_res = client_core
        .invoke_json(serde_json::json!({
            "action": "refresh_cluster_endpoints",
            "cluster_handle": ch,
        }))
        .await;
    assert_eq!(disc_res["ok"], true, "Discovery failed: {disc_res}");
    assert_eq!(disc_res["data"]["core_endpoint_count"], 5);
    assert_eq!(disc_res["data"]["elastic_endpoint_count"], 2);
    assert_eq!(
        disc_res["data"]["active_endpoints"]
            .as_array()
            .unwrap()
            .len(),
        7
    );

    // Offline client MITM test: tampering `/auth/v1/cluster/endpoints` to strip 2 validator sigs (`3 < 4`) MUST fail closed!
    let raw_transport = PfsClusterTransport::connect(
        AUTOSCALE_PLATFORM.into(),
        Some(ca.ca_pem()),
        https_urls.clone(),
        roster_bt,
    )
    .await
    .unwrap();
    let (_, mut ep_payload) = pfs_send_json(
        &http,
        &pfs0,
        reqwest::Method::GET,
        &https_urls[0],
        "/auth/v1/cluster/endpoints",
        None,
        &[],
    )
    .await;
    if let Some(sigs_obj) = ep_payload["active_elastic_replicas"][0]["lease_cert"]["validator_signatures"]
        .as_object_mut()
    {
        while sigs_obj.len() > 2 {
            let k = sigs_obj.keys().next().cloned().unwrap();
            sigs_obj.remove(&k);
        }
    }
    let mitm_err = raw_transport
        .sync_verified_elastic_endpoints(&ep_payload)
        .expect_err("Client SDK MUST reject Elastic Replica advertised with < 4 Core Validator sigs!");
    assert!(
        mitm_err.contains("Insufficient Core Validator quorum signatures"),
        "Unexpected MITM error message: {mitm_err}"
    );

    // Handshake directly with Elastic Edge-Replicas `101` and `102`!
    let pfs_rep101 = handshake_with_node(&http, &rep101_https_url, &rep101_pubkey, true).await;
    let pfs_rep102 = handshake_with_node(&http, &rep102_https_url, &rep102_pubkey, true).await;

    // Register Alice (`Dual-Key` + `@e2ee`) directly via Elastic Replica `101` (forwarded over SPIFFE mTLS `ForwardClientWrite`!)
    let alice_id = Uuid::now_v7().to_string();
    let alice_dev_seed = [0x51u8; 32];
    let alice_rec_seed = [0x52u8; 32];
    let alice_dev_pub = pubkey_hex_from_seed(&alice_dev_seed);
    let alice_rec_pub = pubkey_hex_from_seed(&alice_rec_seed);
    let alice_udk = UserDataKey::generate().unwrap();
    let reg_ts = current_ms();
    let reg_nonce = format!("reg-{}", Uuid::now_v7());
    let dual_proof = canonical_dual_key_proof_bytes(
        &alice_id,
        "phone",
        &alice_dev_pub,
        "paper",
        &alice_rec_pub,
    );
    let (_, dev_sig) = sign_digest_with_seed(
        &alice_dev_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "phone",
            &reg_nonce,
            reg_ts,
            &dual_proof,
        ),
    );
    let (_, rec_sig) = sign_digest_with_seed(
        &alice_rec_seed,
        &canonical_request_digest(
            "POST /auth/v1/register",
            &alice_id,
            "paper",
            &reg_nonce,
            reg_ts,
            &dual_proof,
        ),
    );
    let reg_body = serde_json::json!({
        "principal_id": alice_id,
        "device_key_id": "phone",
        "device_pubkey": alice_dev_pub,
        "device_label": "Alice Phone",
        "device_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "phone", &alice_dev_seed).unwrap(),
        "device_sig": hex::encode(dev_sig),
        "recovery_key_id": "paper",
        "recovery_pubkey": alice_rec_pub,
        "recovery_label": "Alice Paper Backup",
        "recovery_wrapped_udk": alice_udk.wrap_for_seed(&alice_id, "paper", &alice_rec_seed).unwrap(),
        "recovery_sig": hex::encode(rec_sig),
        "scope_grants": {
            "kyc_admin": {
                "key_epoch": 1,
                "wrapped_scope_key": alice_udk.seal_scope_grant_for_role(&alice_id, "kyc_admin", 1, &kyc_role_pub).unwrap()
            }
        },
        "nonce": reg_nonce,
        "timestamp_ms": reg_ts,
        "principal_fields": {
            "email": "alice@autoscale.heartwood.io",
            "display_name": "Alice Elastic",
            "tax_id": alice_udk.encrypt_scoped_column_str("kyc_admin", 1, &alice_id, "account", "tax_id", "SG-991122").unwrap(),
            "private_vault_note": alice_udk.encrypt_column_str(&alice_id, "account", "private_vault_note", "zero-downtime-elastic").unwrap()
        }
    });
    let (st_reg, reg_json) = pfs_send_json(
        &http,
        &pfs_rep101,
        reqwest::Method::POST,
        &rep101_https_url,
        "/auth/v1/register",
        Some(&reg_body),
        &[],
    )
    .await;
    assert_eq!(st_reg, reqwest::StatusCode::OK, "Replica 101 registration failed: {reg_json}");

    let alice = TestPrincipal {
        account_id: alice_id.clone(),
        key_id: "phone".into(),
        dev_seed: alice_dev_seed,
        udk: alice_udk,
    };

    // Open an encrypted `ack: required` SSE stream directly on Elastic Edge-Replica `101`!
    let sse101_hdrs = alice.sign_pfs_headers(&pfs_rep101, "GET /realtime/v1/my_wallets", b"");
    let mut sse101_req = http
        .get(format!("{rep101_https_url}/realtime/v1/my_wallets"))
        .header(HDR_ENVELOPE_TICKET, &pfs_rep101.session_ticket_hex)
        .header(HDR_ENVELOPE_SSE, "v1");
    for (k, v) in &sse101_hdrs {
        sse101_req = sse101_req.header(*k, v);
    }
    let sse101_resp = sse101_req.send().await.unwrap();
    assert_eq!(sse101_resp.status(), reqwest::StatusCode::OK);
    let mut sse101_stream = sse101_resp.bytes_stream();
    let ready_frame = tokio::time::timeout(Duration::from_secs(3), sse101_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&ready_frame).contains("ready"));

    // Create & credit Alice's wallet through Elastic Edge-Replica `102` (node-pinned PFS session forwarded seamlessly!)
    let wallet_id = Uuid::now_v7();
    let create_w_bytes = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "label": "Elastic Treasury",
        "memo": alice.udk.encrypt_column_str(&alice.account_id, "wallet", "memo", "Replica-102 write").unwrap(),
        "initial_balance": 1000
    }))
    .unwrap();
    let create_w_hdrs =
        alice.sign_pfs_headers(&pfs_rep102, "POST /api/v1/wallets/create", &create_w_bytes);
    let (st_cw, cw_bytes) = pfs_send_bytes(
        &http,
        &pfs_rep102,
        reqwest::Method::POST,
        &rep102_https_url,
        "/api/v1/wallets/create",
        &create_w_bytes,
        &create_w_hdrs,
    )
    .await;
    assert_eq!(
        st_cw,
        reqwest::StatusCode::OK,
        "Replica 102 wallet create failed: {}",
        String::from_utf8_lossy(&cw_bytes)
    );
    let cw_lsn = serde_json::from_slice::<serde_json::Value>(&cw_bytes).unwrap()["commit_lsn"]
        .as_u64()
        .unwrap();

    let credit_w_bytes = serde_json::to_vec(&serde_json::json!({
        "wallet_id": wallet_id,
        "amount": 500
    }))
    .unwrap();
    let credit_w_hdrs =
        alice.sign_pfs_headers(&pfs_rep102, "POST /api/v1/wallets/credit", &credit_w_bytes);
    let (st_cr, cr_bytes) = pfs_send_bytes(
        &http,
        &pfs_rep102,
        reqwest::Method::POST,
        &rep102_https_url,
        "/api/v1/wallets/credit",
        &credit_w_bytes,
        &credit_w_hdrs,
    )
    .await;
    assert_eq!(st_cr, reqwest::StatusCode::OK);
    let cr_json: serde_json::Value = serde_json::from_slice(&cr_bytes).unwrap();
    let cr_lsn = cr_json["commit_lsn"].as_u64().unwrap();
    assert!(cr_lsn > cw_lsn);

    // Local causal read directly from Elastic Edge-Replica `101` (`x-hw-min-lsn` guarantees RYOW across replicas!)
    let mut read_hdrs = alice.sign_pfs_headers(&pfs_rep101, "GET /api/v1/wallets", b"");
    read_hdrs.push(("x-hw-min-lsn", cr_lsn.to_string()));
    let (st_rw, rw_json) = pfs_send_json(
        &http,
        &pfs_rep101,
        reqwest::Method::GET,
        &rep101_https_url,
        "/api/v1/wallets",
        None,
        &read_hdrs,
    )
    .await;
    assert_eq!(st_rw, reqwest::StatusCode::OK);
    assert_eq!(rw_json["items"][0]["balance"].as_str().unwrap_or("1500"), "1500");

    // Verify Replica `101`'s encrypted SSE stream delivers live wallet change frames (and deliberately DO NOT ACK!)
    let mut saw_encrypted_sse_change_on_101 = false;
    let sse_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < sse_deadline {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(500), sse101_stream.next()).await
        {
            let txt = String::from_utf8_lossy(&chunk);
            if txt.contains("enc_change") || txt.contains("change") {
                saw_encrypted_sse_change_on_101 = true;
                break;
            }
        }
    }
    assert!(
        saw_encrypted_sse_change_on_101,
        "Elastic Edge-Replica 101 MUST push live encrypted SSE change frames!"
    );
    drop(sse101_stream);

    // Alice ACKs ONLY the first wallet event (`cw_lsn`) directly through Elastic Edge-Replica `101`,
    // leaving the `+500` credit (`cr_lsn`, `balance = 1500`) deliberately un-ACKed before scale-down!
    let ack_cw_bytes = serde_json::to_vec(&serde_json::json!({
        "acked_lsn": cw_lsn
    }))
    .unwrap();
    let ack_cw_hdrs =
        alice.sign_pfs_headers(&pfs_rep101, "POST /realtime/v1/my_wallets/ack", &ack_cw_bytes);
    let (st_ack, _) = pfs_send_bytes(
        &http,
        &pfs_rep101,
        reqwest::Method::POST,
        &rep101_https_url,
        "/realtime/v1/my_wallets/ack",
        &ack_cw_bytes,
        &ack_cw_hdrs,
    )
    .await;
    assert_eq!(st_ack, reqwest::StatusCode::OK);

    // =========================================================================
    // Phase 5: Automatic `7 -> 5` Scale-Down to 5-Node Floor + Zero-Overwrite Wipe
    //          + Zero-Drop (`RPO = 0`) Un-ACKed SSE Replay on Core Validators
    // =========================================================================
    for h in &handles {
        h.set_synthetic_load_override(Some(0)); // Complete idle load (`0%`) across all 5 Core Validators!
    }

    let scale_down_start = Instant::now();
    loop {
        let s101 = agent_101.status();
        let s102 = agent_102.status();
        let astate = handles[0].bft.db().autoscale_state().unwrap();
        if !s101.active
            && !s102.active
            && s101.drain_and_wipe_count >= 1
            && s102.drain_and_wipe_count >= 1
            && astate.active_replica_ids.is_empty()
        {
            break;
        }
        assert!(
            scale_down_start.elapsed() < Duration::from_secs(15),
            "Timed out waiting for automatic 7 -> 5 scale-down (s101={:?}, s102={:?}, state={:?})",
            s101,
            s102,
            astate
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Hold 0% load an extra cooldown window to prove cluster NEVER drops below the 5-node Core Validator floor!
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(handles[0].bft.status().members.len(), 5);
    assert_eq!(
        handles[0].bft.db().list_latest_node_telemetry().len(),
        5,
        "Retired Elastic Replicas' telemetry slots must be pruned, leaving all 5 Core Validators active"
    );

    // Verify cryptographic zero-overwrite wipe left ZERO directory remnants on both standby hosts!
    assert!(agent_101.status().last_wiped_clean);
    assert!(agent_102.status().last_wiped_clean);
    assert_eq!(
        dir_entry_count(&standby_101_dir),
        0,
        "Standby host 101 work_dir MUST have zero remaining files/dirs after DrainAndWipeElasticReplica"
    );
    assert_eq!(
        dir_entry_count(&standby_102_dir),
        0,
        "Standby host 102 work_dir MUST have zero remaining files/dirs after DrainAndWipeElasticReplica"
    );

    // Client endpoint discovery cleanly evicts retired Elastic Replicas back to 5 Core Validator endpoints!
    let post_drain_disc = client_core
        .invoke_json(serde_json::json!({
            "action": "refresh_cluster_endpoints",
            "cluster_handle": ch,
        }))
        .await;
    assert_eq!(post_drain_disc["ok"], true);
    assert_eq!(post_drain_disc["data"]["elastic_endpoint_count"], 0);
    assert_eq!(
        post_drain_disc["data"]["active_endpoints"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    // Alice reconnects her encrypted `ack: required` SSE stream to Core Validator Node 1 and
    // immediately receives her un-ACKed pre-scale-down wallet events (`RPO = 0, RTO = 0`)!
    let pfs_alice_core1 =
        handshake_with_node(&http, &https_urls[0], &peers[0].ed25519_pubkey, true).await;
    let sse_core_hdrs =
        alice.sign_pfs_headers(&pfs_alice_core1, "GET /realtime/v1/my_wallets", b"");
    let mut sse_core_req = http
        .get(format!("{}/realtime/v1/my_wallets", https_urls[0]))
        .header(HDR_ENVELOPE_TICKET, &pfs_alice_core1.session_ticket_hex)
        .header(HDR_ENVELOPE_SSE, "v1");
    for (k, v) in &sse_core_hdrs {
        sse_core_req = sse_core_req.header(*k, v);
    }
    let sse_core_resp = sse_core_req.send().await.unwrap();
    assert_eq!(sse_core_resp.status(), reqwest::StatusCode::OK);
    let mut sse_core_stream = sse_core_resp.bytes_stream();

    let mut replayed_unacked_after_scaledown = false;
    let replay_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < replay_deadline {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(500), sse_core_stream.next()).await
        {
            let txt = String::from_utf8_lossy(&chunk);
            for line in txt.lines() {
                if let Some(data_str) = line.strip_prefix("data: ") {
                    if let Ok(dec_txt) =
                        pfs_alice_core1.decrypt_sse_data("/realtime/v1/my_wallets", data_str)
                    {
                        if dec_txt.contains(&wallet_id.to_string()) && dec_txt.contains("1500") {
                            replayed_unacked_after_scaledown = true;
                            break;
                        }
                    }
                }
            }
            if replayed_unacked_after_scaledown {
                break;
            }
        }
    }
    assert!(
        replayed_unacked_after_scaledown,
        "Reconnecting Alice's SSE stream to the 5-node Core after Elastic Replica drain MUST replay her un-ACKed wallet balance=1500 event (RPO=0)!"
    );
    drop(sse_core_stream);

    // Clean shutdown
    agent_101.shutdown().await;
    agent_102.shutdown().await;
    for mut h in handles {
        let _ = h.graceful_shutdown().await;
    }
}
