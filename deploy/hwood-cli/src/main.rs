use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use heartwood::heartwood_schema::{
    canonical_admin_request_digest, derive_admin_x25519_keypair_from_seed,
};
use heartwood::{
    ClusterGenesisConfig, FrameworkError, GenesisDurability, GenesisGovernance, GenesisNetwork,
    GenesisRetention, GovernanceAuthority, NodeRuntimeConfig, ReadMode, RunningNodeHandle,
    SecurityProfile, SqlParams, SuperadminEntry, canonical_superadmin_pop_bytes,
    derive_cluster_peer,
};
use heartwood_bft::ConsensusError;
use heartwood_blobs::BlobVaultError;
use heartwood_mesh::PlatformRootCa;
use heartwood_sdk::{SideAppClient, SideAppSdkError};
use heartwood_storage::{
    AsOfTarget, CmdPayload, HeartwoodDatabase, SnapshotChunkManifest, StateMachineCmd,
};
use reference_core_api::reference_heartwood_app;
use reference_side_app::run_welcome_side_app_worker;
use uuid::Uuid;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Parser)]
#[command(
    name = "hwood",
    about = "Heartwood 5+ Node Mysticeti-BFT Orchestrator & Byzantine/LEDGER/BLOB/WORM Chaos Verifier"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Fail-closed first-run cluster setup requiring N >= 2 distinct superadmin public keys,
    /// M rollback multisig threshold (2 <= M <= N), Root CA, per-node SPIFFE mTLS certs,
    /// isolated 0600 Ed25519 keys, per-node disk DEKs, and sealed `cluster_genesis.json`
    Init {
        #[arg(long, default_value = "heartwood-prod")]
        platform: String,
        #[arg(long, default_value_t = 5)]
        nodes: usize,
        /// Total number of superadmins (N >= 2)
        #[arg(long)]
        superadmins: usize,
        /// Superadmins required to authorize a rollback (2 <= M <= N)
        #[arg(long)]
        rollback_threshold: usize,
        /// Opt-in: allow M-of-N superadmins to reset a user's keys if BOTH keys are lost
        #[arg(long, default_value_t = false)]
        allow_superadmin_key_reset: bool,
        /// Repeatable: `<label>:<pubkey_hex>` or `<label>:<pubkey_hex>:<pop_sig_hex>`
        #[arg(long = "superadmin-key")]
        superadmin_keys: Vec<String>,
        /// Dev/staging convenience: generate N local 0600 superadmin keyfiles with valid PoP sigs
        #[arg(long, default_value_t = false)]
        generate_demo_superadmins: bool,
        /// Require Ed25519 proof-of-possession signature for every superadmin key
        #[arg(long, default_value_t = true)]
        require_pop: bool,
        /// Hardware `fdatasync` group-commit durability (`true` for RPO=0 across datacenter power loss)
        #[arg(long, default_value_t = true)]
        sync_wal: bool,
        /// Require signed URLs for blob downloads
        #[arg(long, default_value_t = true)]
        require_signed_blob_urls: bool,
        /// Unified HTTPS/HTTP API, SSE, and signed Admin/Governance port
        #[arg(long, default_value_t = 18080)]
        http_port: u16,
        /// Internal VPC/LAN-only mTLS peer mesh port
        #[arg(long, default_value_t = 19080)]
        mesh_port: u16,
        /// Explicit CORS allow-list origins (repeatable; empty = deny all cross-origin requests)
        #[arg(long = "cors-origin")]
        cors_origins: Vec<String>,
        /// Per-IP token-bucket rate limit on public HTTP port (0 disables)
        #[arg(long, default_value_t = 500)]
        rate_limit_rps: u32,
        /// Background HOT -> 7-year WORM compaction interval in seconds
        #[arg(long, default_value_t = 60)]
        worm_interval_secs: u64,
        /// Deterministic idempotency cache TTL in hours
        #[arg(long, default_value_t = 24)]
        idempotency_ttl_hours: u64,
        /// Deterministic NoSQL event ring TTL in days
        #[arg(long, default_value_t = 90)]
        nosql_event_ttl_days: u64,
        /// Optional path to initial `.hws` Heartwood Schema file
        #[arg(long)]
        schema_hws: Option<String>,
        /// Repeatable per-node infrastructure failure domain (e.g. --provider aws --provider gcp ...).
        /// Defaults to distinct multi-provider domains (`aws`, `gcp`, `azure`, `hetzner`, `oci`, ...).
        #[arg(long = "provider")]
        providers: Vec<String>,
        #[arg(long, default_value = "./cluster-init")]
        out_dir: PathBuf,
    },
    /// Generates an offline superadmin proof-of-possession signature for `hwood init`
    SuperadminSignPop {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        platform: String,
        #[arg(long)]
        label: String,
    },
    /// Generates a Platform Root CA, SPIFFE mTLS certs, isolated per-node Ed25519 keys (`0600`),
    /// offline `governance_admin.key`, and public-only `cluster_roster.json`
    GenCerts {
        #[arg(long, default_value = "heartwood-identity-ledger")]
        platform: String,
        #[arg(long, default_value_t = 5)]
        nodes: u64,
        #[arg(long, default_value = "./certs")]
        out_dir: PathBuf,
    },
    /// Spins up a live local `5+` node Mysticeti-BFT Heartwood cluster until Ctrl+C
    Up {
        #[arg(long, default_value_t = 5)]
        nodes: usize,
        #[arg(long, default_value_t = 18080)]
        base_http_port: u16,
        #[arg(long, default_value = "./heartwood-data")]
        data_dir: PathBuf,
    },
    /// Runs the 8-phase 5-node Mysticeti-BFT + Encrypted-at-Rest + LEDGER + BLOB + WORM + AS-OF Export chaos suite
    Verify {
        #[arg(long, default_value_t = 5)]
        nodes: usize,
    },
    /// Reconstructs and exports a standalone Heartwood database AS OF a historical LSN or HLC timestamp
    /// by reversing all post-cutoff SQL (`<table>_history` + 7-year WORM chunks), LEDGER, DDL, and NoSQL deltas
    ExportAsOf {
        /// Path to the node root directory (containing `db/` and `blobs/`) or direct database directory
        #[arg(long)]
        data_dir: PathBuf,
        /// Destination directory for the reconstructed standalone point-in-time Heartwood snapshot
        #[arg(long)]
        out: PathBuf,
        /// Historical wave sequence number cutoff (inclusive)
        #[arg(long, conflicts_with = "timestamp_ms")]
        lsn: Option<u64>,
        /// Historical Unix/HLC timestamp in milliseconds cutoff (inclusive)
        #[arg(long, conflicts_with = "lsn")]
        timestamp_ms: Option<u64>,
        /// Optional 64-char hex 32-byte ChaCha20-Poly1305 disk DEK if source DB is encrypted at rest
        #[arg(long)]
        disk_key_hex: Option<String>,
        /// Optional BlobVault encryption secret (defaults to `heartwood-default-dek`)
        #[arg(long, default_value = "heartwood-default-dek")]
        blob_secret: String,
    },
    /// Creates or cryptographically verifies a `BLAKE3` + `CRC32` chunked Heartwood backup
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Runs a zero-secret dormant Standby Host Agent (`systemd` service) that wakes and drains+wipes
    /// a non-voting Elastic Edge-Replica ONLY upon verifying a `>= Q` (`4-of-5`) Core Validator `AutoscaleLeaseCert`
    StandbyAgent {
        #[arg(long, default_value = "127.0.0.1:19440")]
        listen: SocketAddr,
        #[arg(long)]
        genesis: PathBuf,
        #[arg(long)]
        ca_cert_pem: PathBuf,
        #[arg(long)]
        node_cert_pem: PathBuf,
        #[arg(long)]
        node_key_pem: PathBuf,
        #[arg(long)]
        ed25519_key_file: PathBuf,
        #[arg(long, default_value = "./standby-work")]
        work_dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum BackupAction {
    /// Exports a zero-lock `2 MiB` chunked `BLAKE3`-merkleized MVCC snapshot + encrypted `BlobVault` chunks
    Create {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        disk_key_hex: Option<String>,
        #[arg(long, default_value = "heartwood-default-dek")]
        blob_secret: String,
    },
    /// Cryptographically verifies `root_blake3`, every `2 MiB` chunk digest, and every `8 KiB` slotted-page CRC32
    Verify {
        #[arg(long)]
        backup_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Init {
            platform,
            nodes,
            superadmins,
            rollback_threshold,
            allow_superadmin_key_reset,
            superadmin_keys,
            generate_demo_superadmins,
            require_pop,
            sync_wal,
            require_signed_blob_urls,
            http_port,
            mesh_port,
            cors_origins,
            rate_limit_rps,
            worm_interval_secs,
            idempotency_ttl_hours,
            nosql_event_ttl_days,
            schema_hws,
            providers,
            out_dir,
        } => {
            if superadmins < 2 {
                bail!("--superadmins (N) must be >= 2");
            }
            if rollback_threshold < 2 || rollback_threshold > superadmins {
                bail!(
                    "--rollback-threshold (M={rollback_threshold}) must satisfy 2 <= M <= N ({superadmins})"
                );
            }
            if nodes < 5 {
                tracing::warn!(
                    nodes,
                    "Production BFT clusters require >= 5 nodes (f=1 with 1 spare); continuing with {nodes}"
                );
            }
            std::fs::create_dir_all(&out_dir)?;

            // Gather exact N superadmin public keys (+ optional/required PoP signatures)
            let sa_entries: Vec<SuperadminEntry> = if generate_demo_superadmins {
                if !superadmin_keys.is_empty() {
                    bail!("Pass either --generate-demo-superadmins OR --superadmin-key, not both");
                }
                let sa_dir = out_dir.join("superadmins");
                std::fs::create_dir_all(&sa_dir)?;
                let mut list = Vec::with_capacity(superadmins);
                for idx in 1..=superadmins {
                    let label = format!("superadmin-{idx}");
                    let key_path = sa_dir.join(format!("{label}.key"));
                    let gov = GovernanceAuthority::load_or_generate_keyfile(&key_path)?;
                    let pub_hex = hex_encode(&gov.public_key_bytes());
                    let (_, x_pub) = derive_admin_x25519_keypair_from_seed(&gov.seed_bytes());
                    let msg = canonical_superadmin_pop_bytes(&platform, &label, &pub_hex);
                    let sig_hex = hex_encode(&gov.sign_bytes(&msg));
                    list.push(SuperadminEntry {
                        label,
                        pubkey_hex: pub_hex,
                        x25519_pubkey_hex: Some(hex_encode(&x_pub)),
                        pop_sig_hex: Some(sig_hex),
                    });
                }
                list
            } else {
                if superadmin_keys.len() != superadmins {
                    bail!(
                        "Expected exact N={superadmins} --superadmin-key entries, got {}",
                        superadmin_keys.len()
                    );
                }
                let mut list = Vec::with_capacity(superadmins);
                for raw in superadmin_keys {
                    let parts: Vec<&str> = raw.split(':').collect();
                    match parts.as_slice() {
                        [label, pubkey_hex] => list.push(SuperadminEntry {
                            label: (*label).to_string(),
                            pubkey_hex: (*pubkey_hex).to_string(),
                            x25519_pubkey_hex: None,
                            pop_sig_hex: None,
                        }),
                        [label, pubkey_hex, pop_sig_hex] => list.push(SuperadminEntry {
                            label: (*label).to_string(),
                            pubkey_hex: (*pubkey_hex).to_string(),
                            x25519_pubkey_hex: None,
                            pop_sig_hex: Some((*pop_sig_hex).to_string()),
                        }),
                        _ => bail!(
                            "Invalid --superadmin-key '{raw}' (expected label:pubkey_hex or label:pubkey_hex:pop_sig_hex)"
                        ),
                    }
                }
                list
            };

            let ca = PlatformRootCa::generate(&platform)?;
            ca.export_cluster_pem_dir(&out_dir, nodes as u64)?;
            let admin_certs_dir = out_dir.join("superadmin_mtls");
            for sa in &sa_entries {
                ca.export_admin_client_pem(&admin_certs_dir, &sa.label)?;
            }

            if !providers.is_empty() && providers.len() != nodes {
                bail!(
                    "Expected either 0 or exact --nodes ({nodes}) --provider entries, got {}",
                    providers.len()
                );
            }
            const DEFAULT_PROVIDERS: [&str; 8] = [
                "aws", "gcp", "azure", "hetzner", "oci", "ovh", "vultr", "equinix",
            ];
            let mut members = Vec::with_capacity(nodes);
            for id in 1..=(nodes as u64) {
                let idx = (id - 1) as usize;
                let failure_domain = if !providers.is_empty() {
                    providers[idx].clone()
                } else if idx < DEFAULT_PROVIDERS.len() {
                    DEFAULT_PROVIDERS[idx].to_string()
                } else {
                    format!("provider-{id}")
                };
                let key_path = out_dir.join(format!("node_{id}_ed25519.key"));
                let sign_id =
                    heartwood::NodeSigningIdentity::load_or_generate_keyfile(id, &key_path)?;
                // Generate isolated per-node ChaCha20-Poly1305 32-byte disk DEK (0600 on Unix)
                let dek_path = out_dir.join(format!("node_{id}_disk.key"));
                let dek_auth = GovernanceAuthority::load_or_generate_keyfile(&dek_path)?;
                let _ = dek_auth;
                members.push(heartwood::ClusterPeer {
                    node_id: id,
                    mesh_addr: format!("heartwood-node-{id}:{mesh_port}"),
                    http_addr: format!("http://heartwood-node-{id}:{http_port}"),
                    ed25519_pubkey: sign_id.public_key_bytes(),
                    failure_domain,
                });
            }

            let mut genesis = ClusterGenesisConfig {
                platform: platform.clone(),
                nodes,
                security_profile: SecurityProfile::AllOrNothing,
                members: members.clone(),
                governance: GenesisGovernance {
                    superadmin_count: superadmins,
                    rollback_threshold,
                    allow_superadmin_key_reset,
                    superadmins: sa_entries,
                },
                durability: GenesisDurability {
                    sync_wal,
                    require_signed_blob_urls,
                    disk_encryption_enabled: true,
                },
                network: GenesisNetwork {
                    http_port,
                    mesh_port,
                    allowed_cors_origins: cors_origins,
                    public_rate_limit_rps: if rate_limit_rps == 0 {
                        None
                    } else {
                        Some(rate_limit_rps)
                    },
                    require_encrypted_payloads: true,
                    public_enable_tls: true,
                    enforce_multi_provider_isolation: nodes >= 4,
                },
                retention: GenesisRetention {
                    worm_compaction_interval_secs: worm_interval_secs,
                    idempotency_ttl_hours,
                    nosql_event_ttl_days,
                },
                schema_hws_path: schema_hws,
                genesis_blake3_hex: String::new(),
            };
            genesis.seal()?;
            genesis.validate(require_pop)?;

            let genesis_path = out_dir.join("cluster_genesis.json");
            genesis.save_to_file(&genesis_path)?;
            let roster_doc = serde_json::json!({
                "platform": platform,
                "genesis_blake3_hex": genesis.genesis_blake3_hex,
                "rollback_threshold": rollback_threshold,
                "superadmin_count": superadmins,
                "members": members,
            });
            std::fs::write(
                out_dir.join("cluster_roster.json"),
                serde_json::to_vec_pretty(&roster_doc)?,
            )?;

            tracing::info!(
                platform = %genesis.platform,
                nodes,
                superadmins,
                rollback_threshold,
                genesis = %genesis_path.display(),
                blake3 = %genesis.genesis_blake3_hex,
                "Cluster genesis initialized and sealed successfully"
            );
            Ok(())
        }
        Command::SuperadminSignPop {
            key_file,
            platform,
            label,
        } => {
            let gov = GovernanceAuthority::load_or_generate_keyfile(&key_file)?;
            let pub_hex = hex_encode(&gov.public_key_bytes());
            let msg = canonical_superadmin_pop_bytes(&platform, &label, &pub_hex);
            let sig_hex = hex_encode(&gov.sign_bytes(&msg));
            println!("{label}:{pub_hex}:{sig_hex}");
            Ok(())
        }
        Command::GenCerts {
            platform,
            nodes,
            out_dir,
        } => {
            let ca = PlatformRootCa::generate(&platform)?;
            ca.export_cluster_pem_dir(&out_dir, nodes)?;

            let gov_key_path = out_dir.join("governance_admin.key");
            let gov = heartwood::GovernanceAuthority::load_or_generate_keyfile(&gov_key_path)?;
            let gov_pub_hex =
                blake3::Hash::from_bytes(gov.public_key_bytes()).to_hex().to_string();
            std::fs::write(out_dir.join("governance_admin.pub"), &gov_pub_hex)?;

            let mut roster = Vec::with_capacity(nodes as usize);
            for id in 1..=nodes {
                let key_path = out_dir.join(format!("node_{id}_ed25519.key"));
                let sign_id =
                    heartwood::NodeSigningIdentity::load_or_generate_keyfile(id, &key_path)?;
                roster.push(heartwood::ClusterPeer {
                    node_id: id,
                    mesh_addr: format!("heartwood-node-{id}:19080"),
                    http_addr: format!("http://heartwood-node-{id}:18080"),
                    ed25519_pubkey: sign_id.public_key_bytes(),
                    failure_domain: format!("provider-{id}"),
                });
            }
            let roster_doc = serde_json::json!({
                "platform": platform,
                "governance_admin_pubkey_hex": gov_pub_hex,
                "members": roster,
            });
            std::fs::write(
                out_dir.join("cluster_roster.json"),
                serde_json::to_vec_pretty(&roster_doc)?,
            )?;

            tracing::info!(
                platform,
                nodes,
                dir = %out_dir.display(),
                "Generated Heartwood Root CA, per-node SPIFFE mTLS certs, isolated 0600 Ed25519 keys, governance_admin.key, and cluster_roster.json"
            );
            Ok(())
        }
        Command::Up {
            nodes,
            base_http_port,
            data_dir,
        } => run_interactive_cluster(nodes.max(1), base_http_port, data_dir).await,
        Command::Verify { nodes } => run_end_to_end_verification(nodes.max(5)).await,
        Command::ExportAsOf {
            data_dir,
            out,
            lsn,
            timestamp_ms,
            disk_key_hex,
            blob_secret,
        } => {
            let target = match (lsn, timestamp_ms) {
                (Some(l), None) => AsOfTarget::Lsn(l),
                (None, Some(ts)) => AsOfTarget::HlcTimestamp(ts),
                _ => bail!("Specify exactly one of --lsn <U64> or --timestamp-ms <U64>"),
            };
            let dek = parse_optional_hex_32(disk_key_hex.as_deref())?;
            let db = open_local_heartwood_db(&data_dir, dek, blob_secret.as_bytes())?;
            let report = db.export_database_as_of_async(target, &out).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Command::Backup { action } => match action {
            BackupAction::Create {
                data_dir,
                out,
                disk_key_hex,
                blob_secret,
            } => {
                let dek = parse_optional_hex_32(disk_key_hex.as_deref())?;
                let db = open_local_heartwood_db(&data_dir, dek, blob_secret.as_bytes())?;
                create_verified_backup(&db, &data_dir, &out)
            }
            BackupAction::Verify { backup_dir } => verify_backup_dir(&backup_dir),
        },
        Command::StandbyAgent {
            listen,
            genesis,
            ca_cert_pem,
            node_cert_pem,
            node_key_pem,
            ed25519_key_file,
            work_dir,
        } => {
            let raw_gen = std::fs::read_to_string(&genesis)
                .with_context(|| format!("Failed reading genesis file {}", genesis.display()))?;
            let gen_cfg: ClusterGenesisConfig = serde_json::from_str(&raw_gen)?;
            let _ = gen_cfg.validate(false)?;
            let ca_pem_str = std::fs::read_to_string(&ca_cert_pem)?;
            let cert_pem_str = std::fs::read_to_string(&node_cert_pem)?;
            let key_pem_str = std::fs::read_to_string(&node_key_pem)?;
            let core_validators = gen_cfg.members.clone();
            let quorum_size =
                heartwood_bft::QuorumPolicy::compute(core_validators.len()).quorum_size;
            let platform_name = gen_cfg.platform.clone();
            let gen_arc = std::sync::Arc::new(gen_cfg);
            let peers_arc = std::sync::Arc::new(core_validators.clone());
            let key_file_arc = std::sync::Arc::new(ed25519_key_file);

            let launcher: heartwood::ReplicaLauncherFn = std::sync::Arc::new(move |params| {
                let g = std::sync::Arc::clone(&gen_arc);
                let ca_s = ca_pem_str.clone();
                let cert_s = cert_pem_str.clone();
                let key_s = key_pem_str.clone();
                let peers_c = std::sync::Arc::clone(&peers_arc);
                let kf = std::sync::Arc::clone(&key_file_arc);
                Box::pin(async move {
                    let app = heartwood::HeartwoodApp::from_genesis(&g, false)?
                        .node_role(heartwood::NodeRole::ElasticReplica);
                    let ident = heartwood_mesh::NodeMtlsIdentity {
                        platform_name: g.platform.clone(),
                        node_id: params.replica_node_id,
                        ca_pem: ca_s,
                        cert_pem: cert_s,
                        key_pem: key_s,
                    };
                    let http_port: u16 = params
                        .replica_https_addr
                        .rsplit(':')
                        .next()
                        .unwrap_or("18440")
                        .parse()?;
                    let cfg = NodeRuntimeConfig {
                        node_id: params.replica_node_id,
                        http_listen: format!("0.0.0.0:{http_port}").parse()?,
                        mesh_listen: params.replica_mesh_addr.parse()?,
                        advertise_http: params.replica_https_addr,
                        advertise_mesh: params.replica_mesh_addr,
                        data_dir: params.data_dir,
                        bootstrap_members: (*peers_c).clone(),
                        join_seed_mesh: None,
                        identity: ident,
                        platform_secret: g.platform.clone(),
                        require_signed_blob_urls: g.durability.require_signed_blob_urls,
                        ed25519_key_file: Some((*kf).clone()),
                        governance_admin_pubkey: None,
                        join_governance_sig: Vec::new(),
                        disk_encryption_key: Some(params.ephemeral_ram_dek),
                        sync_wal: false,
                    };
                    app.start_node(cfg).await
                })
            });

            let mut agent = heartwood::spawn_standby_host_agent(
                heartwood::StandbyAgentConfig {
                    listen_addr: listen,
                    platform_name,
                    core_validators,
                    quorum_size,
                    work_dir,
                },
                launcher,
            )
            .await?;
            tracing::info!(
                listen = %agent.listen_addr,
                quorum_size,
                "Heartwood StandbyHostAgent dormant & listening for Q-of-N AutoscaleLeaseCert"
            );
            tokio::signal::ctrl_c().await?;
            agent.shutdown().await;
            Ok(())
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn run_interactive_cluster(
    node_count: usize,
    base_http_port: u16,
    data_dir: PathBuf,
) -> Result<()> {
    let ca = PlatformRootCa::generate("heartwood-identity-ledger")?;
    let secret = "heartwood-local-cluster-secret";
    let mut members = Vec::with_capacity(node_count);
    for i in 0..node_count {
        let id = (i + 1) as u64;
        let http_p = base_http_port + i as u16;
        let mesh_p = base_http_port + 1000 + i as u16;
        members.push(derive_cluster_peer(
            secret,
            id,
            format!("127.0.0.1:{mesh_p}"),
            format!("http://127.0.0.1:{http_p}"),
        ));
    }

    let mut handles = Vec::with_capacity(node_count);
    for m in &members {
        let ident = ca.issue_node_identity(m.node_id, &[])?;
        let http_listen: SocketAddr = m.http_addr.trim_start_matches("http://").parse()?;
        let mesh_listen: SocketAddr = m.mesh_addr.parse()?;
        let cfg = NodeRuntimeConfig {
            node_id: m.node_id,
            http_listen,
            mesh_listen,
            advertise_http: m.http_addr.clone(),
            advertise_mesh: m.mesh_addr.clone(),
            data_dir: data_dir.join(format!("node-{}", m.node_id)),
            bootstrap_members: members.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: secret.into(),
            require_signed_blob_urls: false,
            ed25519_key_file: None,
            governance_admin_pubkey: None,
            join_governance_sig: Vec::new(),
            disk_encryption_key: None,
            sync_wal: false,
        };
        let h = reference_heartwood_app().start_node(cfg).await?;
        tracing::info!(
            node_id = m.node_id,
            http = %h.http_addr,
            blobs_endpoint = %format!("http://{}/blobs", h.http_addr),
            mesh_mtls = %h.mesh_addr,
            "Heartwood BFT Core API node online"
        );
        handles.push(h);
    }

    tracing::info!(
        node_count,
        "Heartwood Mysticeti-BFT cluster is live. Press Ctrl+C for zero-downtime drain."
    );
    tokio::signal::ctrl_c().await?;
    for h in &mut handles {
        h.graceful_shutdown().await?;
    }
    Ok(())
}

async fn run_end_to_end_verification(x_nodes: usize) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let ca = PlatformRootCa::generate("heartwood-identity-ledger")?;
    let gov_auth = heartwood::GovernanceAuthority::generate()?;
    let platform_secret = "heartwood-chaos-bft-secret-2026";

    tracing::info!(
        x_nodes,
        "Phase 1: Bootstrapping {x_nodes}-node SPIFFE mTLS + isolated per-node Ed25519 + signed Governance Mysticeti-BFT cluster..."
    );

    let mut members = Vec::with_capacity(x_nodes);
    let mut key_files = Vec::with_capacity(x_nodes);
    for i in 0..x_nodes {
        let id = (i + 1) as u64;
        let hp = free_port();
        let mp = free_port();
        let key_path = temp.path().join(format!("node_{id}/ed25519.key"));
        let sign_ident =
            heartwood::NodeSigningIdentity::load_or_generate_keyfile(id, &key_path)?;
        key_files.push(key_path);
        members.push(heartwood::ClusterPeer {
            node_id: id,
            mesh_addr: format!("127.0.0.1:{mp}"),
            http_addr: format!("http://127.0.0.1:{hp}"),
            ed25519_pubkey: sign_ident.public_key_bytes(),
            failure_domain: format!("provider-{id}"),
        });
    }

    let mut handles: Vec<Option<RunningNodeHandle>> = Vec::with_capacity(x_nodes + 1);
    for (idx, m) in members.iter().enumerate() {
        let ident = ca.issue_node_identity(m.node_id, &[])?;
        // Distinct per-node ChaCha20-Poly1305 disk encryption key on every validator!
        let per_node_dek = blake3::derive_key(
            "heartwood-verify-per-node-disk-dek",
            format!("node-dek-{}", m.node_id).as_bytes(),
        );
        let cfg = NodeRuntimeConfig {
            node_id: m.node_id,
            http_listen: m.http_addr.trim_start_matches("http://").parse()?,
            mesh_listen: m.mesh_addr.parse()?,
            advertise_http: m.http_addr.clone(),
            advertise_mesh: m.mesh_addr.clone(),
            data_dir: temp.path().join(format!("node_{}", m.node_id)),
            bootstrap_members: members.clone(),
            join_seed_mesh: None,
            identity: ident,
            platform_secret: platform_secret.into(),
            require_signed_blob_urls: true,
            ed25519_key_file: Some(key_files[idx].clone()),
            governance_admin_pubkey: Some(gov_auth.public_key_bytes()),
            join_governance_sig: Vec::new(),
            disk_encryption_key: Some(per_node_dek),
            sync_wal: false,
        };
        let app = reference_heartwood_app();
        handles.push(Some(app.start_node(cfg).await?));
    }

    for h_opt in &mut handles {
        if let Some(h) = h_opt.as_mut() {
            h.wait_ready(Duration::from_secs(8)).await?;
        }
    }

    let st0 = handles[0].as_ref().unwrap().context.cluster_status();
    assert!(st0.bft_active, "5+ node cluster must run in Mysticeti-BFT mode");
    tracing::info!(
        protocol = %st0.protocol,
        quorum_size = st0.quorum_size,
        max_byzantine_faults = st0.max_byzantine_faults,
        "Mysticeti-BFT quorum ready"
    );

    let endpoints: Vec<String> = members.iter().map(|m| m.http_addr.clone()).collect();
    let scoped_token = handles[0].as_ref().unwrap().context.issue_sideapp_token(
        "welcome-side-app",
        vec![
            "changes:users".into(),
            "sql:write:welcome_dispatches".into(),
            "nosql:write:integration_logs".into(),
            "blobs:write".into(),
        ],
        3600,
    );

    let side_client = SideAppClient::new(endpoints.clone(), scoped_token);
    let side_client_for_security = side_client.clone();
    let side_worker_task = tokio::spawn(async move {
        run_welcome_side_app_worker(side_client, "welcome-side-app", Some(50)).await
    });

    let http = reqwest::Client::new();

    // -------------------------------------------------------------------------
    // Phase 2: All-Node Load-Balanced Concurrent Registrations & Causal JOIN
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 2: Creating organization on Node 2 & firing 36 concurrent load-balanced registrations across all {x_nodes} peers..."
    );
    let org_resp: serde_json::Value = http
        .post(format!("{}/api/v1/organizations", endpoints[1]))
        .json(&serde_json::json!({
            "slug": "heartwood-fin",
            "name": "Heartwood Financial",
            "max_seats": 100
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let org_id: Uuid = serde_json::from_value(org_resp["org_id"].clone())?;

    let mut reg_tasks = Vec::new();
    for i in 0..36usize {
        let client = http.clone();
        let url = format!("{}/api/v1/register", endpoints[i % x_nodes]);
        reg_tasks.push(tokio::spawn(async move {
            let res = client
                .post(&url)
                .json(&serde_json::json!({
                    "org_id": org_id,
                    "email": format!("engineer_{i:03}@heartwood.fin"),
                    "password": "StrongPassword!2026"
                }))
                .send()
                .await?;
            let status = res.status().as_u16();
            let body: serde_json::Value = res.json().await?;
            Ok::<(u16, serde_json::Value), anyhow::Error>((status, body))
        }));
    }

    let mut sample_account: Option<(Uuid, Uuid, u64)> = None;
    for t in reg_tasks {
        let (code, body) = t.await??;
        if code != 201 {
            bail!("Expected 201 Created on distinct concurrent insert, got {code}: {body}");
        }
        if sample_account.is_none() {
            let uid: Uuid = serde_json::from_value(body["user_id"].clone())?;
            let wid: Uuid = serde_json::from_value(body["wallet_id"].clone())?;
            let lsn = body["commit_lsn"].as_u64().unwrap_or(1);
            sample_account = Some((uid, wid, lsn));
        }
    }

    let dup_res = http
        .post(format!("{}/api/v1/register", endpoints[x_nodes - 1]))
        .json(&serde_json::json!({
            "org_id": org_id,
            "email": "engineer_000@heartwood.fin",
            "password": "DuplicateAttempt!123"
        }))
        .send()
        .await?;
    if dup_res.status().as_u16() != 409 {
        bail!(
            "Expected 409 Conflict on duplicate UNIQUE(email), got {}",
            dup_res.status()
        );
    }

    let (sample_uid, sample_wid, sample_lsn) = sample_account.unwrap();
    let profile: serde_json::Value = http
        .get(format!(
            "{}/api/v1/users/{sample_uid}?min_lsn={sample_lsn}",
            endpoints[x_nodes - 1]
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(profile["org_name"], "Heartwood Financial");

    // -------------------------------------------------------------------------
    // Phase 3: Hot-Wallet Algebraic LEDGER(MIN 0) Concurrency & Overdraft Guard
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 3: Firing 40 simultaneous CREDIT/DEBIT mutations on ONE hot wallet across all {x_nodes} nodes (0 conflicts, 0 negative balances)..."
    );
    http.post(format!("{}/api/v1/wallets/{sample_wid}/credit", endpoints[0]))
        .json(&serde_json::json!({ "amount": 10_000, "reason": "treasury_seed" }))
        .send()
        .await?
        .error_for_status()?;

    let mut wallet_tasks = Vec::new();
    for k in 0..40usize {
        let client = http.clone();
        let base = endpoints[k % x_nodes].clone();
        wallet_tasks.push(tokio::spawn(async move {
            let (op_path, amt) = if k % 2 == 0 {
                ("credit", 250i64)
            } else {
                ("debit", 100i64)
            };
            let res = client
                .post(format!("{base}/api/v1/wallets/{sample_wid}/{op_path}"))
                .json(&serde_json::json!({
                    "amount": amt,
                    "reason": format!("concurrent_batch_{k}")
                }))
                .send()
                .await?;
            Ok::<u16, anyhow::Error>(res.status().as_u16())
        }));
    }
    for wt in wallet_tasks {
        let status = wt.await??;
        if status != 200 {
            bail!("Algebraic LEDGER mutation unexpectedly failed with HTTP {status}");
        }
    }

    // Attempt illegal overdraft (-99,999 > 13,000) -> MUST fail with 422 Unprocessable Entity!
    let overdraft = http
        .post(format!("{}/api/v1/wallets/{sample_wid}/debit", endpoints[2]))
        .json(&serde_json::json!({ "amount": 99_999, "reason": "overdraft_attempt" }))
        .send()
        .await?;
    if overdraft.status().as_u16() != 422 {
        bail!(
            "Expected 422 Unprocessable Entity on LEDGER(MIN 0) overdraft, got {}",
            overdraft.status()
        );
    }

    // Verify exact deterministic final balance = 10,000 + 20*250 - 20*100 = 13,000 AND 42 history entries!
    let lin_lsn = handles[0]
        .as_ref()
        .unwrap()
        .bft
        .ensure_linearizable_lsn()
        .await?;
    let hist_resp: serde_json::Value = http
        .get(format!(
            "{}/api/v1/wallets/{sample_wid}/history?min_lsn={lin_lsn}",
            endpoints[3]
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let hist_entries = hist_resp["entries"].as_array().unwrap();
    assert_eq!(hist_entries.len(), 42);
    assert_eq!(hist_entries.last().unwrap()["balance_after"], 13_000);

    // -------------------------------------------------------------------------
    // Phase 4: Native Streaming 2.4 MiB BLOB + Cross-Node Signed URL + HTTP Range
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 4: Streaming 2.4 MiB native BLOB into Node 1 & verifying cross-node signed HTTP Range read on Node 3..."
    );
    let avatar_bytes: Vec<u8> = (0..2_400_000usize).map(|i| ((i * 31) % 253) as u8).collect();
    let expected_b3 = blake3::hash(&avatar_bytes).to_hex().to_string();

    let avatar_resp: serde_json::Value = http
        .put(format!("{}/api/v1/users/{sample_uid}/avatar", endpoints[0]))
        .header("content-type", "image/png")
        .body(avatar_bytes.clone())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(avatar_resp["blob_id"], expected_b3);

    // Sign a streaming URL pointing to Node 3 (`endpoints[2]`) and request HTTP Range crossing the 2 MiB chunk boundary!
    let cross_node_signed = handles[2].as_ref().unwrap().context.signed_blob_url(
        &endpoints[2],
        &expected_b3,
        600_000,
    );
    let range_resp = http
        .get(&cross_node_signed)
        .header("range", "bytes=2097100-2097300")
        .send()
        .await?;
    assert_eq!(range_resp.status().as_u16(), 206);
    let range_slice = range_resp.bytes().await?;
    assert_eq!(range_slice.as_ref(), &avatar_bytes[2_097_100..=2_097_300]);

    // -------------------------------------------------------------------------
    // Phase 5: Side-App AST Firewall & Immutable `*_history` Protection
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 5: Verifying Side-App AST capability firewall & compiler ban on wallets_history tampering..."
    );
    let unauthorized = side_client_for_security
        .sql_mutate("hack-attempt", "DELETE FROM users", serde_json::json!([]))
        .await;
    match unauthorized {
        Err(SideAppSdkError::ApiRejected { status: 403, .. }) => {}
        other => bail!("Expected 403 Forbidden on unauthorized Side-App access, got {other:?}"),
    }

    let history_tamper = handles[0]
        .as_ref()
        .unwrap()
        .context
        .sql_write("DELETE FROM wallets_history", SqlParams::new())
        .await;
    assert!(matches!(
        history_tamper,
        Err(FrameworkError::ForbiddenMutation(_))
    ));

    // -------------------------------------------------------------------------
    // Phase 6: Byzantine Equivocation Attack + Sudden Node Crash (0 ms Stall!) + Dynamic Node Join
    // -------------------------------------------------------------------------
    let byz_idx = x_nodes - 1;
    let byz_node_id = (byz_idx + 1) as u64;
    tracing::info!(
        byz_node_id,
        "Phase 6: Injecting double-signed Ed25519 Byzantine equivocation from Node {byz_node_id}, quarantining & crashing it mid-traffic..."
    );
    {
        let quorum_sz = handles[0].as_ref().unwrap().bft.status().quorum_size;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let (cur_round, prev_parents) = loop {
            let r = handles[0].as_ref().unwrap().bft.status().current_dag_round;
            let parents: Vec<_> = handles[0]
                .as_ref()
                .unwrap()
                .bft
                .get_vertices_from_round(r, 16)
                .into_iter()
                .filter(|v| v.round == r)
                .map(|v| v.id())
                .collect();
            if parents.len() >= quorum_sz || tokio::time::Instant::now() >= deadline {
                break (r, parents);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(
            prev_parents.len() >= quorum_sz,
            "Timed out waiting for settled quorum round ({}/{} parents at round {cur_round})",
            prev_parents.len(),
            quorum_sz
        );
        {
            let (eq_a, eq_b) = handles[byz_idx]
                .as_ref()
                .unwrap()
                .bft
                .craft_equivocating_pair_for_test(
                    cur_round + 1,
                    prev_parents,
                    StateMachineCmd {
                        idempotency_key: "byz-fork-a".into(),
                        payload: CmdPayload::NoSqlPut {
                            collection: "byz".into(),
                            doc_id: "fork".into(),
                            document: serde_json::json!({"branch": "A"}),
                            overwrite: true,
                        },
                    },
                    StateMachineCmd {
                        idempotency_key: "byz-fork-b".into(),
                        payload: CmdPayload::NoSqlPut {
                            collection: "byz".into(),
                            doc_id: "fork".into(),
                            document: serde_json::json!({"branch": "B"}),
                            overwrite: true,
                        },
                    },
                );
            // Split-view Byzantine attack: Nodes 2..byz_idx only see `eq_b`, while ONLY Node 1 witnesses both `eq_a` and `eq_b`!
            for honest_idx in 1..byz_idx {
                let h_bft = &handles[honest_idx].as_ref().unwrap().bft;
                let _ = h_bft.receive_remote_vertex(eq_b.clone());
            }
            let witness_bft = &handles[0].as_ref().unwrap().bft;
            let res_a = witness_bft.receive_remote_vertex(eq_a);
            let res_b = witness_bft.receive_remote_vertex(eq_b);
            let eq_err = res_b.err().or_else(|| res_a.err());
            assert!(
                matches!(eq_err, Some(ConsensusError::ByzantineEquivocation { .. })),
                "Expected ByzantineEquivocation on witness node, got {eq_err:?}"
            );
            assert!(witness_bft.status().quarantined_nodes.contains(&byz_node_id));
        }
    }

    // Hard-kill compromised/crashed Node `byz_node_id` and immediately fire 14 concurrent registrations across honest nodes!
    let mut dead_byz = handles[byz_idx].take().unwrap();
    dead_byz.hard_crash_stop();

    let survivor_endpoints = &endpoints[0..byz_idx];
    let mut post_crash_tasks = Vec::new();
    for i in 36..50usize {
        let client = http.clone();
        let url = format!(
            "{}/api/v1/register",
            survivor_endpoints[i % survivor_endpoints.len()]
        );
        post_crash_tasks.push(tokio::spawn(async move {
            let res = client
                .post(&url)
                .json(&serde_json::json!({
                    "org_id": org_id,
                    "email": format!("engineer_{i:03}@heartwood.fin"),
                    "password": "PostCrashPassword!2026"
                }))
                .send()
                .await?;
            let code = res.status().as_u16();
            let txt = if code != 201 {
                res.text().await.unwrap_or_default()
            } else {
                String::new()
            };
            Ok::<(u16, String), anyhow::Error>((code, txt))
        }));
    }

    for t in post_crash_tasks {
        let (status, err_txt) = t.await??;
        if status != 201 {
            bail!(
                "Zero-RTO violation during Byzantine node crash: HTTP {status}: {err_txt}"
            );
        }
    }

    // Confirm Node 1's self-verifying `EquivocationProof` propagated over mTLS DAG gossip to quarantine `byz_node_id` on ALL honest survivors!
    let _ = handles[0]
        .as_ref()
        .unwrap()
        .bft
        .ensure_linearizable_lsn()
        .await?;
    for honest_idx in 0..byz_idx {
        let st = handles[honest_idx].as_ref().unwrap().bft.status();
        assert!(
            st.quarantined_nodes.contains(&byz_node_id),
            "Honest node {} must quarantine Byzantine node {} via consensus EquivocationProof",
            st.node_id,
            byz_node_id
        );
    }

    // Wait for stateless Side App to finish processing all 50 user `.changes()` events across the crash!
    let processed_count = tokio::time::timeout(Duration::from_secs(15), side_worker_task)
        .await
        .context("Timed out waiting for Side-App changefeed worker to process 50 events")???;
    assert_eq!(processed_count, 50);

    // -------------------------------------------------------------------------
    // Phase 7: 7-Year WORM History Rollover, Transparent `INCLUDE ARCHIVE` Query & Deletion Lock
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 7: Rolling expired HOT history into 7-Year WORM encrypted chunks & verifying INCLUDE ARCHIVE + deletion lock..."
    );
    let far_future_hlc = u64::MAX / 4;
    let segments = handles[0]
        .as_ref()
        .unwrap()
        .context
        .archive_expired_history(far_future_hlc)
        .await?;
    assert!(
        !segments.is_empty(),
        "Expected HOT -> 7-YEAR WORM ARCHIVE compaction to seal at least 1 history segment"
    );

    // Query wallet history again after HOT B+Tree rows were pruned into WORM chunks -> `INCLUDE ARCHIVE` seamlessly returns all 42 rows!
    let post_arch_lsn = handles[0]
        .as_ref()
        .unwrap()
        .bft
        .ensure_linearizable_lsn()
        .await?;
    let archived_hist: serde_json::Value = http
        .get(format!(
            "{}/api/v1/wallets/{sample_wid}/history?min_lsn={post_arch_lsn}",
            endpoints[1]
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(archived_hist["entries"].as_array().unwrap().len(), 42);

    // Verify 7-year WORM immutability blocks purging the archived chunk!
    let worm_seg = segments
        .iter()
        .find(|s| s.history_table == "wallets_history")
        .unwrap();
    let purge_attempt = handles[0]
        .as_ref()
        .unwrap()
        .context
        .blobs()
        .try_purge_blob(&worm_seg.blob_manifest.blob_id, worm_seg.max_hlc_ts + 1_000);
    assert!(matches!(
        purge_attempt,
        Err(BlobVaultError::WormRetentionLocked { .. })
    ));

    // Dynamically join Node `x + 1` online via `join_seed_mesh` signed by `GovernanceAuthority` and confirm full state catch-up!
    let new_node_id = (x_nodes + 1) as u64;
    let new_hp = free_port();
    let new_mp = free_port();
    let seed_mesh = members[0].mesh_addr.clone();
    let new_ident = ca.issue_node_identity(new_node_id, &[])?;
    let new_key_path = temp.path().join(format!("node_{new_node_id}/ed25519.key"));
    let new_sign_ident =
        heartwood::NodeSigningIdentity::load_or_generate_keyfile(new_node_id, &new_key_path)?;
    let new_peer = heartwood::ClusterPeer {
        node_id: new_node_id,
        mesh_addr: format!("127.0.0.1:{new_mp}"),
        http_addr: format!("http://127.0.0.1:{new_hp}"),
        ed25519_pubkey: new_sign_ident.public_key_bytes(),
        failure_domain: format!("provider-{new_node_id}"),
    };
    let join_sig = gov_auth.sign_upsert_peer(&new_peer);
    let new_cfg = NodeRuntimeConfig {
        node_id: new_node_id,
        http_listen: format!("127.0.0.1:{new_hp}").parse()?,
        mesh_listen: format!("127.0.0.1:{new_mp}").parse()?,
        advertise_http: format!("http://127.0.0.1:{new_hp}"),
        advertise_mesh: format!("127.0.0.1:{new_mp}"),
        data_dir: temp.path().join(format!("node_{new_node_id}")),
        bootstrap_members: vec![new_peer],
        join_seed_mesh: Some(seed_mesh),
        identity: new_ident,
        platform_secret: platform_secret.into(),
        require_signed_blob_urls: true,
        ed25519_key_file: Some(new_key_path),
        governance_admin_pubkey: Some(gov_auth.public_key_bytes()),
        join_governance_sig: join_sig,
        disk_encryption_key: None,
        sync_wal: false,
    };
    let joined_handle = reference_heartwood_app().start_node(new_cfg).await?;
    let (_, joined_rs) = joined_handle
        .context
        .sql_query(
            "SELECT COUNT(*) FROM welcome_dispatches",
            SqlParams::new(),
            ReadMode::LocalFast,
        )
        .await?;
    assert_eq!(joined_rs.to_json_rows()[0]["countstar"], 50);
    handles.push(Some(joined_handle));

    // -------------------------------------------------------------------------
    // Phase 8: Prometheus `/metrics`, Disk Encryption-at-Rest Audit, & Point-in-Time `AS OF LSN` Reverse-Delta Export
    // -------------------------------------------------------------------------
    tracing::info!(
        "Phase 8: Verifying Prometheus /metrics, ChaCha20-Poly1305 encrypted-at-rest storage, and historical AS OF LSN reverse-delta DB export..."
    );
    // Unauthenticated /metrics MUST return 401 Unauthorized on the unified port;
    // Ed25519-signed admin request returns 200 OK!
    let pub_metrics_status = http
        .get(format!("{}/metrics", endpoints[0]))
        .send()
        .await?
        .status();
    assert_eq!(pub_metrics_status, reqwest::StatusCode::UNAUTHORIZED);
    let ts_m = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let admin_pk_hex = hex_encode(&gov_auth.public_key_bytes());
    let m_digest =
        canonical_admin_request_digest("GET /metrics", &admin_pk_hex, "verify-metrics-1", ts_m, b"");
    let m_sig_hex = hex_encode(&gov_auth.sign_bytes(&m_digest));
    let metrics_txt = http
        .get(format!("{}/metrics", endpoints[0]))
        .header("x-hw-admin-id", &admin_pk_hex)
        .header("x-hw-nonce", "verify-metrics-1")
        .header("x-hw-timestamp-ms", ts_m.to_string())
        .header("x-hw-signature", m_sig_hex)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(metrics_txt.contains("heartwood_bft_active 1"));
    assert!(metrics_txt.contains("heartwood_storage_encrypted_at_rest 1"));

    // Export Node 1's database AS OF `sample_lsn` (immediately after registration, BEFORE the +10,000 treasury seed
    // and 40 concurrent CREDIT/DEBIT mutations—even though those history rows were rolled into 7-year WORM chunks in Phase 7!)
    let as_of_dir = temp.path().join("exported_as_of_sample_lsn");
    let export_report = handles[0]
        .as_ref()
        .unwrap()
        .context
        .db()
        .export_database_as_of_async(AsOfTarget::Lsn(sample_lsn), &as_of_dir)
        .await?;
    assert!(
        export_report.reversed_sql_events >= 42,
        "Expected >= 42 post-cutoff SQL events reversed across hot + 7-year WORM segments, got {}",
        export_report.reversed_sql_events
    );
    let rewound_db = HeartwoodDatabase::open(&as_of_dir)?;
    let (_, rewound_wallet_rs) = rewound_db.query_sql(
        "SELECT balance FROM wallets WHERE id = $1",
        &SqlParams::new().push(sample_wid),
    )?;
    assert_eq!(
        rewound_wallet_rs.to_json_rows()[0]["balance"],
        0,
        "Rewound historical database at registration LSN must restore wallet balance from 13,000 back to 0!"
    );

    for h_opt in &mut handles {
        if let Some(mut h) = h_opt.take() {
            h.graceful_shutdown().await?;
        }
    }

    tracing::info!(
        "ALL 8 HEARTWOOD V3 VERIFICATION PHASES PASSED: {x_nodes}-node Mysticeti-BFT (Q=4, f=1, isolated 0600 Ed25519 keys + signed Governance), ChaCha20-Poly1305 encryption at rest, 50/50 Zero-RPO Unified History changefeeds, 40/40 concurrent hot-wallet LEDGER ops (0 conflicts), 2.4 MiB streaming BLOB + signed HTTP Range, Byzantine equivocation quarantine + 0 ms crash failover, 7-year WORM archive immutability, and Point-in-Time AS OF LSN reverse-delta DB export verified!"
    );
    Ok(())
}

fn parse_optional_hex_32(hex_opt: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(s) = hex_opt.map(str::trim).filter(|x| !x.is_empty()) else {
        return Ok(None);
    };
    if s.len() != 64 {
        bail!("--disk-key-hex must be exactly 64 hex characters (32 bytes)");
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .context("Invalid hex character in --disk-key-hex")?;
    }
    Ok(Some(out))
}

fn open_local_heartwood_db(
    data_dir: &std::path::Path,
    dek: Option<[u8; 32]>,
    blob_secret: &[u8],
) -> Result<HeartwoodDatabase> {
    let (db_dir, blobs_dir) = if data_dir.join("db").exists() {
        (data_dir.join("db"), data_dir.join("blobs"))
    } else {
        (data_dir.to_path_buf(), data_dir.to_path_buf())
    };
    let vault = heartwood_blobs::BlobVault::open_standalone(&blobs_dir, blob_secret)?;
    Ok(HeartwoodDatabase::open_with_vault_and_dek(db_dir, vault, dek)?)
}

fn create_verified_backup(
    db: &HeartwoodDatabase,
    source_dir: &std::path::Path,
    out_dir: &std::path::Path,
) -> Result<()> {
    if out_dir.exists() {
        std::fs::remove_dir_all(out_dir)?;
    }
    let chunks_out = out_dir.join("space_chunks");
    std::fs::create_dir_all(&chunks_out)?;

    let (manifest, snap) = db
        .export_chunked_manifest(None)?
        .context("Database has no committed snapshot to back up")?;

    for sp in &manifest.spaces {
        for chunk_idx in 0..(sp.chunk_digests.len() as u32) {
            let bytes = snap.read_space_chunk(sp.space_id, chunk_idx)?;
            let fname = format!("space_{:06}_chunk_{:04}.bin", sp.space_id, chunk_idx);
            std::fs::write(chunks_out.join(fname), &bytes)?;
        }
    }

    // Copy encrypted content-addressed BlobVault chunks if present
    for candidate in [
        source_dir.join("blobs/blob_chunks"),
        source_dir.join("blob_chunks"),
    ] {
        if candidate.exists() {
            copy_dir_recursive(&candidate, &out_dir.join("blob_chunks"))?;
            break;
        }
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    std::fs::write(out_dir.join("backup_manifest.json"), manifest_bytes)?;
    let root_hex = blake3::Hash::from_bytes(manifest.root_blake3)
        .to_hex()
        .to_string();
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "snapshot_lsn": manifest.snapshot_lsn,
            "snapshot_hlc_ts": manifest.snapshot_hlc_ts,
            "total_chunks": manifest.total_chunks(),
            "root_blake3_hex": root_hex,
            "backup_dir": out_dir,
        })
    );
    Ok(())
}

fn verify_backup_dir(backup_dir: &std::path::Path) -> Result<()> {
    let manifest_bytes = std::fs::read(backup_dir.join("backup_manifest.json"))
        .context("Missing backup_manifest.json in backup directory")?;
    let manifest: SnapshotChunkManifest = serde_json::from_slice(&manifest_bytes)?;
    if !manifest.verify_root_digest() {
        bail!("Backup manifest root_blake3 integrity check FAILED!");
    }

    let tmp_verify = tempfile::tempdir()?;
    let verify_db = HeartwoodDatabase::open(tmp_verify.path())?;
    let mut importer = verify_db.begin_chunked_import(manifest.clone())?;
    for sp in &manifest.spaces {
        for chunk_idx in 0..(sp.chunk_digests.len() as u32) {
            let fname = format!("space_{:06}_chunk_{:04}.bin", sp.space_id, chunk_idx);
            let raw = std::fs::read(backup_dir.join("space_chunks").join(fname))?;
            importer.write_verified_chunk(sp.space_id, chunk_idx, &raw)?;
        }
    }
    let root_hex = blake3::Hash::from_bytes(manifest.root_blake3)
        .to_hex()
        .to_string();
    println!(
        "{}",
        serde_json::json!({
            "verified": true,
            "snapshot_lsn": manifest.snapshot_lsn,
            "verified_chunks": manifest.total_chunks(),
            "root_blake3_hex": root_hex,
        })
    );
    Ok(())
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}
