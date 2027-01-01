use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use heartwood::{NodeRuntimeConfig, derive_cluster_peer};
use heartwood_bft::PeerNode;
use heartwood_mesh::{NodeMtlsIdentity, PlatformRootCa};
use reference_core_api::reference_heartwood_app;

#[derive(Debug, Parser)]
#[command(name = "reference-core-api", about = "5+ Node Mysticeti-BFT Heartwood Core API Server")]
struct Args {
    #[arg(long, env = "NODE_ID", default_value_t = 1)]
    node_id: u64,

    #[arg(long, env = "HTTP_LISTEN", default_value = "127.0.0.1:8080")]
    http_listen: SocketAddr,

    #[arg(long, env = "MESH_LISTEN", default_value = "127.0.0.1:9100")]
    mesh_listen: SocketAddr,

    #[arg(long, env = "ADVERTISE_HTTP", default_value = "http://127.0.0.1:8080")]
    advertise_http: String,

    #[arg(long, env = "ADVERTISE_MESH", default_value = "127.0.0.1:9100")]
    advertise_mesh: String,

    #[arg(long, env = "CLUSTER_PEERS", default_value = "")]
    peers: String,

    #[arg(long, env = "JOIN_SEED")]
    join: Option<String>,

    #[arg(long, env = "CERTS_DIR")]
    certs_dir: Option<PathBuf>,

    #[arg(long, env = "DATA_DIR", default_value = "./data/node-1")]
    data_dir: PathBuf,

    #[arg(long, env = "MIGRATIONS_DIR")]
    migrations_dir: Option<PathBuf>,

    #[arg(long, env = "PLATFORM_SECRET", default_value = "dev-platform-secret-key")]
    platform_secret: String,

    #[arg(long, env = "ED25519_KEY_FILE")]
    ed25519_key_file: Option<PathBuf>,

    #[arg(long, env = "GOVERNANCE_ADMIN_PUBKEY_HEX")]
    governance_admin_pubkey_hex: Option<String>,

    #[arg(long, env = "DISK_KEY_HEX")]
    disk_key_hex: Option<String>,

    #[arg(long, env = "HEARTWOOD_SYNC_WAL", default_value_t = false)]
    sync_wal: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let bootstrap_members = if args.peers.trim().is_empty() {
        vec![derive_cluster_peer(
            &args.platform_secret,
            args.node_id,
            args.advertise_mesh.clone(),
            args.advertise_http.clone(),
        )]
    } else {
        parse_peers(&args.platform_secret, &args.peers)?
    };

    let identity = match args.certs_dir {
        Some(ref dir) => NodeMtlsIdentity::load_from_pem_dir(
            "heartwood-identity-ledger",
            args.node_id,
            dir,
        )
        .context("Failed to load mTLS node certs from --certs-dir")?,
        None => {
            let ca = PlatformRootCa::generate("heartwood-identity-ledger")?;
            ca.issue_node_identity(args.node_id, &[])?
        }
    };

    let mut app = reference_heartwood_app();
    if let Some(mdir) = args.migrations_dir {
        app = app.migrations_dir(mdir);
    }

    let cfg = NodeRuntimeConfig {
        node_id: args.node_id,
        http_listen: args.http_listen,
        mesh_listen: args.mesh_listen,
        advertise_http: args.advertise_http,
        advertise_mesh: args.advertise_mesh,
        data_dir: args.data_dir,
        bootstrap_members,
        join_seed_mesh: args.join,
        identity,
        platform_secret: args.platform_secret,
        require_signed_blob_urls: false,
        ed25519_key_file: args.ed25519_key_file,
        governance_admin_pubkey: parse_hex_32(args.governance_admin_pubkey_hex.as_deref())?,
        join_governance_sig: Vec::new(),
        disk_encryption_key: parse_hex_32(args.disk_key_hex.as_deref())?,
        sync_wal: args.sync_wal,
    };

    app.run_until_signal(cfg).await
}

fn parse_hex_32(hex_opt: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(s) = hex_opt.map(str::trim).filter(|x| !x.is_empty()) else {
        return Ok(None);
    };
    anyhow::ensure!(s.len() == 64, "Expected 64 hex characters (32 bytes)");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(Some(out))
}

fn parse_peers(platform_secret: &str, spec: &str) -> Result<Vec<PeerNode>> {
    let mut out = Vec::new();
    for item in spec.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (id_str, rest) = item
            .split_once('=')
            .context("Peer spec must match id=mesh_addr@http_addr")?;
        let (mesh_addr, http_addr) = rest
            .split_once('@')
            .unwrap_or((rest, "http://127.0.0.1:8080"));
        let id: u64 = id_str.parse()?;
        out.push(derive_cluster_peer(platform_secret, id, mesh_addr, http_addr));
    }
    Ok(out)
}
