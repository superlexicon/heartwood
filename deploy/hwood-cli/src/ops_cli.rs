use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use heartwood::genesis::ClusterGenesisConfig;
use heartwood::heartwood_schema::{
    canonical_admin_request_digest_with_pfs, compile_schema_ast,
    derive_admin_x25519_keypair_from_seed, parse_hws,
};
use heartwood::{
    AccountFreezeCert, AcmeClusterOptions, AutoscaleClusterOptions, AutoscalePolicyConfig,
    BlobManifestRef, CertifiedSuperadminSpec, DeployHostedAppCert, GovernanceAuthority,
    HeartwoodApp, HostedAppLifecycleCert, HostedAppLifecycleOp, LETS_ENCRYPT_PROD_DIRECTORY,
    LETS_ENCRYPT_STAGING_DIRECTORY, NodeRuntimeConfig, PublishHostedAppStaticBundleCert,
    RevokeAdminAccountCert, RevokeServiceAccountCert, RollbackCert, RollbackMultisigPolicy,
    RotateNodeDekCert, Route53CredentialsMode, Route53Dns01Config, ServiceAccessMode,
    StandbyHostSpec, StaticAssetEntry, StaticWebBundleManifest, UpgradeHostedAppSchemaCert,
    UpsertAdminAccountCert, UpsertAdminRoleCert, UpsertServiceAccountCert, UpsertServiceRoleCert,
    app_scoped_platform_id, canonical_account_freeze_bytes, canonical_admin_account_pop_bytes,
    canonical_app_superadmin_pop_bytes, canonical_deploy_hosted_app_bytes,
    canonical_hosted_app_lifecycle_bytes, canonical_publish_hosted_app_static_bundle_bytes,
    canonical_revoke_admin_account_bytes, canonical_revoke_service_account_bytes,
    canonical_rollback_cert_bytes, canonical_service_account_pop_bytes,
    canonical_upgrade_hosted_app_schema_bytes, canonical_upsert_admin_account_bytes,
    canonical_upsert_admin_role_bytes, canonical_upsert_service_account_bytes,
    canonical_upsert_service_role_bytes,
};
use heartwood_bft::canonical_rotate_dek_bytes;
use heartwood_client_core::PfsClusterTransport;
use heartwood_mesh::NodeMtlsIdentity;
use heartwood_wal::wipe_slice;
use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

pub fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Loads a 32-byte key from either a raw 32-byte binary `0600` keyfile or a 64-char hex file.
pub fn load_key32_file(path: &Path) -> Result<[u8; 32]> {
    let mut raw = std::fs::read(path)
        .with_context(|| format!("Failed reading 32-byte key file {}", path.display()))?;
    let res = if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    } else {
        let trimmed = std::str::from_utf8(&raw)
            .ok()
            .map(str::trim)
            .unwrap_or("");
        if trimmed.len() == 64 {
            let decoded = hex::decode(trimmed)
                .with_context(|| format!("Invalid 64-char hex in key file {}", path.display()))?;
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            Ok(out)
        } else {
            Err(anyhow::anyhow!(
                "Key file {} must be either 32 raw bytes or 64 hex characters (got {} bytes)",
                path.display(),
                raw.len()
            ))
        }
    };
    wipe_slice(&mut raw);
    res
}

pub fn resolve_optional_dek(
    disk_key_file: Option<&Path>,
    disk_key_hex: Option<&str>,
) -> Result<Option<[u8; 32]>> {
    match (disk_key_file, disk_key_hex) {
        (Some(_), Some(_)) => bail!("Pass either --disk-key-file OR --disk-key-hex, not both"),
        (Some(path), None) => Ok(Some(load_key32_file(path)?)),
        (None, Some(h)) => {
            let clean = h.trim();
            if clean.is_empty() {
                return Ok(None);
            }
            if clean.len() != 64 {
                bail!("--disk-key-hex must be exactly 64 hex characters (32 bytes)");
            }
            let vec = hex::decode(clean).context("Invalid hex in --disk-key-hex")?;
            let mut out = [0u8; 32];
            out.copy_from_slice(&vec);
            Ok(Some(out))
        }
        (None, None) => Ok(None),
    }
}

pub fn load_platform_secret_file(path: &Path) -> Result<String> {
    let raw = std::fs::read(path)
        .with_context(|| format!("Failed reading platform secret file {}", path.display()))?;
    if raw.len() == 32 {
        return Ok(hex::encode(raw));
    }
    let txt = String::from_utf8(raw)
        .with_context(|| format!("Platform secret file {} must be UTF-8 or 32 raw bytes", path.display()))?;
    let trimmed = txt.trim().to_string();
    if trimmed.len() < 16 {
        bail!(
            "Platform secret in {} must be at least 16 characters",
            path.display()
        );
    }
    Ok(trimmed)
}

pub fn load_governance_authority(path: &Path) -> Result<GovernanceAuthority> {
    let mut seed = load_key32_file(path)?;
    let auth = GovernanceAuthority::from_seed_bytes(&seed)?;
    wipe_slice(&mut seed);
    Ok(auth)
}

/// Extracts DNS names / IP literals from `host:port` or `https://host:port` for X.509 SAN embedding.
pub fn extract_host_for_san(addr_or_url: &str) -> Option<String> {
    let s = addr_or_url.trim();
    let without_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(bracketed) = authority.strip_prefix('[') {
        let host = bracketed.split(']').next()?.trim();
        if !host.is_empty() {
            return Some(host.to_string());
        }
    }
    let host = authority.split(':').next()?.trim().trim_end_matches('.');
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Parses `(host_str, port_u16)` from an HTTP/HTTPS URL or `host:port` authority string,
/// defaulting portless `https://` to `443` and portless `http://` to `80`.
pub fn parse_endpoint_host_and_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Endpoint address must not be empty");
    }
    let (after_scheme, implied_port) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (rest, 443)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (rest, 80)
    } else {
        (trimmed, default_port)
    };
    let authority = after_scheme
        .split('/')
        .next()
        .unwrap_or(after_scheme)
        .trim();
    if authority.is_empty() {
        bail!("Malformed endpoint authority in '{raw}'");
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip6, tail) = bracketed
            .split_once(']')
            .with_context(|| format!("Unclosed IPv6 bracket in '{raw}'"))?;
        let port = if let Some(p_str) = tail.trim().strip_prefix(':') {
            p_str
                .parse::<u16>()
                .with_context(|| format!("Invalid port '{p_str}' in '{raw}'"))?
        } else {
            implied_port
        };
        return Ok((ip6.trim().to_string(), port));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .trim()
            .parse::<u16>()
            .with_context(|| format!("Invalid port '{p_str}' in '{raw}'"))?;
        Ok((h.trim().to_string(), port))
    } else {
        Ok((authority.to_string(), implied_port))
    }
}

/// Resolves `(http_listen, mesh_listen)` local bind sockets for an awakened Elastic Edge-Replica:
/// - Portless `https://rep101.apps.yourdomain.com` binds `:443` (and `http://` binds `:80`).
/// - Preserves loopback (`127.0.0.1`, `::1`, `localhost`) for single-host multi-process runs while
///   binding `0.0.0.0:<port>` (or `::` / explicit `--replica-bind-ip`) on cloud VMs behind NAT,
///   Elastic IPs, or VPC DNS hostnames!
pub fn resolve_replica_listen_addrs(
    replica_https_addr: &str,
    replica_mesh_addr: &str,
    bind_ip_override: Option<IpAddr>,
) -> Result<(SocketAddr, SocketAddr)> {
    let (http_host, http_port) = parse_endpoint_host_and_port(replica_https_addr, 18440)?;
    let (mesh_host, mesh_port) = parse_endpoint_host_and_port(replica_mesh_addr, 19080)?;

    let pick_bind_ip = |host: &str| -> IpAddr {
        if let Some(ov) = bind_ip_override {
            return ov;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ip.is_loopback() {
                return ip;
            }
            if ip.is_ipv6() {
                return IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
            }
            return IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        }
        if host.eq_ignore_ascii_case("localhost") {
            return IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        }
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };

    Ok((
        SocketAddr::new(pick_bind_ip(&http_host), http_port),
        SocketAddr::new(pick_bind_ip(&mesh_host), mesh_port),
    ))
}

/// Emits hardened `systemd` unit templates (`heartwood-validator@.service` and
/// `heartwood-standby@.service`) into `<out_dir>/systemd/`.
pub fn write_systemd_unit_templates(out_dir: &Path) -> Result<()> {
    let sys_dir = out_dir.join("systemd");
    std::fs::create_dir_all(&sys_dir)?;

    let validator_unit = r#"[Unit]
Description=Heartwood Mysticeti-BFT Core Validator (Node %i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=heartwood
Group=heartwood
ExecStart=/usr/local/bin/hwood serve \
  --node-id %i \
  --genesis /etc/heartwood/cluster_genesis.json \
  --data-dir /var/lib/heartwood/node-%i \
  --ca-cert-pem /etc/heartwood/ca.crt \
  --node-cert-pem /etc/heartwood/node_%i.crt \
  --node-key-pem /etc/heartwood/node_%i.key \
  --ed25519-key-file /etc/heartwood/node_%i_ed25519.key \
  --disk-key-file /etc/heartwood/node_%i_disk.key \
  --platform-secret-file /etc/heartwood/platform_secret.key \
  --drain-grace-ms 2000
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitMEMLOCK=infinity
LimitCORE=0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/heartwood
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"#;

    let standby_unit = r#"[Unit]
Description=Heartwood Zero-Secret Quorum-Certified Elastic Standby Agent (Replica %i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=heartwood
Group=heartwood
ExecStart=/usr/local/bin/hwood standby-agent \
  --listen 0.0.0.0:19440 \
  --genesis /etc/heartwood/cluster_genesis.json \
  --ca-cert-pem /etc/heartwood/ca.crt \
  --node-cert-pem /etc/heartwood/node_%i.crt \
  --node-key-pem /etc/heartwood/node_%i.key \
  --ed25519-key-file /etc/heartwood/node_%i_ed25519.key \
  --platform-secret-file /etc/heartwood/platform_secret.key \
  --work-dir /var/lib/heartwood/standby-%i
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitMEMLOCK=infinity
LimitCORE=0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/heartwood
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"#;

    std::fs::write(
        sys_dir.join("heartwood-validator@.service"),
        validator_unit,
    )?;
    std::fs::write(sys_dir.join("heartwood-standby@.service"), standby_unit)?;
    Ok(())
}

// =============================================================================
// `hwood serve` — Turnkey Single-Validator Production Daemon
// =============================================================================

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Validator `node_id` (`1..=N` from `cluster_genesis.json`, or dynamic joiner ID)
    #[arg(long)]
    pub node_id: u64,
    /// Path to sealed `cluster_genesis.json`
    #[arg(long)]
    pub genesis: PathBuf,
    /// Node data directory (stores encrypted `.hwd` B+Trees, `redo.wal`, `dag.wal`, `blobs/`, and `apps/`)
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Optional bind socket override for Unified HTTPS/HTTP API + Admin + SSE (defaults to `0.0.0.0:<genesis.http_port>`)
    #[arg(long)]
    pub http_listen: Option<SocketAddr>,
    /// Optional bind socket override for SPIFFE mTLS peer mesh (defaults to `0.0.0.0:<genesis.mesh_port>`)
    #[arg(long)]
    pub mesh_listen: Option<SocketAddr>,
    /// Optional public HTTPS advertise URL override (defaults to `genesis.members[node_id].http_addr`)
    #[arg(long)]
    pub advertise_http: Option<String>,
    /// Optional internal mesh advertise `host:port` override (defaults to `genesis.members[node_id].mesh_addr`)
    #[arg(long)]
    pub advertise_mesh: Option<String>,
    /// Path to Platform Root CA certificate (`ca.crt`)
    #[arg(long)]
    pub ca_cert_pem: PathBuf,
    /// Path to this validator's SPIFFE X.509 certificate (`node_<id>.crt`)
    #[arg(long)]
    pub node_cert_pem: PathBuf,
    /// Path to this validator's SPIFFE X.509 private key (`0600` `node_<id>.key`)
    #[arg(long)]
    pub node_key_pem: PathBuf,
    /// Path to this validator's isolated `0600` `Ed25519` signing key (`node_<id>_ed25519.key`)
    #[arg(long)]
    pub ed25519_key_file: PathBuf,
    /// Path to this validator's local `0600` 32-byte `ChaCha20-Poly1305` disk DEK (`node_<id>_disk.key`)
    #[arg(long)]
    pub disk_key_file: Option<PathBuf>,
    /// Alternative 64-char hex 32-byte disk DEK (prefer `--disk-key-file` in production)
    #[arg(long)]
    pub disk_key_hex: Option<String>,
    /// Path to cluster `0600` `platform_secret.key`
    #[arg(long)]
    pub platform_secret_file: PathBuf,
    /// Optional `.hws` schema path override (defaults to `genesis.schema_hws_path` if present)
    #[arg(long)]
    pub schema_hws: Option<PathBuf>,
    /// Optional directory of ordered `.sql` bootstrap migrations
    #[arg(long)]
    pub migrations_dir: Option<PathBuf>,
    /// Repeatable trusted reverse-proxy CIDR (`X-Forwarded-For` trusted ONLY from these CIDRs)
    #[arg(long = "trusted-proxy-cidr")]
    pub trusted_proxy_cidrs: Vec<String>,
    /// P2C `x-hw-node-draining: 1` grace window in ms before closing listeners on `SIGTERM`/`SIGINT`
    #[arg(long, default_value_t = 2_000)]
    pub drain_grace_ms: u64,
    /// Optional seed validator mesh `host:port` when dynamically joining an already-live cluster
    #[arg(long)]
    pub join_seed_mesh: Option<String>,
    /// Optional hex governance signature authorizing `--join-seed-mesh`
    #[arg(long)]
    pub join_governance_sig_hex: Option<String>,
    /// Repeatable ACME TLS domain (e.g. `--acme-domain *.apps.yourdomain.com --acme-domain apps.yourdomain.com`)
    #[arg(long = "acme-domain")]
    pub acme_domains: Vec<String>,
    /// Repeatable ACME contact email (e.g. `--acme-email secops@yourdomain.com`)
    #[arg(long = "acme-email")]
    pub acme_emails: Vec<String>,
    /// Use Let's Encrypt Staging directory instead of Production
    #[arg(long, default_value_t = false)]
    pub acme_staging: bool,
    /// Optional custom ACME v2 directory URL (overrides `--acme-staging`)
    #[arg(long)]
    pub acme_directory_url: Option<String>,
    /// Optional custom Root CA PEM for verifying a private/staging ACME directory (e.g. Pebble)
    #[arg(long)]
    pub acme_ca_root_pem: Option<PathBuf>,
    /// Optional preferred ACME proposer `node_id` (automatic staggered failover if offline)
    #[arg(long)]
    pub acme_prefer_proposer: Option<u64>,
    /// Optional AWS Route 53 dedicated challenge zone ID (`Z_ACME_ONLY`) on the AWS validator only
    #[arg(long)]
    pub route53_zone_id: Option<String>,
    /// Optional delegated `_acme-challenge` CNAME target FQDN inside `Z_ACME_ONLY`
    #[arg(long)]
    pub route53_cname_fqdn: Option<String>,
    /// Repeatable Elastic Standby Host spec: `<replica_id>,<provider>,<agent_url>,<https_url>,<mesh_addr>,<ed25519_pubkey_hex>`
    #[arg(long = "standby-host")]
    pub standby_hosts: Vec<String>,
    /// Autoscale cluster trimmed-median scale-out CPU/load threshold %
    #[arg(long, default_value_t = 70)]
    pub autoscale_scale_out_pct: u8,
    /// Autoscale cluster trimmed-median scale-in CPU/load threshold %
    #[arg(long, default_value_t = 25)]
    pub autoscale_scale_in_pct: u8,
}

fn parse_standby_host_spec(raw: &str) -> Result<StandbyHostSpec> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 6 {
        bail!(
            "Invalid --standby-host '{raw}' (expected <replica_id>,<provider>,<agent_url>,<https_url>,<mesh_addr>,<ed25519_pubkey_hex>)"
        );
    }
    let replica_node_id: u64 = parts[0]
        .parse()
        .with_context(|| format!("Invalid replica_id '{}' in --standby-host", parts[0]))?;
    let pk_vec = hex::decode(parts[5])
        .with_context(|| format!("Invalid ed25519_pubkey_hex in --standby-host '{raw}'"))?;
    let replica_ed25519_pubkey: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("Standby ed25519_pubkey_hex must be 32 bytes (64 hex chars)"))?;
    Ok(StandbyHostSpec {
        replica_node_id,
        failure_domain: parts[1].to_string(),
        standby_agent_url: parts[2].to_string(),
        replica_https_addr: parts[3].to_string(),
        replica_mesh_addr: parts[4].to_string(),
        replica_ed25519_pubkey,
    })
}

pub async fn run_serve_daemon(args: ServeArgs) -> Result<()> {
    let raw_gen = std::fs::read_to_string(&args.genesis)
        .with_context(|| format!("Failed reading genesis file {}", args.genesis.display()))?;
    let gen_cfg: ClusterGenesisConfig = serde_json::from_str(&raw_gen)?;
    let _ = gen_cfg.validate(false)?;

    let member_opt = gen_cfg
        .members
        .iter()
        .find(|m| m.node_id == args.node_id)
        .cloned();
    if member_opt.is_none() && args.join_seed_mesh.is_none() {
        bail!(
            "Node ID {} is not in {} bootstrap members and --join-seed-mesh was not provided",
            args.node_id,
            args.genesis.display()
        );
    }

    let advertise_http = match (&args.advertise_http, &member_opt) {
        (Some(u), _) => u.clone(),
        (None, Some(m)) => m.http_addr.clone(),
        (None, None) => bail!("--advertise-http is required when joining dynamically"),
    };
    let advertise_mesh = match (&args.advertise_mesh, &member_opt) {
        (Some(m), _) => m.clone(),
        (None, Some(m)) => m.mesh_addr.clone(),
        (None, None) => bail!("--advertise-mesh is required when joining dynamically"),
    };
    let http_listen = match args.http_listen {
        Some(addr) => addr,
        None => format!("0.0.0.0:{}", gen_cfg.network.http_port).parse()?,
    };
    let mesh_listen = match args.mesh_listen {
        Some(addr) => addr,
        None => format!("0.0.0.0:{}", gen_cfg.network.mesh_port).parse()?,
    };

    let ca_pem = std::fs::read_to_string(&args.ca_cert_pem)
        .with_context(|| format!("Failed reading CA cert {}", args.ca_cert_pem.display()))?;
    let cert_pem = std::fs::read_to_string(&args.node_cert_pem)
        .with_context(|| format!("Failed reading node cert {}", args.node_cert_pem.display()))?;
    let key_pem = std::fs::read_to_string(&args.node_key_pem)
        .with_context(|| format!("Failed reading node key {}", args.node_key_pem.display()))?;
    let platform_secret = load_platform_secret_file(&args.platform_secret_file)?;
    let disk_encryption_key =
        resolve_optional_dek(args.disk_key_file.as_deref(), args.disk_key_hex.as_deref())?;

    let mut app = HeartwoodApp::from_genesis(&gen_cfg, false)?
        .drain_grace_period(Duration::from_millis(args.drain_grace_ms));

    if !args.trusted_proxy_cidrs.is_empty() {
        app = app.trusted_proxy_cidrs(args.trusted_proxy_cidrs);
    }

    let hws_path_opt = args
        .schema_hws
        .clone()
        .or_else(|| gen_cfg.schema_hws_path.as_ref().map(PathBuf::from));
    if let Some(hws_path) = hws_path_opt {
        let hws_src = std::fs::read_to_string(&hws_path)
            .with_context(|| format!("Failed reading .hws schema {}", hws_path.display()))?;
        let compiled = Arc::new(compile_schema_ast(parse_hws(&hws_src)?)?);
        app = app.schema_hws(compiled);
    }

    if let Some(mig_dir) = args.migrations_dir {
        app = app.migrations_dir(mig_dir);
    }

    if !args.acme_domains.is_empty() {
        let directory_url = match args.acme_directory_url {
            Some(u) => u,
            None if args.acme_staging => LETS_ENCRYPT_STAGING_DIRECTORY.to_string(),
            None => LETS_ENCRYPT_PROD_DIRECTORY.to_string(),
        };
        let acme_ca_root_pem = match args.acme_ca_root_pem {
            Some(p) => Some(std::fs::read_to_string(&p)?),
            None => None,
        };
        let route53_dns01 = args.route53_zone_id.map(|zone_id| {
            let creds = match (
                std::env::var("AWS_ACCESS_KEY_ID").ok(),
                std::env::var("AWS_SECRET_ACCESS_KEY").ok(),
            ) {
                (Some(ak), Some(sk)) if !ak.trim().is_empty() && !sk.trim().is_empty() => {
                    Route53CredentialsMode::Static {
                        access_key_id: ak,
                        secret_access_key: sk,
                        session_token: std::env::var("AWS_SESSION_TOKEN").ok(),
                    }
                }
                _ => Route53CredentialsMode::Ec2ImdsV2 {
                    imds_base_url: heartwood::DEFAULT_EC2_IMDS_ENDPOINT.to_string(),
                },
            };
            let mut r53 = Route53Dns01Config::keyless_ec2_imds(zone_id, args.route53_cname_fqdn);
            r53.credentials = creds;
            r53
        });
        let mut acme_opts =
            AcmeClusterOptions::lets_encrypt_production(args.acme_domains, args.acme_emails);
        acme_opts.directory_url = directory_url;
        acme_opts.acme_ca_root_pem = acme_ca_root_pem;
        acme_opts.route53_dns01 = route53_dns01;
        acme_opts.prefer_proposer_node_id = args.acme_prefer_proposer;
        app = app.acme_tls(acme_opts);
    }

    if !args.standby_hosts.is_empty() {
        let mut parsed_hosts = Vec::with_capacity(args.standby_hosts.len());
        for raw in &args.standby_hosts {
            parsed_hosts.push(parse_standby_host_spec(raw)?);
        }
        let mut policy = AutoscalePolicyConfig::default();
        policy.scale_up_threshold_pct = args.autoscale_scale_out_pct;
        policy.scale_down_threshold_pct = args.autoscale_scale_in_pct;
        policy.max_elastic_replicas = parsed_hosts.len() as u32;
        let as_opts = AutoscaleClusterOptions::new(policy, parsed_hosts);
        app = app.autoscale(as_opts);
    }

    let join_governance_sig = match args.join_governance_sig_hex {
        Some(h) if !h.trim().is_empty() => hex::decode(h.trim())?,
        _ => Vec::new(),
    };

    std::fs::create_dir_all(&args.data_dir)?;
    let cfg = NodeRuntimeConfig {
        node_id: args.node_id,
        http_listen,
        mesh_listen,
        advertise_http,
        advertise_mesh,
        data_dir: args.data_dir,
        bootstrap_members: gen_cfg.members,
        join_seed_mesh: args.join_seed_mesh,
        identity: NodeMtlsIdentity {
            platform_name: gen_cfg.platform,
            node_id: args.node_id,
            ca_pem,
            cert_pem,
            key_pem,
        },
        platform_secret,
        require_signed_blob_urls: gen_cfg.durability.require_signed_blob_urls,
        ed25519_key_file: Some(args.ed25519_key_file),
        governance_admin_pubkey: None,
        join_governance_sig,
        disk_encryption_key,
        sync_wal: gen_cfg.durability.sync_wal,
    };

    app.run_until_signal(cfg).await
}

// =============================================================================
// Shared PFS Transport & Air-Gapped / Direct `M`-of-`N` Multisig Helpers
// =============================================================================

#[derive(Debug, Clone, Args)]
pub struct ClusterTargetArgs {
    /// Path to `cluster_genesis.json` (pins platform ID, validator Ed25519 roster, and M-of-N policy)
    #[arg(long)]
    pub genesis: PathBuf,
    /// Optional Root CA PEM (`ca.crt`) when validators use private/bootstrap TLS certificates
    #[arg(long)]
    pub ca_cert_pem: Option<PathBuf>,
    /// Optional explicit validator HTTPS URLs (overrides `genesis.members[*].http_addr`)
    #[arg(long = "endpoint")]
    pub endpoints: Vec<String>,
    /// Optional DNS overrides (`<hostname>:<ip>`, repeatable) for pre-cutover testing
    #[arg(long = "resolve")]
    pub resolves: Vec<String>,
    /// Optional virtual-host domain (`SNI` + `Host`) when targeting a hosted app
    #[arg(long)]
    pub vhost: Option<String>,
    /// Optional hosted application `app_id` (`x-hw-app-id`) when routing via validator `:443` URLs
    #[arg(long)]
    pub app_id: Option<String>,
}

impl ClusterTargetArgs {
    pub fn load_genesis(&self) -> Result<(ClusterGenesisConfig, RollbackMultisigPolicy)> {
        let raw = std::fs::read_to_string(&self.genesis)
            .with_context(|| format!("Failed reading genesis {}", self.genesis.display()))?;
        let g: ClusterGenesisConfig = serde_json::from_str(&raw)?;
        let pol = g.validate(false)?;
        Ok((g, pol))
    }

    pub async fn connect_pfs(&self) -> Result<(ClusterGenesisConfig, Arc<PfsClusterTransport>)> {
        let (g, pol) = self.load_genesis()?;
        let ca_pem_opt = match &self.ca_cert_pem {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .with_context(|| format!("Failed reading CA PEM {}", p.display()))?,
            ),
            None => None,
        };
        let eps = if self.endpoints.is_empty() {
            g.members.iter().map(|m| m.http_addr.clone()).collect()
        } else {
            self.endpoints.clone()
        };
        let mut roster_hex = BTreeMap::new();
        for m in &g.members {
            roster_hex.insert(m.node_id, hex::encode(m.ed25519_pubkey));
        }
        let mut dns_overrides: Vec<(String, IpAddr)> = Vec::new();
        for r in &self.resolves {
            let (host, ip_str) = r
                .rsplit_once(':')
                .with_context(|| format!("Invalid --resolve '{r}' (expected <hostname>:<ip>)"))?;
            let ip: IpAddr = ip_str
                .parse()
                .with_context(|| format!("Invalid IP '{ip_str}' in --resolve '{r}'"))?;
            dns_overrides.push((host.to_string(), ip));
        }
        let pinned_pol = if self.vhost.is_none() && self.app_id.is_none() {
            Some(pol)
        } else {
            None
        };
        let transport = PfsClusterTransport::connect_with_app_options(
            g.platform.clone(),
            ca_pem_opt.as_deref(),
            eps,
            roster_hex,
            pinned_pol,
            self.vhost.clone(),
            self.app_id.clone(),
            &dns_overrides,
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
        Ok((g, transport))
    }

    pub fn scoped_nonce(&self, tag: &str) -> String {
        let id = Uuid::now_v7();
        match &self.app_id {
            Some(app_id) if !app_id.trim().is_empty() => {
                format!("app:{}:{tag}:{id}", app_id.trim().to_ascii_lowercase())
            }
            _ => format!("plat:{tag}:{id}"),
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct MultisigCeremonyArgs {
    /// Repeatable `0600` Superadmin `Ed25519` keyfile(s) signing this governance certificate
    #[arg(long = "signer-key")]
    pub signer_keys: Vec<PathBuf>,
    /// Air-gapped ceremony: print (or write to `--cert-out`) the signed/partially-signed certificate JSON without submitting
    #[arg(long, default_value_t = false)]
    pub emit_cert_only: bool,
    /// Optional output path when `--emit-cert-only` is used
    #[arg(long)]
    pub cert_out: Option<PathBuf>,
    /// Co-sign an existing partially-signed certificate JSON file (appending `--signer-key` approvals)
    #[arg(long)]
    pub append_cert_file: Option<PathBuf>,
    /// Submit an already-signed `M`-of-`N` certificate JSON file directly over PFS
    #[arg(long)]
    pub submit_cert_file: Option<PathBuf>,
    /// Certificate validity window in seconds (default 600 = 10 minutes)
    #[arg(long, default_value_t = 600)]
    pub ttl_secs: u64,
}

fn collect_approvals(
    existing: Vec<([u8; 32], Vec<u8>)>,
    signer_keys: &[PathBuf],
    canonical_msg: &[u8],
) -> Result<Vec<([u8; 32], Vec<u8>)>> {
    let mut out = existing;
    for kp in signer_keys {
        let gov = load_governance_authority(kp)?;
        let pk = gov.public_key_bytes();
        if out.iter().any(|(existing_pk, _)| *existing_pk == pk) {
            continue;
        }
        let sig = gov.sign_bytes(canonical_msg);
        out.push((pk, sig));
    }
    Ok(out)
}

fn finalize_or_emit_cert<T: Serialize>(
    ceremony: &MultisigCeremonyArgs,
    cert: &T,
) -> Result<bool> {
    if ceremony.emit_cert_only {
        let pretty = serde_json::to_string_pretty(cert)?;
        if let Some(ref out_path) = ceremony.cert_out {
            std::fs::write(out_path, &pretty)?;
        }
        println!("{pretty}");
        return Ok(true);
    }
    Ok(false)
}

fn load_cert_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed reading certificate JSON {}", path.display()))?;
    Ok(serde_json::from_str(&raw)?)
}

async fn send_pfs_json(
    transport: &PfsClusterTransport,
    method: Method,
    path: &str,
    payload: Option<&serde_json::Value>,
    admin_signer: Option<(&str, &GovernanceAuthority)>,
) -> Result<serde_json::Value> {
    let body_bytes = match payload {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let ep_id = format!("{} {path}", method.as_str());
    let (status, resp_bytes) = if let Some((admin_id, gov)) = admin_signer {
        let aid = admin_id.to_string();
        let body_ref = body_bytes.clone();
        let ep_id_cl = ep_id.clone();
        let seed = gov.seed_bytes();
        let signer_fn = move |pfs_session_id: &str| -> Vec<(String, String)> {
            let g = GovernanceAuthority::from_seed_bytes(&seed).expect("valid seed");
            let nonce = Uuid::now_v7().to_string();
            let ts = current_unix_ms();
            let digest = canonical_admin_request_digest_with_pfs(
                Some(pfs_session_id),
                &ep_id_cl,
                &aid,
                &nonce,
                ts,
                &body_ref,
            );
            let sig_hex = hex::encode(g.sign_bytes(&digest));
            vec![
                (
                    heartwood::HDR_PFS_SESSION_BIND.to_string(),
                    pfs_session_id.to_string(),
                ),
                ("x-hw-admin-id".to_string(), aid.clone()),
                ("x-hw-nonce".to_string(), nonce),
                ("x-hw-timestamp-ms".to_string(), ts.to_string()),
                ("x-hw-signature".to_string(), sig_hex),
            ]
        };
        let (st, bytes, _) = transport
            .request_bytes_with_signer(method, path, None, &[], Some(&signer_fn), &body_bytes)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        (st, bytes)
    } else {
        let (st, bytes, _) = transport
            .request_bytes(method, path, None, &[], &body_bytes)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        (st, bytes)
    };

    let parsed: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
        serde_json::json!({
            "raw": String::from_utf8_lossy(&resp_bytes).to_string()
        })
    });
    if !(200..300).contains(&status) {
        bail!("HTTP {status} from {ep_id}: {}", serde_json::to_string(&parsed)?);
    }
    Ok(parsed)
}

fn resolve_admin_identity(
    admin_key_file: &Path,
    explicit_admin_id: Option<&str>,
) -> Result<(String, GovernanceAuthority)> {
    let gov = load_governance_authority(admin_key_file)?;
    let aid = match explicit_admin_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => hex::encode(gov.public_key_bytes()),
    };
    Ok((aid, gov))
}

// =============================================================================
// `hwood app` — Multi-App Deployment, `.hws` Hot-Upgrade & Static Bundle CLI
// =============================================================================

#[derive(Debug, Subcommand)]
pub enum AppCommand {
    /// Lists all virtual-hosted applications on the cluster (`GET /platform/v1/apps`)
    List {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
    },
    /// Queries a hosted application's live vault LSN, schema epoch, TLS slot, and static bundle (`GET /admin/v1/app/status`)
    Status {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
    },
    /// Generates an offline Per-App Superadmin Proof-of-Possession (`label:pubkey_hex:pop_sig_hex`)
    SignPop {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        platform: String,
        #[arg(long)]
        app_id: String,
        #[arg(long)]
        label: String,
    },
    /// Deploys an isolated or `--shared-vault-id` hosted `.hws` application (`POST /platform/v1/apps/deploy`)
    Deploy {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        new_app_id: Option<String>,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long)]
        hws_file: Option<PathBuf>,
        /// Optional primary hosted vault `app_id` to attach to as a shared-vault subdomain API
        #[arg(long)]
        shared_vault_id: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        sovereign_governance: bool,
        #[arg(long)]
        max_rps_quota: Option<u32>,
        #[arg(long = "cors-origin")]
        cors_origins: Vec<String>,
        #[arg(long, default_value_t = 2)]
        app_superadmin_threshold: usize,
        /// Repeatable `<label>:<pubkey_hex>:<app_pop_sig_hex>`
        #[arg(long = "app-superadmin")]
        app_superadmins: Vec<String>,
        /// Convenience: repeatable `<label>:<keyfile_path>` (computes Per-App PoP automatically)
        #[arg(long = "app-superadmin-keyfile")]
        app_superadmin_keyfiles: Vec<String>,
        #[arg(long, default_value_t = false)]
        allow_superadmin_key_reset: bool,
        #[arg(long, default_value = "Deploy hosted application via hwood CLI")]
        reason: String,
    },
    /// Zero-downtime `M_app`-of-`N_app` `.hws` schema & migration upgrade (`POST /admin/v1/app/schema/upgrade`)
    Upgrade {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        next_schema_epoch: Option<u64>,
        #[arg(long)]
        hws_file: Option<PathBuf>,
        #[arg(long = "migration-sql")]
        migration_sql: Vec<String>,
        #[arg(long, default_value = "Live .hws schema upgrade via hwood CLI")]
        reason: String,
    },
    /// Uploads a static web/WASM build directory to the app's `BlobVault` and atomically publishes
    /// a `BLAKE3`-verified `StaticWebBundleManifest` (`POST /admin/v1/app/static/publish`)
    PublishStatic {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        /// Build directory containing static web / WASM assets (e.g. `./build/web`)
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        release_epoch: Option<u64>,
        #[arg(long, default_value = "/index.html")]
        spa_fallback: String,
        #[arg(long)]
        csp: Option<String>,
        /// Admin/Superadmin keyfile used to authenticate `/blobs` chunk uploads (defaults to first `--signer-key`)
        #[arg(long)]
        uploader_admin_key: Option<PathBuf>,
        #[arg(long, default_value = "Atomic BLAKE3 static web bundle release via hwood CLI")]
        reason: String,
    },
    /// Tier-1 Platform `M_plat`-of-`N_plat` hosted app lifecycle operation (`POST /platform/v1/apps/lifecycle`)
    Lifecycle {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        target_app_id: Option<String>,
        /// One of: `suspend`, `resume`, `update-quota-domains`, `retire-and-zero-wipe`
        #[arg(long)]
        op: Option<String>,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long)]
        max_rps_quota: Option<u32>,
        #[arg(long, default_value = "Hosted app lifecycle update via hwood CLI")]
        reason: String,
    },
}

fn guess_mime_and_cache(rel_path: &str) -> (&'static str, &'static str) {
    let lower = rel_path.to_ascii_lowercase();
    let is_html = lower.ends_with(".html") || lower.ends_with(".htm");
    let mime = if is_html {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".json") || lower.ends_with(".map") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else {
        "application/octet-stream"
    };
    let cache = if is_html || lower.ends_with("flutter_service_worker.js") || lower.ends_with("version.json") {
        "no-cache"
    } else {
        "public, max-age=31536000, immutable"
    };
    (mime, cache)
}

fn collect_files_recursive(root: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(cur)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_files_recursive(root, &p, out)?;
        } else if ft.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let url_path = format!("/{}", rel.trim_start_matches('/'));
            out.push((url_path, p));
        }
    }
    Ok(())
}

async fn upload_blob_chunked_pfs(
    transport: &PfsClusterTransport,
    admin_id: &str,
    gov: &GovernanceAuthority,
    mime_type: &str,
    data: &[u8],
) -> Result<BlobManifestRef> {
    const CHUNK_LEN: usize = 1024 * 1024; // 1 MiB chunks
    let slices: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(CHUNK_LEN).collect()
    };
    let init_body = serde_json::to_vec(&serde_json::json!({
        "mime_type": mime_type,
        "expected_chunks": slices.len() as u32,
        "total_size_bytes": data.len() as u64,
    }))?;
    let seed = gov.seed_bytes();
    let aid_init = admin_id.to_string();
    let init_body_cl = init_body.clone();
    let init_signer = move |pfs_sid: &str| -> Vec<(String, String)> {
        let g = GovernanceAuthority::from_seed_bytes(&seed).expect("seed");
        let nonce = Uuid::now_v7().to_string();
        let ts = current_unix_ms();
        let dig = canonical_admin_request_digest_with_pfs(
            Some(pfs_sid),
            "POST /blobs/upload/init",
            &aid_init,
            &nonce,
            ts,
            &init_body_cl,
        );
        vec![
            (heartwood::HDR_PFS_SESSION_BIND.into(), pfs_sid.to_string()),
            ("x-hw-admin-id".into(), aid_init.clone()),
            ("x-hw-nonce".into(), nonce),
            ("x-hw-timestamp-ms".into(), ts.to_string()),
            ("x-hw-signature".into(), hex::encode(g.sign_bytes(&dig))),
        ]
    };
    let (st_init, resp_init, pinned_base) = transport
        .request_bytes_with_signer(
            Method::POST,
            "/blobs/upload/init",
            None,
            &[],
            Some(&init_signer),
            &init_body,
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    if !(200..300).contains(&st_init) {
        bail!(
            "Blob upload init failed ({st_init}): {}",
            String::from_utf8_lossy(&resp_init)
        );
    }
    let init_json: serde_json::Value = serde_json::from_slice(&resp_init)?;
    let upload_id = init_json["upload_id"]
        .as_str()
        .context("Missing upload_id in /blobs/upload/init response")?
        .to_string();

    for (idx, chunk) in slices.iter().enumerate() {
        let put_path = format!("/blobs/upload/{upload_id}/{idx}");
        let ep_id = format!("PUT {put_path}");
        let aid_put = admin_id.to_string();
        let chunk_vec = chunk.to_vec();
        let put_signer = move |pfs_sid: &str| -> Vec<(String, String)> {
            let g = GovernanceAuthority::from_seed_bytes(&seed).expect("seed");
            let nonce = Uuid::now_v7().to_string();
            let ts = current_unix_ms();
            let dig = canonical_admin_request_digest_with_pfs(
                Some(pfs_sid),
                &ep_id,
                &aid_put,
                &nonce,
                ts,
                &chunk_vec,
            );
            vec![
                (heartwood::HDR_PFS_SESSION_BIND.into(), pfs_sid.to_string()),
                ("x-hw-admin-id".into(), aid_put.clone()),
                ("x-hw-nonce".into(), nonce),
                ("x-hw-timestamp-ms".into(), ts.to_string()),
                ("x-hw-signature".into(), hex::encode(g.sign_bytes(&dig))),
            ]
        };
        let (st_put, resp_put) = transport
            .request_bytes_pinned(
                &pinned_base,
                Method::PUT,
                &put_path,
                None,
                &[],
                Some(&put_signer),
                chunk,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        if !(200..300).contains(&st_put) {
            bail!(
                "Blob chunk PUT {idx} failed ({st_put}): {}",
                String::from_utf8_lossy(&resp_put)
            );
        }
    }

    let comp_path = format!("/blobs/upload/{upload_id}/complete");
    let comp_ep = format!("POST {comp_path}");
    let aid_comp = admin_id.to_string();
    let comp_signer = move |pfs_sid: &str| -> Vec<(String, String)> {
        let g = GovernanceAuthority::from_seed_bytes(&seed).expect("seed");
        let nonce = Uuid::now_v7().to_string();
        let ts = current_unix_ms();
        let dig = canonical_admin_request_digest_with_pfs(
            Some(pfs_sid),
            &comp_ep,
            &aid_comp,
            &nonce,
            ts,
            b"",
        );
        vec![
            (heartwood::HDR_PFS_SESSION_BIND.into(), pfs_sid.to_string()),
            ("x-hw-admin-id".into(), aid_comp.clone()),
            ("x-hw-nonce".into(), nonce),
            ("x-hw-timestamp-ms".into(), ts.to_string()),
            ("x-hw-signature".into(), hex::encode(g.sign_bytes(&dig))),
        ]
    };
    let (st_comp, resp_comp) = transport
        .request_bytes_pinned(
            &pinned_base,
            Method::POST,
            &comp_path,
            None,
            &[],
            Some(&comp_signer),
            b"",
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    if !(200..300).contains(&st_comp) {
        bail!(
            "Blob upload complete failed ({st_comp}): {}",
            String::from_utf8_lossy(&resp_comp)
        );
    }
    Ok(serde_json::from_slice(&resp_comp)?)
}

pub async fn run_app_cli(cmd: AppCommand) -> Result<()> {
    match cmd {
        AppCommand::List {
            target,
            admin_key,
            admin_id,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::GET,
                "/platform/v1/apps",
                None,
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        AppCommand::Status {
            target,
            admin_key,
            admin_id,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::GET,
                "/admin/v1/app/status",
                None,
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        AppCommand::SignPop {
            key_file,
            platform,
            app_id,
            label,
        } => {
            let gov = GovernanceAuthority::load_or_generate_keyfile(&key_file)?;
            let pub_hex = hex::encode(gov.public_key_bytes());
            let msg = canonical_app_superadmin_pop_bytes(&platform, &app_id, &label, &pub_hex);
            let sig_hex = hex::encode(gov.sign_bytes(&msg));
            println!("{label}:{pub_hex}:{sig_hex}");
            Ok(())
        }
        AppCommand::Deploy {
            target,
            ceremony,
            new_app_id,
            display_name,
            domains,
            hws_file,
            shared_vault_id,
            sovereign_governance,
            max_rps_quota,
            cors_origins,
            app_superadmin_threshold,
            app_superadmins,
            app_superadmin_keyfiles,
            allow_superadmin_key_reset,
            reason,
        } => {
            let cert: DeployHostedAppCert = if let Some(ref sub_path) = ceremony.submit_cert_file {
                load_cert_json(sub_path)?
            } else if let Some(ref app_path) = ceremony.append_cert_file {
                let mut existing: DeployHostedAppCert = load_cert_json(app_path)?;
                let msg = canonical_deploy_hosted_app_bytes(&existing);
                existing.approvals =
                    collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                existing
            } else {
                let (g, _) = target.load_genesis()?;
                let app_id_str = new_app_id
                    .context("--new-app-id is required when creating a DeployHostedAppCert")?
                    .trim()
                    .to_ascii_lowercase();
                let disp = display_name.unwrap_or_else(|| app_id_str.clone());
                let hws_path = hws_file.context("--hws-file is required for hwood app deploy")?;
                let hws_source = std::fs::read_to_string(&hws_path)?;
                let mut sa_specs = Vec::new();
                for raw in &app_superadmins {
                    let parts: Vec<&str> = raw.split(':').collect();
                    if parts.len() != 3 {
                        bail!(
                            "Invalid --app-superadmin '{raw}' (expected <label>:<pubkey_hex>:<app_pop_sig_hex>)"
                        );
                    }
                    sa_specs.push(CertifiedSuperadminSpec {
                        label: parts[0].to_string(),
                        pubkey_hex: parts[1].to_string(),
                        pop_sig_hex: parts[2].to_string(),
                    });
                }
                for raw_kf in &app_superadmin_keyfiles {
                    let (label, path_str) = raw_kf.split_once(':').with_context(|| {
                        format!(
                            "Invalid --app-superadmin-keyfile '{raw_kf}' (expected <label>:<keyfile_path>)"
                        )
                    })?;
                    let gov = GovernanceAuthority::load_or_generate_keyfile(Path::new(path_str))?;
                    let pub_hex = hex::encode(gov.public_key_bytes());
                    let pop_msg = canonical_app_superadmin_pop_bytes(
                        &g.platform,
                        &app_id_str,
                        label,
                        &pub_hex,
                    );
                    let pop_sig_hex = hex::encode(gov.sign_bytes(&pop_msg));
                    sa_specs.push(CertifiedSuperadminSpec {
                        label: label.to_string(),
                        pubkey_hex: pub_hex,
                        pop_sig_hex,
                    });
                }
                let mut c = DeployHostedAppCert {
                    platform: g.platform,
                    app_id: app_id_str.clone(),
                    display_name: disp,
                    domains,
                    hws_source,
                    shared_vault_id,
                    sovereign_governance,
                    max_rps_quota,
                    allowed_cors_origins: cors_origins,
                    app_superadmin_threshold,
                    app_superadmins: sa_specs,
                    allow_superadmin_key_reset,
                    require_encrypted_payloads: true,
                    online_rollback_max_events: None,
                    reason,
                    nonce: format!("deploy:{app_id_str}:{}", Uuid::now_v7()),
                    expires_at_ms: current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000),
                    approvals: Vec::new(),
                };
                let msg = canonical_deploy_hosted_app_bytes(&c);
                c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                c
            };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/platform/v1/apps/deploy",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        AppCommand::Upgrade {
            target,
            ceremony,
            next_schema_epoch,
            hws_file,
            migration_sql,
            reason,
        } => {
            let cert: UpgradeHostedAppSchemaCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: UpgradeHostedAppSchemaCert = load_cert_json(app_path)?;
                    let msg = canonical_upgrade_hosted_app_schema_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let app_id = target
                        .app_id
                        .clone()
                        .context("--app-id is required for hwood app upgrade")?;
                    let next_ep =
                        next_schema_epoch.context("--next-schema-epoch is required")?;
                    let hws_p = hws_file.context("--hws-file is required")?;
                    let new_hws_source = std::fs::read_to_string(&hws_p)?;
                    let mut c = UpgradeHostedAppSchemaCert {
                        app_id: app_id.trim().to_ascii_lowercase(),
                        next_schema_epoch: next_ep,
                        new_hws_source,
                        migration_sql,
                        reason,
                        nonce: format!("upg:{}:{next_ep}:{}", app_id, Uuid::now_v7()),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_upgrade_hosted_app_schema_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/app/schema/upgrade",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        AppCommand::PublishStatic {
            target,
            ceremony,
            dir,
            release_epoch,
            spa_fallback,
            csp,
            uploader_admin_key,
            reason,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let cert: PublishHostedAppStaticBundleCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: PublishHostedAppStaticBundleCert = load_cert_json(app_path)?;
                    let msg = canonical_publish_hosted_app_static_bundle_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let app_id = target
                        .app_id
                        .clone()
                        .context("--app-id is required for hwood app publish-static")?;
                    let build_dir =
                        dir.context("--dir <build_web_dir> is required for publish-static")?;
                    let rel_ep = release_epoch.context("--release-epoch is required")?;
                    let uploader_kf = uploader_admin_key
                        .or_else(|| ceremony.signer_keys.first().cloned())
                        .context("Pass --uploader-admin-key or at least one --signer-key to upload static assets")?;
                    let (aid, uploader_gov) = resolve_admin_identity(&uploader_kf, None)?;

                    let mut discovered = Vec::new();
                    collect_files_recursive(&build_dir, &build_dir, &mut discovered)?;
                    if discovered.is_empty() {
                        bail!("Static build directory {} contains no files", build_dir.display());
                    }

                    let mut files_map = BTreeMap::new();
                    for (url_path, disk_path) in discovered {
                        let bytes = std::fs::read(&disk_path)?;
                        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
                        let (mime, cache_ctl) = guess_mime_and_cache(&url_path);
                        let manifest = upload_blob_chunked_pfs(
                            &transport,
                            &aid,
                            &uploader_gov,
                            mime,
                            &bytes,
                        )
                        .await?;
                        files_map.insert(
                            url_path,
                            StaticAssetEntry {
                                content_type: mime.to_string(),
                                size_bytes: bytes.len() as u64,
                                blake3_hex,
                                cache_control: cache_ctl.to_string(),
                                blob_manifest: manifest,
                            },
                        );
                    }

                    let spa_fb = if spa_fallback.trim().is_empty() {
                        None
                    } else {
                        Some(spa_fallback)
                    };
                    let mut c = PublishHostedAppStaticBundleCert {
                        app_id: app_id.trim().to_ascii_lowercase(),
                        bundle: StaticWebBundleManifest {
                            release_epoch: rel_ep,
                            files: files_map,
                            spa_fallback_path: spa_fb,
                            content_security_policy: csp,
                            published_at_ms: current_unix_ms(),
                        },
                        reason,
                        nonce: format!("static:{}:{rel_ep}:{}", app_id, Uuid::now_v7()),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_publish_hosted_app_static_bundle_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/app/static/publish",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        AppCommand::Lifecycle {
            target,
            ceremony,
            target_app_id,
            op,
            domains,
            max_rps_quota,
            reason,
        } => {
            let cert: HostedAppLifecycleCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: HostedAppLifecycleCert = load_cert_json(app_path)?;
                    let msg = canonical_hosted_app_lifecycle_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let (g, _) = target.load_genesis()?;
                    let aid = target_app_id
                        .context("--target-app-id is required")?
                        .trim()
                        .to_ascii_lowercase();
                    let op_str = op
                        .context("--op is required (suspend|resume|update-quota-domains|retire-and-zero-wipe)")?;
                    let operation = match op_str.trim().to_ascii_lowercase().as_str() {
                        "suspend" => HostedAppLifecycleOp::Suspend,
                        "resume" => HostedAppLifecycleOp::Resume,
                        "update-quota-domains" | "update_quota_and_domains" => {
                            HostedAppLifecycleOp::UpdateQuotaAndDomains {
                                domains,
                                max_rps_quota,
                            }
                        }
                        "retire-and-zero-wipe" | "retire_and_zero_wipe" => {
                            HostedAppLifecycleOp::RetireAndZeroWipe
                        }
                        other => bail!("Unsupported lifecycle --op '{other}'"),
                    };
                    let mut c = HostedAppLifecycleCert {
                        platform: g.platform,
                        app_id: aid.clone(),
                        operation,
                        reason,
                        nonce: format!("life:{aid}:{}", Uuid::now_v7()),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_hosted_app_lifecycle_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/platform/v1/apps/lifecycle",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
    }
}

// =============================================================================
// `hwood gov` — Tier-1 Platform & Tier-2 Per-App Multisig Governance CLI
// =============================================================================

#[derive(Debug, Subcommand)]
pub enum GovCommand {
    /// Queries signed BFT cluster status (`GET /cluster/status`)
    Status {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
    },
    /// Queries live & BFT-persisted ACME TLS status (`GET /admin/v1/tls/status`)
    TlsStatus {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
    },
    /// Triggers immediate ACME renewal and clears per-slot failure backoff (`POST /admin/v1/tls/renew`)
    TlsRenew {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
    },
    /// Previews compensating rollback impact without mutating state (`POST /admin/v1/rollback/dry-run`)
    RollbackDryRun {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[arg(long)]
        admin_key: PathBuf,
        #[arg(long)]
        admin_id: Option<String>,
        #[arg(long)]
        target_lsn: u64,
        #[arg(long = "skip-table")]
        skip_tables: Vec<String>,
    },
    /// Executes an `M`-of-`N` compensating cluster/vault rollback (`POST /admin/v1/rollback/execute`)
    Rollback {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        target_lsn: Option<u64>,
        #[arg(long)]
        expected_head_lsn: Option<u64>,
        #[arg(long = "skip-table")]
        skip_tables: Vec<String>,
        #[arg(long, default_value = "Authorized M-of-N rollback via hwood CLI")]
        reason: String,
    },
    /// Live zero-downtime `ChaCha20-Poly1305` disk DEK rotation across Platform + Hosted Vaults (`POST /admin/v1/storage/rotate-dek`)
    RotateDek {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        node_id: Option<u64>,
        /// Path to `0600` 32-byte keyfile (loaded if existing, or generated atomically if missing!)
        #[arg(long)]
        new_disk_key_file: PathBuf,
        #[arg(long, default_value = "Online validator disk DEK rotation via hwood CLI")]
        reason: String,
    },
    /// Emergency `1`-of-`N` freeze or `M`-of-`N` unfreeze of a principal (`POST /admin/v1/accounts/freeze`)
    Freeze {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        principal_id: Option<String>,
        #[arg(long, default_value_t = false)]
        unfreeze: bool,
        #[arg(long, default_value = "Principal freeze/unfreeze via hwood CLI")]
        reason: String,
    },
    /// Upserts an Admin Role (`POST /admin/v1/rbac/roles/upsert`)
    UpsertRole {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        role_name: Option<String>,
        #[arg(long = "permission")]
        permissions: Vec<String>,
        #[arg(long, default_value_t = 1)]
        key_epoch: u64,
        #[arg(long)]
        role_x25519_pubkey_hex: Option<String>,
        #[arg(long, default_value = "Upsert admin role via hwood CLI")]
        reason: String,
    },
    /// Onboards or updates an Operational Admin (`POST /admin/v1/rbac/admins/upsert`)
    UpsertAdmin {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        admin_id: Option<String>,
        #[arg(long)]
        label: Option<String>,
        /// Path to `0600` Admin keyfile (loads or generates & signs Admin PoP automatically)
        #[arg(long)]
        admin_key_file: Option<PathBuf>,
        #[arg(long = "role")]
        roles: Vec<String>,
        #[arg(long = "permission")]
        direct_permissions: Vec<String>,
        #[arg(long)]
        max_decrypt_grants_per_min: Option<u32>,
        #[arg(long, default_value = "Upsert operational admin via hwood CLI")]
        reason: String,
    },
    /// Revokes an Operational Admin (`POST /admin/v1/rbac/admins/revoke`)
    RevokeAdmin {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        admin_id: Option<String>,
        #[arg(long, default_value = "Revoke operational admin via hwood CLI")]
        reason: String,
    },
    /// Upserts a Machine Side-App `service_role` (`POST /admin/v1/rbac/service-roles/upsert`)
    UpsertServiceRole {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        role_name: Option<String>,
        /// Access mode: `query_only`, `mutation_only`, or `query_and_mutation`
        #[arg(long, default_value = "query_only")]
        mode: String,
        #[arg(long = "query-table")]
        query_tables: Vec<String>,
        #[arg(long = "stream-table")]
        stream_tables: Vec<String>,
        #[arg(long = "permission")]
        permissions: Vec<String>,
        #[arg(long, default_value_t = 1)]
        key_epoch: u64,
        #[arg(long)]
        role_x25519_pubkey_hex: Option<String>,
        #[arg(long, default_value = "Upsert Side-App service_role via hwood CLI")]
        reason: String,
    },
    /// Onboards or updates a Machine Side-App `ServicePrincipal` (`POST /admin/v1/rbac/services/upsert`)
    UpsertService {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        service_id: Option<String>,
        #[arg(long)]
        label: Option<String>,
        /// Path to `0600` Service keyfile (loads or generates & signs ServicePoP automatically)
        #[arg(long)]
        service_key_file: Option<PathBuf>,
        #[arg(long = "service-role")]
        service_roles: Vec<String>,
        #[arg(long)]
        mode_override: Option<String>,
        #[arg(long = "query-table")]
        extra_query_tables: Vec<String>,
        #[arg(long = "stream-table")]
        extra_stream_tables: Vec<String>,
        #[arg(long = "permission")]
        extra_permissions: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_decrypt_grants_per_min: u32,
        #[arg(long, default_value = "Upsert Side-App ServicePrincipal via hwood CLI")]
        reason: String,
    },
    /// Instantly revokes a Machine Side-App `ServicePrincipal` (`POST /admin/v1/rbac/services/revoke`)
    RevokeService {
        #[command(flatten)]
        target: ClusterTargetArgs,
        #[command(flatten)]
        ceremony: MultisigCeremonyArgs,
        #[arg(long)]
        service_id: Option<String>,
        #[arg(long, default_value = "Revoke Side-App ServicePrincipal via hwood CLI")]
        reason: String,
    },
}

fn parse_service_mode(raw: &str) -> Result<ServiceAccessMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "query_only" | "query-only" => Ok(ServiceAccessMode::QueryOnly),
        "mutate_only" | "mutate-only" | "mutation_only" | "mutation-only" => {
            Ok(ServiceAccessMode::MutateOnly)
        }
        "query_and_mutate" | "query-and-mutate" | "query_and_mutation" | "query-and-mutation" => {
            Ok(ServiceAccessMode::QueryAndMutate)
        }
        other => bail!(
            "Invalid service access mode '{other}' (expected query_only | mutate_only | query_and_mutate)"
        ),
    }
}

pub async fn run_gov_cli(cmd: GovCommand) -> Result<()> {
    match cmd {
        GovCommand::Status {
            target,
            admin_key,
            admin_id,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::GET,
                "/cluster/status",
                None,
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::TlsStatus {
            target,
            admin_key,
            admin_id,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::GET,
                "/admin/v1/tls/status",
                None,
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::TlsRenew {
            target,
            admin_key,
            admin_id,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/tls/renew",
                Some(&serde_json::json!({})),
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::RollbackDryRun {
            target,
            admin_key,
            admin_id,
            target_lsn,
            skip_tables,
        } => {
            let (_, transport) = target.connect_pfs().await?;
            let (aid, gov) = resolve_admin_identity(&admin_key, admin_id.as_deref())?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rollback/dry-run",
                Some(&serde_json::json!({
                    "target_lsn": target_lsn,
                    "skip_tables": skip_tables,
                })),
                Some((&aid, &gov)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::Rollback {
            target,
            ceremony,
            target_lsn,
            expected_head_lsn,
            skip_tables,
            reason,
        } => {
            let cert: RollbackCert = if let Some(ref sub_path) = ceremony.submit_cert_file {
                load_cert_json(sub_path)?
            } else if let Some(ref app_path) = ceremony.append_cert_file {
                let mut existing: RollbackCert = load_cert_json(app_path)?;
                let msg = canonical_rollback_cert_bytes(
                    existing.target_lsn,
                    existing.expected_head_lsn,
                    &existing.reason,
                    &existing.nonce,
                    existing.expires_at_ms,
                );
                existing.approvals =
                    collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                existing
            } else {
                let tgt = target_lsn.context("--target-lsn is required")?;
                let head = expected_head_lsn.context("--expected-head-lsn is required")?;
                let nonce = target.scoped_nonce("rollback");
                let expires_at_ms =
                    current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000);
                let msg =
                    canonical_rollback_cert_bytes(tgt, head, &reason, &nonce, expires_at_ms);
                let approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                RollbackCert {
                    target_lsn: tgt,
                    expected_head_lsn: head,
                    reason,
                    nonce,
                    expires_at_ms,
                    approvals,
                }
            };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rollback/execute",
                Some(&serde_json::json!({
                    "cert": cert,
                    "skip_tables": skip_tables,
                })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::RotateDek {
            mut target,
            ceremony,
            node_id,
            new_disk_key_file,
            reason,
        } => {
            let new_dek_auth =
                GovernanceAuthority::load_or_generate_keyfile(&new_disk_key_file)?;
            let new_dek = new_dek_auth.seed_bytes();
            let new_dek_hex = hex::encode(new_dek);
            let new_dek_b3 = blake3::hash(&new_dek).to_hex().to_string();

            let cert: RotateNodeDekCert = if let Some(ref sub_path) = ceremony.submit_cert_file {
                load_cert_json(sub_path)?
            } else if let Some(ref app_path) = ceremony.append_cert_file {
                let mut existing: RotateNodeDekCert = load_cert_json(app_path)?;
                let msg = canonical_rotate_dek_bytes(
                    existing.node_id,
                    &existing.new_dek_blake3_hex,
                    &existing.reason,
                    &existing.nonce,
                    existing.expires_at_ms,
                );
                existing.approvals =
                    collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                existing
            } else {
                let nid = node_id.context("--node-id is required for rotate-dek")?;
                let nonce = format!("plat:rot_dek:{nid}:{}", Uuid::now_v7());
                let expires_at_ms =
                    current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000);
                let msg = canonical_rotate_dek_bytes(
                    nid,
                    &new_dek_b3,
                    &reason,
                    &nonce,
                    expires_at_ms,
                );
                let approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                RotateNodeDekCert {
                    node_id: nid,
                    new_dek_blake3_hex: new_dek_b3,
                    reason,
                    nonce,
                    expires_at_ms,
                    approvals,
                }
            };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            // Pin PFS connection specifically to `cert.node_id`'s endpoint URL!
            if target.endpoints.is_empty() {
                let (g, _) = target.load_genesis()?;
                let member = g
                    .members
                    .iter()
                    .find(|m| m.node_id == cert.node_id)
                    .with_context(|| format!("Node {} not found in genesis members", cert.node_id))?;
                target.endpoints = vec![member.http_addr.clone()];
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/storage/rotate-dek",
                Some(&serde_json::json!({
                    "cert": cert,
                    "new_dek_hex": new_dek_hex,
                })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::Freeze {
            target,
            ceremony,
            principal_id,
            unfreeze,
            reason,
        } => {
            let cert: AccountFreezeCert = if let Some(ref sub_path) = ceremony.submit_cert_file {
                load_cert_json(sub_path)?
            } else if let Some(ref app_path) = ceremony.append_cert_file {
                let mut existing: AccountFreezeCert = load_cert_json(app_path)?;
                let msg = canonical_account_freeze_bytes(
                    &existing.principal_id,
                    existing.freeze,
                    &existing.reason,
                    &existing.nonce,
                    existing.expires_at_ms,
                );
                existing.approvals =
                    collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                existing
            } else {
                let pid = principal_id.context("--principal-id is required")?;
                let freeze = !unfreeze;
                let nonce = target.scoped_nonce("freeze");
                let expires_at_ms =
                    current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000);
                let msg =
                    canonical_account_freeze_bytes(&pid, freeze, &reason, &nonce, expires_at_ms);
                let approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                AccountFreezeCert {
                    principal_id: pid,
                    freeze,
                    reason,
                    nonce,
                    expires_at_ms,
                    approvals,
                }
            };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/accounts/freeze",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::UpsertRole {
            target,
            ceremony,
            role_name,
            permissions,
            key_epoch,
            role_x25519_pubkey_hex,
            reason,
        } => {
            let cert: UpsertAdminRoleCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: UpsertAdminRoleCert = load_cert_json(app_path)?;
                    let msg = canonical_upsert_admin_role_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let rname = role_name.context("--role-name is required")?;
                    let x_hex = match role_x25519_pubkey_hex {
                        Some(x) => x,
                        None => {
                            let derived = blake3::derive_key(
                                "HW_CLI_DEFAULT_ROLE_X25519_PUB_V1",
                                format!("{rname}:{key_epoch}").as_bytes(),
                            );
                            hex::encode(derived)
                        }
                    };
                    let mut c = UpsertAdminRoleCert {
                        role_name: rname,
                        permissions,
                        key_epoch,
                        role_x25519_pubkey_hex: x_hex,
                        wrapped_for_superadmin_role: None,
                        wrapped_for_admins: BTreeMap::new(),
                        reason,
                        nonce: target.scoped_nonce("upsert_role"),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_upsert_admin_role_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/roles/upsert",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::UpsertAdmin {
            target,
            ceremony,
            admin_id,
            label,
            admin_key_file,
            roles,
            direct_permissions,
            max_decrypt_grants_per_min,
            reason,
        } => {
            let cert: UpsertAdminAccountCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: UpsertAdminAccountCert = load_cert_json(app_path)?;
                    let msg = canonical_upsert_admin_account_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let aid = admin_id.context("--admin-id is required")?;
                    let lbl = label.unwrap_or_else(|| aid.clone());
                    let kf = admin_key_file.context("--admin-key-file is required")?;
                    let adm_gov = GovernanceAuthority::load_or_generate_keyfile(&kf)?;
                    let ed_hex = hex::encode(adm_gov.public_key_bytes());
                    let (_, x_pub) =
                        derive_admin_x25519_keypair_from_seed(&adm_gov.seed_bytes());
                    let x_hex = hex::encode(x_pub);
                    let pop_msg = canonical_admin_account_pop_bytes(&aid, &ed_hex, &x_hex);
                    let pop_hex = hex::encode(adm_gov.sign_bytes(&pop_msg));
                    let mut c = UpsertAdminAccountCert {
                        admin_id: aid,
                        label: lbl,
                        ed25519_pubkey_hex: ed_hex,
                        x25519_pubkey_hex: x_hex,
                        admin_pop_sig_hex: pop_hex,
                        roles,
                        direct_permissions,
                        max_decrypt_grants_per_min,
                        wrapped_role_keys: BTreeMap::new(),
                        reason,
                        nonce: target.scoped_nonce("upsert_admin"),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_upsert_admin_account_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/admins/upsert",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::RevokeAdmin {
            target,
            ceremony,
            admin_id,
            reason,
        } => {
            let cert: RevokeAdminAccountCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: RevokeAdminAccountCert = load_cert_json(app_path)?;
                    let msg = canonical_revoke_admin_account_bytes(
                        &existing.admin_id,
                        &existing.reason,
                        &existing.nonce,
                        existing.expires_at_ms,
                    );
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let aid = admin_id.context("--admin-id is required")?;
                    let nonce = target.scoped_nonce("revoke_admin");
                    let expires_at_ms =
                        current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000);
                    let msg = canonical_revoke_admin_account_bytes(
                        &aid,
                        &reason,
                        &nonce,
                        expires_at_ms,
                    );
                    let approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    RevokeAdminAccountCert {
                        admin_id: aid,
                        reason,
                        nonce,
                        expires_at_ms,
                        approvals,
                    }
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/admins/revoke",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::UpsertServiceRole {
            target,
            ceremony,
            role_name,
            mode,
            query_tables,
            stream_tables,
            permissions,
            key_epoch,
            role_x25519_pubkey_hex,
            reason,
        } => {
            let cert: UpsertServiceRoleCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: UpsertServiceRoleCert = load_cert_json(app_path)?;
                    let msg = canonical_upsert_service_role_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let rname = role_name.context("--role-name is required")?;
                    let parsed_mode = parse_service_mode(&mode)?;
                    let x_hex = match role_x25519_pubkey_hex {
                        Some(x) => x,
                        None => {
                            let derived = blake3::derive_key(
                                "HW_CLI_DEFAULT_SVC_ROLE_X25519_PUB_V1",
                                format!("{rname}:{key_epoch}").as_bytes(),
                            );
                            hex::encode(derived)
                        }
                    };
                    let mut c = UpsertServiceRoleCert {
                        role_name: rname,
                        mode: parsed_mode,
                        query_tables,
                        stream_tables,
                        permissions,
                        key_epoch,
                        role_x25519_pubkey_hex: x_hex,
                        wrapped_for_services: BTreeMap::new(),
                        reason,
                        nonce: target.scoped_nonce("upsert_svc_role"),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_upsert_service_role_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/service-roles/upsert",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::UpsertService {
            target,
            ceremony,
            service_id,
            label,
            service_key_file,
            service_roles,
            mode_override,
            extra_query_tables,
            extra_stream_tables,
            extra_permissions,
            max_decrypt_grants_per_min,
            reason,
        } => {
            let cert: UpsertServiceAccountCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: UpsertServiceAccountCert = load_cert_json(app_path)?;
                    let msg = canonical_upsert_service_account_bytes(&existing);
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let sid = service_id.context("--service-id is required")?;
                    let lbl = label.unwrap_or_else(|| sid.clone());
                    let kf = service_key_file.context("--service-key-file is required")?;
                    let svc_gov = GovernanceAuthority::load_or_generate_keyfile(&kf)?;
                    let ed_hex = hex::encode(svc_gov.public_key_bytes());
                    let (_, x_pub) =
                        derive_admin_x25519_keypair_from_seed(&svc_gov.seed_bytes());
                    let x_hex = hex::encode(x_pub);
                    let pop_msg = canonical_service_account_pop_bytes(&sid, &ed_hex, &x_hex);
                    let pop_hex = hex::encode(svc_gov.sign_bytes(&pop_msg));
                    let parsed_override = match mode_override {
                        Some(ref m) if !m.trim().is_empty() => Some(parse_service_mode(m)?),
                        _ => None,
                    };
                    let _ = app_scoped_platform_id; // available for future app-scoped service tags
                    let mut c = UpsertServiceAccountCert {
                        service_id: sid,
                        label: lbl,
                        ed25519_pubkey_hex: ed_hex,
                        x25519_pubkey_hex: x_hex,
                        service_pop_sig_hex: pop_hex,
                        mode_override: parsed_override,
                        service_roles,
                        extra_query_tables,
                        extra_stream_tables,
                        extra_permissions,
                        max_decrypt_grants_per_min,
                        wrapped_role_keys: BTreeMap::new(),
                        reason,
                        nonce: target.scoped_nonce("upsert_svc"),
                        expires_at_ms: current_unix_ms()
                            + ceremony.ttl_secs.saturating_mul(1_000),
                        approvals: Vec::new(),
                    };
                    let msg = canonical_upsert_service_account_bytes(&c);
                    c.approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    c
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/services/upsert",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
        GovCommand::RevokeService {
            target,
            ceremony,
            service_id,
            reason,
        } => {
            let cert: RevokeServiceAccountCert =
                if let Some(ref sub_path) = ceremony.submit_cert_file {
                    load_cert_json(sub_path)?
                } else if let Some(ref app_path) = ceremony.append_cert_file {
                    let mut existing: RevokeServiceAccountCert = load_cert_json(app_path)?;
                    let msg = canonical_revoke_service_account_bytes(
                        &existing.service_id,
                        &existing.reason,
                        &existing.nonce,
                        existing.expires_at_ms,
                    );
                    existing.approvals =
                        collect_approvals(existing.approvals, &ceremony.signer_keys, &msg)?;
                    existing
                } else {
                    let sid = service_id.context("--service-id is required")?;
                    let nonce = target.scoped_nonce("revoke_svc");
                    let expires_at_ms =
                        current_unix_ms() + ceremony.ttl_secs.saturating_mul(1_000);
                    let msg = canonical_revoke_service_account_bytes(
                        &sid,
                        &reason,
                        &nonce,
                        expires_at_ms,
                    );
                    let approvals = collect_approvals(Vec::new(), &ceremony.signer_keys, &msg)?;
                    RevokeServiceAccountCert {
                        service_id: sid,
                        reason,
                        nonce,
                        expires_at_ms,
                        approvals,
                    }
                };
            if finalize_or_emit_cert(&ceremony, &cert)? {
                return Ok(());
            }
            let (_, transport) = target.connect_pfs().await?;
            let res = send_pfs_json(
                &transport,
                Method::POST,
                "/admin/v1/rbac/services/revoke",
                Some(&serde_json::json!({ "cert": cert })),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_replica_listen_addrs_handles_portless_https_vpc_dns_nat_ip_and_loopback() {
        // 1. Portless production HTTPS URL + VPC internal DNS mesh hostname
        let (h1, m1) = resolve_replica_listen_addrs(
            "https://rep101.apps.yourdomain.com",
            "rep101-internal.vpc.local:19080",
            None,
        )
        .unwrap();
        assert_eq!(h1, "0.0.0.0:443".parse().unwrap());
        assert_eq!(m1, "0.0.0.0:19080".parse().unwrap());

        // 2. Explicit custom port + AWS Elastic/NAT public IP (must bind 0.0.0.0 on guest VM NIC!)
        let (h2, m2) = resolve_replica_listen_addrs(
            "https://54.210.11.22:8443",
            "54.210.11.22:29080",
            None,
        )
        .unwrap();
        assert_eq!(h2, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(m2, "0.0.0.0:29080".parse().unwrap());

        // 3. Single-host local loopback test harness preserves 127.0.0.1
        let (h3, m3) = resolve_replica_listen_addrs(
            "https://127.0.0.1:18440",
            "127.0.0.1:19441",
            None,
        )
        .unwrap();
        assert_eq!(h3, "127.0.0.1:18440".parse().unwrap());
        assert_eq!(m3, "127.0.0.1:19441".parse().unwrap());

        // 4. Explicit `--replica-bind-ip` override
        let bind_ov: IpAddr = "10.10.1.99".parse().unwrap();
        let (h4, m4) = resolve_replica_listen_addrs(
            "https://rep101.apps.yourdomain.com",
            "rep101.vpc.internal:19080",
            Some(bind_ov),
        )
        .unwrap();
        assert_eq!(h4, "10.10.1.99:443".parse().unwrap());
        assert_eq!(m4, "10.10.1.99:19080".parse().unwrap());
    }
}
