//! Multi-App Virtual Hosting (`SNI` + `Host` `:443` Router), Isolated Per-App `HeartwoodDatabase`
//! Vaults (`data/apps/<app_id>/`), Three-Tier Platform vs. Per-App Governance, and Same-Origin
//! `BLAKE3`-Verified Static Web / WASM Frontend Hosting.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use heartwood_bft::{
    DeployHostedAppCert, HostedAppLifecycleCert, HostedAppLifecycleOp, MysticetiNode,
    PublishHostedAppStaticBundleCert, RollbackMultisigPolicy, UpgradeHostedAppSchemaCert,
    app_scoped_platform_id, verify_deploy_hosted_app_cert, verify_hosted_app_lifecycle_cert,
    verify_publish_hosted_app_static_bundle_cert, verify_upgrade_hosted_app_schema_cert,
};
use heartwood_blobs::{BlobVault, LocalChunkStore, ScopedPeerChunkMesh, blob_router};
use heartwood_btree::BlobManifestRef;
use heartwood_gateway::CapabilityTokenAuthority;
use heartwood_mesh::TonicMtlsMesh;
use heartwood_schema::{HwsCompiledSchema, HwsError, compile_schema_ast, parse_hws};
use heartwood_sql::{SqlParams, Statement, parse_sql};
use heartwood_storage::{
    CmdOutcome, CmdPayload, DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS, HeartwoodDatabase,
    HeartwoodDbError, HostedAppVaultBridge, HostedVaultSnapshotMeta, PersistedHostedAppRecord,
    RejectCode, SnapshotChunkManifest, SnapshotSpaceManifest, SnapshotView, StateMachineCmd,
    StaticAssetEntry, StaticWebBundleManifest, StorageSnapshot, VIRTUAL_SPACE_LOCAL_MASK,
    VIRTUAL_SPACE_SLOT_SHIFT,
};
use heartwood_wal::wipe_slice;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use tokio::sync::Notify;

use crate::acme::acme_public_router;
use crate::autoscale::{autoscale_public_router, zero_wipe_and_remove_dir};
use crate::envelope::{
    DynamicTlsCertResolver, PfsEnvelopeState, extract_request_hostname,
    hostname_matches_cert_domains, pfs_handshake_router,
};
use crate::hws_runtime::HwsRuntime;
use crate::security::{
    BftRollbackCertVerifier, HttpSecurityState, apply_cors_headers, key_reset_admin_router,
    rollback_admin_router, verify_signed_admin_headers,
};
use crate::{AppContext, HeartwoodBlobUploadAuthenticator};

pub const HDR_APP_ID: &str = "x-hw-app-id";
pub const HDR_ASSET_BLAKE3: &str = "x-hw-asset-blake3";
const MAX_RETAINED_APP_WAVE_CHECKPOINTS: usize = 64;
const DEFAULT_STATIC_SPA_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

fn compile_hws(src: &str) -> Result<HwsCompiledSchema, HwsError> {
    let ast = parse_hws(src)?;
    compile_schema_ast(ast)
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Deterministically derives the per-app isolated `ChaCha20-Poly1305` vault Data Encryption Key
/// (`HW_APP_VAULT_SUB_DEK_V1:<node_id>:<app_slot_id>:<app_id>`) from the validator's root disk DEK.
pub fn derive_hosted_app_sub_dek(
    base_node_dek: [u8; 32],
    node_id: u64,
    app_id: &str,
    app_slot_id: u16,
) -> [u8; 32] {
    let context = format!("HW_APP_VAULT_SUB_DEK_V1:{node_id}:{app_slot_id}:{app_id}");
    blake3::derive_key(&context, &base_node_dek)
}

fn derive_app_vault_sub_dek(
    base_node_dek: Option<[u8; 32]>,
    node_id: u64,
    app_id: &str,
    app_slot_id: u16,
) -> Option<[u8; 32]> {
    base_node_dek.map(|dek| derive_hosted_app_sub_dek(dek, node_id, app_id, app_slot_id))
}

fn normalize_domain_list(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for d in raw {
        let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || clean.contains('/') || clean.contains(' ') {
            return Err(format!("Invalid domain entry '{d}'"));
        }
        if let Some(rest) = clean.strip_prefix("*.") {
            if rest.is_empty() || rest.contains('*') {
                return Err(format!("Invalid wildcard domain '{d}'"));
            }
        } else if clean.contains('*') {
            return Err(format!("Wildcard '*' only allowed as leading '*.' in '{d}'"));
        }
        if !out.contains(&clean) {
            out.push(clean);
        }
    }
    if out.is_empty() {
        return Err("At least one domain is required for a hosted app".into());
    }
    Ok(out)
}

fn is_reserved_api_path(path: &str) -> bool {
    matches!(
        path,
        "/healthz" | "/readyz" | "/metrics" | "/cluster/status" | "/schema/contract.json"
    ) || path.starts_with("/api/")
        || path.starts_with("/auth/")
        || path.starts_with("/admin/")
        || path.starts_with("/platform/")
        || path.starts_with("/service/")
        || path.starts_with("/realtime/")
        || path.starts_with("/blobs/")
        || path.starts_with("/sideapp/")
        || path.starts_with("/.well-known/")
}

fn normalize_static_asset_path(raw_path: &str) -> Option<String> {
    if raw_path.contains("..") || raw_path.contains('\\') || raw_path.contains('\0') {
        return None;
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Some("/index.html".to_string());
    }
    if !trimmed.starts_with('/') {
        Some(format!("/{trimmed}"))
    } else {
        Some(trimmed.to_string())
    }
}

fn path_has_file_extension(norm_path: &str) -> bool {
    let last_seg = norm_path.rsplit('/').next().unwrap_or("");
    last_seg.contains('.')
}

pub struct HostedAppInstance {
    pub app_id: String,
    pub app_slot_id: u16,
    pub is_secondary_shared_vault: bool,
    pub vault_dir: PathBuf,
    pub db: HeartwoodDatabase,
    pub compiled: RwLock<Arc<HwsCompiledSchema>>,
    pub record: RwLock<PersistedHostedAppRecord>,
    pub live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    pub allow_key_reset: Arc<AtomicBool>,
    pub require_encrypted_payloads: Arc<AtomicBool>,
    pub sec_state: HttpSecurityState,
    pub hws_rt: RwLock<Arc<HwsRuntime>>,
    pub router: RwLock<Router>,
    rps_bucket: Mutex<(f64, Instant)>,
}

impl HostedAppInstance {
    pub fn is_suspended(&self) -> bool {
        self.record.read().suspended
    }

    /// Independent per-app RPS quota limiter (noisy-neighbor isolation so a traffic flood on `App A`
    /// returns `429 Too Many Requests` on `App A` while leaving `App B..Z` completely unaffected!).
    pub fn check_app_rps_quota(&self) -> bool {
        let Some(rps_u32) = self.record.read().max_rps_quota else {
            return true;
        };
        if rps_u32 == 0 {
            return false;
        }
        let rps = rps_u32 as f64;
        let burst = rps.max(1.0);
        let now = Instant::now();
        let mut bucket = self.rps_bucket.lock();
        let elapsed = now.duration_since(bucket.1).as_secs_f64();
        bucket.0 = (bucket.0 + elapsed * rps).min(burst);
        bucket.1 = now;
        if bucket.0 >= 1.0 {
            bucket.0 -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn matches_static_web_path(&self, raw_path: &str) -> bool {
        if is_reserved_api_path(raw_path) {
            return false;
        }
        let Some(norm) = normalize_static_asset_path(raw_path) else {
            return false;
        };
        let rec = self.record.read();
        let Some(ref bundle) = rec.static_web_bundle else {
            return false;
        };
        if bundle.files.contains_key(&norm) {
            return true;
        }
        if !path_has_file_extension(&norm) {
            if let Some(ref fb) = bundle.spa_fallback_path {
                return bundle.files.contains_key(fb);
            }
        }
        false
    }
}

type PinnedWaveVaults = BTreeMap<u16, (String, Arc<SnapshotView>)>;

pub struct MultiAppPlatformManager {
    platform_name: String,
    node_id: u64,
    apps_root_dir: PathBuf,
    base_node_dek: Arc<RwLock<Option<[u8; 32]>>>,
    platform_secret: Vec<u8>,
    require_authenticated_blob_uploads: bool,
    platform_db: HeartwoodDatabase,
    bft: Arc<MysticetiNode>,
    mesh: Arc<TonicMtlsMesh>,
    base_ctx: AppContext,
    base_blobs: BlobVault,
    cap_authority: CapabilityTokenAuthority,
    pfs_state: PfsEnvelopeState,
    platform_live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    tls_resolver: Option<Arc<DynamicTlsCertResolver>>,
    #[allow(dead_code)]
    acme_trigger: Option<Arc<Notify>>,
    apps_by_id: DashMap<String, Arc<HostedAppInstance>>,
    exact_domains: DashMap<String, Arc<HostedAppInstance>>,
    wildcard_domains: RwLock<Vec<(String, Arc<HostedAppInstance>)>>,
    wave_checkpoints: Mutex<VecDeque<(u64, PinnedWaveVaults)>>,
}

impl MultiAppPlatformManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new_and_restore(
        platform_name: String,
        node_id: u64,
        data_dir: PathBuf,
        base_node_dek: Option<[u8; 32]>,
        platform_secret: Vec<u8>,
        require_authenticated_blob_uploads: bool,
        platform_db: HeartwoodDatabase,
        bft: Arc<MysticetiNode>,
        mesh: Arc<TonicMtlsMesh>,
        base_ctx: AppContext,
        base_blobs: BlobVault,
        cap_authority: CapabilityTokenAuthority,
        pfs_state: PfsEnvelopeState,
        platform_sec_state: HttpSecurityState,
        platform_live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
        tls_resolver: Option<Arc<DynamicTlsCertResolver>>,
        acme_trigger: Option<Arc<Notify>>,
    ) -> anyhow::Result<Arc<Self>> {
        let apps_root_dir = data_dir.join("apps");
        std::fs::create_dir_all(&apps_root_dir)?;
        let mgr = Arc::new(Self {
            platform_name,
            node_id,
            apps_root_dir,
            base_node_dek: Arc::new(RwLock::new(base_node_dek)),
            platform_secret,
            require_authenticated_blob_uploads,
            platform_db: platform_db.clone(),
            bft,
            mesh,
            base_ctx,
            base_blobs,
            cap_authority,
            pfs_state: pfs_state.clone(),
            platform_live_policy,
            tls_resolver,
            acme_trigger,
            apps_by_id: DashMap::new(),
            exact_domains: DashMap::new(),
            wildcard_domains: RwLock::new(Vec::new()),
            wave_checkpoints: Mutex::new(VecDeque::with_capacity(
                MAX_RETAINED_APP_WAVE_CHECKPOINTS + 2,
            )),
        });

        // Restore any already-persisted hosted applications from `SPACE_HOSTED_APPS` on node restart,
        // initializing primary database vaults before any secondary `shared_vault_id` subdomain APIs!
        let mut persisted_apps = platform_db.list_hosted_apps();
        persisted_apps.sort_by_key(|r| (r.is_secondary_shared_vault_api(), r.app_slot_id));
        for rec in persisted_apps {
            let inst = mgr.open_or_build_instance(rec, false, 0, false)?;
            mgr.register_instance(inst);
        }
        mgr.record_wave_checkpoint(platform_db.applied_lsn());

        // Bind `PfsEnvelopeState` callbacks for per-app `SessionTicketPayload.app_scope` domain
        // separation and static web bundle exemption!
        {
            let mgr_scope = Arc::clone(&mgr);
            pfs_state.set_app_scope_resolver(Arc::new(move |headers, uri| {
                mgr_scope
                    .resolve_hosted_app(headers, uri)
                    .map(|a| a.app_id.clone())
            }));
            let mgr_static = Arc::clone(&mgr);
            pfs_state.set_static_asset_matcher(Arc::new(move |headers, uri| {
                mgr_static
                    .resolve_hosted_app(headers, uri)
                    .is_some_and(|a| !a.is_suspended() && a.matches_static_web_path(uri.path()))
            }));
            let mgr_cors = Arc::clone(&mgr);
            platform_sec_state.set_hosted_app_cors_checker(Arc::new(move |headers, uri, origin| {
                mgr_cors.resolve_hosted_app(headers, uri).map(|inst| {
                    inst.record
                        .read()
                        .allowed_cors_origins
                        .iter()
                        .any(|o| o == origin)
                })
            }));
        }

        platform_db.set_hosted_app_bridge(Arc::clone(&mgr) as Arc<dyn HostedAppVaultBridge>);
        Ok(mgr)
    }

    pub fn get_app_instance(&self, app_id: &str) -> Option<Arc<HostedAppInstance>> {
        self.apps_by_id
            .get(&app_id.trim().to_ascii_lowercase())
            .map(|e| Arc::clone(e.value()))
    }

    pub fn list_app_instances(&self) -> Vec<Arc<HostedAppInstance>> {
        self.apps_by_id
            .iter()
            .map(|e| Arc::clone(e.value()))
            .collect()
    }

    /// Resolves an incoming HTTP/1.1 or HTTP/2 request to a virtual-hosted `HostedAppInstance`
    /// in $O(1)$ via:
    /// 1. `Host` / `:authority` domain match (`pay.apps.yourdomain.com`, `clinic.custom.test`), OR
    /// 2. Explicit `x-hw-app-id: <app_id>` header when connecting directly to a validator's
    ///    individual `:443` node hostname (`node1.apps.yourdomain.com`, `rep101.apps.yourdomain.com`,
    ///    `localhost`, or raw IP) for Browser WASM & Native `:443` P2C load balancing!
    ///    (Note: `envelope_encryption_middleware` already enforces `SNI == Host` and seals `app_id`
    ///    into `SessionTicketPayload.app_scope`, blocking cross-app ticket replay with `401`.)
    pub fn resolve_hosted_app(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> Option<Arc<HostedAppInstance>> {
        let host_opt = extract_request_hostname(headers, uri);
        if let Some(ref host) = host_opt {
            if let Some(hit) = self.exact_domains.get(host) {
                return Some(Arc::clone(hit.value()));
            }
            for (pat, inst) in self.wildcard_domains.read().iter() {
                if hostname_matches_cert_domains(host, std::slice::from_ref(pat)) {
                    return Some(Arc::clone(inst));
                }
            }
        }
        if let Some(hdr_id) = headers
            .get(HDR_APP_ID)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            return self.apps_by_id.get(&hdr_id).map(|e| Arc::clone(e.value()));
        }
        None
    }

    fn register_instance(&self, inst: Arc<HostedAppInstance>) {
        self.apps_by_id
            .insert(inst.app_id.clone(), Arc::clone(&inst));
        self.rebuild_domain_routing_tables();
    }

    fn unregister_instance(&self, app_id: &str) -> Option<Arc<HostedAppInstance>> {
        let removed = self.apps_by_id.remove(app_id).map(|(_, v)| v);
        self.rebuild_domain_routing_tables();
        removed
    }

    fn rebuild_domain_routing_tables(&self) {
        self.exact_domains.clear();
        let mut wilds = Vec::new();
        let mut all: Vec<Arc<HostedAppInstance>> = self
            .apps_by_id
            .iter()
            .map(|e| Arc::clone(e.value()))
            .collect();
        all.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        for inst in all {
            let domains = inst.record.read().domains.clone();
            for d in domains {
                if d.starts_with("*.") {
                    wilds.push((d, Arc::clone(&inst)));
                } else {
                    self.exact_domains.insert(d, Arc::clone(&inst));
                }
            }
        }
        *self.wildcard_domains.write() = wilds;
    }

    fn sibling_schemas_for_vault(
        &self,
        vault_slot_id: u16,
        exclude_app_id: Option<&str>,
    ) -> Vec<(String, Arc<HwsCompiledSchema>)> {
        let mut out = Vec::new();
        for entry in self.apps_by_id.iter() {
            let inst = entry.value();
            if inst.app_slot_id == vault_slot_id
                && exclude_app_id.is_none_or(|ex| !inst.app_id.eq_ignore_ascii_case(ex))
            {
                out.push((inst.app_id.clone(), Arc::clone(&inst.compiled.read())));
            }
        }
        out
    }

    fn open_or_build_instance(
        self: &Arc<Self>,
        rec: PersistedHostedAppRecord,
        apply_initial_ddl: bool,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> anyhow::Result<Arc<HostedAppInstance>> {
        let compiled = Arc::new(compile_hws(&rec.hws_source)?);

        if rec.is_secondary_shared_vault_api() {
            let primary_id = rec.effective_vault_id().trim().to_ascii_lowercase();
            let primary_inst = self.get_app_instance(&primary_id).ok_or_else(|| {
                anyhow::anyhow!(
                    "Primary shared vault '{primary_id}' is not mounted for secondary API '{}'",
                    rec.app_id
                )
            })?;
            if primary_inst.is_secondary_shared_vault {
                anyhow::bail!(
                    "shared_vault_id '{primary_id}' cannot reference another secondary API; point directly to the primary vault"
                );
            }
            let siblings =
                self.sibling_schemas_for_vault(primary_inst.app_slot_id, Some(&rec.app_id));
            let additive_alters =
                validate_shared_vault_hws_compatibility(&primary_inst.db, &siblings, &compiled)
                    .map_err(|e| anyhow::anyhow!(e))?;

            let app_db = primary_inst.db.clone();
            if apply_initial_ddl {
                let mut cmds = Vec::new();
                if !compiled.ddl_sql.trim().is_empty() {
                    cmds.push(StateMachineCmd {
                        idempotency_key: format!("app:{}:shared_init_ddl:epoch_1", rec.app_id),
                        payload: CmdPayload::SqlMutation {
                            sql: compiled.ddl_sql.clone(),
                            params: SqlParams::new(),
                            base_read_lsn: None,
                        },
                    });
                }
                for (idx, alter_sql) in additive_alters.into_iter().enumerate() {
                    cmds.push(StateMachineCmd {
                        idempotency_key: format!(
                            "app:{}:shared_init_alter:{idx}:epoch_1",
                            rec.app_id
                        ),
                        payload: CmdPayload::SqlMutation {
                            sql: alter_sql,
                            params: SqlParams::new(),
                            base_read_lsn: None,
                        },
                    });
                }
                if !cmds.is_empty() {
                    let next_lsn = app_db.applied_lsn() + 1;
                    let outcomes = app_db.apply_committed_batch_with_sync_for_app(
                        Some(&rec.app_id),
                        next_lsn,
                        wave_hlc_ts,
                        &cmds,
                        sync_wal,
                    )?;
                    for out in outcomes {
                        if let CmdOutcome::Rejected { message, .. } = out {
                            anyhow::bail!("Shared-vault DDL rejected: {message}");
                        }
                    }
                }
            }

            let live_policy = Arc::clone(&primary_inst.live_policy);
            let allow_key_reset = Arc::clone(&primary_inst.allow_key_reset);
            let require_encrypted_payloads =
                Arc::new(AtomicBool::new(rec.require_encrypted_payloads));
            let app_sec_state = HttpSecurityState::new_with_edge_shield(
                rec.allowed_cors_origins.clone(),
                rec.max_rps_quota,
                &self.platform_secret,
                Vec::new(),
                14,
            );
            let app_hws_rt = HwsRuntime::new_for_hosted_app(
                rec.app_id.clone(),
                Arc::clone(&compiled),
                app_db.clone(),
                Arc::clone(&self.bft),
                BTreeMap::new(),
                Arc::clone(&live_policy),
                Arc::clone(&allow_key_reset),
            );
            let init_burst = rec.max_rps_quota.unwrap_or(1_000).max(1) as f64;
            let inst = Arc::new(HostedAppInstance {
                app_id: rec.app_id.clone(),
                app_slot_id: primary_inst.app_slot_id,
                is_secondary_shared_vault: true,
                vault_dir: primary_inst.vault_dir.clone(),
                db: app_db,
                compiled: RwLock::new(Arc::clone(&compiled)),
                record: RwLock::new(rec),
                live_policy,
                allow_key_reset,
                require_encrypted_payloads,
                sec_state: app_sec_state,
                hws_rt: RwLock::new(Arc::clone(&app_hws_rt)),
                router: RwLock::new(Router::new()),
                rps_bucket: Mutex::new((init_burst, Instant::now())),
            });
            let built_router = self.build_router_for_instance(&inst, &compiled, &app_hws_rt);
            *inst.router.write() = built_router;
            return Ok(inst);
        }

        let vault_dir = self.apps_root_dir.join(&rec.app_id);
        std::fs::create_dir_all(&vault_dir)?;

        let cur_base_dek = *self.base_node_dek.read();
        let mut sub_dek =
            derive_app_vault_sub_dek(cur_base_dek, self.node_id, &rec.app_id, rec.app_slot_id);

        // Per-vault physically isolated `LocalChunkStore` (`data/apps/<app_id>/blob_chunks/`) + `BlobVault`
        // preventing cross-app `/blobs` BOLA and guaranteeing 100% `.chk` zero-wipe on retirement!
        let vault_chunk_store = match sub_dek {
            Some(ref d) => LocalChunkStore::open_with_node_dek(&vault_dir, d)?,
            None => {
                let mut dev_seed = Vec::with_capacity(self.platform_secret.len() + 32);
                dev_seed.extend_from_slice(&self.platform_secret);
                dev_seed.extend_from_slice(&self.node_id.to_le_bytes());
                dev_seed.extend_from_slice(&rec.app_slot_id.to_le_bytes());
                let mut dev_dek =
                    blake3::derive_key("HW_APP_VAULT_DEV_BLOB_DEK_V1", &dev_seed);
                let cs = LocalChunkStore::open_with_node_dek(&vault_dir, &dev_dek)?;
                wipe_slice(&mut dev_dek);
                cs
            }
        };
        self.mesh
            .register_scoped_chunk_store(rec.app_slot_id, vault_chunk_store.clone());
        let scoped_mesh = Arc::new(ScopedPeerChunkMesh {
            slot_id: rec.app_slot_id,
            inner: Arc::clone(self.base_blobs.peer_mesh()),
        });
        let vault_blobs = BlobVault::new(
            vault_chunk_store,
            scoped_mesh,
            &self.platform_secret,
            self.base_blobs.replication_factor(),
            self.base_blobs.require_signed_reads(),
        )
        .with_max_blob_size(self.base_blobs.max_blob_size_bytes());

        let app_db = HeartwoodDatabase::open_with_vault_and_dek(&vault_dir, vault_blobs, sub_dek)?;
        if let Some(ref mut d) = sub_dek {
            wipe_slice(d);
        }
        let max_rb_events = if rec.online_rollback_max_events == 0 {
            DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS
        } else {
            rec.online_rollback_max_events
        };
        app_db.set_online_rollback_max_events(max_rb_events);

        let persisted_gov = app_db.persisted_governance_state().ok().flatten();
        let init_policy = match &persisted_gov {
            Some(pg) if pg.threshold >= 2 && pg.operator_pubkeys.len() >= 2 => {
                RollbackMultisigPolicy {
                    threshold: pg.threshold,
                    operator_pubkeys: pg.operator_pubkeys.clone(),
                }
            }
            _ => RollbackMultisigPolicy {
                threshold: rec.app_superadmin_threshold,
                operator_pubkeys: rec.app_superadmin_pubkeys.clone(),
            },
        };
        let (init_cors, init_rps, init_key_reset, init_req_enc) = match &persisted_gov {
            Some(pg) if pg.policy_epoch > 0 => {
                let capped_rps = match (pg.public_rate_limit_rps, rec.max_rps_quota) {
                    (Some(a), Some(q)) => Some(a.min(q)),
                    (None, Some(q)) => Some(q),
                    (other, None) => other,
                };
                (
                    pg.allowed_cors_origins.clone(),
                    capped_rps,
                    pg.allow_superadmin_key_reset,
                    pg.require_encrypted_payloads || rec.require_encrypted_payloads,
                )
            }
            _ => (
                rec.allowed_cors_origins.clone(),
                rec.max_rps_quota,
                rec.allow_superadmin_key_reset,
                rec.require_encrypted_payloads,
            ),
        };

        let live_policy = Arc::new(RwLock::new(Some(init_policy)));
        let allow_key_reset = Arc::new(AtomicBool::new(init_key_reset));
        let require_encrypted_payloads = Arc::new(AtomicBool::new(init_req_enc));
        let app_sec_state = HttpSecurityState::new_with_edge_shield(
            init_cors,
            init_rps,
            &self.platform_secret,
            Vec::new(),
            14,
        );

        app_db.set_rollback_cert_verifier(Arc::new(BftRollbackCertVerifier {
            live_policy: Arc::clone(&live_policy),
            governance_admin_pubkey: None,
            bft: Arc::clone(&self.bft),
            sec_state: app_sec_state.clone(),
            allow_key_reset: Arc::clone(&allow_key_reset),
            require_encrypted_payloads: Arc::clone(&require_encrypted_payloads),
            scoped_app: Some((rec.app_id.clone(), app_db.clone())),
            expected_platform_scope: Some(app_scoped_platform_id(&self.platform_name, &rec.app_id)),
        }));

        if apply_initial_ddl && app_db.applied_lsn() == 0 && !compiled.ddl_sql.trim().is_empty() {
            app_db.apply_committed_batch_with_sync(
                1,
                wave_hlc_ts,
                &[StateMachineCmd {
                    idempotency_key: format!("app:{}:init_ddl:epoch_1", rec.app_id),
                    payload: CmdPayload::SqlMutation {
                        sql: compiled.ddl_sql.clone(),
                        params: SqlParams::new(),
                        base_read_lsn: None,
                    },
                }],
                sync_wal,
            )?;
        }

        let app_hws_rt = HwsRuntime::new_for_hosted_app(
            rec.app_id.clone(),
            Arc::clone(&compiled),
            app_db.clone(),
            Arc::clone(&self.bft),
            BTreeMap::new(),
            Arc::clone(&live_policy),
            Arc::clone(&allow_key_reset),
        );

        let init_burst = rec.max_rps_quota.unwrap_or(1_000).max(1) as f64;
        let inst = Arc::new(HostedAppInstance {
            app_id: rec.app_id.clone(),
            app_slot_id: rec.app_slot_id,
            is_secondary_shared_vault: false,
            vault_dir,
            db: app_db.clone(),
            compiled: RwLock::new(Arc::clone(&compiled)),
            record: RwLock::new(rec),
            live_policy: Arc::clone(&live_policy),
            allow_key_reset: Arc::clone(&allow_key_reset),
            require_encrypted_payloads,
            sec_state: app_sec_state,
            hws_rt: RwLock::new(Arc::clone(&app_hws_rt)),
            router: RwLock::new(Router::new()),
            rps_bucket: Mutex::new((init_burst, Instant::now())),
        });

        let built_router = self.build_router_for_instance(&inst, &compiled, &app_hws_rt);
        *inst.router.write() = built_router;
        Ok(inst)
    }

    fn build_router_for_instance(
        self: &Arc<Self>,
        inst: &Arc<HostedAppInstance>,
        compiled: &Arc<heartwood_schema::HwsCompiledSchema>,
        app_hws_rt: &Arc<HwsRuntime>,
    ) -> Router {
        let app_ctx = self
            .base_ctx
            .for_hosted_app(inst.app_id.clone(), inst.db.clone());
        let vault_blobs = inst.db.blob_vault().clone();
        let app_blobs = if self.require_authenticated_blob_uploads {
            vault_blobs
                .clone()
                .with_upload_authenticator(Arc::new(HeartwoodBlobUploadAuthenticator {
                    db: inst.db.clone(),
                    hws_rt: Some(Arc::clone(app_hws_rt)),
                    cap_authority: self.cap_authority.clone(),
                    allow_legacy_hmac_sideapp_tokens: false,
                }))
        } else {
            vault_blobs.clone()
        };

        let app_id_hz = inst.app_id.clone();
        let db_hz = inst.db.clone();
        let nid = self.node_id;

        let app_id_rz = inst.app_id.clone();
        let db_rz = inst.db.clone();
        let bft_rz = Arc::clone(&self.bft);

        let api_routes = Router::new()
            .nest(
                "/sideapp/v1",
                crate::service_api::all_or_nothing_sideapp_lockdown_router(),
            )
            .merge(pfs_handshake_router(self.pfs_state.clone()))
            .merge(acme_public_router(self.platform_db.clone()))
            .merge(autoscale_public_router(
                self.platform_name.clone(),
                Arc::clone(&self.bft),
            ))
            .merge(rollback_admin_router(
                app_ctx.clone(),
                inst.db.clone(),
                Arc::clone(&inst.live_policy),
                compiled.required_e2ee_scopes.clone(),
            ))
            .merge(key_reset_admin_router(
                app_ctx.clone(),
                Arc::clone(&inst.live_policy),
                Arc::clone(&inst.allow_key_reset),
            ))
            .merge(self.hosted_app_tier2_admin_router(Arc::clone(inst)))
            .merge(crate::service_api::service_v1_router(
                app_ctx.clone(),
                inst.db.clone(),
                compiled.required_e2ee_scopes.clone(),
            ))
            .merge(Arc::clone(app_hws_rt).build_router(app_ctx))
            .layer(DefaultBodyLimit::max(1024 * 1024));

        let inst_fallback = Arc::clone(inst);
        let blobs_fallback = vault_blobs;

        Router::new()
            .route(
                "/healthz",
                get(move || {
                    let aid = app_id_hz.clone();
                    let db = db_hz.clone();
                    async move {
                        Json(serde_json::json!({
                            "ok": true,
                            "node_id": nid,
                            "app_id": aid,
                            "applied_lsn": db.applied_lsn()
                        }))
                    }
                }),
            )
            .route(
                "/readyz",
                get(move || {
                    let aid = app_id_rz.clone();
                    let db = db_rz.clone();
                    let b = Arc::clone(&bft_rz);
                    async move {
                        if b.is_draining() {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"ready": false, "draining": true, "app_id": aid})),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "ready": true,
                                    "app_id": aid,
                                    "applied_lsn": db.applied_lsn()
                                })),
                            )
                        }
                    }
                }),
            )
            .merge(blob_router(app_blobs))
            .merge(api_routes)
            .fallback(move |method: Method, headers: HeaderMap, uri: Uri| {
                let inst = Arc::clone(&inst_fallback);
                let blobs = blobs_fallback.clone();
                async move { serve_static_web_asset(inst, blobs, method, headers, uri).await }
            })
    }

    fn hosted_app_tier2_admin_router(self: &Arc<Self>, inst: Arc<HostedAppInstance>) -> Router {
        let inst_status = Arc::clone(&inst);
        let tls_res_status = self.tls_resolver.clone();
        let plat_db_status = self.platform_db.clone();

        let inst_upg = Arc::clone(&inst);
        let bft_upg = Arc::clone(&self.bft);

        let inst_pub = Arc::clone(&inst);
        let bft_pub = Arc::clone(&self.bft);

        Router::new()
            .route(
                "/admin/v1/app/status",
                get(move |headers: HeaderMap| {
                    let inst = Arc::clone(&inst_status);
                    let tls_res = tls_res_status.clone();
                    let plat_db = plat_db_status.clone();
                    async move {
                        if let Err((st, msg)) = verify_signed_admin_headers(
                            &inst.db,
                            "GET /admin/v1/app/status",
                            &headers,
                            b"",
                            &[],
                            &["ops:status".to_string()],
                        ) {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                        let rec = inst.record.read().clone();
                        let slot_id = format!("app:{}", rec.app_id);
                        let dedicated_tls = plat_db.latest_tls_bundle_for_slot(&slot_id);
                        let live_slot_ep = tls_res
                            .as_ref()
                            .map(|r| r.slot_bundle_epoch(&slot_id))
                            .unwrap_or(0);
                        let eff_vault_id = rec.effective_vault_id().to_string();
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "app_id": rec.app_id,
                                "shared_vault_id": rec.shared_vault_id,
                                "effective_vault_id": eff_vault_id,
                                "display_name": rec.display_name,
                                "domains": rec.domains,
                                "app_lsn": inst.db.applied_lsn(),
                                "schema_epoch": rec.schema_epoch,
                                "sovereign_governance": rec.sovereign_governance,
                                "suspended": rec.suspended,
                                "max_rps_quota": rec.max_rps_quota,
                                "superadmin_threshold": rec.app_superadmin_threshold,
                                "superadmin_count": rec.app_superadmin_pubkeys.len(),
                                "dedicated_tls_bundle_epoch": dedicated_tls.map(|b| b.bundle_epoch),
                                "live_tls_slot_epoch": live_slot_ep,
                                "static_web_bundle": rec.static_web_bundle.map(|b| serde_json::json!({
                                    "release_epoch": b.release_epoch,
                                    "file_count": b.files.len(),
                                    "spa_fallback_path": b.spa_fallback_path,
                                })),
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/admin/v1/app/schema/upgrade",
                post(move |Json(req): Json<UpgradeSchemaReq>| {
                    let inst = Arc::clone(&inst_upg);
                    let bft = Arc::clone(&bft_upg);
                    async move {
                        let Some(pol) = inst.live_policy.read().clone() else {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": "No active app superadmin policy"})),
                            )
                                .into_response();
                        };
                        if let Err(e) = verify_upgrade_hosted_app_schema_cert(
                            &pol,
                            &inst.app_id,
                            &req.cert,
                            current_unix_ms(),
                        ) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response();
                        }
                        if let Err(e) = compile_hws(&req.cert.new_hws_source) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({"error": format!("Invalid .hws schema: {e}")})),
                            )
                                .into_response();
                        }
                        let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let idemp = format!(
                            "app_upg:{}:{}:{}",
                            inst.app_id, req.cert.next_schema_epoch, req.cert.nonce
                        );
                        match bft
                            .submit_write(StateMachineCmd {
                                idempotency_key: idemp,
                                payload: CmdPayload::UpgradeHostedAppSchema {
                                    app_id: inst.app_id.clone(),
                                    cert_bytes,
                                },
                            })
                            .await
                        {
                            Ok(CmdOutcome::HostedAppUpdated {
                                lsn,
                                app_id,
                                action,
                                app_lsn,
                            }) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "platform_commit_lsn": lsn,
                                    "app_id": app_id,
                                    "app_commit_lsn": app_lsn,
                                    "action": action
                                })),
                            )
                                .into_response(),
                            Ok(CmdOutcome::Rejected { code, message }) => (
                                map_reject_code(code),
                                Json(serde_json::json!({"error": message})),
                            )
                                .into_response(),
                            Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ok": true})))
                                .into_response(),
                            Err(e) => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .route(
                "/admin/v1/app/static/publish",
                post(move |Json(req): Json<PublishStaticBundleReq>| {
                    let inst = Arc::clone(&inst_pub);
                    let bft = Arc::clone(&bft_pub);
                    async move {
                        let Some(pol) = inst.live_policy.read().clone() else {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": "No active app superadmin policy"})),
                            )
                                .into_response();
                        };
                        if let Err(e) = verify_publish_hosted_app_static_bundle_cert(
                            &pol,
                            &inst.app_id,
                            &req.cert,
                            current_unix_ms(),
                        ) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response();
                        }
                        let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let idemp = format!(
                            "app_static:{}:{}:{}",
                            inst.app_id, req.cert.bundle.release_epoch, req.cert.nonce
                        );
                        match bft
                            .submit_write(StateMachineCmd {
                                idempotency_key: idemp,
                                payload: CmdPayload::PublishHostedAppStaticBundle {
                                    app_id: inst.app_id.clone(),
                                    cert_bytes,
                                },
                            })
                            .await
                        {
                            Ok(CmdOutcome::HostedAppUpdated {
                                lsn,
                                app_id,
                                action,
                                ..
                            }) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "platform_commit_lsn": lsn,
                                    "app_id": app_id,
                                    "release_epoch": req.cert.bundle.release_epoch,
                                    "file_count": req.cert.bundle.files.len(),
                                    "action": action
                                })),
                            )
                                .into_response(),
                            Ok(CmdOutcome::Rejected { code, message }) => (
                                map_reject_code(code),
                                Json(serde_json::json!({"error": message})),
                            )
                                .into_response(),
                            Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ok": true})))
                                .into_response(),
                            Err(e) => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
    }

    /// Tier-1 Platform Superadmin & Platform Ops routes (`/platform/v1/apps*`).
    pub fn platform_apps_router(self: &Arc<Self>) -> Router {
        let mgr_list = Arc::clone(self);
        let mgr_deploy = Arc::clone(self);
        let mgr_life = Arc::clone(self);

        Router::new()
            .route(
                "/platform/v1/apps",
                get(move |headers: HeaderMap| {
                    let mgr = Arc::clone(&mgr_list);
                    async move {
                        if let Err((st, msg)) = verify_signed_admin_headers(
                            &mgr.platform_db,
                            "GET /platform/v1/apps",
                            &headers,
                            b"",
                            &[],
                            &["ops:status".to_string()],
                        ) {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                        let mut list = Vec::new();
                        let mut recs = mgr.platform_db.list_hosted_apps();
                        recs.sort_by(|a, b| a.app_id.cmp(&b.app_id));
                        for rec in recs {
                            let app_lsn = mgr
                                .get_app_instance(&rec.app_id)
                                .map(|i| i.db.applied_lsn())
                                .unwrap_or(0);
                            let tls_ep = mgr
                                .platform_db
                                .latest_tls_bundle_for_slot(&format!("app:{}", rec.app_id))
                                .map(|b| b.bundle_epoch);
                            let eff_vault_id = rec.effective_vault_id().to_string();
                            list.push(serde_json::json!({
                                "app_id": rec.app_id,
                                "app_slot_id": rec.app_slot_id,
                                "shared_vault_id": rec.shared_vault_id,
                                "effective_vault_id": eff_vault_id,
                                "display_name": rec.display_name,
                                "domains": rec.domains,
                                "app_lsn": app_lsn,
                                "schema_epoch": rec.schema_epoch,
                                "sovereign_governance": rec.sovereign_governance,
                                "suspended": rec.suspended,
                                "max_rps_quota": rec.max_rps_quota,
                                "app_superadmin_threshold": rec.app_superadmin_threshold,
                                "app_superadmin_count": rec.app_superadmin_pubkeys.len(),
                                "dedicated_tls_bundle_epoch": tls_ep,
                                "static_bundle_epoch": rec.static_web_bundle.as_ref().map(|b| b.release_epoch),
                            }));
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "platform": mgr.platform_name,
                                "hosted_app_count": list.len(),
                                "apps": list,
                            })),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/platform/v1/apps/deploy",
                post(move |Json(req): Json<DeployHostedAppReq>| {
                    let mgr = Arc::clone(&mgr_deploy);
                    async move {
                        let Some(pol) = mgr.platform_live_policy.read().clone() else {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": "No Tier-1 Platform Superadmin policy active"})),
                            )
                                .into_response();
                        };
                        if let Err(e) = verify_deploy_hosted_app_cert(
                            &pol,
                            &mgr.platform_name,
                            &req.cert,
                            current_unix_ms(),
                        ) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response();
                        }
                        if let Err(e) = normalize_domain_list(&req.cert.domains) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({"error": e})),
                            )
                                .into_response();
                        }
                        if let Err(e) = compile_hws(&req.cert.hws_source) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({"error": format!("Invalid .hws schema: {e}")})),
                            )
                                .into_response();
                        }
                        let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let idemp = format!(
                            "plat:deploy_app:{}:{}",
                            req.cert.app_id.trim().to_ascii_lowercase(),
                            req.cert.nonce
                        );
                        match mgr
                            .bft
                            .submit_write(StateMachineCmd {
                                idempotency_key: idemp,
                                payload: CmdPayload::DeployHostedApp { cert_bytes },
                            })
                            .await
                        {
                            Ok(CmdOutcome::HostedAppUpdated {
                                lsn,
                                app_id,
                                action,
                                app_lsn,
                            }) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "platform_commit_lsn": lsn,
                                    "app_id": app_id,
                                    "app_commit_lsn": app_lsn,
                                    "action": action,
                                })),
                            )
                                .into_response(),
                            Ok(CmdOutcome::Rejected { code, message }) => (
                                map_reject_code(code),
                                Json(serde_json::json!({"error": message})),
                            )
                                .into_response(),
                            Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ok": true})))
                                .into_response(),
                            Err(e) => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .route(
                "/platform/v1/apps/lifecycle",
                post(move |Json(req): Json<HostedAppLifecycleReq>| {
                    let mgr = Arc::clone(&mgr_life);
                    async move {
                        let Some(pol) = mgr.platform_live_policy.read().clone() else {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": "No Tier-1 Platform Superadmin policy active"})),
                            )
                                .into_response();
                        };
                        if let Err(e) = verify_hosted_app_lifecycle_cert(
                            &pol,
                            &mgr.platform_name,
                            &req.cert,
                            current_unix_ms(),
                        ) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response();
                        }
                        let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let idemp = format!(
                            "plat:app_life:{}:{}",
                            req.cert.app_id.trim().to_ascii_lowercase(),
                            req.cert.nonce
                        );
                        match mgr
                            .bft
                            .submit_write(StateMachineCmd {
                                idempotency_key: idemp,
                                payload: CmdPayload::ManageHostedAppLifecycle { cert_bytes },
                            })
                            .await
                        {
                            Ok(CmdOutcome::HostedAppUpdated {
                                lsn,
                                app_id,
                                action,
                                app_lsn,
                            }) => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "platform_commit_lsn": lsn,
                                    "app_id": app_id,
                                    "app_commit_lsn": app_lsn,
                                    "action": action,
                                })),
                            )
                                .into_response(),
                            Ok(CmdOutcome::Rejected { code, message }) => (
                                map_reject_code(code),
                                Json(serde_json::json!({"error": message})),
                            )
                                .into_response(),
                            Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ok": true})))
                                .into_response(),
                            Err(e) => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"error": e.to_string()})),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
    }

    /// Periodic WORM 7-year archive compaction, time-series TTL pruning, orphan staged-blob GC,
    /// and local chunk quorum repair across all hosted app vaults.
    pub async fn run_periodic_maintenance(&self, now_ms: u64) {
        for inst in self.list_app_instances() {
            if inst.is_suspended() {
                continue;
            }
            let app_ctx = self
                .base_ctx
                .for_hosted_app(inst.app_id.clone(), inst.db.clone());
            let _ = app_ctx.archive_expired_history(now_ms).await;
            for ts_cmd in inst.db.prepare_timeseries_retention_commands(now_ms) {
                let _ = app_ctx.submit_scoped_cmd(ts_cmd).await;
            }
            if !inst.is_secondary_shared_vault {
                let _ = inst.db.blob_vault().gc_expired_staged_blobs();
                let _ = inst.db.blob_vault().repair_local_replica_chunks().await;
            }
        }
    }

    /// Marks all hosted virtual-host HTTP routers as draining (`x-hw-node-draining: 1`) so P2C
    /// clients on every app subdomain steer away cleanly before listener shutdown.
    pub fn mark_all_apps_draining(&self) {
        for inst in self.list_app_instances() {
            inst.sec_state
                .node_draining
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// Flushes dirty CoW MVCC pages to `.hwd` + `checkpoint.manifest` across all primary hosted
    /// application vaults during graceful shutdown for `0 ms` cold-restart recovery.
    pub fn checkpoint_all_vaults(&self) {
        for inst in self.list_app_instances() {
            if !inst.is_secondary_shared_vault {
                let _ = inst.db.storage().checkpoint();
            }
        }
    }
}

impl HostedAppVaultBridge for MultiAppPlatformManager {
    fn validate_and_deploy_app(
        &self,
        cert_bytes: &[u8],
        assigned_slot_id: u16,
        existing_apps: &[PersistedHostedAppRecord],
        platform_lsn: u64,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<(PersistedHostedAppRecord, u64), CmdOutcome> {
        let pol = self.platform_live_policy.read().clone().ok_or_else(|| {
            CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                message: "No Tier-1 Platform Superadmin policy active".into(),
            }
        })?;
        let cert: DeployHostedAppCert =
            serde_json::from_slice(cert_bytes).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid DeployHostedAppCert JSON: {e}"),
            })?;
        let wave_now_ms = wave_hlc_ts >> 16;
        let (_, app_sa_pks) =
            verify_deploy_hosted_app_cert(&pol, &self.platform_name, &cert, wave_now_ms).map_err(
                |e| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: e.to_string(),
                },
            )?;
        let app_low = cert.app_id.trim().to_ascii_lowercase();
        if existing_apps.iter().any(|a| a.app_id == app_low) {
            return Err(CmdOutcome::Rejected {
                code: RejectCode::UniqueConstraint,
                message: format!("Hosted app '{app_low}' already exists"),
            });
        }
        let clean_domains =
            normalize_domain_list(&cert.domains).map_err(|message| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message,
            })?;
        for other in existing_apps {
            for d in &clean_domains {
                if other.domains.contains(d) {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::UniqueConstraint,
                        message: format!(
                            "Domain '{d}' is already bound to hosted app '{}'",
                            other.app_id
                        ),
                    });
                }
            }
        }

        let shared_vault_opt = cert
            .shared_vault_id
            .as_ref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let (effective_slot_id, effective_sa_threshold, effective_sa_pks) =
            if let Some(ref primary_id) = shared_vault_opt {
                let primary_rec = existing_apps
                    .iter()
                    .find(|a| a.app_id == *primary_id)
                    .ok_or_else(|| CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!(
                            "shared_vault_id '{primary_id}' does not match any active primary hosted vault"
                        ),
                    })?;
                if primary_rec.is_secondary_shared_vault_api() {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::AssertionFailed,
                        message: format!(
                            "shared_vault_id '{primary_id}' is itself a secondary API; point directly to primary vault '{}'",
                            primary_rec.effective_vault_id()
                        ),
                    });
                }
                let primary_inst =
                    self.get_app_instance(primary_id).ok_or_else(|| CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Primary vault '{primary_id}' is not mounted"),
                    })?;
                let live_pol =
                    primary_inst
                        .live_policy
                        .read()
                        .clone()
                        .unwrap_or(RollbackMultisigPolicy {
                            threshold: primary_rec.app_superadmin_threshold,
                            operator_pubkeys: primary_rec.app_superadmin_pubkeys.clone(),
                        });
                if !app_sa_pks.is_empty() {
                    let mut a = app_sa_pks.clone();
                    let mut b = live_pol.operator_pubkeys.clone();
                    a.sort();
                    b.sort();
                    if cert.app_superadmin_threshold != live_pol.threshold || a != b {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::AssertionFailed,
                            message: format!(
                                "Shared-vault API '{app_low}' must inherit (empty app_superadmins) or match primary vault '{primary_id}' M-of-N Superadmin policy"
                            ),
                        });
                    }
                }
                (
                    primary_rec.app_slot_id,
                    live_pol.threshold,
                    live_pol.operator_pubkeys,
                )
            } else {
                (assigned_slot_id, cert.app_superadmin_threshold, app_sa_pks)
            };

        let rec = PersistedHostedAppRecord {
            app_id: app_low,
            app_slot_id: effective_slot_id,
            display_name: cert.display_name.trim().to_string(),
            domains: clean_domains,
            hws_source: cert.hws_source,
            schema_epoch: 1,
            shared_vault_id: shared_vault_opt,
            sovereign_governance: cert.sovereign_governance,
            suspended: false,
            max_rps_quota: cert.max_rps_quota,
            allowed_cors_origins: cert.allowed_cors_origins,
            app_superadmin_threshold: effective_sa_threshold,
            app_superadmin_pubkeys: effective_sa_pks,
            app_superadmin_epoch: 0,
            allow_superadmin_key_reset: cert.allow_superadmin_key_reset,
            require_encrypted_payloads: cert.require_encrypted_payloads,
            online_rollback_max_events: cert
                .online_rollback_max_events
                .unwrap_or(DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS),
            static_web_bundle: None,
            created_at_lsn: platform_lsn,
            updated_at_lsn: platform_lsn,
        };

        // Instantiate isolated per-app vault synchronously inside the wave!
        // Look up our `Arc<Self>` via temporary wrapper or build directly.
        let arc_self = self.self_arc_for_bridge();
        let inst = arc_self
            .open_or_build_instance(rec.clone(), true, wave_hlc_ts, sync_wal)
            .map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Failed initializing hosted app vault: {e}"),
            })?;
        let init_lsn = inst.db.applied_lsn();
        self.register_instance(inst);
        Ok((rec, init_lsn))
    }

    fn validate_and_manage_lifecycle(
        &self,
        cert_bytes: &[u8],
        existing_apps: &[PersistedHostedAppRecord],
        platform_lsn: u64,
        wave_hlc_ts: u64,
    ) -> Result<(String, Option<PersistedHostedAppRecord>, String, u64), CmdOutcome> {
        let pol = self.platform_live_policy.read().clone().ok_or_else(|| {
            CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                message: "No Tier-1 Platform Superadmin policy active".into(),
            }
        })?;
        let cert: HostedAppLifecycleCert =
            serde_json::from_slice(cert_bytes).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid HostedAppLifecycleCert JSON: {e}"),
            })?;
        let wave_now_ms = wave_hlc_ts >> 16;
        let (_, recovered_pks_opt) =
            verify_hosted_app_lifecycle_cert(&pol, &self.platform_name, &cert, wave_now_ms)
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: e.to_string(),
                })?;
        let app_low = cert.app_id.trim().to_ascii_lowercase();
        let mut rec = existing_apps
            .iter()
            .find(|a| a.app_id == app_low)
            .cloned()
            .ok_or_else(|| CmdOutcome::Rejected {
                code: RejectCode::NotFound,
                message: format!("Hosted app '{app_low}' not found"),
            })?;

        match cert.operation {
            HostedAppLifecycleOp::Suspend => {
                rec.suspended = true;
                rec.updated_at_lsn = platform_lsn;
                if let Some(inst) = self.get_app_instance(&app_low) {
                    *inst.record.write() = rec.clone();
                }
                Ok((app_low, Some(rec), "suspended".into(), 0))
            }
            HostedAppLifecycleOp::Resume => {
                rec.suspended = false;
                rec.updated_at_lsn = platform_lsn;
                if let Some(inst) = self.get_app_instance(&app_low) {
                    *inst.record.write() = rec.clone();
                }
                Ok((app_low, Some(rec), "resumed".into(), 0))
            }
            HostedAppLifecycleOp::UpdateQuotaAndDomains {
                domains,
                max_rps_quota,
            } => {
                let clean_domains =
                    normalize_domain_list(&domains).map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message,
                    })?;
                for other in existing_apps {
                    if other.app_id == app_low {
                        continue;
                    }
                    for d in &clean_domains {
                        if other.domains.contains(d) {
                            return Err(CmdOutcome::Rejected {
                                code: RejectCode::UniqueConstraint,
                                message: format!(
                                    "Domain '{d}' is already bound to hosted app '{}'",
                                    other.app_id
                                ),
                            });
                        }
                    }
                }
                rec.domains = clean_domains;
                rec.max_rps_quota = max_rps_quota;
                rec.updated_at_lsn = platform_lsn;
                if let Some(inst) = self.get_app_instance(&app_low) {
                    let origins = inst.record.read().allowed_cors_origins.clone();
                    *inst.record.write() = rec.clone();
                    inst.sec_state.update_live(origins, max_rps_quota);
                    let burst = max_rps_quota.unwrap_or(1_000).max(1) as f64;
                    *inst.rps_bucket.lock() = (burst, Instant::now());
                }
                self.rebuild_domain_routing_tables();
                Ok((app_low, Some(rec), "updated_quota_and_domains".into(), 0))
            }
            HostedAppLifecycleOp::RecoverAppSuperadmins { new_threshold, .. } => {
                if rec.sovereign_governance {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!(
                            "Sovereign tenant protection: app '{app_low}' has sovereign_governance = true; Platform Superadmins cannot override or replace App Superadmins"
                        ),
                    });
                }
                let new_pks = recovered_pks_opt.unwrap_or_default();
                rec.app_superadmin_threshold = new_threshold;
                rec.app_superadmin_pubkeys = new_pks.clone();
                rec.app_superadmin_epoch += 1;
                rec.updated_at_lsn = platform_lsn;
                if let Some(inst) = self.get_app_instance(&app_low) {
                    *inst.live_policy.write() = Some(RollbackMultisigPolicy {
                        threshold: new_threshold,
                        operator_pubkeys: new_pks,
                    });
                    *inst.record.write() = rec.clone();
                }
                Ok((app_low, Some(rec), "recovered_app_superadmins".into(), 0))
            }
            HostedAppLifecycleOp::RetireAndZeroWipe => {
                if !rec.is_secondary_shared_vault_api() {
                    let dependents: Vec<String> = existing_apps
                        .iter()
                        .filter(|a| {
                            a.app_id != app_low
                                && a.shared_vault_id
                                    .as_deref()
                                    .is_some_and(|sv| sv.eq_ignore_ascii_case(&app_low))
                        })
                        .map(|a| a.app_id.clone())
                        .collect();
                    if !dependents.is_empty() {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::AssertionFailed,
                            message: format!(
                                "Cannot retire primary vault '{app_low}' while secondary shared-vault APIs {:?} are still attached; retire attached APIs first",
                                dependents
                            ),
                        });
                    }
                }
                if let Some(inst) = self.unregister_instance(&app_low) {
                    inst.db.remove_named_signed_endpoint_executor(&app_low);
                    let is_sec = inst.is_secondary_shared_vault;
                    let slot = inst.app_slot_id;
                    let vault_dir = inst.vault_dir.clone();
                    drop(inst);
                    if !is_sec {
                        self.mesh.unregister_scoped_chunk_store(slot);
                        let _ = zero_wipe_and_remove_dir(&vault_dir);
                    }
                } else if !rec.is_secondary_shared_vault_api() {
                    self.mesh.unregister_scoped_chunk_store(rec.app_slot_id);
                    let vault_dir = self.apps_root_dir.join(&app_low);
                    let _ = zero_wipe_and_remove_dir(&vault_dir);
                }
                if let Some(ref res) = self.tls_resolver {
                    res.remove_slot(&format!("app:{app_low}"));
                }
                let action_str = if rec.is_secondary_shared_vault_api() {
                    "retired_shared_vault_api"
                } else {
                    "retired_and_zero_wiped"
                };
                Ok((app_low, None, action_str.into(), 0))
            }
        }
    }

    fn validate_and_upgrade_schema(
        &self,
        app_id: &str,
        cert_bytes: &[u8],
        current: &PersistedHostedAppRecord,
        platform_lsn: u64,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<(PersistedHostedAppRecord, u64), CmdOutcome> {
        let inst = self.get_app_instance(app_id).ok_or_else(|| CmdOutcome::Rejected {
            code: RejectCode::NotFound,
            message: format!("Live vault for hosted app '{app_id}' not mounted"),
        })?;
        let pol = inst.live_policy.read().clone().ok_or_else(|| CmdOutcome::Rejected {
            code: RejectCode::Unauthorized,
            message: format!("No App Superadmin policy active for '{app_id}'"),
        })?;
        let cert: UpgradeHostedAppSchemaCert =
            serde_json::from_slice(cert_bytes).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid UpgradeHostedAppSchemaCert JSON: {e}"),
            })?;
        if cert.next_schema_epoch != current.schema_epoch + 1 {
            return Err(CmdOutcome::Rejected {
                code: RejectCode::WriteConflict,
                message: format!(
                    "Schema epoch mismatch for '{app_id}': expected {}, got {}",
                    current.schema_epoch + 1,
                    cert.next_schema_epoch
                ),
            });
        }
        let wave_now_ms = wave_hlc_ts >> 16;
        verify_upgrade_hosted_app_schema_cert(&pol, app_id, &cert, wave_now_ms).map_err(|e| {
            CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                message: e.to_string(),
            }
        })?;
        let compiled =
            Arc::new(compile_hws(&cert.new_hws_source).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid .hws schema in upgrade: {e}"),
            })?);

        let siblings = self.sibling_schemas_for_vault(inst.app_slot_id, Some(app_id));
        let additive_alters =
            validate_shared_vault_hws_compatibility(&inst.db, &siblings, &compiled).map_err(
                |message| CmdOutcome::Rejected {
                    code: RejectCode::AssertionFailed,
                    message,
                },
            )?;

        let mut cmds = Vec::new();
        if !compiled.ddl_sql.trim().is_empty() {
            cmds.push(StateMachineCmd {
                idempotency_key: format!(
                    "app:{app_id}:upg_ddl:epoch_{}:{}",
                    cert.next_schema_epoch, cert.nonce
                ),
                payload: CmdPayload::SqlMutation {
                    sql: compiled.ddl_sql.clone(),
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            });
        }
        for (idx, alter_sql) in additive_alters.into_iter().enumerate() {
            cmds.push(StateMachineCmd {
                idempotency_key: format!(
                    "app:{app_id}:upg_auto_alter:{idx}:epoch_{}:{}",
                    cert.next_schema_epoch, cert.nonce
                ),
                payload: CmdPayload::SqlMutation {
                    sql: alter_sql,
                    params: SqlParams::new(),
                    base_read_lsn: None,
                },
            });
        }
        for (idx, sql) in cert.migration_sql.iter().enumerate() {
            if !sql.trim().is_empty() {
                cmds.push(StateMachineCmd {
                    idempotency_key: format!(
                        "app:{app_id}:upg_mig:{idx}:epoch_{}:{}",
                        cert.next_schema_epoch, cert.nonce
                    ),
                    payload: CmdPayload::SqlMutation {
                        sql: sql.clone(),
                        params: SqlParams::new(),
                        base_read_lsn: None,
                    },
                });
            }
        }
        let mut app_lsn = inst.db.applied_lsn();
        if !cmds.is_empty() {
            app_lsn += 1;
            let outcomes = inst
                .db
                .apply_committed_batch_with_sync(app_lsn, wave_hlc_ts, &cmds, sync_wal)
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: e.to_string(),
                })?;
            for out in outcomes {
                if let CmdOutcome::Rejected { code, message } = out {
                    return Err(CmdOutcome::Rejected { code, message });
                }
            }
        }

        let new_hws_rt = HwsRuntime::new_for_hosted_app(
            inst.app_id.clone(),
            Arc::clone(&compiled),
            inst.db.clone(),
            Arc::clone(&self.bft),
            BTreeMap::new(),
            Arc::clone(&inst.live_policy),
            Arc::clone(&inst.allow_key_reset),
        );
        let arc_self = self.self_arc_for_bridge();
        let new_router = arc_self.build_router_for_instance(&inst, &compiled, &new_hws_rt);
        *inst.compiled.write() = compiled;
        *inst.hws_rt.write() = new_hws_rt;
        *inst.router.write() = new_router;

        let mut updated = current.clone();
        updated.hws_source = cert.new_hws_source;
        updated.schema_epoch = cert.next_schema_epoch;
        updated.updated_at_lsn = platform_lsn;
        *inst.record.write() = updated.clone();
        Ok((updated, app_lsn))
    }

    fn validate_and_publish_static_bundle(
        &self,
        app_id: &str,
        cert_bytes: &[u8],
        current: &PersistedHostedAppRecord,
        platform_lsn: u64,
        wave_hlc_ts: u64,
    ) -> Result<(PersistedHostedAppRecord, Vec<(BlobManifestRef, u64)>), CmdOutcome> {
        let inst = self.get_app_instance(app_id).ok_or_else(|| CmdOutcome::Rejected {
            code: RejectCode::NotFound,
            message: format!("Live vault for hosted app '{app_id}' not mounted"),
        })?;
        let pol = inst.live_policy.read().clone().ok_or_else(|| CmdOutcome::Rejected {
            code: RejectCode::Unauthorized,
            message: format!("No App Superadmin policy active for '{app_id}'"),
        })?;
        let cert: PublishHostedAppStaticBundleCert =
            serde_json::from_slice(cert_bytes).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid PublishHostedAppStaticBundleCert JSON: {e}"),
            })?;
        let prev_epoch = current
            .static_web_bundle
            .as_ref()
            .map(|b| b.release_epoch)
            .unwrap_or(0);
        if cert.bundle.release_epoch <= prev_epoch {
            return Err(CmdOutcome::Rejected {
                code: RejectCode::WriteConflict,
                message: format!(
                    "Static bundle release_epoch {} <= active release_epoch {prev_epoch}",
                    cert.bundle.release_epoch
                ),
            });
        }
        let wave_now_ms = wave_hlc_ts >> 16;
        verify_publish_hosted_app_static_bundle_cert(&pol, app_id, &cert, wave_now_ms).map_err(
            |e| CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                message: e.to_string(),
            },
        )?;

        let mut normalized_files = BTreeMap::new();
        let mut pins = Vec::with_capacity(cert.bundle.files.len());
        for (raw_path, entry) in cert.bundle.files {
            let Some(clean_path) = normalize_static_asset_path(&raw_path) else {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: format!("Invalid static asset path '{raw_path}'"),
                });
            };
            if is_reserved_api_path(&clean_path) {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: format!(
                        "Static asset path '{clean_path}' collides with reserved Heartwood API namespace"
                    ),
                });
            }
            if entry.size_bytes != entry.blob_manifest.total_size
                || entry.blob_manifest.chunk_hashes.is_empty()
                || entry.blake3_hex.trim().len() != 64
            {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::AssertionFailed,
                    message: format!(
                        "Static asset '{clean_path}' metadata invalid (size/chunk_hashes/blake3_hex mismatch)"
                    ),
                });
            }
            pins.push((entry.blob_manifest.clone(), 0));
            normalized_files.insert(clean_path, entry);
        }
        if let Some(ref fb) = cert.bundle.spa_fallback_path {
            if !normalized_files.contains_key(fb) {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: format!("spa_fallback_path '{fb}' is missing from bundle files"),
                });
            }
        }

        // Pin static web assets directly in this app's isolated `SPACE_BLOB_MANIFESTS` + `BlobVault`
        // so cold restarts and Elastic Edge-Replicas serve them automatically from the vault's chunk store!
        if !pins.is_empty() {
            let pin_cmds: Vec<StateMachineCmd> = pins
                .iter()
                .enumerate()
                .map(|(idx, (m, retain))| StateMachineCmd {
                    idempotency_key: format!(
                        "app:{app_id}:static_pin:{}:{idx}:{}",
                        cert.bundle.release_epoch, m.blob_id
                    ),
                    payload: CmdPayload::PinBlobManifest {
                        manifest: m.clone(),
                        retain_until_hlc: *retain,
                    },
                })
                .collect();
            let next_lsn = inst.db.applied_lsn() + 1;
            let _ = inst.db.apply_committed_batch_with_sync_for_app(
                Some(app_id),
                next_lsn,
                wave_hlc_ts,
                &pin_cmds,
                false,
            );
        }

        let clean_bundle = StaticWebBundleManifest {
            release_epoch: cert.bundle.release_epoch,
            files: normalized_files,
            spa_fallback_path: cert.bundle.spa_fallback_path,
            content_security_policy: cert.bundle.content_security_policy,
            published_at_ms: cert.bundle.published_at_ms,
        };
        let mut updated = current.clone();
        updated.static_web_bundle = Some(clean_bundle);
        updated.updated_at_lsn = platform_lsn;
        *inst.record.write() = updated.clone();
        Ok((updated, Vec::new()))
    }

    fn apply_scoped_app_cmd(
        &self,
        app_id: &str,
        cmd: &StateMachineCmd,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<CmdOutcome, CmdOutcome> {
        let app_low = app_id.trim().to_ascii_lowercase();
        let inst = self.get_app_instance(&app_low).ok_or_else(|| CmdOutcome::Rejected {
            code: RejectCode::NotFound,
            message: format!("Unknown hosted application '{app_low}'"),
        })?;
        if inst.is_suspended() {
            return Err(CmdOutcome::Rejected {
                code: RejectCode::Unauthorized,
                message: format!("Hosted application '{app_low}' is currently suspended"),
            });
        }
        let next_app_lsn = inst.db.applied_lsn() + 1;
        let mut outcomes = inst
            .db
            .apply_committed_batch_with_sync_for_app(
                Some(&app_low),
                next_app_lsn,
                wave_hlc_ts,
                std::slice::from_ref(cmd),
                sync_wal,
            )
            .map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: e.to_string(),
            })?;
        let out = outcomes.pop().unwrap_or(CmdOutcome::SqlOk {
            lsn: next_app_lsn,
            rows_affected: 0,
            returning: None,
        });

        // Keep `inst.record` synchronized if `RotateSuperadmins` or `UpdateRuntimePolicy` executed!
        if matches!(out, CmdOutcome::GovernanceUpdated { .. }) {
            if let Some(pol) = inst.live_policy.read().clone() {
                let mut rec = inst.record.write();
                rec.app_superadmin_threshold = pol.threshold;
                rec.app_superadmin_pubkeys = pol.operator_pubkeys;
            }
            if let Ok(Some(pg)) = inst.db.persisted_governance_state() {
                if pg.policy_epoch > 0 {
                    let max_q = inst.record.read().max_rps_quota;
                    let capped = match (pg.public_rate_limit_rps, max_q) {
                        (Some(a), Some(q)) => Some(a.min(q)),
                        (None, Some(q)) => Some(q),
                        (other, None) => other,
                    };
                    inst.sec_state
                        .update_live(pg.allowed_cors_origins.clone(), capped);
                    let mut rec = inst.record.write();
                    rec.allowed_cors_origins = pg.allowed_cors_origins;
                    rec.allow_superadmin_key_reset = pg.allow_superadmin_key_reset;
                }
            }
        }
        Ok(out)
    }

    fn preverify_scoped_app_cmd(&self, app_id: &str, payload: &CmdPayload) {
        if let Some(inst) = self.get_app_instance(app_id) {
            inst.db
                .preverify_remote_signed_cmd_for_app(Some(app_id), payload);
        }
    }

    fn rotate_hosted_vault_deks(&self, mut new_base_dek: [u8; 32]) -> Result<(), HeartwoodDbError> {
        for entry in self.apps_by_id.iter() {
            let inst = entry.value();
            if inst.is_secondary_shared_vault {
                continue;
            }
            if let Some(mut sub_dek) = derive_app_vault_sub_dek(
                Some(new_base_dek),
                self.node_id,
                &inst.app_id,
                inst.app_slot_id,
            ) {
                let r1 = inst.db.storage().rotate_disk_encryption_key(sub_dek);
                let r2 = inst.db.rotate_blob_chunk_store_dek(&sub_dek);
                wipe_slice(&mut sub_dek);
                r1?;
                r2?;
            }
        }
        *self.base_node_dek.write() = Some(new_base_dek);
        wipe_slice(&mut new_base_dek);
        Ok(())
    }

    fn record_wave_checkpoint(&self, platform_lsn: u64) {
        if self.apps_by_id.is_empty() {
            return;
        }
        let mut map: PinnedWaveVaults = BTreeMap::new();
        for entry in self.apps_by_id.iter() {
            let inst = entry.value();
            if inst.is_secondary_shared_vault {
                continue;
            }
            map.insert(
                inst.app_slot_id,
                (inst.app_id.clone(), inst.db.storage().latest_snapshot()),
            );
        }
        let mut dq = self.wave_checkpoints.lock();
        if dq.back().is_some_and(|(lsn, _)| *lsn == platform_lsn) {
            dq.pop_back();
        }
        dq.push_back((platform_lsn, map));
        while dq.len() > MAX_RETAINED_APP_WAVE_CHECKPOINTS {
            dq.pop_front();
        }
    }

    fn append_hosted_vaults_to_manifest(
        &self,
        platform_lsn: u64,
        manifest: &mut SnapshotChunkManifest,
    ) -> Result<(), HeartwoodDbError> {
        let pinned_opt: Option<PinnedWaveVaults> = {
            let dq = self.wave_checkpoints.lock();
            dq.iter()
                .find(|(lsn, _)| *lsn == platform_lsn)
                .map(|(_, m)| m.clone())
        };
        let pinned = match pinned_opt {
            Some(m) => m,
            None => {
                let mut m = BTreeMap::new();
                for entry in self.apps_by_id.iter() {
                    let inst = entry.value();
                    if inst.is_secondary_shared_vault {
                        continue;
                    }
                    m.insert(
                        inst.app_slot_id,
                        (inst.app_id.clone(), inst.db.storage().latest_snapshot()),
                    );
                }
                m
            }
        };
        if pinned.is_empty() {
            return Ok(());
        }

        for (slot_id, (app_id, snap)) in pinned {
            let sub_manifest = snap.build_chunk_manifest()?;
            manifest.hosted_vaults.push(HostedVaultSnapshotMeta {
                app_id,
                app_slot_id: slot_id,
                app_lsn: sub_manifest.snapshot_lsn,
                app_hlc_ts: sub_manifest.snapshot_hlc_ts,
                catalog_meta: sub_manifest.catalog_meta,
            });
            for sp in sub_manifest.spaces {
                if sp.space_id > VIRTUAL_SPACE_LOCAL_MASK {
                    continue;
                }
                let virt_space_id = ((slot_id as u32) << VIRTUAL_SPACE_SLOT_SHIFT) | sp.space_id;
                manifest.spaces.push(SnapshotSpaceManifest {
                    space_id: virt_space_id,
                    page_count: sp.page_count,
                    chunk_digests: sp.chunk_digests,
                });
            }
        }
        manifest.root_blake3 = manifest.compute_root_blake3();
        Ok(())
    }

    fn read_hosted_vault_chunk(
        &self,
        platform_lsn: u64,
        virtual_space_id: u32,
        chunk_idx: u32,
    ) -> Result<Option<Vec<u8>>, HeartwoodDbError> {
        let slot_id = (virtual_space_id >> VIRTUAL_SPACE_SLOT_SHIFT) as u16;
        let local_space_id = virtual_space_id & VIRTUAL_SPACE_LOCAL_MASK;
        if slot_id == 0 {
            return Ok(None);
        }
        let snap_opt = {
            let dq = self.wave_checkpoints.lock();
            dq.iter()
                .find(|(lsn, _)| *lsn == platform_lsn)
                .and_then(|(_, m)| m.get(&slot_id).map(|(_, s)| Arc::clone(s)))
        }
        .or_else(|| {
            self.apps_by_id
                .iter()
                .find(|e| e.value().app_slot_id == slot_id)
                .map(|e| e.value().db.storage().latest_snapshot())
        });
        let Some(snap) = snap_opt else {
            return Ok(None);
        };
        let bytes = snap.read_space_chunk(local_space_id, chunk_idx)?;
        Ok(Some(bytes))
    }

    fn restore_hosted_vaults_from_import(
        &self,
        apps: &[PersistedHostedAppRecord],
        metas: Vec<HostedVaultSnapshotMeta>,
        mut spaces: BTreeMap<u16, BTreeMap<u32, Vec<u8>>>,
    ) -> Result<(), HeartwoodDbError> {
        let desired_ids: std::collections::BTreeSet<String> =
            apps.iter().map(|a| a.app_id.clone()).collect();
        let mut existing_list: Vec<(String, bool, u16, PathBuf)> = self
            .apps_by_id
            .iter()
            .map(|e| {
                let v = e.value();
                (
                    e.key().clone(),
                    v.is_secondary_shared_vault,
                    v.app_slot_id,
                    v.vault_dir.clone(),
                )
            })
            .collect();
        // Retire secondary shared-vault APIs before primary vaults!
        existing_list.sort_by_key(|(_, is_sec, _, _)| !*is_sec);
        for (old_id, is_sec, slot, dir) in existing_list {
            if !desired_ids.contains(&old_id) {
                if let Some(inst) = self.unregister_instance(&old_id) {
                    inst.db.remove_named_signed_endpoint_executor(&old_id);
                }
                if !is_sec {
                    self.mesh.unregister_scoped_chunk_store(slot);
                    let _ = zero_wipe_and_remove_dir(&dir);
                }
            }
        }

        let mut ordered_apps = apps.to_vec();
        ordered_apps.sort_by_key(|r| (r.is_secondary_shared_vault_api(), r.app_slot_id));
        let arc_self = self.self_arc_for_bridge();
        for rec in &ordered_apps {
            let inst = match self.get_app_instance(&rec.app_id) {
                Some(existing) => {
                    *existing.record.write() = rec.clone();
                    existing
                }
                None => {
                    let built = arc_self
                        .open_or_build_instance(rec.clone(), false, 0, false)
                        .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                    self.register_instance(Arc::clone(&built));
                    built
                }
            };
            if !rec.is_secondary_shared_vault_api() {
                if let Some(meta) = metas.iter().find(|m| m.app_slot_id == rec.app_slot_id) {
                    let slot_spaces = spaces.remove(&rec.app_slot_id).unwrap_or_default();
                    let img = StorageSnapshot {
                        last_applied_lsn: meta.app_lsn,
                        last_hlc_ts: meta.app_hlc_ts,
                        catalog_meta: meta.catalog_meta.clone(),
                        spaces: slot_spaces,
                    };
                    let snap_bytes = bincode::serialize(&img)
                        .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                    inst.db.import_snapshot(&snap_bytes)?;
                }
            }
        }
        self.rebuild_domain_routing_tables();
        Ok(())
    }
}

impl MultiAppPlatformManager {
    fn self_arc_for_bridge(&self) -> Arc<Self> {
        // Reconstruct cloned handle sharing all inner Arcs/DashMaps for router closures.
        Arc::new(Self {
            platform_name: self.platform_name.clone(),
            node_id: self.node_id,
            apps_root_dir: self.apps_root_dir.clone(),
            base_node_dek: Arc::clone(&self.base_node_dek),
            platform_secret: self.platform_secret.clone(),
            require_authenticated_blob_uploads: self.require_authenticated_blob_uploads,
            platform_db: self.platform_db.clone(),
            bft: Arc::clone(&self.bft),
            mesh: Arc::clone(&self.mesh),
            base_ctx: self.base_ctx.clone(),
            base_blobs: self.base_blobs.clone(),
            cap_authority: self.cap_authority.clone(),
            pfs_state: self.pfs_state.clone(),
            platform_live_policy: Arc::clone(&self.platform_live_policy),
            tls_resolver: self.tls_resolver.clone(),
            acme_trigger: self.acme_trigger.clone(),
            apps_by_id: self.apps_by_id.clone(),
            exact_domains: self.exact_domains.clone(),
            wildcard_domains: RwLock::new(self.wildcard_domains.read().clone()),
            wave_checkpoints: Mutex::new(VecDeque::new()),
        })
    }
}

/// Validates Rule 2 for Shared-Vault Subdomain APIs (and hot `.hws` schema upgrades):
/// - Existing column SQL types in `vault_db`'s live `Catalog` cannot be altered.
/// - `@e2ee` (and its `decrypt_by` role set), `@redacted`, and `@internal` protections declared
///   on shared tables by any attached sibling `.hws` API cannot be stripped or weakened.
/// - Emits additive `ALTER TABLE <tbl> ADD COLUMN ...` statements for any new nullable/defaulted
///   columns added to already-existing tables on the shared vault.
fn validate_shared_vault_hws_compatibility(
    vault_db: &HeartwoodDatabase,
    siblings: &[(String, Arc<HwsCompiledSchema>)],
    candidate: &HwsCompiledSchema,
) -> Result<Vec<String>, String> {
    let catalog = vault_db.catalog_snapshot();
    let mut additive_alters = Vec::new();

    if !candidate.ddl_sql.trim().is_empty() {
        let stmts = parse_sql(&candidate.ddl_sql)
            .map_err(|e| format!("Failed parsing candidate DDL SQL: {e}"))?;
        for stmt in stmts {
            if let Statement::CreateTable(ct) = stmt {
                let tbl_low = ct.name.to_ascii_lowercase();
                if let Some(existing_tbl) = catalog.tables.get(&tbl_low) {
                    for cand_col in &ct.columns {
                        if let Some(ex_col) = existing_tbl
                            .columns
                            .iter()
                            .find(|c| c.name.eq_ignore_ascii_case(&cand_col.name))
                        {
                            if ex_col.data_type != cand_col.data_type {
                                return Err(format!(
                                    "Shared-vault schema conflict on '{tbl_low}.{}': existing type {:?} cannot be changed to {:?}",
                                    ex_col.name, ex_col.data_type, cand_col.data_type
                                ));
                            }
                        } else {
                            let has_hws_default = candidate
                                .entity_by_sql_name
                                .get(&tbl_low)
                                .and_then(|t| {
                                    t.fields
                                        .iter()
                                        .find(|f| f.name.eq_ignore_ascii_case(&cand_col.name))
                                })
                                .is_some_and(|f| f.default.is_some());
                            if cand_col.not_null && !has_hws_default {
                                return Err(format!(
                                    "Shared-vault additive column '{tbl_low}.{}' must be nullable ('?') or declare a @default(...) value",
                                    cand_col.name
                                ));
                            }
                            if let Some(col_ddl) = render_additive_column_ddl(&tbl_low, cand_col) {
                                additive_alters.push(col_ddl);
                            }
                        }
                    }
                }
            }
        }
    }

    for (sib_app_id, sib_schema) in siblings {
        for (sql_tbl, cand_tbl) in &candidate.entity_by_sql_name {
            let Some(sib_tbl) = sib_schema.entity_by_sql_name.get(sql_tbl) else {
                continue;
            };
            for sib_f in &sib_tbl.fields {
                let Some(cand_f) = cand_tbl
                    .fields
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&sib_f.name))
                else {
                    continue;
                };
                if sib_f.redacted && !cand_f.redacted {
                    return Err(format!(
                        "Shared-vault security violation on '{sql_tbl}.{}': cannot strip @redacted required by sibling API '{sib_app_id}'",
                        sib_f.name
                    ));
                }
                if sib_f.internal && !cand_f.internal {
                    return Err(format!(
                        "Shared-vault security violation on '{sql_tbl}.{}': cannot strip @internal required by sibling API '{sib_app_id}'",
                        sib_f.name
                    ));
                }
                if sib_f.e2ee != cand_f.e2ee {
                    return Err(format!(
                        "Shared-vault security violation on '{sql_tbl}.{}': @e2ee mismatch with sibling API '{sib_app_id}'",
                        sib_f.name
                    ));
                }
                if sib_f.e2ee {
                    let mut a: Vec<String> = sib_f
                        .e2ee_decrypt_roles
                        .iter()
                        .map(|r| r.trim().to_ascii_lowercase())
                        .collect();
                    let mut b: Vec<String> = cand_f
                        .e2ee_decrypt_roles
                        .iter()
                        .map(|r| r.trim().to_ascii_lowercase())
                        .collect();
                    a.sort();
                    b.sort();
                    if a != b {
                        return Err(format!(
                            "Shared-vault security violation on '{sql_tbl}.{}': @e2ee(decrypt_by) roles {:?} do not match sibling API '{sib_app_id}' {:?}",
                            sib_f.name, b, a
                        ));
                    }
                }
            }
        }
    }

    Ok(additive_alters)
}

fn render_additive_column_ddl(
    sql_tbl: &str,
    col: &heartwood_sql::ast::ColumnDef,
) -> Option<String> {
    let ty_sql = match col.data_type {
        heartwood_btree::DataType::Uuid => "UUID".to_string(),
        heartwood_btree::DataType::Text => "TEXT".to_string(),
        heartwood_btree::DataType::BigInt => "BIGINT".to_string(),
        heartwood_btree::DataType::Counter => "COUNTER".to_string(),
        heartwood_btree::DataType::Ledger => "LEDGER".to_string(),
        heartwood_btree::DataType::Double => "DOUBLE".to_string(),
        heartwood_btree::DataType::Bool => "BOOL".to_string(),
        heartwood_btree::DataType::Timestamp => "TIMESTAMP".to_string(),
        heartwood_btree::DataType::Bytes => "BYTES".to_string(),
        heartwood_btree::DataType::Blob => "BLOB".to_string(),
        heartwood_btree::DataType::JsonDoc => "JSON".to_string(),
    };
    let mut def = format!("ALTER TABLE {sql_tbl} ADD COLUMN {} {ty_sql}", col.name);
    if col.redacted {
        def.push_str(" REDACTED");
    }
    if col.untracked {
        def.push_str(" UNTRACKED");
    }
    if col.e2ee {
        def.push_str(" E2EE");
    }
    Some(def)
}

/// Zero-hop in-process L7 Virtual-Host Router middleware (`SNI` + `Host` / `:authority`).
pub async fn virtual_host_router_middleware(
    State(mgr): State<Arc<MultiAppPlatformManager>>,
    req: Request,
    next: Next,
) -> Response {
    let origin_opt = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if mgr.platform_db.is_importing_snapshot() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
            Json(serde_json::json!({
                "error": "Replica snapshot and virtual-hosted app vaults are hydrating"
            })),
        )
            .into_response();
    }

    if let Some(inst) = mgr.resolve_hosted_app(req.headers(), req.uri()) {
        // Handle CORS preflight directly against this hosted app's isolated CORS policy!
        if req.method() == Method::OPTIONS {
            if let Some(ref origin) = origin_opt {
                if inst
                    .record
                    .read()
                    .allowed_cors_origins
                    .iter()
                    .any(|o| o == origin)
                {
                    let mut resp = StatusCode::NO_CONTENT.into_response();
                    apply_cors_headers(&mut resp, origin);
                    if let Ok(hv) = HeaderValue::from_str(&inst.app_id) {
                        resp.headers_mut()
                            .insert(header::HeaderName::from_static(HDR_APP_ID), hv);
                    }
                    return resp;
                }
            }
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "CORS origin denied for hosted application" })),
            )
                .into_response();
        }

        if inst.is_suspended() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": format!("Hosted application '{}' is currently suspended", inst.app_id)
                })),
            )
                .into_response();
        }

        if !inst.check_app_rps_quota() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": format!(
                        "Per-app RPS quota exceeded for hosted application '{}' (noisy-neighbor isolation)",
                        inst.app_id
                    )
                })),
            )
                .into_response();
        }

        // Strip outer platform `Router` private `UrlParams` extensions so parameterized routes
        // (`/blobs/{blob_id}`, `/blobs/upload/{id}/{idx}`, `/realtime/v1/{stream}`) on `app_router`
        // extract cleanly without duplicate path parameters, while preserving `ConnectInfo<SocketAddr>`.
        let conn_info_opt = req.extensions().get::<ConnectInfo<SocketAddr>>().cloned();
        let (mut parts, body) = req.into_parts();
        parts.extensions = axum::http::Extensions::new();
        if let Some(ci) = conn_info_opt {
            parts.extensions.insert(ci);
        }
        let clean_req = Request::from_parts(parts, body);

        let mut app_router = inst.router.read().clone();
        let mut resp = match tower_service::Service::call(&mut app_router, clean_req).await {
            Ok(r) => r,
            Err(infallible) => match infallible {},
        };
        if let Ok(hv) = HeaderValue::from_str(&inst.app_id) {
            resp.headers_mut()
                .insert(header::HeaderName::from_static(HDR_APP_ID), hv);
        }
        if let Some(ref origin) = origin_opt {
            if inst
                .record
                .read()
                .allowed_cors_origins
                .iter()
                .any(|o| o == origin)
            {
                apply_cors_headers(&mut resp, origin);
            }
        }
        return resp;
    }

    // Never allow an explicit unknown/retired `x-hw-app-id` header to fall through to Platform!
    if let Some(explicit_app) = req
        .headers()
        .get(HDR_APP_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = req.extensions().get::<ConnectInfo<SocketAddr>>();
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("Hosted application '{explicit_app}' not found or retired")
            })),
        )
            .into_response();
    }

    next.run(req).await
}

/// Serves immutable, `BLAKE3`-verified Static Web / Flutter WASM / SPA assets directly from
/// Heartwood's quorum `BlobVault` on the same HTTPS origin (zero S3/CloudFront/Vercel, zero CORS!).
async fn serve_static_web_asset(
    inst: Arc<HostedAppInstance>,
    blobs: BlobVault,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Endpoint not found" })),
        )
            .into_response();
    }
    let raw_path = uri.path();
    if is_reserved_api_path(raw_path) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "API endpoint not found" })),
        )
            .into_response();
    }
    let Some(norm_path) = normalize_static_asset_path(raw_path) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid static asset path" })),
        )
            .into_response();
    };

    let resolved: Option<(StaticAssetEntry, Option<String>)> = {
        let rec = inst.record.read();
        rec.static_web_bundle.as_ref().and_then(|bundle| {
            let csp = bundle.content_security_policy.clone();
            if let Some(hit) = bundle.files.get(&norm_path) {
                return Some((hit.clone(), csp));
            }
            if !path_has_file_extension(&norm_path) {
                if let Some(ref fb) = bundle.spa_fallback_path {
                    if let Some(fb_hit) = bundle.files.get(fb) {
                        return Some((fb_hit.clone(), csp));
                    }
                }
            }
            None
        })
    };

    let Some((entry, custom_csp)) = resolved else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("Asset '{norm_path}' not found") })),
        )
            .into_response();
    };

    let etag_val = format!("\"{}\"", entry.blake3_hex);
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm.split(',').any(|tag| tag.trim() == etag_val || tag.trim() == entry.blake3_hex) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(hv) = HeaderValue::from_str(&etag_val) {
                resp.headers_mut().insert(header::ETAG, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&entry.cache_control) {
                resp.headers_mut().insert(header::CACHE_CONTROL, hv);
            }
            return resp;
        }
    }

    let bytes = match blobs.read_blob(&entry.blob_manifest).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": format!("Static asset chunk unavailable: {e}") })),
            )
                .into_response();
        }
    };

    // End-to-end whole-asset BLAKE3 cryptographic integrity verification before serving!
    let actual_b3 = blake3::hash(&bytes).to_hex().to_string();
    if !actual_b3.eq_ignore_ascii_case(entry.blake3_hex.trim()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "Static web asset BLAKE3 integrity verification failed"
            })),
        )
            .into_response();
    }

    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&entry.content_type) {
        h.insert(header::CONTENT_TYPE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        h.insert(header::ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&entry.cache_control) {
        h.insert(header::CACHE_CONTROL, hv);
    }
    let csp_str = custom_csp.as_deref().unwrap_or(DEFAULT_STATIC_SPA_CSP);
    if let Ok(hv) = HeaderValue::from_str(csp_str) {
        h.insert(header::CONTENT_SECURITY_POLICY, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&entry.blake3_hex) {
        h.insert(header::HeaderName::from_static(HDR_ASSET_BLAKE3), hv);
    }
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

fn map_reject_code(code: RejectCode) -> StatusCode {
    match code {
        RejectCode::Unauthorized => StatusCode::FORBIDDEN,
        RejectCode::NotFound => StatusCode::NOT_FOUND,
        RejectCode::UniqueConstraint
        | RejectCode::ForeignKeyConstraint
        | RejectCode::WriteConflict => StatusCode::CONFLICT,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

#[derive(Deserialize)]
struct DeployHostedAppReq {
    cert: DeployHostedAppCert,
}

#[derive(Deserialize)]
struct HostedAppLifecycleReq {
    cert: HostedAppLifecycleCert,
}

#[derive(Deserialize)]
struct UpgradeSchemaReq {
    cert: UpgradeHostedAppSchemaCert,
}

#[derive(Deserialize)]
struct PublishStaticBundleReq {
    cert: PublishHostedAppStaticBundleCert,
}
