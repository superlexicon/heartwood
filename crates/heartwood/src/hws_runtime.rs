//! Built-in Distributed API Server runtime for `.hws` (Heartwood Schema):
//! - Language-agnostic `GET /schema/contract.json`
//! - Built-in multi-device key endpoints (`POST /auth/v1/keys/add`, `POST /auth/v1/keys/revoke`)
//! - Single unified `Ed25519` signed-header scheme (`HW_HWS_REQ_V1\0`) across ALL endpoints & streams
//! - Pass-through `Ed25519`-signed mutations verified ONCE per validator
//! - `O(1)` per-principal Server-Sent Events (SSE over HTTP/2) channels (`/realtime/v1/{stream}`)
//!   with `Last-Event-ID` offline catch-up, normalized-to-document `projection` hydration, and
//!   instant cross-node stream termination when a device key is revoked.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use dashmap::DashMap;
use futures_util::StreamExt;
use heartwood_bft::{KeyResetCert, MysticetiNode, RollbackMultisigPolicy, verify_key_reset_cert};
use heartwood_btree::{BPlusTree, BlobManifestRef, Value, encode_sortable_key};
use heartwood_schema::{
    HWS_MAX_TIMESTAMP_SKEW_MS, HttpMethod, HwsAtomicStmt, HwsAuth, HwsCompiledSchema, HwsDefault,
    HwsEndpoint, HwsEndpointBody, HwsStream, HwsType, KEY_ROLE_DEVICE, KEY_ROLE_RECOVERY,
    SCOPE_GRANT_X25519_PREFIX, bind_hws_sql_template, canonical_admin_request_digest_with_pfs,
    canonical_e2ee_scope_id, canonical_request_digest, canonical_request_digest_with_pfs,
    decode_ed25519_pubkey_hex,
    decode_ed25519_sig_hex, hydrate_projection_by_pk, json_field_to_sql_param,
    validate_key_role, validate_request_json, validate_scoped_e2ee_envelope_str,
    validate_value_type_and_rules, validate_wrapped_udk_str, validate_x25519_keybox_str,
    verify_dual_key_proof, verify_ed25519_digest,
};
use heartwood_sql::{Catalog, SqlError, SqlExecutor, SqlParams};
use heartwood_storage::{
    ChangeEvent, CmdOutcome, CmdPayload, HeartwoodDatabase, PrincipalScopeGrantRecord, RejectCode,
    SignedEndpointExecutor, SourceKind, StateMachineCmd,
};
use heartwood_wal::{SavepointOverlay, StorageManager};
use parking_lot::RwLock;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

use crate::security::{verify_signed_admin_headers, verify_signed_service_headers};
use crate::service_api::{
    authorize_service_changes_scope, service_stream_ack_key, service_stream_ack_uuid,
};
use crate::{AppContext, FrameworkError};

pub const BUILTIN_REGISTER_ID: &str = "POST /auth/v1/register";
pub const BUILTIN_ADMIN_KEY_RESET_ID: &str = "POST /admin/v1/keys/reset";
pub const BUILTIN_KEYS_ADD_ID: &str = "POST /auth/v1/keys/add";
pub const BUILTIN_KEYS_REVOKE_ID: &str = "POST /auth/v1/keys/revoke";
pub const BUILTIN_KEYS_LIST_ID: &str = "GET /auth/v1/keys";
pub const BUILTIN_E2EE_GRANTS_ID: &str = "POST /auth/v1/e2ee/grants";
pub const BUILTIN_SERVICE_STREAM_ACK_ID: &str = "POST /service/v1/changes/ack";
const STREAM_ACK_PREFIX: &str = "POST /realtime/v1/";
const STREAM_ACK_SUFFIX: &str = "/ack";
const DEFAULT_MAX_SOCKETS_PER_PRINCIPAL: usize = 16;

/// Verified identity injected into `.hws` `handler: rust(...)` callbacks.
#[derive(Debug, Clone)]
pub struct VerifiedPrincipal {
    pub principal_id: String,
    pub key_id: String,
}

pub type HwsRustHandler = Arc<
    dyn Fn(
            AppContext,
            Option<VerifiedPrincipal>,
            BTreeMap<String, serde_json::Value>,
        ) -> Pin<
            Box<dyn Future<Output = Result<serde_json::Value, FrameworkError>> + Send>,
        > + Send
        + Sync,
>;

#[derive(Clone)]
pub struct HwsRuntime {
    pub compiled: Arc<HwsCompiledSchema>,
    scoped_app_id: Option<String>,
    db: HeartwoodDatabase,
    bft: Arc<MysticetiNode>,
    rust_handlers: Arc<BTreeMap<String, HwsRustHandler>>,
    /// `O(1)` per-principal event fan-out mailboxes keyed by `principal_id` string.
    principal_mailboxes: Arc<DashMap<String, broadcast::Sender<ChangeEvent>>>,
    /// Instant cross-node key-revocation / account-freeze kill switch keyed by `(principal_id, key_id)`.
    active_key_cancels: Arc<DashMap<(String, String), Vec<oneshot::Sender<&'static str>>>>,
    max_sockets_per_principal: usize,
    /// Shared live `M`-of-`N` superadmin policy (auto-updated on `RotateSuperadmins`).
    live_superadmin_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    /// Live toggle governing `POST /admin/v1/keys/reset` (auto-updated on `UpdateRuntimePolicy`).
    allow_key_reset: Arc<AtomicBool>,
}

impl HwsRuntime {
    pub fn new(
        compiled: Arc<HwsCompiledSchema>,
        db: HeartwoodDatabase,
        bft: Arc<MysticetiNode>,
        rust_handlers: BTreeMap<String, HwsRustHandler>,
    ) -> Arc<Self> {
        Self::new_with_live_governance(
            compiled,
            db,
            bft,
            rust_handlers,
            Arc::new(RwLock::new(None)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub fn new_with_live_governance(
        compiled: Arc<HwsCompiledSchema>,
        db: HeartwoodDatabase,
        bft: Arc<MysticetiNode>,
        rust_handlers: BTreeMap<String, HwsRustHandler>,
        live_superadmin_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
        allow_key_reset: Arc<AtomicBool>,
    ) -> Arc<Self> {
        Self::new_scoped(
            None,
            compiled,
            db,
            bft,
            rust_handlers,
            live_superadmin_policy,
            allow_key_reset,
        )
    }

    pub fn new_for_hosted_app(
        app_id: String,
        compiled: Arc<HwsCompiledSchema>,
        db: HeartwoodDatabase,
        bft: Arc<MysticetiNode>,
        rust_handlers: BTreeMap<String, HwsRustHandler>,
        live_superadmin_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
        allow_key_reset: Arc<AtomicBool>,
    ) -> Arc<Self> {
        Self::new_scoped(
            Some(app_id),
            compiled,
            db,
            bft,
            rust_handlers,
            live_superadmin_policy,
            allow_key_reset,
        )
    }

    fn new_scoped(
        scoped_app_id: Option<String>,
        compiled: Arc<HwsCompiledSchema>,
        db: HeartwoodDatabase,
        bft: Arc<MysticetiNode>,
        rust_handlers: BTreeMap<String, HwsRustHandler>,
        live_superadmin_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
        allow_key_reset: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let rt = Arc::new(Self {
            compiled,
            scoped_app_id,
            db,
            bft,
            rust_handlers: Arc::new(rust_handlers),
            principal_mailboxes: Arc::new(DashMap::new()),
            active_key_cancels: Arc::new(DashMap::new()),
            max_sockets_per_principal: DEFAULT_MAX_SOCKETS_PER_PRINCIPAL,
            live_superadmin_policy,
            allow_key_reset,
        });
        let exec_arc = Arc::clone(&rt) as Arc<dyn SignedEndpointExecutor>;
        match &rt.scoped_app_id {
            Some(aid) => {
                rt.db
                    .set_named_signed_endpoint_executor(aid, Arc::clone(&exec_arc));
                if rt.db.signed_endpoint_executor().is_none() {
                    rt.db.set_signed_endpoint_executor(exec_arc);
                }
            }
            None => {
                rt.db.set_signed_endpoint_executor(exec_arc);
            }
        }
        rt.spawn_owner_event_router();
        rt
    }

    async fn submit_app_write(
        &self,
        cmd: StateMachineCmd,
    ) -> Result<CmdOutcome, heartwood_bft::ConsensusError> {
        match &self.scoped_app_id {
            None => self.bft.submit_write(cmd).await,
            Some(app_id) => {
                self.bft
                    .submit_write(StateMachineCmd {
                        idempotency_key: format!("app:{app_id}:{}", cmd.idempotency_key),
                        payload: CmdPayload::ScopedAppCommand {
                            app_id: app_id.clone(),
                            inner_idempotency_key: cmd.idempotency_key,
                            inner_payload: Box::new(cmd.payload),
                        },
                    })
                    .await
            }
        }
    }

    fn spawn_owner_event_router(self: &Arc<Self>) {
        let rt = Arc::clone(self);
        let init_lsn = rt.db.applied_lsn();
        let Ok(mut stream) = rt.db.watch_changes(None, init_lsn) else {
            return;
        };
        let keys_table = rt
            .compiled
            .primary_principal
            .as_ref()
            .map(|p| p.keys_sql_table_name());

        tokio::spawn(async move {
            while let Some(ev) = stream.next().await {
                // 0. Instant emergency account-freeze kill switch across all 5 nodes!
                if ev.target == "_account_freeze" && ev.op == "FREEZE" {
                    rt.kill_principal_sockets(&ev.pk);
                    continue;
                }

                // 1. Instant global revocation kill switch: when `<principal>_keys.revoked_at > 0`,
                //    sever every live SSE stream authenticated by `(principal_id, key_id)` immediately!
                if let Some(ref kt) = keys_table {
                    if ev.target.eq_ignore_ascii_case(kt) {
                        let revoked_at = ev
                            .new_val
                            .as_ref()
                            .and_then(|v| v.get("revoked_at"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        if revoked_at > 0 {
                            let pid = ev
                                .new_val
                                .as_ref()
                                .and_then(|v| v.get("principal_id"))
                                .and_then(|v| v.as_str());
                            let kid = ev
                                .new_val
                                .as_ref()
                                .and_then(|v| v.get("key_id"))
                                .and_then(|v| v.as_str());
                            if let (Some(pid), Some(kid)) = (pid, kid) {
                                rt.kill_key_sockets(pid, kid);
                            }
                        }
                    }
                }

                // 2. O(1) direct kernel routing straight into the owning principal's mailbox
                if let Some(owner_col) = rt
                    .compiled
                    .owner_columns_by_sql_table
                    .get(&ev.target.to_ascii_lowercase())
                {
                    let owner_id = extract_field_string(ev.new_val.as_ref(), owner_col)
                        .or_else(|| extract_field_string(ev.old_val.as_ref(), owner_col))
                        .or_else(|| {
                            if owner_col.eq_ignore_ascii_case("id") {
                                Some(ev.pk.clone())
                            } else {
                                None
                            }
                        });
                    if let Some(oid) = owner_id {
                        if let Some(tx) = rt.principal_mailboxes.get(&oid) {
                            let _ = tx.send(ev);
                        }
                    }
                }
            }
        });
    }

    fn kill_key_sockets(&self, principal_id: &str, key_id: &str) {
        if let Some((_, senders)) = self
            .active_key_cancels
            .remove(&(principal_id.to_string(), key_id.to_string()))
        {
            for tx in senders {
                let _ = tx.send("revoked");
            }
        }
    }

    fn kill_principal_sockets(&self, principal_id: &str) {
        let matching_keys: Vec<(String, String)> = self
            .active_key_cancels
            .iter()
            .filter(|e| e.key().0.eq_ignore_ascii_case(principal_id))
            .map(|e| e.key().clone())
            .collect();
        for k in matching_keys {
            if let Some((_, senders)) = self.active_key_cancels.remove(&k) {
                for tx in senders {
                    let _ = tx.send("frozen");
                }
            }
        }
    }

    fn subscribe_mailbox(&self, principal_id: &str) -> broadcast::Receiver<ChangeEvent> {
        self.principal_mailboxes
            .entry(principal_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .subscribe()
    }

    fn register_socket_cancel(
        &self,
        principal_id: &str,
        key_id: &str,
    ) -> Result<oneshot::Receiver<&'static str>, String> {
        let mut total_for_principal = 0usize;
        for entry in self.active_key_cancels.iter() {
            if entry.key().0 == principal_id {
                total_for_principal += entry.value().len();
            }
        }
        if total_for_principal >= self.max_sockets_per_principal {
            return Err("Too many concurrent realtime connections for principal".into());
        }
        let (tx, rx) = oneshot::channel();
        self.active_key_cancels
            .entry((principal_id.to_string(), key_id.to_string()))
            .or_default()
            .push(tx);
        Ok(rx)
    }

    /// Looks up the active (non-revoked) `(pubkey, key_role)` for `(principal_id, key_id)` from
    /// `<principal>_keys` (or primary `PUBKEY` column on `<principal>` when `key_id == "primary"`,
    /// scoped conservatively to role `"device"`).
    fn lookup_active_pubkey(
        &self,
        source: &impl heartwood_wal::PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        principal_id: &str,
        key_id: &str,
    ) -> Result<([u8; 32], String), String> {
        let principal_tbl = self
            .compiled
            .primary_principal
            .as_ref()
            .ok_or_else(|| "No `principal` table declared in .hws schema".to_string())?;

        // 1. Check companion `<principal>_keys` table first (scoped per `(principal_id, key_id)`!)
        let keys_sql_name = principal_tbl.keys_sql_table_name();
        if let Some(keys_schema) = catalog.tables.get(&keys_sql_name) {
            let scoped_ix = keys_schema
                .indexes
                .iter()
                .find(|ix| ix.col_indices.len() == 1 && keys_schema.columns[ix.col_indices[0]].name == "scoped_key");
            if let Some(ix) = scoped_ix {
                let scoped = format!("{principal_id}:{key_id}");
                let lookup_key = encode_sortable_key(&[Value::Text(scoped)]);
                if let Ok(Some(pk_bytes)) = BPlusTree::new(ix.space_id).get(source, overlay, &lookup_key) {
                    if let Ok(Some(raw)) = BPlusTree::new(keys_schema.space_id).get(source, overlay, &pk_bytes) {
                        if let Ok(vals) = keys_schema.tuple_layout().decode_all(&raw) {
                            let pid_idx = keys_schema.column_index("principal_id").unwrap_or(1);
                            let pub_idx = keys_schema.column_index("pubkey").unwrap_or(4);
                            let role_idx = keys_schema.column_index("key_role");
                            let rev_idx = keys_schema.column_index("revoked_at").unwrap_or(vals.len() - 1);
                            let row_pid = format_val_str(&vals[pid_idx]);
                            let pubkey_hex = format_val_str(&vals[pub_idx]);
                            let role = role_idx
                                .map(|i| format_val_str(&vals[i]))
                                .unwrap_or_else(|| KEY_ROLE_DEVICE.to_string());
                            let revoked_at = vals[rev_idx].as_i128().unwrap_or(0);
                            if !row_pid.eq_ignore_ascii_case(principal_id) {
                                return Err("Device key does not belong to principal_id".into());
                            }
                            if revoked_at > 0 {
                                return Err(format!("Device key '{key_id}' has been revoked"));
                            }
                            let pk = decode_ed25519_pubkey_hex(&pubkey_hex)
                                .map_err(|e| e.to_string())?;
                            return Ok((pk, role));
                        }
                    }
                }
            }
        }

        // 2. Fallback: allow `key_id == "primary"` to authenticate against `<principal>`'s `PUBKEY` column
        if key_id == "primary" {
            let p_sql = catalog
                .tables
                .get(&principal_tbl.sql_table_name)
                .ok_or_else(|| format!("Missing principal table '{}'", principal_tbl.sql_table_name))?;
            let pk_meta = principal_tbl.pk_field().ok_or("Principal missing @pk")?;
            let pub_meta = principal_tbl
                .pubkey_field()
                .ok_or("Principal missing PUBKEY")?;
            let pub_idx = p_sql
                .column_index(&pub_meta.name)
                .ok_or("Principal PUBKEY column missing")?;
            let pk_val = if pk_meta.ty == HwsType::Uuid {
                let u = Uuid::parse_str(principal_id)
                    .map_err(|_| "Invalid principal UUID".to_string())?;
                Value::Uuid(u)
            } else {
                Value::Text(principal_id.to_string())
            };
            let key_bytes = encode_sortable_key(&[pk_val]);
            let raw = BPlusTree::new(p_sql.space_id)
                .get(source, overlay, &key_bytes)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Principal '{principal_id}' not found"))?;
            let vals = p_sql
                .tuple_layout()
                .decode_all(&raw)
                .map_err(|e| e.to_string())?;
            let hex_pk = format_val_str(&vals[pub_idx]);
            let pk = decode_ed25519_pubkey_hex(&hex_pk).map_err(|e| e.to_string())?;
            return Ok((pk, KEY_ROLE_DEVICE.to_string()));
        }

        Err(format!("Unknown or revoked key_id '{key_id}' for principal '{principal_id}'"))
    }

    /// Builds the complete Axum router exposing:
    /// - `GET /schema/contract.json`
    /// - `POST /auth/v1/keys/add` & `POST /auth/v1/keys/revoke`
    /// - `GET /realtime/v1/{stream}` (signed SSE over HTTP/2 channels)
    /// - Every compiled `.hws` `endpoint`
    pub fn build_router(self: Arc<Self>, ctx: AppContext) -> Router {
        let contract = self.compiled.contract_json.clone();
        let mut router = Router::new()
            .route(
                "/schema/contract.json",
                get(move || {
                    let c = contract.clone();
                    async move { Json(c) }
                }),
            )
            .route(
                "/auth/v1/register",
                post({
                    let rt = Arc::clone(&self);
                    move |body: Bytes| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_register(body).await }
                    }
                }),
            )
            .route(
                "/auth/v1/keys",
                get({
                    let rt = Arc::clone(&self);
                    move |headers: HeaderMap| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_list_keys(headers).await }
                    }
                }),
            )
            .route(
                "/auth/v1/keys/add",
                post({
                    let rt = Arc::clone(&self);
                    move |headers: HeaderMap, body: Bytes| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_builtin_signed_call(BUILTIN_KEYS_ADD_ID, headers, body).await }
                    }
                }),
            )
            .route(
                "/auth/v1/keys/revoke",
                post({
                    let rt = Arc::clone(&self);
                    move |headers: HeaderMap, body: Bytes| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_builtin_signed_call(BUILTIN_KEYS_REVOKE_ID, headers, body).await }
                    }
                }),
            )
            .route(
                "/auth/v1/e2ee/role-keys",
                get({
                    let rt = Arc::clone(&self);
                    move || {
                        let rt = Arc::clone(&rt);
                        async move {
                            let roles = rt.db.list_admin_roles().unwrap_or_default();
                            let s_roles = rt.db.list_service_roles().unwrap_or_default();
                            let mut pub_roles: Vec<serde_json::Value> = roles
                                .into_iter()
                                .map(|r| {
                                    let role_cert: Option<serde_json::Value> =
                                        if r.signed_cert_json.is_empty() {
                                            None
                                        } else {
                                            serde_json::from_slice(&r.signed_cert_json).ok()
                                        };
                                    serde_json::json!({
                                        "role_name": r.role_name,
                                        "role_kind": "admin",
                                        "key_epoch": r.key_epoch,
                                        "role_x25519_pubkey_hex": r.role_x25519_pubkey_hex,
                                        "role_cert": role_cert,
                                    })
                                })
                                .collect();
                            for sr in s_roles {
                                let role_cert: Option<serde_json::Value> =
                                    if sr.signed_cert_json.is_empty() {
                                        None
                                    } else {
                                        serde_json::from_slice(&sr.signed_cert_json).ok()
                                    };
                                pub_roles.push(serde_json::json!({
                                    "role_name": sr.role_name,
                                    "role_kind": "service",
                                    "mode": sr.mode.as_str(),
                                    "key_epoch": sr.key_epoch,
                                    "role_x25519_pubkey_hex": sr.role_x25519_pubkey_hex,
                                    "role_cert": role_cert,
                                }));
                            }
                            let (threshold_opt, sa_pks) =
                                match rt.live_superadmin_policy.read().clone() {
                                Some(pol) => (
                                    Some(pol.threshold),
                                    pol.operator_pubkeys
                                        .into_iter()
                                        .map(hex::encode)
                                        .collect::<Vec<_>>(),
                                ),
                                None => (None, Vec::new()),
                            };
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "roles": pub_roles,
                                    "superadmin_threshold": threshold_opt,
                                    "superadmin_pubkeys": sa_pks,
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/auth/v1/e2ee/grants",
                post({
                    let rt = Arc::clone(&self);
                    move |headers: HeaderMap, body: Bytes| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_builtin_signed_call(BUILTIN_E2EE_GRANTS_ID, headers, body).await }
                    }
                }),
            )
            .route(
                "/realtime/v1/{stream}",
                get({
                    let rt = Arc::clone(&self);
                    move |AxumPath(stream_name): AxumPath<String>,
                          headers: HeaderMap,
                          Query(query_params): Query<BTreeMap<String, String>>| {
                        let rt = Arc::clone(&rt);
                        async move { rt.handle_realtime_sse(stream_name, headers, query_params).await }
                    }
                }),
            )
            .route(
                "/realtime/v1/{stream}/ack",
                post({
                    let rt = Arc::clone(&self);
                    move |AxumPath(stream_name): AxumPath<String>,
                          headers: HeaderMap,
                          body: Bytes| {
                        let rt = Arc::clone(&rt);
                        async move {
                            let Some(def) = rt
                                .compiled
                                .stream_by_name
                                .get(&stream_name.to_ascii_lowercase())
                                .cloned()
                            else {
                                return (
                                    StatusCode::NOT_FOUND,
                                    Json(serde_json::json!({ "error": format!("Unknown stream '{stream_name}'") })),
                                )
                                    .into_response();
                            };
                            let ep_id = format!("{STREAM_ACK_PREFIX}{}{STREAM_ACK_SUFFIX}", def.name);
                            rt.handle_builtin_signed_call(&ep_id, headers, body).await
                        }
                    }
                }),
            );

        for ep in self.compiled.endpoint_by_id.values().cloned() {
            let rt = Arc::clone(&self);
            let ctx_c = ctx.clone();
            let path = ep.path.clone();
            let method = ep.method;
            let handler = move |headers: HeaderMap,
                                Query(query_params): Query<BTreeMap<String, String>>,
                                body: Bytes| {
                let rt = Arc::clone(&rt);
                let ep = ep.clone();
                let ctx = ctx_c.clone();
                async move { rt.handle_hws_endpoint(ctx, ep, headers, query_params, body).await }
            };
            router = match method {
                HttpMethod::Get => router.route(&path, get(handler)),
                HttpMethod::Post => router.route(&path, post(handler)),
                HttpMethod::Put => router.route(&path, put(handler)),
                HttpMethod::Delete => router.route(&path, delete(handler)),
            };
        }

        router
    }

    async fn handle_register(&self, body: Bytes) -> Response {
        let req_bytes = body.to_vec();
        let raw_json: serde_json::Value = match serde_json::from_slice(&req_bytes) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("Invalid JSON body: {e}") })),
                )
                    .into_response();
            }
        };
        let parsed = match parse_register_payload(&raw_json) {
            Ok(p) => p,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
                    .into_response();
            }
        };
        if self.compiled.has_e2ee_fields
            && (parsed.device_wrapped_udk.is_none() || parsed.recovery_wrapped_udk.is_none())
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "Schema declares @e2ee zero-knowledge columns: registration requires both 'device_wrapped_udk' and 'recovery_wrapped_udk'"
                })),
            )
                .into_response();
        }
        for req_scope in self.compiled.required_e2ee_scopes.keys() {
            if !parsed.scope_grants.contains_key(req_scope) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!(
                            "Schema declares role-escrowed @e2ee columns: registration requires scope_grants['{req_scope}']"
                        )
                    })),
                )
                    .into_response();
            }
        }
        let now_ms = current_unix_ms();
        if parsed.timestamp_ms == 0
            || now_ms.abs_diff(parsed.timestamp_ms) > HWS_MAX_TIMESTAMP_SKEW_MS
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": format!(
                        "Registration timestamp must be non-zero and within allowed {}s window",
                        HWS_MAX_TIMESTAMP_SKEW_MS / 1000
                    )
                })),
            )
                .into_response();
        }
        let dev_sig_bytes = match verify_dual_key_proof(
            BUILTIN_REGISTER_ID,
            &parsed.principal_id,
            &parsed.nonce,
            parsed.timestamp_ms,
            &parsed.device_key_id,
            &parsed.device_pubkey,
            &parsed.device_sig,
            &parsed.recovery_key_id,
            &parsed.recovery_pubkey,
            &parsed.recovery_sig,
        ) {
            Ok(_) => match decode_ed25519_sig_hex(&parsed.device_sig) {
                Ok(s) => s,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
            },
            Err(e) => {
                let status = match e {
                    heartwood_schema::HwsError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
                    _ => StatusCode::BAD_REQUEST,
                };
                return (status, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
            }
        };
        let cache_key = HeartwoodDatabase::signed_call_cache_key(
            None,
            BUILTIN_REGISTER_ID,
            &parsed.principal_id,
            &parsed.device_key_id,
            &parsed.nonce,
            parsed.timestamp_ms,
            &req_bytes,
            &dev_sig_bytes,
        );
        self.db.mark_signed_call_preverified(cache_key);

        let idemp = format!("hws:reg:{}:{}", parsed.principal_id, parsed.nonce);
        let outcome = self
            .submit_app_write(StateMachineCmd {
                idempotency_key: idemp,
                payload: CmdPayload::SignedEndpointCall {
                    endpoint_id: BUILTIN_REGISTER_ID.to_string(),
                    principal_id: parsed.principal_id.clone(),
                    key_id: parsed.device_key_id.clone(),
                    nonce: parsed.nonce,
                    timestamp_ms: parsed.timestamp_ms,
                    req_bytes,
                    client_sig: dev_sig_bytes.to_vec(),
                    pfs_session_id: None,
                },
            })
            .await;

        match outcome {
            Ok(CmdOutcome::SqlOk { lsn, rows_affected, .. }) => {
                let mut http_resp = (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "principal_id": parsed.principal_id,
                        "device_key_id": parsed.device_key_id,
                        "recovery_key_id": parsed.recovery_key_id,
                        "commit_lsn": lsn,
                        "rows_affected": rows_affected
                    })),
                )
                    .into_response();
                if let Ok(hv) = axum::http::HeaderValue::from_str(&lsn.to_string()) {
                    http_resp.headers_mut().insert("x-commit-lsn", hv);
                }
                http_resp
            }
            Ok(CmdOutcome::Rejected { code, message }) => {
                (map_reject_status(code), Json(serde_json::json!({ "error": message }))).into_response()
            }
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
            Err(e) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    }

    async fn handle_list_keys(&self, headers: HeaderMap) -> Response {
        let auth = match extract_signed_headers(&headers) {
            Ok(h) => h,
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": e })),
                )
                    .into_response();
            }
        };
        if let Some(min_lsn) = headers
            .get("x-hw-min-lsn")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if min_lsn > 0 {
                if min_lsn > self.db.applied_lsn() && self.bft.is_elastic_replica() {
                    let _ = self.bft.sync_replica_to_quorum_head().await;
                }
                let _ = self.db.wait_for_lsn(min_lsn, Duration::from_secs(3)).await;
            }
        }
        let pfs_sid = crate::security::extract_pfs_session_bind(&headers);
        if let Err(e) = self
            .verify_ingress_and_mark_async(
                pfs_sid.as_deref(),
                BUILTIN_KEYS_LIST_ID,
                &auth.principal_id,
                &auth.key_id,
                &auth.nonce,
                auth.timestamp_ms,
                b"",
                &auth.sig_bytes,
            )
            .await
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
        if let Err(e) = self.db.check_and_record_read_nonce(
            "principal",
            &auth.principal_id,
            BUILTIN_KEYS_LIST_ID,
            &auth.nonce,
            current_unix_ms(),
            HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
        ) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
        let Some(p_tbl) = self.compiled.primary_principal.as_ref() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "No principal table in .hws schema" })),
            )
                .into_response();
        };
        let Ok(pid_uuid) = Uuid::parse_str(&auth.principal_id) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "principal_id must be a valid UUID" })),
            )
                .into_response();
        };
        let kt = p_tbl.keys_sql_table_name();
        let sql = format!(
            "SELECT key_id, key_role, pubkey, label, wrapped_udk, created_at, revoked_at FROM {kt} WHERE principal_id = $1"
        );
        match self
            .db
            .query_sql_async(&sql, &SqlParams::new().push(pid_uuid))
            .await
        {
            Ok((lsn, rs)) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "keys": rs.to_json_rows(),
                    "applied_lsn": lsn
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    }

    async fn handle_builtin_signed_call(
        &self,
        endpoint_id: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let auth_hdrs = match extract_signed_headers(&headers) {
            Ok(h) => h,
            Err(e) => return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": e }))).into_response(),
        };
        if let Some(min_lsn) = headers
            .get("x-hw-min-lsn")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if min_lsn > 0 {
                if min_lsn > self.db.applied_lsn() && self.bft.is_elastic_replica() {
                    let _ = self.bft.sync_replica_to_quorum_head().await;
                }
                let _ = self.db.wait_for_lsn(min_lsn, Duration::from_secs(3)).await;
            }
        }
        let pfs_session_id = crate::security::extract_pfs_session_bind(&headers);
        let req_bytes = body.to_vec();
        // Verify ONCE on ingress node (Node 1) before admitting into the BFT mempool!
        if let Err(e) = self
            .verify_ingress_and_mark_async(
                pfs_session_id.as_deref(),
                endpoint_id,
                &auth_hdrs.principal_id,
                &auth_hdrs.key_id,
                &auth_hdrs.nonce,
                auth_hdrs.timestamp_ms,
                &req_bytes,
                &auth_hdrs.sig_bytes,
            )
            .await
        {
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": e }))).into_response();
        }
        let idemp = format!("hws:{}:{}", auth_hdrs.principal_id, auth_hdrs.nonce);
        let outcome = self
            .submit_app_write(StateMachineCmd {
                idempotency_key: idemp,
                payload: CmdPayload::SignedEndpointCall {
                    endpoint_id: endpoint_id.to_string(),
                    principal_id: auth_hdrs.principal_id,
                    key_id: auth_hdrs.key_id,
                    nonce: auth_hdrs.nonce,
                    timestamp_ms: auth_hdrs.timestamp_ms,
                    req_bytes,
                    client_sig: auth_hdrs.sig_bytes.to_vec(),
                    pfs_session_id,
                },
            })
            .await;

        match outcome {
            Ok(CmdOutcome::SqlOk { lsn, rows_affected, .. }) => (
                StatusCode::OK,
                Json(serde_json::json!({ "commit_lsn": lsn, "rows_affected": rows_affected })),
            )
                .into_response(),
            Ok(CmdOutcome::Rejected { code, message }) => {
                (map_reject_status(code), Json(serde_json::json!({ "error": message }))).into_response()
            }
            Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
            Err(e) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    }

    async fn handle_hws_endpoint(
        &self,
        ctx: AppContext,
        ep: HwsEndpoint,
        headers: HeaderMap,
        query_params: BTreeMap<String, String>,
        body: Bytes,
    ) -> Response {
        let now_ms = current_unix_ms();
        let req_bytes = if ep.method == HttpMethod::Get {
            Vec::new()
        } else {
            body.to_vec()
        };

        let raw_json: serde_json::Value = if ep.method == HttpMethod::Get {
            let mut m = serde_json::Map::new();
            for (k, v) in &query_params {
                if let Ok(num) = v.parse::<i64>() {
                    m.insert(k.clone(), serde_json::json!(num));
                } else if v == "true" || v == "false" {
                    m.insert(k.clone(), serde_json::json!(v == "true"));
                } else {
                    m.insert(k.clone(), serde_json::Value::String(v.clone()));
                }
            }
            serde_json::Value::Object(m)
        } else if req_bytes.is_empty() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            match serde_json::from_slice(&req_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": format!("Invalid JSON body: {e}") })),
                    )
                        .into_response();
                }
            }
        };

        let validated_req = match validate_request_json(&ep.request_fields, &raw_json, now_ms) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };

        // Causal Read-Your-Own-Writes / Register-Then-Call across load-balanced nodes:
        // honor `x-hw-min-lsn` (or `?min_lsn=`) BEFORE ingress auth lookup!
        let min_lsn = headers
            .get("x-hw-min-lsn")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| query_params.get("min_lsn").and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        if min_lsn > 0 {
            if min_lsn > self.db.applied_lsn() && self.bft.is_elastic_replica() {
                let _ = self.bft.sync_replica_to_quorum_head().await;
            }
            if let Err(e) = self
                .db
                .wait_for_lsn(min_lsn, Duration::from_secs(3))
                .await
            {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }

        let pfs_session_id = crate::security::extract_pfs_session_bind(&headers);
        // Authenticate once at ingress when `auth: principal` or `auth: admin(...)`
        let auth_opt: Option<SignedHeaders> = match &ep.auth {
            HwsAuth::Public => None,
            HwsAuth::Principal => {
                let hdrs = match extract_signed_headers(&headers) {
                    Ok(h) => h,
                    Err(e) => {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "error": e })),
                        )
                            .into_response();
                    }
                };
                let sign_bytes = if ep.method == HttpMethod::Get {
                    canonical_query_bytes(&query_params)
                } else {
                    req_bytes.clone()
                };
                if let Err(e) = self
                    .verify_ingress_and_mark_async(
                        pfs_session_id.as_deref(),
                        &ep.endpoint_id(),
                        &hdrs.principal_id,
                        &hdrs.key_id,
                        &hdrs.nonce,
                        hdrs.timestamp_ms,
                        &sign_bytes,
                        &hdrs.sig_bytes,
                    )
                    .await
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": e })),
                    )
                        .into_response();
                }
                if matches!(&ep.body, HwsEndpointBody::Query { .. }) || ep.method == HttpMethod::Get {
                    if let Err(e) = self.db.check_and_record_read_nonce(
                        "principal",
                        &hdrs.principal_id,
                        &ep.endpoint_id(),
                        &hdrs.nonce,
                        now_ms,
                        HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
                    ) {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "error": e })),
                        )
                            .into_response();
                    }
                }
                Some(hdrs)
            }
            HwsAuth::Admin {
                any_roles,
                required_permissions,
            } => {
                let sign_bytes = if ep.method == HttpMethod::Get {
                    canonical_query_bytes(&query_params)
                } else {
                    req_bytes.clone()
                };
                let raw_admin_id = headers
                    .get("x-hw-admin-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                match verify_signed_admin_headers(
                    &self.db,
                    &ep.endpoint_id(),
                    &headers,
                    &sign_bytes,
                    any_roles,
                    required_permissions,
                ) {
                    Ok((_, nonce, timestamp_ms, sig_bytes)) => {
                        let cache_key = HeartwoodDatabase::signed_call_cache_key(
                            pfs_session_id.as_deref(),
                            &ep.endpoint_id(),
                            &raw_admin_id,
                            "admin",
                            &nonce,
                            timestamp_ms,
                            &sign_bytes,
                            &sig_bytes,
                        );
                        self.db.mark_signed_call_preverified(cache_key);
                        Some(SignedHeaders {
                            principal_id: raw_admin_id,
                            key_id: "admin".to_string(),
                            nonce,
                            timestamp_ms,
                            sig_bytes,
                        })
                    }
                    Err((st, msg)) => {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                }
            }
            HwsAuth::Service {
                any_roles,
                required_permissions,
            } => {
                let sign_bytes = if ep.method == HttpMethod::Get {
                    canonical_query_bytes(&query_params)
                } else {
                    req_bytes.clone()
                };
                let is_mutation = matches!(&ep.body, HwsEndpointBody::Atomic { .. })
                    || ep.method != HttpMethod::Get;
                let raw_service_id = headers
                    .get("x-hw-service-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                match verify_signed_service_headers(
                    &self.db,
                    &ep.endpoint_id(),
                    &headers,
                    &sign_bytes,
                    Some(is_mutation),
                    any_roles,
                    required_permissions,
                ) {
                    Ok((svc, nonce, timestamp_ms, sig_bytes)) => {
                        if !is_mutation {
                            if let Err(e) = self.db.check_and_record_read_nonce(
                                "service_ep_read",
                                &svc.service_id,
                                &ep.endpoint_id(),
                                &nonce,
                                current_unix_ms(),
                                HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
                            ) {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    Json(serde_json::json!({ "error": e })),
                                )
                                    .into_response();
                            }
                        }
                        let cache_key = HeartwoodDatabase::signed_call_cache_key(
                            pfs_session_id.as_deref(),
                            &ep.endpoint_id(),
                            &raw_service_id,
                            "service",
                            &nonce,
                            timestamp_ms,
                            &sign_bytes,
                            &sig_bytes,
                        );
                        self.db.mark_signed_call_preverified(cache_key);
                        Some(SignedHeaders {
                            principal_id: raw_service_id,
                            key_id: "service".to_string(),
                            nonce,
                            timestamp_ms,
                            sig_bytes,
                        })
                    }
                    Err((st, msg)) => {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                }
            }
        };

        match &ep.body {
            HwsEndpointBody::Query { sql_template } => {
                let (sql, params) = match bind_hws_sql_template(
                    sql_template,
                    &self.compiled.entity_sql_name_map(),
                    &ep.request_fields,
                    &validated_req,
                    auth_opt.as_ref().map(|a| a.principal_id.as_str()),
                    auth_opt.as_ref().map(|a| a.key_id.as_str()),
                ) {
                    Ok(x) => x,
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                };
                match self.db.query_sql_async(&sql, &params).await {
                    Ok((lsn, rs)) => {
                        let proj_name = find_list_projection_name(&ep.response_fields);
                        let items = if let Some(pn) = proj_name {
                            let snap = self.db.storage().latest_snapshot();
                            let cat = self.db.catalog_snapshot();
                            let mut out = Vec::with_capacity(rs.rows.len());
                            for row in rs.to_json_rows() {
                                if let Some(pk) = row.get("id").and_then(|v| v.as_str()) {
                                    if let Ok(Some(doc)) =
                                        hydrate_projection_by_pk(&self.compiled, &*snap, &cat, pn, pk)
                                    {
                                        out.push(doc);
                                        continue;
                                    }
                                }
                                out.push(row);
                            }
                            out
                        } else {
                            rs.to_json_rows()
                        };
                        let mut resp = (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "items": items,
                                "applied_lsn": lsn
                            })),
                        )
                            .into_response();
                        if let Ok(hv) = axum::http::HeaderValue::from_str(&lsn.to_string()) {
                            resp.headers_mut().insert("x-applied-lsn", hv);
                        }
                        resp
                    }
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response(),
                }
            }
            HwsEndpointBody::Atomic { .. } => {
                if let Some(auth) = auth_opt {
                    // True BFT pass-through: send ONLY canonical signed `req_bytes` + `client_sig`
                    // into the `Mysticeti-BFT` DAG so peers 2–5 verify and compile SQL independently!
                    let idemp = format!("hws:{}:{}", auth.principal_id, auth.nonce);
                    match self
                        .submit_app_write(StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::SignedEndpointCall {
                                endpoint_id: ep.endpoint_id(),
                                principal_id: auth.principal_id,
                                key_id: auth.key_id,
                                nonce: auth.nonce,
                                timestamp_ms: auth.timestamp_ms,
                                req_bytes,
                                client_sig: auth.sig_bytes.to_vec(),
                                pfs_session_id,
                            },
                        })
                        .await
                    {
                        Ok(CmdOutcome::SqlOk {
                            lsn,
                            rows_affected,
                            returning,
                        }) => {
                            let mut resp = serde_json::Map::new();
                            resp.insert("commit_lsn".into(), serde_json::json!(lsn));
                            resp.insert("rows_affected".into(), serde_json::json!(rows_affected));
                            if let Some(ret) = returning {
                                if let Some(first_row) = ret.to_json_rows().into_iter().next() {
                                    if let Some(obj) = first_row.as_object() {
                                        for (k, v) in obj {
                                            resp.insert(k.clone(), v.clone());
                                        }
                                    }
                                }
                            }
                            let mut http_resp = (
                                StatusCode::OK,
                                Json(serde_json::Value::Object(resp)),
                            )
                                .into_response();
                            if let Ok(hv) = axum::http::HeaderValue::from_str(&lsn.to_string()) {
                                http_resp.headers_mut().insert("x-commit-lsn", hv);
                            }
                            http_resp
                        }
                        Ok(CmdOutcome::Rejected { code, message }) => (
                            map_reject_status(code),
                            Json(serde_json::json!({ "error": message })),
                        )
                            .into_response(),
                        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                            .into_response(),
                        Err(e) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                } else {
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "Atomic .hws endpoints currently require `auth: principal` or `handler: rust(...)`"
                        })),
                    )
                        .into_response()
                }
            }
            HwsEndpointBody::RustHandler { name } => {
                let Some(handler) = self.rust_handlers.get(name) else {
                    return (
                        StatusCode::NOT_IMPLEMENTED,
                        Json(serde_json::json!({
                            "error": format!("No Rust handler registered for .hws handler('{name}')")
                        })),
                    )
                        .into_response();
                };
                let verified = auth_opt.map(|a| VerifiedPrincipal {
                    principal_id: a.principal_id,
                    key_id: a.key_id,
                });
                match handler(ctx, verified, validated_req).await {
                    Ok(resp_val) => (StatusCode::OK, Json(resp_val)).into_response(),
                    Err(e) => e.into_response(),
                }
            }
        }
    }

    /// Verifies `Ed25519`-signed `.hws` principal headers (`x-hw-principal-id`, `x-hw-key-id`,
    /// `x-hw-nonce`, `x-hw-timestamp-ms`, `x-hw-signature`, and optional `x-hw-pfs-session`)
    /// with causal `x-hw-min-lsn` catch-up and single-use `x-hw-nonce` anti-replay for `/blobs` uploads.
    pub async fn authenticate_principal_upload(
        &self,
        endpoint_id: &str,
        headers: &HeaderMap,
        sign_bytes: &[u8],
    ) -> Result<String, (StatusCode, String)> {
        let auth = extract_signed_headers(headers).map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        if let Some(min_lsn) = headers
            .get("x-hw-min-lsn")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            if min_lsn > 0 {
                let _ = self.db.wait_for_lsn(min_lsn, Duration::from_secs(3)).await;
            }
        }
        let pfs_sid = crate::security::extract_pfs_session_bind(headers);
        self.verify_ingress_and_mark_async(
            pfs_sid.as_deref(),
            endpoint_id,
            &auth.principal_id,
            &auth.key_id,
            &auth.nonce,
            auth.timestamp_ms,
            sign_bytes,
            &auth.sig_bytes,
        )
        .await
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        self.db
            .check_and_record_read_nonce(
                "principal",
                &auth.principal_id,
                endpoint_id,
                &auth.nonce,
                current_unix_ms(),
                HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
            )
            .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        Ok(auth.principal_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_ingress_and_mark(
        &self,
        pfs_session_id: Option<&str>,
        endpoint_id: &str,
        principal_id: &str,
        key_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        req_bytes: &[u8],
        sig_bytes: &[u8; 64],
    ) -> Result<(), String> {
        let now_ms = current_unix_ms();
        if timestamp_ms == 0 || now_ms.abs_diff(timestamp_ms) > HWS_MAX_TIMESTAMP_SKEW_MS {
            return Err(format!(
                "Signed request timestamp must be non-zero and within allowed {}s window",
                HWS_MAX_TIMESTAMP_SKEW_MS / 1000
            ));
        }
        let snap = self.db.storage().latest_snapshot();
        if let Some(frozen) = self.db.get_frozen_principal(&*snap, None, principal_id) {
            return Err(format!(
                "Account '{principal_id}' is frozen by emergency governance: {}",
                frozen.reason
            ));
        }
        let cat = self.db.catalog_snapshot();
        let (pubkey, _role) = self.lookup_active_pubkey(&*snap, None, &cat, principal_id, key_id)?;
        let digest = canonical_request_digest_with_pfs(
            pfs_session_id,
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
        );
        verify_ed25519_digest(&pubkey, &digest, sig_bytes).map_err(|e| e.to_string())?;
        let cache_key = HeartwoodDatabase::signed_call_cache_key(
            pfs_session_id,
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
            sig_bytes,
        );
        self.db.mark_signed_call_preverified(cache_key);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_ingress_and_mark_async(
        &self,
        pfs_session_id: Option<&str>,
        endpoint_id: &str,
        principal_id: &str,
        key_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        req_bytes: &[u8],
        sig_bytes: &[u8; 64],
    ) -> Result<(), String> {
        match self.verify_ingress_and_mark(
            pfs_session_id,
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
            sig_bytes,
        ) {
            Ok(()) => Ok(()),
            Err(e) if e.starts_with("Unknown or revoked key_id") || e.ends_with("not found") => {
                // If a client just registered or added a device key on Node/Replica A and
                // hits trailing Node/Replica B milliseconds later before wave gossip arrives,
                // catch up to cluster quorum head LSN once and retry!
                if self.bft.is_elastic_replica() {
                    let _ = self.bft.sync_replica_to_quorum_head().await;
                }
                if let Ok(head) = self.bft.ensure_linearizable_lsn().await {
                    if self.scoped_app_id.is_none() && head > self.db.applied_lsn() {
                        if self.bft.is_elastic_replica() {
                            let _ = self.bft.sync_replica_to_quorum_head().await;
                        }
                        let _ = self.db.wait_for_lsn(head, Duration::from_secs(2)).await;
                    }
                    return self.verify_ingress_and_mark(
                        pfs_session_id,
                        endpoint_id,
                        principal_id,
                        key_id,
                        nonce,
                        timestamp_ms,
                        req_bytes,
                        sig_bytes,
                    );
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    async fn handle_realtime_sse(
        self: &Arc<Self>,
        stream_name: String,
        headers: HeaderMap,
        query_params: BTreeMap<String, String>,
    ) -> Response {
        let Some(stream_def) = self
            .compiled
            .stream_by_name
            .get(&stream_name.to_ascii_lowercase())
            .cloned()
        else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": format!("Unknown stream '{stream_name}'") })),
            )
                .into_response();
        };

        // 1. Single unified auth scheme (`HW_HWS_REQ_V1\0`) across EVERY endpoint and SSE stream!
        let auth = match extract_signed_headers(&headers) {
            Ok(h) => h,
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": e })),
                )
                    .into_response();
            }
        };
        let min_lsn = headers
            .get("x-hw-min-lsn")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| query_params.get("min_lsn").and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        if min_lsn > 0 {
            if min_lsn > self.db.applied_lsn() && self.bft.is_elastic_replica() {
                let _ = self.bft.sync_replica_to_quorum_head().await;
            }
            if let Err(e) = self.db.wait_for_lsn(min_lsn, Duration::from_secs(3)).await {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
        let pfs_sid = crate::security::extract_pfs_session_bind(&headers);
        let endpoint_id = format!("GET /realtime/v1/{}", stream_def.name);
        let sign_bytes = canonical_query_bytes(&query_params);
        if let Err(e) = self
            .verify_ingress_and_mark_async(
                pfs_sid.as_deref(),
                &endpoint_id,
                &auth.principal_id,
                &auth.key_id,
                &auth.nonce,
                auth.timestamp_ms,
                &sign_bytes,
                &auth.sig_bytes,
            )
            .await
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
        if let Err(e) = self.db.check_and_record_read_nonce(
            "principal",
            &auth.principal_id,
            &endpoint_id,
            &auth.nonce,
            current_unix_ms(),
            HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
        ) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }

        // 3. Parse resume cursor: `Last-Event-ID` > `?since_lsn=` > durable `_stream_acks` cursor!
        let explicit_since = headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| query_params.get("since_lsn").and_then(|s| s.parse::<u64>().ok()));
        let since_lsn = match explicit_since {
            Some(v) => v,
            None => self
                .load_durable_acked_lsn(&auth.principal_id, &auth.key_id, &stream_def.name)
                .await
                .unwrap_or(0),
        };
        let resume_on_connect = explicit_since.is_some() || since_lsn > 0;

        let mut kill_rx = match self.register_socket_cancel(&auth.principal_id, &auth.key_id) {
            Ok(rx) => rx,
            Err(err) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response();
            }
        };

        // 4. Subscribe to O(1) mailbox BEFORE reading catch-up history so zero events are missed!
        let mut live_rx = self.subscribe_mailbox(&auth.principal_id);
        let rt = Arc::clone(self);
        let target_sql = rt
            .compiled
            .lookup_entity(&stream_def.entity)
            .map(|e| e.sql_table_name.clone())
            .unwrap_or_else(|| stream_def.entity.to_ascii_lowercase());
        let principal_id = auth.principal_id;
        let key_id = auth.key_id;

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(128);
        tokio::spawn(async move {
            let ready_payload = serde_json::json!({
                "stream": stream_def.name,
                "principal_id": principal_id,
                "key_id": key_id,
                "ack_required": stream_def.ack_required,
                "resumed_from_lsn": since_lsn
            });
            if tx
                .send(Ok(Event::default()
                    .event("ready")
                    .data(ready_payload.to_string())))
                .await
                .is_err()
            {
                return;
            }

            let mut watermark = (since_lsn, 0u32);
            if resume_on_connect {
                if !rt
                    .replay_stream_events_after(
                        &stream_def,
                        &target_sql,
                        &principal_id,
                        &mut watermark,
                        &tx,
                    )
                    .await
                {
                    return;
                }
            }

            loop {
                tokio::select! {
                    kill_kind = &mut kill_rx => {
                        let kind = kill_kind.unwrap_or("revoked");
                        let reason = if kind == "frozen" {
                            "Account frozen by emergency governance"
                        } else {
                            "Device key revoked"
                        };
                        let _ = tx.send(Ok(
                            Event::default()
                                .event(kind)
                                .data(serde_json::json!({"reason": reason}).to_string())
                        )).await;
                        break;
                    }
                    ev_res = live_rx.recv() => {
                        match ev_res {
                            Ok(ev) => {
                                if !ev.target.eq_ignore_ascii_case(&target_sql) {
                                    continue;
                                }
                                if (ev.lsn, ev.seq) <= watermark {
                                    continue;
                                }
                                watermark = (ev.lsn, ev.seq);
                                if let Some(data_json) = rt.build_stream_event_data(&stream_def, &ev) {
                                    let sse_ev = Event::default()
                                        .id(ev.lsn.to_string())
                                        .event("change")
                                        .data(data_json);
                                    if tx.send(Ok(sse_ev)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                // Lag-safe catch-up straight from `<table>_history` so slow/throttled
                                // workers never skip a single event even when exceeding the 256-slot RAM buffer!
                                if !rt
                                    .replay_stream_events_after(
                                        &stream_def,
                                        &target_sql,
                                        &principal_id,
                                        &mut watermark,
                                        &tx,
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = tx.closed() => break,
                }
            }
        });

        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Sse::new(stream)
            .keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_secs(30))
                    .text("keepalive"),
            )
            .into_response()
    }

    async fn load_durable_acked_lsn(
        &self,
        principal_id: &str,
        key_id: &str,
        stream_name: &str,
    ) -> Option<u64> {
        let ack_key = format!("{principal_id}:{key_id}:{stream_name}");
        let (_, rs) = self
            .db
            .query_sql_async(
                "SELECT acked_lsn FROM _stream_acks WHERE ack_key = $1",
                &SqlParams::new().push(&ack_key),
            )
            .await
            .ok()?;
        rs.to_json_rows()
            .first()
            .and_then(|r| r["acked_lsn"].as_u64())
    }

    async fn replay_stream_events_after(
        &self,
        stream_def: &HwsStream,
        target_sql: &str,
        principal_id: &str,
        watermark: &mut (u64, u32),
        tx: &tokio::sync::mpsc::Sender<Result<Event, Infallible>>,
    ) -> bool {
        let Ok(hist) = self.db.read_events_since(Some(target_sql), watermark.0) else {
            return true;
        };
        for ev in hist {
            if (ev.lsn, ev.seq) <= *watermark {
                continue;
            }
            let owner = extract_field_string(ev.new_val.as_ref(), &stream_def.owner_col)
                .or_else(|| extract_field_string(ev.old_val.as_ref(), &stream_def.owner_col))
                .or_else(|| {
                    if stream_def.owner_col.eq_ignore_ascii_case("id") {
                        Some(ev.pk.clone())
                    } else {
                        None
                    }
                });
            if owner.as_deref() != Some(principal_id) {
                continue;
            }
            *watermark = (ev.lsn, ev.seq);
            if let Some(data_json) = self.build_stream_event_data(stream_def, &ev) {
                let sse_ev = Event::default()
                    .id(ev.lsn.to_string())
                    .event("change")
                    .data(data_json);
                if tx.send(Ok(sse_ev)).await.is_err() {
                    return false;
                }
            }
        }
        true
    }

    fn build_stream_event_data(&self, stream_def: &HwsStream, ev: &ChangeEvent) -> Option<String> {
        let doc = if ev.op == "DELETE" {
            serde_json::Value::Null
        } else {
            let snap = self.db.storage().latest_snapshot();
            let cat = self.db.catalog_snapshot();
            hydrate_projection_by_pk(
                &self.compiled,
                &*snap,
                &cat,
                &stream_def.projection,
                &ev.pk,
            )
            .ok()
            .flatten()
            .unwrap_or(serde_json::Value::Null)
        };
        let doc_bytes = serde_json::to_vec(&doc).unwrap_or_default();
        let mut h = blake3::Hasher::new();
        h.update(b"HW_SSE_EV_V1\0");
        h.update(&ev.lsn.to_le_bytes());
        h.update(&ev.seq.to_le_bytes());
        h.update(stream_def.name.as_bytes());
        h.update(&doc_bytes);
        let event_hash = h.finalize().to_hex().to_string();

        serde_json::to_string(&serde_json::json!({
            "stream": stream_def.name,
            "lsn": ev.lsn,
            "seq": ev.seq,
            "hlc_ts": ev.hlc_ts,
            "op": ev.op,
            "pk": ev.pk,
            "event_hash": event_hash,
            "doc": doc
        }))
        .ok()
    }
}

impl SignedEndpointExecutor for HwsRuntime {
    fn preverify_signature(
        &self,
        storage: &StorageManager,
        catalog: &Catalog,
        pfs_session_id: Option<&str>,
        endpoint_id: &str,
        principal_id: &str,
        key_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        req_bytes: &[u8],
        client_sig: &[u8],
    ) -> Result<(), String> {
        if endpoint_id == BUILTIN_ADMIN_KEY_RESET_ID {
            if !self.allow_key_reset.load(Ordering::Acquire) {
                return Err("Superadmin key reset is disabled on this cluster".into());
            }
            let pol_opt = self.live_superadmin_policy.read().clone();
            let Some(ref policy) = pol_opt else {
                return Err("Superadmin key reset is disabled on this cluster".into());
            };
            let cert: KeyResetCert = serde_json::from_slice(req_bytes)
                .map_err(|e| format!("Invalid KeyResetCert JSON: {e}"))?;
            verify_key_reset_cert(policy, &cert, current_unix_ms()).map_err(|e| e.to_string())?;
            verify_dual_key_proof(
                BUILTIN_ADMIN_KEY_RESET_ID,
                &cert.principal_id,
                &cert.nonce,
                cert.expires_at_ms,
                &cert.device_key_id,
                &cert.device_pubkey,
                &cert.device_sig,
                &cert.recovery_key_id,
                &cert.recovery_pubkey,
                &cert.recovery_sig,
            )
            .map_err(|e| e.to_string())?;
            return Ok(());
        }
        if endpoint_id == BUILTIN_REGISTER_ID {
            let raw_json: serde_json::Value =
                serde_json::from_slice(req_bytes).map_err(|e| format!("Invalid register JSON: {e}"))?;
            let parsed = parse_register_payload(&raw_json)?;
            verify_dual_key_proof(
                BUILTIN_REGISTER_ID,
                &parsed.principal_id,
                &parsed.nonce,
                parsed.timestamp_ms,
                &parsed.device_key_id,
                &parsed.device_pubkey,
                &parsed.device_sig,
                &parsed.recovery_key_id,
                &parsed.recovery_pubkey,
                &parsed.recovery_sig,
            )
            .map_err(|e| e.to_string())?;
            return Ok(());
        }
        if endpoint_id == BUILTIN_SERVICE_STREAM_ACK_ID
            || self
                .compiled
                .endpoint_by_id
                .get(endpoint_id)
                .is_some_and(|ep| ep.auth.is_service())
        {
            let snap = storage.latest_snapshot();
            let svc = self
                .db
                .resolve_service_account_on(&*snap, None, principal_id)
                .ok_or_else(|| format!("Unknown service principal '{principal_id}'"))?;
            if !svc.is_active() {
                return Err(format!("Service principal '{principal_id}' is revoked/frozen"));
            }
            let digest = canonical_admin_request_digest_with_pfs(
                pfs_session_id,
                endpoint_id,
                principal_id,
                nonce,
                timestamp_ms,
                req_bytes,
            );
            return verify_ed25519_digest(&svc.ed25519_pubkey, &digest, client_sig)
                .map_err(|e| e.to_string());
        }
        if self
            .compiled
            .endpoint_by_id
            .get(endpoint_id)
            .is_some_and(|ep| ep.auth.is_admin())
        {
            let snap = storage.latest_snapshot();
            let admin = self
                .db
                .resolve_admin_account_on(&*snap, None, principal_id)
                .ok_or_else(|| format!("Unknown admin account '{principal_id}'"))?;
            if !admin.is_active() {
                return Err(format!("Admin '{principal_id}' is revoked/frozen"));
            }
            let digest = canonical_admin_request_digest_with_pfs(
                pfs_session_id,
                endpoint_id,
                principal_id,
                nonce,
                timestamp_ms,
                req_bytes,
            );
            return verify_ed25519_digest(&admin.ed25519_pubkey, &digest, client_sig)
                .map_err(|e| e.to_string());
        }
        let snap = storage.latest_snapshot();
        let (pubkey, _role) = self.lookup_active_pubkey(&*snap, None, catalog, principal_id, key_id)?;
        let digest = canonical_request_digest_with_pfs(
            pfs_session_id,
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
        );
        verify_ed25519_digest(&pubkey, &digest, client_sig).map_err(|e| e.to_string())
    }

    fn execute_signed_call(
        &self,
        storage: &StorageManager,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        sql_exec: &SqlExecutor,
        lsn: u64,
        hlc_ts: u64,
        event_seq: &mut u32,
        sig_already_verified: bool,
        pfs_session_id: Option<&str>,
        endpoint_id: &str,
        principal_id: &str,
        key_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        req_bytes: &[u8],
        client_sig: &[u8],
    ) -> Result<
        (
            CmdOutcome,
            Vec<ChangeEvent>,
            Vec<(BlobManifestRef, u64)>,
        ),
        CmdOutcome,
    > {
        // 0a. Opt-in `M`-of-`N` superadmin lost-both-keys reset (`POST /admin/v1/keys/reset`).
        //     Revokes ALL previously active keys (triggering instant SSE `revoked` kill switch)
        //     and registers a fresh PoP-verified `device` + `recovery` pair in ONE atomic wave.
        if endpoint_id == BUILTIN_ADMIN_KEY_RESET_ID {
            if !self.allow_key_reset.load(Ordering::Acquire) {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: "Superadmin key reset is disabled (allow_superadmin_key_reset = false)"
                        .into(),
                });
            }
            let pol_opt = self.live_superadmin_policy.read().clone();
            let Some(ref policy) = pol_opt else {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: "Superadmin key reset is disabled (no superadmin policy)"
                        .into(),
                });
            };
            let cert: KeyResetCert = serde_json::from_slice(req_bytes).map_err(|e| {
                CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: format!("Invalid KeyResetCert JSON: {e}"),
                }
            })?;
            let wave_now_ms = hlc_ts >> 16;
            if !sig_already_verified {
                verify_key_reset_cert(policy, &cert, wave_now_ms).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: e.to_string(),
                    }
                })?;
                verify_dual_key_proof(
                    BUILTIN_ADMIN_KEY_RESET_ID,
                    &cert.principal_id,
                    &cert.nonce,
                    cert.expires_at_ms,
                    &cert.device_key_id,
                    &cert.device_pubkey,
                    &cert.device_sig,
                    &cert.recovery_key_id,
                    &cert.recovery_pubkey,
                    &cert.recovery_sig,
                )
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: e.to_string(),
                })?;
            }
            let principal_tbl = self
                .compiled
                .primary_principal
                .as_ref()
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "No principal table in .hws schema".into(),
                })?;
            let pid_uuid = Uuid::parse_str(&cert.principal_id).map_err(|_| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "principal_id must be a valid UUID".into(),
            })?;
            let kt = principal_tbl.keys_sql_table_name();
            let pk_field = principal_tbl.pk_field().ok_or_else(|| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "Principal missing @pk".into(),
            })?;
            let p_exists = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    &format!(
                        "SELECT {} FROM {} WHERE {} = $1",
                        pk_field.name, principal_tbl.sql_table_name, pk_field.name
                    ),
                    &SqlParams::new().push(pid_uuid),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            if p_exists.rows.is_empty() {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::NotFound,
                    message: format!("Principal '{}' not found", cert.principal_id),
                });
            }

            let mut total_rows = 0u64;
            let mut all_events = Vec::new();
            // Revoke all previously active keys (triggers instant cross-node SSE kill switch!)
            let (rev_rows, rev_deltas, _) = sql_exec
                .execute_dml_readonly_catalog_with_returning(
                    storage,
                    overlay,
                    catalog,
                    &format!(
                        "UPDATE {kt} SET revoked_at = $2 WHERE principal_id = $1 AND revoked_at = 0"
                    ),
                    &SqlParams::new().push(pid_uuid).push(hlc_ts as i64),
                    lsn,
                    hlc_ts,
                    None,
                    event_seq,
                )
                .map_err(map_sql_err_simple)?;
            total_rows += rev_rows;
            all_events.extend(deltas_to_events(lsn, hlc_ts, rev_deltas));

            // Insert fresh PoP-verified `device` + `recovery` pair!
            if self.compiled.has_e2ee_fields
                && (cert.device_wrapped_udk.is_none() || cert.recovery_wrapped_udk.is_none())
            {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Schema declares @e2ee columns: KeyResetCert requires both 'device_wrapped_udk' and 'recovery_wrapped_udk'".into(),
                });
            }
            for (fname, opt_w) in [
                ("device_wrapped_udk", cert.device_wrapped_udk.as_deref()),
                ("recovery_wrapped_udk", cert.recovery_wrapped_udk.as_deref()),
            ] {
                if let Some(w) = opt_w {
                    validate_wrapped_udk_str(fname, w).map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
                }
            }
            for (kid, pk_hex, role, label, wrapped_opt) in [
                (
                    cert.device_key_id.as_str(),
                    cert.device_pubkey.as_str(),
                    KEY_ROLE_DEVICE,
                    cert.device_label.as_str(),
                    cert.device_wrapped_udk.as_deref(),
                ),
                (
                    cert.recovery_key_id.as_str(),
                    cert.recovery_pubkey.as_str(),
                    KEY_ROLE_RECOVERY,
                    cert.recovery_label.as_str(),
                    cert.recovery_wrapped_udk.as_deref(),
                ),
            ] {
                let d = blake3::hash(
                    format!(
                        "HW_KEY_RESET:{}:{kid}:{role}:{}",
                        cert.principal_id, cert.nonce
                    )
                    .as_bytes(),
                );
                let id_bytes: [u8; 16] = d.as_bytes()[0..16].try_into().unwrap();
                let row_id = Uuid::from_bytes(id_bytes);
                let scoped_key = format!("{}:{kid}", cert.principal_id);
                let w_val = match wrapped_opt {
                    Some(w) => Value::Text(w.to_string()),
                    None => Value::Null,
                };
                let sql = format!(
                    "INSERT INTO {kt} (id, principal_id, key_id, scoped_key, pubkey, key_role, label, wrapped_udk, created_at, revoked_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, :hlc_now, 0)"
                );
                let params = SqlParams::new()
                    .push(row_id)
                    .push(pid_uuid)
                    .push(kid)
                    .push(&scoped_key)
                    .push(pk_hex)
                    .push(role)
                    .push(label)
                    .push(w_val);
                let (rows, deltas, _) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        &sql,
                        &params,
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                total_rows += rows;
                all_events.extend(deltas_to_events(lsn, hlc_ts, deltas));
            }
            return Ok((
                CmdOutcome::SqlOk {
                    lsn,
                    rows_affected: total_rows,
                    returning: None,
                },
                all_events,
                Vec::new(),
            ));
        }

        // 0. Built-in self-custodial dual-key registration (`POST /auth/v1/register`).
        //    Requires NO pre-existing key in `<principal>_keys`; requires valid Ed25519
        //    proofs-of-possession from BOTH a distinct `device` key and `recovery` key!
        if endpoint_id == BUILTIN_REGISTER_ID {
            let raw_json: serde_json::Value = serde_json::from_slice(req_bytes).map_err(|e| {
                CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: format!("Invalid signed JSON payload: {e}"),
                }
            })?;
            let parsed = parse_register_payload(&raw_json).map_err(|message| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message,
            })?;
            for req_scope in self.compiled.required_e2ee_scopes.keys() {
                if !parsed.scope_grants.contains_key(req_scope) {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: format!(
                            "Schema declares role-escrowed @e2ee columns: registration requires scope_grants['{req_scope}']"
                        ),
                    });
                }
            }
            if !sig_already_verified {
                verify_dual_key_proof(
                    BUILTIN_REGISTER_ID,
                    &parsed.principal_id,
                    &parsed.nonce,
                    parsed.timestamp_ms,
                    &parsed.device_key_id,
                    &parsed.device_pubkey,
                    &parsed.device_sig,
                    &parsed.recovery_key_id,
                    &parsed.recovery_pubkey,
                    &parsed.recovery_sig,
                )
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: e.to_string(),
                })?;
            }
            let principal_tbl = self
                .compiled
                .primary_principal
                .as_ref()
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "No principal table in .hws schema".into(),
                })?;
            let pid_uuid = Uuid::parse_str(&parsed.principal_id).map_err(|_| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "principal_id must be a valid UUID".into(),
            })?;
            let kt = principal_tbl.keys_sql_table_name();

            // Never allow re-registering / hijacking an account that already has keys!
            let existing_keys = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    &format!("SELECT key_id FROM {kt} WHERE principal_id = $1"),
                    &SqlParams::new().push(pid_uuid),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            if !existing_keys.rows.is_empty() {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::UniqueConstraint,
                    message: "Principal already has registered keys; use /auth/v1/keys/add instead".into(),
                });
            }

            let mut total_rows = 0u64;
            let mut all_events = Vec::new();

            // Check if the principal row already exists; if not, insert from validated `principal_fields`.
            let pk_field = principal_tbl.pk_field().ok_or_else(|| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "Principal missing @pk".into(),
            })?;
            let p_exists = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    &format!(
                        "SELECT {} FROM {} WHERE {} = $1",
                        pk_field.name, principal_tbl.sql_table_name, pk_field.name
                    ),
                    &SqlParams::new().push(pid_uuid),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            if p_exists.rows.is_empty() {
                let Some(pf_obj) = raw_json.get("principal_fields").and_then(|v| v.as_object()) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Missing principal_fields for new principal registration".into(),
                    });
                };
                let pub_field = principal_tbl.pubkey_field().ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Principal missing PUBKEY".into(),
                })?;
                // Reject unknown / @internal / @redacted columns (anti-mass-assignment)
                for k in pf_obj.keys() {
                    let Some(f) = principal_tbl.field(k) else {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::SchemaOrParseError,
                            message: format!("Unknown field '{k}' in principal_fields"),
                        });
                    };
                    if f.internal || f.redacted {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::SchemaOrParseError,
                            message: format!("Field '{k}' cannot be supplied during registration"),
                        });
                    }
                }
                let mut cols = Vec::new();
                let mut placeholders = Vec::new();
                let mut params = SqlParams::new();
                let mut idx = 1usize;
                for f in &principal_tbl.fields {
                    if f.name == pk_field.name {
                        cols.push(f.name.clone());
                        placeholders.push(format!("${idx}"));
                        params = params.push(pid_uuid);
                        idx += 1;
                    } else if f.name == pub_field.name {
                        cols.push(f.name.clone());
                        placeholders.push(format!("${idx}"));
                        params = params.push(&parsed.device_pubkey);
                        idx += 1;
                    } else if let Some(val) = pf_obj.get(&f.name).filter(|v| !v.is_null() || f.default.is_none()) {
                        if !val.is_null() {
                            validate_value_type_and_rules(&f.name, &f.ty, &f.validate, val)
                                .map_err(|e| CmdOutcome::Rejected {
                                    code: RejectCode::SchemaOrParseError,
                                    message: e.to_string(),
                                })?;
                            if f.e2ee && f.ty == HwsType::Text {
                                if let Some(s) = val.as_str() {
                                    let expected_scope =
                                        canonical_e2ee_scope_id(&f.e2ee_decrypt_roles);
                                    validate_scoped_e2ee_envelope_str(
                                        &f.name,
                                        expected_scope.as_deref(),
                                        s,
                                    )
                                    .map_err(|e| CmdOutcome::Rejected {
                                        code: RejectCode::SchemaOrParseError,
                                        message: e.to_string(),
                                    })?;
                                }
                            }
                        }
                        let sql_val = json_field_to_sql_param(Some(&f.ty), val);
                        cols.push(f.name.clone());
                        placeholders.push(format!("${idx}"));
                        params = params.push(sql_val);
                        idx += 1;
                    } else if let Some(ref def) = f.default {
                        cols.push(f.name.clone());
                        placeholders.push(format!("${idx}"));
                        params = match def {
                            HwsDefault::UuidV7 => {
                                let d = blake3::hash(
                                    format!(
                                        "HW_REG_DEF_UUID:{}:{}:{}",
                                        parsed.principal_id, f.name, parsed.nonce
                                    )
                                    .as_bytes(),
                                );
                                let b: [u8; 16] = d.as_bytes()[0..16].try_into().unwrap();
                                params.push(Uuid::from_bytes(b))
                            }
                            HwsDefault::HlcNow => params.push(hlc_ts as i64),
                            HwsDefault::Int(i) => params.push(*i as i64),
                            HwsDefault::Bool(b) => params.push(*b),
                            HwsDefault::Text(s) => params.push(s.as_str()),
                        };
                        idx += 1;
                    } else if !f.nullable {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::NotNullConstraint,
                            message: format!("Missing required field '{}' in principal_fields", f.name),
                        });
                    }
                }
                let ins_p_sql = format!(
                    "INSERT INTO {} ({}) VALUES ({})",
                    principal_tbl.sql_table_name,
                    cols.join(", "),
                    placeholders.join(", ")
                );
                let (rows, deltas, _) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        &ins_p_sql,
                        &params,
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                total_rows += rows;
                all_events.extend(deltas_to_events(lsn, hlc_ts, deltas));
            }

            // Insert BOTH verified keys (`device` + `recovery`) atomically in the same wave!
            for (kid, pk_hex, role, label, wrapped_opt) in [
                (
                    parsed.device_key_id.as_str(),
                    parsed.device_pubkey.as_str(),
                    KEY_ROLE_DEVICE,
                    parsed.device_label.as_str(),
                    parsed.device_wrapped_udk.as_deref(),
                ),
                (
                    parsed.recovery_key_id.as_str(),
                    parsed.recovery_pubkey.as_str(),
                    KEY_ROLE_RECOVERY,
                    parsed.recovery_label.as_str(),
                    parsed.recovery_wrapped_udk.as_deref(),
                ),
            ] {
                let d = blake3::hash(
                    format!("HW_KEY_ROW:{}:{kid}:{role}:{}", parsed.principal_id, parsed.nonce)
                        .as_bytes(),
                );
                let id_bytes: [u8; 16] = d.as_bytes()[0..16].try_into().unwrap();
                let row_id = Uuid::from_bytes(id_bytes);
                let scoped_key = format!("{}:{kid}", parsed.principal_id);
                let w_val = match wrapped_opt {
                    Some(w) => Value::Text(w.to_string()),
                    None => Value::Null,
                };
                let sql = format!(
                    "INSERT INTO {kt} (id, principal_id, key_id, scoped_key, pubkey, key_role, label, wrapped_udk, created_at, revoked_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, :hlc_now, 0)"
                );
                let params = SqlParams::new()
                    .push(row_id)
                    .push(pid_uuid)
                    .push(kid)
                    .push(&scoped_key)
                    .push(pk_hex)
                    .push(role)
                    .push(label)
                    .push(w_val);
                let (rows, deltas, _) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        &sql,
                        &params,
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                total_rows += rows;
                all_events.extend(deltas_to_events(lsn, hlc_ts, deltas));
            }
            for (scope_id, (key_epoch, wrapped_scope_key)) in &parsed.scope_grants {
                self.db
                    .put_principal_scope_grant_in_overlay(
                        overlay,
                        &PrincipalScopeGrantRecord {
                            principal_id: parsed.principal_id.clone(),
                            scope_id: scope_id.clone(),
                            key_epoch: *key_epoch,
                            wrapped_scope_key: wrapped_scope_key.clone(),
                            updated_at_lsn: lsn,
                        },
                    )
                    .map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
            }
            return Ok((
                CmdOutcome::SqlOk {
                    lsn,
                    rows_affected: total_rows,
                    returning: None,
                },
                all_events,
                Vec::new(),
            ));
        }

        // 1a. Check if this is an operational `auth: admin(...)` or machine `auth: service(...)` mutation!
        let is_service_stream_ack = endpoint_id == BUILTIN_SERVICE_STREAM_ACK_ID;
        let is_service_ep = is_service_stream_ack
            || self
                .compiled
                .endpoint_by_id
                .get(endpoint_id)
                .is_some_and(|ep| ep.auth.is_service());
        let is_admin_ep = self
            .compiled
            .endpoint_by_id
            .get(endpoint_id)
            .is_some_and(|ep| ep.auth.is_admin());

        let caller_role = if is_service_ep {
            let svc = self
                .db
                .resolve_service_account_on(storage, Some(overlay), principal_id)
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!("Unknown service principal '{principal_id}'"),
                })?;
            if !svc.is_active() {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!(
                        "Service principal '{}' is revoked/frozen: {}",
                        svc.service_id,
                        svc.revoked_reason.as_deref().unwrap_or("revoked")
                    ),
                });
            }
            if !sig_already_verified {
                let digest = canonical_admin_request_digest_with_pfs(
                    pfs_session_id,
                    endpoint_id,
                    principal_id,
                    nonce,
                    timestamp_ms,
                    req_bytes,
                );
                verify_ed25519_digest(&svc.ed25519_pubkey, &digest, client_sig).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: e.to_string(),
                    }
                })?;
            }
            let s_roles = HeartwoodDatabase::read_all_service_roles_on(storage, Some(overlay));
            if !is_service_stream_ack {
                let ep = self.compiled.endpoint_by_id.get(endpoint_id).unwrap();
                let HwsAuth::Service {
                    ref any_roles,
                    ref required_permissions,
                } = ep.auth
                else {
                    unreachable!()
                };
                svc.satisfies_endpoint_auth(&s_roles, true, any_roles, required_permissions)
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
            }
            "service".to_string()
        } else if is_admin_ep {
            let admin = self
                .db
                .resolve_admin_account_on(storage, Some(overlay), principal_id)
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!("Unknown admin account '{principal_id}'"),
                })?;
            if !admin.is_active() {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!(
                        "Admin '{}' is revoked/frozen: {}",
                        admin.admin_id,
                        admin.revoked_reason.as_deref().unwrap_or("revoked")
                    ),
                });
            }
            if !sig_already_verified {
                let digest = canonical_admin_request_digest_with_pfs(
                    pfs_session_id,
                    endpoint_id,
                    principal_id,
                    nonce,
                    timestamp_ms,
                    req_bytes,
                );
                verify_ed25519_digest(&admin.ed25519_pubkey, &digest, client_sig).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: e.to_string(),
                    }
                })?;
            }
            let roles_map = HeartwoodDatabase::read_all_admin_roles_on(storage, Some(overlay));
            let ep = self.compiled.endpoint_by_id.get(endpoint_id).unwrap();
            let HwsAuth::Admin {
                ref any_roles,
                ref required_permissions,
            } = ep.auth
            else {
                unreachable!()
            };
            if !admin.satisfies_auth(&roles_map, any_roles, required_permissions) {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!(
                        "Admin '{}' lacks required role {:?} or permission {:?}",
                        admin.admin_id, any_roles, required_permissions
                    ),
                });
            }
            "admin".to_string()
        } else {
            // 1. Deterministic frozen-account & active-key check against live overlay (catches same-wave freeze/revocation!)
            if let Some(frozen) =
                self.db
                    .get_frozen_principal(storage, Some(overlay), principal_id)
            {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!(
                        "Account '{principal_id}' is frozen by emergency governance: {}",
                        frozen.reason
                    ),
                });
            }
            let (pubkey, role) = self
                .lookup_active_pubkey(storage, Some(overlay), catalog, principal_id, key_id)
                .map_err(|msg| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: msg,
                })?;

            // 2. Skip Ed25519 math if already verified once on ingress (Node 1) or remote vertex receipt (Peers 2–5)
            if !sig_already_verified {
                let digest = canonical_request_digest_with_pfs(
                    pfs_session_id,
                    endpoint_id,
                    principal_id,
                    key_id,
                    nonce,
                    timestamp_ms,
                    req_bytes,
                );
                verify_ed25519_digest(&pubkey, &digest, client_sig).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: e.to_string(),
                    }
                })?;
            }
            role
        };

        let raw_json: serde_json::Value = serde_json::from_slice(req_bytes).map_err(|e| {
            CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Invalid signed JSON payload: {e}"),
            }
        })?;

        if endpoint_id == BUILTIN_E2EE_GRANTS_ID {
            let grants = parse_scope_grants_map(&raw_json).map_err(|message| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message,
            })?;
            let count = grants.len() as u64;
            for (scope_id, (key_epoch, wrapped_scope_key)) in grants {
                self.db
                    .put_principal_scope_grant_in_overlay(
                        overlay,
                        &PrincipalScopeGrantRecord {
                            principal_id: principal_id.to_string(),
                            scope_id,
                            key_epoch,
                            wrapped_scope_key,
                            updated_at_lsn: lsn,
                        },
                    )
                    .map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
            }
            return Ok((
                CmdOutcome::SqlOk {
                    lsn,
                    rows_affected: count,
                    returning: None,
                },
                Vec::new(),
                Vec::new(),
            ));
        }

        // 3. Handle built-in multi-device key management endpoints
        if endpoint_id == BUILTIN_KEYS_ADD_ID {
            let principal_tbl = self
                .compiled
                .primary_principal
                .as_ref()
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "No principal table in .hws schema".into(),
                })?;
            let kt = principal_tbl.keys_sql_table_name();
            let new_key_id = raw_json
                .get("new_key_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing new_key_id".into(),
                })?;
            let new_pubkey = raw_json
                .get("new_pubkey")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing new_pubkey".into(),
                })?;
            let new_key_role = raw_json
                .get("key_role")
                .and_then(|v| v.as_str())
                .unwrap_or(KEY_ROLE_DEVICE);
            let new_key_role = validate_key_role(new_key_role).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: e.to_string(),
            })?;
            // Guardrail: a `device` key can NEVER plant a rogue `recovery` key!
            if new_key_role == KEY_ROLE_RECOVERY && caller_role != KEY_ROLE_RECOVERY {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: "Only a recovery key can add a new recovery key".into(),
                });
            }
            let new_pk_bytes = decode_ed25519_pubkey_hex(new_pubkey).map_err(|e| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: e.to_string(),
            })?;
            // Optional proof-of-possession for device keys; mandatory for recovery keys so users
            // can never register a typoed/unowned backup key!
            if let Some(new_sig_hex) = raw_json.get("new_key_sig").and_then(|v| v.as_str()) {
                let new_sig = decode_ed25519_sig_hex(new_sig_hex).map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: e.to_string(),
                })?;
                let pop_digest = canonical_request_digest(
                    BUILTIN_KEYS_ADD_ID,
                    principal_id,
                    new_key_id,
                    nonce,
                    timestamp_ms,
                    new_pubkey.as_bytes(),
                );
                verify_ed25519_digest(&new_pk_bytes, &pop_digest, &new_sig).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("new_key_sig proof-of-possession failed: {e}"),
                    }
                })?;
            } else if new_key_role == KEY_ROLE_RECOVERY {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Adding a recovery key requires new_key_sig proof-of-possession".into(),
                });
            }
            let label = raw_json
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or(new_key_role);
            let wrapped_udk_opt = match raw_json.get("wrapped_udk") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => {
                    validate_wrapped_udk_str("wrapped_udk", s).map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
                    Some(s.as_str())
                }
                Some(_) => {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "wrapped_udk must be a string or null".into(),
                    });
                }
            };
            if self.compiled.has_e2ee_fields && wrapped_udk_opt.is_none() {
                return Err(CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Schema declares @e2ee zero-knowledge columns: /auth/v1/keys/add requires 'wrapped_udk' sealed for the new key".into(),
                });
            }
            let w_val = match wrapped_udk_opt {
                Some(w) => Value::Text(w.to_string()),
                None => Value::Null,
            };
            let digest = blake3::hash(format!("HW_KEY_ROW:{principal_id}:{new_key_id}:{nonce}").as_bytes());
            let id_bytes: [u8; 16] = digest.as_bytes()[0..16].try_into().unwrap();
            let row_id = Uuid::from_bytes(id_bytes);
            let pid_uuid = Uuid::parse_str(principal_id).map_err(|_| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "principal_id must be a valid UUID".into(),
            })?;
            let scoped_key = format!("{principal_id}:{new_key_id}");
            let sql = format!(
                "INSERT INTO {kt} (id, principal_id, key_id, scoped_key, pubkey, key_role, label, wrapped_udk, created_at, revoked_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, :hlc_now, 0)"
            );
            let params = SqlParams::new()
                .push(row_id)
                .push(pid_uuid)
                .push(new_key_id)
                .push(&scoped_key)
                .push(new_pubkey)
                .push(new_key_role)
                .push(label)
                .push(w_val);
            let (rows, deltas, ret) = sql_exec
                .execute_dml_readonly_catalog_with_returning(
                    storage,
                    overlay,
                    catalog,
                    &sql,
                    &params,
                    lsn,
                    hlc_ts,
                    None,
                    event_seq,
                )
                .map_err(|e| map_sql_err_simple(e))?;
            return Ok((
                CmdOutcome::SqlOk {
                    lsn,
                    rows_affected: rows,
                    returning: ret,
                },
                deltas_to_events(lsn, hlc_ts, deltas),
                Vec::new(),
            ));
        }

        if endpoint_id == BUILTIN_KEYS_REVOKE_ID {
            let principal_tbl = self
                .compiled
                .primary_principal
                .as_ref()
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "No principal table in .hws schema".into(),
                })?;
            let kt = principal_tbl.keys_sql_table_name();
            let revoke_key_id = raw_json
                .get("revoke_key_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing revoke_key_id".into(),
                })?;
            let pid_uuid = Uuid::parse_str(principal_id).map_err(|_| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "principal_id must be a valid UUID".into(),
            })?;

            // Guardrails:
            // 1. A `device` key can NEVER revoke a `recovery` key (prevents stolen-phone lockout!).
            // 2. Never allow revoking the last active `recovery` key (add a new recovery key first!).
            // 3. Never allow revoking the principal's last active key overall.
            let active_q = format!(
                "SELECT key_id, key_role FROM {kt} WHERE principal_id = $1 AND revoked_at = 0"
            );
            let active_rs = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    &active_q,
                    &SqlParams::new().push(pid_uuid),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            let target_row = active_rs
                .rows
                .iter()
                .find(|r| format_val_str(&r[0]) == revoke_key_id);
            if let Some(row) = target_row {
                let target_role = format_val_str(&row[1]);
                if target_role == KEY_ROLE_RECOVERY {
                    if caller_role != KEY_ROLE_RECOVERY {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::Unauthorized,
                            message: "A device key cannot revoke a recovery key".into(),
                        });
                    }
                    let active_recovery_count = active_rs
                        .rows
                        .iter()
                        .filter(|r| format_val_str(&r[1]) == KEY_ROLE_RECOVERY)
                        .count();
                    if active_recovery_count <= 1 {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::AssertionFailed,
                            message: "Cannot revoke the last active recovery key; add a new recovery key first".into(),
                        });
                    }
                }
                if active_rs.rows.len() <= 1 {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::AssertionFailed,
                        message: "Cannot revoke the last active key; add a new key first".into(),
                    });
                }
            }

            let scoped_key = format!("{principal_id}:{revoke_key_id}");
            let sql = format!(
                "UPDATE {kt} SET revoked_at = $3 WHERE scoped_key = $1 AND principal_id = $2"
            );
            let params = SqlParams::new()
                .push(&scoped_key)
                .push(pid_uuid)
                .push(hlc_ts as i64);
            let (rows, deltas, ret) = sql_exec
                .execute_dml_readonly_catalog_with_returning(
                    storage,
                    overlay,
                    catalog,
                    &sql,
                    &params,
                    lsn,
                    hlc_ts,
                    None,
                    event_seq,
                )
                .map_err(|e| map_sql_err_simple(e))?;
            return Ok((
                CmdOutcome::SqlOk {
                    lsn,
                    rows_affected: rows,
                    returning: ret,
                },
                deltas_to_events(lsn, hlc_ts, deltas),
                Vec::new(),
            ));
        }

        // 3b. Handle built-in signed monotonic SSE ACK receipt (`POST /realtime/v1/{stream}/ack`)
        if let Some(stream_name) = endpoint_id
            .strip_prefix(STREAM_ACK_PREFIX)
            .and_then(|s| s.strip_suffix(STREAM_ACK_SUFFIX))
        {
            let acked_lsn = raw_json
                .get("acked_lsn")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing acked_lsn".into(),
                })?;
            let acked_seq = raw_json
                .get("acked_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let event_hash = raw_json
                .get("event_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pid_uuid = Uuid::parse_str(principal_id).map_err(|_| CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: "principal_id must be a valid UUID".into(),
            })?;
            let ack_key = format!("{principal_id}:{key_id}:{stream_name}");

            // Monotonic high-water mark: ignore regressive/duplicate ACKs!
            let existing = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    "SELECT acked_lsn, acked_seq FROM _stream_acks WHERE ack_key = $1",
                    &SqlParams::new().push(&ack_key),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            if let Some(row) = existing.rows.first() {
                let prev_lsn = row[0].as_i128().unwrap_or(0) as u64;
                let prev_seq = row[1].as_i128().unwrap_or(0) as u64;
                if (acked_lsn, acked_seq) <= (prev_lsn, prev_seq) {
                    return Ok((
                        CmdOutcome::SqlOk {
                            lsn,
                            rows_affected: 0,
                            returning: None,
                        },
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                let (rows, deltas, ret) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        "UPDATE _stream_acks SET acked_lsn = $2, acked_seq = $3, event_hash = $4, acked_at = $5 \
                         WHERE ack_key = $1",
                        &SqlParams::new()
                            .push(&ack_key)
                            .push(acked_lsn as i64)
                            .push(acked_seq as i64)
                            .push(event_hash)
                            .push(hlc_ts as i64),
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                return Ok((
                    CmdOutcome::SqlOk {
                        lsn,
                        rows_affected: rows,
                        returning: ret,
                    },
                    deltas_to_events(lsn, hlc_ts, deltas),
                    Vec::new(),
                ));
            } else {
                let (rows, deltas, ret) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        "INSERT INTO _stream_acks (ack_key, principal_id, key_id, stream_name, acked_lsn, acked_seq, event_hash, acked_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &SqlParams::new()
                            .push(&ack_key)
                            .push(pid_uuid)
                            .push(key_id)
                            .push(stream_name)
                            .push(acked_lsn as i64)
                            .push(acked_seq as i64)
                            .push(event_hash)
                            .push(hlc_ts as i64),
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                return Ok((
                    CmdOutcome::SqlOk {
                        lsn,
                        rows_affected: rows,
                        returning: ret,
                    },
                    deltas_to_events(lsn, hlc_ts, deltas),
                    Vec::new(),
                ));
            }
        }

        // 3c. Handle built-in signed monotonic Service Principal changefeed ACK (`POST /service/v1/changes/ack`)
        if is_service_stream_ack {
            let target = raw_json
                .get("target")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing target".into(),
                })?;
            let consumer_group = raw_json
                .get("consumer_group")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(key_id);
            let acked_lsn = raw_json
                .get("acked_lsn")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: "Missing acked_lsn".into(),
                })?;
            let acked_seq = raw_json
                .get("acked_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let event_hash = raw_json
                .get("event_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let svc = self
                .db
                .resolve_service_account_on(storage, Some(overlay), principal_id)
                .ok_or_else(|| CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: format!("Unknown service principal '{principal_id}'"),
                })?;
            let s_roles = HeartwoodDatabase::read_all_service_roles_on(storage, Some(overlay));
            authorize_service_changes_scope(&svc, &s_roles, target).map_err(|(_, msg)| {
                CmdOutcome::Rejected {
                    code: RejectCode::Unauthorized,
                    message: msg,
                }
            })?;

            let pid_uuid = service_stream_ack_uuid(&svc.service_id);
            let ack_key = service_stream_ack_key(&svc.service_id, consumer_group, target);
            let existing = sql_exec
                .execute_query_readonly(
                    storage,
                    Some(overlay),
                    catalog,
                    "SELECT acked_lsn, acked_seq FROM _stream_acks WHERE ack_key = $1",
                    &SqlParams::new().push(&ack_key),
                    hlc_ts,
                )
                .map_err(map_sql_err_simple)?;
            if let Some(row) = existing.rows.first() {
                let prev_lsn = row[0].as_i128().unwrap_or(0) as u64;
                let prev_seq = row[1].as_i128().unwrap_or(0) as u64;
                if (acked_lsn, acked_seq) <= (prev_lsn, prev_seq) {
                    return Ok((
                        CmdOutcome::SqlOk {
                            lsn,
                            rows_affected: 0,
                            returning: None,
                        },
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                let (rows, deltas, ret) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        "UPDATE _stream_acks SET acked_lsn = $2, acked_seq = $3, event_hash = $4, acked_at = $5 \
                         WHERE ack_key = $1",
                        &SqlParams::new()
                            .push(&ack_key)
                            .push(acked_lsn as i64)
                            .push(acked_seq as i64)
                            .push(event_hash)
                            .push(hlc_ts as i64),
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                return Ok((
                    CmdOutcome::SqlOk {
                        lsn,
                        rows_affected: rows,
                        returning: ret,
                    },
                    deltas_to_events(lsn, hlc_ts, deltas),
                    Vec::new(),
                ));
            } else {
                let (rows, deltas, ret) = sql_exec
                    .execute_dml_readonly_catalog_with_returning(
                        storage,
                        overlay,
                        catalog,
                        "INSERT INTO _stream_acks (ack_key, principal_id, key_id, stream_name, acked_lsn, acked_seq, event_hash, acked_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &SqlParams::new()
                            .push(&ack_key)
                            .push(pid_uuid)
                            .push(consumer_group)
                            .push(target)
                            .push(acked_lsn as i64)
                            .push(acked_seq as i64)
                            .push(event_hash)
                            .push(hlc_ts as i64),
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_simple)?;
                return Ok((
                    CmdOutcome::SqlOk {
                        lsn,
                        rows_affected: rows,
                        returning: ret,
                    },
                    deltas_to_events(lsn, hlc_ts, deltas),
                    Vec::new(),
                ));
            }
        }

        // 4. Execute compiled `.hws` atomic endpoint strictly from canonical `req_bytes`!
        let ep = self
            .compiled
            .endpoint_by_id
            .get(endpoint_id)
            .ok_or_else(|| CmdOutcome::Rejected {
                code: RejectCode::NotFound,
                message: format!("Unknown .hws endpoint '{endpoint_id}'"),
            })?;
        let validated = validate_request_json(&ep.request_fields, &raw_json, hlc_ts).map_err(|e| {
            CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: e.to_string(),
            }
        })?;
        let HwsEndpointBody::Atomic { ref statements } = ep.body else {
            return Err(CmdOutcome::Rejected {
                code: RejectCode::SchemaOrParseError,
                message: format!("Endpoint '{endpoint_id}' is not an atomic mutation"),
            });
        };

        let table_map = self.compiled.entity_sql_name_map();
        let mut total_rows = 0u64;
        let mut all_events = Vec::new();
        let mut all_pins = Vec::new();
        let mut last_returning = None;

        for stmt in statements {
            match stmt {
                HwsAtomicStmt::Assert {
                    sql_condition,
                    status_code,
                    message,
                } => {
                    let check_sql = sql_condition.trim();
                    let (bound_sql, params) = bind_hws_sql_template(
                        check_sql,
                        &table_map,
                        &ep.request_fields,
                        &validated,
                        Some(principal_id),
                        Some(key_id),
                    )
                    .map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
                    let ok = if let Some(inner) = bound_sql
                        .strip_prefix("exists(")
                        .or_else(|| bound_sql.strip_prefix("EXISTS("))
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        let rs = sql_exec
                            .execute_query_readonly(
                                storage,
                                Some(overlay),
                                catalog,
                                inner,
                                &params,
                                hlc_ts,
                            )
                            .map_err(map_sql_err_simple)?;
                        !rs.rows.is_empty()
                    } else {
                        let rs = sql_exec
                            .execute_query_readonly(
                                storage,
                                Some(overlay),
                                catalog,
                                &bound_sql,
                                &params,
                                hlc_ts,
                            )
                            .map_err(map_sql_err_simple)?;
                        rs.rows
                            .first()
                            .and_then(|r| r.first())
                            .is_some_and(|v| matches!(v, Value::Bool(true)))
                    };
                    if !ok {
                        return Err(CmdOutcome::Rejected {
                            code: if *status_code == 403 {
                                RejectCode::Unauthorized
                            } else {
                                RejectCode::AssertionFailed
                            },
                            message: message.clone(),
                        });
                    }
                }
                HwsAtomicStmt::Sql { sql_template } => {
                    let (bound_sql, params) = bind_hws_sql_template(
                        sql_template,
                        &table_map,
                        &ep.request_fields,
                        &validated,
                        Some(principal_id),
                        Some(key_id),
                    )
                    .map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
                    let (rows, deltas, ret) = sql_exec
                        .execute_dml_readonly_catalog_with_returning(
                            storage,
                            overlay,
                            catalog,
                            &bound_sql,
                            &params,
                            lsn,
                            hlc_ts,
                            None,
                            event_seq,
                        )
                        .map_err(map_sql_err_simple)?;
                    total_rows += rows;
                    for d in &deltas {
                        for b in &d.referenced_blobs {
                            all_pins.push((b.clone(), 0));
                        }
                    }
                    all_events.extend(deltas_to_events(lsn, hlc_ts, deltas));
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
            }
        }

        Ok((
            CmdOutcome::SqlOk {
                lsn,
                rows_affected: total_rows,
                returning: last_returning,
            },
            all_events,
            all_pins,
        ))
    }
}

struct RegisterPayload {
    principal_id: String,
    device_key_id: String,
    device_pubkey: String,
    device_label: String,
    device_sig: String,
    device_wrapped_udk: Option<String>,
    recovery_key_id: String,
    recovery_pubkey: String,
    recovery_label: String,
    recovery_sig: String,
    recovery_wrapped_udk: Option<String>,
    scope_grants: BTreeMap<String, (u64, String)>,
    nonce: String,
    timestamp_ms: u64,
}

fn parse_scope_grants_map(v: &serde_json::Value) -> Result<BTreeMap<String, (u64, String)>, String> {
    let mut out = BTreeMap::new();
    let Some(grants_val) = v.get("scope_grants") else {
        return Ok(out);
    };
    if grants_val.is_null() {
        return Ok(out);
    }
    let Some(obj) = grants_val.as_object() else {
        return Err("Field 'scope_grants' must be a JSON object".into());
    };
    for (scope, entry) in obj {
        let scope_low = scope.trim().to_ascii_lowercase();
        if scope_low.is_empty() {
            return Err("Empty scope key in 'scope_grants'".into());
        }
        let (epoch, wrapped) = if let Some(s) = entry.as_str() {
            (1u64, s)
        } else if let Some(eobj) = entry.as_object() {
            let ep = eobj
                .get("key_epoch")
                .and_then(|x| x.as_u64())
                .filter(|&e| e >= 1)
                .ok_or_else(|| format!("scope_grants['{scope_low}'] requires key_epoch >= 1"))?;
            let w = eobj
                .get("wrapped_scope_key")
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("scope_grants['{scope_low}'] requires wrapped_scope_key"))?;
            (ep, w)
        } else {
            return Err(format!(
                "scope_grants['{scope_low}'] must be {{ key_epoch, wrapped_scope_key }}"
            ));
        };
        validate_x25519_keybox_str(
            &format!("scope_grants['{scope_low}']"),
            SCOPE_GRANT_X25519_PREFIX,
            wrapped,
        )
        .map_err(|e| e.to_string())?;
        out.insert(scope_low, (epoch, wrapped.to_string()));
    }
    Ok(out)
}

fn parse_register_payload(v: &serde_json::Value) -> Result<RegisterPayload, String> {
    let req_str = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("Missing required field '{k}'"))
    };
    let opt_wrapped = |k: &str| -> Result<Option<String>, String> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => {
                let t = s.trim();
                validate_wrapped_udk_str(k, t).map_err(|e| e.to_string())?;
                Ok(Some(t.to_string()))
            }
            Some(_) => Err(format!("Field '{k}' must be a string or null")),
        }
    };
    let scope_grants = parse_scope_grants_map(v)?;
    let timestamp_ms = v
        .get("timestamp_ms")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| "Missing required field 'timestamp_ms'".to_string())?;
    Ok(RegisterPayload {
        principal_id: req_str("principal_id")?,
        device_key_id: req_str("device_key_id")?,
        device_pubkey: req_str("device_pubkey")?,
        device_label: v
            .get("device_label")
            .and_then(|x| x.as_str())
            .unwrap_or("device")
            .to_string(),
        device_sig: req_str("device_sig")?,
        device_wrapped_udk: opt_wrapped("device_wrapped_udk")?,
        recovery_key_id: req_str("recovery_key_id")?,
        recovery_pubkey: req_str("recovery_pubkey")?,
        recovery_label: v
            .get("recovery_label")
            .and_then(|x| x.as_str())
            .unwrap_or("recovery")
            .to_string(),
        recovery_sig: req_str("recovery_sig")?,
        recovery_wrapped_udk: opt_wrapped("recovery_wrapped_udk")?,
        scope_grants,
        nonce: req_str("nonce")?,
        timestamp_ms,
    })
}

struct SignedHeaders {
    principal_id: String,
    key_id: String,
    nonce: String,
    timestamp_ms: u64,
    sig_bytes: [u8; 64],
}

fn extract_signed_headers(headers: &HeaderMap) -> Result<SignedHeaders, String> {
    let get_h = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("Missing required header '{k}'"))
            .map(str::to_string)
    };
    let principal_id = get_h("x-hw-principal-id")?;
    let key_id = headers
        .get("x-hw-key-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("primary")
        .to_string();
    let nonce = get_h("x-hw-nonce")?;
    let timestamp_ms = get_h("x-hw-timestamp-ms")?
        .parse::<u64>()
        .map_err(|_| "Invalid x-hw-timestamp-ms header".to_string())?;
    let sig_hex = get_h("x-hw-signature")?;
    let sig_bytes = decode_ed25519_sig_hex(&sig_hex).map_err(|e| e.to_string())?;
    Ok(SignedHeaders {
        principal_id,
        key_id,
        nonce,
        timestamp_ms,
        sig_bytes,
    })
}

fn canonical_query_bytes(q: &BTreeMap<String, String>) -> Vec<u8> {
    q.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

fn find_list_projection_name(resp_fields: &[heartwood_schema::HwsParamField]) -> Option<&str> {
    for f in resp_fields {
        if let HwsType::List(inner) = &f.ty {
            if let HwsType::ProjectionRef(name) = inner.as_ref() {
                return Some(name.as_str());
            }
        }
    }
    None
}

fn extract_field_string(doc: Option<&serde_json::Value>, field: &str) -> Option<String> {
    let val = doc?.as_object()?.get(field)?;
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn format_val_str(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Uuid(u) => u.to_string(),
        other => other.to_json().to_string(),
    }
}

fn deltas_to_events(
    lsn: u64,
    hlc_ts: u64,
    deltas: Vec<heartwood_sql::RowDelta>,
) -> Vec<ChangeEvent> {
    deltas
        .into_iter()
        .filter(|d| d.seq > 0)
        .map(|d| ChangeEvent {
            lsn,
            seq: d.seq,
            hlc_ts,
            source_kind: SourceKind::SqlTable,
            target: d.table,
            op: d.op.as_str().to_string(),
            pk: d.pk,
            old_val: d.old_doc,
            new_val: d.new_doc,
            changed_fields: d.changed_fields,
            context: d.context,
            ledger_deltas: d.ledger_deltas,
        })
        .collect()
}

fn map_sql_err_simple(err: SqlError) -> CmdOutcome {
    let code = match err {
        SqlError::UniqueViolation { .. } => RejectCode::UniqueConstraint,
        SqlError::ForeignKeyViolation { .. } => RejectCode::ForeignKeyConstraint,
        SqlError::NotNullViolation { .. } => RejectCode::NotNullConstraint,
        SqlError::AssertionFailed { .. } => RejectCode::AssertionFailed,
        SqlError::IllegalBlindOverwrite { .. } => RejectCode::IllegalBlindOverwrite,
        SqlError::LedgerBoundViolation { .. } => RejectCode::LedgerBoundViolation,
        SqlError::WriteConflict { .. } => RejectCode::WriteConflict,
        SqlError::ImmutableHistoryTable(_) => RejectCode::ImmutableHistoryTable,
        _ => RejectCode::SchemaOrParseError,
    };
    CmdOutcome::Rejected {
        code,
        message: err.to_string(),
    }
}

fn map_reject_status(code: RejectCode) -> StatusCode {
    match code {
        RejectCode::Unauthorized => StatusCode::FORBIDDEN,
        RejectCode::UniqueConstraint | RejectCode::ForeignKeyConstraint | RejectCode::WriteConflict => {
            StatusCode::CONFLICT
        }
        RejectCode::AssertionFailed | RejectCode::LedgerBoundViolation => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        RejectCode::IllegalBlindOverwrite
        | RejectCode::ImmutableHistoryTable
        | RejectCode::WormRetentionLocked => StatusCode::FORBIDDEN,
        RejectCode::NotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
