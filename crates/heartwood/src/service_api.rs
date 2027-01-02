//! `AllOrNothing` Side-App Lockdown & Dedicated `ServicePrincipal` Gateway (`/service/v1/*`).
//!
//! Security Invariants:
//! 1. **Total Lockdown of Legacy Symmetric-`HMAC` `/sideapp/v1` Under `AllOrNothing`:**
//!    Under `SecurityProfile::AllOrNothing` (and on all virtual-hosted apps), symmetric
//!    `HMAC(platform_secret)` bearer tokens and raw-SQL write endpoints (`/sideapp/v1/*`) fail
//!    closed with `403 Forbidden`, preventing a `f = 1` root-compromised validator's extracted
//!    `platform_secret` from ever forging Side-App credentials.
//! 2. **Dedicated Machine `ServicePrincipal` Identity (`SPACE_SERVICE_ACCOUNTS` + `SPACE_SERVICE_ROLES`):**
//!    Side apps authenticate exclusively via `x-hw-service-id` (`Ed25519` + `x-hw-pfs-session`),
//!    strictly separated from end-user `principal`s (`x-hw-principal-id`) and human `AdminAccount`s
//!    (`x-hw-admin-id` / `superadmin`). A `ServicePrincipal` has ZERO access to `/admin/v1/*` or
//!    `/platform/v1/*` governance routes.
//! 3. **Consensus-Enforced `ServiceAccessMode` (`query_only` | `mutate_only` | `query_and_mutate`):**
//!    - `query_only`: Permitted `POST /service/v1/sql/query` (`SELECT` only) and `/service/v1/changes/*`
//!      (plus `_stream_acks` checkpointing); hard-blocked from all `.hws` mutations & `/blobs` uploads.
//!    - `mutate_only`: Permitted ONLY its allowlisted `.hws` `auth: service(...)` mutation endpoints;
//!      hard-blocked (`403`) from all `SELECT` queries, changefeeds, and `@e2ee` decryption grants.
//!    - `query_and_mutate`: Permitted both allowlisted `query_tables`/`stream_tables` and allowlisted
//!      `.hws` `auth: service(...)` mutation permissions.
//! 4. **Recursive `SELECT` AST Firewall, `@redacted` Scrubbing, & Off-by-Default `@e2ee`:**
//!    `POST /service/v1/sql/query` walks `FROM`, `JOIN`s, and every nested `Expr::ScalarSubquery`,
//!    blocks internal `_`-prefixed system tables from `*`, scrubs `@redacted` columns to `"[REDACTED]"`,
//!    and keeps `@e2ee` columns as ciphertext (`POST /service/v1/e2ee/decrypt-grant` is disabled by
//!    default unless `max_decrypt_grants_per_min > 0` and guarded by its own circuit breaker).

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use heartwood_gateway::RowScopeConstraint;
use heartwood_schema::{HDR_PFS_SESSION_BIND, HWS_MAX_TIMESTAMP_SKEW_MS};
use heartwood_sql::ast::{Expr, JoinClause, OrderByExpr, SelectItem, SelectStmt};
use heartwood_sql::{Catalog, SqlParams, Statement, parse_sql};
use heartwood_storage::{
    ChangeEvent, CmdOutcome, CmdPayload, HeartwoodDatabase, RejectCode, ServiceAccountRecord,
    ServiceRoleRecord, StateMachineCmd,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppContext;
use crate::hws_runtime::BUILTIN_SERVICE_STREAM_ACK_ID;
use crate::security::{extract_pfs_session_bind, verify_signed_service_headers};

const DEFAULT_SERVICE_QUERY_MAX_ROWS: usize = 1_000;
const HARD_MAX_SERVICE_QUERY_ROWS: usize = 10_000;
const DEFAULT_SERVICE_POLL_LIMIT: usize = 500;
const HARD_MAX_SERVICE_POLL_LIMIT: usize = 5_000;

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn canonical_query_bytes(q: &BTreeMap<String, String>) -> Vec<u8> {
    q.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

/// Fail-closed router replacing `/sideapp/v1` whenever `SecurityProfile::AllOrNothing` is active.
pub fn all_or_nothing_sideapp_lockdown_router() -> Router {
    let deny = || async {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Legacy symmetric-HMAC /sideapp/v1 raw-SQL gateway is disabled under AllOrNothing security; use Ed25519-signed ServicePrincipal /service/v1/* + compiled .hws auth: service(...) endpoints over PFS"
            })),
        )
    };
    Router::new()
        .route("/", any(deny))
        .route("/{*rest}", any(deny))
}

// =============================================================================
// Recursive Read-Only `SELECT` AST Firewall & `@redacted` Column Scrubber
// =============================================================================

fn collect_expr_tables(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::String(_)
        | Expr::PositionalParam(_)
        | Expr::NamedParam(_)
        | Expr::Column { .. } => {}
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } => {
            collect_expr_tables(expr, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_expr_tables(left, out);
            collect_expr_tables(right, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_expr_tables(expr, out);
            for item in list {
                collect_expr_tables(item, out);
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                collect_expr_tables(a, out);
            }
        }
        Expr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_tables(a, out);
            }
        }
        Expr::ScalarSubquery(sub) => {
            collect_select_tables(sub, out);
        }
    }
}

fn collect_select_tables(sel: &SelectStmt, out: &mut BTreeSet<String>) {
    out.insert(sel.from.name.trim().to_ascii_lowercase());
    for JoinClause { right, on, .. } in &sel.joins {
        out.insert(right.name.trim().to_ascii_lowercase());
        collect_expr_tables(on, out);
    }
    for proj in &sel.projections {
        if let SelectItem::Expr { expr, .. } = proj {
            collect_expr_tables(expr, out);
        }
    }
    if let Some(ref w) = sel.selection {
        collect_expr_tables(w, out);
    }
    for g in &sel.group_by {
        collect_expr_tables(g, out);
    }
    if let Some(ref h) = sel.having {
        collect_expr_tables(h, out);
    }
    for OrderByExpr { expr, .. } in &sel.order_by {
        collect_expr_tables(expr, out);
    }
    if let Some(ref l) = sel.limit {
        collect_expr_tables(l, out);
    }
    if let Some(ref o) = sel.offset {
        collect_expr_tables(o, out);
    }
}

/// Parses `sql`, checks `svc.effective_mode` permits queries (`query_only` or `query_and_mutate`),
/// strictly enforces a single `Statement::Select`, and recursively authorizes every referenced table.
pub fn authorize_service_readonly_select(
    svc: &ServiceAccountRecord,
    roles_map: &BTreeMap<String, ServiceRoleRecord>,
    sql: &str,
) -> Result<BTreeSet<String>, (StatusCode, String)> {
    authorize_and_parse_service_select(svc, roles_map, sql).map(|(tables, _)| tables)
}

pub fn authorize_and_parse_service_select(
    svc: &ServiceAccountRecord,
    roles_map: &BTreeMap<String, ServiceRoleRecord>,
    sql: &str,
) -> Result<(BTreeSet<String>, SelectStmt), (StatusCode, String)> {
    let mode = svc.effective_mode(roles_map);
    if !mode.allows_queries_and_streams() {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Service principal '{}' has mode '{}' and is blocked from executing SELECT queries",
                svc.service_id,
                mode.as_str()
            ),
        ));
    }

    let mut stmts = parse_sql(sql).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid SQL query syntax: {e}"),
        )
    })?;
    if stmts.len() != 1 {
        return Err((
            StatusCode::FORBIDDEN,
            "POST /service/v1/sql/query strictly permits a single read-only SELECT statement (multi-statement batches are forbidden)".into(),
        ));
    }
    let Statement::Select(sel) = stmts.remove(0) else {
        return Err((
            StatusCode::FORBIDDEN,
            "Raw SQL mutations/DDL are forbidden on /service/v1/sql/query; invoke compiled .hws auth: service(...) endpoints for mutations".into(),
        ));
    };

    let mut referenced_tables = BTreeSet::new();
    collect_select_tables(&sel, &mut referenced_tables);
    if referenced_tables.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "SELECT query must reference at least one table".into(),
        ));
    }

    for tbl in &referenced_tables {
        if !svc.can_query_table(roles_map, tbl) {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "Service principal '{}' lacks query_tables capability for table '{tbl}'",
                    svc.service_id
                ),
            ));
        }
    }
    Ok((referenced_tables, sel))
}

fn redacted_columns_for_tables(
    catalog: &Catalog,
    referenced_tables: &BTreeSet<String>,
    svc: &ServiceAccountRecord,
    roles_map: &BTreeMap<String, ServiceRoleRecord>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tbl in referenced_tables {
        let base = tbl.strip_suffix("_history").unwrap_or(tbl.as_str());
        if svc.has_permission(roles_map, &format!("sql:read_redacted:{tbl}"))
            || svc.has_permission(roles_map, &format!("sql:read_redacted:{base}"))
        {
            continue;
        }
        for candidate in [tbl.as_str(), base] {
            if let Some(schema) = catalog.tables.get(candidate) {
                for col in &schema.columns {
                    if col.redacted {
                        out.insert(col.name.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    out
}

/// Authorizes a `/service/v1/changes/*` subscription or ack on `target` against `svc.effective_mode`
/// and `svc.effective_stream_specs` (`"*"`, `"wallet"`, or row-scoped `"wallet:account_id=<uuid>"`).
pub fn authorize_service_changes_scope(
    svc: &ServiceAccountRecord,
    roles_map: &BTreeMap<String, ServiceRoleRecord>,
    target: &str,
) -> Result<Option<RowScopeConstraint>, (StatusCode, String)> {
    let mode = svc.effective_mode(roles_map);
    if !mode.allows_queries_and_streams() {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Service principal '{}' has mode '{}' and is blocked from reading changefeeds",
                svc.service_id,
                mode.as_str()
            ),
        ));
    }
    let target_trim = target.trim();
    if target_trim.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Missing changes target".into()));
    }
    let target_low = target_trim.to_ascii_lowercase();
    let specs = svc.effective_stream_specs(roles_map);

    if specs.iter().any(|s| s.eq_ignore_ascii_case(&target_low)) {
        return Ok(None);
    }
    if !target_low.starts_with('_') && specs.iter().any(|s| s.trim() == "*") {
        return Ok(None);
    }
    if target_low == "*" {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Service principal '{}' lacks wildcard stream_tables '*' capability",
                svc.service_id
            ),
        ));
    }

    let row_prefix = format!("{target_low}:");
    let wildcard_row_prefix = "*:";
    let mut allowed_filters = Vec::new();
    for spec in specs {
        let s_trim = spec.trim();
        let s_low = s_trim.to_ascii_lowercase();
        let tail_opt = if s_low.starts_with(&row_prefix) {
            Some(&s_trim[row_prefix.len()..])
        } else if !target_low.starts_with('_') && s_low.starts_with(wildcard_row_prefix) {
            Some(&s_trim[wildcard_row_prefix.len()..])
        } else {
            None
        };
        if let Some(tail) = tail_opt {
            if let Some((f, v)) = tail.split_once('=') {
                let f = f.trim();
                let v = v.trim();
                if !f.is_empty() && !v.is_empty() {
                    allowed_filters.push((f.to_string(), v.to_string()));
                }
            }
        }
    }
    if allowed_filters.is_empty() {
        Err((
            StatusCode::FORBIDDEN,
            format!(
                "Service principal '{}' lacks stream_tables capability for '{target_low}'",
                svc.service_id
            ),
        ))
    } else {
        Ok(Some(RowScopeConstraint { allowed_filters }))
    }
}

fn scrub_redacted_in_change_event(
    ev: &mut ChangeEvent,
    catalog: &Catalog,
    svc: &ServiceAccountRecord,
    roles_map: &BTreeMap<String, ServiceRoleRecord>,
) {
    let mut tbls = BTreeSet::new();
    tbls.insert(ev.target.to_ascii_lowercase());
    let redacted = redacted_columns_for_tables(catalog, &tbls, svc, roles_map);
    if redacted.is_empty() {
        return;
    }
    let scrub_obj = |val_opt: &mut Option<serde_json::Value>| {
        if let Some(serde_json::Value::Object(map)) = val_opt {
            for (k, v) in map.iter_mut() {
                if redacted.contains(&k.to_ascii_lowercase()) {
                    *v = serde_json::Value::String("[REDACTED]".into());
                }
            }
        }
    };
    scrub_obj(&mut ev.new_val);
    scrub_obj(&mut ev.old_val);
    if let serde_json::Value::Object(ref mut map) = ev.changed_fields {
        for (k, v) in map.iter_mut() {
            if redacted.contains(&k.to_ascii_lowercase()) {
                *v = serde_json::Value::String("[REDACTED]".into());
            }
        }
    }
}

pub fn service_stream_ack_uuid(service_id: &str) -> Uuid {
    let mut h = blake3::Hasher::new();
    h.update(b"HW_SERVICE_STREAM_ACK_UUID_V1\0");
    h.update(service_id.trim().to_ascii_lowercase().as_bytes());
    let dig = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&dig.as_bytes()[0..16]);
    Uuid::from_bytes(b)
}

pub fn service_stream_ack_key(service_id: &str, consumer_group: &str, target: &str) -> String {
    let cg = if consumer_group.trim().is_empty() {
        "default"
    } else {
        consumer_group.trim()
    };
    format!(
        "service:{}:{}:{}",
        service_id.trim().to_ascii_lowercase(),
        cg.to_ascii_lowercase(),
        target.trim().to_ascii_lowercase()
    )
}

async fn load_service_durable_cursor(
    db: &HeartwoodDatabase,
    service_id: &str,
    consumer_group: &str,
    target: &str,
) -> Option<(u64, u64, String)> {
    let ack_key = service_stream_ack_key(service_id, consumer_group, target);
    let (_, rs) = db
        .query_sql_async(
            "SELECT acked_lsn, acked_seq, event_hash FROM _stream_acks WHERE ack_key = $1",
            &SqlParams::new().push(&ack_key),
        )
        .await
        .ok()?;
    let row = rs.to_json_rows().into_iter().next()?;
    let lsn = row.get("acked_lsn").and_then(|v| v.as_u64())?;
    let seq = row.get("acked_seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let hash = row
        .get("event_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Some((lsn, seq, hash))
}

// =============================================================================
// `/service/v1/*` Request & Response DTOs + Axum Router
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSqlQueryReq {
    pub sql: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub min_lsn: u64,
    #[serde(default)]
    pub linearizable: bool,
    #[serde(default)]
    pub max_rows: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSqlQueryResp {
    pub applied_lsn: u64,
    pub served_by_node: u64,
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStreamAckReq {
    pub target: String,
    #[serde(default)]
    pub consumer_group: String,
    pub acked_lsn: u64,
    #[serde(default)]
    pub acked_seq: u64,
    #[serde(default)]
    pub event_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ServiceDecryptGrantReq {
    target_principal_id: String,
    scope: String,
    reason: String,
}

pub fn service_v1_router(
    app_ctx: AppContext,
    db: HeartwoodDatabase,
    required_e2ee_scopes: BTreeMap<String, Vec<String>>,
) -> Router {
    let ctx_query = app_ctx.clone();
    let db_query = db.clone();

    let ctx_poll = app_ctx.clone();
    let db_poll = db.clone();

    let ctx_sse = app_ctx.clone();
    let db_sse = db.clone();

    let db_cur = db.clone();

    let ctx_ack = app_ctx.clone();
    let db_ack = db.clone();

    let ctx_dec = app_ctx;
    let db_dec = db;
    let scopes_arc = Arc::new(required_e2ee_scopes);

    Router::new()
        .route(
            "/service/v1/sql/query",
            post(move |headers: HeaderMap, body: Bytes| {
                let ctx = ctx_query.clone();
                let db = db_query.clone();
                async move {
                    let (svc, nonce, _, _) = match verify_signed_service_headers(
                        &db,
                        "POST /service/v1/sql/query",
                        &headers,
                        &body,
                        Some(false),
                        &[],
                        &[],
                    ) {
                        Ok(v) => v,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    if let Err(e) = db.check_and_record_read_nonce(
                        "service_read",
                        &svc.service_id,
                        "POST /service/v1/sql/query",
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

                    let req: ServiceSqlQueryReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": format!("Invalid JSON body: {e}") })),
                            )
                                .into_response();
                        }
                    };

                    let roles_map = db.cached_service_roles();
                    let (referenced_tables, parsed_sel) =
                        match authorize_and_parse_service_select(&svc, &roles_map, &req.sql) {
                            Ok(t) => t,
                            Err((st, msg)) => {
                                return (st, Json(serde_json::json!({ "error": msg })))
                                    .into_response();
                            }
                        };

                    let hdr_min_lsn = headers
                        .get("x-hw-min-lsn")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    let target_min_lsn = req.min_lsn.max(hdr_min_lsn);
                    if req.linearizable {
                        match ctx.bft.ensure_linearizable_lsn().await {
                            Ok(quorum_head) => {
                                if ctx.bft.is_elastic_replica() && quorum_head > ctx.bft.db().applied_lsn() {
                                    let _ = ctx.bft.sync_replica_to_quorum_head().await;
                                }
                                let _ = ctx
                                    .bft
                                    .db()
                                    .wait_for_lsn(quorum_head, Duration::from_secs(3))
                                    .await;
                            }
                            Err(e) => {
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    Json(serde_json::json!({ "error": e.to_string() })),
                                )
                                    .into_response();
                            }
                        }
                    }
                    if target_min_lsn > 0 {
                        if ctx.bft.is_elastic_replica() && target_min_lsn > db.applied_lsn() {
                            let _ = ctx.bft.sync_replica_to_quorum_head().await;
                        }
                        if let Err(e) = db
                            .wait_for_lsn(target_min_lsn, Duration::from_secs(3))
                            .await
                        {
                            return (
                                StatusCode::GATEWAY_TIMEOUT,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }

                    // Re-verify service principal liveness & permissions AFTER linearizable / causal catch-up
                    // so emergency `SetAccountFreeze` and `RevokeServiceAccount` waves take effect with zero
                    // stale-read window on non-voting Elastic Edge-Replicas!
                    if req.linearizable || target_min_lsn > 0 {
                        let post_snap = db.storage().latest_snapshot();
                        let Some(live_svc) =
                            db.resolve_service_account_on(&*post_snap, None, &svc.service_id)
                        else {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({
                                    "error": format!("Unknown service principal '{}'", svc.service_id)
                                })),
                            )
                                .into_response();
                        };
                        if !live_svc.is_active() {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(serde_json::json!({
                                    "error": format!(
                                        "Service principal '{}' is revoked/frozen: {}",
                                        live_svc.service_id,
                                        live_svc.revoked_reason.as_deref().unwrap_or("revoked")
                                    )
                                })),
                            )
                                .into_response();
                        }
                    }

                    let max_rows = req
                        .max_rows
                        .unwrap_or(DEFAULT_SERVICE_QUERY_MAX_ROWS)
                        .clamp(1, HARD_MAX_SERVICE_QUERY_ROWS);
                    let params = SqlParams::from_json_value(&req.params);
                    let (applied_lsn, columns, mut json_rows, truncated) =
                        if parsed_sel.include_archive {
                            let (lsn, mut rs) = match db.query_sql_async(&req.sql, &params).await {
                                Ok(v) => v,
                                Err(e) => {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        Json(serde_json::json!({ "error": e.to_string() })),
                                    )
                                        .into_response();
                                }
                            };
                            let trunc = rs.rows.len() > max_rows;
                            if trunc {
                                rs.rows.truncate(max_rows);
                            }
                            let jrows = rs.to_json_rows();
                            (lsn, rs.columns, jrows, trunc)
                        } else {
                            match db
                                .query_select_stmt_bounded_blocking(parsed_sel, params, max_rows)
                                .await
                            {
                                Ok(v) => v,
                                Err(e) => {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        Json(serde_json::json!({ "error": e.to_string() })),
                                    )
                                        .into_response();
                                }
                            }
                        };

                    let catalog = db.catalog_snapshot();
                    let redacted_cols =
                        redacted_columns_for_tables(&catalog, &referenced_tables, &svc, &roles_map);
                    if !redacted_cols.is_empty() {
                        for row in &mut json_rows {
                            if let serde_json::Value::Object(map) = row {
                                for (col_k, col_v) in map.iter_mut() {
                                    if redacted_cols.contains(&col_k.to_ascii_lowercase()) {
                                        *col_v = serde_json::Value::String("[REDACTED]".into());
                                    }
                                }
                            }
                        }
                    }

                    (
                        StatusCode::OK,
                        [("x-applied-lsn", applied_lsn.to_string())],
                        Json(ServiceSqlQueryResp {
                            applied_lsn,
                            served_by_node: ctx.bft.node_id(),
                            columns,
                            rows: json_rows,
                            truncated,
                        }),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/service/v1/changes/poll",
            get(move |Query(q): Query<BTreeMap<String, String>>, headers: HeaderMap| {
                let ctx = ctx_poll.clone();
                let db = db_poll.clone();
                async move {
                    let sign_bytes = canonical_query_bytes(&q);
                    let (svc, nonce, _, _) = match verify_signed_service_headers(
                        &db,
                        "GET /service/v1/changes/poll",
                        &headers,
                        &sign_bytes,
                        Some(false),
                        &[],
                        &[],
                    ) {
                        Ok(v) => v,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    if let Err(e) = db.check_and_record_read_nonce(
                        "service_read",
                        &svc.service_id,
                        "GET /service/v1/changes/poll",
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

                    let target = q.get("target").cloned().unwrap_or_default();
                    let consumer_group = q
                        .get("consumer_group")
                        .cloned()
                        .unwrap_or_else(|| "default".into());
                    let roles_map = db.cached_service_roles();
                    let row_scope =
                        match authorize_service_changes_scope(&svc, &roles_map, &target) {
                            Ok(s) => s,
                            Err((st, msg)) => {
                                return (st, Json(serde_json::json!({ "error": msg })))
                                    .into_response();
                            }
                        };

                    let explicit_since = q.get("since_lsn").and_then(|s| s.parse::<u64>().ok());
                    let since_lsn = match explicit_since {
                        Some(v) => v,
                        None => load_service_durable_cursor(
                            &db,
                            &svc.service_id,
                            &consumer_group,
                            &target,
                        )
                        .await
                        .map(|(lsn, _, _)| lsn)
                        .unwrap_or(0),
                    };
                    let filter_opt = q.get("filter").map(String::as_str);
                    let limit = q
                        .get("limit")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(DEFAULT_SERVICE_POLL_LIMIT)
                        .clamp(1, HARD_MAX_SERVICE_POLL_LIMIT);

                    let mut events =
                        match db.read_events_since_filtered(Some(&target), since_lsn, filter_opt) {
                            Ok(evs) => evs,
                            Err(e) => {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(serde_json::json!({ "error": e.to_string() })),
                                )
                                    .into_response();
                            }
                        };
                    if let Some(ref constraint) = row_scope {
                        events.retain(|ev| constraint.allows_event(ev));
                    }
                    if events.len() > limit {
                        events.truncate(limit);
                    }
                    let catalog = db.catalog_snapshot();
                    for ev in &mut events {
                        scrub_redacted_in_change_event(ev, &catalog, &svc, &roles_map);
                    }

                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "applied_lsn": db.applied_lsn(),
                            "served_by_node": ctx.bft.node_id(),
                            "resumed_from_lsn": since_lsn,
                            "events": events,
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/service/v1/changes/sse",
            get(move |Query(q): Query<BTreeMap<String, String>>, headers: HeaderMap| {
                let ctx = ctx_sse.clone();
                let db = db_sse.clone();
                async move {
                    let sign_bytes = canonical_query_bytes(&q);
                    let (svc, nonce, _, _) = match verify_signed_service_headers(
                        &db,
                        "GET /service/v1/changes/sse",
                        &headers,
                        &sign_bytes,
                        Some(false),
                        &[],
                        &[],
                    ) {
                        Ok(v) => v,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    if let Err(e) = db.check_and_record_read_nonce(
                        "service_read",
                        &svc.service_id,
                        "GET /service/v1/changes/sse",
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

                    let target = q.get("target").cloned().unwrap_or_default();
                    let consumer_group = q
                        .get("consumer_group")
                        .cloned()
                        .unwrap_or_else(|| "default".into());
                    let roles_map = db.cached_service_roles();
                    let row_scope =
                        match authorize_service_changes_scope(&svc, &roles_map, &target) {
                            Ok(s) => s,
                            Err((st, msg)) => {
                                return (st, Json(serde_json::json!({ "error": msg })))
                                    .into_response();
                            }
                        };

                    let explicit_since = headers
                        .get("last-event-id")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .or_else(|| q.get("since_lsn").and_then(|s| s.parse::<u64>().ok()));
                    let since_lsn = match explicit_since {
                        Some(v) => v,
                        None => load_service_durable_cursor(
                            &db,
                            &svc.service_id,
                            &consumer_group,
                            &target,
                        )
                        .await
                        .map(|(lsn, _, _)| lsn)
                        .unwrap_or(0),
                    };
                    let filter_opt = q.get("filter").map(String::as_str);

                    let mut stream =
                        match db.watch_changes_filtered(Some(target.clone()), since_lsn, filter_opt)
                        {
                            Ok(s) => s,
                            Err(e) => {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(serde_json::json!({ "error": e.to_string() })),
                                )
                                    .into_response();
                            }
                        };

                    let bft_watch = Arc::clone(&ctx.bft);
                    let db_watch = db.clone();
                    let service_id_watch = svc.service_id.clone();

                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(256);
                    tokio::spawn(async move {
                        let mut health_ticker = tokio::time::interval(Duration::from_millis(100));
                        loop {
                            tokio::select! {
                                maybe_ev = stream.next() => {
                                    let Some(mut ev) = maybe_ev else { break; };
                                    // Live revocation / freeze / mode / permission kill-switch check before emitting!
                                    let snap = db_watch.storage().latest_snapshot();
                                    let Some(live_svc) = db_watch.resolve_service_account_on(&*snap, None, &service_id_watch) else {
                                        break;
                                    };
                                    if !live_svc.is_active() {
                                        break;
                                    }
                                    let live_roles = db_watch.cached_service_roles();
                                    if authorize_service_changes_scope(&live_svc, &live_roles, &target).is_err() {
                                        break;
                                    }
                                    if let Some(ref constraint) = row_scope {
                                        if !constraint.allows_event(&ev) {
                                            continue;
                                        }
                                    }
                                    let catalog = db_watch.catalog_snapshot();
                                    scrub_redacted_in_change_event(&mut ev, &catalog, &live_svc, &live_roles);
                                    let Ok(json_text) = serde_json::to_string(&ev) else { continue; };
                                    let sse_ev = Event::default()
                                        .id(ev.lsn.to_string())
                                        .event("change")
                                        .data(json_text);
                                    if tx.send(Ok(sse_ev)).await.is_err() {
                                        break;
                                    }
                                }
                                _ = health_ticker.tick() => {
                                    if bft_watch.is_draining() {
                                        break;
                                    }
                                    let snap = db_watch.storage().latest_snapshot();
                                    let still_active = db_watch
                                        .resolve_service_account_on(&*snap, None, &service_id_watch)
                                        .is_some_and(|s| s.is_active());
                                    if !still_active {
                                        break;
                                    }
                                }
                                _ = tx.closed() => break,
                            }
                        }
                    });

                    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
                        .keep_alive(
                            KeepAlive::new()
                                .interval(Duration::from_secs(30))
                                .text("keepalive"),
                        )
                        .into_response()
                }
            }),
        )
        .route(
            "/service/v1/changes/cursor",
            get(move |Query(q): Query<BTreeMap<String, String>>, headers: HeaderMap| {
                let db = db_cur.clone();
                async move {
                    let sign_bytes = canonical_query_bytes(&q);
                    let (svc, nonce, _, _) = match verify_signed_service_headers(
                        &db,
                        "GET /service/v1/changes/cursor",
                        &headers,
                        &sign_bytes,
                        Some(false),
                        &[],
                        &[],
                    ) {
                        Ok(v) => v,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    if let Err(e) = db.check_and_record_read_nonce(
                        "service_read",
                        &svc.service_id,
                        "GET /service/v1/changes/cursor",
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
                    let target = q.get("target").cloned().unwrap_or_default();
                    let consumer_group = q
                        .get("consumer_group")
                        .cloned()
                        .unwrap_or_else(|| "default".into());
                    let roles_map = db.cached_service_roles();
                    if let Err((st, msg)) =
                        authorize_service_changes_scope(&svc, &roles_map, &target)
                    {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    let (acked_lsn, acked_seq, event_hash) =
                        load_service_durable_cursor(&db, &svc.service_id, &consumer_group, &target)
                            .await
                            .unwrap_or((0, 0, String::new()));
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "service_id": svc.service_id,
                            "target": target,
                            "consumer_group": consumer_group,
                            "acked_lsn": acked_lsn,
                            "acked_seq": acked_seq,
                            "event_hash": event_hash,
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/service/v1/changes/ack",
            post(move |headers: HeaderMap, body: Bytes| {
                let ctx = ctx_ack.clone();
                let db = db_ack.clone();
                async move {
                    let (svc, nonce, timestamp_ms, sig_bytes) =
                        match verify_signed_service_headers(
                            &db,
                            BUILTIN_SERVICE_STREAM_ACK_ID,
                            &headers,
                            &body,
                            Some(false),
                            &[],
                            &[],
                        ) {
                            Ok(v) => v,
                            Err((st, msg)) => {
                                return (st, Json(serde_json::json!({ "error": msg })))
                                    .into_response();
                            }
                        };
                    let req: ServiceStreamAckReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": format!("Invalid JSON body: {e}") })),
                            )
                                .into_response();
                        }
                    };
                    let roles_map = db.cached_service_roles();
                    if let Err((st, msg)) =
                        authorize_service_changes_scope(&svc, &roles_map, &req.target)
                    {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }

                    let raw_service_id = headers
                        .get("x-hw-service-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .unwrap_or(&svc.service_id)
                        .to_string();
                    let pfs_session_id = headers
                        .get(HDR_PFS_SESSION_BIND)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let cg = if req.consumer_group.trim().is_empty() {
                        "default".to_string()
                    } else {
                        req.consumer_group.trim().to_string()
                    };
                    let cache_key = HeartwoodDatabase::signed_call_cache_key(
                        pfs_session_id.as_deref(),
                        BUILTIN_SERVICE_STREAM_ACK_ID,
                        &raw_service_id,
                        &cg,
                        &nonce,
                        timestamp_ms,
                        &body,
                        &sig_bytes,
                    );
                    db.mark_signed_call_preverified(cache_key);

                    let idemp = format!("svc_ack:{raw_service_id}:{nonce}");
                    match ctx
                        .submit_scoped_cmd(StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::SignedEndpointCall {
                                endpoint_id: BUILTIN_SERVICE_STREAM_ACK_ID.to_string(),
                                principal_id: raw_service_id,
                                key_id: cg.clone(),
                                nonce,
                                timestamp_ms,
                                req_bytes: body.to_vec(),
                                client_sig: sig_bytes.to_vec(),
                                pfs_session_id,
                            },
                        })
                        .await
                    {
                        Ok(CmdOutcome::SqlOk { lsn, .. }) => (
                            StatusCode::OK,
                            [("x-commit-lsn", lsn.to_string())],
                            Json(serde_json::json!({
                                "ok": true,
                                "commit_lsn": lsn,
                                "target": req.target,
                                "consumer_group": cg,
                                "acked_lsn": req.acked_lsn,
                            })),
                        )
                            .into_response(),
                        Ok(CmdOutcome::Rejected { message, .. }) => (
                            StatusCode::FORBIDDEN,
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
                }
            }),
        )
        .route(
            "/service/v1/e2ee/decrypt-grant",
            post(move |headers: HeaderMap, body: Bytes| {
                let ctx = ctx_dec.clone();
                let db = db_dec.clone();
                let scopes = Arc::clone(&scopes_arc);
                async move {
                    let (svc, nonce, timestamp_ms, sig_bytes) =
                        match verify_signed_service_headers(
                            &db,
                            "POST /service/v1/e2ee/decrypt-grant",
                            &headers,
                            &body,
                            Some(false),
                            &[],
                            &[],
                        ) {
                            Ok(v) => v,
                            Err((st, msg)) => {
                                return (st, Json(serde_json::json!({ "error": msg })))
                                    .into_response();
                            }
                        };
                    if svc.max_decrypt_grants_per_min == 0 {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": format!(
                                    "Service principal '{}' has @e2ee decryption disabled (max_decrypt_grants_per_min == 0)",
                                    svc.service_id
                                )
                            })),
                        )
                            .into_response();
                    }
                    let req: ServiceDecryptGrantReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    };
                    let raw_service_id = headers
                        .get("x-hw-service-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .unwrap_or(&svc.service_id)
                        .to_string();
                    let scope_low = req.scope.trim().to_ascii_lowercase();
                    let allowed_roles = scopes.get(&scope_low).cloned().unwrap_or_default();
                    let pfs_session_id = extract_pfs_session_bind(&headers);
                    let idemp = format!("svc:dec:{raw_service_id}:{nonce}");
                    match ctx
                        .submit_scoped_cmd(StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RequestServiceDecryptionGrant {
                                service_id: raw_service_id,
                                target_principal_id: req.target_principal_id,
                                scope_id: scope_low,
                                reason: req.reason,
                                nonce,
                                timestamp_ms,
                                req_bytes: body.to_vec(),
                                service_sig: sig_bytes.to_vec(),
                                allowed_roles,
                                pfs_session_id,
                            },
                        })
                        .await
                    {
                        Ok(CmdOutcome::DecryptionGrantIssued {
                            lsn,
                            scope_id,
                            key_epoch,
                            wrapped_scope_key,
                            role_wrapped_for_admin,
                            ..
                        }) => (
                            StatusCode::OK,
                            [("x-commit-lsn", lsn.to_string())],
                            Json(serde_json::json!({
                                "audit_lsn": lsn,
                                "scope": scope_id,
                                "key_epoch": key_epoch,
                                "wrapped_scope_key": wrapped_scope_key,
                                "role_wrapped_for_service": role_wrapped_for_admin,
                            })),
                        )
                            .into_response(),
                        Ok(CmdOutcome::DecryptionCircuitBreakerTripped {
                            lsn,
                            admin_id,
                            message,
                        }) => (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({
                                "audit_lsn": lsn,
                                "service_id": admin_id,
                                "circuit_breaker_tripped": true,
                                "error": message,
                            })),
                        )
                            .into_response(),
                        Ok(CmdOutcome::Rejected { code, message }) => {
                            let st = match code {
                                RejectCode::NotFound => StatusCode::NOT_FOUND,
                                RejectCode::SchemaOrParseError => StatusCode::BAD_REQUEST,
                                _ => StatusCode::FORBIDDEN,
                            };
                            (st, Json(serde_json::json!({ "error": message }))).into_response()
                        }
                        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                            .into_response(),
                        Err(e) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
}
