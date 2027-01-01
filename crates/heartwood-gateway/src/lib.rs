//! Heartwood Scoped Capability Side-App Gateway (gRPC + HTTP/SSE `.changes()` + Streaming `/blobs`).

pub mod proto {
    tonic::include_proto!("heartwood.sideapp.v3");
}

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use std::convert::Infallible;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use heartwood_bft::MysticetiNode;
use heartwood_blobs::blob_router;
use heartwood_sql::{SqlParams, Statement, parse_sql};
use heartwood_storage::{ChangeEvent, CmdOutcome, CmdPayload, RejectCode, StateMachineCmd};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tonic::{Request, Response as TonicResponse, Status};
use uuid::Uuid;

use crate::proto::side_app_gateway_service_server::{
    SideAppGatewayService, SideAppGatewayServiceServer,
};
use crate::proto::{
    ChangeEventMsg, DocGetRequest, DocGetResponse, DocInsertRequest, DocMutateResponse,
    SqlMutateRequest, SqlMutateResponse, SqlQueryRequest, SqlQueryResponse, WatchChangesRequest,
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum GatewayAuthError {
    #[error("Missing Side-App bearer capability token")]
    MissingToken,
    #[error("Invalid or tampered capability token")]
    InvalidToken,
    #[error("Capability token expired")]
    ExpiredToken,
    #[error("Forbidden: service '{service}' lacks required capability scope '{required}'")]
    InsufficientScope { service: String, required: String },
}

/// Signed capability claim granted to a stateless Side App (e.g. `billing-sync`, `risk-worker`).
///
/// Supported fine-grained scopes:
/// - `*` (full platform access)
/// - `sql:read:<table|*>` (also automatically covers `<table_name>_history` when `<table_name>` is granted!)
/// - `sql:write:<table|*>`
/// - `nosql:read:<collection|*>`
/// - `nosql:write:<collection|*>`
/// - `blobs:read` / `blobs:write`
/// - `changes:<target|*>`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityClaims {
    pub service_name: String,
    pub scopes: Vec<String>,
    pub exp_unix_secs: u64,
}

/// Server-enforced row-level tenant boundary extracted from `changes:<target>:<field>=<value>` capability tokens.
#[derive(Debug, Clone)]
pub struct RowScopeConstraint {
    /// Allowed `(field_name, expected_value)` pairs for the subscribed target (OR-ed if multiple claims exist).
    pub allowed_filters: Vec<(String, String)>,
}

impl RowScopeConstraint {
    pub fn allows_event(&self, ev: &ChangeEvent) -> bool {
        self.allowed_filters.iter().any(|(field, expected)| {
            if field.eq_ignore_ascii_case("pk") || field.eq_ignore_ascii_case("entity_id") {
                return ev.pk == *expected;
            }
            let check_doc = |doc_opt: Option<&serde_json::Value>| -> Option<bool> {
                let obj = doc_opt?.as_object()?;
                let v = obj.get(field).or_else(|| {
                    obj.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(field))
                        .map(|(_, val)| val)
                })?;
                Some(match v {
                    serde_json::Value::String(s) => s == expected,
                    other => other.to_string() == *expected,
                })
            };
            check_doc(ev.new_val.as_ref())
                .or_else(|| check_doc(ev.old_val.as_ref()))
                .or_else(|| check_doc(Some(&ev.changed_fields)))
                .unwrap_or(false)
        })
    }
}

impl CapabilityClaims {
    pub fn allows(&self, action_prefix: &str, resource: &str) -> bool {
        let res_low = resource.to_ascii_lowercase();
        let exact = format!("{action_prefix}:{res_low}");
        let wildcard_res = format!("{action_prefix}:*");
        let base_from_hist = res_low
            .strip_suffix("_history")
            .map(|b| format!("{action_prefix}:{b}"));

        self.scopes.iter().any(|s| {
            let sl = s.to_ascii_lowercase();
            sl == "*"
                || sl == wildcard_res
                || sl == exact
                || (action_prefix == "sql:read"
                    && base_from_hist.as_deref().is_some_and(|bh| sl == bh))
        })
    }

    /// Authorizes a `.changes()` subscription on `target`, returning `Ok(None)` when table-wide
    /// `changes:<target|*>` is granted, or `Ok(Some(RowScopeConstraint))` when restricted by
    /// fine-grained row-scoped tokens like `changes:wallets:user_id=<uuid>`.
    pub fn authorize_changes(
        &self,
        target: &str,
    ) -> Result<Option<RowScopeConstraint>, GatewayAuthError> {
        if self.allows("changes", target) {
            return Ok(None);
        }
        let target_low = target.to_ascii_lowercase();
        let row_prefix = format!("changes:{target_low}:");
        let wildcard_row_prefix = "changes:*:";
        let mut allowed_filters = Vec::new();

        for scope in &self.scopes {
            let s_trim = scope.trim();
            let s_low = s_trim.to_ascii_lowercase();
            let tail_opt = if s_low.starts_with(&row_prefix) {
                Some(&s_trim[row_prefix.len()..])
            } else if s_low.starts_with(wildcard_row_prefix) {
                Some(&s_trim[wildcard_row_prefix.len()..])
            } else {
                None
            };
            if let Some(tail) = tail_opt {
                if let Some((field, val)) = tail.split_once('=') {
                    let f = field.trim();
                    let v = val.trim();
                    if !f.is_empty() && !v.is_empty() {
                        allowed_filters.push((f.to_string(), v.to_string()));
                    }
                }
            }
        }

        if allowed_filters.is_empty() {
            Err(GatewayAuthError::InsufficientScope {
                service: self.service_name.clone(),
                required: format!("changes:{target}"),
            })
        } else {
            Ok(Some(RowScopeConstraint { allowed_filters }))
        }
    }
}

#[derive(Clone)]
pub struct CapabilityTokenAuthority {
    secret: Vec<u8>,
}

impl CapabilityTokenAuthority {
    pub fn new(platform_secret: impl AsRef<[u8]>) -> Self {
        Self {
            secret: platform_secret.as_ref().to_vec(),
        }
    }

    pub fn issue_token(&self, claims: &CapabilityClaims) -> String {
        let payload_json = serde_json::to_vec(claims).expect("serialize claims");
        let payload_hex = hex::encode(&payload_json);
        let sig_hex = self.sign_bytes(&payload_json);
        format!("{payload_hex}.{sig_hex}")
    }

    pub fn verify_token(&self, raw_token: &str) -> Result<CapabilityClaims, GatewayAuthError> {
        let token = raw_token
            .trim()
            .strip_prefix("Bearer ")
            .unwrap_or(raw_token.trim());
        let (payload_hex, sig_hex) = token
            .split_once('.')
            .ok_or(GatewayAuthError::InvalidToken)?;
        let payload_bytes =
            hex::decode(payload_hex).map_err(|_| GatewayAuthError::InvalidToken)?;
        let expected_sig = self.sign_bytes(&payload_bytes);
        if !const_eq(&expected_sig, sig_hex) {
            return Err(GatewayAuthError::InvalidToken);
        }
        let claims: CapabilityClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| GatewayAuthError::InvalidToken)?;

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if claims.exp_unix_secs > 0 && now_secs > claims.exp_unix_secs {
            return Err(GatewayAuthError::ExpiredToken);
        }
        Ok(claims)
    }

    fn sign_bytes(&self, data: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.secret).unwrap();
        mac.update(data);
        hex::encode(mac.finalize().into_bytes())
    }
}

fn const_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        d |= x ^ y;
    }
    d == 0
}

/// Validates SQL AST tables against the Side App's capability scopes before touching the engine!
pub fn authorize_sql_ast(
    claims: &CapabilityClaims,
    sql: &str,
    expect_read_only: bool,
) -> Result<(), GatewayAuthError> {
    let stmts = parse_sql(sql).map_err(|_| GatewayAuthError::InsufficientScope {
        service: claims.service_name.clone(),
        required: "valid_sql".into(),
    })?;

    for st in stmts {
        match st {
            Statement::Select(sel) => {
                if !claims.allows("sql:read", &sel.from.name) {
                    return Err(GatewayAuthError::InsufficientScope {
                        service: claims.service_name.clone(),
                        required: format!("sql:read:{}", sel.from.name),
                    });
                }
                for j in sel.joins {
                    if !claims.allows("sql:read", &j.right.name) {
                        return Err(GatewayAuthError::InsufficientScope {
                            service: claims.service_name.clone(),
                            required: format!("sql:read:{}", j.right.name),
                        });
                    }
                }
            }
            Statement::Insert(ins) if !expect_read_only => {
                if !claims.allows("sql:write", &ins.table) {
                    return Err(GatewayAuthError::InsufficientScope {
                        service: claims.service_name.clone(),
                        required: format!("sql:write:{}", ins.table),
                    });
                }
            }
            Statement::Update(upd) if !expect_read_only => {
                if !claims.allows("sql:write", &upd.table) {
                    return Err(GatewayAuthError::InsufficientScope {
                        service: claims.service_name.clone(),
                        required: format!("sql:write:{}", upd.table),
                    });
                }
            }
            Statement::Delete(del) if !expect_read_only => {
                if !claims.allows("sql:write", &del.table) {
                    return Err(GatewayAuthError::InsufficientScope {
                        service: claims.service_name.clone(),
                        required: format!("sql:write:{}", del.table),
                    });
                }
            }
            Statement::Assert(_) if !expect_read_only => {}
            _ => {
                if expect_read_only || !claims.allows("sql:ddl", "*") {
                    return Err(GatewayAuthError::InsufficientScope {
                        service: claims.service_name.clone(),
                        required: if expect_read_only {
                            "sql:read".into()
                        } else {
                            "sql:ddl:*".into()
                        },
                    });
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct SideAppGateway {
    bft: Arc<MysticetiNode>,
    auth: CapabilityTokenAuthority,
}

impl SideAppGateway {
    pub fn new(bft: Arc<MysticetiNode>, auth: CapabilityTokenAuthority) -> Self {
        Self { bft, auth }
    }

    pub fn auth(&self) -> &CapabilityTokenAuthority {
        &self.auth
    }

    /// Builds the HTTP + SSE Side-App Gateway router (`/sideapp/v1/...`), including `/blobs`!
    pub fn http_router(&self) -> Router {
        let vault_routes = blob_router(self.bft.db().blob_vault().clone());
        Router::new()
            .route("/sql/query", post(http_sql_query))
            .route("/sql/mutate", post(http_sql_mutate))
            .route(
                "/nosql/{collection}/{doc_id}",
                put(http_doc_put).get(http_doc_get),
            )
            .route("/changes/poll", get(http_changes_poll))
            .route("/changes/sse", get(http_changes_sse))
            .with_state(self.clone())
            .merge(vault_routes)
    }

    pub fn grpc_service(&self) -> SideAppGatewayServiceServer<Self> {
        SideAppGatewayServiceServer::new(self.clone())
    }

    fn verify_headers(&self, headers: &HeaderMap) -> Result<CapabilityClaims, GatewayHttpError> {
        let raw = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(GatewayAuthError::MissingToken)?;
        Ok(self.auth.verify_token(raw)?)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HttpSqlQueryReq {
    pub sql: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub min_lsn: u64,
    #[serde(default)]
    pub linearizable: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HttpSqlQueryResp {
    pub applied_lsn: u64,
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    #[serde(default)]
    pub served_by_node: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HttpSqlMutateReq {
    #[serde(default)]
    pub idempotency_key: String,
    pub sql: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub base_read_lsn: Option<u64>,
    #[serde(default)]
    pub guaranteed_inclusion_only: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HttpSqlMutateResp {
    pub commit_lsn: u64,
    pub rows_affected: u64,
    #[serde(default)]
    pub returning_columns: Vec<String>,
    #[serde(default)]
    pub returning_rows: Vec<serde_json::Value>,
}

struct GatewayHttpError(StatusCode, String);

impl From<GatewayAuthError> for GatewayHttpError {
    fn from(e: GatewayAuthError) -> Self {
        let code = match e {
            GatewayAuthError::InsufficientScope { .. } => StatusCode::FORBIDDEN,
            _ => StatusCode::UNAUTHORIZED,
        };
        Self(code, e.to_string())
    }
}

impl IntoResponse for GatewayHttpError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

async fn http_sql_query(
    State(gw): State<SideAppGateway>,
    headers: HeaderMap,
    Json(req): Json<HttpSqlQueryReq>,
) -> Result<Json<HttpSqlQueryResp>, GatewayHttpError> {
    let claims = gw.verify_headers(&headers)?;
    authorize_sql_ast(&claims, &req.sql, true)?;

    if req.linearizable {
        gw.bft
            .ensure_linearizable_lsn()
            .await
            .map_err(|e| GatewayHttpError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    } else if req.min_lsn > 0 {
        gw.bft
            .db()
            .wait_for_lsn(req.min_lsn, Duration::from_secs(3))
            .await
            .map_err(|e| GatewayHttpError(StatusCode::GATEWAY_TIMEOUT, e.to_string()))?;
    }

    let params = SqlParams::from_json_value(&req.params);
    let (lsn, rs) = gw
        .bft
        .db()
        .query_sql_async(&req.sql, &params)
        .await
        .map_err(|e| GatewayHttpError(StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(HttpSqlQueryResp {
        applied_lsn: lsn,
        columns: rs.columns.clone(),
        rows: rs.to_json_rows(),
        served_by_node: gw.bft.node_id(),
    }))
}

async fn http_sql_mutate(
    State(gw): State<SideAppGateway>,
    headers: HeaderMap,
    Json(req): Json<HttpSqlMutateReq>,
) -> Result<Json<HttpSqlMutateResp>, GatewayHttpError> {
    let claims = gw.verify_headers(&headers)?;
    authorize_sql_ast(&claims, &req.sql, false)?;

    let params = SqlParams::from_json_value(&req.params);
    let idemp = if req.idempotency_key.is_empty() {
        Uuid::now_v7().to_string()
    } else {
        req.idempotency_key
    };

    let cmd = StateMachineCmd {
        idempotency_key: idemp,
        payload: CmdPayload::SqlMutation {
            sql: req.sql,
            params,
            base_read_lsn: req.base_read_lsn,
        },
    };

    if req.guaranteed_inclusion_only {
        let inc = gw
            .bft
            .submit_write_guaranteed_inclusion(cmd)
            .await
            .map_err(|e| GatewayHttpError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
        return Ok(Json(HttpSqlMutateResp {
            commit_lsn: inc.vertex_id.round,
            rows_affected: 0,
            returning_columns: Vec::new(),
            returning_rows: Vec::new(),
        }));
    }

    let outcome = gw
        .bft
        .submit_write(cmd)
        .await
        .map_err(|e| GatewayHttpError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;

    match outcome {
        CmdOutcome::SqlOk {
            lsn,
            rows_affected,
            returning,
        } => {
            let (returning_columns, returning_rows) = match returning {
                Some(rs) => (rs.columns.clone(), rs.to_json_rows()),
                None => (Vec::new(), Vec::new()),
            };
            Ok(Json(HttpSqlMutateResp {
                commit_lsn: lsn,
                rows_affected,
                returning_columns,
                returning_rows,
            }))
        }
        CmdOutcome::Rejected { code, message } => {
            let status = match code {
                RejectCode::UniqueConstraint
                | RejectCode::ForeignKeyConstraint
                | RejectCode::WriteConflict => StatusCode::CONFLICT,
                RejectCode::AssertionFailed | RejectCode::LedgerBoundViolation => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                RejectCode::IllegalBlindOverwrite
                | RejectCode::ImmutableHistoryTable
                | RejectCode::WormRetentionLocked => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            Err(GatewayHttpError(status, message))
        }
        _ => Err(GatewayHttpError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unexpected outcome".into(),
        )),
    }
}

async fn http_doc_put(
    State(gw): State<SideAppGateway>,
    AxumPath((collection, doc_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(doc): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, GatewayHttpError> {
    let claims = gw.verify_headers(&headers)?;
    if !claims.allows("nosql:write", &collection) {
        return Err(GatewayAuthError::InsufficientScope {
            service: claims.service_name,
            required: format!("nosql:write:{collection}"),
        }
        .into());
    }

    let idemp = headers
        .get("x-idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::now_v7().to_string());

    let out = gw
        .bft
        .submit_write(StateMachineCmd {
            idempotency_key: idemp,
            payload: CmdPayload::NoSqlPut {
                collection,
                doc_id: doc_id.clone(),
                document: doc,
                overwrite: true,
            },
        })
        .await
        .map_err(|e| GatewayHttpError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;

    match out {
        CmdOutcome::DocOk { lsn, doc_id } => {
            Ok(Json(serde_json::json!({ "commit_lsn": lsn, "doc_id": doc_id })))
        }
        CmdOutcome::Rejected { message, .. } => {
            Err(GatewayHttpError(StatusCode::CONFLICT, message))
        }
        _ => Err(GatewayHttpError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unexpected outcome".into(),
        )),
    }
}

async fn http_doc_get(
    State(gw): State<SideAppGateway>,
    AxumPath((collection, doc_id)): AxumPath<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, GatewayHttpError> {
    let claims = gw.verify_headers(&headers)?;
    if !claims.allows("nosql:read", &collection) {
        return Err(GatewayAuthError::InsufficientScope {
            service: claims.service_name,
            required: format!("nosql:read:{collection}"),
        }
        .into());
    }

    if let Some(min_lsn) = q.get("min_lsn").and_then(|s| s.parse::<u64>().ok()) {
        if min_lsn > 0 {
            let _ = gw
                .bft
                .db()
                .wait_for_lsn(min_lsn, Duration::from_secs(2))
                .await;
        }
    }

    let (lsn, doc_opt) = gw
        .bft
        .db()
        .get_nosql_doc(&collection, &doc_id)
        .map_err(|e| GatewayHttpError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    match doc_opt {
        Some(doc) => Ok(Json(serde_json::json!({
            "applied_lsn": lsn,
            "found": true,
            "document": doc
        }))),
        None => Err(GatewayHttpError(StatusCode::NOT_FOUND, "Not found".into())),
    }
}

async fn http_changes_poll(
    State(gw): State<SideAppGateway>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ChangeEvent>>, GatewayHttpError> {
    let claims = gw.verify_headers(&headers)?;
    let target = q.get("target").cloned().unwrap_or_else(|| "*".into());
    let since_lsn: u64 = q
        .get("since_lsn")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let filter_opt = q.get("filter").map(String::as_str);

    let row_scope = claims.authorize_changes(&target)?;

    let mut events = gw
        .bft
        .db()
        .read_events_since_filtered(Some(&target), since_lsn, filter_opt)
        .map_err(|e| GatewayHttpError(StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some(ref constraint) = row_scope {
        events.retain(|ev| constraint.allows_event(ev));
    }
    Ok(Json(events))
}

async fn http_changes_sse(
    State(gw): State<SideAppGateway>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, GatewayHttpError> {
    let claims = if let Some(tok) = q.get("token") {
        gw.auth.verify_token(tok)?
    } else {
        gw.verify_headers(&headers)?
    };

    let target = q.get("target").cloned().unwrap_or_else(|| "*".into());
    let since_lsn: u64 = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse().ok())
        .or_else(|| q.get("since_lsn").and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    let filter_opt = q.get("filter").map(String::as_str);

    let row_scope = claims.authorize_changes(&target)?;

    let mut stream = gw
        .bft
        .db()
        .watch_changes_filtered(Some(target), since_lsn, filter_opt)
        .map_err(|e| GatewayHttpError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let bft_clone = Arc::clone(&gw.bft);

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(256);
    tokio::spawn(async move {
        let mut drain_ticker = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                maybe_ev = stream.next() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    if let Some(ref constraint) = row_scope {
                        if !constraint.allows_event(&ev) {
                            continue;
                        }
                    }
                    let Ok(json_text) = serde_json::to_string(&ev) else { continue; };
                    let sse_ev = Event::default()
                        .id(ev.lsn.to_string())
                        .event("change")
                        .data(json_text);
                    if tx.send(Ok(sse_ev)).await.is_err() {
                        break;
                    }
                }
                _ = drain_ticker.tick() => {
                    if bft_clone.is_draining() {
                        break;
                    }
                }
                _ = tx.closed() => break,
            }
        }
    });

    Ok(Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(30))
                .text("keepalive"),
        )
        .into_response())
}

#[tonic::async_trait]
impl SideAppGatewayService for SideAppGateway {
    type WatchChangesStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<ChangeEventMsg, Status>> + Send>>;

    async fn sql_query(
        &self,
        request: Request<SqlQueryRequest>,
    ) -> Result<TonicResponse<SqlQueryResponse>, Status> {
        let claims = self.verify_grpc_meta(&request)?;
        let r = request.into_inner();
        authorize_sql_ast(&claims, &r.sql, true)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        if r.linearizable {
            self.bft
                .ensure_linearizable_lsn()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
        } else if r.min_lsn > 0 {
            self.bft
                .db()
                .wait_for_lsn(r.min_lsn, Duration::from_secs(3))
                .await
                .map_err(|e| Status::deadline_exceeded(e.to_string()))?;
        }

        let params_val: serde_json::Value =
            serde_json::from_str(&r.params_json).unwrap_or(serde_json::Value::Null);
        let params = SqlParams::from_json_value(&params_val);
        let (lsn, rs) = self
            .bft
            .db()
            .query_sql_async(&r.sql, &params)
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        Ok(TonicResponse::new(SqlQueryResponse {
            applied_lsn: lsn,
            columns: rs.columns.clone(),
            rows_json: serde_json::to_string(&rs.to_json_rows()).unwrap_or_default(),
        }))
    }

    async fn sql_mutate(
        &self,
        request: Request<SqlMutateRequest>,
    ) -> Result<TonicResponse<SqlMutateResponse>, Status> {
        let claims = self.verify_grpc_meta(&request)?;
        let r = request.into_inner();
        authorize_sql_ast(&claims, &r.sql, false)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let params_val: serde_json::Value =
            serde_json::from_str(&r.params_json).unwrap_or(serde_json::Value::Null);
        let params = SqlParams::from_json_value(&params_val);
        let base_read_lsn = (r.base_read_lsn > 0).then_some(r.base_read_lsn);
        let cmd = StateMachineCmd {
            idempotency_key: r.idempotency_key,
            payload: CmdPayload::SqlMutation {
                sql: r.sql,
                params,
                base_read_lsn,
            },
        };

        if r.guaranteed_inclusion_only {
            let inc = self
                .bft
                .submit_write_guaranteed_inclusion(cmd)
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            return Ok(TonicResponse::new(SqlMutateResponse {
                commit_lsn: inc.vertex_id.round,
                rows_affected: 0,
                returning_columns: Vec::new(),
                returning_rows_json: String::new(),
            }));
        }

        let outcome = self
            .bft
            .submit_write(cmd)
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;

        match outcome {
            CmdOutcome::SqlOk {
                lsn,
                rows_affected,
                returning,
            } => {
                let (returning_columns, returning_rows_json) = match returning {
                    Some(rs) => (
                        rs.columns.clone(),
                        serde_json::to_string(&rs.to_json_rows()).unwrap_or_default(),
                    ),
                    None => (Vec::new(), String::new()),
                };
                Ok(TonicResponse::new(SqlMutateResponse {
                    commit_lsn: lsn,
                    rows_affected,
                    returning_columns,
                    returning_rows_json,
                }))
            }
            CmdOutcome::Rejected { message, .. } => Err(Status::failed_precondition(message)),
            _ => Err(Status::internal("Unexpected mutation outcome")),
        }
    }

    async fn doc_insert(
        &self,
        request: Request<DocInsertRequest>,
    ) -> Result<TonicResponse<DocMutateResponse>, Status> {
        let claims = self.verify_grpc_meta(&request)?;
        let r = request.into_inner();
        if !claims.allows("nosql:write", &r.collection) {
            return Err(Status::permission_denied("Missing nosql:write capability"));
        }
        let doc: serde_json::Value = serde_json::from_str(&r.document_json)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let doc_id = if r.doc_id.is_empty() {
            Uuid::now_v7().to_string()
        } else {
            r.doc_id
        };
        let out = self
            .bft
            .submit_write(StateMachineCmd {
                idempotency_key: r.idempotency_key,
                payload: CmdPayload::NoSqlPut {
                    collection: r.collection,
                    doc_id,
                    document: doc,
                    overwrite: true,
                },
            })
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;

        match out {
            CmdOutcome::DocOk { lsn, doc_id } => Ok(TonicResponse::new(DocMutateResponse {
                commit_lsn: lsn,
                doc_id,
            })),
            CmdOutcome::Rejected { message, .. } => Err(Status::already_exists(message)),
            _ => Err(Status::internal("Unexpected outcome")),
        }
    }

    async fn doc_get(
        &self,
        request: Request<DocGetRequest>,
    ) -> Result<TonicResponse<DocGetResponse>, Status> {
        let claims = self.verify_grpc_meta(&request)?;
        let r = request.into_inner();
        if !claims.allows("nosql:read", &r.collection) {
            return Err(Status::permission_denied("Missing nosql:read capability"));
        }
        if r.min_lsn > 0 {
            let _ = self
                .bft
                .db()
                .wait_for_lsn(r.min_lsn, Duration::from_secs(2))
                .await;
        }
        let (lsn, doc_opt) = self
            .bft
            .db()
            .get_nosql_doc(&r.collection, &r.doc_id)
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(TonicResponse::new(DocGetResponse {
            found: doc_opt.is_some(),
            document_json: doc_opt
                .map(|d| serde_json::to_string(&d).unwrap_or_default())
                .unwrap_or_default(),
            applied_lsn: lsn,
        }))
    }

    async fn watch_changes(
        &self,
        request: Request<WatchChangesRequest>,
    ) -> Result<TonicResponse<Self::WatchChangesStream>, Status> {
        let claims = self.verify_grpc_meta(&request)?;
        let r = request.into_inner();
        let row_scope = claims
            .authorize_changes(&r.target)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let filter_opt = (!r.filter_sql.trim().is_empty()).then_some(r.filter_sql.as_str());
        let inner_stream = self
            .bft
            .db()
            .watch_changes_filtered(Some(r.target), r.since_lsn, filter_opt)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let mapped = futures_util::StreamExt::filter_map(inner_stream, move |ev| {
            let allowed = row_scope
                .as_ref()
                .is_none_or(|constraint| constraint.allows_event(&ev));
            async move {
                if !allowed {
                    return None;
                }
                Some(Ok(ChangeEventMsg {
                    lsn: ev.lsn,
                    seq: ev.seq,
                    hlc_ts: ev.hlc_ts,
                    source_kind: ev.source_kind.as_str().to_string(),
                    target_name: ev.target,
                    op: ev.op,
                    pk: ev.pk,
                    old_val_json: ev
                        .old_val
                        .map(|v| serde_json::to_string(&v).unwrap_or_default())
                        .unwrap_or_default(),
                    new_val_json: ev
                        .new_val
                        .map(|v| serde_json::to_string(&v).unwrap_or_default())
                        .unwrap_or_default(),
                    changed_fields_json: serde_json::to_string(&ev.changed_fields)
                        .unwrap_or_default(),
                    context_json: ev
                        .context
                        .map(|v| serde_json::to_string(&v).unwrap_or_default())
                        .unwrap_or_default(),
                }))
            }
        });
        Ok(TonicResponse::new(Box::pin(mapped)))
    }
}

impl SideAppGateway {
    fn verify_grpc_meta<T>(&self, req: &Request<T>) -> Result<CapabilityClaims, Status> {
        let raw = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("Missing authorization metadata"))?;
        self.auth
            .verify_token(raw)
            .map_err(|e| Status::permission_denied(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use heartwood_storage::SourceKind;

    use super::*;

    #[test]
    fn row_scoped_capability_claims_enforce_strict_tenant_isolation_on_changefeeds() {
        let tenant_a = "0195a1b2-0000-7000-8000-000000000001";
        let tenant_b = "0195a1b2-0000-7000-8000-000000000002";

        let claims = CapabilityClaims {
            service_name: "tenant-a-bff".into(),
            scopes: vec![format!("changes:wallets:user_id={tenant_a}")],
            exp_unix_secs: u64::MAX / 2,
        };

        // Unrelated table is strictly forbidden
        assert!(claims.authorize_changes("users").is_err());

        // `wallets` returns a mandatory server-side RowScopeConstraint for `user_id == tenant_a`
        let constraint = claims
            .authorize_changes("wallets")
            .unwrap()
            .expect("Expected row-scoped constraint");

        let ev_tenant_a = ChangeEvent {
            lsn: 10,
            seq: 1,
            hlc_ts: 1000,
            source_kind: SourceKind::SqlTable,
            target: "wallets".into(),
            op: "CREDIT".into(),
            pk: "w-1".into(),
            old_val: None,
            new_val: Some(serde_json::json!({"id": "w-1", "user_id": tenant_a, "balance": 500})),
            changed_fields: serde_json::json!({"balance": 500}),
            context: None,
            ledger_deltas: vec![("balance".into(), 500, 500)],
        };
        let ev_tenant_b = ChangeEvent {
            lsn: 10,
            seq: 2,
            hlc_ts: 1000,
            source_kind: SourceKind::SqlTable,
            target: "wallets".into(),
            op: "CREDIT".into(),
            pk: "w-2".into(),
            old_val: None,
            new_val: Some(serde_json::json!({"id": "w-2", "user_id": tenant_b, "balance": 9999})),
            changed_fields: serde_json::json!({"balance": 9999}),
            context: None,
            ledger_deltas: vec![("balance".into(), 9999, 9999)],
        };
        let ev_delete_tenant_a = ChangeEvent {
            lsn: 11,
            seq: 1,
            hlc_ts: 2000,
            source_kind: SourceKind::SqlTable,
            target: "wallets".into(),
            op: "DELETE".into(),
            pk: "w-1".into(),
            old_val: None,
            new_val: None,
            changed_fields: serde_json::json!({"id": "w-1", "user_id": tenant_a, "balance": 500}),
            context: None,
            ledger_deltas: vec![],
        };

        assert!(constraint.allows_event(&ev_tenant_a));
        assert!(!constraint.allows_event(&ev_tenant_b));
        assert!(constraint.allows_event(&ev_delete_tenant_a));
    }
}
