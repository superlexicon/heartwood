use std::collections::BTreeMap;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHasher};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use heartwood::{
    AppContext, BlobValue, FrameworkError, HeartwoodApp, ReadMode, SqlParams,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MIGRATION_001_INIT: &str = include_str!("../migrations/001_init.sql");

/// Constructs the `HeartwoodApp` blueprint for the 5-node BFT identity, ledger, & media Core API.
pub fn reference_heartwood_app() -> HeartwoodApp {
    HeartwoodApp::builder("heartwood-identity-ledger")
        .migration_sql(MIGRATION_001_INIT)
        .http_routes(build_reference_routes)
}

pub fn reference_distributed_app() -> HeartwoodApp {
    reference_heartwood_app()
}

pub fn build_reference_routes(ctx: AppContext) -> Router {
    Router::new()
        .route("/api/v1/organizations", post(create_organization))
        .route("/api/v1/register", post(register_user))
        .route("/api/v1/users/{id}", get(get_user_profile))
        .route(
            "/api/v1/users/{id}/avatar",
            put(upload_user_avatar).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/wallets/{id}/credit", post(credit_wallet))
        .route("/api/v1/wallets/{id}/debit", post(debit_wallet))
        .route("/api/v1/wallets/{id}/history", get(get_wallet_history))
        .route("/api/v1/webhooks/{source}", post(ingest_nosql_webhook))
        .with_state(ctx)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateOrgReq {
    pub slug: String,
    pub name: String,
    pub max_seats: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateOrgResp {
    pub org_id: Uuid,
    pub commit_lsn: u64,
    pub handled_by_node: u64,
}

async fn create_organization(
    State(ctx): State<AppContext>,
    Json(req): Json<CreateOrgReq>,
) -> Result<(StatusCode, Json<CreateOrgResp>), FrameworkError> {
    let org_id = ctx.new_uuid_v7();
    let receipt = ctx
        .sql_write(
            "INSERT INTO organizations (id, slug, name, max_seats, created_at)
             VALUES ($1, $2, $3, $4, :hlc_now)",
            SqlParams::new()
                .push(org_id)
                .push(&req.slug)
                .push(&req.name)
                .push(req.max_seats),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateOrgResp {
            org_id,
            commit_lsn: receipt.lsn,
            handled_by_node: ctx.node_id(),
        }),
    ))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterUserReq {
    pub org_id: Uuid,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterUserResp {
    pub user_id: Uuid,
    pub wallet_id: Uuid,
    pub email: String,
    pub commit_lsn: u64,
    pub handled_by_node: u64,
}

async fn register_user(
    State(ctx): State<AppContext>,
    Json(req): Json<RegisterUserReq>,
) -> Result<Response, FrameworkError> {
    let user_id = ctx.new_uuid_v7();
    let wallet_id = ctx.new_uuid_v7();
    let password = req.password.clone();
    let pw_hash = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let salt = SaltString::generate(&mut OsRng);
        let params = argon2::Params::new(4096, 1, 1, None).map_err(|e| e.to_string())?;
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        argon
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| FrameworkError::Unavailable(e.to_string()))?
    .map_err(FrameworkError::BadRequest)?;

    let sql = "
        ASSERT (SELECT COUNT(*) FROM users WHERE org_id = $2) < (SELECT max_seats FROM organizations WHERE id = $2)
            MESSAGE 'Organization seat limit reached';
        INSERT INTO users (id, org_id, email, password_hash, avatar_blob, last_seen_at, created_at)
            VALUES ($1, $2, $3, $4, NULL, :hlc_now, :hlc_now);
        INSERT INTO wallets (id, user_id, currency, balance, kyc_blob, last_ping_at)
            VALUES ($5, $1, 'USD', 0, NULL, :hlc_now);
    ";

    let receipt = ctx
        .sql_write(
            sql,
            SqlParams::new()
                .push(user_id)
                .push(req.org_id)
                .push(&req.email)
                .push(&pw_hash)
                .push(wallet_id),
        )
        .await?;

    let mut resp = (
        StatusCode::CREATED,
        Json(RegisterUserResp {
            user_id,
            wallet_id,
            email: req.email,
            commit_lsn: receipt.lsn,
            handled_by_node: ctx.node_id(),
        }),
    )
        .into_response();

    resp.headers_mut().insert(
        "x-commit-lsn",
        HeaderValue::from_str(&receipt.lsn.to_string()).unwrap(),
    );
    Ok(resp)
}

async fn get_user_profile(
    State(ctx): State<AppContext>,
    AxumPath(id): AxumPath<Uuid>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, FrameworkError> {
    let min_lsn = q
        .get("min_lsn")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            headers
                .get("x-min-lsn")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
        })
        .unwrap_or(0);

    let mode = if min_lsn > 0 {
        ReadMode::SessionCausal(min_lsn)
    } else {
        ReadMode::LocalFast
    };

    let (applied_lsn, rs) = ctx
        .sql_query(
            "SELECT u.id, u.email, BLOB_ID(u.avatar_blob) AS avatar_blob_id,
                    o.name AS org_name, o.slug AS org_slug,
                    w.id AS wallet_id, w.balance AS balance
             FROM users AS u
             INNER JOIN organizations AS o ON u.org_id = o.id
             LEFT JOIN wallets AS w ON w.user_id = u.id
             WHERE u.id = $1",
            SqlParams::new().push(id),
            mode,
        )
        .await?;

    let mut rows = rs.to_json_rows();
    if rows.is_empty() {
        return Err(FrameworkError::NotFound(format!("User {id} not found")));
    }
    let mut user_obj = rows.remove(0);
    if let Some(map) = user_obj.as_object_mut() {
        map.insert("served_by_node".into(), serde_json::json!(ctx.node_id()));
        map.insert("applied_lsn".into(), serde_json::json!(applied_lsn));
    }
    Ok(Json(user_obj))
}

async fn upload_user_avatar(
    State(ctx): State<AppContext>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, FrameworkError> {
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");

    let (blob_id, size_bytes, sql_param, signed_url) = if body.len() <= 2048 {
        let hash_hex = blake3::hash(&body).to_hex().to_string();
        let inline = BlobValue::Inline {
            mime_type: content_type.to_string(),
            data: body.to_vec(),
        };
        (hash_hex, body.len() as u64, SqlParams::new().push(inline).push(id), None)
    } else {
        let manifest = ctx.upload_blob(content_type, &body).await?;
        let host_base = headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .map(|h| format!("http://{h}"))
            .unwrap_or_else(|| "http://127.0.0.1:8080".into());
        let url = ctx.signed_blob_url(&host_base, &manifest.blob_id, 900_000);
        let bid = manifest.blob_id.clone();
        let sz = manifest.total_size;
        (bid, sz, SqlParams::new().push(manifest).push(id), Some(url))
    };

    let receipt = ctx
        .sql_write("UPDATE users SET avatar_blob = $1 WHERE id = $2", sql_param)
        .await?;

    Ok(Json(serde_json::json!({
        "user_id": id,
        "blob_id": blob_id,
        "size_bytes": size_bytes,
        "signed_download_url": signed_url,
        "commit_lsn": receipt.lsn
    })))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LedgerDeltaReq {
    pub amount: i64,
    #[serde(default)]
    pub reason: String,
}

async fn credit_wallet(
    State(ctx): State<AppContext>,
    AxumPath(wallet_id): AxumPath<Uuid>,
    Json(req): Json<LedgerDeltaReq>,
) -> Result<Json<serde_json::Value>, FrameworkError> {
    let context_json = serde_json::json!({
        "reason": req.reason,
        "ingress_node": ctx.node_id()
    });
    let receipt = ctx
        .sql_write(
            "UPDATE wallets SET balance = CREDIT(balance, $1) WHERE id = $2 CONTEXT $3",
            SqlParams::new()
                .push(req.amount)
                .push(wallet_id)
                .push(context_json),
        )
        .await?;

    Ok(Json(serde_json::json!({
        "wallet_id": wallet_id,
        "op": "CREDIT",
        "amount": req.amount,
        "commit_lsn": receipt.lsn,
        "handled_by_node": ctx.node_id()
    })))
}

async fn debit_wallet(
    State(ctx): State<AppContext>,
    AxumPath(wallet_id): AxumPath<Uuid>,
    Json(req): Json<LedgerDeltaReq>,
) -> Result<Json<serde_json::Value>, FrameworkError> {
    let context_json = serde_json::json!({
        "reason": req.reason,
        "ingress_node": ctx.node_id()
    });
    let receipt = ctx
        .sql_write(
            "UPDATE wallets SET balance = DEBIT(balance, $1) WHERE id = $2 CONTEXT $3",
            SqlParams::new()
                .push(req.amount)
                .push(wallet_id)
                .push(context_json),
        )
        .await?;

    Ok(Json(serde_json::json!({
        "wallet_id": wallet_id,
        "op": "DEBIT",
        "amount": req.amount,
        "commit_lsn": receipt.lsn,
        "handled_by_node": ctx.node_id()
    })))
}

async fn get_wallet_history(
    State(ctx): State<AppContext>,
    AxumPath(wallet_id): AxumPath<Uuid>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Result<Json<serde_json::Value>, FrameworkError> {
    let min_lsn = q
        .get("min_lsn")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let mode = if min_lsn > 0 {
        ReadMode::SessionCausal(min_lsn)
    } else {
        ReadMode::LocalFast
    };

    let (applied_lsn, rs) = ctx
        .sql_query(
            "SELECT block_lsn, seq, op, balance_delta, balance_after, context
             FROM wallets_history INCLUDE ARCHIVE
             WHERE entity_id = $1
             ORDER BY block_lsn ASC, seq ASC",
            SqlParams::new().push(wallet_id),
            mode,
        )
        .await?;

    Ok(Json(serde_json::json!({
        "wallet_id": wallet_id,
        "applied_lsn": applied_lsn,
        "entries": rs.to_json_rows()
    })))
}

async fn ingest_nosql_webhook(
    State(ctx): State<AppContext>,
    AxumPath(source): AxumPath<String>,
    Json(mut payload): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), FrameworkError> {
    let doc_id = ctx.new_uuid_v7().to_string();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("webhook_source".into(), serde_json::Value::String(source));
    }
    let (lsn, id) = ctx.nosql_put("webhooks_raw", doc_id, payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "collection": "webhooks_raw",
            "doc_id": id,
            "commit_lsn": lsn
        })),
    ))
}
