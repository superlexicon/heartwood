//! Heartwood Stateless Side-App Client SDK with `5+` Node Failover, Resumable `.changes(since_lsn)`,
//! and Streaming Quorum `BLOB` Upload / HTTP `Range` Download.

pub mod proto {
    tonic::include_proto!("heartwood.sideapp.v3");
}
pub mod service_client;

pub use heartwood_bft::ServiceAccessMode;
pub use reqwest::Method as HttpMethod;
pub use service_client::{
    HeartwoodServiceClient, ServiceChangesPollOutcome, ServiceClientConfig, ServiceDurableCursor,
    ServiceIdentity, ServiceSqlQueryOutcome,
};

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SideAppSdkError {
    #[error("All {0} Heartwood Core API endpoints unreachable during failover retry")]
    AllEndpointsUnreachable(usize),
    #[error("Heartwood API rejected request ({status}): {body}")]
    ApiRejected { status: u16, body: String },
    #[error("Serialization error: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEventDoc {
    pub lsn: u64,
    pub seq: u32,
    pub hlc_ts: u64,
    pub source_kind: String,
    pub target: String,
    pub op: String,
    pub pk: String,
    pub old_val: Option<serde_json::Value>,
    pub new_val: Option<serde_json::Value>,
    #[serde(default)]
    pub changed_fields: serde_json::Value,
    #[serde(default)]
    pub context: Option<serde_json::Value>,
    #[serde(default)]
    pub ledger_deltas: Vec<(String, i128, i128)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobManifestDto {
    pub blob_id: String,
    pub total_size: u64,
    pub mime_type: String,
    pub chunk_hashes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SqlQueryOutcome {
    pub applied_lsn: u64,
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    #[serde(default)]
    pub served_by_node: u64,
}

/// Endpoint selection strategy across an `x`-node Heartwood cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalancePolicy {
    /// Distributes queries, mutations, and blob reads/writes evenly across all healthy cluster
    /// nodes in lock-free Round-Robin order while preserving causal Read-Your-Own-Writes via
    /// `session_lsn` (`min_lsn`) and automatically failing over past unreachable peers.
    RoundRobin,
    /// Pins requests to a single preferred node until a network or `5xx` failure occurs,
    /// then fails over to the next healthy peer.
    StickyFailover,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SqlMutateOutcome {
    pub commit_lsn: u64,
    pub rows_affected: u64,
    #[serde(default)]
    pub returning_columns: Vec<String>,
    #[serde(default)]
    pub returning_rows: Vec<serde_json::Value>,
}

/// Multi-endpoint stateless Side-App client that load-balances and automatically fails over across all `x` Core API nodes,
/// streams large `BLOB`s out-of-band, and resumes unified `.changes(since_lsn)` streams with zero lost events!
#[derive(Clone)]
pub struct SideAppClient {
    endpoints: Arc<Vec<String>>,
    capability_token: String,
    http: reqwest::Client,
    lb_policy: LoadBalancePolicy,
    rr_cursor: Arc<AtomicUsize>,
    session_lsn: Arc<AtomicU64>,
}

pub type HeartwoodClient = SideAppClient;

impl SideAppClient {
    pub fn new(endpoints: Vec<String>, capability_token: impl Into<String>) -> Self {
        let normalized: Vec<String> = endpoints
            .into_iter()
            .map(|e| e.trim_end_matches('/').to_string())
            .collect();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .expect("build reqwest client");
        Self {
            endpoints: Arc::new(normalized),
            capability_token: capability_token.into(),
            http,
            lb_policy: LoadBalancePolicy::RoundRobin,
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            session_lsn: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_load_balance_policy(mut self, policy: LoadBalancePolicy) -> Self {
        self.lb_policy = policy;
        self
    }

    pub fn load_balance_policy(&self) -> LoadBalancePolicy {
        self.lb_policy
    }

    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    #[inline]
    fn next_start_index(&self) -> usize {
        match self.lb_policy {
            LoadBalancePolicy::RoundRobin => self.rr_cursor.fetch_add(1, Ordering::Relaxed),
            LoadBalancePolicy::StickyFailover => self.rr_cursor.load(Ordering::Relaxed),
        }
    }

    pub fn last_seen_lsn(&self) -> u64 {
        self.session_lsn.load(Ordering::Acquire)
    }

    pub async fn sql_query(
        &self,
        sql: &str,
        params: serde_json::Value,
        linearizable: bool,
    ) -> Result<SqlQueryOutcome, SideAppSdkError> {
        let min_lsn = self.last_seen_lsn();
        let body = serde_json::json!({
            "sql": sql,
            "params": params,
            "min_lsn": min_lsn,
            "linearizable": linearizable
        });

        let resp_bytes = self
            .request_with_failover(reqwest::Method::POST, "/sideapp/v1/sql/query", Some(body))
            .await?;
        let parsed: SqlQueryOutcome = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        self.bump_lsn(parsed.applied_lsn);
        Ok(parsed)
    }

    pub async fn sql_mutate(
        &self,
        idempotency_key: impl Into<String>,
        sql: &str,
        params: serde_json::Value,
    ) -> Result<SqlMutateOutcome, SideAppSdkError> {
        let idemp = idempotency_key.into();
        let key = if idemp.is_empty() {
            Uuid::now_v7().to_string()
        } else {
            idemp
        };
        let body = serde_json::json!({
            "idempotency_key": key,
            "sql": sql,
            "params": params
        });

        let resp_bytes = self
            .request_with_failover(reqwest::Method::POST, "/sideapp/v1/sql/mutate", Some(body))
            .await?;
        let parsed: SqlMutateOutcome = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        self.bump_lsn(parsed.commit_lsn);
        Ok(parsed)
    }

    pub async fn nosql_put(
        &self,
        collection: &str,
        doc_id: &str,
        doc: serde_json::Value,
    ) -> Result<u64, SideAppSdkError> {
        let path = format!("/sideapp/v1/nosql/{collection}/{doc_id}");
        let resp_bytes = self
            .request_with_failover(reqwest::Method::PUT, &path, Some(doc))
            .await?;
        let v: serde_json::Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        let lsn = v["commit_lsn"].as_u64().unwrap_or(0);
        self.bump_lsn(lsn);
        Ok(lsn)
    }

    pub async fn nosql_get(
        &self,
        collection: &str,
        doc_id: &str,
    ) -> Result<Option<serde_json::Value>, SideAppSdkError> {
        let path = format!(
            "/sideapp/v1/nosql/{collection}/{doc_id}?min_lsn={}",
            self.last_seen_lsn()
        );
        match self
            .request_with_failover(reqwest::Method::GET, &path, None)
            .await
        {
            Ok(bytes) => {
                let v: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
                Ok(v.get("document").cloned())
            }
            Err(SideAppSdkError::ApiRejected { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Streams a large binary into the cluster's Quorum `BlobVault` (`POST /blobs`) with automatic node failover,
    /// returning a `BlobManifestDto` ready to bind directly into any SQL `BLOB` parameter (`serde_json::to_value`)!
    pub async fn upload_blob(
        &self,
        mime_type: &str,
        payload: Vec<u8>,
    ) -> Result<BlobManifestDto, SideAppSdkError> {
        let total = self.endpoints.len();
        if total == 0 {
            return Err(SideAppSdkError::AllEndpointsUnreachable(0));
        }
        let start = self.next_start_index();

        for attempt in 0..(total * 3).max(3) {
            let idx = (start + attempt) % total;
            let url = format!("{}/blobs", self.endpoints[idx]);
            let req = self
                .http
                .post(&url)
                .header("authorization", format!("Bearer {}", self.capability_token))
                .header("content-type", mime_type)
                .body(payload.clone());

            if let Ok(resp) = req.send().await {
                if resp.status().is_success() {
                    if self.lb_policy == LoadBalancePolicy::StickyFailover {
                        self.rr_cursor.store(idx, Ordering::Relaxed);
                    }
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
                    let manifest: BlobManifestDto = serde_json::from_slice(&bytes)
                        .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
                    return Ok(manifest);
                }
                if resp.status().is_client_error() {
                    let code = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(SideAppSdkError::ApiRejected { status: code, body });
                }
            }
            if self.lb_policy == LoadBalancePolicy::StickyFailover {
                self.rr_cursor.store((idx + 1) % total, Ordering::Relaxed);
            }
            if attempt >= total {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        Err(SideAppSdkError::AllEndpointsUnreachable(total))
    }

    pub async fn download_blob(&self, blob_id: &str) -> Result<Vec<u8>, SideAppSdkError> {
        self.download_blob_internal(blob_id, None).await
    }

    pub async fn download_blob_range(
        &self,
        blob_id: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, SideAppSdkError> {
        self.download_blob_internal(blob_id, Some((start, end_inclusive)))
            .await
    }

    async fn download_blob_internal(
        &self,
        blob_id: &str,
        range_opt: Option<(u64, u64)>,
    ) -> Result<Vec<u8>, SideAppSdkError> {
        let total = self.endpoints.len();
        if total == 0 {
            return Err(SideAppSdkError::AllEndpointsUnreachable(0));
        }
        let start = self.next_start_index();

        for attempt in 0..(total * 3).max(3) {
            let idx = (start + attempt) % total;
            let url = format!("{}/blobs/{blob_id}", self.endpoints[idx]);
            let mut req = self
                .http
                .get(&url)
                .header("authorization", format!("Bearer {}", self.capability_token));
            if let Some((s, e)) = range_opt {
                req = req.header("range", format!("bytes={s}-{e}"));
            }

            if let Ok(resp) = req.send().await {
                if resp.status().is_success() {
                    if self.lb_policy == LoadBalancePolicy::StickyFailover {
                        self.rr_cursor.store(idx, Ordering::Relaxed);
                    }
                    if let Ok(bytes) = resp.bytes().await {
                        return Ok(bytes.to_vec());
                    }
                } else if resp.status().is_client_error() {
                    let code = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(SideAppSdkError::ApiRejected { status: code, body });
                }
            }
            if self.lb_policy == LoadBalancePolicy::StickyFailover {
                self.rr_cursor.store((idx + 1) % total, Ordering::Relaxed);
            }
            if attempt >= total {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        Err(SideAppSdkError::AllEndpointsUnreachable(total))
    }

    /// Subscribes to a resilient unified `.changes(since_lsn)` stream over SSE (HTTP/2).
    /// Automatically fails over across all `5+` BFT nodes resuming strictly from `(last_lsn, last_seq)`.
    pub fn watch_changes_resilient(
        &self,
        target: impl Into<String>,
        initial_since_lsn: u64,
    ) -> ReceiverStream<ChangeEventDoc> {
        self.watch_changes_filtered_resilient(target, initial_since_lsn, None)
    }

    /// Subscribes to a resilient unified `.changes(since_lsn, WHERE ...)` stream over SSE (HTTP/2)
    /// with server-side SQL predicate pushdown and `Last-Event-ID` resume!
    pub fn watch_changes_filtered_resilient(
        &self,
        target: impl Into<String>,
        initial_since_lsn: u64,
        filter_sql: Option<String>,
    ) -> ReceiverStream<ChangeEventDoc> {
        let target = target.into();
        let encoded_filter = filter_sql
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(percent_encode_query_val);
        let endpoints = Arc::clone(&self.endpoints);
        let token = self.capability_token.clone();
        let http = self.http.clone();
        let rr = Arc::clone(&self.rr_cursor);
        let session_lsn = Arc::clone(&self.session_lsn);
        let (tx, rx) = mpsc::channel::<ChangeEventDoc>(512);

        tokio::spawn(async move {
            let mut cursor_lsn = initial_since_lsn;
            let mut last_seq_at_lsn: Option<(u64, u32)> = None;

            loop {
                if tx.is_closed() || endpoints.is_empty() {
                    break;
                }
                let idx = rr.fetch_add(1, Ordering::Relaxed) % endpoints.len();
                let http_base = &endpoints[idx];
                let resume_from = cursor_lsn.saturating_sub(1);
                let mut sse_url = format!(
                    "{http_base}/sideapp/v1/changes/sse?target={target}&since_lsn={resume_from}"
                );
                if let Some(ref f) = encoded_filter {
                    sse_url.push_str("&filter=");
                    sse_url.push_str(f);
                }

                let req = http
                    .get(&sse_url)
                    .header("authorization", format!("Bearer {token}"))
                    .header("accept", "text/event-stream")
                    .header("last-event-id", resume_from.to_string());

                match req.send().await {
                    Ok(resp) if resp.status().is_success() => {
                        let mut byte_stream = resp.bytes_stream();
                        let mut buf = String::new();
                        while let Some(chunk_res) = byte_stream.next().await {
                            let Ok(chunk) = chunk_res else {
                                break;
                            };
                            buf.push_str(&String::from_utf8_lossy(&chunk));
                            while let Some(sep) = buf.find("\n\n") {
                                let raw_block = buf[..sep].to_string();
                                buf.drain(..sep + 2);
                                let mut data_lines = Vec::new();
                                for line in raw_block.lines() {
                                    if let Some(rest) = line.strip_prefix("data:") {
                                        data_lines.push(rest.trim());
                                    }
                                }
                                if data_lines.is_empty() {
                                    continue;
                                }
                                let json_text = data_lines.join("\n");
                                if let Ok(ev) = serde_json::from_str::<ChangeEventDoc>(&json_text) {
                                    if let Some(prev) = last_seq_at_lsn {
                                        if (ev.lsn, ev.seq) <= prev {
                                            continue;
                                        }
                                    }
                                    cursor_lsn = ev.lsn;
                                    last_seq_at_lsn = Some((ev.lsn, ev.seq));
                                    session_lsn.fetch_max(ev.lsn, Ordering::AcqRel);
                                    if tx.send(ev).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Ok(resp) => {
                        tracing::debug!(sse_url, status = %resp.status(), "SSE connect rejected, failing over");
                    }
                    Err(e) => {
                        tracing::debug!(sse_url, "SSE connect failed, failing over: {e}");
                    }
                }

                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        ReceiverStream::new(rx)
    }

    async fn request_with_failover(
        &self,
        method: reqwest::Method,
        path: &str,
        json_body: Option<serde_json::Value>,
    ) -> Result<Vec<u8>, SideAppSdkError> {
        let total = self.endpoints.len();
        if total == 0 {
            return Err(SideAppSdkError::AllEndpointsUnreachable(0));
        }
        let start = self.next_start_index();

        for attempt in 0..(total * 4).max(4) {
            let idx = (start + attempt) % total;
            let base = &self.endpoints[idx];
            let url = format!("{base}{path}");
            let mut req = self
                .http
                .request(method.clone(), &url)
                .header("authorization", format!("Bearer {}", self.capability_token));
            if let Some(ref body) = json_body {
                req = req.json(body);
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        if self.lb_policy == LoadBalancePolicy::StickyFailover {
                            self.rr_cursor.store(idx, Ordering::Relaxed);
                        }
                        return resp
                            .bytes()
                            .await
                            .map(|b| b.to_vec())
                            .map_err(|e| SideAppSdkError::Serialization(e.to_string()));
                    }
                    if status.is_client_error() {
                        let body_txt = resp.text().await.unwrap_or_default();
                        return Err(SideAppSdkError::ApiRejected {
                            status: status.as_u16(),
                            body: body_txt,
                        });
                    }
                }
                Err(_) => {}
            }
            if self.lb_policy == LoadBalancePolicy::StickyFailover {
                self.rr_cursor.store((idx + 1) % total, Ordering::Relaxed);
            }
            if attempt >= total {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }

        Err(SideAppSdkError::AllEndpointsUnreachable(total))
    }

    fn bump_lsn(&self, lsn: u64) {
        self.session_lsn.fetch_max(lsn, Ordering::AcqRel);
    }

    pub async fn poll_changes_filtered(
        &self,
        target: &str,
        since_lsn: u64,
        filter_sql: Option<&str>,
    ) -> Result<Vec<ChangeEventDoc>, SideAppSdkError> {
        let mut path = format!("/sideapp/v1/changes/poll?target={target}&since_lsn={since_lsn}");
        if let Some(f) = filter_sql.filter(|s| !s.trim().is_empty()) {
            path.push_str("&filter=");
            path.push_str(&percent_encode_query_val(f));
        }
        let resp_bytes = self
            .request_with_failover(reqwest::Method::GET, &path, None)
            .await?;
        let events: Vec<ChangeEventDoc> = serde_json::from_slice(&resp_bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        if let Some(last) = events.last() {
            self.bump_lsn(last.lsn);
        }
        Ok(events)
    }
}

fn percent_encode_query_val(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
