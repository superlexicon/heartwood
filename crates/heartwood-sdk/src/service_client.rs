//! Production `AllOrNothing` Pure-Rust Side-App & Microservice SDK (`HeartwoodServiceClient`).
//!
//! Connects external microservices, webhook processors, analytics jobs, and background workers to
//! any single-app or virtual-hosted Heartwood application over unified port `:443`:
//! - **Asymmetric `Ed25519` Service Principal Identity** (zero passwords, zero symmetric `HMAC`
//!   tokens -> `100%` immune to `f = 1` validator host RAM extraction!).
//! - **End-to-End `X25519 + ChaCha20-Poly1305` PFS** pinned to the cluster's `Ed25519` validator
//!   roster and negotiated X.509 certificate digest (`node_x509_blake3`).
//! - **Automatic `x-hw-topology-epoch` Elastic Replica Discovery + Power-of-Two-Choices (P2C)**
//!   steering read-only `sql_query`, `poll_changes`, `subscribe_changes_sse`, and `download_blob`
//!   toward low-load non-voting **Elastic Edge-Replicas** with `0 ms` RTO failover and sticky
//!   `x-hw-min-lsn` Read-Your-Own-Writes causal consistency.
//! - **Compiled `.hws` `auth: service(...)` Mutations + AST-Sandboxed `POST /service/v1/sql/query`
//!   + `_stream_acks`-Durable Encrypted `SSE` Changefeeds + Audited `@e2ee` Column Decryption**.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use heartwood_bft::canonical_service_account_pop_bytes;
use heartwood_client_core::{EndpointLoadTelemetry, PfsClusterTransport, wipe_bytes};
use heartwood_schema::{
    HDR_PFS_SESSION_BIND, canonical_admin_request_digest_with_pfs,
    decrypt_scoped_column_str_with_scope_key, derive_admin_x25519_keypair_from_seed,
    open_role_secret_as_admin, open_user_scope_grant_with_role_secret, sign_digest_with_seed,
};
use reqwest::Method;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::{BlobManifestDto, ChangeEventDoc, SideAppSdkError};

pub use heartwood_bft::ServiceAccessMode as SdkServiceAccessMode;
const CHUNKED_BLOB_UPLOAD_THRESHOLD: usize = 512 * 1024;
const BLOB_UPLOAD_CHUNK_SIZE: usize = 1024 * 1024;
const BLOB_DOWNLOAD_RANGE_CHUNK_SIZE: u64 = 2 * 1024 * 1024;

fn parse_content_range_header(hdr: &str) -> Option<(u64, u64, u64)> {
    let rest = hdr.trim().strip_prefix("bytes ")?;
    let (span, total_s) = rest.split_once('/')?;
    let (start_s, end_s) = span.split_once('-')?;
    let start: u64 = start_s.trim().parse().ok()?;
    let end: u64 = end_s.trim().parse().ok()?;
    let total: u64 = total_s.trim().parse().ok()?;
    if start <= end && end < total {
        Some((start, end, total))
    } else {
        None
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn canonical_query_string(q: &BTreeMap<String, String>) -> String {
    q.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Asymmetric `Ed25519` signing + `X25519` `@e2ee` decryption identity held locally by a Side App.
/// Private seeds are volatile-zeroized on `Drop` and NEVER leave the Side-App process.
pub struct ServiceIdentity {
    service_id: String,
    signing_seed: [u8; 32],
    ed25519_pubkey: [u8; 32],
    e2ee_x25519_secret: [u8; 32],
    e2ee_x25519_pubkey: [u8; 32],
}

impl Drop for ServiceIdentity {
    fn drop(&mut self) {
        wipe_bytes(&mut self.signing_seed);
        wipe_bytes(&mut self.e2ee_x25519_secret);
    }
}

impl ServiceIdentity {
    /// Generates a fresh CSPRNG `Ed25519` signing identity and `X25519` `@e2ee` role keypair.
    pub fn generate(service_id: impl Into<String>) -> Result<Self, SideAppSdkError> {
        let rng = SystemRandom::new();
        let mut sign_seed = [0u8; 32];
        let mut e2ee_seed = [0u8; 32];
        rng.fill(&mut sign_seed)
            .map_err(|_| SideAppSdkError::Serialization("CSPRNG failed".into()))?;
        rng.fill(&mut e2ee_seed)
            .map_err(|_| SideAppSdkError::Serialization("CSPRNG failed".into()))?;
        Ok(Self::from_seeds(service_id, sign_seed, Some(e2ee_seed)))
    }

    /// Reconstructs a `ServiceIdentity` from 32-byte signing and optional `@e2ee` seeds.
    pub fn from_seeds(
        service_id: impl Into<String>,
        signing_seed: [u8; 32],
        e2ee_seed_opt: Option<[u8; 32]>,
    ) -> Self {
        let (ed25519_pubkey, _) = sign_digest_with_seed(&signing_seed, &[0u8; 32]);
        let e2ee_seed = e2ee_seed_opt.unwrap_or(signing_seed);
        let (mut x_sec, x_pub) = derive_admin_x25519_keypair_from_seed(&e2ee_seed);
        let out = Self {
            service_id: service_id.into().trim().to_string(),
            signing_seed,
            ed25519_pubkey,
            e2ee_x25519_secret: x_sec,
            e2ee_x25519_pubkey: x_pub,
        };
        wipe_bytes(&mut x_sec);
        out
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    pub fn ed25519_pubkey_bytes(&self) -> [u8; 32] {
        self.ed25519_pubkey
    }

    pub fn ed25519_pubkey_hex(&self) -> String {
        hex::encode(self.ed25519_pubkey)
    }

    pub fn x25519_pubkey_bytes(&self) -> [u8; 32] {
        self.e2ee_x25519_pubkey
    }

    pub fn x25519_pubkey_hex(&self) -> String {
        hex::encode(self.e2ee_x25519_pubkey)
    }

    /// Produces the `Ed25519` Proof-of-Possession (`service_pop_sig_hex`) required for `M`-of-`N`
    /// Superadmins to onboard this Side App via `UpsertServiceAccountCert` without ever sharing private keys.
    pub fn sign_onboarding_pop(&self) -> String {
        let ed_hex = self.ed25519_pubkey_hex();
        let x_hex = self.x25519_pubkey_hex();
        let pop_msg = canonical_service_account_pop_bytes(&self.service_id, &ed_hex, &x_hex);
        let keypair =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&self.signing_seed)
                .expect("valid 32-byte Ed25519 seed");
        hex::encode(keypair.sign(&pop_msg).as_ref())
    }

    /// Signs a PFS-session-bound request (`HW_ADMIN_REQ_PFS_V1\0`) returning the signed headers.
    pub fn sign_pfs_headers(
        &self,
        pfs_session_id: &str,
        endpoint_id: &str,
        sign_bytes: &[u8],
    ) -> Vec<(String, String)> {
        let ts = current_unix_ms();
        let nonce = format!("svc-{}", Uuid::now_v7());
        let dig = canonical_admin_request_digest_with_pfs(
            Some(pfs_session_id),
            endpoint_id,
            &self.service_id,
            &nonce,
            ts,
            sign_bytes,
        );
        let (_, sig) = sign_digest_with_seed(&self.signing_seed, &dig);
        vec![
            (HDR_PFS_SESSION_BIND.to_string(), pfs_session_id.to_string()),
            ("x-hw-service-id".to_string(), self.service_id.clone()),
            ("x-hw-nonce".to_string(), nonce),
            ("x-hw-timestamp-ms".to_string(), ts.to_string()),
            ("x-hw-signature".to_string(), hex::encode(sig)),
        ]
    }
}

#[derive(Debug, Clone)]
pub struct ServiceClientConfig {
    /// Cluster `platform` identifier (matching `cluster_genesis.json`).
    pub platform: String,
    /// Bootstrap HTTPS URLs of the 5 Core Validators (e.g. `https://pay.apps.yourdomain.com`).
    pub endpoints: Vec<String>,
    /// Pinned `node_id -> ed25519_pubkey_hex` roster of the 5 Core Validators.
    pub roster_pubkeys_hex: BTreeMap<u64, String>,
    /// Optional custom WebPKI / internal Root CA PEM.
    pub ca_pem: Option<String>,
    /// Optional virtual-hosted SNI/Host domain (e.g. `Some("pay.apps.yourdomain.com")`) so
    /// dynamically discovered Elastic Replicas automatically connect using the app's virtual host!
    pub virtual_host_domain: Option<String>,
    /// Optional explicit virtual-hosted `app_id` (`x-hw-app-id: <app_id>`), enabling Browser WASM
    /// and multi-VM `:443` clients to connect directly to per-node wildcard hostnames
    /// (`node1.apps.yourdomain.com`, `rep101.apps.yourdomain.com`) with zero DNS override tricks!
    pub target_app_id: Option<String>,
    /// Optional static `hostname -> IpAddr` overrides (preserving per-node ports).
    pub dns_overrides: Vec<(String, IpAddr)>,
    /// Logical worker consumer group name for durable `_stream_acks` cursors (default `"default"`).
    pub consumer_group: String,
}

impl ServiceClientConfig {
    pub fn new(
        platform: impl Into<String>,
        endpoints: Vec<String>,
        roster_pubkeys_hex: BTreeMap<u64, String>,
    ) -> Self {
        Self {
            platform: platform.into(),
            endpoints,
            roster_pubkeys_hex,
            ca_pem: None,
            virtual_host_domain: None,
            target_app_id: None,
            dns_overrides: Vec::new(),
            consumer_group: "default".into(),
        }
    }

    pub fn with_ca_pem(mut self, ca_pem: impl Into<String>) -> Self {
        self.ca_pem = Some(ca_pem.into());
        self
    }

    pub fn with_virtual_host_domain(mut self, domain: impl Into<String>) -> Self {
        self.virtual_host_domain = Some(domain.into());
        self
    }

    pub fn with_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.target_app_id = Some(app_id.into());
        self
    }

    pub fn with_dns_override(mut self, host: impl Into<String>, ip: IpAddr) -> Self {
        self.dns_overrides.push((host.into(), ip));
        self
    }

    pub fn with_consumer_group(mut self, group: impl Into<String>) -> Self {
        self.consumer_group = group.into();
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceSqlQueryOutcome {
    pub applied_lsn: u64,
    pub served_by_node: u64,
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
    #[serde(default)]
    pub served_by_endpoint: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceChangesPollOutcome {
    pub applied_lsn: u64,
    pub served_by_node: u64,
    pub resumed_from_lsn: u64,
    pub events: Vec<ChangeEventDoc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceDurableCursor {
    pub service_id: String,
    pub target: String,
    pub consumer_group: String,
    pub acked_lsn: u64,
    pub acked_seq: u64,
    pub event_hash: String,
}

/// Thread-safe, `Clone`-able `AllOrNothing` Side-App client backed by `PfsClusterTransport`
/// (`X25519` PFS + `Ed25519` Service Principal + P2C Elastic Replica Load Balancing).
#[derive(Clone)]
pub struct HeartwoodServiceClient {
    transport: Arc<PfsClusterTransport>,
    identity: Arc<ServiceIdentity>,
    consumer_group: String,
}

impl HeartwoodServiceClient {
    pub async fn connect(
        cfg: ServiceClientConfig,
        identity: ServiceIdentity,
    ) -> Result<Self, SideAppSdkError> {
        let transport = PfsClusterTransport::connect_with_app_options(
            cfg.platform,
            cfg.ca_pem.as_deref(),
            cfg.endpoints,
            cfg.roster_pubkeys_hex,
            None,
            cfg.virtual_host_domain,
            cfg.target_app_id,
            &cfg.dns_overrides,
        )
        .await
        .map_err(|e| SideAppSdkError::ApiRejected {
            status: 503,
            body: e,
        })?;
        let cg = if cfg.consumer_group.trim().is_empty() {
            "default".to_string()
        } else {
            cfg.consumer_group.trim().to_string()
        };
        Ok(Self {
            transport,
            identity: Arc::new(identity),
            consumer_group: cg,
        })
    }

    pub fn service_id(&self) -> &str {
        self.identity.service_id()
    }

    pub fn causal_lsn(&self) -> u64 {
        self.transport.causal_lsn()
    }

    pub fn known_topology_epoch(&self) -> u64 {
        self.transport.known_topology_epoch()
    }

    pub fn active_endpoints(&self) -> Vec<String> {
        self.transport.active_endpoints()
    }

    pub fn endpoint_telemetry(&self) -> BTreeMap<String, EndpointLoadTelemetry> {
        self.transport.endpoint_telemetry_snapshot()
    }

    /// Invokes a compiled `.hws` `auth: service(...)` (or `auth: admin(...)`) endpoint over PFS.
    pub async fn call_endpoint_json(
        &self,
        method: Method,
        path: &str,
        query: Option<&BTreeMap<String, String>>,
        payload: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, SideAppSdkError> {
        let body_bytes = match payload {
            Some(v) => {
                serde_json::to_vec(v).map_err(|e| SideAppSdkError::Serialization(e.to_string()))?
            }
            None => Vec::new(),
        };
        let empty_q = BTreeMap::new();
        let q_map = query.unwrap_or(&empty_q);
        let q_str = canonical_query_string(q_map);
        let q_opt = if q_str.is_empty() {
            None
        } else {
            Some(q_str.as_str())
        };
        let sign_bytes = if method == Method::GET {
            q_str.as_bytes()
        } else {
            body_bytes.as_slice()
        };
        let endpoint_id = format!("{} {path}", method.as_str());
        let id_arc = Arc::clone(&self.identity);
        let signer = move |pfs_sid: &str| id_arc.sign_pfs_headers(pfs_sid, &endpoint_id, sign_bytes);

        let (status, bytes, served_by) = self
            .transport
            .request_bytes_with_signer(method, path, q_opt, &[], Some(&signer), &body_bytes)
            .await
            .map_err(|e| SideAppSdkError::ApiRejected {
                status: 503,
                body: e,
            })?;
        if !(200..300).contains(&status) {
            return Err(SideAppSdkError::ApiRejected {
                status,
                body: String::from_utf8_lossy(&bytes).to_string(),
            });
        }
        let mut val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        if let Some(lsn) = val
            .get("commit_lsn")
            .and_then(|x| x.as_u64())
            .or_else(|| val.get("applied_lsn").and_then(|x| x.as_u64()))
        {
            self.transport.observe_lsn(lsn);
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("_served_by_endpoint".to_string())
                .or_insert_with(|| serde_json::Value::String(served_by));
        }
        Ok(val)
    }

    pub async fn call_endpoint<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        req: Option<&Req>,
    ) -> Result<Resp, SideAppSdkError> {
        let val_opt = match req {
            Some(r) => Some(
                serde_json::to_value(r)
                    .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?,
            ),
            None => None,
        };
        let resp_val = self
            .call_endpoint_json(method, path, None, val_opt.as_ref())
            .await?;
        serde_json::from_value(resp_val).map_err(|e| SideAppSdkError::Serialization(e.to_string()))
    }

    /// Executes an AST-sandboxed, parameterized read-only `SELECT` query via `POST /service/v1/sql/query`,
    /// automatically steered by Power-of-Two-Choices (P2C) toward healthy Elastic Edge-Replicas!
    pub async fn sql_query(
        &self,
        sql: &str,
        params: serde_json::Value,
        linearizable: bool,
    ) -> Result<ServiceSqlQueryOutcome, SideAppSdkError> {
        self.sql_query_with_limit(sql, params, linearizable, None)
            .await
    }

    pub async fn sql_query_with_limit(
        &self,
        sql: &str,
        params: serde_json::Value,
        linearizable: bool,
        max_rows: Option<usize>,
    ) -> Result<ServiceSqlQueryOutcome, SideAppSdkError> {
        let min_lsn = self.transport.causal_lsn();
        let payload = serde_json::json!({
            "sql": sql,
            "params": params,
            "min_lsn": min_lsn,
            "linearizable": linearizable,
            "max_rows": max_rows,
        });
        let val = self
            .call_endpoint_json(Method::POST, "/service/v1/sql/query", None, Some(&payload))
            .await?;
        let served_ep = val
            .get("_served_by_endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut out: ServiceSqlQueryOutcome = serde_json::from_value(val)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        out.served_by_endpoint = served_ep;
        Ok(out)
    }

    /// Polls table or row-scoped change events (`GET /service/v1/changes/poll`).
    /// When `since_lsn` is `None`, automatically resumes from the BFT-persisted `_stream_acks` cursor!
    pub async fn poll_changes(
        &self,
        target: &str,
        since_lsn: Option<u64>,
        filter: Option<&str>,
        limit: Option<usize>,
    ) -> Result<ServiceChangesPollOutcome, SideAppSdkError> {
        let mut q = BTreeMap::new();
        q.insert("consumer_group".to_string(), self.consumer_group.clone());
        q.insert("target".to_string(), target.to_string());
        if let Some(s) = since_lsn {
            q.insert("since_lsn".to_string(), s.to_string());
        }
        if let Some(f) = filter.filter(|s| !s.trim().is_empty()) {
            q.insert("filter".to_string(), f.to_string());
        }
        if let Some(l) = limit {
            q.insert("limit".to_string(), l.to_string());
        }
        let val = self
            .call_endpoint_json(Method::GET, "/service/v1/changes/poll", Some(&q), None)
            .await?;
        serde_json::from_value(val).map_err(|e| SideAppSdkError::Serialization(e.to_string()))
    }

    /// Opens a PFS-encrypted HTTP/2 `SSE` changefeed (`GET /service/v1/changes/sse`), automatically
    /// resuming from `_stream_acks` when `since_lsn` is `None` and decrypting each `enc_v1` frame!
    pub async fn subscribe_changes_sse(
        &self,
        target: &str,
        since_lsn: Option<u64>,
        filter: Option<&str>,
    ) -> Result<ReceiverStream<Result<ChangeEventDoc, SideAppSdkError>>, SideAppSdkError> {
        let mut q = BTreeMap::new();
        q.insert("consumer_group".to_string(), self.consumer_group.clone());
        q.insert("target".to_string(), target.to_string());
        if let Some(s) = since_lsn {
            q.insert("since_lsn".to_string(), s.to_string());
        }
        if let Some(f) = filter.filter(|s| !s.trim().is_empty()) {
            q.insert("filter".to_string(), f.to_string());
        }
        let q_str = canonical_query_string(&q);
        let sign_bytes = q_str.as_bytes().to_vec();
        let id_arc = Arc::clone(&self.identity);
        let path = "/service/v1/changes/sse";
        let signer = move |pfs_sid: &str| {
            id_arc.sign_pfs_headers(pfs_sid, "GET /service/v1/changes/sse", &sign_bytes)
        };

        let (resp, sess, _) = self
            .transport
            .open_encrypted_sse_with_query_and_signer(path, Some(&q_str), &[], Some(&signer))
            .await
            .map_err(|e| SideAppSdkError::ApiRejected {
                status: 503,
                body: e,
            })?;

        let transport = Arc::clone(&self.transport);
        let (tx, rx) = mpsc::channel::<Result<ChangeEventDoc, SideAppSdkError>>(256);
        tokio::spawn(async move {
            let mut byte_stream = resp.bytes_stream();
            let mut buf = String::new();
            while let Some(chunk_res) = byte_stream.next().await {
                let Ok(chunk) = chunk_res else {
                    break;
                };
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim_end_matches('\r').to_string();
                    buf.drain(..=pos);
                    if let Some(data_raw) = line.strip_prefix("data:") {
                        let data_trim = data_raw.trim();
                        if data_trim.is_empty() {
                            continue;
                        }
                        let plain_json = sess
                            .decrypt_sse_data("/service/v1/changes/sse", data_trim)
                            .unwrap_or_else(|_| data_trim.to_string());
                        if let Ok(ev) = serde_json::from_str::<ChangeEventDoc>(&plain_json) {
                            transport.observe_lsn(ev.lsn);
                            if tx.send(Ok(ev)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        Ok(ReceiverStream::new(rx))
    }

    /// Commits a monotonic durable worker changefeed cursor to `_stream_acks` across all 5 BFT nodes.
    pub async fn ack_changes(
        &self,
        target: &str,
        acked_lsn: u64,
        acked_seq: u64,
        event_hash: &str,
    ) -> Result<u64, SideAppSdkError> {
        let payload = serde_json::json!({
            "target": target,
            "consumer_group": self.consumer_group,
            "acked_lsn": acked_lsn,
            "acked_seq": acked_seq,
            "event_hash": event_hash,
        });
        let val = self
            .call_endpoint_json(Method::POST, "/service/v1/changes/ack", None, Some(&payload))
            .await?;
        Ok(val
            .get("commit_lsn")
            .and_then(|v| v.as_u64())
            .unwrap_or(acked_lsn))
    }

    /// Reads the persisted durable `_stream_acks` cursor for `(service_id, consumer_group, target)`.
    pub async fn get_durable_cursor(
        &self,
        target: &str,
    ) -> Result<ServiceDurableCursor, SideAppSdkError> {
        let mut q = BTreeMap::new();
        q.insert("consumer_group".to_string(), self.consumer_group.clone());
        q.insert("target".to_string(), target.to_string());
        let val = self
            .call_endpoint_json(Method::GET, "/service/v1/changes/cursor", Some(&q), None)
            .await?;
        serde_json::from_value(val).map_err(|e| SideAppSdkError::Serialization(e.to_string()))
    }

    /// Uploads an encrypted/binary blob (`<= 16 MiB`) using `Ed25519`-signed service headers over PFS,
    /// automatically switching to pinned multi-chunk streaming when `data.len() > 512 KiB`.
    pub async fn upload_blob(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> Result<BlobManifestDto, SideAppSdkError> {
        if data.len() <= CHUNKED_BLOB_UPLOAD_THRESHOLD {
            let id_arc = Arc::clone(&self.identity);
            let signer = move |pfs_sid: &str| id_arc.sign_pfs_headers(pfs_sid, "POST /blobs", data);
            let extra = vec![("content-type".to_string(), mime_type.to_string())];
            let (status, bytes, _) = self
                .transport
                .request_bytes_with_signer(
                    Method::POST,
                    "/blobs",
                    None,
                    &extra,
                    Some(&signer),
                    data,
                )
                .await
                .map_err(|e| SideAppSdkError::ApiRejected {
                    status: 503,
                    body: e,
                })?;
            if !(200..300).contains(&status) {
                return Err(SideAppSdkError::ApiRejected {
                    status,
                    body: String::from_utf8_lossy(&bytes).to_string(),
                });
            }
            return serde_json::from_slice(&bytes)
                .map_err(|e| SideAppSdkError::Serialization(e.to_string()));
        }

        // Multi-chunk session pinned to the initiating validator
        let expected_chunks = data.len().div_ceil(BLOB_UPLOAD_CHUNK_SIZE) as u32;
        let init_body = serde_json::to_vec(&serde_json::json!({
            "mime_type": mime_type,
            "expected_chunks": expected_chunks,
            "total_size_bytes": data.len() as u64,
        }))
        .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        let id_init = Arc::clone(&self.identity);
        let init_ref = init_body.clone();
        let init_signer = move |pfs_sid: &str| {
            id_init.sign_pfs_headers(pfs_sid, "POST /blobs/upload/init", &init_ref)
        };
        let (st_init, init_bytes, pinned_ep) = self
            .transport
            .request_bytes_with_signer(
                Method::POST,
                "/blobs/upload/init",
                None,
                &[("content-type".to_string(), "application/json".to_string())],
                Some(&init_signer),
                &init_body,
            )
            .await
            .map_err(|e| SideAppSdkError::ApiRejected {
                status: 503,
                body: e,
            })?;
        if !(200..300).contains(&st_init) {
            return Err(SideAppSdkError::ApiRejected {
                status: st_init,
                body: String::from_utf8_lossy(&init_bytes).to_string(),
            });
        }
        let init_val: serde_json::Value = serde_json::from_slice(&init_bytes)
            .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;
        let upload_id = init_val["upload_id"]
            .as_str()
            .ok_or_else(|| SideAppSdkError::Serialization("Missing upload_id".into()))?
            .to_string();

        for (idx, chunk) in data.chunks(BLOB_UPLOAD_CHUNK_SIZE).enumerate() {
            let chunk_path = format!("/blobs/upload/{upload_id}/{idx}");
            let ep_id = format!("PUT {chunk_path}");
            let id_c = Arc::clone(&self.identity);
            let chunk_vec = chunk.to_vec();
            let c_signer =
                move |pfs_sid: &str| id_c.sign_pfs_headers(pfs_sid, &ep_id, &chunk_vec);
            let (st_c, b_c) = self
                .transport
                .request_bytes_pinned(
                    &pinned_ep,
                    Method::PUT,
                    &chunk_path,
                    None,
                    &[],
                    Some(&c_signer),
                    chunk,
                )
                .await
                .map_err(|e| SideAppSdkError::ApiRejected {
                    status: 503,
                    body: e,
                })?;
            if !(200..300).contains(&st_c) {
                return Err(SideAppSdkError::ApiRejected {
                    status: st_c,
                    body: String::from_utf8_lossy(&b_c).to_string(),
                });
            }
        }

        let fin_path = format!("/blobs/upload/{upload_id}/complete");
        let fin_ep = format!("POST {fin_path}");
        let id_f = Arc::clone(&self.identity);
        let f_signer = move |pfs_sid: &str| id_f.sign_pfs_headers(pfs_sid, &fin_ep, b"");
        let (st_f, b_f) = self
            .transport
            .request_bytes_pinned(
                &pinned_ep,
                Method::POST,
                &fin_path,
                None,
                &[],
                Some(&f_signer),
                b"",
            )
            .await
            .map_err(|e| SideAppSdkError::ApiRejected {
                status: 503,
                body: e,
            })?;
        if !(200..300).contains(&st_f) {
            return Err(SideAppSdkError::ApiRejected {
                status: st_f,
                body: String::from_utf8_lossy(&b_f).to_string(),
            });
        }
        serde_json::from_slice(&b_f).map_err(|e| SideAppSdkError::Serialization(e.to_string()))
    }

    /// Downloads a blob over PFS in bounded `<= 2 MiB` HTTP `Range` chunks authenticated via
    /// `Ed25519` `ServicePrincipal` headers (or via an explicit `/blobs/<id>?expires=...&sig=...`
    /// signed URL path), completing `<= 2 MiB` blobs in a single round-trip while avoiding
    /// monolithic `32 MiB` PFS response buffers on multi-chunk KYC/document blobs.
    pub async fn download_blob(
        &self,
        blob_id_or_signed_path: &str,
    ) -> Result<Vec<u8>, SideAppSdkError> {
        let (path, query_opt) = if blob_id_or_signed_path.starts_with('/') {
            match blob_id_or_signed_path.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q.to_string())),
                None => (blob_id_or_signed_path.to_string(), None),
            }
        } else {
            (format!("/blobs/{blob_id_or_signed_path}"), None)
        };

        let mut assembled = Vec::new();
        let mut next_start: u64 = 0;
        let mut pinned_ep: Option<String> = None;

        loop {
            let range_end = next_start + BLOB_DOWNLOAD_RANGE_CHUNK_SIZE - 1;
            let range_hdr = format!("bytes={next_start}-{range_end}");
            let (status, chunk_bytes, content_range_opt, served_ep) = if query_opt.is_some() {
                self.transport
                    .request_range_chunk_with_signer(
                        pinned_ep.as_deref(),
                        &path,
                        query_opt.as_deref(),
                        &range_hdr,
                        None,
                    )
                    .await
                    .map_err(|e| SideAppSdkError::ApiRejected {
                        status: 503,
                        body: e,
                    })?
            } else {
                let ep_id = format!("GET {path}");
                let id_ref = Arc::clone(&self.identity);
                let signer =
                    move |pfs_sid: &str| id_ref.sign_pfs_headers(pfs_sid, &ep_id, b"");
                self.transport
                    .request_range_chunk_with_signer(
                        pinned_ep.as_deref(),
                        &path,
                        None,
                        &range_hdr,
                        Some(&signer),
                    )
                    .await
                    .map_err(|e| SideAppSdkError::ApiRejected {
                        status: 503,
                        body: e,
                    })?
            };

            if status == 200 {
                // Empty 0-byte blob or full un-ranged response
                return Ok(chunk_bytes);
            }
            if status != 206 {
                return Err(SideAppSdkError::ApiRejected {
                    status,
                    body: String::from_utf8_lossy(&chunk_bytes).to_string(),
                });
            }

            let Some((start, end, total)) = content_range_opt
                .as_deref()
                .and_then(parse_content_range_header)
            else {
                return Ok(chunk_bytes);
            };
            if start != next_start || chunk_bytes.len() as u64 != (end - start + 1) {
                return Err(SideAppSdkError::Serialization(format!(
                    "Malformed Content-Range slice on {path}: start={start} end={end} got_len={}",
                    chunk_bytes.len()
                )));
            }
            if assembled.is_empty() {
                assembled.reserve(total as usize);
            }
            assembled.extend_from_slice(&chunk_bytes);
            if end + 1 >= total {
                return Ok(assembled);
            }
            next_start = end + 1;
            pinned_ep = Some(served_ep);
        }
    }

    /// Requests a consensus-audited `@e2ee` decryption grant (`POST /service/v1/e2ee/decrypt-grant`),
    /// unwraps the role & user scope `X25519` keyboxes locally in RAM, zeroizes transient keys,
    /// and decrypts the `HWP1` zero-knowledge column!
    pub async fn decrypt_e2ee_column(
        &self,
        target_principal_id: &str,
        scope: &str,
        reason: &str,
        sql_table: &str,
        column: &str,
        ciphertext_envelope: &str,
    ) -> Result<String, SideAppSdkError> {
        let payload = serde_json::json!({
            "target_principal_id": target_principal_id,
            "scope": scope,
            "reason": reason,
        });
        let grant_json = self
            .call_endpoint_json(
                Method::POST,
                "/service/v1/e2ee/decrypt-grant",
                None,
                Some(&payload),
            )
            .await?;

        let key_epoch = grant_json
            .get("key_epoch")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        let role_wrapped = grant_json
            .get("role_wrapped_for_service")
            .or_else(|| grant_json.get("role_wrapped_for_admin"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SideAppSdkError::ApiRejected {
                    status: 403,
                    body: format!(
                        "No role_wrapped_for_admin keybox returned for service '{}'",
                        self.identity.service_id()
                    ),
                }
            })?;
        let wrapped_scope = grant_json
            .get("wrapped_scope_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SideAppSdkError::Serialization("Missing wrapped_scope_key in grant".into())
            })?;

        let mut role_secret = open_role_secret_as_admin(
            scope,
            key_epoch,
            self.identity.service_id(),
            role_wrapped,
            &self.identity.e2ee_x25519_secret,
        )
        .map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;

        let scope_res = open_user_scope_grant_with_role_secret(
            target_principal_id,
            scope,
            key_epoch,
            wrapped_scope,
            &role_secret,
        );
        wipe_bytes(&mut role_secret);
        let mut scope_key = scope_res.map_err(|e| SideAppSdkError::Serialization(e.to_string()))?;

        let plain_res = decrypt_scoped_column_str_with_scope_key(
            &scope_key,
            target_principal_id,
            sql_table,
            column,
            ciphertext_envelope,
        );
        wipe_bytes(&mut scope_key);
        plain_res.map_err(|e| SideAppSdkError::Serialization(e.to_string()))
    }
}
