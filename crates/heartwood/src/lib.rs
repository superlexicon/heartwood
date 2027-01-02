//! Heartwood High-Level `HeartwoodApp` Builder Framework for `5+` Node BFT Core APIs.

pub mod acme;
pub mod autoscale;
pub mod envelope;
pub mod genesis;
pub mod hws_runtime;
pub mod multi_app;
pub mod security;
pub mod service_api;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Json, Router};
use heartwood_bft::{
    AckMode, ClusterStatusSnapshot, ConsensusError, InclusionReceipt, MysticetiConfig,
    MysticetiNode, PeerNode,
};
use heartwood_blobs::{BlobUploadAuthenticator, BlobVault, LocalChunkStore, blob_router};
use heartwood_gateway::{CapabilityClaims, CapabilityTokenAuthority, SideAppGateway};
use heartwood_mesh::{NodeMtlsIdentity, PlatformRootCa, TonicMtlsMesh};
use parking_lot::RwLock;
use heartwood_storage::{
    ChangeEvent, CmdOutcome, CmdPayload, HeartwoodDatabase, HistoryArchiveSegment, RejectCode,
    StateMachineCmd,
};
use thiserror::Error;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio_stream::Stream;
use uuid::Uuid;

pub use heartwood_bft::{
    AccountFreezeCert, AckMode as WriteAckMode, AutoscaleLeaseCert, CertifiedSuperadminSpec,
    DeployHostedAppCert, DestructiveDdlCert, GovernanceAuthority, HostedAppLifecycleCert,
    HostedAppLifecycleOp, KeyResetCert, NodeRole, NodeSigningIdentity, PeerNode as ClusterPeer,
    PublishHostedAppStaticBundleCert, RevokeAdminAccountCert, RevokeServiceAccountCert,
    RollbackCert, RollbackMultisigPolicy, RotateNodeDekCert, RotateSuperadminsCert,
    RuntimePolicyCert, ServiceAccessMode, UpgradeHostedAppSchemaCert, UpsertAdminAccountCert,
    UpsertAdminRoleCert, UpsertServiceAccountCert, UpsertServiceRoleCert, app_scoped_platform_id,
    canonical_account_freeze_bytes, canonical_admin_account_pop_bytes,
    canonical_app_superadmin_pop_bytes, canonical_deploy_hosted_app_bytes,
    canonical_hosted_app_lifecycle_bytes, canonical_publish_hosted_app_static_bundle_bytes,
    canonical_revoke_admin_account_bytes, canonical_revoke_service_account_bytes,
    canonical_rollback_cert_bytes, canonical_service_account_pop_bytes,
    canonical_upgrade_hosted_app_schema_bytes, canonical_upsert_admin_account_bytes,
    canonical_upsert_admin_role_bytes, canonical_upsert_service_account_bytes,
    canonical_upsert_service_role_bytes, encode_multisig_approvals,
    validate_multi_provider_diversity,
};
pub use multi_app::{
    HDR_APP_ID, HDR_ASSET_BLAKE3, HostedAppInstance, MultiAppPlatformManager,
    derive_hosted_app_sub_dek,
};
pub use acme::{
    AcmeClusterOptions, DEFAULT_EC2_IMDS_ENDPOINT, DEFAULT_ROUTE53_ENDPOINT,
    LETS_ENCRYPT_PROD_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY, Route53CredentialsMode,
    Route53Dns01Config, base64url_decode, base64url_encode, compute_acme_backoff_delay,
    parse_x509_der_validity_ms, parse_x509_pem_validity_ms, seal_cluster_tls_bundle,
    unseal_and_apply_tls_bundle_for_node,
};
pub use autoscale::{
    AdvertisedElasticReplica, AutoscaleClusterOptions, ElasticReplicaBootParams, ReplicaLauncherFn,
    StandbyAgentConfig, StandbyAgentHandle, StandbyAgentStatus, spawn_standby_host_agent,
    zero_wipe_and_remove_dir,
};
pub use heartwood_mesh::AdminClientMtlsIdentity as SuperadminMtlsIdentity;
pub use envelope::{
    ClientPfsSession, DynamicTlsCertResolver, EncryptedClientRequest, HDR_ENC_QUERY,
    HDR_ENVELOPE_AUTH, HDR_ENVELOPE_NONCE, HDR_ENVELOPE_SSE, HDR_ENVELOPE_TICKET,
    HandshakeRequest, HandshakeResponse, PFS_TICKET_EPOCH_DURATION_MS, PfsEnvelopeState,
    SignedNodeTicketPubkey,
};
pub use heartwood_schema::HDR_PFS_SESSION_BIND;
pub use heartwood_blobs::{
    DEFAULT_MAX_BLOB_SIZE_BYTES, DEFAULT_STAGED_BLOB_TTL, MAX_ALLOWED_BLOB_CAP_BYTES,
};
pub use heartwood_btree::{BlobManifestRef, BlobValue, DataType, Value};
pub use heartwood_gateway::CapabilityClaims as SideAppClaims;
pub use heartwood_sql::{QueryResultSet, SqlParams};
pub use heartwood_schema;
pub use heartwood_storage::{
    AcmeChallengeKind, AcmeChallengeRecord, AdminAccountRecord, AdminRoleRecord, AutoscaleAction,
    AutoscaleLeaseRecord, AutoscalePolicyConfig, ChangeEvent as EventDoc,
    DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS, DEFAULT_PLATFORM_TLS_SLOT, DecryptionAuditRecord,
    NodeLoadSample, PersistedAutoscaleState, PersistedClusterTlsBundle, PersistedHostedAppRecord,
    PrincipalScopeGrantRecord, RejectCode as DomainRejectCode, SecurityThreatRecord,
    StandbyHostSpec, StaticAssetEntry, StaticWebBundleManifest, ThreatEnforcementAction,
};
pub use genesis::{
    ClusterGenesisConfig, GenesisDurability, GenesisError, GenesisGovernance, GenesisNetwork,
    GenesisRetention, SecurityProfile, SuperadminEntry, canonical_superadmin_pop_bytes,
};
pub use hws_runtime::{HwsRuntime, HwsRustHandler, VerifiedPrincipal};
pub use security::{
    BftRollbackCertVerifier, HDR_NODE_DRAINING, HDR_NODE_LOAD_PCT, HDR_POW_CHALLENGE,
    HDR_POW_SOLUTION, HDR_TOPOLOGY_EPOCH, HttpSecurityState, solve_blake3_pow_challenge,
    verify_signed_admin_headers,
};

/// Tunable read consistency modes across load-balanced `x` API nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    /// Immediate `< 10 us` wait-free CoW `SnapshotView` read on whichever API node received the request.
    LocalFast,
    /// Waits until this node has applied at least `min_lsn` (Read-Your-Own-Writes across load-balanced nodes!).
    SessionCausal(u64),
    /// Confirms global BFT linearizability via `(f + 1)`-th quorum head LSN barrier.
    Linearizable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub lsn: u64,
    pub rows_affected: u64,
    #[serde(default)]
    pub returning: Option<QueryResultSet>,
}

impl WriteReceipt {
    pub fn returning_json_rows(&self) -> Vec<serde_json::Value> {
        self.returning
            .as_ref()
            .map(QueryResultSet::to_json_rows)
            .unwrap_or_default()
    }
}

use serde::{Deserialize, Serialize};

#[derive(Debug, Error)]
pub enum FrameworkError {
    #[error("Unique constraint violation: {0}")]
    UniqueConflict(String),
    #[error("Foreign key violation: {0}")]
    ForeignKeyConflict(String),
    #[error("Concurrent write conflict: {0}")]
    WriteConflict(String),
    #[error("LEDGER / invariant violation: {0}")]
    InvariantFailed(String),
    #[error("Forbidden schema or WORM immutability operation: {0}")]
    ForbiddenMutation(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Invalid request or SQL: {0}")]
    BadRequest(String),
    #[error("Cluster BFT quorum unavailable: {0}")]
    Unavailable(String),
}

impl FrameworkError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::UniqueConflict(_) | Self::ForeignKeyConflict(_) | Self::WriteConflict(_) => {
                StatusCode::CONFLICT
            }
            Self::InvariantFailed(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::ForbiddenMutation(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl IntoResponse for FrameworkError {
    fn into_response(self) -> axum::response::Response {
        let code = self.status_code();
        (code, Json(serde_json::json!({ "error": self.to_string() }))).into_response()
    }
}

/// Shared application handle injected into every `axum` route handler across all `5+` BFT Core API nodes.
#[derive(Clone)]
pub struct AppContext {
    platform_name: String,
    scoped_app_id: Option<String>,
    app_db_override: Option<HeartwoodDatabase>,
    bft: Arc<MysticetiNode>,
    blobs: BlobVault,
    gateway: SideAppGateway,
}

impl AppContext {
    pub fn for_hosted_app(&self, app_id: String, app_db: HeartwoodDatabase) -> Self {
        Self {
            platform_name: self.platform_name.clone(),
            scoped_app_id: Some(app_id),
            app_db_override: Some(app_db),
            bft: Arc::clone(&self.bft),
            blobs: self.blobs.clone(),
            gateway: self.gateway.clone(),
        }
    }

    pub fn scoped_app_id(&self) -> Option<&str> {
        self.scoped_app_id.as_deref()
    }

    pub fn check_gov_nonce_scope(&self, nonce: &str) -> Result<(), String> {
        match &self.scoped_app_id {
            Some(app_id) => {
                let prefix = format!("app:{app_id}:");
                if !nonce.starts_with(&prefix) {
                    return Err(format!(
                        "Cross-app governance replay rejected: cert nonce for app '{app_id}' must start with '{prefix}'"
                    ));
                }
                Ok(())
            }
            None => {
                if nonce.starts_with("app:") {
                    return Err(
                        "Hosted-app governance certificate cannot be replayed on Tier-1 Platform governance"
                            .into(),
                    );
                }
                Ok(())
            }
        }
    }

    pub async fn submit_scoped_cmd(
        &self,
        cmd: StateMachineCmd,
    ) -> Result<CmdOutcome, ConsensusError> {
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

    pub fn platform_name(&self) -> &str {
        &self.platform_name
    }

    pub fn node_id(&self) -> u64 {
        self.bft.node_id()
    }

    pub fn new_uuid_v7(&self) -> Uuid {
        Uuid::now_v7()
    }

    pub fn cluster_status(&self) -> ClusterStatusSnapshot {
        self.bft.status()
    }

    pub fn blobs(&self) -> &BlobVault {
        &self.blobs
    }

    pub fn db(&self) -> &HeartwoodDatabase {
        self.app_db_override
            .as_ref()
            .unwrap_or_else(|| self.bft.db())
    }

    /// Issues a scoped capability token for a stateless Side App connecting to this Heartwood cluster.
    pub fn issue_sideapp_token(
        &self,
        service_name: &str,
        scopes: Vec<String>,
        ttl_secs: u64,
    ) -> String {
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + ttl_secs;
        self.gateway.auth().issue_token(&CapabilityClaims {
            service_name: service_name.to_string(),
            scopes,
            exp_unix_secs: exp,
        })
    }

    /// Executes a deterministic SQL mutation (`AckMode::Executed`, `1.5 RTT`) directly from this peer!
    pub async fn sql_write(
        &self,
        sql: &str,
        params: SqlParams,
    ) -> Result<WriteReceipt, FrameworkError> {
        self.sql_write_idempotent(Uuid::now_v7().to_string(), sql, params, None)
            .await
    }

    pub async fn sql_write_cas(
        &self,
        sql: &str,
        params: SqlParams,
        base_read_lsn: u64,
    ) -> Result<WriteReceipt, FrameworkError> {
        self.sql_write_idempotent(
            Uuid::now_v7().to_string(),
            sql,
            params,
            Some(base_read_lsn),
        )
        .await
    }

    pub async fn sql_write_idempotent(
        &self,
        idempotency_key: String,
        sql: &str,
        params: SqlParams,
        base_read_lsn: Option<u64>,
    ) -> Result<WriteReceipt, FrameworkError> {
        let outcome = self
            .submit_scoped_cmd(StateMachineCmd {
                idempotency_key,
                payload: CmdPayload::SqlMutation {
                    sql: sql.to_string(),
                    params,
                    base_read_lsn,
                },
            })
            .await
            .map_err(map_consensus_err)?;

        match outcome {
            CmdOutcome::SqlOk {
                lsn,
                rows_affected,
                returning,
            } => Ok(WriteReceipt {
                lsn,
                rows_affected,
                returning,
            }),
            CmdOutcome::Rejected { code, message } => Err(map_reject(code, message)),
            _ => Err(FrameworkError::BadRequest("Unexpected outcome".into())),
        }
    }

    /// Fast `1.0 RTT` (`2` message delays) Guaranteed-Inclusion write receipt!
    pub async fn sql_write_guaranteed_inclusion(
        &self,
        idempotency_key: String,
        sql: &str,
        params: SqlParams,
    ) -> Result<InclusionReceipt, FrameworkError> {
        self.bft
            .submit_write_guaranteed_inclusion(StateMachineCmd {
                idempotency_key,
                payload: CmdPayload::SqlMutation {
                    sql: sql.to_string(),
                    params,
                    base_read_lsn: None,
                },
            })
            .await
            .map_err(map_consensus_err)
    }

    /// Executes a wait-free CoW `SnapshotView` SQL `SELECT` locally using the chosen `ReadMode`.
    pub async fn sql_query(
        &self,
        sql: &str,
        params: SqlParams,
        mode: ReadMode,
    ) -> Result<(u64, QueryResultSet), FrameworkError> {
        match mode {
            ReadMode::LocalFast => {}
            ReadMode::SessionCausal(min_lsn) => {
                self.db()
                    .wait_for_lsn(min_lsn, Duration::from_secs(3))
                    .await
                    .map_err(|e| FrameworkError::Unavailable(e.to_string()))?;
            }
            ReadMode::Linearizable => {
                self.bft
                    .ensure_linearizable_lsn()
                    .await
                    .map_err(map_consensus_err)?;
            }
        }
        self.db()
            .query_sql_async(sql, &params)
            .await
            .map_err(|e| FrameworkError::BadRequest(e.to_string()))
    }

    /// Streams a large binary (`> 2 KiB` to multi-GB) into the encrypted Quorum `BlobVault`
    /// *outside* the consensus DAG, returning a `BlobManifestRef` ready to bind directly to any SQL `BLOB` column!
    pub async fn upload_blob(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> Result<BlobManifestRef, FrameworkError> {
        self.blobs
            .upload_blob(mime_type, data)
            .await
            .map_err(|e| FrameworkError::Unavailable(e.to_string()))
    }

    pub async fn read_blob_by_id(
        &self,
        blob_id: &str,
    ) -> Result<(BlobManifestRef, Vec<u8>), FrameworkError> {
        self.blobs.read_blob_by_id(blob_id).await.map_err(|e| match e {
            heartwood_blobs::BlobVaultError::NotFound(id) => FrameworkError::NotFound(id),
            other => FrameworkError::Unavailable(other.to_string()),
        })
    }

    pub fn signed_blob_url(&self, public_http_base: &str, blob_id: &str, ttl_ms: u64) -> String {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.blobs
            .sign_download_url(public_http_base, blob_id, now_ms.saturating_add(ttl_ms))
    }

    /// Triggers consensus-coordinated `HOT -> 7-YEAR WORM ARCHIVE` rollover for expired history rows!
    pub async fn archive_expired_history(
        &self,
        current_hlc_ts: u64,
    ) -> Result<Vec<HistoryArchiveSegment>, FrameworkError> {
        let prepared = self
            .db()
            .prepare_worm_archive_commands(current_hlc_ts)
            .await
            .map_err(|e| FrameworkError::Unavailable(e.to_string()))?;
        let mut archived = Vec::with_capacity(prepared.len());
        for (seg, cmd) in prepared {
            let _ = self
                .submit_scoped_cmd(cmd)
                .await
                .map_err(map_consensus_err)?;
            archived.push(seg);
        }
        Ok(archived)
    }

    pub async fn nosql_put(
        &self,
        collection: &str,
        doc_id: impl Into<String>,
        document: serde_json::Value,
    ) -> Result<(u64, String), FrameworkError> {
        let doc_id = doc_id.into();
        let outcome = self
            .submit_scoped_cmd(StateMachineCmd {
                idempotency_key: Uuid::now_v7().to_string(),
                payload: CmdPayload::NoSqlPut {
                    collection: collection.to_string(),
                    doc_id: doc_id.clone(),
                    document,
                    overwrite: true,
                },
            })
            .await
            .map_err(map_consensus_err)?;

        match outcome {
            CmdOutcome::DocOk { lsn, doc_id } => Ok((lsn, doc_id)),
            CmdOutcome::Rejected { code, message } => Err(map_reject(code, message)),
            _ => Err(FrameworkError::BadRequest("Unexpected outcome".into())),
        }
    }

    pub async fn nosql_get(
        &self,
        collection: &str,
        doc_id: &str,
        mode: ReadMode,
    ) -> Result<Option<serde_json::Value>, FrameworkError> {
        if let ReadMode::SessionCausal(min_lsn) = mode {
            let _ = self
                .db()
                .wait_for_lsn(min_lsn, Duration::from_secs(2))
                .await;
        } else if mode == ReadMode::Linearizable {
            self.bft
                .ensure_linearizable_lsn()
                .await
                .map_err(map_consensus_err)?;
        }
        let (_, doc) = self
            .db()
            .get_nosql_doc(collection, doc_id)
            .map_err(|e| FrameworkError::BadRequest(e.to_string()))?;
        Ok(doc)
    }

    pub fn watch_changes(
        &self,
        target: Option<String>,
        since_lsn: u64,
    ) -> Result<Pin<Box<dyn Stream<Item = ChangeEvent> + Send>>, FrameworkError> {
        self.watch_changes_filtered(target, since_lsn, None)
    }

    pub fn watch_changes_filtered(
        &self,
        target: Option<String>,
        since_lsn: u64,
        filter_sql: Option<&str>,
    ) -> Result<Pin<Box<dyn Stream<Item = ChangeEvent> + Send>>, FrameworkError> {
        self.db()
            .watch_changes_filtered(target, since_lsn, filter_sql)
            .map_err(|e| FrameworkError::BadRequest(e.to_string()))
    }
}

/// Configuration for booting one node of a `5+` node `HeartwoodApp` BFT cluster.
#[derive(Debug, Clone)]
pub struct NodeRuntimeConfig {
    pub node_id: u64,
    pub http_listen: SocketAddr,
    pub mesh_listen: SocketAddr,
    pub advertise_http: String,
    pub advertise_mesh: String,
    pub data_dir: PathBuf,
    pub bootstrap_members: Vec<PeerNode>,
    pub join_seed_mesh: Option<String>,
    pub identity: NodeMtlsIdentity,
    pub platform_secret: String,
    pub require_signed_blob_urls: bool,
    /// Optional per-node isolated `Ed25519` 32-byte seed file (`0600` perms on Unix).
    /// When `Some`, no two validators share private signing key derivation material.
    pub ed25519_key_file: Option<PathBuf>,
    /// Optional `GovernanceAuthority` Ed25519 root public key enforcing signed `UpsertPeer` / `RemovePeer`.
    pub governance_admin_pubkey: Option<[u8; 32]>,
    /// Optional `GovernanceAuthority` signature authorizing this node when `join_seed_mesh` is used.
    pub join_governance_sig: Vec<u8>,
    /// Optional local 32-byte `ChaCha20-Poly1305` DEK encrypting `.hwd` B+Tree pages & `redo.wal` at rest.
    pub disk_encryption_key: Option<[u8; 32]>,
    /// When `true`, enforces hardware group-commit `fdatasync` on both `dag.wal` and `redo.wal`
    /// before acknowledging consensus vertices or waking committed client transactions.
    /// When `false`, uses `Q`-replica RAM/OS-buffer quorum durability (`Mem-Quorum`).
    pub sync_wal: bool,
}

pub struct RunningNodeHandle {
    pub context: AppContext,
    pub bft: Arc<MysticetiNode>,
    pub http_addr: SocketAddr,
    pub mesh_addr: SocketAddr,
    sec_state: security::HttpSecurityState,
    multi_app_mgr: Arc<multi_app::MultiAppPlatformManager>,
    drain_grace_period: Duration,
    tls_resolver: Option<Arc<envelope::DynamicTlsCertResolver>>,
    acme_manual_trigger: Option<Arc<tokio::sync::Notify>>,
    ready_rx: watch::Receiver<bool>,
    http_stop: Option<oneshot::Sender<()>>,
    http_task: Option<JoinHandle<()>>,
    mesh_stop: Option<oneshot::Sender<()>>,
    mesh_task: Option<JoinHandle<()>>,
    archiver_task: Option<JoinHandle<()>>,
    threat_promoter_task: Option<JoinHandle<()>>,
    autoscale_task: Option<JoinHandle<()>>,
    tls_watch_task: Option<JoinHandle<()>>,
    acme_task: Option<JoinHandle<()>>,
}

impl RunningNodeHandle {
    pub async fn wait_ready(&mut self, timeout: Duration) -> anyhow::Result<()> {
        if *self.ready_rx.borrow() {
            return Ok(());
        }
        tokio::time::timeout(timeout, async {
            while !*self.ready_rx.borrow_and_update() {
                if self.ready_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("Timed out waiting for Heartwood bootstrap migrations"))?;
        Ok(())
    }

    pub async fn graceful_shutdown(&mut self) -> anyhow::Result<()> {
        // 1. Immediately advertise `x-hw-node-draining: 1` on both platform and virtual-hosted app
        //    responses (and `503` on `/readyz`) while keeping listeners and BFT consensus alive
        //    during `drain_grace_period` so P2C clients steer away with zero connection resets!
        self.sec_state
            .node_draining
            .store(true, Ordering::Release);
        self.multi_app_mgr.mark_all_apps_draining();
        if !self.drain_grace_period.is_zero() {
            tokio::time::sleep(self.drain_grace_period).await;
        }

        // 2. Drain remaining ready Mysticeti waves and stop consensus proposals.
        self.bft.begin_graceful_drain().await;

        // 3. Signal Axum HTTPS & Tonic mTLS mesh listeners to stop accepting new connections
        //    and finish in-flight requests cleanly.
        if let Some(tx) = self.http_stop.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.mesh_stop.take() {
            let _ = tx.send(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Some(t) = self.http_task.take() {
            t.abort();
        }
        if let Some(t) = self.mesh_task.take() {
            t.abort();
        }
        if let Some(t) = self.archiver_task.take() {
            t.abort();
        }
        if let Some(t) = self.threat_promoter_task.take() {
            t.abort();
        }
        if let Some(t) = self.autoscale_task.take() {
            t.abort();
        }
        if let Some(t) = self.acme_task.take() {
            t.abort();
        }
        if let Some(t) = self.tls_watch_task.take() {
            t.abort();
        }

        // 4. Flush clean `.hwd` + `checkpoint.manifest` checkpoints across the Platform DB and
        //    all hosted primary vaults so cold restart requires zero WAL replay.
        let _ = self.bft.db().storage().checkpoint();
        self.multi_app_mgr.checkpoint_all_vaults();
        Ok(())
    }

    pub fn set_synthetic_load_override(&self, load_pct: Option<u8>) {
        self.sec_state.set_synthetic_load_override(load_pct);
    }

    pub fn tls_resolver(&self) -> Option<&Arc<envelope::DynamicTlsCertResolver>> {
        self.tls_resolver.as_ref()
    }

    pub fn trigger_acme_renewal(&self) {
        if let Some(ref trig) = self.acme_manual_trigger {
            trig.notify_one();
        }
    }

    pub fn hard_crash_stop(&mut self) {
        self.bft.stop();
        if let Some(task) = self.acme_task.take() {
            task.abort();
        }
        if let Some(task) = self.tls_watch_task.take() {
            task.abort();
        }
        if let Some(task) = self.autoscale_task.take() {
            task.abort();
        }
        if let Some(task) = self.threat_promoter_task.take() {
            task.abort();
        }
        if let Some(task) = self.archiver_task.take() {
            task.abort();
        }
        if let Some(task) = self.mesh_task.take() {
            task.abort();
        }
        if let Some(task) = self.http_task.take() {
            task.abort();
        }
        self.mesh_stop.take();
        self.http_stop.take();
    }
}

/// Ergonomic builder for constructing a Zero-Downtime, Zero-RTO, Zero-RPO, Byzantine-Fault-Tolerant `HeartwoodApp`.
pub struct HeartwoodApp {
    platform_name: String,
    inline_migrations: Vec<String>,
    migrations_dir: Option<PathBuf>,
    default_ack_mode: AckMode,
    worm_compaction_interval: Option<Duration>,
    route_factory: Option<Box<dyn FnOnce(AppContext) -> Router + Send>>,
    hws_schema: Option<Arc<heartwood_schema::HwsCompiledSchema>>,
    hws_handlers: BTreeMap<String, HwsRustHandler>,
    rollback_policy: Option<RollbackMultisigPolicy>,
    allow_superadmin_key_reset: bool,
    public_enable_tls: bool,
    require_encrypted_payloads: bool,
    require_authenticated_blob_uploads: bool,
    enforce_multi_provider_isolation: bool,
    security_profile: SecurityProfile,
    allowed_cors_origins: Vec<String>,
    public_rate_limit_rps: Option<u32>,
    trusted_proxy_cidrs: Vec<String>,
    pow_difficulty_bits: u8,
    max_blob_size_bytes: u64,
    drain_grace_period: Duration,
    node_role: NodeRole,
    autoscale_opts: Option<AutoscaleClusterOptions>,
    acme_opts: Option<AcmeClusterOptions>,
}

pub type DistributedApp = HeartwoodApp;

impl HeartwoodApp {
    pub fn builder(platform_name: impl Into<String>) -> Self {
        Self {
            platform_name: platform_name.into(),
            inline_migrations: Vec::new(),
            migrations_dir: None,
            default_ack_mode: AckMode::Executed,
            worm_compaction_interval: Some(Duration::from_secs(60)),
            route_factory: None,
            hws_schema: None,
            hws_handlers: BTreeMap::new(),
            rollback_policy: None,
            allow_superadmin_key_reset: false,
            public_enable_tls: false,
            require_encrypted_payloads: false,
            require_authenticated_blob_uploads: false,
            enforce_multi_provider_isolation: false,
            security_profile: SecurityProfile::Standard,
            allowed_cors_origins: Vec::new(),
            public_rate_limit_rps: Some(500),
            trusted_proxy_cidrs: Vec::new(),
            pow_difficulty_bits: 14,
            max_blob_size_bytes: DEFAULT_MAX_BLOB_SIZE_BYTES,
            drain_grace_period: Duration::ZERO,
            node_role: NodeRole::CoreValidator,
            autoscale_opts: None,
            acme_opts: None,
        }
    }

    /// Configures a P2C drain advertisement window (`x-hw-node-draining: 1` + `/readyz` `503`)
    /// held open while the node continues serving in-flight requests and consensus before listener
    /// shutdown (e.g., `Duration::from_secs(2)` for zero-drop `systemctl restart` rollouts).
    pub fn drain_grace_period(mut self, grace: Duration) -> Self {
        self.drain_grace_period = grace;
        self
    }

    /// Configures built-in BFT-replicated RFC 8555 ACME v2 (`TLS-ALPN-01` + Route 53 `DNS-01`
    /// wildcards) with `X25519`-sealed `SPACE_TLS_CERTIFICATES` and zero-downtime hot-reload.
    pub fn acme_tls(mut self, opts: AcmeClusterOptions) -> Self {
        self.public_enable_tls = true;
        self.acme_opts = Some(opts);
        self
    }

    /// Configures this node's role (`CoreValidator` vs. non-voting `ElasticReplica`).
    pub fn node_role(mut self, role: NodeRole) -> Self {
        self.node_role = role;
        self
    }

    /// Enables quorum-certified (`4-of-5`) elastic autoscaling with persisted realtime
    /// `_cluster_node_telemetry` load monitoring and `(f + 1)` Byzantine trimmed-median hysteresis.
    pub fn autoscale(mut self, opts: AutoscaleClusterOptions) -> Self {
        self.autoscale_opts = Some(opts);
        self
    }

    /// Configures a new `HeartwoodApp` directly from a validated `cluster_genesis.json`.
    pub fn from_genesis(
        genesis: &ClusterGenesisConfig,
        require_pop: bool,
    ) -> Result<Self, GenesisError> {
        let policy = genesis.validate(require_pop)?;
        let mut app = Self::builder(&genesis.platform)
            .rollback_multisig_policy(policy)
            .allow_superadmin_key_reset(genesis.governance.allow_superadmin_key_reset)
            .public_enable_tls(genesis.network.public_enable_tls)
            .require_encrypted_payloads(genesis.network.require_encrypted_payloads)
            .enforce_multi_provider_isolation(genesis.network.enforce_multi_provider_isolation)
            .allowed_cors_origins(genesis.network.allowed_cors_origins.clone())
            .public_rate_limit_rps(genesis.network.public_rate_limit_rps)
            .worm_compaction_interval(Some(Duration::from_secs(
                genesis.retention.worm_compaction_interval_secs.max(1),
            )));
        if genesis.security_profile == SecurityProfile::AllOrNothing {
            app = app.all_or_nothing_security();
        }
        Ok(app)
    }

    /// Activates full-stack **All-or-Nothing** security on the Unified Single HTTPS Port:
    /// - Forces PFS `X25519 + ChaCha20-Poly1305` encrypted request/response/SSE envelopes (`403` on plaintext)
    /// - Forces Multi-Provider BFT Isolation (`<= f` validators per cloud/host failure domain)
    /// - Requires `Ed25519` (`1`-of-admin) or `M`-of-`N` (`M >= 2` superadmin) signatures on 100% of admin/ops routes
    /// - Fails closed at `start_node` if `disk_encryption_key`, `require_signed_blob_urls`, or `M`-of-`N` policy is missing!
    pub fn all_or_nothing_security(mut self) -> Self {
        self.security_profile = SecurityProfile::AllOrNothing;
        self.require_encrypted_payloads = true;
        self.require_authenticated_blob_uploads = true;
        self.enforce_multi_provider_isolation = true;
        self
    }

    /// Requires `Ed25519`-signed principal (`x-hw-principal-id`) or operational-admin (`x-hw-admin-id`)
    /// authentication (or scoped Side-App capability token) on all `/blobs` upload routes.
    pub fn require_authenticated_blob_uploads(mut self, require: bool) -> Self {
        self.require_authenticated_blob_uploads = require;
        self
    }

    /// Enforces BFT Multi-Provider / Failure-Domain Node Isolation (`<= f` validators per provider,
    /// i.e. max 1 validator per cloud/host provider in a 5-node `f = 1` BFT cluster).
    pub fn enforce_multi_provider_isolation(mut self, enforce: bool) -> Self {
        self.enforce_multi_provider_isolation = enforce;
        self
    }

    /// Rejects plaintext API/auth/SSE calls lacking a PFS `x-hw-envelope-ticket`.
    pub fn require_encrypted_payloads(mut self, require: bool) -> Self {
        self.require_encrypted_payloads = require;
        self
    }

    /// Enables native TLS 1.3 directly on the unified `http_listen` port using the node's X.509 cert.
    pub fn public_enable_tls(mut self, enable: bool) -> Self {
        self.public_enable_tls = enable;
        self
    }

    /// Opt-in flag enabling `M`-of-`N` superadmin `POST /admin/v1/keys/reset` when a user loses
    /// both `device` and `recovery` keys. Defaults to `false` (strict zero-custody).
    pub fn allow_superadmin_key_reset(mut self, allow: bool) -> Self {
        self.allow_superadmin_key_reset = allow;
        self
    }

    /// Configures an `m`-of-`n` `GovernanceAuthority` multisig policy required to authorize
    /// live compensating cluster rollbacks (`POST /admin/v1/rollback/execute`) and superadmin RBAC changes.
    pub fn rollback_multisig_policy(mut self, policy: RollbackMultisigPolicy) -> Self {
        self.rollback_policy = Some(policy);
        self
    }

    /// Explicit CORS origin allow-list. Empty (default) denies all cross-origin browser requests.
    pub fn allowed_cors_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_cors_origins = origins;
        self
    }

    /// Configures per-IP token-bucket rate limiting on the public HTTP port (`None` disables).
    /// Sensitive unauthenticated routes (`POST /auth/v1/register`, `POST /blobs/upload/init`)
    /// automatically use a tighter `1/10th` rate bucket.
    pub fn public_rate_limit_rps(mut self, rps: Option<u32>) -> Self {
        self.public_rate_limit_rps = rps;
        self
    }

    /// Explicit trusted L7 reverse-proxy CIDRs permitted to supply `X-Forwarded-For`.
    /// Empty (default) ignores `X-Forwarded-For` completely to prevent header spoofing.
    pub fn trusted_proxy_cidrs(mut self, cidrs: Vec<String>) -> Self {
        self.trusted_proxy_cidrs = cidrs;
        self
    }

    /// Configures the stateless `BLAKE3` Proof-of-Work leading-zero-bit difficulty (`8..=24`, default `14`)
    /// required on unauthenticated onboarding when an IP enters the distributed L7 Penalty Box.
    pub fn pow_difficulty_bits(mut self, bits: u8) -> Self {
        self.pow_difficulty_bits = bits.clamp(8, 24);
        self
    }

    /// Configures the hard maximum `/blobs` upload size in bytes (default `16 MiB` = `16,777,216` bytes,
    /// sized for encrypted high-res KYC document scans and selfies).
    pub fn max_blob_size_bytes(mut self, max_bytes: u64) -> Self {
        self.max_blob_size_bytes = max_bytes;
        self
    }

    /// Attaches a compiled `.hws` (Heartwood Schema) as the single source of truth for
    /// normalized SQL DDL, validated API request/response routes, pass-through `Ed25519`
    /// signed mutations, language-agnostic `GET /schema/contract.json`, and `O(1)`
    /// per-principal realtime SSE channels (`/realtime/v1/{stream}`).
    pub fn schema_hws(
        mut self,
        compiled: Arc<heartwood_schema::HwsCompiledSchema>,
    ) -> Self {
        self.inline_migrations.insert(0, compiled.ddl_sql.clone());
        self.hws_schema = Some(compiled);
        self
    }

    /// Registers a Rust escape-hatch callback referenced by `handler: rust("<name>")` in `.hws`.
    pub fn hws_handler<F, Fut>(mut self, name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(AppContext, Option<VerifiedPrincipal>, BTreeMap<String, serde_json::Value>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = Result<serde_json::Value, FrameworkError>> + Send + 'static,
    {
        self.hws_handlers.insert(
            name.into(),
            Arc::new(move |ctx, principal, req| Box::pin(handler(ctx, principal, req))),
        );
        self
    }

    pub fn default_ack_mode(mut self, mode: AckMode) -> Self {
        self.default_ack_mode = mode;
        self
    }

    /// Configures automatic background `HOT -> 7-YEAR WORM ARCHIVE` compaction interval (`None` to disable).
    pub fn worm_compaction_interval(mut self, interval: Option<Duration>) -> Self {
        self.worm_compaction_interval = interval;
        self
    }

    pub fn migration_sql(mut self, sql: impl Into<String>) -> Self {
        self.inline_migrations.push(sql.into());
        self
    }

    pub fn migrations_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.migrations_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    pub fn http_routes<F>(mut self, factory: F) -> Self
    where
        F: FnOnce(AppContext) -> Router + Send + 'static,
    {
        self.route_factory = Some(Box::new(factory));
        self
    }

    pub async fn start_node(self, mut cfg: NodeRuntimeConfig) -> anyhow::Result<RunningNodeHandle> {
        heartwood_wal::harden_process_memory();
        let _ = self.default_ack_mode;

        // Non-voting Elastic Replicas automatically generate an ephemeral RAM-only CSPRNG 32-byte DEK
        // if none was explicitly supplied, guaranteeing encrypted local staging with zero static disk secrets.
        if self.node_role == NodeRole::ElasticReplica && cfg.disk_encryption_key.is_none() {
            use ring::rand::{SecureRandom, SystemRandom};
            let rng = SystemRandom::new();
            let mut eph_dek = [0u8; 32];
            rng.fill(&mut eph_dek)
                .map_err(|_| anyhow::anyhow!("CSPRNG failed generating ephemeral replica DEK"))?;
            cfg.disk_encryption_key = Some(eph_dek);
            heartwood_wal::wipe_slice(&mut eph_dek);
        }

        // Fail-Closed All-or-Nothing Security Pre-Flight Gate!
        if self.security_profile == SecurityProfile::AllOrNothing {
            if cfg.disk_encryption_key.is_none() {
                anyhow::bail!(
                    "AllOrNothing security violation: disk_encryption_key is required to encrypt B+Tree .hwd, redo.wal, checkpoint.manifest, dag.wal, and dag_meta.json at rest"
                );
            }
            if !cfg.require_signed_blob_urls {
                anyhow::bail!(
                    "AllOrNothing security violation: require_signed_blob_urls must be true"
                );
            }
            let Some(ref pol) = self.rollback_policy else {
                anyhow::bail!(
                    "AllOrNothing security violation: M-of-N (M >= 2) superadmin multisig policy is required"
                );
            };
            if pol.threshold < 2 || pol.operator_pubkeys.len() < 2 {
                anyhow::bail!(
                    "AllOrNothing security violation: superadmin policy requires M >= 2 and N >= 2"
                );
            }
            if !self.require_encrypted_payloads {
                anyhow::bail!(
                    "AllOrNothing security violation: .require_encrypted_payloads(true) is required"
                );
            }
            if !self.require_authenticated_blob_uploads {
                anyhow::bail!(
                    "AllOrNothing security violation: .require_authenticated_blob_uploads(true) is required"
                );
            }
            if !self.enforce_multi_provider_isolation {
                anyhow::bail!(
                    "AllOrNothing security violation: .enforce_multi_provider_isolation(true) is required"
                );
            }
            if self.max_blob_size_bytes < 1024 || self.max_blob_size_bytes > MAX_ALLOWED_BLOB_CAP_BYTES {
                anyhow::bail!(
                    "AllOrNothing security violation: max_blob_size_bytes ({}) must be between 1 KiB and {} bytes (32 MiB KYC/selfie cap)",
                    self.max_blob_size_bytes,
                    MAX_ALLOWED_BLOB_CAP_BYTES
                );
            }
        }
        if self.enforce_multi_provider_isolation && cfg.join_seed_mesh.is_none() {
            validate_multi_provider_diversity(&cfg.bootstrap_members).map_err(|e| {
                anyhow::anyhow!("Multi-provider BFT isolation pre-flight failed: {e}")
            })?;
        }

        std::fs::create_dir_all(&cfg.data_dir)?;

        let secret_bytes = cfg.platform_secret.as_bytes();
        // Per-validator isolated disk encryption for `LocalChunkStore`: NEVER shared `platform_secret`!
        let chunk_store = match cfg.disk_encryption_key {
            Some(ref dek) => LocalChunkStore::open_with_node_dek(cfg.data_dir.join("blobs"), dek)?,
            None => {
                let mut per_node_seed = Vec::with_capacity(secret_bytes.len() + 8);
                per_node_seed.extend_from_slice(secret_bytes);
                per_node_seed.extend_from_slice(&cfg.node_id.to_le_bytes());
                let dev_dek =
                    blake3::derive_key("HW_BLOB_DEV_NODE_ISOLATED_DEK_V1", &per_node_seed);
                LocalChunkStore::open_with_node_dek(cfg.data_dir.join("blobs"), &dev_dek)?
            }
        };
        let mesh = TonicMtlsMesh::new(cfg.node_id, cfg.identity.clone(), chunk_store.clone());
        let blobs = BlobVault::new(
            chunk_store,
            mesh.clone(),
            secret_bytes,
            3,
            cfg.require_signed_blob_urls,
        )
        .with_max_blob_size(self.max_blob_size_bytes);
        let db = HeartwoodDatabase::open_with_vault_and_dek(
            cfg.data_dir.join("db"),
            blobs.clone(),
            cfg.disk_encryption_key,
        )?;

        let sign_id = match cfg.ed25519_key_file {
            Some(ref key_path) => {
                NodeSigningIdentity::load_or_generate_keyfile(cfg.node_id, key_path)?
            }
            None => NodeSigningIdentity::from_platform_seed(secret_bytes, cfg.node_id)?,
        };
        let mut bft_cfg = if cfg.sync_wal {
            MysticetiConfig::strict_durable(
                cfg.node_id,
                cfg.advertise_mesh.clone(),
                cfg.advertise_http.clone(),
            )
        } else {
            MysticetiConfig::fast_lan(
                cfg.node_id,
                cfg.advertise_mesh.clone(),
                cfg.advertise_http.clone(),
            )
        };
        if let Some(admin_pk) = cfg.governance_admin_pubkey {
            bft_cfg = bft_cfg.with_governance_admin_pubkey(admin_pk);
        }
        if let Some(dek) = cfg.disk_encryption_key {
            bft_cfg = bft_cfg.with_disk_encryption_key(dek);
        }
        if let Some(me) = cfg.bootstrap_members.iter().find(|m| m.node_id == cfg.node_id) {
            if !me.failure_domain.is_empty() {
                bft_cfg = bft_cfg.with_failure_domain(me.failure_domain.clone());
            }
        }
        bft_cfg = bft_cfg
            .with_node_role(self.node_role)
            .with_multi_provider_isolation(self.enforce_multi_provider_isolation)
            .with_joining_via_seed(cfg.join_seed_mesh.is_some());

        // Restore any committed live `RotateSuperadmins` / `UpdateRuntimePolicy` state from disk!
        let persisted_gov = db.persisted_governance_state().ok().flatten();
        let initial_policy = match (&persisted_gov, &self.rollback_policy) {
            (Some(pg), _) if pg.threshold >= 2 && pg.operator_pubkeys.len() >= 2 => {
                Some(RollbackMultisigPolicy {
                    threshold: pg.threshold,
                    operator_pubkeys: pg.operator_pubkeys.clone(),
                })
            }
            (_, p) => p.clone(),
        };
        let (init_cors, init_rps, init_key_reset, init_req_enc) = match &persisted_gov {
            Some(pg) if pg.policy_epoch > 0 => (
                pg.allowed_cors_origins.clone(),
                pg.public_rate_limit_rps,
                pg.allow_superadmin_key_reset,
                pg.require_encrypted_payloads || self.security_profile == SecurityProfile::AllOrNothing,
            ),
            _ => (
                self.allowed_cors_origins.clone(),
                self.public_rate_limit_rps,
                self.allow_superadmin_key_reset,
                self.require_encrypted_payloads,
            ),
        };

        if let Some(ref policy) = initial_policy {
            bft_cfg = bft_cfg.with_superadmin_multisig_policy(policy.clone());
        }
        let bft = MysticetiNode::start(
            bft_cfg,
            sign_id,
            cfg.data_dir.join("dag"),
            db,
            cfg.bootstrap_members.clone(),
            mesh.clone(),
        )?;
        mesh.bind_bft(&bft);

        let mesh_listener = tokio::net::TcpListener::bind(cfg.mesh_listen).await?;
        let bound_mesh_addr = mesh_listener.local_addr()?;
        drop(mesh_listener);
        let (mesh_stop, mesh_task) = mesh.spawn_server(bound_mesh_addr, Arc::clone(&bft)).await?;

        if let Some(ref seed) = cfg.join_seed_mesh {
            bft.join_via_seed_signed(seed, cfg.join_governance_sig.clone())
                .await?;
        }

        let cap_authority = CapabilityTokenAuthority::new(secret_bytes);
        let gateway = SideAppGateway::new(Arc::clone(&bft), cap_authority.clone());

        let ctx = AppContext {
            platform_name: self.platform_name.clone(),
            scoped_app_id: None,
            app_db_override: None,
            bft: Arc::clone(&bft),
            blobs: blobs.clone(),
            gateway: gateway.clone(),
        };

        let app_routes = match self.route_factory {
            Some(f) => f(ctx.clone()),
            None => Router::new(),
        };

        let live_policy = Arc::new(RwLock::new(initial_policy));
        let allow_key_reset_flag = Arc::new(AtomicBool::new(init_key_reset));
        let req_enc_flag = Arc::new(AtomicBool::new(init_req_enc));
        let sec_state = security::HttpSecurityState::new_with_edge_shield(
            init_cors,
            init_rps,
            secret_bytes,
            self.trusted_proxy_cidrs,
            self.pow_difficulty_bits,
        );
        let boot_now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if let Ok(persisted_threats) = bft.db().list_security_threats(boot_now_ms) {
            if !persisted_threats.is_empty() {
                sec_state.sync_replicated_threats(persisted_threats);
            }
        }
        let threat_promoter_task =
            Some(sec_state.spawn_preemptive_threat_promoter(Arc::clone(&bft)));
        let required_e2ee_scopes = self
            .hws_schema
            .as_ref()
            .map(|c| c.required_e2ee_scopes.clone())
            .unwrap_or_default();

        let (hws_rt_opt, hws_routes) = if let Some(compiled) = self.hws_schema {
            let rt = HwsRuntime::new_with_live_governance(
                compiled,
                bft.db().clone(),
                Arc::clone(&bft),
                self.hws_handlers,
                Arc::clone(&live_policy),
                Arc::clone(&allow_key_reset_flag),
            );
            let router = Arc::clone(&rt).build_router(ctx.clone());
            (Some(rt), router)
        } else {
            (None, Router::new())
        };

        let is_all_or_nothing = self.security_profile == genesis::SecurityProfile::AllOrNothing;
        let http_blobs = if self.require_authenticated_blob_uploads {
            blobs
                .clone()
                .with_upload_authenticator(Arc::new(HeartwoodBlobUploadAuthenticator {
                    db: bft.db().clone(),
                    hws_rt: hws_rt_opt,
                    cap_authority: cap_authority.clone(),
                    allow_legacy_hmac_sideapp_tokens: !is_all_or_nothing,
                }))
        } else {
            blobs.clone()
        };

        bft.db()
            .set_rollback_cert_verifier(Arc::new(BftRollbackCertVerifier {
                live_policy: Arc::clone(&live_policy),
                governance_admin_pubkey: cfg.governance_admin_pubkey,
                bft: Arc::clone(&bft),
                sec_state: sec_state.clone(),
                allow_key_reset: Arc::clone(&allow_key_reset_flag),
                require_encrypted_payloads: Arc::clone(&req_enc_flag),
                scoped_app: None,
                expected_platform_scope: None,
            }));

        let bft_health = Arc::clone(&bft);
        let bft_ready = Arc::clone(&bft);
        let sec_ready = sec_state.clone();
        let bft_status = Arc::clone(&bft);
        let bft_metrics = Arc::clone(&bft);
        let platform_metrics = self.platform_name.clone();
        let ready_flag = Arc::new(AtomicBool::new(false));
        let ready_flag_route = Arc::clone(&ready_flag);

        let pfs_state = PfsEnvelopeState::new(
            self.platform_name.clone(),
            secret_bytes,
            &cfg.identity,
            Arc::clone(&bft),
            Arc::clone(&req_enc_flag),
        );

        let tls_resolver_opt = if self.public_enable_tls {
            let res = envelope::DynamicTlsCertResolver::from_initial_identity(&cfg.identity)?;
            res.bind_runtime(bft.db().clone(), pfs_state.clone());
            // Apply all persisted/streamed BFT TLS bundles synchronously BEFORE opening the TCP listener!
            acme::sync_all_tls_bundles_for_node(&bft, &res);
            Some(res)
        } else {
            None
        };
        let autoscale_task = Some(autoscale::spawn_autoscale_daemon(
            self.platform_name.clone(),
            Arc::clone(&bft),
            sec_state.clone(),
            self.autoscale_opts.clone(),
            tls_resolver_opt.clone(),
        ));
        let acme_manual_trigger = self
            .acme_opts
            .as_ref()
            .map(|_| Arc::new(tokio::sync::Notify::new()));

        let multi_app_mgr = multi_app::MultiAppPlatformManager::new_and_restore(
            self.platform_name.clone(),
            cfg.node_id,
            cfg.data_dir.clone(),
            cfg.disk_encryption_key,
            secret_bytes.to_vec(),
            self.require_authenticated_blob_uploads,
            bft.db().clone(),
            Arc::clone(&bft),
            Arc::clone(&mesh),
            ctx.clone(),
            blobs,
            cap_authority,
            pfs_state.clone(),
            sec_state.clone(),
            Arc::clone(&live_policy),
            tls_resolver_opt.clone(),
            acme_manual_trigger.clone(),
        )?;

        let ops_router = Router::new()
            .route(
                "/cluster/status",
                get(move |headers: HeaderMap| {
                    let b = Arc::clone(&bft_status);
                    async move {
                        if let Err((st, msg)) = security::verify_signed_admin_headers(
                            b.db(),
                            "GET /cluster/status",
                            &headers,
                            b"",
                            &[],
                            &["ops:status".to_string()],
                        ) {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                        Json(b.status()).into_response()
                    }
                }),
            )
            .route(
                "/metrics",
                get(move |headers: HeaderMap| {
                    let b = Arc::clone(&bft_metrics);
                    let p = platform_metrics.clone();
                    async move {
                        if let Err((st, msg)) = security::verify_signed_admin_headers(
                            b.db(),
                            "GET /metrics",
                            &headers,
                            b"",
                            &[],
                            &["ops:metrics".to_string()],
                        ) {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                        let body = render_prometheus_metrics(&p, &b);
                        (
                            StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "text/plain; version=0.0.4; charset=utf-8",
                            )],
                            body,
                        )
                            .into_response()
                    }
                }),
            )
            .merge(security::rollback_admin_router(
                ctx.clone(),
                bft.db().clone(),
                Arc::clone(&live_policy),
                required_e2ee_scopes.clone(),
            ))
            .merge(security::key_reset_admin_router(
                ctx.clone(),
                Arc::clone(&live_policy),
                Arc::clone(&allow_key_reset_flag),
            ))
            .merge(autoscale::autoscale_admin_router(
                Arc::clone(&bft),
                bft.db().clone(),
            ))
            .merge(acme::acme_admin_router(
                Arc::clone(&bft),
                bft.db().clone(),
                tls_resolver_opt.clone(),
                acme_manual_trigger.clone(),
            ))
            .merge(multi_app_mgr.platform_apps_router());

        let sideapp_routes = if is_all_or_nothing {
            service_api::all_or_nothing_sideapp_lockdown_router()
        } else {
            gateway.http_router()
        };

        let api_routes = Router::new()
            .nest("/sideapp/v1", sideapp_routes)
            .merge(envelope::pfs_handshake_router(pfs_state.clone()))
            .merge(acme::acme_public_router(bft.db().clone()))
            .merge(autoscale::autoscale_public_router(
                self.platform_name.clone(),
                Arc::clone(&bft),
            ))
            .merge(ops_router)
            .merge(service_api::service_v1_router(
                ctx.clone(),
                bft.db().clone(),
                required_e2ee_scopes,
            ))
            .merge(hws_routes)
            .merge(app_routes)
            // Halt-free `1 MiB` JSON/API request body cap; larger files stream via `/blobs` chunks (`<= 2 MiB`/chunk)!
            .layer(DefaultBodyLimit::max(1024 * 1024));

        let full_router = Router::new()
            .route(
                "/healthz",
                get(move || {
                    let b = Arc::clone(&bft_health);
                    async move {
                        Json(serde_json::json!({
                            "ok": true,
                            "node_id": b.node_id(),
                            "applied_lsn": b.db().applied_lsn()
                        }))
                    }
                }),
            )
            .route(
                "/readyz",
                get(move || {
                    let b = Arc::clone(&bft_ready);
                    let rf = Arc::clone(&ready_flag_route);
                    let sr = sec_ready.clone();
                    async move {
                        if b.is_draining() || sr.node_draining.load(Ordering::Acquire) {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"ready": false, "draining": true})),
                            )
                        } else if !rf.load(Ordering::Acquire) {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({"ready": false, "migrating": true})),
                            )
                        } else {
                            let st = b.status();
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "ready": true,
                                    "protocol": st.protocol,
                                    "bft_active": st.bft_active,
                                    "quorum_size": st.quorum_size
                                })),
                            )
                        }
                    }
                }),
            )
            .merge(blob_router(http_blobs))
            .merge(api_routes);

        let full_router = full_router
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&multi_app_mgr),
                multi_app::virtual_host_router_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                pfs_state.clone(),
                envelope::envelope_encryption_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                sec_state.clone(),
                security::security_headers_cors_and_ratelimit,
            ));

        let (bound_http_addr, http_stop_tx, http_task) = if self.public_enable_tls {
            let resolver = tls_resolver_opt
                .clone()
                .expect("tls_resolver_opt initialized when public_enable_tls == true");
            let tls_cfg = envelope::build_dynamic_rustls_server_config(Arc::clone(&resolver), true)?;
            let tls_listener = envelope::RustlsAxumListener::bind_with_sni_tracker(
                cfg.http_listen,
                tls_cfg,
                Some(resolver),
                Some(Arc::clone(&pfs_state.active_tls_conns)),
            )
            .await?;
            let bound = axum::serve::Listener::local_addr(&tls_listener)?;
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let _ = axum::serve(
                    tls_listener.tap_io(|_| {}),
                    full_router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
            });
            (bound, stop_tx, task)
        } else {
            let http_listener = tokio::net::TcpListener::bind(cfg.http_listen).await?;
            let bound = http_listener.local_addr()?;
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let _ = axum::serve(
                    http_listener,
                    full_router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
            });
            (bound, stop_tx, task)
        };

        let mut named_migrations: Vec<(String, String)> = self
            .inline_migrations
            .into_iter()
            .enumerate()
            .map(|(idx, sql)| (format!("inline_{idx:04}"), sql))
            .collect();
        if let Some(dir) = self.migrations_dir {
            if dir.exists() {
                let mut entries: Vec<_> = std::fs::read_dir(&dir)?
                    .filter_map(Result::ok)
                    .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sql"))
                    .collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let ver = entry
                        .file_name()
                        .to_string_lossy()
                        .trim_end_matches(".sql")
                        .to_string();
                    named_migrations.push((ver, std::fs::read_to_string(entry.path())?));
                }
            }
        }

        let (ready_tx, ready_rx) = watch::channel(false);
        if self.node_role == NodeRole::ElasticReplica {
            let bft_boot = Arc::clone(&bft);
            let ready_flag_boot = Arc::clone(&ready_flag);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = bft_boot.sync_replica_to_quorum_head().await;
                ready_flag_boot.store(true, Ordering::Release);
                let _ = ready_tx.send(true);
            });
        } else if named_migrations.is_empty() || cfg.join_seed_mesh.is_some() {
            ready_flag.store(true, Ordering::Release);
            let _ = ready_tx.send(true);
        } else {
            let ctx_boot = ctx.clone();
            let bft_boot = Arc::clone(&bft);
            let ready_flag_boot = Arc::clone(&ready_flag);
            tokio::spawn(async move {
                // Brief mesh warm-up so peer mTLS listeners finish binding before round-1 DAG gossip
                tokio::time::sleep(Duration::from_millis(35)).await;

                // 1. Catch up to current cluster quorum LSN before checking/running migrations
                if let Ok(head_lsn) = bft_boot.ensure_linearizable_lsn().await {
                    let _ = bft_boot
                        .db()
                        .wait_for_lsn(head_lsn, Duration::from_secs(5))
                        .await;
                }

                // 2. Ensure replicated `_schema_migrations` registry exists
                let meta_ddl = "CREATE TABLE IF NOT EXISTS _schema_migrations (\
                    version TEXT PRIMARY KEY, \
                    blake3_hash TEXT NOT NULL, \
                    applied_lsn BIGINT NOT NULL, \
                    applied_hlc_ts BIGINT NOT NULL\
                ) WITH HISTORY;";
                let _ = ctx_boot
                    .sql_write_idempotent(
                        "migration-registry-init".into(),
                        meta_ddl,
                        SqlParams::new(),
                        None,
                    )
                    .await;

                // 3. Apply ONLY outstanding migrations in strict order using deterministic idempotency keys
                //    so simultaneous rolling restarts execute each migration EXACTLY ONCE!
                for (version, sql) in named_migrations {
                    if bft_boot.is_draining() {
                        return;
                    }
                    let hash = blake3::hash(sql.as_bytes()).to_hex().to_string();
                    let existing_hash = ctx_boot
                        .sql_query(
                            "SELECT blake3_hash FROM _schema_migrations WHERE version = $1",
                            SqlParams::new().push(&version),
                            ReadMode::LocalFast,
                        )
                        .await
                        .ok()
                        .and_then(|(_, rs)| {
                            rs.to_json_rows()
                                .first()
                                .and_then(|r| r["blake3_hash"].as_str().map(str::to_string))
                        });
                    if let Some(prev_hash) = existing_hash {
                        if prev_hash != hash {
                            tracing::error!(
                                version,
                                expected = %prev_hash,
                                got = %hash,
                                "Migration checksum mismatch detected during rolling update!"
                            );
                        }
                        continue;
                    }

                    let idemp_key = format!("migration:{version}:{}", &hash[0..16]);
                    if let Ok(rec) = ctx_boot
                        .sql_write_idempotent(idemp_key, &sql, SqlParams::new(), None)
                        .await
                    {
                        let rec_idemp = format!("migration-rec:{version}:{}", &hash[0..16]);
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as i64;
                        let _ = ctx_boot
                            .sql_write_idempotent(
                                rec_idemp,
                                "INSERT INTO _schema_migrations (version, blake3_hash, applied_lsn, applied_hlc_ts) \
                                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                                SqlParams::new()
                                    .push(&version)
                                    .push(&hash)
                                    .push(rec.lsn as i64)
                                    .push(now_ms),
                                None,
                            )
                            .await;
                    }
                }
                ready_flag_boot.store(true, Ordering::Release);
                let _ = ready_tx.send(true);
            });
        }

        let archiver_mgr = Arc::clone(&multi_app_mgr);
        let archiver_task = self.worm_compaction_interval.map(|interval| {
            let ctx_arch = ctx.clone();
            let bft_arch = Arc::clone(&bft);
            let jitter = Duration::from_millis((cfg.node_id % 7) * 150);
            tokio::spawn(async move {
                tokio::time::sleep(interval + jitter).await;
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    if bft_arch.is_draining() {
                        break;
                    }
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    let _ = ctx_arch.archive_expired_history(now_ms).await;
                    for ts_cmd in ctx_arch.db().prepare_timeseries_retention_commands(now_ms) {
                        let _ = ctx_arch.bft.submit_write(ts_cmd).await;
                    }
                    let _ = ctx_arch.blobs().gc_expired_staged_blobs();
                    archiver_mgr.run_periodic_maintenance(now_ms).await;
                    let _ = ctx_arch.blobs().repair_local_replica_chunks().await;
                }
            })
        });

        let tls_watch_task = tls_resolver_opt
            .as_ref()
            .map(|res| acme::spawn_tls_bundle_watcher(Arc::clone(&bft), Arc::clone(res)));
        let extra_standby_recipients: Vec<(u64, [u8; 32])> = self
            .autoscale_opts
            .as_ref()
            .map(|ao| {
                ao.standby_hosts
                    .iter()
                    .map(|sh| (sh.replica_node_id, sh.replica_ed25519_pubkey))
                    .collect()
            })
            .unwrap_or_default();
        let acme_task = match (self.acme_opts, acme_manual_trigger.clone()) {
            (Some(a_opts), Some(trig)) => Some(acme::spawn_acme_daemon(
                Arc::clone(&bft),
                a_opts,
                extra_standby_recipients,
                trig,
            )),
            _ => None,
        };

        Ok(RunningNodeHandle {
            context: ctx,
            bft,
            http_addr: bound_http_addr,
            mesh_addr: bound_mesh_addr,
            sec_state,
            multi_app_mgr,
            drain_grace_period: self.drain_grace_period,
            tls_resolver: tls_resolver_opt,
            acme_manual_trigger,
            ready_rx,
            http_stop: Some(http_stop_tx),
            http_task: Some(http_task),
            mesh_stop: Some(mesh_stop),
            mesh_task: Some(mesh_task),
            archiver_task,
            threat_promoter_task,
            autoscale_task,
            tls_watch_task,
            acme_task,
        })
    }

    pub async fn run_until_signal(self, cfg: NodeRuntimeConfig) -> anyhow::Result<()> {
        let mut handle = self.start_node(cfg).await?;
        handle.wait_ready(Duration::from_secs(30)).await?;
        tracing::info!(
            node_id = handle.context.node_id(),
            http = %handle.http_addr,
            mesh = %handle.mesh_addr,
            "HeartwoodApp BFT node online"
        );
        let sig_name = wait_for_shutdown_signal().await?;
        tracing::info!(
            node_id = handle.context.node_id(),
            signal = sig_name,
            drain_grace_ms = handle.drain_grace_period.as_millis() as u64,
            "Received shutdown signal; advertising x-hw-node-draining: 1 and draining cleanly..."
        );
        handle.graceful_shutdown().await
    }
}

/// Awaits either `SIGINT` (`Ctrl+C`) or Unix `SIGTERM` (`systemctl stop` / `systemctl restart` /
/// container stop) so production validator daemons drain P2C traffic and flush checkpoints cleanly.
pub async fn wait_for_shutdown_signal() -> anyhow::Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = sigterm.recv() => Ok("SIGTERM"),
            _ = sigint.recv() => Ok("SIGINT"),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok("SIGINT")
    }
}

pub fn generate_demo_ca(platform_name: &str) -> anyhow::Result<PlatformRootCa> {
    PlatformRootCa::generate(platform_name)
}

pub fn derive_cluster_peer(
    platform_secret: &str,
    node_id: u64,
    mesh_addr: impl Into<String>,
    http_addr: impl Into<String>,
) -> PeerNode {
    PeerNode {
        node_id,
        mesh_addr: mesh_addr.into(),
        http_addr: http_addr.into(),
        ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(platform_secret.as_bytes(), node_id),
        failure_domain: format!("provider-{node_id}"),
    }
}

fn map_consensus_err(e: ConsensusError) -> FrameworkError {
    FrameworkError::Unavailable(e.to_string())
}

fn render_prometheus_metrics(platform: &str, bft: &MysticetiNode) -> String {
    let st = bft.status();
    let db = bft.db();
    let bft_flag = u8::from(st.bft_active);
    let enc_flag = u8::from(db.storage().is_encrypted());
    let plan_cache_len = db.prepared_cache_len();
    let idemp_cnt = db.idempotency_cache_count().unwrap_or(0);
    let nosql_ring_cnt = db.nosql_event_ring_count().unwrap_or(0);

    format!(
        "# HELP heartwood_node_info Heartwood node identity metadata.\n\
         # TYPE heartwood_node_info gauge\n\
         heartwood_node_info{{platform=\"{platform}\",node_id=\"{}\"}} 1\n\
         # HELP heartwood_bft_active 1 when Mysticeti-BFT quorum mode (N >= 4) is active.\n\
         # TYPE heartwood_bft_active gauge\n\
         heartwood_bft_active {bft_flag}\n\
         # HELP heartwood_bft_quorum_size Active BFT/CFT quorum threshold Q.\n\
         # TYPE heartwood_bft_quorum_size gauge\n\
         heartwood_bft_quorum_size {}\n\
         # HELP heartwood_bft_max_byzantine_faults Maximum tolerated Byzantine/crash faults f.\n\
         # TYPE heartwood_bft_max_byzantine_faults gauge\n\
         heartwood_bft_max_byzantine_faults {}\n\
         # HELP heartwood_bft_current_dag_round Highest active causal DAG round.\n\
         # TYPE heartwood_bft_current_dag_round gauge\n\
         heartwood_bft_current_dag_round {}\n\
         # HELP heartwood_bft_committed_wave_lsn Highest finalized Mysticeti wave LSN.\n\
         # TYPE heartwood_bft_committed_wave_lsn counter\n\
         heartwood_bft_committed_wave_lsn {}\n\
         # HELP heartwood_bft_applied_lsn Highest CoW MVCC wave LSN applied to local storage.\n\
         # TYPE heartwood_bft_applied_lsn counter\n\
         heartwood_bft_applied_lsn {}\n\
         # HELP heartwood_bft_pruned_through_round Highest DAG round garbage-collected from RAM and dag.wal.\n\
         # TYPE heartwood_bft_pruned_through_round counter\n\
         heartwood_bft_pruned_through_round {}\n\
         # HELP heartwood_bft_retained_dag_vertices Active unpruned DAG vertices in memory.\n\
         # TYPE heartwood_bft_retained_dag_vertices gauge\n\
         heartwood_bft_retained_dag_vertices {}\n\
         # HELP heartwood_bft_detected_equivocations_total Double-signed Byzantine equivocations detected.\n\
         # TYPE heartwood_bft_detected_equivocations_total counter\n\
         heartwood_bft_detected_equivocations_total {}\n\
         # HELP heartwood_bft_rejected_forged_signatures_total Forged Ed25519 vertex or governance signatures rejected.\n\
         # TYPE heartwood_bft_rejected_forged_signatures_total counter\n\
         heartwood_bft_rejected_forged_signatures_total {}\n\
         # HELP heartwood_bft_quarantined_validators Count of slashed/quarantined Byzantine validators.\n\
         # TYPE heartwood_bft_quarantined_validators gauge\n\
         heartwood_bft_quarantined_validators {}\n\
         # HELP heartwood_bft_snapshot_fast_forwards_total Automatic BFT (f+1)-verified chunked snapshot catch-ups.\n\
         # TYPE heartwood_bft_snapshot_fast_forwards_total counter\n\
         heartwood_bft_snapshot_fast_forwards_total {}\n\
         # HELP heartwood_sql_prepared_plan_cache_entries Cached prepared SQL AST plans.\n\
         # TYPE heartwood_sql_prepared_plan_cache_entries gauge\n\
         heartwood_sql_prepared_plan_cache_entries {plan_cache_len}\n\
         # HELP heartwood_storage_idempotency_cache_entries Live transaction idempotency entries.\n\
         # TYPE heartwood_storage_idempotency_cache_entries gauge\n\
         heartwood_storage_idempotency_cache_entries {idemp_cnt}\n\
         # HELP heartwood_storage_nosql_event_ring_entries Retained NoSQL changefeed ring entries.\n\
         # TYPE heartwood_storage_nosql_event_ring_entries gauge\n\
         heartwood_storage_nosql_event_ring_entries {nosql_ring_cnt}\n\
         # HELP heartwood_storage_encrypted_at_rest 1 when ChaCha20-Poly1305 page & WAL encryption at rest is enabled.\n\
         # TYPE heartwood_storage_encrypted_at_rest gauge\n\
         heartwood_storage_encrypted_at_rest {enc_flag}\n",
        st.node_id,
        st.quorum_size,
        st.max_byzantine_faults,
        st.current_dag_round,
        st.committed_wave_lsn,
        st.applied_lsn,
        st.pruned_through_round,
        st.retained_dag_vertices,
        st.detected_equivocations,
        st.rejected_forged_signatures,
        st.quarantined_nodes.len(),
        st.snapshot_fast_forwards,
    )
}

pub(crate) struct HeartwoodBlobUploadAuthenticator {
    pub(crate) db: HeartwoodDatabase,
    pub(crate) hws_rt: Option<Arc<hws_runtime::HwsRuntime>>,
    pub(crate) cap_authority: CapabilityTokenAuthority,
    pub(crate) allow_legacy_hmac_sideapp_tokens: bool,
}

impl BlobUploadAuthenticator for HeartwoodBlobUploadAuthenticator {
    fn authenticate_upload<'a>(
        &'a self,
        endpoint_id: &'a str,
        headers: &'a HeaderMap,
        sign_bytes: &'a [u8],
    ) -> heartwood_blobs::BoxChunkFuture<'a, Result<String, (StatusCode, String)>> {
        Box::pin(async move {
            // 1. `Ed25519`-signed `.hws` Principal (`x-hw-principal-id`)
            if headers.contains_key("x-hw-principal-id") {
                let Some(ref rt) = self.hws_rt else {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        "No .hws principal schema configured for principal blob uploads".into(),
                    ));
                };
                let pid = rt
                    .authenticate_principal_upload(endpoint_id, headers, sign_bytes)
                    .await?;
                return Ok(format!("principal:{pid}"));
            }

            // 2a. `Ed25519`-signed Human Operational / Superadmin (`x-hw-admin-id`)
            if headers.contains_key("x-hw-admin-id") {
                let (admin, _, _, _) = security::verify_signed_admin_headers(
                    &self.db,
                    endpoint_id,
                    headers,
                    sign_bytes,
                    &[],
                    &[],
                )?;
                let roles_map = self.db.cached_admin_roles();
                let allowed = admin.is_superadmin()
                    || admin.has_permission(&roles_map, "blobs:write")
                    || admin
                        .roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case("kyc_admin"));
                if !allowed {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Admin '{}' lacks 'blobs:write' permission for /blobs upload",
                            admin.admin_id
                        ),
                    ));
                }
                return Ok(format!("admin:{}", admin.admin_id));
            }

            // 2b. `Ed25519`-signed Machine Side-App `ServicePrincipal` (`x-hw-service-id`)
            if headers.contains_key(security::HDR_SERVICE_ID) {
                let (svc, _, _, _) = security::verify_signed_service_headers(
                    &self.db,
                    endpoint_id,
                    headers,
                    sign_bytes,
                    Some(true),
                    &[],
                    &["blobs:write".to_string()],
                )?;
                return Ok(format!("service:{}", svc.service_id));
            }

            // 3. Legacy Scoped Side-App Capability Bearer Token (`Authorization: Bearer <token>`)
            //    STRICTLY FORBIDDEN under `SecurityProfile::AllOrNothing` and on virtual-hosted apps!
            if let Some(authz) = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                if !self.allow_legacy_hmac_sideapp_tokens {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "Legacy symmetric-HMAC Side-App capability tokens are disabled under AllOrNothing security; sign /blobs uploads with Ed25519 service headers (x-hw-service-id)".into(),
                    ));
                }
                let claims = self
                    .cap_authority
                    .verify_token(authz)
                    .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
                if !claims.allows("blobs", "write") {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Side-App '{}' lacks 'blobs:write' capability",
                            claims.service_name
                        ),
                    ));
                }
                return Ok(format!("sideapp:{}", claims.service_name));
            }

            Err((
                StatusCode::UNAUTHORIZED,
                "Authenticated /blobs uploads require Ed25519-signed principal/admin/service headers"
                    .into(),
            ))
        })
    }

    fn authenticate_download<'a>(
        &'a self,
        endpoint_id: &'a str,
        headers: &'a HeaderMap,
        sign_bytes: &'a [u8],
    ) -> heartwood_blobs::BoxChunkFuture<'a, Result<String, (StatusCode, String)>> {
        Box::pin(async move {
            if headers.contains_key("x-hw-principal-id") {
                let Some(ref rt) = self.hws_rt else {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        "No .hws principal schema configured for principal blob reads".into(),
                    ));
                };
                let pid = rt
                    .authenticate_principal_upload(endpoint_id, headers, sign_bytes)
                    .await?;
                return Ok(format!("principal:{pid}"));
            }

            if headers.contains_key("x-hw-admin-id") {
                let (admin, _, _, _) = security::verify_signed_admin_headers(
                    &self.db,
                    endpoint_id,
                    headers,
                    sign_bytes,
                    &[],
                    &[],
                )?;
                let roles_map = self.db.cached_admin_roles();
                let allowed = admin.is_superadmin()
                    || admin.has_permission(&roles_map, "blobs:read")
                    || admin.has_permission(&roles_map, "blobs:write")
                    || admin.has_permission(&roles_map, "kyc:read")
                    || admin
                        .roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case("kyc_admin"));
                if !allowed {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Admin '{}' lacks 'blobs:read' permission for /blobs download",
                            admin.admin_id
                        ),
                    ));
                }
                return Ok(format!("admin:{}", admin.admin_id));
            }

            if headers.contains_key(security::HDR_SERVICE_ID) {
                let (svc, _, _, _) = security::verify_signed_service_headers(
                    &self.db,
                    endpoint_id,
                    headers,
                    sign_bytes,
                    None,
                    &[],
                    &[],
                )?;
                let roles_map = self.db.cached_service_roles();
                let can_read = svc.effective_mode(&roles_map).allows_queries_and_streams()
                    || svc.has_permission(&roles_map, "blobs:read")
                    || svc.has_permission(&roles_map, "blobs:write");
                if !can_read {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "ServicePrincipal '{}' lacks query access or 'blobs:read' permission for /blobs download",
                            svc.service_id
                        ),
                    ));
                }
                return Ok(format!("service:{}", svc.service_id));
            }

            if let Some(authz) = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                if !self.allow_legacy_hmac_sideapp_tokens {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "Legacy symmetric-HMAC Side-App capability tokens are disabled under AllOrNothing security; sign /blobs downloads with Ed25519 headers".into(),
                    ));
                }
                let claims = self
                    .cap_authority
                    .verify_token(authz)
                    .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
                if !claims.allows("blobs", "read") && !claims.allows("blobs", "write") {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Side-App '{}' lacks 'blobs:read' capability",
                            claims.service_name
                        ),
                    ));
                }
                return Ok(format!("sideapp:{}", claims.service_name));
            }

            Err((
                StatusCode::UNAUTHORIZED,
                "Authenticated Ed25519 signature or signed URL is required for /blobs downloads"
                    .into(),
            ))
        })
    }
}

fn map_reject(code: RejectCode, msg: String) -> FrameworkError {
    match code {
        RejectCode::UniqueConstraint => FrameworkError::UniqueConflict(msg),
        RejectCode::ForeignKeyConstraint => FrameworkError::ForeignKeyConflict(msg),
        RejectCode::WriteConflict => FrameworkError::WriteConflict(msg),
        RejectCode::AssertionFailed | RejectCode::LedgerBoundViolation => {
            FrameworkError::InvariantFailed(msg)
        }
        RejectCode::IllegalBlindOverwrite
        | RejectCode::ImmutableHistoryTable
        | RejectCode::WormRetentionLocked
        | RejectCode::Unauthorized => FrameworkError::ForbiddenMutation(msg),
        RejectCode::NotFound => FrameworkError::NotFound(msg),
        _ => FrameworkError::BadRequest(msg),
    }
}
