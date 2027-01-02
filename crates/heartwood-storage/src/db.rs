use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use heartwood_blobs::{BlobPinRecord, BlobVault, BlobVaultError};
use heartwood_btree::{BPlusTree, BTreeError, Value, encode_sortable_key};
use heartwood_sql::{
    AlterTableStmt, Catalog, QueryResultSet, SPACE_ACME_CHALLENGES, SPACE_ADMIN_ACCOUNTS,
    SPACE_ADMIN_ROLES, SPACE_AUTOSCALE_STATE, SPACE_BLOB_MANIFESTS, SPACE_CATALOG_HISTORY,
    SPACE_DECRYPTION_AUDIT, SPACE_E2EE_SCOPE_GRANTS, SPACE_FROZEN_PRINCIPALS,
    SPACE_GOVERNANCE_POLICY, SPACE_HISTORY_ARCHIVES, SPACE_HOSTED_APPS, SPACE_NODE_TELEMETRY,
    SPACE_ROLLBACK_AUDIT, SPACE_SECURITY_THREATS, SPACE_SERVICE_ACCOUNTS, SPACE_SERVICE_ROLES,
    SPACE_TLS_CERTIFICATES, SPACE_TX_IDEMPOTENCY, SPACE_TX_IDEMPOTENCY_EXPIRY,
    ServiceAccessMode, SqlError, SqlExecutor, SqlParams, Statement, TableSchema,
    coerce_to_column_type, default_placeholder_for_type, format_pk_string,
    history_json_to_typed_value, insert_into_index, json_to_sql_value, parse_standalone_expr,
    row_to_redacted_json,
};
use heartwood_wal::{
    HostedVaultSnapshotMeta, PageSource, SavepointOverlay, SnapshotChunkManifest,
    SnapshotStagingImporter, SnapshotView, StorageManager, WalError,
};
use std::collections::HashSet;
use parking_lot::{Mutex, RwLock};
use thiserror::Error;
use tokio::sync::{broadcast, watch};
use tokio_stream::Stream;

use crate::events::{
    AcmeChallengeKind, AcmeChallengeRecord, AutoscaleAction, AutoscaleLeaseRecord, ChangeEvent,
    CmdOutcome, CmdPayload, DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS, DEFAULT_PLATFORM_TLS_SLOT,
    HistoryArchiveSegment, NodeLoadSample, PersistedAutoscaleState, PersistedClusterTlsBundle,
    PersistedHostedAppRecord, RejectCode, SourceKind, StateMachineCmd, ThreatEnforcementAction,
    ValidatorThreatObservation, canonical_acme_challenge_proof_bytes,
    canonical_acme_dns_ready_proof_bytes, canonical_acme_remove_proof_bytes,
    canonical_cluster_tls_bundle_proof_bytes, canonical_node_telemetry_proof_bytes,
};

const SPACE_NOSQL_EVENTS: u32 = 5;
const DEFAULT_WORM_SEVEN_YEARS_MS: u64 = 7 * 365 * 86_400_000;
pub const DEFAULT_IDEMPOTENCY_TTL_MS: u64 = 24 * 3_600 * 1_000; // 24 hours
pub const DEFAULT_NOSQL_EVENT_TTL_MS: u64 = 90 * 86_400_000; // 90 days
const MAX_TTL_PRUNE_PER_WAVE: usize = 32;
const IDEMPOTENCY_RECORD_MAGIC: [u8; 4] = *b"IDV3";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredIdempotencyRecord {
    hlc_ts: u64,
    outcome: CmdOutcome,
}

#[derive(Debug, Error)]
pub enum HeartwoodDbError {
    #[error("WAL error: {0}")]
    Wal(#[from] WalError),
    #[error("B+Tree error: {0}")]
    BTree(#[from] BTreeError),
    #[error("SQL error: {0}")]
    Sql(#[from] SqlError),
    #[error("Blob vault error: {0}")]
    Blob(#[from] BlobVaultError),
    #[error("Read consistency timeout waiting for LSN {target_lsn} (local applied LSN is {current_lsn})")]
    CausalReadTimeout { target_lsn: u64, current_lsn: u64 },
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Cannot rewind historical database across destructive post-cutoff DDL: {0}")]
    IrreversibleHistoricalDdl(String),
}

/// Target point-in-time cutoff for Reverse-Delta historical database reconstruction & export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AsOfTarget {
    /// Reconstructs exact database state as of committed wave sequence number `lsn` (inclusive).
    Lsn(u64),
    /// Reconstructs exact database state as of Hybrid Logical Clock timestamp `hlc_ms` (inclusive).
    HlcTimestamp(u64),
}

impl AsOfTarget {
    pub fn is_after_cutoff(self, lsn: u64, hlc_ts: u64) -> bool {
        match self {
            Self::Lsn(cutoff_lsn) => lsn > cutoff_lsn,
            Self::HlcTimestamp(cutoff_hlc) => hlc_ts > cutoff_hlc,
        }
    }
}

/// Verified cryptographic summary of an exported historical point-in-time database snapshot.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HistoricalExportReport {
    pub source_lsn: u64,
    pub exported_lsn: u64,
    pub exported_hlc_ts: u64,
    pub reversed_sql_events: u64,
    pub reversed_nosql_events: u64,
    pub reversed_tables: Vec<String>,
    pub unversioned_tables: Vec<String>,
    pub root_blake3_hex: String,
}

/// Heartwood Unified Living-Ring + Sealed-Heartwood Local Node State Machine:
/// 1. **Wait-Free CoW MVCC Snapshot Reads** (`Arc<SnapshotView>`, zero reader locks)
/// 2. **Living Ring** Slotted-Page B+Tree SQL (`LEDGER`/`COUNTER`, `BLOB`, `EXPECTED VERSION`) + NoSQL
/// 3. **Unified `WITH HISTORY`** (`<table>_history` serving both SQL audits & `.changes(since_lsn)` without duplicate `_event_log`)
/// 4. **Two-Tier 7-Year WORM Archiver** (`HOT` NVMe B+Tree -> `ARCHIVE ... IMMUTABLE` encrypted quorum chunks)
/// Deterministic execution hook registered on `HeartwoodDatabase` (e.g. by `HeartwoodApp`'s
/// compiled `.hws` schema) to verify and execute pass-through `Ed25519`-signed `SignedEndpointCall`s
/// with zero trust placed in the ingress node's API layer.
pub trait SignedEndpointExecutor: Send + Sync {
    /// Verifies the client's `Ed25519` signature off the `apply_lock` hot path against a lock-free snapshot.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<(), String>;

    /// Deterministically checks active (non-revoked) device key, timestamp window, nonce uniqueness,
    /// request schema rules, and executes the endpoint's compiled SQL inside the wave's `SavepointOverlay`.
    #[allow(clippy::too_many_arguments)]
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
            Vec<(heartwood_btree::BlobManifestRef, u64)>,
        ),
        CmdOutcome,
    >;
}

/// Verified `m`-of-`n` rollback certificate metadata returned by `RollbackCertVerifier`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerifiedRollbackMeta {
    pub target_lsn: u64,
    pub expected_head_lsn: u64,
    pub reason: String,
    pub nonce: String,
    pub authorized_by: Vec<String>,
}

/// Replicated BFT governance & live security policy state persisted in `SPACE_GOVERNANCE_POLICY`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PersistedGovernanceState {
    pub superadmin_epoch: u64,
    pub threshold: usize,
    pub operator_pubkeys: Vec<[u8; 32]>,
    pub policy_epoch: u64,
    pub allowed_cors_origins: Vec<String>,
    pub public_rate_limit_rps: Option<u32>,
    pub allow_superadmin_key_reset: bool,
    pub require_encrypted_payloads: bool,
}

/// Replicated frozen account record persisted in `SPACE_FROZEN_PRINCIPALS`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FrozenPrincipalRecord {
    pub principal_id: String,
    pub frozen_at_lsn: u64,
    pub frozen_at_hlc: u64,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

/// Replicated multi-role RBAC Role definition & public/wrapped `X25519` encryption keys in `SPACE_ADMIN_ROLES`.
/// Private keys NEVER exist on Heartwood; `wrapped_for_admins` and `wrapped_for_superadmin_role`
/// hold client-sealed `ChaCha20-Poly1305` ciphertexts.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminRoleRecord {
    pub role_name: String,
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    pub wrapped_for_superadmin_role: Option<String>,
    pub wrapped_for_admins: BTreeMap<String, String>,
    #[serde(default)]
    pub signed_cert_json: Vec<u8>,
    pub updated_at_lsn: u64,
    pub updated_at_hlc: u64,
}

/// Replicated Admin user account in `SPACE_ADMIN_ACCOUNTS` supporting many-to-many `roles`
/// (e.g. `["superadmin", "kyc_admin"]` or `["kyc_admin", "support_admin"]`), fine-grained
/// `direct_permissions`, and a consensus-enforced decryption velocity circuit breaker.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AdminAccountRecord {
    pub admin_id: String,
    pub label: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub roles: Vec<String>,
    pub direct_permissions: Vec<String>,
    pub max_decrypt_grants_per_min: Option<u32>,
    pub created_at_lsn: u64,
    pub updated_at_lsn: u64,
    pub revoked_at_hlc: u64,
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub decrypt_window_start_ms: u64,
    #[serde(default)]
    pub decrypt_window_count: u32,
}

pub const DEFAULT_OPERATIONAL_ADMIN_MAX_DECRYPT_PER_MIN: u32 = 30;

impl AdminAccountRecord {
    pub fn is_active(&self) -> bool {
        self.revoked_at_hlc == 0
    }

    pub fn is_superadmin(&self) -> bool {
        self.is_active()
            && self
                .roles
                .iter()
                .any(|r| r.eq_ignore_ascii_case("superadmin"))
    }

    pub fn effective_permissions(
        &self,
        roles_map: &BTreeMap<String, AdminRoleRecord>,
    ) -> Vec<String> {
        if self.is_superadmin() {
            return vec!["*".to_string()];
        }
        let mut perms: Vec<String> = self
            .direct_permissions
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        for r in &self.roles {
            if let Some(rdef) = roles_map.get(&r.to_ascii_lowercase()) {
                for p in &rdef.permissions {
                    perms.push(p.trim().to_ascii_lowercase());
                }
            }
        }
        perms.sort();
        perms.dedup();
        perms
    }

    pub fn has_permission(
        &self,
        roles_map: &BTreeMap<String, AdminRoleRecord>,
        required_perm: &str,
    ) -> bool {
        if !self.is_active() {
            return false;
        }
        if self.is_superadmin() {
            return true;
        }
        let target = required_perm.trim().to_ascii_lowercase();
        let eff = self.effective_permissions(roles_map);
        eff.iter().any(|held| {
            if held == "*" || *held == target {
                return true;
            }
            if let Some(prefix) = held.strip_suffix(":*") {
                return target.starts_with(prefix)
                    && target.as_bytes().get(prefix.len()) == Some(&b':');
            }
            false
        })
    }

    pub fn satisfies_auth(
        &self,
        roles_map: &BTreeMap<String, AdminRoleRecord>,
        any_roles: &[String],
        required_perms: &[String],
    ) -> bool {
        if !self.is_active() {
            return false;
        }
        if self.is_superadmin() {
            return true;
        }
        if !any_roles.is_empty()
            && !any_roles
                .iter()
                .any(|req| self.roles.iter().any(|held| held.eq_ignore_ascii_case(req)))
        {
            return false;
        }
        required_perms
            .iter()
            .all(|rp| self.has_permission(roles_map, rp))
    }
}

/// Replicated dedicated non-human Side-App `service_role` in `SPACE_SERVICE_ROLES`, carrying an
/// explicit structural `ServiceAccessMode` (`QueryOnly` | `MutateOnly` | `QueryAndMutate`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ServiceRoleRecord {
    pub role_name: String,
    pub mode: ServiceAccessMode,
    pub query_tables: Vec<String>,
    pub stream_tables: Vec<String>,
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    pub wrapped_for_services: BTreeMap<String, String>,
    #[serde(default)]
    pub signed_cert_json: Vec<u8>,
    pub updated_at_lsn: u64,
    pub updated_at_hlc: u64,
}

/// Replicated non-human Side-App `ServicePrincipal` machine account in `SPACE_SERVICE_ACCOUNTS`.
/// Strictly isolated from `SPACE_ADMIN_ACCOUNTS` (cannot hold `"superadmin"` and cannot invoke
/// human `/admin/v1/*` or `/platform/v1/*` governance/threat-ban/account-freeze routes).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ServiceAccountRecord {
    pub service_id: String,
    pub label: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    /// Optional account-level mode ceiling (`QueryOnly` | `MutateOnly` | `QueryAndMutate`).
    /// When `Some(m)`, restricts the service's effective mode even if assigned broader roles!
    pub mode_override: Option<ServiceAccessMode>,
    pub service_roles: Vec<String>,
    #[serde(default)]
    pub extra_query_tables: Vec<String>,
    #[serde(default)]
    pub extra_stream_tables: Vec<String>,
    #[serde(default)]
    pub extra_permissions: Vec<String>,
    /// `@e2ee` decryption grants per minute (`0` by default = ZERO decryption capability!).
    pub max_decrypt_grants_per_min: u32,
    pub created_at_lsn: u64,
    pub updated_at_lsn: u64,
    pub revoked_at_hlc: u64,
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub decrypt_window_start_ms: u64,
    #[serde(default)]
    pub decrypt_window_count: u32,
}

impl ServiceAccountRecord {
    pub fn is_active(&self) -> bool {
        self.revoked_at_hlc == 0
    }

    /// Computes the consensus-enforced `ServiceAccessMode` ceiling for this Side App.
    pub fn effective_mode(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
    ) -> ServiceAccessMode {
        let mut combined_opt: Option<ServiceAccessMode> = None;
        for r in &self.service_roles {
            if let Some(rdef) = roles_map.get(&r.to_ascii_lowercase()) {
                combined_opt = Some(match combined_opt {
                    None => rdef.mode,
                    Some(prev) => prev.union(rdef.mode),
                });
            }
        }
        let base = combined_opt.unwrap_or_else(|| {
            self.mode_override.unwrap_or_else(|| {
                let has_q = !self.extra_query_tables.is_empty()
                    || !self.extra_stream_tables.is_empty();
                let has_m = !self.extra_permissions.is_empty();
                match (has_q, has_m) {
                    (true, false) => ServiceAccessMode::QueryOnly,
                    (false, true) => ServiceAccessMode::MutateOnly,
                    _ => ServiceAccessMode::QueryOnly,
                }
            })
        });
        match self.mode_override {
            None => base,
            Some(ServiceAccessMode::QueryOnly) => ServiceAccessMode::QueryOnly,
            Some(ServiceAccessMode::MutateOnly) => ServiceAccessMode::MutateOnly,
            Some(ServiceAccessMode::QueryAndMutate) => base,
        }
    }

    pub fn effective_query_tables(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
    ) -> Vec<String> {
        if !self.is_active() || !self.effective_mode(roles_map).allows_queries_and_streams() {
            return Vec::new();
        }
        let mut out: Vec<String> = self
            .extra_query_tables
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        for r in &self.service_roles {
            if let Some(rdef) = roles_map.get(&r.to_ascii_lowercase()) {
                if rdef.mode.allows_queries_and_streams() {
                    for qt in &rdef.query_tables {
                        let clean = qt.trim().to_ascii_lowercase();
                        if !clean.is_empty() {
                            out.push(clean);
                        }
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn can_query_table(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
        table_low: &str,
    ) -> bool {
        if !self.is_active() || !self.effective_mode(roles_map).allows_queries_and_streams() {
            return false;
        }
        let allowed = self.effective_query_tables(roles_map);
        if allowed.iter().any(|t| t == table_low) {
            return true;
        }
        // Internal underscore-prefixed system tables NEVER match wildcard `*`!
        if table_low.starts_with('_') {
            return false;
        }
        if allowed.iter().any(|t| t == "*") {
            return true;
        }
        if let Some(base) = table_low.strip_suffix("_history") {
            if !base.starts_with('_') && allowed.iter().any(|t| t == base) {
                return true;
            }
        }
        false
    }

    pub fn effective_stream_specs(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
    ) -> Vec<String> {
        if !self.is_active() || !self.effective_mode(roles_map).allows_queries_and_streams() {
            return Vec::new();
        }
        let mut out: Vec<String> = self
            .extra_stream_tables
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for r in &self.service_roles {
            if let Some(rdef) = roles_map.get(&r.to_ascii_lowercase()) {
                if rdef.mode.allows_queries_and_streams() {
                    for st in &rdef.stream_tables {
                        let clean = st.trim();
                        if !clean.is_empty() {
                            out.push(clean.to_string());
                        }
                    }
                }
            }
        }
        out
    }

    pub fn effective_permissions(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
    ) -> Vec<String> {
        if !self.is_active() {
            return Vec::new();
        }
        let mode = self.effective_mode(roles_map);
        let allow_mut = mode.allows_mutations_and_blobs();
        let keep_perm = |p: &str| -> bool {
            let is_read_meta = p.starts_with("sql:read_redacted:")
                || p.starts_with("e2ee:decrypt:")
                || p.ends_with(":decrypt");
            if is_read_meta {
                mode.allows_queries_and_streams()
            } else {
                allow_mut
            }
        };
        let mut perms: Vec<String> = self
            .extra_permissions
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty() && keep_perm(p))
            .collect();
        for r in &self.service_roles {
            if let Some(rdef) = roles_map.get(&r.to_ascii_lowercase()) {
                for p in &rdef.permissions {
                    let clean = p.trim().to_ascii_lowercase();
                    if !clean.is_empty() && keep_perm(&clean) {
                        perms.push(clean);
                    }
                }
            }
        }
        perms.sort();
        perms.dedup();
        perms
    }

    pub fn has_permission(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
        required_perm: &str,
    ) -> bool {
        if !self.is_active() {
            return false;
        }
        let target = required_perm.trim().to_ascii_lowercase();
        let eff = self.effective_permissions(roles_map);
        eff.iter().any(|held| {
            if held == "*" || *held == target {
                return true;
            }
            if let Some(prefix) = held.strip_suffix(":*") {
                return target.starts_with(prefix)
                    && target.as_bytes().get(prefix.len()) == Some(&b':');
            }
            false
        })
    }

    pub fn satisfies_endpoint_auth(
        &self,
        roles_map: &BTreeMap<String, ServiceRoleRecord>,
        is_mutation: bool,
        any_roles: &[String],
        required_perms: &[String],
    ) -> Result<(), String> {
        if !self.is_active() {
            return Err(format!(
                "Service principal '{}' is revoked/frozen: {}",
                self.service_id,
                self.revoked_reason.as_deref().unwrap_or("revoked")
            ));
        }
        let mode = self.effective_mode(roles_map);
        if is_mutation && !mode.allows_mutations_and_blobs() {
            return Err(format!(
                "Service principal '{}' has mode '{}' and is blocked from executing mutations",
                self.service_id,
                mode.as_str()
            ));
        }
        if !is_mutation && !mode.allows_queries_and_streams() {
            return Err(format!(
                "Service principal '{}' has mode '{}' and is blocked from executing queries",
                self.service_id,
                mode.as_str()
            ));
        }
        if !any_roles.is_empty()
            && !any_roles.iter().any(|req| {
                self.service_roles
                    .iter()
                    .any(|held| held.eq_ignore_ascii_case(req))
            })
        {
            return Err(format!(
                "Service principal '{}' lacks required service_role {:?}",
                self.service_id, any_roles
            ));
        }
        for rp in required_perms {
            if !self.has_permission(roles_map, rp) {
                return Err(format!(
                    "Service principal '{}' lacks required permission '{rp}'",
                    self.service_id
                ));
            }
        }
        Ok(())
    }
}

/// Per-user sealed `ScopeDataKey` grant (`hw_scope_x25519_v1:...`) persisted in `SPACE_E2EE_SCOPE_GRANTS`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PrincipalScopeGrantRecord {
    pub principal_id: String,
    pub scope_id: String,
    pub key_epoch: u64,
    pub wrapped_scope_key: String,
    pub updated_at_lsn: u64,
}

/// Immutable WORM decryption-key access audit record persisted in `SPACE_DECRYPTION_AUDIT`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DecryptionAuditRecord {
    pub audit_lsn: u64,
    pub seq: u32,
    pub hlc_ts: u64,
    pub admin_id: String,
    pub admin_roles: Vec<String>,
    pub target_principal_id: String,
    pub scope_id: String,
    pub key_epoch: u64,
    pub reason: String,
    pub outcome: String,
}

/// Replicated L7 security threat / blacklist / penalty-box record persisted in `SPACE_SECURITY_THREATS`
/// and mirrored into every validator's `< 50 ns` in-memory Edge Shield for preemptive cross-node defense.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityThreatRecord {
    pub subject: String,
    pub action: ThreatEnforcementAction,
    pub violation_kind: String,
    pub reason: String,
    pub total_strikes: u64,
    pub reporters: Vec<u64>,
    pub manual_admin: Option<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// `0` = permanent admin rule; `> 0` = Unix epoch ms expiration (auto-pruned on expiry).
    pub expires_at_ms: u64,
    pub updated_at_lsn: u64,
}

impl SecurityThreatRecord {
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        self.expires_at_ms == 0 || self.expires_at_ms > now_ms
    }
}

pub fn canonical_validator_threat_proof_bytes(
    reporter_node_id: u64,
    batch_nonce: &str,
    timestamp_ms: u64,
    observations: &[ValidatorThreatObservation],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"HW_VALIDATOR_THREAT_REPORT_V1\0");
    buf.extend_from_slice(&reporter_node_id.to_le_bytes());
    let nb = batch_nonce.as_bytes();
    buf.extend_from_slice(&(nb.len() as u32).to_le_bytes());
    buf.extend_from_slice(nb);
    buf.extend_from_slice(&timestamp_ms.to_le_bytes());
    buf.extend_from_slice(&(observations.len() as u32).to_le_bytes());
    for obs in observations {
        for s in [&obs.subject, &obs.violation_kind, &obs.reason] {
            let b = s.as_bytes();
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
        buf.extend_from_slice(&obs.local_strikes.to_le_bytes());
    }
    buf
}

pub fn validate_threat_subject(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(ip_str) = trimmed.strip_prefix("ip:") {
        let ip: std::net::IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IP address in threat subject '{raw}'"))?;
        return Ok((format!("ip:{ip}"), false));
    }
    if let Some(cidr_str) = trimmed.strip_prefix("cidr:") {
        let (ip_part, pref_part) = cidr_str
            .split_once('/')
            .ok_or_else(|| format!("Invalid CIDR threat subject '{raw}' (expected cidr:<ip>/<prefix>)"))?;
        let ip: std::net::IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR base IP in '{raw}'"))?;
        let prefix: u8 = pref_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix length in '{raw}'"))?;
        match ip {
            std::net::IpAddr::V4(_) if prefix <= 32 => {
                return Ok((format!("cidr:{ip}/{prefix}"), prefix < 24));
            }
            std::net::IpAddr::V6(_) if prefix <= 128 => {
                return Ok((format!("cidr:{ip}/{prefix}"), prefix < 48));
            }
            _ => return Err(format!("CIDR prefix length out of range in '{raw}'")),
        }
    }
    Err(format!(
        "Invalid threat subject '{raw}' (expected 'ip:<addr>' or 'cidr:<addr>/<prefix>')"
    ))
}

#[derive(Debug, Clone)]
pub struct VerifiedAdminRoleUpsert {
    pub role_name: String,
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    pub wrapped_for_superadmin_role: Option<String>,
    pub wrapped_for_admins: BTreeMap<String, String>,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedAdminAccountUpsert {
    pub admin_id: String,
    pub label: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub roles: Vec<String>,
    pub direct_permissions: Vec<String>,
    pub max_decrypt_grants_per_min: Option<u32>,
    pub wrapped_role_keys: BTreeMap<String, String>,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedAdminAccountRevoke {
    pub admin_id: String,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedServiceRoleUpsert {
    pub role_name: String,
    pub mode: ServiceAccessMode,
    pub query_tables: Vec<String>,
    pub stream_tables: Vec<String>,
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    pub wrapped_for_services: BTreeMap<String, String>,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedServiceAccountUpsert {
    pub service_id: String,
    pub label: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub mode_override: Option<ServiceAccessMode>,
    pub service_roles: Vec<String>,
    pub extra_query_tables: Vec<String>,
    pub extra_stream_tables: Vec<String>,
    pub extra_permissions: Vec<String>,
    pub max_decrypt_grants_per_min: u32,
    pub wrapped_role_keys: BTreeMap<String, String>,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedServiceAccountRevoke {
    pub service_id: String,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedSuperadminRotation {
    pub epoch: u64,
    pub new_threshold: usize,
    pub new_operator_pubkeys: Vec<[u8; 32]>,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedAccountFreeze {
    pub principal_id: String,
    pub freeze: bool,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedDestructiveDdl {
    pub sql: String,
    pub expected_head_lsn: u64,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedRuntimePolicy {
    pub epoch: u64,
    pub allowed_cors_origins: Vec<String>,
    pub public_rate_limit_rps: Option<u32>,
    pub allow_superadmin_key_reset: bool,
    pub require_encrypted_payloads: bool,
    pub reason: String,
    pub authorized_by: Vec<String>,
}

/// Deterministic hook implemented by `HeartwoodApp` (delegating to `heartwood_bft` `M`-of-`N`
/// certificate verifiers) so every honest validator verifies superadmin multisig approvals inside
/// BFT commit for rollbacks, superadmin rotations, account freezes, destructive DDL, and live policy updates.
pub trait RollbackCertVerifier: Send + Sync {
    fn verify_rollback_cert(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedRollbackMeta, String>;

    fn verify_and_apply_superadmin_rotation(
        &self,
        cert_bytes: &[u8],
        expected_next_epoch: u64,
        now_ms: u64,
    ) -> Result<VerifiedSuperadminRotation, String>;

    fn verify_account_freeze(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAccountFreeze, String>;

    fn verify_destructive_ddl(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedDestructiveDdl, String>;

    fn verify_and_apply_runtime_policy(
        &self,
        cert_bytes: &[u8],
        expected_next_epoch: u64,
        now_ms: u64,
    ) -> Result<VerifiedRuntimePolicy, String>;

    fn verify_upsert_admin_role(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminRoleUpsert, String>;

    fn verify_upsert_admin_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminAccountUpsert, String>;

    fn verify_revoke_admin_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminAccountRevoke, String>;

    fn verify_upsert_service_role(
        &self,
        _cert_bytes: &[u8],
        _now_ms: u64,
    ) -> Result<VerifiedServiceRoleUpsert, String> {
        Err("Service role governance verification not configured".into())
    }

    fn verify_upsert_service_account(
        &self,
        _cert_bytes: &[u8],
        _now_ms: u64,
    ) -> Result<VerifiedServiceAccountUpsert, String> {
        Err("Service account governance verification not configured".into())
    }

    fn verify_revoke_service_account(
        &self,
        _cert_bytes: &[u8],
        _now_ms: u64,
    ) -> Result<VerifiedServiceAccountRevoke, String> {
        Err("Service account revocation verification not configured".into())
    }

    fn verify_admin_ed25519_sig(
        &self,
        pubkey: &[u8; 32],
        digest: &[u8; 32],
        sig: &[u8],
    ) -> Result<(), String>;

    fn active_superadmin_policy(&self) -> Option<(usize, Vec<[u8; 32]>)>;

    fn sync_active_superadmin_pubkeys(&self, threshold: usize, active_pubkeys: Vec<[u8; 32]>);

    /// Verifies an isolated validator `Ed25519` signature on a preemptive threat report and
    /// returns the `f + 1` multi-validator auto-escalation threshold (e.g. `2` in a 5-node cluster).
    fn verify_validator_threat_report(
        &self,
        _reporter_node_id: u64,
        _proof_bytes: &[u8],
        _sig: &[u8],
    ) -> Result<usize, String> {
        Err("Validator threat verification not configured".into())
    }

    /// Synchronously updates the node's `< 50 ns` in-memory L7 Edge Shield whenever
    /// `SPACE_SECURITY_THREATS` changes in consensus.
    fn sync_active_security_threats(&self, _active_threats: Vec<SecurityThreatRecord>) {}

    /// Verifies a Core Validator `Ed25519` signature (or an active leased Elastic Replica's
    /// registered `Ed25519` pubkey when `expected_elastic_pubkey` is `Some(...)`), returning
    /// `(max_byzantine_faults_f, quorum_size_q, core_validator_count_n)`.
    fn verify_node_autoscale_signature(
        &self,
        _signer_node_id: u64,
        _expected_elastic_pubkey: Option<[u8; 32]>,
        _proof_bytes: &[u8],
        _sig: &[u8],
    ) -> Result<(usize, usize, usize), String> {
        Err("Node autoscale signature verification not configured".into())
    }
}

/// Immutable forward-only audit entry persisted in `SPACE_ROLLBACK_AUDIT` whenever an
/// authorized compensating `RollbackToLsn` executes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RollbackAuditRecord {
    pub rollback_lsn: u64,
    pub target_lsn: u64,
    pub expected_head_lsn: u64,
    pub hlc_ts: u64,
    pub reason: String,
    pub cert_nonce: String,
    pub authorized_by: Vec<String>,
    pub tables_rolled_back: Vec<String>,
    pub events_reversed: u64,
    pub rows_affected: u64,
}

/// Read-only dry-run preview produced before operators sign an `m`-of-`n` `RollbackCert`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RollbackDryRunReport {
    pub current_head_lsn: u64,
    pub target_lsn: u64,
    pub tables_to_rollback: Vec<String>,
    pub unversioned_tables: Vec<String>,
    pub events_to_reverse: u64,
    pub rows_affected: u64,
}

/// Bridge registered on the Platform `HeartwoodDatabase` (`data/db/`) managing isolated per-app
/// `HeartwoodDatabase` vaults (`data/apps/<app_id>/`), three-tier governance certificates, and
/// deterministic chunked MVCC snapshot replication across Core Validators and Elastic Replicas.
pub trait HostedAppVaultBridge: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn validate_and_deploy_app(
        &self,
        cert_bytes: &[u8],
        assigned_slot_id: u16,
        existing_apps: &[PersistedHostedAppRecord],
        platform_lsn: u64,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<(PersistedHostedAppRecord, u64), CmdOutcome>;

    fn validate_and_manage_lifecycle(
        &self,
        cert_bytes: &[u8],
        existing_apps: &[PersistedHostedAppRecord],
        platform_lsn: u64,
        wave_hlc_ts: u64,
    ) -> Result<(String, Option<PersistedHostedAppRecord>, String, u64), CmdOutcome>;

    fn validate_and_upgrade_schema(
        &self,
        app_id: &str,
        cert_bytes: &[u8],
        current: &PersistedHostedAppRecord,
        platform_lsn: u64,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<(PersistedHostedAppRecord, u64), CmdOutcome>;

    fn validate_and_publish_static_bundle(
        &self,
        app_id: &str,
        cert_bytes: &[u8],
        current: &PersistedHostedAppRecord,
        platform_lsn: u64,
        wave_hlc_ts: u64,
    ) -> Result<
        (
            PersistedHostedAppRecord,
            Vec<(heartwood_btree::BlobManifestRef, u64)>,
        ),
        CmdOutcome,
    >;

    fn apply_scoped_app_cmd(
        &self,
        app_id: &str,
        cmd: &StateMachineCmd,
        wave_hlc_ts: u64,
        sync_wal: bool,
    ) -> Result<CmdOutcome, CmdOutcome>;

    fn preverify_scoped_app_cmd(&self, _app_id: &str, _payload: &CmdPayload) {}

    fn rotate_hosted_vault_deks(&self, new_base_dek: [u8; 32]) -> Result<(), HeartwoodDbError>;

    fn record_wave_checkpoint(&self, platform_lsn: u64);

    fn append_hosted_vaults_to_manifest(
        &self,
        platform_lsn: u64,
        manifest: &mut SnapshotChunkManifest,
    ) -> Result<(), HeartwoodDbError>;

    fn read_hosted_vault_chunk(
        &self,
        platform_lsn: u64,
        virtual_space_id: u32,
        chunk_idx: u32,
    ) -> Result<Option<Vec<u8>>, HeartwoodDbError>;

    fn restore_hosted_vaults_from_import(
        &self,
        apps: &[PersistedHostedAppRecord],
        metas: Vec<HostedVaultSnapshotMeta>,
        spaces: BTreeMap<u16, BTreeMap<u32, Vec<u8>>>,
    ) -> Result<(), HeartwoodDbError>;
}

#[derive(Clone)]
pub struct HeartwoodDatabase {
    storage: StorageManager,
    catalog: Arc<RwLock<Arc<Catalog>>>,
    sql_exec: Arc<SqlExecutor>,
    blob_vault: BlobVault,
    event_tx: broadcast::Sender<ChangeEvent>,
    lsn_tx: Arc<watch::Sender<u64>>,
    lsn_rx: watch::Receiver<u64>,
    idempotency_ttl_ms: Arc<AtomicU64>,
    nosql_event_ttl_ms: Arc<AtomicU64>,
    online_rollback_max_events: Arc<AtomicU64>,
    signed_executor: Arc<RwLock<Option<Arc<dyn SignedEndpointExecutor>>>>,
    named_signed_executors: Arc<RwLock<BTreeMap<String, Arc<dyn SignedEndpointExecutor>>>>,
    rollback_verifier: Arc<RwLock<Option<Arc<dyn RollbackCertVerifier>>>>,
    hosted_app_bridge: Arc<RwLock<Option<Arc<dyn HostedAppVaultBridge>>>>,
    importing_snapshot: Arc<AtomicBool>,
    role_cache_epoch: Arc<AtomicU64>,
    cached_admin_roles: Arc<RwLock<Option<(u64, Arc<BTreeMap<String, AdminRoleRecord>>)>>>,
    cached_service_roles: Arc<RwLock<Option<(u64, Arc<BTreeMap<String, ServiceRoleRecord>>)>>>,
    /// Bounded cache of `BLAKE3` digests of `SignedEndpointCall`s already cryptographically verified
    /// once (either at HTTP ingress on Node 1 or upon `DagVertex` receipt on peers 2–5), avoiding
    /// redundant double `Ed25519` curve verification inside `apply_lock`.
    preverified_sig_digests: Arc<Mutex<HashSet<[u8; 32]>>>,
    /// Sliding single-use `(domain, actor_id, endpoint_id, x-hw-nonce) -> expires_at_ms` anti-replay
    /// cache blocking captured-packet replay across signed `GET` reads, SSE connects, and `/blobs` uploads.
    read_nonce_replay: Arc<Mutex<HashMap<[u8; 32], u64>>>,
}

impl HeartwoodDatabase {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, HeartwoodDbError> {
        let vault = BlobVault::open_standalone(data_dir.as_ref(), b"heartwood-default-dek")?;
        Self::open_with_vault(data_dir, vault)
    }

    /// Opens a standalone encrypted-at-rest `HeartwoodDatabase` protecting `.hwd` B+Tree pages,
    /// `redo.wal`, `checkpoint.manifest`, AND `BlobVault` chunks with `ChaCha20-Poly1305`.
    pub fn open_encrypted(
        data_dir: impl AsRef<Path>,
        disk_dek: [u8; 32],
        blob_secret: &[u8],
    ) -> Result<Self, HeartwoodDbError> {
        let vault = BlobVault::open_standalone(data_dir.as_ref(), blob_secret)?;
        Self::open_with_vault_and_dek(data_dir, vault, Some(disk_dek))
    }

    pub fn open_with_vault(
        data_dir: impl AsRef<Path>,
        blob_vault: BlobVault,
    ) -> Result<Self, HeartwoodDbError> {
        Self::open_with_vault_and_dek(data_dir, blob_vault, None)
    }

    pub fn open_with_vault_and_dek(
        data_dir: impl AsRef<Path>,
        blob_vault: BlobVault,
        disk_dek: Option<[u8; 32]>,
    ) -> Result<Self, HeartwoodDbError> {
        let storage = match disk_dek {
            Some(dek) => StorageManager::open_encrypted(data_dir, dek)?,
            None => StorageManager::open(data_dir)?,
        };
        let catalog_bytes = storage.catalog_meta();
        let catalog = Catalog::from_bytes_or_default(catalog_bytes.as_deref())?;
        let init_lsn = storage.last_applied_lsn();

        // Reload persisted WORM blob pin records from `SPACE_BLOB_MANIFESTS` into `BlobVault`.
        let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        let mut loaded_pins = Vec::new();
        for (_, raw) in pin_tree.range_scan(&storage, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<BlobPinRecord>(&raw) {
                loaded_pins.push(rec);
            }
        }
        blob_vault.load_pins(loaded_pins);

        let (event_tx, _) = broadcast::channel(8192);
        let (lsn_tx, lsn_rx) = watch::channel(init_lsn);

        Ok(Self {
            storage,
            catalog: Arc::new(RwLock::new(Arc::new(catalog))),
            sql_exec: Arc::new(SqlExecutor::default()),
            blob_vault,
            event_tx,
            lsn_tx: Arc::new(lsn_tx),
            lsn_rx,
            idempotency_ttl_ms: Arc::new(AtomicU64::new(DEFAULT_IDEMPOTENCY_TTL_MS)),
            nosql_event_ttl_ms: Arc::new(AtomicU64::new(DEFAULT_NOSQL_EVENT_TTL_MS)),
            online_rollback_max_events: Arc::new(AtomicU64::new(
                DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS,
            )),
            signed_executor: Arc::new(RwLock::new(None)),
            named_signed_executors: Arc::new(RwLock::new(BTreeMap::new())),
            rollback_verifier: Arc::new(RwLock::new(None)),
            hosted_app_bridge: Arc::new(RwLock::new(None)),
            importing_snapshot: Arc::new(AtomicBool::new(false)),
            role_cache_epoch: Arc::new(AtomicU64::new(1)),
            cached_admin_roles: Arc::new(RwLock::new(None)),
            cached_service_roles: Arc::new(RwLock::new(None)),
            preverified_sig_digests: Arc::new(Mutex::new(HashSet::new())),
            read_nonce_replay: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn set_online_rollback_max_events(&self, max_events: u64) {
        self.online_rollback_max_events
            .store(max_events, Ordering::Release);
    }

    pub fn online_rollback_max_events(&self) -> u64 {
        self.online_rollback_max_events.load(Ordering::Acquire)
    }

    pub fn set_hosted_app_bridge(&self, bridge: Arc<dyn HostedAppVaultBridge>) {
        *self.hosted_app_bridge.write() = Some(bridge);
    }

    pub fn hosted_app_bridge(&self) -> Option<Arc<dyn HostedAppVaultBridge>> {
        self.hosted_app_bridge.read().clone()
    }

    pub fn set_rollback_cert_verifier(&self, verifier: Arc<dyn RollbackCertVerifier>) {
        *self.rollback_verifier.write() = Some(verifier);
    }

    pub fn rollback_cert_verifier(&self) -> Option<Arc<dyn RollbackCertVerifier>> {
        self.rollback_verifier.read().clone()
    }

    /// Lists all active (non-expired) replicated `SecurityThreatRecord` entries in `SPACE_SECURITY_THREATS`.
    pub fn list_security_threats(
        &self,
        now_ms: u64,
    ) -> Result<Vec<SecurityThreatRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Ok(Self::read_active_security_threats_on(&*snap, None, now_ms))
    }

    /// Reads the current consensus-replicated elastic autoscaling state from `SPACE_AUTOSCALE_STATE`.
    pub fn autoscale_state(&self) -> Option<PersistedAutoscaleState> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_AUTOSCALE_STATE);
        let root_key = encode_sortable_key(&[Value::Text("autoscale_v1".into())]);
        tree.get(&*snap, None, &root_key)
            .ok()
            .flatten()
            .and_then(|raw| bincode::deserialize::<PersistedAutoscaleState>(&raw).ok())
    }

    /// Subscribes to committed LSN advances (`apply_cmd` & `finalize_chunked_import`).
    pub fn subscribe_applied_lsn(&self) -> watch::Receiver<u64> {
        self.lsn_rx.clone()
    }

    /// Lists all active (non-expired) ACME challenges in `SPACE_ACME_CHALLENGES`.
    pub fn active_acme_challenges(&self, now_ms: u64) -> Vec<AcmeChallengeRecord> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_ACME_CHALLENGES);
        let Ok(rows) = tree.range_scan(&*snap, None, None, None) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (_, raw) in rows {
            if let Ok(rec) = bincode::deserialize::<AcmeChallengeRecord>(&raw) {
                if rec.is_active_at(now_ms) {
                    out.push(rec);
                }
            }
        }
        out
    }

    /// Looks up an active `HTTP-01` ACME challenge matching `token`.
    pub fn find_acme_http01_challenge(&self, token: &str, now_ms: u64) -> Option<AcmeChallengeRecord> {
        self.active_acme_challenges(now_ms)
            .into_iter()
            .find(|c| c.token == token)
    }

    /// Looks up the freshest active `TLS-ALPN-01` ACME challenge matching `sni_domain` (case-insensitive).
    pub fn find_acme_tls_alpn01_challenge(
        &self,
        sni_domain: &str,
        now_ms: u64,
    ) -> Option<AcmeChallengeRecord> {
        let needle = sni_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.active_acme_challenges(now_ms)
            .into_iter()
            .filter(|c| {
                c.kind == AcmeChallengeKind::TlsAlpn01
                    && c.domain.trim_end_matches('.').eq_ignore_ascii_case(&needle)
            })
            .max_by_key(|c| c.expires_at_ms)
    }

    /// Reads the latest `X25519`-sealed primary cluster WebPKI TLS certificate bundle from `SPACE_TLS_CERTIFICATES`.
    pub fn latest_cluster_tls_bundle(&self) -> Option<PersistedClusterTlsBundle> {
        self.latest_tls_bundle_for_slot(DEFAULT_PLATFORM_TLS_SLOT)
    }

    /// Reads the latest `X25519`-sealed WebPKI TLS certificate bundle for a specific `cert_slot_id`
    /// (`"_platform"` or `"app:<app_id>"`).
    pub fn latest_tls_bundle_for_slot(&self, cert_slot_id: &str) -> Option<PersistedClusterTlsBundle> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_TLS_CERTIFICATES);
        let key_str = if cert_slot_id.is_empty() || cert_slot_id == DEFAULT_PLATFORM_TLS_SLOT {
            "active_cluster_tls_v1".to_string()
        } else {
            format!("slot:{cert_slot_id}")
        };
        let root_key = encode_sortable_key(&[Value::Text(key_str)]);
        tree.get(&*snap, None, &root_key)
            .ok()
            .flatten()
            .and_then(|raw| bincode::deserialize::<PersistedClusterTlsBundle>(&raw).ok())
    }

    /// Lists all active `X25519`-sealed TLS certificate bundles across platform and hosted apps.
    pub fn list_all_tls_bundles(&self) -> Vec<PersistedClusterTlsBundle> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_TLS_CERTIFICATES);
        let Ok(rows) = tree.range_scan(&*snap, None, None, None) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            if let Ok(b) = bincode::deserialize::<PersistedClusterTlsBundle>(&raw) {
                out.push(b);
            }
        }
        out
    }

    /// Lists all virtual-hosted applications registered in `SPACE_HOSTED_APPS`.
    pub fn list_hosted_apps(&self) -> Vec<PersistedHostedAppRecord> {
        let snap = self.storage.latest_snapshot();
        Self::read_hosted_apps_on(&*snap, None)
    }

    /// Looks up a single virtual-hosted application by `app_id` in `SPACE_HOSTED_APPS`.
    pub fn get_hosted_app(&self, app_id: &str) -> Option<PersistedHostedAppRecord> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_HOSTED_APPS);
        let key = encode_sortable_key(&[Value::Text(app_id.trim().to_ascii_lowercase())]);
        tree.get(&*snap, None, &key)
            .ok()
            .flatten()
            .and_then(|raw| bincode::deserialize::<PersistedHostedAppRecord>(&raw).ok())
    }

    fn read_hosted_apps_on(
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Vec<PersistedHostedAppRecord> {
        let tree = BPlusTree::new(SPACE_HOSTED_APPS);
        let Ok(rows) = tree.range_scan(storage, overlay, None, None) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            if let Ok(rec) = bincode::deserialize::<PersistedHostedAppRecord>(&raw) {
                out.push(rec);
            }
        }
        out
    }

    /// Lists the latest persisted load telemetry row for every reporting Core Validator and Elastic Replica.
    pub fn list_latest_node_telemetry(&self) -> Vec<NodeLoadSample> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_NODE_TELEMETRY);
        let latest_end = encode_sortable_key(&[Value::BigInt(1), Value::BigInt(0)]);
        let Ok(rows) = tree.range_scan(&*snap, None, None, Some(&latest_end)) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            if let Ok(s) = bincode::deserialize::<NodeLoadSample>(&raw) {
                out.push(s);
            }
        }
        out
    }

    /// Lists the most recent `max_rows` historical load telemetry rows from `SPACE_NODE_TELEMETRY`.
    pub fn list_node_telemetry_history(&self, max_rows: usize) -> Vec<NodeLoadSample> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_NODE_TELEMETRY);
        let hist_start =
            encode_sortable_key(&[Value::BigInt(1), Value::BigInt(0), Value::BigInt(0)]);
        let Ok(rows) = tree.range_scan(&*snap, None, Some(&hist_start), None) else {
            return Vec::new();
        };
        let cap = max_rows.clamp(1, 2_048);
        let skip = rows.len().saturating_sub(cap);
        let mut out = Vec::with_capacity(rows.len().saturating_sub(skip));
        for (_, raw) in rows.into_iter().skip(skip) {
            if let Ok(s) = bincode::deserialize::<NodeLoadSample>(&raw) {
                out.push(s);
            }
        }
        out
    }

    pub fn read_active_security_threats_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        now_ms: u64,
    ) -> Vec<SecurityThreatRecord> {
        let tree = BPlusTree::new(SPACE_SECURITY_THREATS);
        let Ok(rows) = tree.range_scan(source, overlay, None, None) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (_, raw) in rows {
            if let Ok(rec) = bincode::deserialize::<SecurityThreatRecord>(&raw) {
                if rec.is_active_at(now_ms) {
                    out.push(rec);
                }
            }
        }
        out
    }

    /// Lists all immutable `RollbackAuditRecord` entries persisted in `SPACE_ROLLBACK_AUDIT`.
    pub fn list_rollback_audit(&self) -> Result<Vec<RollbackAuditRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_ROLLBACK_AUDIT);
        let mut out = Vec::new();
        for (_, raw) in tree.range_scan(&*snap, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<RollbackAuditRecord>(&raw) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Reads the latest replicated `PersistedGovernanceState` from `SPACE_GOVERNANCE_POLICY`.
    pub fn persisted_governance_state(
        &self,
    ) -> Result<Option<PersistedGovernanceState>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Self::read_governance_state_on(&*snap, None)
    }

    fn read_governance_state_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<Option<PersistedGovernanceState>, HeartwoodDbError> {
        let tree = BPlusTree::new(SPACE_GOVERNANCE_POLICY);
        let key = encode_sortable_key(&[Value::Text("active_policy".into())]);
        let Some(raw) = tree.get(source, overlay, &key)? else {
            return Ok(None);
        };
        let st = bincode::deserialize::<PersistedGovernanceState>(&raw)
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        Ok(Some(st))
    }

    /// Wait-free `O(log N)` check whether `principal_id` is currently frozen under emergency governance.
    pub fn get_frozen_principal(
        &self,
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        principal_id: &str,
    ) -> Option<FrozenPrincipalRecord> {
        let tree = BPlusTree::new(SPACE_FROZEN_PRINCIPALS);
        let key = encode_sortable_key(&[Value::Text(principal_id.to_ascii_lowercase())]);
        let raw = tree.get(source, overlay, &key).ok()??;
        bincode::deserialize::<FrozenPrincipalRecord>(&raw).ok()
    }

    pub fn list_frozen_principals(&self) -> Result<Vec<FrozenPrincipalRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_FROZEN_PRINCIPALS);
        let mut out = Vec::new();
        for (_, raw) in tree.range_scan(&*snap, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<FrozenPrincipalRecord>(&raw) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn read_all_admin_roles_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> BTreeMap<String, AdminRoleRecord> {
        let tree = BPlusTree::new(SPACE_ADMIN_ROLES);
        let mut out = BTreeMap::new();
        if let Ok(rows) = tree.range_scan(source, overlay, None, None) {
            for (_, raw) in rows {
                if let Ok(rec) = bincode::deserialize::<AdminRoleRecord>(&raw) {
                    out.insert(rec.role_name.to_ascii_lowercase(), rec);
                }
            }
        }
        out
    }

    pub fn invalidate_role_caches(&self) {
        self.role_cache_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Hot-path $O(1)$ (`~5 ns` `Arc::clone`) accessor for `SPACE_ADMIN_ROLES`, avoiding repeated
    /// B+Tree range scans and `bincode::deserialize` allocations on signed admin requests!
    pub fn cached_admin_roles(&self) -> Arc<BTreeMap<String, AdminRoleRecord>> {
        let ep = self.role_cache_epoch.load(Ordering::Acquire);
        if let Some((cached_ep, ref arc_map)) = *self.cached_admin_roles.read() {
            if cached_ep == ep {
                return Arc::clone(arc_map);
            }
        }
        let snap = self.storage.latest_snapshot();
        let fresh = Arc::new(Self::read_all_admin_roles_on(&*snap, None));
        *self.cached_admin_roles.write() = Some((ep, Arc::clone(&fresh)));
        fresh
    }

    /// Hot-path $O(1)$ (`~5 ns` `Arc::clone`) accessor for `SPACE_SERVICE_ROLES`, avoiding repeated
    /// B+Tree range scans and `bincode::deserialize` allocations on high-RPS Side-App requests!
    pub fn cached_service_roles(&self) -> Arc<BTreeMap<String, ServiceRoleRecord>> {
        let ep = self.role_cache_epoch.load(Ordering::Acquire);
        if let Some((cached_ep, ref arc_map)) = *self.cached_service_roles.read() {
            if cached_ep == ep {
                return Arc::clone(arc_map);
            }
        }
        let snap = self.storage.latest_snapshot();
        let fresh = Arc::new(Self::read_all_service_roles_on(&*snap, None));
        *self.cached_service_roles.write() = Some((ep, Arc::clone(&fresh)));
        fresh
    }

    pub fn list_admin_roles(&self) -> Result<Vec<AdminRoleRecord>, HeartwoodDbError> {
        Ok(self.cached_admin_roles().values().cloned().collect())
    }

    pub fn read_all_admin_accounts_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> BTreeMap<String, AdminAccountRecord> {
        let tree = BPlusTree::new(SPACE_ADMIN_ACCOUNTS);
        let mut out = BTreeMap::new();
        if let Ok(rows) = tree.range_scan(source, overlay, None, None) {
            for (_, raw) in rows {
                if let Ok(rec) = bincode::deserialize::<AdminAccountRecord>(&raw) {
                    out.insert(rec.admin_id.to_ascii_lowercase(), rec);
                }
            }
        }
        out
    }

    pub fn list_admin_accounts(&self) -> Result<Vec<AdminAccountRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Ok(Self::read_all_admin_accounts_on(&*snap, None)
            .into_values()
            .collect())
    }

    pub fn read_all_service_roles_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> BTreeMap<String, ServiceRoleRecord> {
        let tree = BPlusTree::new(SPACE_SERVICE_ROLES);
        let mut out = BTreeMap::new();
        if let Ok(rows) = tree.range_scan(source, overlay, None, None) {
            for (_, raw) in rows {
                if let Ok(rec) = bincode::deserialize::<ServiceRoleRecord>(&raw) {
                    out.insert(rec.role_name.to_ascii_lowercase(), rec);
                }
            }
        }
        out
    }

    pub fn list_service_roles(&self) -> Result<Vec<ServiceRoleRecord>, HeartwoodDbError> {
        Ok(self.cached_service_roles().values().cloned().collect())
    }

    pub fn read_all_service_accounts_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> BTreeMap<String, ServiceAccountRecord> {
        let tree = BPlusTree::new(SPACE_SERVICE_ACCOUNTS);
        let mut out = BTreeMap::new();
        if let Ok(rows) = tree.range_scan(source, overlay, None, None) {
            for (_, raw) in rows {
                if let Ok(rec) = bincode::deserialize::<ServiceAccountRecord>(&raw) {
                    out.insert(rec.service_id.to_ascii_lowercase(), rec);
                }
            }
        }
        out
    }

    pub fn list_service_accounts(&self) -> Result<Vec<ServiceAccountRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Ok(Self::read_all_service_accounts_on(&*snap, None)
            .into_values()
            .collect())
    }

    /// Resolves a dedicated non-human `ServiceAccountRecord` (`SPACE_SERVICE_ACCOUNTS`) by
    /// `service_id` or 64-char hex `Ed25519` public key, honoring emergency `SPACE_FROZEN_PRINCIPALS`.
    pub fn resolve_service_account_on(
        &self,
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        id_or_pubkey_hex: &str,
    ) -> Option<ServiceAccountRecord> {
        let needle = id_or_pubkey_hex.trim().to_ascii_lowercase();
        let tree = BPlusTree::new(SPACE_SERVICE_ACCOUNTS);
        let direct_key = encode_sortable_key(&[Value::Text(needle.clone())]);
        let apply_freeze = |mut rec: ServiceAccountRecord| -> ServiceAccountRecord {
            if rec.is_active() {
                if let Some(frozen) = self.get_frozen_principal(source, overlay, &rec.service_id) {
                    rec.revoked_at_hlc = frozen.frozen_at_hlc.max(1);
                    rec.revoked_reason = Some(format!("frozen: {}", frozen.reason));
                }
            }
            rec
        };
        if let Ok(Some(raw)) = tree.get(source, overlay, &direct_key) {
            if let Ok(rec) = bincode::deserialize::<ServiceAccountRecord>(&raw) {
                return Some(apply_freeze(rec));
            }
        }
        let all_svcs = Self::read_all_service_accounts_on(source, overlay);
        if let Some(pk_bytes) = decode_hex_32_opt(&needle) {
            if let Some(found) = all_svcs.values().find(|s| s.ed25519_pubkey == pk_bytes) {
                return Some(apply_freeze(found.clone()));
            }
        }
        None
    }

    /// Resolves an Admin account by `admin_id` (case-insensitive) or by 64-char hex `Ed25519`
    /// public key, falling back cleanly to active `RollbackMultisigPolicy` superadmin pubkeys
    /// so bootstrap superadmins work seamlessly before/without explicit `UpsertAdminAccount`.
    pub fn resolve_admin_account_on(
        &self,
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        id_or_pubkey_hex: &str,
    ) -> Option<AdminAccountRecord> {
        let needle = id_or_pubkey_hex.trim().to_ascii_lowercase();
        let tree = BPlusTree::new(SPACE_ADMIN_ACCOUNTS);
        let direct_key = encode_sortable_key(&[Value::Text(needle.clone())]);
        let apply_emergency_freeze = |mut rec: AdminAccountRecord| -> AdminAccountRecord {
            if rec.is_active() && !rec.is_superadmin() {
                if let Some(frozen) = self.get_frozen_principal(source, overlay, &rec.admin_id) {
                    rec.revoked_at_hlc = frozen.frozen_at_hlc.max(1);
                    rec.revoked_reason = Some(format!("frozen: {}", frozen.reason));
                }
            }
            rec
        };
        if let Ok(Some(raw)) = tree.get(source, overlay, &direct_key) {
            if let Ok(rec) = bincode::deserialize::<AdminAccountRecord>(&raw) {
                return Some(apply_emergency_freeze(rec));
            }
        }
        let all_accounts = Self::read_all_admin_accounts_on(source, overlay);
        if let Some(pk_bytes) = decode_hex_32_opt(&needle) {
            if let Some(found) = all_accounts
                .values()
                .find(|a| a.ed25519_pubkey == pk_bytes)
            {
                return Some(apply_emergency_freeze(found.clone()));
            }
        }
        // Fallback to active superadmin multisig policy pubkeys
        if let Some(verifier) = self.rollback_cert_verifier() {
            if let Some((_, op_pks)) = verifier.active_superadmin_policy() {
                if let Some(pk_bytes) = decode_hex_32_opt(&needle) {
                    if let Some(idx) = op_pks.iter().position(|p| *p == pk_bytes) {
                        return Some(AdminAccountRecord {
                            admin_id: format!("superadmin-{}", idx + 1),
                            label: format!("superadmin-{}", idx + 1),
                            ed25519_pubkey: pk_bytes,
                            x25519_pubkey: [0u8; 32],
                            roles: vec!["superadmin".to_string()],
                            direct_permissions: Vec::new(),
                            max_decrypt_grants_per_min: None,
                            created_at_lsn: 0,
                            updated_at_lsn: 0,
                            revoked_at_hlc: 0,
                            revoked_reason: None,
                            decrypt_window_start_ms: 0,
                            decrypt_window_count: 0,
                        });
                    }
                }
                if let Some(idx_str) = needle.strip_prefix("superadmin-") {
                    if let Ok(one_based) = idx_str.parse::<usize>() {
                        if one_based >= 1 && one_based <= op_pks.len() {
                            return Some(AdminAccountRecord {
                                admin_id: needle,
                                label: format!("superadmin-{one_based}"),
                                ed25519_pubkey: op_pks[one_based - 1],
                                x25519_pubkey: [0u8; 32],
                                roles: vec!["superadmin".to_string()],
                                direct_permissions: Vec::new(),
                                max_decrypt_grants_per_min: None,
                                created_at_lsn: 0,
                                updated_at_lsn: 0,
                                revoked_at_hlc: 0,
                                revoked_reason: None,
                                decrypt_window_start_ms: 0,
                                decrypt_window_count: 0,
                            });
                        }
                    }
                }
            }
        }
        None
    }

    pub fn put_principal_scope_grant_in_overlay(
        &self,
        overlay: &mut SavepointOverlay,
        rec: &PrincipalScopeGrantRecord,
    ) -> Result<(), HeartwoodDbError> {
        let tree = BPlusTree::new(SPACE_E2EE_SCOPE_GRANTS);
        tree.ensure_initialized(&self.storage, overlay)?;
        let k = format!(
            "{}:{}",
            rec.principal_id.trim().to_ascii_lowercase(),
            rec.scope_id.trim().to_ascii_lowercase()
        );
        let key = encode_sortable_key(&[Value::Text(k)]);
        let raw = bincode::serialize(rec).map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        tree.insert(&self.storage, overlay, &key, &raw, true)?;
        Ok(())
    }

    pub fn get_principal_scope_grant_on(
        source: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        principal_id: &str,
        scope_id: &str,
    ) -> Option<PrincipalScopeGrantRecord> {
        let tree = BPlusTree::new(SPACE_E2EE_SCOPE_GRANTS);
        let k = format!(
            "{}:{}",
            principal_id.trim().to_ascii_lowercase(),
            scope_id.trim().to_ascii_lowercase()
        );
        let key = encode_sortable_key(&[Value::Text(k)]);
        let raw = tree.get(source, overlay, &key).ok()??;
        bincode::deserialize::<PrincipalScopeGrantRecord>(&raw).ok()
    }

    pub fn list_decryption_audit(&self) -> Result<Vec<DecryptionAuditRecord>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let tree = BPlusTree::new(SPACE_DECRYPTION_AUDIT);
        let mut out = Vec::new();
        for (_, raw) in tree.range_scan(&*snap, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<DecryptionAuditRecord>(&raw) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Previews a compensating rollback to `target_lsn` read-only on a wait-free MVCC snapshot
    /// without mutating any live rows or history. Operators should inspect this diff before signing
    /// an `m`-of-`n` `RollbackCert`.
    pub fn dry_run_rollback_to_lsn(
        &self,
        target_lsn: u64,
        skip_tables: &[String],
    ) -> Result<RollbackDryRunReport, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let current_catalog = Arc::clone(&self.catalog.read());
        let mut overlay = self.storage.begin_overlay();
        let (_, tables_to_rollback, unversioned_tables, events_to_reverse, rows_affected) =
            compute_and_apply_compensating_rollback(
                &*snap,
                &mut overlay,
                &current_catalog,
                target_lsn,
                snap.lsn + 1,
                skip_tables,
                false,
            )?;
        Ok(RollbackDryRunReport {
            current_head_lsn: snap.lsn,
            target_lsn,
            tables_to_rollback,
            unversioned_tables,
            events_to_reverse,
            rows_affected,
        })
    }

    pub fn set_signed_endpoint_executor(&self, executor: Arc<dyn SignedEndpointExecutor>) {
        *self.signed_executor.write() = Some(executor);
    }

    pub fn set_named_signed_endpoint_executor(
        &self,
        app_id: &str,
        executor: Arc<dyn SignedEndpointExecutor>,
    ) {
        self.named_signed_executors
            .write()
            .insert(app_id.trim().to_ascii_lowercase(), executor);
    }

    pub fn remove_named_signed_endpoint_executor(&self, app_id: &str) {
        self.named_signed_executors
            .write()
            .remove(&app_id.trim().to_ascii_lowercase());
    }

    pub fn signed_endpoint_executor(&self) -> Option<Arc<dyn SignedEndpointExecutor>> {
        self.signed_executor.read().clone()
    }

    pub fn signed_endpoint_executor_for_app(
        &self,
        app_id: Option<&str>,
    ) -> Option<Arc<dyn SignedEndpointExecutor>> {
        if let Some(aid) = app_id {
            let low = aid.trim().to_ascii_lowercase();
            if let Some(exec) = self.named_signed_executors.read().get(&low).cloned() {
                return Some(exec);
            }
        }
        self.signed_executor.read().clone()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn signed_call_cache_key(
        pfs_session_id: Option<&str>,
        endpoint_id: &str,
        principal_id: &str,
        key_id: &str,
        nonce: &str,
        timestamp_ms: u64,
        req_bytes: &[u8],
        client_sig: &[u8],
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"HW_PREVERIFIED_SIG_V1");
        let sid = pfs_session_id.map(str::trim).unwrap_or("");
        h.update(&(sid.len() as u32).to_le_bytes());
        h.update(sid.as_bytes());
        h.update(&(endpoint_id.len() as u32).to_le_bytes());
        h.update(endpoint_id.as_bytes());
        h.update(&(principal_id.len() as u32).to_le_bytes());
        h.update(principal_id.as_bytes());
        h.update(&(key_id.len() as u32).to_le_bytes());
        h.update(key_id.as_bytes());
        h.update(&(nonce.len() as u32).to_le_bytes());
        h.update(nonce.as_bytes());
        h.update(&timestamp_ms.to_le_bytes());
        h.update(&(req_bytes.len() as u32).to_le_bytes());
        h.update(req_bytes);
        h.update(&(client_sig.len() as u32).to_le_bytes());
        h.update(client_sig);
        *h.finalize().as_bytes()
    }

    /// Enforces single-use `(domain, actor_id, endpoint_id, x-hw-nonce)` anti-replay across the
    /// active signature skew window for signed `GET` queries, SSE connects, and `/blobs` uploads.
    pub fn check_and_record_read_nonce(
        &self,
        domain: &str,
        actor_id: &str,
        endpoint_id: &str,
        nonce: &str,
        now_ms: u64,
        window_ms: u64,
    ) -> Result<(), String> {
        let mut h = blake3::Hasher::new();
        h.update(b"HW_READ_NONCE_GUARD_V1\0");
        for part in [
            domain.as_bytes(),
            actor_id.trim().to_ascii_lowercase().as_bytes(),
            endpoint_id.as_bytes(),
            nonce.trim().as_bytes(),
        ] {
            h.update(&(part.len() as u32).to_le_bytes());
            h.update(part);
        }
        let key = *h.finalize().as_bytes();
        let mut guard = self.read_nonce_replay.lock();
        if guard.len() >= 16_384 {
            guard.retain(|_, exp| *exp > now_ms);
            if guard.len() >= 32_768 {
                guard.clear();
            }
        }
        if let Some(&exp) = guard.get(&key) {
            if exp > now_ms {
                return Err(format!(
                    "Replayed x-hw-nonce '{nonce}' rejected by sliding anti-replay window"
                ));
            }
        }
        guard.insert(key, now_ms.saturating_add(window_ms));
        Ok(())
    }

    pub fn mark_signed_call_preverified(&self, key: [u8; 32]) {
        let mut g = self.preverified_sig_digests.lock();
        if g.len() >= 16_384 {
            g.clear();
        }
        g.insert(key);
    }

    fn consume_preverified_signed_call(&self, key: &[u8; 32]) -> bool {
        self.preverified_sig_digests.lock().remove(key)
    }

    /// Runs off-lock `Ed25519` pre-verification for any `SignedEndpointCall` in a remote `DagVertex`.
    /// Records verified digests so `apply_lock` skips redundant second curve verification!
    pub fn preverify_remote_signed_cmd(&self, payload: &CmdPayload) {
        self.preverify_remote_signed_cmd_for_app(None, payload);
    }

    pub fn preverify_remote_signed_cmd_for_app(
        &self,
        app_id: Option<&str>,
        payload: &CmdPayload,
    ) {
        if let CmdPayload::ScopedAppCommand {
            app_id: target_app,
            inner_payload,
            ..
        } = payload
        {
            if let Some(bridge) = self.hosted_app_bridge() {
                bridge.preverify_scoped_app_cmd(target_app, inner_payload);
            }
            return;
        }
        let CmdPayload::SignedEndpointCall {
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
            client_sig,
            pfs_session_id,
        } = payload
        else {
            return;
        };
        let Some(exec) = self.signed_endpoint_executor_for_app(app_id) else {
            return;
        };
        let cat = Arc::clone(&self.catalog.read());
        if exec
            .preverify_signature(
                &self.storage,
                &cat,
                pfs_session_id.as_deref(),
                endpoint_id,
                principal_id,
                key_id,
                nonce,
                *timestamp_ms,
                req_bytes,
                client_sig,
            )
            .is_ok()
        {
            let k = Self::signed_call_cache_key(
                pfs_session_id.as_deref(),
                endpoint_id,
                principal_id,
                key_id,
                nonce,
                *timestamp_ms,
                req_bytes,
                client_sig,
            );
            self.mark_signed_call_preverified(k);
        }
    }

    /// Configures deterministic consensus-wave HLC retention windows (`0` disables pruning for that ring).
    /// Must be configured identically across all BFT validators so `root_blake3` state roots remain identical.
    pub fn set_ttl_retention(&self, idempotency_ttl_ms: u64, nosql_event_ttl_ms: u64) {
        self.idempotency_ttl_ms
            .store(idempotency_ttl_ms, Ordering::Release);
        self.nosql_event_ttl_ms
            .store(nosql_event_ttl_ms, Ordering::Release);
    }

    pub fn idempotency_cache_count(&self) -> Result<u64, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Ok(BPlusTree::new(SPACE_TX_IDEMPOTENCY).total_count(&*snap, None)?)
    }

    pub fn nosql_event_ring_count(&self) -> Result<u64, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        Ok(BPlusTree::new(SPACE_NOSQL_EVENTS).total_count(&*snap, None)?)
    }

    pub fn storage(&self) -> &StorageManager {
        &self.storage
    }

    pub fn blob_vault(&self) -> &BlobVault {
        &self.blob_vault
    }

    /// Atomically rotates the local `BlobVault` `.chk` chunk-store encryption key in lockstep
    /// with `StorageManager::rotate_disk_encryption_key`.
    pub fn rotate_blob_chunk_store_dek(
        &self,
        new_dek: &[u8; 32],
    ) -> Result<usize, HeartwoodDbError> {
        Ok(self
            .blob_vault
            .chunk_store()
            .rotate_node_dek(new_dek)
            .map_err(BlobVaultError::from)?)
    }

    pub fn catalog_snapshot(&self) -> Arc<Catalog> {
        Arc::clone(&self.catalog.read())
    }

    pub fn applied_lsn(&self) -> u64 {
        self.storage.last_applied_lsn()
    }

    pub fn prepared_cache_len(&self) -> usize {
        self.sql_exec.cache.len()
    }

    /// Waits until this node's applied wave LSN reaches `min_lsn` (`ReadMode::SessionCausal`).
    pub async fn wait_for_lsn(
        &self,
        min_lsn: u64,
        timeout: Duration,
    ) -> Result<u64, HeartwoodDbError> {
        if min_lsn == 0 {
            return Ok(self.applied_lsn());
        }
        let cur = self.applied_lsn();
        if cur >= min_lsn {
            return Ok(cur);
        }
        let mut rx = self.lsn_rx.clone();
        let wait_fut = async {
            loop {
                let v = *rx.borrow_and_update();
                if v >= min_lsn {
                    return v;
                }
                if rx.changed().await.is_err() {
                    return self.applied_lsn();
                }
            }
        };

        match tokio::time::timeout(timeout, wait_fut).await {
            Ok(reached) if reached >= min_lsn => Ok(reached),
            _ => Err(HeartwoodDbError::CausalReadTimeout {
                target_lsn: min_lsn,
                current_lsn: self.applied_lsn(),
            }),
        }
    }

    /// Executes a read-only SQL `SELECT` 100% wait-free against a pinned `Arc<SnapshotView>`!
    /// Automatically merges cold encrypted WORM history segments when `INCLUDE ARCHIVE` is specified.
    pub fn query_sql(
        &self,
        sql: &str,
        params: &SqlParams,
    ) -> Result<(u64, QueryResultSet), HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let catalog = Arc::clone(&self.catalog.read());
        let rs = self
            .sql_exec
            .execute_query_readonly(&*snap, None, &catalog, sql, params, snap.hlc_ts)?;

        if let Some(ref hist_table_name) = rs.include_archive_table {
            if let Some(hist_schema) = catalog.tables.get(hist_table_name) {
                let stmts = self.sql_exec.cache.parse_cached(sql)?;
                if let Some(Statement::Select(sel)) = stmts.first() {
                    let filter = extract_archive_pruning_filter(
                        sel.selection.as_ref(),
                        hist_schema,
                        params,
                        snap.hlc_ts,
                    );
                    let archived_rows =
                        self.load_worm_archived_rows_sync(&*snap, hist_schema, &filter)?;
                    if !archived_rows.is_empty() {
                        let merged = self.sql_exec.exec_select_with_extra_rows(
                            &*snap,
                            None,
                            &catalog,
                            sel,
                            params,
                            snap.hlc_ts,
                            Some(archived_rows),
                        )?;
                        return Ok((snap.lsn, merged));
                    }
                }
            }
        }
        Ok((snap.lsn, rs))
    }

    /// Async variant of `query_sql` capable of pulling cold WORM archive chunks from remote quorum peers,
    /// pruning non-matching segments via `(min_hlc_ts, max_hlc_ts)`, `(min_lsn, max_lsn)`, and `entity_bloom_256`!
    pub async fn query_sql_async(
        &self,
        sql: &str,
        params: &SqlParams,
    ) -> Result<(u64, QueryResultSet), HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let catalog = Arc::clone(&self.catalog.read());
        let rs = self
            .sql_exec
            .execute_query_readonly(&*snap, None, &catalog, sql, params, snap.hlc_ts)?;

        if let Some(ref hist_table_name) = rs.include_archive_table {
            let segments = self.list_archive_segments_on_source(&*snap, hist_table_name)?;
            if !segments.is_empty() {
                let stmts = self.sql_exec.cache.parse_cached(sql)?;
                if let Some(Statement::Select(sel)) = stmts.first() {
                    let Some(hist_schema) = catalog.tables.get(hist_table_name) else {
                        return Ok((snap.lsn, rs));
                    };
                    let filter = extract_archive_pruning_filter(
                        sel.selection.as_ref(),
                        hist_schema,
                        params,
                        snap.hlc_ts,
                    );
                    let layout = hist_schema.tuple_layout();
                    let mut archived_rows = Vec::new();
                    for seg in segments {
                        if !filter.matches(&seg) {
                            continue;
                        }
                        let bytes = self.blob_vault.read_blob(&seg.blob_manifest).await?;
                        let raw_tuples: Vec<Vec<u8>> = bincode::deserialize(&bytes)
                            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                        for tup in raw_tuples {
                            archived_rows.push(layout.decode_all_with_version(&tup)?);
                        }
                    }
                    if !archived_rows.is_empty() {
                        let merged = self.sql_exec.exec_select_with_extra_rows(
                            &*snap,
                            None,
                            &catalog,
                            sel,
                            params,
                            snap.hlc_ts,
                            Some(archived_rows),
                        )?;
                        return Ok((snap.lsn, merged));
                    }
                }
            }
        }
        Ok((snap.lsn, rs))
    }

    /// Executes an AST-verified read-only `SelectStmt` on Tokio's dedicated blocking thread pool
    /// (`tokio::task::spawn_blocking`) with automatic `LIMIT (max_rows + 1)` AST pushdown and
    /// pre-JSON row truncation, preventing analytical `JOIN`/`GROUP BY` scans from stalling
    /// async HTTP/2 + Mysticeti BFT reactor threads.
    pub async fn query_select_stmt_bounded_blocking(
        &self,
        mut sel: heartwood_sql::ast::SelectStmt,
        params: SqlParams,
        max_rows: usize,
    ) -> Result<(u64, Vec<String>, Vec<serde_json::Value>, bool), HeartwoodDbError> {
        let cap_plus_one = (max_rows.saturating_add(1)) as i64;
        match sel.limit {
            None => {
                sel.limit = Some(heartwood_sql::ast::Expr::Int(cap_plus_one));
            }
            Some(heartwood_sql::ast::Expr::Int(n)) if n > cap_plus_one => {
                sel.limit = Some(heartwood_sql::ast::Expr::Int(cap_plus_one));
            }
            _ => {}
        }
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let snap = db.storage.latest_snapshot();
            let catalog = Arc::clone(&db.catalog.read());
            let mut rs = db.sql_exec.exec_select_with_extra_rows(
                &*snap,
                None,
                &catalog,
                &sel,
                &params,
                snap.hlc_ts,
                None,
            )?;
            let truncated = rs.rows.len() > max_rows;
            if truncated {
                rs.rows.truncate(max_rows);
            }
            let json_rows = rs.to_json_rows();
            Ok((snap.lsn, rs.columns, json_rows, truncated))
        })
        .await
        .map_err(|e| HeartwoodDbError::Serialization(format!("Blocking SQL worker panicked: {e}")))?
    }

    /// Returns `(matched_segments, total_segments)` after applying `entity_bloom_256` and HLC/LSN zone-map pruning.
    pub fn explain_archive_pruning(
        &self,
        sql: &str,
        params: &SqlParams,
    ) -> Result<(usize, usize), HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let catalog = Arc::clone(&self.catalog.read());
        let stmts = self.sql_exec.cache.parse_cached(sql)?;
        let Some(Statement::Select(sel)) = stmts.first() else {
            return Ok((0, 0));
        };
        let Some(hist_schema) = catalog.tables.get(&sel.from.name) else {
            return Ok((0, 0));
        };
        let segments = self.list_archive_segments_on_source(&*snap, &hist_schema.name)?;
        let total = segments.len();
        let filter = extract_archive_pruning_filter(
            sel.selection.as_ref(),
            hist_schema,
            params,
            snap.hlc_ts,
        );
        let matched = segments.iter().filter(|s| filter.matches(s)).count();
        Ok((matched, total))
    }

    pub fn list_archive_segments(
        &self,
        history_table: &str,
    ) -> Result<Vec<HistoryArchiveSegment>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        self.list_archive_segments_on_source(&*snap, history_table)
    }

    fn list_archive_segments_on_source(
        &self,
        source: &impl PageSource,
        history_table: &str,
    ) -> Result<Vec<HistoryArchiveSegment>, HeartwoodDbError> {
        let tree = BPlusTree::new(SPACE_HISTORY_ARCHIVES);
        let prefix = encode_sortable_key(&[Value::Text(history_table.to_string())]);
        let entries = tree.scan_prefix_entries(source, None, &prefix)?;
        let mut out = Vec::with_capacity(entries.len());
        for (_, raw) in entries {
            let seg: HistoryArchiveSegment = bincode::deserialize(&raw)
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            out.push(seg);
        }
        Ok(out)
    }

    fn load_worm_archived_rows_sync(
        &self,
        source: &impl PageSource,
        hist_schema: &TableSchema,
        filter: &ArchivePruningFilter,
    ) -> Result<Vec<(u64, Vec<Value>)>, HeartwoodDbError> {
        let segments = self.list_archive_segments_on_source(source, &hist_schema.name)?;
        let layout = hist_schema.tuple_layout();
        let mut all_rows = Vec::new();
        for seg in segments {
            if !filter.matches(&seg) {
                continue;
            }
            let bytes = self.blob_vault.read_blob_local_sync(&seg.blob_manifest)?;
            let raw_tuples: Vec<Vec<u8>> = bincode::deserialize(&bytes)
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            for tup in raw_tuples {
                all_rows.push(layout.decode_all_with_version(&tup)?);
            }
        }
        Ok(all_rows)
    }

    /// Reads a document from a co-existing NoSQL JSON collection against a lock-free `SnapshotView`.
    pub fn get_nosql_doc(
        &self,
        collection: &str,
        doc_id: &str,
    ) -> Result<(u64, Option<serde_json::Value>), HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let space_opt = self
            .catalog
            .read()
            .nosql_collections
            .get(&collection.to_ascii_lowercase())
            .copied();
        let Some(space_id) = space_opt else {
            return Ok((snap.lsn, None));
        };
        let tree = BPlusTree::new(space_id);
        let key = encode_sortable_key(&[Value::Text(doc_id.to_string())]);
        let Some(bytes) = tree.get(&*snap, None, &key)? else {
            return Ok((snap.lsn, None));
        };
        let doc: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        Ok((snap.lsn, Some(doc)))
    }

    /// Scans documents in a NoSQL collection with an optional JSON pointer equality filter.
    pub fn filter_nosql_docs(
        &self,
        collection: &str,
        json_pointer: Option<&str>,
        expected_val: Option<&serde_json::Value>,
    ) -> Result<Vec<(String, serde_json::Value)>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let space_opt = self
            .catalog
            .read()
            .nosql_collections
            .get(&collection.to_ascii_lowercase())
            .copied();
        let Some(space_id) = space_opt else {
            return Ok(Vec::new());
        };
        let tree = BPlusTree::new(space_id);
        let entries = tree.range_scan(&*snap, None, None, None)?;
        let mut out = Vec::new();
        for (_, raw_bytes) in entries {
            let stored: StoredNoSqlDoc = serde_json::from_slice(&raw_bytes)
                .or_else(|_| {
                    serde_json::from_slice::<serde_json::Value>(&raw_bytes).map(|v| {
                        StoredNoSqlDoc {
                            id: v
                                .get("id")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_string(),
                            doc: v,
                        }
                    })
                })
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;

            if let (Some(ptr), Some(exp)) = (json_pointer, expected_val) {
                if stored.doc.pointer(ptr) != Some(exp) {
                    continue;
                }
            }
            out.push((stored.id, stored.doc));
        }
        Ok(out)
    }

    /// Applies a committed Mysticeti-BFT wave deterministically with per-command `SAVEPOINT` isolation,
    /// idempotency deduplication, unified `<table>_history` + WORM blob pinning, and atomic `SnapshotView` publish!
    pub fn apply_committed_batch(
        &self,
        lsn: u64,
        hlc_ts: u64,
        commands: &[StateMachineCmd],
    ) -> Result<Vec<CmdOutcome>, HeartwoodDbError> {
        self.apply_committed_batch_with_sync(lsn, hlc_ts, commands, true)
    }

    pub fn apply_committed_batch_with_sync(
        &self,
        lsn: u64,
        hlc_ts: u64,
        commands: &[StateMachineCmd],
        sync_wal: bool,
    ) -> Result<Vec<CmdOutcome>, HeartwoodDbError> {
        self.apply_committed_batch_with_sync_for_app(None, lsn, hlc_ts, commands, sync_wal)
    }

    pub fn apply_committed_batch_with_sync_for_app(
        &self,
        scoped_app_id: Option<&str>,
        lsn: u64,
        hlc_ts: u64,
        commands: &[StateMachineCmd],
        sync_wal: bool,
    ) -> Result<Vec<CmdOutcome>, HeartwoodDbError> {
        if lsn <= self.storage.last_applied_lsn() {
            let snap = self.storage.latest_snapshot();
            let mut cached_out = Vec::with_capacity(commands.len());
            let idemp_tree = BPlusTree::new(SPACE_TX_IDEMPOTENCY);
            for cmd in commands {
                let k = encode_sortable_key(&[Value::Text(cmd.idempotency_key.clone())]);
                if let Some(raw) = idemp_tree.get(&*snap, None, &k)? {
                    let (_, o) = decode_idempotency_record(&raw)?;
                    cached_out.push(o);
                } else {
                    cached_out.push(CmdOutcome::SqlOk {
                        lsn,
                        rows_affected: 0,
                        returning: None,
                    });
                }
            }
            return Ok(cached_out);
        }

        let mut overlay = self.storage.begin_overlay();
        let orig_catalog = Arc::clone(&self.catalog.read());
        let mut working_catalog: Arc<Catalog> = Arc::clone(&orig_catalog);

        let idemp_tree = BPlusTree::new(SPACE_TX_IDEMPOTENCY);
        idemp_tree.ensure_initialized(&self.storage, &mut overlay)?;
        let idemp_exp_tree = BPlusTree::new(SPACE_TX_IDEMPOTENCY_EXPIRY);
        idemp_exp_tree.ensure_initialized(&self.storage, &mut overlay)?;
        let blob_pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        blob_pin_tree.ensure_initialized(&self.storage, &mut overlay)?;

        // Deterministically prune expired `SPACE_TX_IDEMPOTENCY` and `SPACE_NOSQL_EVENTS` entries
        // using ONLY the committed wave's `hlc_ts` (never local wall clock!) so all BFT replicas
        // maintain bit-for-bit identical `root_blake3` state roots!
        prune_expired_system_rings_deterministic(
            &self.storage,
            &mut overlay,
            hlc_ts,
            self.idempotency_ttl_ms.load(Ordering::Acquire),
            self.nosql_event_ttl_ms.load(Ordering::Acquire),
        )?;

        let mut outcomes = Vec::with_capacity(commands.len());
        let mut committed_events: Vec<ChangeEvent> = Vec::new();
        let mut committed_blob_pins: Vec<(heartwood_btree::BlobManifestRef, u64)> = Vec::new();
        let mut event_seq = 0u32;

        for cmd in commands {
            if !cmd.idempotency_key.is_empty() {
                let idemp_key = encode_sortable_key(&[Value::Text(cmd.idempotency_key.clone())]);
                if let Some(prev_bytes) =
                    idemp_tree.get(&self.storage, Some(&overlay), &idemp_key)?
                {
                    let (_, prev_outcome) = decode_idempotency_record(&prev_bytes)?;
                    outcomes.push(prev_outcome);
                    continue;
                }
            }

            let sp = overlay.savepoint();
            let saved_catalog = Arc::clone(&working_catalog);
            let saved_seq = event_seq;

            let exec_res = self.apply_single_cmd(
                scoped_app_id,
                lsn,
                hlc_ts,
                sync_wal,
                &mut event_seq,
                &mut overlay,
                &mut working_catalog,
                &cmd.payload,
            );

            let outcome = match exec_res {
                Ok((ok_outcome, cmd_events, cmd_pins)) => {
                    for (manifest, retain_until) in &cmd_pins {
                        persist_blob_pin_in_overlay(
                            &self.storage,
                            &mut overlay,
                            manifest,
                            *retain_until,
                        )?;
                    }
                    overlay.release_savepoint(sp)?;
                    committed_events.extend(cmd_events);
                    committed_blob_pins.extend(cmd_pins);
                    ok_outcome
                }
                Err(rejected_outcome) => {
                    overlay.rollback_to_savepoint(sp)?;
                    working_catalog = saved_catalog;
                    event_seq = saved_seq;
                    rejected_outcome
                }
            };

            if !cmd.idempotency_key.is_empty() {
                let idemp_key = encode_sortable_key(&[Value::Text(cmd.idempotency_key.clone())]);
                let encoded_record = encode_idempotency_record(hlc_ts, &outcome)?;
                idemp_tree.insert(
                    &self.storage,
                    &mut overlay,
                    &idemp_key,
                    &encoded_record,
                    true,
                )?;
                let exp_key = encode_sortable_key(&[
                    Value::BigInt(hlc_ts as i64),
                    Value::Text(cmd.idempotency_key.clone()),
                ]);
                let exp_val = bincode::serialize(&(hlc_ts, cmd.idempotency_key.as_str()))
                    .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                idemp_exp_tree.insert(
                    &self.storage,
                    &mut overlay,
                    &exp_key,
                    &exp_val,
                    true,
                )?;
            }

            outcomes.push(outcome);
        }

        let catalog_mutated = !Arc::ptr_eq(&orig_catalog, &working_catalog);
        if catalog_mutated {
            let cat_hist_tree = BPlusTree::new(SPACE_CATALOG_HISTORY);
            cat_hist_tree.ensure_initialized(&self.storage, &mut overlay)?;
            let cat_hist_key = encode_sortable_key(&[
                Value::BigInt(lsn as i64),
                Value::BigInt(hlc_ts as i64),
            ]);
            let prev_cat_bytes = orig_catalog.to_bytes()?;
            cat_hist_tree.insert(
                &self.storage,
                &mut overlay,
                &cat_hist_key,
                &prev_cat_bytes,
                true,
            )?;
            overlay.set_catalog_meta(working_catalog.to_bytes()?);
        }
        self.storage
            .commit_overlay_with_sync(lsn, hlc_ts, overlay, sync_wal)?;
        if catalog_mutated {
            *self.catalog.write() = working_catalog;
        }
        if commands.iter().any(|c| {
            matches!(
                c.payload,
                CmdPayload::UpsertAdminRole { .. }
                    | CmdPayload::UpsertAdminAccount { .. }
                    | CmdPayload::RevokeAdminAccount { .. }
                    | CmdPayload::UpsertServiceRole { .. }
                    | CmdPayload::UpsertServiceAccount { .. }
                    | CmdPayload::RevokeServiceAccount { .. }
                    | CmdPayload::RotateSuperadmins { .. }
                    | CmdPayload::RollbackToLsn { .. }
            )
        }) {
            self.invalidate_role_caches();
        }

        for (manifest, retain_until) in committed_blob_pins {
            self.blob_vault.pin_manifest(manifest, retain_until);
        }

        if let Some(bridge) = self.hosted_app_bridge() {
            bridge.record_wave_checkpoint(lsn);
        }

        let _ = self.lsn_tx.send(lsn);
        for ev in committed_events {
            let _ = self.event_tx.send(ev);
        }

        Ok(outcomes)
    }

    /// Generates deterministic `DropExpiredTimeSeries` commands for every `TIME SERIES TABLE`
    /// whose configured `RETENTION` window has elapsed relative to `current_hlc_ts`.
    pub fn prepare_timeseries_retention_commands(&self, current_hlc_ts: u64) -> Vec<StateMachineCmd> {
        let catalog = self.catalog_snapshot();
        let mut cmds = Vec::new();
        for tbl in catalog.tables.values() {
            if !tbl.is_timeseries {
                continue;
            }
            let Some(ret_ms) = tbl.retention_ms else {
                continue;
            };
            let cutoff_ts = current_hlc_ts.saturating_sub(ret_ms) as i64;
            cmds.push(StateMachineCmd {
                idempotency_key: format!("ts-ret:{}:{cutoff_ts}", tbl.name),
                payload: CmdPayload::DropExpiredTimeSeries {
                    table: tbl.name.clone(),
                    cutoff_ts,
                    max_rows: 10_000,
                },
            });
        }
        cmds
    }

    /// Reconstructs historical `ChangeEvent`s for `lsn > since_lsn` directly from `<table>_history`
    /// (`idx_<table>_history_lsn`) + `1.5 us` Living-Ring hydration—with ZERO duplicate `_event_log`!
    pub fn read_events_since(
        &self,
        target_filter: Option<&str>,
        since_lsn: u64,
    ) -> Result<Vec<ChangeEvent>, HeartwoodDbError> {
        self.read_events_since_filtered(target_filter, since_lsn, None)
    }

    /// Reconstructs historical `ChangeEvent`s for `lsn > since_lsn` with optional server-side SQL `WHERE` pushdown!
    pub fn read_events_since_filtered(
        &self,
        target_filter: Option<&str>,
        since_lsn: u64,
        filter_sql: Option<&str>,
    ) -> Result<Vec<ChangeEvent>, HeartwoodDbError> {
        let compiled_pred = match filter_sql.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sql) => Some(parse_standalone_expr(sql)?),
            None => None,
        };
        let snap = self.storage.latest_snapshot();
        let catalog = Arc::clone(&self.catalog.read());
        let mut events = Vec::new();

        // 1. Scan matching SQL `<table>_history` tables via `idx_<table>_history_lsn`
        for hist_table in catalog.tables.values().filter(|t| t.is_history_table) {
            let source_name = hist_table
                .history_of
                .as_deref()
                .unwrap_or(&hist_table.name);
            if !matches_name_filter(source_name, target_filter)
                && !matches_name_filter(&hist_table.name, target_filter)
            {
                continue;
            }
            let Some(lsn_ix) = hist_table.indexes.first() else {
                continue;
            };
            let start_key =
                encode_sortable_key(&[Value::BigInt(since_lsn.saturating_add(1) as i64)]);
            let ix_entries =
                BPlusTree::new(lsn_ix.space_id).range_scan(&*snap, None, Some(&start_key), None)?;

            let hist_tree = BPlusTree::new(hist_table.space_id);
            let hist_layout = hist_table.tuple_layout();
            let base_table_opt = catalog.tables.get(source_name);

            for (_, hist_pk_bytes) in ix_entries {
                let Some(tuple_bytes) = hist_tree.get(&*snap, None, &hist_pk_bytes)? else {
                    continue;
                };
                let row = hist_layout.decode_all(&tuple_bytes)?;
                if row.len() < 7 {
                    continue;
                }
                let block_lsn = row[1].as_i128().unwrap_or(0) as u64;
                if block_lsn <= since_lsn {
                    continue;
                }
                let seq = row[2].as_i128().unwrap_or(0) as u32;
                let op = match &row[3] {
                    Value::Text(s) => s.clone(),
                    other => other.to_json().to_string(),
                };
                let hlc_ts = row[4].as_i128().unwrap_or(0) as u64;
                let pk_str = format_pk_string(std::slice::from_ref(&row[0]));

                let changed_idx = hist_table
                    .column_index("changed_fields")
                    .unwrap_or_else(|| row.len().saturating_sub(2));
                let ctx_idx = hist_table
                    .column_index("context")
                    .unwrap_or_else(|| row.len().saturating_sub(1));
                let changed_fields = row[changed_idx].to_json();
                let context = if row[ctx_idx].is_null() {
                    None
                } else {
                    Some(row[ctx_idx].to_json())
                };

                let mut ledger_deltas = Vec::new();
                let mut idx = 5;
                while idx + 1 < changed_idx {
                    let col_name = hist_table.columns[idx]
                        .name
                        .trim_end_matches("_delta")
                        .to_string();
                    let d = row[idx].as_i128().unwrap_or(0);
                    let a = row[idx + 1].as_i128().unwrap_or(0);
                    ledger_deltas.push((col_name, d, a));
                    idx += 2;
                }

                // Hydrate `new_val` from the Living-Ring entity row in 1.5 us (or fall back to `changed_fields`).
                let new_val = if op == "DELETE" {
                    None
                } else if let Some(base_tbl) = base_table_opt {
                    if base_tbl.pk_indices.len() == 1 {
                        let pk_key = encode_sortable_key(std::slice::from_ref(&row[0]));
                        if let Some(live_bytes) =
                            BPlusTree::new(base_tbl.space_id).get(&*snap, None, &pk_key)?
                        {
                            let live_vals = base_tbl.tuple_layout().decode_all(&live_bytes)?;
                            Some(row_to_redacted_json(base_tbl, &live_vals))
                        } else {
                            Some(changed_fields.clone())
                        }
                    } else {
                        Some(changed_fields.clone())
                    }
                } else {
                    Some(changed_fields.clone())
                };

                events.push(ChangeEvent {
                    lsn: block_lsn,
                    seq,
                    hlc_ts,
                    source_kind: SourceKind::SqlTable,
                    target: source_name.to_string(),
                    op,
                    pk: pk_str,
                    old_val: None,
                    new_val,
                    changed_fields,
                    context,
                    ledger_deltas,
                });
            }
        }

        // 2. Also scan lightweight NoSQL collection events if un-filtered or matching a collection
        let nosql_tree = BPlusTree::new(SPACE_NOSQL_EVENTS);
        let ns_start = encode_sortable_key(&[
            Value::BigInt(since_lsn.saturating_add(1) as i64),
            Value::BigInt(0),
        ]);
        for (_, raw) in nosql_tree.range_scan(&*snap, None, Some(&ns_start), None)? {
            let ev: ChangeEvent = serde_json::from_slice(&raw)
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            if ev.lsn > since_lsn && matches_name_filter(&ev.target, target_filter) {
                events.push(ev);
            }
        }

        if let Some(ref pred) = compiled_pred {
            events.retain(|ev| eval_change_event_predicate(pred, ev));
        }
        events.sort_by_key(|e| (e.lsn, e.seq));
        Ok(events)
    }

    /// Resumable `.changes(since_lsn)` stream backed directly by unified `<table>_history` + live push!
    pub fn watch_changes(
        &self,
        target_filter: Option<String>,
        since_lsn: u64,
    ) -> Result<Pin<Box<dyn Stream<Item = ChangeEvent> + Send>>, HeartwoodDbError> {
        self.watch_changes_filtered(target_filter, since_lsn, None)
    }

    /// Resumable `.changes(since_lsn, WHERE ...)` stream with server-side SQL predicate pushdown!
    pub fn watch_changes_filtered(
        &self,
        target_filter: Option<String>,
        since_lsn: u64,
        filter_sql: Option<&str>,
    ) -> Result<Pin<Box<dyn Stream<Item = ChangeEvent> + Send>>, HeartwoodDbError> {
        let compiled_pred = match filter_sql.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sql) => Some(Arc::new(parse_standalone_expr(sql)?)),
            None => None,
        };
        let mut live_rx = self.event_tx.subscribe();
        let mut historical = self.read_events_since(target_filter.as_deref(), since_lsn)?;
        let mut watermark: (u64, u32) = historical
            .last()
            .map(|e| (e.lsn, e.seq))
            .unwrap_or((since_lsn, u32::MAX));
        if let Some(ref pred) = compiled_pred {
            historical.retain(|ev| eval_change_event_predicate(pred, ev));
        }

        let (tx, rx) = tokio::sync::mpsc::channel::<ChangeEvent>(1024);
        tokio::spawn(async move {
            for ev in historical {
                if tx.send(ev).await.is_err() {
                    return;
                }
            }
            loop {
                match live_rx.recv().await {
                    Ok(ev) => {
                        if (ev.lsn, ev.seq) <= watermark {
                            continue;
                        }
                        watermark = (ev.lsn, ev.seq);
                        if !matches_name_filter(&ev.target, target_filter.as_deref()) {
                            continue;
                        }
                        if let Some(ref pred) = compiled_pred {
                            if !eval_change_event_predicate(pred, &ev) {
                                continue;
                            }
                        }
                        if tx.send(ev).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    /// Seals expired `HOT` history rows into `ChaCha20-Poly1305` + `BLAKE3` WORM quorum chunks
    /// and generates deterministic `ArchiveHistoryRows` commands for consensus commit!
    pub async fn prepare_worm_archive_commands(
        &self,
        current_hlc_ts: u64,
    ) -> Result<Vec<(HistoryArchiveSegment, StateMachineCmd)>, HeartwoodDbError> {
        let snap = self.storage.latest_snapshot();
        let catalog = Arc::clone(&self.catalog.read());
        let mut prepared = Vec::new();

        for base_table in catalog.tables.values().filter(|t| !t.is_history_table) {
            if !base_table.history.enabled {
                continue;
            }
            if base_table.history.hot_duration_ms.is_none()
                && base_table.history.hot_max_bytes.is_none()
            {
                continue;
            }
            let Some(ref h_name) = base_table.history_table_name else {
                continue;
            };
            let Some(hist_table) = catalog.tables.get(h_name) else {
                continue;
            };

            let candidates = collect_archivable_history_rows(
                &*snap,
                base_table,
                hist_table,
                current_hlc_ts,
            )?;
            if candidates.is_empty() {
                continue;
            }

            let row_count = candidates.len() as u64;
            let mut min_lsn = u64::MAX;
            let mut max_lsn = 0u64;
            let mut min_hlc = u64::MAX;
            let mut max_hlc = 0u64;
            let mut raw_tuples_for_archive = Vec::with_capacity(candidates.len());
            let mut entity_keys = Vec::with_capacity(candidates.len());

            for (raw_tuple, vals) in &candidates {
                let lsn = vals[1].as_i128().unwrap_or(0) as u64;
                let hlc = vals[4].as_i128().unwrap_or(0) as u64;
                min_lsn = min_lsn.min(lsn);
                max_lsn = max_lsn.max(lsn);
                min_hlc = min_hlc.min(hlc);
                max_hlc = max_hlc.max(hlc);
                entity_keys.push(format_pk_string(std::slice::from_ref(&vals[0])));
                raw_tuples_for_archive.push(raw_tuple.clone());
            }
            let entity_bloom_256 = HistoryArchiveSegment::build_entity_bloom(&entity_keys);

            let payload_bytes = bincode::serialize(&raw_tuples_for_archive)
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            let blob_manifest = self
                .blob_vault
                .upload_system_worm_blob("application/x-heartwood-worm-history", &payload_bytes)
                .await?;

            let worm_retain_until_hlc = if base_table.history.immutable_worm {
                let arch_ms = base_table
                    .history
                    .archive_duration_ms
                    .unwrap_or(DEFAULT_WORM_SEVEN_YEARS_MS);
                max_hlc.saturating_add(arch_ms)
            } else {
                0
            };

            let segment_id = format!("{h_name}_{min_lsn}_{max_lsn}_{max_hlc}");
            let segment = HistoryArchiveSegment {
                segment_id: segment_id.clone(),
                history_table: h_name.clone(),
                source_table: base_table.name.clone(),
                row_count,
                min_lsn,
                max_lsn,
                min_hlc_ts: min_hlc,
                max_hlc_ts: max_hlc,
                worm_retain_until_hlc,
                blob_manifest,
                entity_bloom_256,
            };

            let cmd = StateMachineCmd {
                idempotency_key: format!("worm-archive-{segment_id}"),
                payload: CmdPayload::ArchiveHistoryRows {
                    history_table: h_name.clone(),
                    max_hlc_inclusive: max_hlc,
                    max_rows: candidates.len(),
                    segment: segment.clone(),
                },
            };
            prepared.push((segment, cmd));
        }

        Ok(prepared)
    }

    /// Convenience helper for local/standalone compaction: uploads expired hot rows to `BlobVault`
    /// with 7-year WORM lock and atomically commits `ArchiveHistoryRows` at `next_lsn`.
    pub async fn compact_expired_history_local(
        &self,
        next_lsn: u64,
        current_hlc_ts: u64,
    ) -> Result<Vec<HistoryArchiveSegment>, HeartwoodDbError> {
        let prepared = self.prepare_worm_archive_commands(current_hlc_ts).await?;
        if prepared.is_empty() {
            return Ok(Vec::new());
        }
        let segments: Vec<HistoryArchiveSegment> =
            prepared.iter().map(|(s, _)| s.clone()).collect();
        let cmds: Vec<StateMachineCmd> = prepared.into_iter().map(|(_, c)| c).collect();
        self.apply_committed_batch(next_lsn, current_hlc_ts, &cmds)?;
        Ok(segments)
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, HeartwoodDbError> {
        Ok(self.storage.export_snapshot()?)
    }

    pub fn import_snapshot(&self, bytes: &[u8]) -> Result<u64, HeartwoodDbError> {
        let lsn = self.storage.import_snapshot(bytes)?;
        let cat = Catalog::from_bytes_or_default(self.storage.catalog_meta().as_deref())?;
        *self.catalog.write() = Arc::new(cat);

        let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        let mut loaded_pins = Vec::new();
        for (_, raw) in pin_tree.range_scan(&self.storage, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<BlobPinRecord>(&raw) {
                loaded_pins.push(rec);
            }
        }
        self.blob_vault.load_pins(loaded_pins);

        if let Some(verifier) = self.rollback_cert_verifier() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let active = Self::read_active_security_threats_on(&self.storage, None, now_ms);
            verifier.sync_active_security_threats(active);
        }

        self.invalidate_role_caches();
        let _ = self.lsn_tx.send(lsn);
        Ok(lsn)
    }

    /// Synchronous local-disk wrapper for `export_database_as_of_async` when all WORM chunks are local.
    pub fn export_database_as_of(
        &self,
        target: AsOfTarget,
        dest_dir: impl AsRef<Path>,
    ) -> Result<HistoricalExportReport, HeartwoodDbError> {
        let dest = dest_dir.as_ref().to_path_buf();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(self.export_database_as_of_async(target, dest)))
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            rt.block_on(self.export_database_as_of_async(target, dest))
        }
    }

    /// Reconstructs and exports a complete, standalone, queryable Heartwood database directory
    /// at a historical sequence number (`AsOfTarget::Lsn`) or timestamp (`AsOfTarget::HlcTimestamp`)
    /// by reversing all SQL (`<table>_history` + cold 7-year WORM segments) and NoSQL deltas applied
    /// after `target` onto a zero-lock Copy-on-Write snapshot!
    pub async fn export_database_as_of_async(
        &self,
        target: AsOfTarget,
        dest_dir: impl AsRef<Path>,
    ) -> Result<HistoricalExportReport, HeartwoodDbError> {
        let dest_dir = dest_dir.as_ref();
        if dest_dir.exists() {
            std::fs::remove_dir_all(dest_dir).map_err(WalError::Io)?;
        }
        std::fs::create_dir_all(dest_dir).map_err(WalError::Io)?;

        let snap = self.storage.latest_snapshot();
        let current_catalog = Arc::clone(&self.catalog.read());

        // 1. Reconstruct historical `Catalog` as of `target` from `SPACE_CATALOG_HISTORY`!
        let mut target_catalog: Catalog = (*current_catalog).clone();
        let cat_hist_tree = BPlusTree::new(SPACE_CATALOG_HISTORY);
        for (k_bytes, prev_cat_bytes) in cat_hist_tree.range_scan(&*snap, None, None, None)? {
            // `k_bytes` encodes `(BigInt(ddl_lsn), BigInt(ddl_hlc))` in big-endian sortable form (`1 + 8 + 1 + 8 = 18` bytes)
            if k_bytes.len() >= 18 {
                let ddl_lsn =
                    u64::from_be_bytes(k_bytes[1..9].try_into().unwrap()) ^ (1u64 << 63);
                let ddl_hlc =
                    u64::from_be_bytes(k_bytes[10..18].try_into().unwrap()) ^ (1u64 << 63);
                if target.is_after_cutoff(ddl_lsn, ddl_hlc) {
                    target_catalog = Catalog::from_bytes_or_default(Some(&prev_cat_bytes))?;
                    break;
                }
            }
        }

        // Verify no destructive `DROP TABLE` or `ALTER TABLE DROP COLUMN` occurred after `target`
        for (tbl_name, target_tbl) in &target_catalog.tables {
            if target_tbl.is_history_table {
                continue;
            }
            let Some(curr_tbl) = current_catalog.tables.get(tbl_name) else {
                return Err(HeartwoodDbError::IrreversibleHistoricalDdl(format!(
                    "Table '{tbl_name}' existed at target cutoff and was subsequently dropped via DROP TABLE"
                )));
            };
            for target_col in &target_tbl.columns {
                if curr_tbl.column_index(&target_col.name).is_none() {
                    return Err(HeartwoodDbError::IrreversibleHistoricalDdl(format!(
                        "Column '{tbl_name}.{}' existed at target cutoff and was subsequently dropped via ALTER TABLE DROP COLUMN",
                        target_col.name
                    )));
                }
            }
        }

        // Load pinned BlobManifestRefs so ChunkedRef history values always resolve losslessly
        let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        let mut pinned_blobs: BTreeMap<String, BlobPinRecord> = BTreeMap::new();
        for (_, raw) in pin_tree.range_scan(&*snap, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<BlobPinRecord>(&raw) {
                pinned_blobs.insert(rec.manifest.blob_id.clone(), rec);
            }
        }
        let resolve_blob = |bid: &str| -> Option<heartwood_btree::BlobManifestRef> {
            pinned_blobs.get(bid).map(|p| p.manifest.clone())
        };

        let dest_vault = BlobVault::open_standalone(dest_dir, b"heartwood-default-dek")?;
        let dest_storage = StorageManager::open(dest_dir)?;
        let mut dest_overlay = dest_storage.begin_overlay();

        let dest_pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        dest_pin_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;
        let dest_arch_tree = BPlusTree::new(SPACE_HISTORY_ARCHIVES);
        dest_arch_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;

        let mut exported_lsn = match target {
            AsOfTarget::Lsn(c) => c.min(snap.lsn),
            AsOfTarget::HlcTimestamp(_) => 0,
        };
        let mut exported_hlc_ts = match target {
            AsOfTarget::Lsn(_) => 0,
            AsOfTarget::HlcTimestamp(c) => c.min(snap.hlc_ts),
        };
        let mut reversed_sql_events = 0u64;
        let mut reversed_tables = Vec::new();
        let mut unversioned_tables = Vec::new();
        let mut referenced_blob_ids: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();

        // 2. Rewind every SQL table present in `target_catalog`
        for (tbl_name, target_tbl) in &target_catalog.tables {
            if target_tbl.is_history_table {
                continue;
            }
            let curr_tbl = current_catalog.tables.get(tbl_name).unwrap();
            let curr_layout = curr_tbl.tuple_layout();
            let curr_tree = BPlusTree::new(curr_tbl.space_id);

            let mut live_rows: BTreeMap<Vec<u8>, (u64, Vec<Value>)> = BTreeMap::new();
            for (pk_bytes, raw_tuple) in curr_tree.range_scan(&*snap, None, None, None)? {
                let (ver, vals) = curr_layout.decode_all_with_version(&raw_tuple)?;
                live_rows.insert(pk_bytes, (ver, vals));
            }

            if !curr_tbl.history.enabled {
                unversioned_tables.push(tbl_name.clone());
            } else if let Some(ref h_name) = curr_tbl.history_table_name {
                reversed_tables.push(tbl_name.clone());
                let curr_hist = current_catalog
                    .tables
                    .get(h_name)
                    .ok_or_else(|| SqlError::UnknownTable(h_name.clone()))?;
                let target_hist = target_catalog
                    .tables
                    .get(h_name)
                    .unwrap_or(curr_hist);
                let hist_layout = curr_hist.tuple_layout();
                let hist_tree = BPlusTree::new(curr_hist.space_id);

                let mut to_undo: Vec<(u64, u32, u64, Vec<Value>)> = Vec::new();
                let mut kept_hot_history: Vec<(u64, Vec<Value>)> = Vec::new();

                // Partition hot `<table>_history` rows into `<= target` (`kept_hot_history`) and `> target` (`to_undo`)
                for (_, raw_h) in hist_tree.range_scan(&*snap, None, None, None)? {
                    let (h_ver, h_vals) = hist_layout.decode_all_with_version(&raw_h)?;
                    let row_lsn = h_vals[1].as_i128().unwrap_or(0) as u64;
                    let row_seq = h_vals[2].as_i128().unwrap_or(0) as u32;
                    let row_hlc = h_vals[4].as_i128().unwrap_or(0) as u64;
                    if target.is_after_cutoff(row_lsn, row_hlc) {
                        to_undo.push((row_lsn, row_seq, row_hlc, h_vals));
                    } else {
                        exported_lsn = exported_lsn.max(row_lsn);
                        exported_hlc_ts = exported_hlc_ts.max(row_hlc);
                        kept_hot_history.push((h_ver, h_vals));
                    }
                }

                // Check cold 7-year WORM archive segments for any archived rows `> target` (or `<= target` to preserve!)
                let segments = self.list_archive_segments_on_source(&*snap, h_name)?;
                for seg in segments {
                    let seg_completely_before = !target.is_after_cutoff(seg.max_lsn, seg.max_hlc_ts);
                    if seg_completely_before {
                        exported_lsn = exported_lsn.max(seg.max_lsn);
                        exported_hlc_ts = exported_hlc_ts.max(seg.max_hlc_ts);
                        let arch_key = encode_sortable_key(&[
                            Value::Text(h_name.clone()),
                            Value::BigInt(seg.min_hlc_ts as i64),
                            Value::BigInt(seg.max_lsn as i64),
                            Value::Text(seg.segment_id.clone()),
                        ]);
                        let arch_val = bincode::serialize(&seg)
                            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                        dest_arch_tree.insert(
                            &dest_storage,
                            &mut dest_overlay,
                            &arch_key,
                            &arch_val,
                            true,
                        )?;
                        referenced_blob_ids.insert(seg.blob_manifest.blob_id.clone());
                    } else {
                        // Segment straddles or lies strictly after `target`: decrypt & partition exact rows!
                        let seg_bytes = self.blob_vault.read_blob(&seg.blob_manifest).await?;
                        let raw_tuples: Vec<Vec<u8>> = bincode::deserialize(&seg_bytes)
                            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                        for tup in raw_tuples {
                            let (h_ver, h_vals) = hist_layout.decode_all_with_version(&tup)?;
                            let row_lsn = h_vals[1].as_i128().unwrap_or(0) as u64;
                            let row_seq = h_vals[2].as_i128().unwrap_or(0) as u32;
                            let row_hlc = h_vals[4].as_i128().unwrap_or(0) as u64;
                            if target.is_after_cutoff(row_lsn, row_hlc) {
                                to_undo.push((row_lsn, row_seq, row_hlc, h_vals));
                            } else {
                                exported_lsn = exported_lsn.max(row_lsn);
                                exported_hlc_ts = exported_hlc_ts.max(row_hlc);
                                kept_hot_history.push((h_ver, h_vals));
                            }
                        }
                    }
                }

                // Sort post-cutoff events in STRICT REVERSE EXECUTION ORDER `(block_lsn DESC, seq DESC)`!
                to_undo.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
                reversed_sql_events += to_undo.len() as u64;

                let changed_col_idx = curr_hist
                    .column_index("changed_fields")
                    .unwrap_or_else(|| curr_hist.columns.len().saturating_sub(2));
                let prev_ver_col_idx = curr_hist.column_index("prev_ver");
                let prev_fields_col_idx = curr_hist.column_index("prev_fields");

                for (_lsn, _seq, _hlc, h_vals) in &to_undo {
                    let op_str = match &h_vals[3] {
                        Value::Text(s) => s.as_str(),
                        _ => "",
                    };
                    let prev_ver = prev_ver_col_idx
                        .and_then(|idx| h_vals.get(idx))
                        .and_then(Value::as_i128)
                        .map(|n| n.max(0) as u64)
                        .unwrap_or(0);
                    let changed_jv = h_vals[changed_col_idx].to_json();
                    let prev_jv_opt = prev_fields_col_idx
                        .and_then(|idx| h_vals.get(idx))
                        .filter(|v| !v.is_null())
                        .map(Value::to_json);

                    let entity_pk_bytes = encode_history_entity_pk(
                        curr_tbl,
                        &h_vals[0],
                        &changed_jv,
                        &resolve_blob,
                    )?;

                    match op_str {
                        "INSERT" => {
                            live_rows.remove(&entity_pk_bytes);
                        }
                        "DELETE" => {
                            let mut restored = vec![Value::Null; curr_tbl.columns.len()];
                            if curr_tbl.pk_indices.len() == 1 {
                                restored[curr_tbl.pk_indices[0]] = h_vals[0].clone();
                            }
                            if let serde_json::Value::Object(ref map) = changed_jv {
                                for (c_name, jv) in map {
                                    if let Some(c_idx) = curr_tbl.column_index(c_name) {
                                        restored[c_idx] = history_json_to_typed_value(
                                            &curr_tbl.name,
                                            c_name,
                                            curr_tbl.columns[c_idx].data_type,
                                            jv,
                                            &resolve_blob,
                                        )?;
                                    }
                                }
                            }
                            for (c_idx, col) in curr_tbl.columns.iter().enumerate() {
                                if col.not_null && restored[c_idx].is_null() {
                                    restored[c_idx] = default_placeholder_for_type(col.data_type);
                                }
                            }
                            let pk_vals: Vec<Value> = curr_tbl
                                .pk_indices
                                .iter()
                                .map(|&i| restored[i].clone())
                                .collect();
                            live_rows.insert(
                                encode_sortable_key(&pk_vals),
                                (prev_ver.max(1), restored),
                            );
                        }
                        "CREDIT" | "DEBIT" | "UPDATE" => {
                            if let Some((_, mut cur_vals)) = live_rows.remove(&entity_pk_bytes) {
                                // 1. Reverse algebraic `LEDGER` / `COUNTER` deltas (`before = after - delta`)
                                let mut h_idx = 5;
                                while h_idx + 1 < changed_col_idx {
                                    let base_col_name = curr_hist.columns[h_idx]
                                        .name
                                        .trim_end_matches("_delta");
                                    if let Some(c_idx) = curr_tbl.column_index(base_col_name) {
                                        let delta = h_vals[h_idx].as_i128().unwrap_or(0);
                                        if delta != 0 {
                                            let cur_amt = cur_vals[c_idx].as_i128().unwrap_or(0);
                                            let before_amt = cur_amt.saturating_sub(delta);
                                            cur_vals[c_idx] = if curr_tbl.columns[c_idx].data_type
                                                == heartwood_btree::DataType::Ledger
                                            {
                                                Value::Ledger(before_amt)
                                            } else {
                                                Value::BigInt(before_amt as i64)
                                            };
                                        }
                                    }
                                    h_idx += 2;
                                }

                                // 2. Restore any standard non-algebraic columns from `prev_fields`
                                if let Some(serde_json::Value::Object(ref prev_map)) = prev_jv_opt {
                                    for (c_name, old_jv) in prev_map {
                                        if let Some(c_idx) = curr_tbl.column_index(c_name) {
                                            cur_vals[c_idx] = history_json_to_typed_value(
                                                &curr_tbl.name,
                                                c_name,
                                                curr_tbl.columns[c_idx].data_type,
                                                old_jv,
                                                &resolve_blob,
                                            )?;
                                        }
                                    }
                                }

                                let prev_pk_vals: Vec<Value> = curr_tbl
                                    .pk_indices
                                    .iter()
                                    .map(|&i| cur_vals[i].clone())
                                    .collect();
                                live_rows.insert(
                                    encode_sortable_key(&prev_pk_vals),
                                    (prev_ver.max(1), cur_vals),
                                );
                            }
                        }
                        _ => {}
                    }
                }

                // Write trimmed `<= target` hot history rows & indexes into `dest_storage`
                let dest_hist_tree = BPlusTree::new(target_hist.space_id);
                dest_hist_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;
                for ix in &target_hist.indexes {
                    BPlusTree::new(ix.space_id)
                        .ensure_initialized(&dest_storage, &mut dest_overlay)?;
                }
                let target_hist_layout = target_hist.tuple_layout();
                for (h_ver, h_vals) in kept_hot_history {
                    let projected_h: Vec<Value> = target_hist
                        .columns
                        .iter()
                        .map(|tc| {
                            curr_hist
                                .column_index(&tc.name)
                                .map(|idx| h_vals[idx].clone())
                                .unwrap_or(Value::Null)
                        })
                        .collect();
                    let h_pk_vals: Vec<Value> = target_hist
                        .pk_indices
                        .iter()
                        .map(|&i| projected_h[i].clone())
                        .collect();
                    let h_pk_bytes = encode_sortable_key(&h_pk_vals);
                    let enc = target_hist_layout.encode_with_version(h_ver, &projected_h)?;
                    dest_hist_tree.insert(
                        &dest_storage,
                        &mut dest_overlay,
                        &h_pk_bytes,
                        &enc,
                        true,
                    )?;
                    for ix in &target_hist.indexes {
                        insert_into_index(
                            &dest_storage,
                            &mut dest_overlay,
                            &target_hist.name,
                            ix,
                            &projected_h,
                            &h_pk_bytes,
                        )?;
                    }
                }
            }

            // Write rewound base rows & rebuild all secondary indexes cleanly for `target_tbl`!
            let dest_tbl_tree = BPlusTree::new(target_tbl.space_id);
            dest_tbl_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;
            for ix in &target_tbl.indexes {
                BPlusTree::new(ix.space_id)
                    .ensure_initialized(&dest_storage, &mut dest_overlay)?;
            }
            let target_layout = target_tbl.tuple_layout();
            for (_old_key, (row_ver, curr_vals)) in live_rows {
                let projected_vals: Vec<Value> = target_tbl
                    .columns
                    .iter()
                    .map(|tc| {
                        curr_tbl
                            .column_index(&tc.name)
                            .map(|idx| curr_vals[idx].clone())
                            .unwrap_or(Value::Null)
                    })
                    .collect();
                for v in &projected_vals {
                    if let Value::Blob(heartwood_btree::BlobValue::ChunkedRef(r)) = v {
                        referenced_blob_ids.insert(r.blob_id.clone());
                    }
                }
                let pk_vals: Vec<Value> = target_tbl
                    .pk_indices
                    .iter()
                    .map(|&i| projected_vals[i].clone())
                    .collect();
                let pk_bytes = encode_sortable_key(&pk_vals);
                let encoded = target_layout.encode_with_version(row_ver, &projected_vals)?;
                dest_tbl_tree.insert(
                    &dest_storage,
                    &mut dest_overlay,
                    &pk_bytes,
                    &encoded,
                    true,
                )?;
                for ix in &target_tbl.indexes {
                    insert_into_index(
                        &dest_storage,
                        &mut dest_overlay,
                        &target_tbl.name,
                        ix,
                        &projected_vals,
                        &pk_bytes,
                    )?;
                }
            }
        }

        // 3. Rewind all NoSQL collections via `SPACE_NOSQL_EVENTS` (`old_val` / `new_val`)!
        let nosql_ev_tree = BPlusTree::new(SPACE_NOSQL_EVENTS);
        let mut kept_nosql_events = Vec::new();
        let mut undo_nosql_events = Vec::new();
        for (_, raw) in nosql_ev_tree.range_scan(&*snap, None, None, None)? {
            let ev: ChangeEvent = serde_json::from_slice(&raw)
                .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
            if target.is_after_cutoff(ev.lsn, ev.hlc_ts) {
                undo_nosql_events.push(ev);
            } else {
                exported_lsn = exported_lsn.max(ev.lsn);
                exported_hlc_ts = exported_hlc_ts.max(ev.hlc_ts);
                kept_nosql_events.push((ev, raw));
            }
        }
        undo_nosql_events.sort_by(|a, b| (b.lsn, b.seq).cmp(&(a.lsn, a.seq)));
        let reversed_nosql_events = undo_nosql_events.len() as u64;

        let mut nosql_docs_by_col: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();
        for (col_name, &space_id) in &current_catalog.nosql_collections {
            let mut docs = BTreeMap::new();
            for (k, v) in BPlusTree::new(space_id).range_scan(&*snap, None, None, None)? {
                docs.insert(k, v);
            }
            nosql_docs_by_col.insert(col_name.clone(), docs);
        }
        for ev in &undo_nosql_events {
            let col_docs = nosql_docs_by_col.entry(ev.target.clone()).or_default();
            let key = encode_sortable_key(&[Value::Text(ev.pk.clone())]);
            if let Some(ref prev_doc) = ev.old_val {
                let encoded = serde_json::to_vec(prev_doc)
                    .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                col_docs.insert(key, encoded);
            } else {
                col_docs.remove(&key);
            }
        }

        for (col_name, docs) in nosql_docs_by_col {
            if docs.is_empty() && !target_catalog.nosql_collections.contains_key(&col_name) {
                continue;
            }
            let space_id = if let Some(&sid) = target_catalog.nosql_collections.get(&col_name) {
                sid
            } else {
                target_catalog.ensure_nosql_collection(&col_name).0
            };
            let dest_col_tree = BPlusTree::new(space_id);
            dest_col_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;
            for (k, v) in docs {
                dest_col_tree.insert(&dest_storage, &mut dest_overlay, &k, &v, true)?;
            }
        }

        let dest_ns_ev_tree = BPlusTree::new(SPACE_NOSQL_EVENTS);
        dest_ns_ev_tree.ensure_initialized(&dest_storage, &mut dest_overlay)?;
        for (ev, raw) in kept_nosql_events {
            let k = encode_sortable_key(&[
                Value::BigInt(ev.lsn as i64),
                Value::BigInt(ev.seq as i64),
            ]);
            dest_ns_ev_tree.insert(&dest_storage, &mut dest_overlay, &k, &raw, true)?;
        }

        // 4. Copy all referenced BLOB & WORM archive chunks into `dest_vault` and record pins in `SPACE_BLOB_MANIFESTS`!
        for bid in &referenced_blob_ids {
            if let Some(pin) = pinned_blobs.get(bid) {
                let pt = self.blob_vault.read_blob(&pin.manifest).await?;
                let uploaded = dest_vault
                    .upload_blob(&pin.manifest.mime_type, &pt)
                    .await?;
                debug_assert_eq!(uploaded.blob_id, pin.manifest.blob_id);
                let pin_key = encode_sortable_key(&[Value::Text(pin.manifest.blob_id.clone())]);
                let pin_bytes = bincode::serialize(pin)
                    .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
                dest_pin_tree.insert(
                    &dest_storage,
                    &mut dest_overlay,
                    &pin_key,
                    &pin_bytes,
                    true,
                )?;
            }
        }

        if exported_lsn == 0 && snap.lsn > 0 {
            exported_lsn = match target {
                AsOfTarget::Lsn(c) => c.min(snap.lsn).max(1),
                AsOfTarget::HlcTimestamp(_) => 1,
            };
        }
        if exported_hlc_ts == 0 {
            exported_hlc_ts = match target {
                AsOfTarget::Lsn(_) => snap.hlc_ts,
                AsOfTarget::HlcTimestamp(c) => c,
            };
        }

        dest_overlay.set_catalog_meta(target_catalog.to_bytes()?);
        let committed_snap =
            dest_storage.commit_overlay(exported_lsn, exported_hlc_ts, dest_overlay)?;
        dest_storage.checkpoint()?;
        let chunk_manifest = committed_snap.build_chunk_manifest()?;
        let root_blake3_hex = blake3::Hash::from_bytes(chunk_manifest.root_blake3)
            .to_hex()
            .to_string();

        let report = HistoricalExportReport {
            source_lsn: snap.lsn,
            exported_lsn,
            exported_hlc_ts,
            reversed_sql_events,
            reversed_nosql_events,
            reversed_tables,
            unversioned_tables,
            root_blake3_hex,
        };
        let report_bytes = serde_json::to_vec_pretty(&report)
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        std::fs::write(dest_dir.join("historical_export_report.json"), report_bytes)
            .map_err(WalError::Io)?;

        Ok(report)
    }

    pub fn export_chunked_manifest(
        &self,
        preferred_lsn: Option<u64>,
    ) -> Result<Option<(SnapshotChunkManifest, Arc<SnapshotView>)>, HeartwoodDbError> {
        let Some((mut manifest, snap)) = self.storage.export_chunked_manifest(preferred_lsn)? else {
            return Ok(None);
        };
        if let Some(bridge) = self.hosted_app_bridge() {
            bridge.append_hosted_vaults_to_manifest(manifest.snapshot_lsn, &mut manifest)?;
        }
        Ok(Some((manifest, snap)))
    }

    pub fn read_hosted_app_snapshot_chunk(
        &self,
        snapshot_lsn: u64,
        virtual_space_id: u32,
        chunk_idx: u32,
    ) -> Result<Option<Vec<u8>>, HeartwoodDbError> {
        let Some(bridge) = self.hosted_app_bridge() else {
            return Ok(None);
        };
        bridge.read_hosted_vault_chunk(snapshot_lsn, virtual_space_id, chunk_idx)
    }

    pub fn begin_chunked_import(
        &self,
        manifest: SnapshotChunkManifest,
    ) -> Result<SnapshotStagingImporter, HeartwoodDbError> {
        Ok(self.storage.begin_chunked_import(manifest)?)
    }

    pub fn is_importing_snapshot(&self) -> bool {
        self.importing_snapshot.load(Ordering::Acquire)
    }

    pub fn finalize_chunked_import(
        &self,
        mut importer: SnapshotStagingImporter,
    ) -> Result<u64, HeartwoodDbError> {
        struct ImportFlagGuard(Arc<AtomicBool>);
        impl Drop for ImportFlagGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        self.importing_snapshot.store(true, Ordering::Release);
        let _import_guard = ImportFlagGuard(Arc::clone(&self.importing_snapshot));

        let (hosted_metas, hosted_spaces) = importer.take_hosted_vault_spaces();
        let lsn = self.storage.finalize_chunked_import(importer)?;
        let cat = Catalog::from_bytes_or_default(self.storage.catalog_meta().as_deref())?;
        *self.catalog.write() = Arc::new(cat);

        let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
        let mut loaded_pins = Vec::new();
        for (_, raw) in pin_tree.range_scan(&self.storage, None, None, None)? {
            if let Ok(rec) = bincode::deserialize::<BlobPinRecord>(&raw) {
                loaded_pins.push(rec);
            }
        }
        self.blob_vault.load_pins(loaded_pins);

        if let Some(verifier) = self.rollback_cert_verifier() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let active = Self::read_active_security_threats_on(&self.storage, None, now_ms);
            verifier.sync_active_security_threats(active);
        }

        if let Some(bridge) = self.hosted_app_bridge() {
            let apps = self.list_hosted_apps();
            bridge.restore_hosted_vaults_from_import(&apps, hosted_metas, hosted_spaces)?;
            bridge.record_wave_checkpoint(lsn);
        }

        self.invalidate_role_caches();
        let _ = self.lsn_tx.send(lsn);
        Ok(lsn)
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn apply_single_cmd(
        &self,
        scoped_app_id: Option<&str>,
        lsn: u64,
        hlc_ts: u64,
        sync_wal: bool,
        event_seq: &mut u32,
        overlay: &mut SavepointOverlay,
        catalog_arc: &mut Arc<Catalog>,
        payload: &CmdPayload,
    ) -> Result<
        (
            CmdOutcome,
            Vec<ChangeEvent>,
            Vec<(heartwood_btree::BlobManifestRef, u64)>,
        ),
        CmdOutcome,
    > {
        match payload {
            CmdPayload::SqlMutation {
                sql,
                params,
                base_read_lsn,
            } => {
                let may_touch_ddl = contains_ddl_keyword(sql.trim_start());
                if may_touch_ddl && self.rollback_cert_verifier().is_some() {
                    if let Ok(stmts) = self.sql_exec.cache.parse_cached(sql) {
                        let has_destructive = stmts.iter().any(|st| {
                            matches!(
                                st,
                                Statement::DropTable { .. }
                                    | Statement::AlterTable(AlterTableStmt::DropColumn { .. })
                            )
                        });
                        if has_destructive {
                            return Err(CmdOutcome::Rejected {
                                code: RejectCode::Unauthorized,
                                message: "Destructive DDL (DROP TABLE / DROP COLUMN) requires M-of-N superadmin DestructiveDdlCert via /admin/v1/ddl/destructive".into(),
                            });
                        }
                    }
                }
                let exec_res = if may_touch_ddl {
                    let cat_mut = Arc::make_mut(catalog_arc);
                    self.sql_exec.execute_mutation_with_returning(
                        &self.storage,
                        overlay,
                        cat_mut,
                        sql,
                        params,
                        lsn,
                        hlc_ts,
                        *base_read_lsn,
                        event_seq,
                    )
                } else {
                    self.sql_exec.execute_dml_readonly_catalog_with_returning(
                        &self.storage,
                        overlay,
                        catalog_arc,
                        sql,
                        params,
                        lsn,
                        hlc_ts,
                        *base_read_lsn,
                        event_seq,
                    )
                };

                match exec_res {
                    Ok((rows_affected, deltas, returning)) => {
                        let mut events = Vec::with_capacity(deltas.len());
                        let mut blob_pins = Vec::new();

                        for d in deltas {
                            let retain_until = catalog_arc
                                .tables
                                .get(&d.table)
                                .map(|tbl| compute_table_worm_retain_until(tbl, hlc_ts))
                                .unwrap_or(0);
                            for b in d.referenced_blobs {
                                blob_pins.push((b, retain_until));
                            }

                            if d.seq > 0 {
                                events.push(ChangeEvent {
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
                                });
                            }
                        }

                        Ok((
                            CmdOutcome::SqlOk {
                                lsn,
                                rows_affected,
                                returning,
                            },
                            events,
                            blob_pins,
                        ))
                    }
                    Err(sql_err) => Err(map_sql_err_to_outcome(sql_err)),
                }
            }
            CmdPayload::NoSqlPut {
                collection,
                doc_id,
                document,
                overwrite,
            } => {
                let col_name = collection.to_ascii_lowercase();
                let space_id = if let Some(&sid) = catalog_arc.nosql_collections.get(&col_name) {
                    sid
                } else {
                    let (sid, _) = Arc::make_mut(catalog_arc).ensure_nosql_collection(&col_name);
                    sid
                };
                let tree = BPlusTree::new(space_id);
                if let Err(e) = tree.ensure_initialized(&self.storage, overlay) {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    });
                }

                let key = encode_sortable_key(&[Value::Text(doc_id.clone())]);
                let mut enriched = document.clone();
                if let Some(obj) = enriched.as_object_mut() {
                    obj.entry("id".to_string())
                        .or_insert_with(|| serde_json::Value::String(doc_id.clone()));
                }
                let encoded = serde_json::to_vec(&enriched).unwrap_or_default();

                match tree.insert(&self.storage, overlay, &key, &encoded, *overwrite) {
                    Ok(prev_opt) => {
                        let old_val = prev_opt.and_then(|b| serde_json::from_slice(&b).ok());
                        let op = if old_val.is_some() { "UPDATE" } else { "INSERT" };
                        *event_seq += 1;
                        let seq = *event_seq;
                        let ev = ChangeEvent {
                            lsn,
                            seq,
                            hlc_ts,
                            source_kind: SourceKind::NoSqlCollection,
                            target: col_name,
                            op: op.to_string(),
                            pk: doc_id.clone(),
                            old_val,
                            new_val: Some(enriched.clone()),
                            changed_fields: enriched,
                            context: None,
                            ledger_deltas: Vec::new(),
                        };
                        persist_nosql_event(&self.storage, overlay, &ev)?;
                        Ok((
                            CmdOutcome::DocOk {
                                lsn,
                                doc_id: doc_id.clone(),
                            },
                            vec![ev],
                            Vec::new(),
                        ))
                    }
                    Err(BTreeError::DuplicateKey { .. }) => Err(CmdOutcome::Rejected {
                        code: RejectCode::UniqueConstraint,
                        message: format!("Duplicate document id '{doc_id}' in '{col_name}'"),
                    }),
                    Err(e) => Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    }),
                }
            }
            CmdPayload::NoSqlDelete { collection, doc_id } => {
                let col_name = collection.to_ascii_lowercase();
                let Some(&space_id) = catalog_arc.nosql_collections.get(&col_name) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Collection '{col_name}' not found"),
                    });
                };
                let tree = BPlusTree::new(space_id);
                let key = encode_sortable_key(&[Value::Text(doc_id.clone())]);
                match tree.delete(&self.storage, overlay, &key) {
                    Ok(Some(old_bytes)) => {
                        let old_val = serde_json::from_slice(&old_bytes).ok();
                        *event_seq += 1;
                        let seq = *event_seq;
                        let ev = ChangeEvent {
                            lsn,
                            seq,
                            hlc_ts,
                            source_kind: SourceKind::NoSqlCollection,
                            target: col_name,
                            op: "DELETE".to_string(),
                            pk: doc_id.clone(),
                            old_val,
                            new_val: None,
                            changed_fields: serde_json::Value::Null,
                            context: None,
                            ledger_deltas: Vec::new(),
                        };
                        persist_nosql_event(&self.storage, overlay, &ev)?;
                        Ok((
                            CmdOutcome::DocOk {
                                lsn,
                                doc_id: doc_id.clone(),
                            },
                            vec![ev],
                            Vec::new(),
                        ))
                    }
                    Ok(None) => Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Document '{doc_id}' not found"),
                    }),
                    Err(e) => Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    }),
                }
            }
            CmdPayload::PinBlobManifest {
                manifest,
                retain_until_hlc,
            } => Ok((
                CmdOutcome::BlobPinned {
                    lsn,
                    blob_id: manifest.blob_id.clone(),
                },
                Vec::new(),
                vec![(manifest.clone(), *retain_until_hlc)],
            )),
            CmdPayload::SignedEndpointCall {
                endpoint_id,
                principal_id,
                key_id,
                nonce,
                timestamp_ms,
                req_bytes,
                client_sig,
                pfs_session_id,
            } => {
                let Some(exec) = self.signed_endpoint_executor_for_app(scoped_app_id) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "No .hws signed endpoint executor registered on this node".into(),
                    });
                };
                let cache_key = Self::signed_call_cache_key(
                    pfs_session_id.as_deref(),
                    endpoint_id,
                    principal_id,
                    key_id,
                    nonce,
                    *timestamp_ms,
                    req_bytes,
                    client_sig,
                );
                let already_verified = self.consume_preverified_signed_call(&cache_key);
                exec.execute_signed_call(
                    &self.storage,
                    overlay,
                    catalog_arc,
                    &self.sql_exec,
                    lsn,
                    hlc_ts,
                    event_seq,
                    already_verified,
                    pfs_session_id.as_deref(),
                    endpoint_id,
                    principal_id,
                    key_id,
                    nonce,
                    *timestamp_ms,
                    req_bytes,
                    client_sig,
                )
            }
            CmdPayload::ArchiveHistoryRows {
                history_table,
                max_hlc_inclusive,
                max_rows,
                segment,
            } => {
                let Some(hist_schema) = catalog_arc.tables.get(history_table) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("History table '{history_table}' not found"),
                    });
                };

                let pruned = prune_archived_hot_rows(
                    &self.storage,
                    overlay,
                    hist_schema,
                    *max_hlc_inclusive,
                    *max_rows,
                )
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: e.to_string(),
                })?;

                let arch_tree = BPlusTree::new(SPACE_HISTORY_ARCHIVES);
                let _ = arch_tree.ensure_initialized(&self.storage, overlay);
                let arch_key = encode_sortable_key(&[
                    Value::Text(history_table.clone()),
                    Value::BigInt(segment.min_hlc_ts as i64),
                    Value::BigInt(segment.max_lsn as i64),
                    Value::Text(segment.segment_id.clone()),
                ]);
                let arch_val = bincode::serialize(segment).unwrap_or_default();
                let _ = arch_tree.insert(&self.storage, overlay, &arch_key, &arch_val, true);

                Ok((
                    CmdOutcome::HistoryArchived {
                        lsn,
                        rows_archived: pruned,
                        segment_id: segment.segment_id.clone(),
                    },
                    Vec::new(),
                    vec![(
                        segment.blob_manifest.clone(),
                        segment.worm_retain_until_hlc,
                    )],
                ))
            }
            CmdPayload::DropExpiredTimeSeries {
                table,
                cutoff_ts,
                max_rows,
            } => {
                let Some(ts_schema) = catalog_arc.tables.get(table) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Time-series table '{table}' not found"),
                    });
                };
                if !ts_schema.is_timeseries {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: format!("Table '{table}' is not a TIME SERIES TABLE"),
                    });
                }
                let pruned = prune_expired_timeseries_rows(
                    &self.storage,
                    overlay,
                    ts_schema,
                    *cutoff_ts,
                    *max_rows,
                )
                .map_err(|e| CmdOutcome::Rejected {
                    code: RejectCode::SchemaOrParseError,
                    message: e.to_string(),
                })?;
                Ok((
                    CmdOutcome::TimeSeriesPruned {
                        lsn,
                        table: table.clone(),
                        rows_pruned: pruned,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RollbackToLsn {
                cert_bytes,
                skip_tables,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "RollbackToLsn rejected: no RollbackMultisigPolicy configured on cluster".into(),
                    });
                };
                // Extract deterministic 48-bit physical ms from HLC (`[48-bit physical_ms | 16-bit logical]`)
                // so all 5 validators reach identical expiry decisions!
                let wave_now_ms = hlc_ts >> 16;
                let meta = verifier
                    .verify_rollback_cert(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                if meta.target_lsn >= lsn {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: format!(
                            "Cannot roll back forward: target_lsn {} >= current wave lsn {}",
                            meta.target_lsn, lsn
                        ),
                    });
                }
                if meta.expected_head_lsn > 0 && lsn.saturating_sub(1) > meta.expected_head_lsn {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::WriteConflict,
                        message: format!(
                            "Stale RollbackCert: expected_head_lsn {} < current head {}",
                            meta.expected_head_lsn,
                            lsn.saturating_sub(1)
                        ),
                    });
                }
                let (_, tables_rolled_back, _, events_reversed, rows_affected) =
                    compute_and_apply_compensating_rollback(
                        &self.storage,
                        overlay,
                        &catalog_arc,
                        meta.target_lsn,
                        lsn,
                        skip_tables,
                        true,
                    )
                    .map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;
                let max_online = self.online_rollback_max_events.load(Ordering::Acquire);
                if max_online > 0 && events_reversed > max_online {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::AssertionFailed,
                        message: format!(
                            "Online rollback wave cap exceeded: {events_reversed} row events > max {max_online} (use offline export_database_as_of to avoid noisy-neighbor wave stalls)"
                        ),
                    });
                }

                let audit_tree = BPlusTree::new(SPACE_ROLLBACK_AUDIT);
                let _ = audit_tree.ensure_initialized(&self.storage, overlay);
                let audit = RollbackAuditRecord {
                    rollback_lsn: lsn,
                    target_lsn: meta.target_lsn,
                    expected_head_lsn: meta.expected_head_lsn,
                    hlc_ts,
                    reason: meta.reason,
                    cert_nonce: meta.nonce,
                    authorized_by: meta.authorized_by,
                    tables_rolled_back: tables_rolled_back.clone(),
                    events_reversed,
                    rows_affected,
                };
                let audit_key = encode_sortable_key(&[Value::BigInt(lsn as i64)]);
                let audit_bytes = bincode::serialize(&audit).unwrap_or_default();
                let _ = audit_tree.insert(&self.storage, overlay, &audit_key, &audit_bytes, true);

                Ok((
                    CmdOutcome::RolledBack {
                        lsn,
                        target_lsn: meta.target_lsn,
                        tables_rolled_back,
                        events_reversed,
                        rows_affected,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RotateSuperadmins { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "RotateSuperadmins rejected: no governance policy configured"
                            .into(),
                    });
                };
                let mut state = Self::read_governance_state_on(&self.storage, Some(overlay))
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let expected_epoch = state.superadmin_epoch + 1;
                let wave_now_ms = hlc_ts >> 16;
                let rot = verifier
                    .verify_and_apply_superadmin_rotation(cert_bytes, expected_epoch, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                state.superadmin_epoch = rot.epoch;
                state.threshold = rot.new_threshold;
                state.operator_pubkeys = rot.new_operator_pubkeys;

                let gov_tree = BPlusTree::new(SPACE_GOVERNANCE_POLICY);
                let _ = gov_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text("active_policy".into())]);
                let bytes = bincode::serialize(&state).unwrap_or_default();
                let _ = gov_tree.insert(&self.storage, overlay, &key, &bytes, true);

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: rot.epoch,
                        action: format!(
                            "rotate_superadmins(M={}, N={}): {}",
                            state.threshold,
                            state.operator_pubkeys.len(),
                            rot.reason
                        ),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::SetAccountFreeze { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "SetAccountFreeze rejected: no governance policy configured"
                            .into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let fz = verifier
                    .verify_account_freeze(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let pid_low = fz.principal_id.trim().to_ascii_lowercase();
                let tree = BPlusTree::new(SPACE_FROZEN_PRINCIPALS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(pid_low.clone())]);
                if fz.freeze {
                    let rec = FrozenPrincipalRecord {
                        principal_id: pid_low.clone(),
                        frozen_at_lsn: lsn,
                        frozen_at_hlc: hlc_ts,
                        reason: fz.reason.clone(),
                        authorized_by: fz.authorized_by,
                    };
                    let raw = bincode::serialize(&rec).unwrap_or_default();
                    let _ = tree.insert(&self.storage, overlay, &key, &raw, true);
                } else {
                    let _ = tree.delete(&self.storage, overlay, &key);
                }
                *event_seq += 1;
                let ev = ChangeEvent {
                    lsn,
                    seq: *event_seq,
                    hlc_ts,
                    source_kind: SourceKind::SqlTable,
                    target: "_account_freeze".into(),
                    op: if fz.freeze { "FREEZE" } else { "UNFREEZE" }.into(),
                    pk: pid_low.clone(),
                    old_val: None,
                    new_val: Some(serde_json::json!({
                        "principal_id": pid_low,
                        "frozen": fz.freeze,
                        "reason": fz.reason
                    })),
                    changed_fields: serde_json::json!({"frozen": fz.freeze}),
                    context: None,
                    ledger_deltas: Vec::new(),
                };
                Ok((
                    CmdOutcome::AccountFreezeChanged {
                        lsn,
                        principal_id: pid_low,
                        frozen: fz.freeze,
                    },
                    vec![ev],
                    Vec::new(),
                ))
            }
            CmdPayload::AuthorizedDestructiveDdl { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "AuthorizedDestructiveDdl rejected: no governance policy configured".into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let ddl = verifier
                    .verify_destructive_ddl(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                if ddl.expected_head_lsn > 0 && lsn.saturating_sub(1) > ddl.expected_head_lsn {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::WriteConflict,
                        message: format!(
                            "Stale DestructiveDdlCert: expected_head_lsn {} < current head {}",
                            ddl.expected_head_lsn,
                            lsn.saturating_sub(1)
                        ),
                    });
                }
                let stmts = self.sql_exec.cache.parse_cached(&ddl.sql).map_err(|e| {
                    CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    }
                })?;
                let only_destructive = !stmts.is_empty()
                    && stmts.iter().all(|st| {
                        matches!(
                            st,
                            Statement::DropTable { .. }
                                | Statement::AlterTable(AlterTableStmt::DropColumn { .. })
                        )
                    });
                if !only_destructive {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "DestructiveDdlCert may only contain DROP TABLE or ALTER TABLE DROP COLUMN statements".into(),
                    });
                }
                let cat_mut = Arc::make_mut(catalog_arc);
                self.sql_exec
                    .execute_mutation_with_returning(
                        &self.storage,
                        overlay,
                        cat_mut,
                        &ddl.sql,
                        &SqlParams::new(),
                        lsn,
                        hlc_ts,
                        None,
                        event_seq,
                    )
                    .map_err(map_sql_err_to_outcome)?;
                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: 0,
                        action: format!("destructive_ddl: {}", ddl.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpdateRuntimePolicy { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "UpdateRuntimePolicy rejected: no governance policy configured"
                            .into(),
                    });
                };
                let mut state = Self::read_governance_state_on(&self.storage, Some(overlay))
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let expected_epoch = state.policy_epoch + 1;
                let wave_now_ms = hlc_ts >> 16;
                let pol = verifier
                    .verify_and_apply_runtime_policy(cert_bytes, expected_epoch, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                state.policy_epoch = pol.epoch;
                state.allowed_cors_origins = pol.allowed_cors_origins;
                state.public_rate_limit_rps = pol.public_rate_limit_rps;
                state.allow_superadmin_key_reset = pol.allow_superadmin_key_reset;
                state.require_encrypted_payloads = pol.require_encrypted_payloads;

                let gov_tree = BPlusTree::new(SPACE_GOVERNANCE_POLICY);
                let _ = gov_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text("active_policy".into())]);
                let bytes = bincode::serialize(&state).unwrap_or_default();
                let _ = gov_tree.insert(&self.storage, overlay, &key, &bytes, true);

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: pol.epoch,
                        action: format!("runtime_policy: {}", pol.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertAdminRole { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "UpsertAdminRole rejected: no superadmin governance policy configured"
                            .into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let up = verifier
                    .verify_upsert_admin_role(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let role_low = up.role_name.trim().to_ascii_lowercase();
                let tree = BPlusTree::new(SPACE_ADMIN_ROLES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(role_low.clone())]);

                let mut merged_wrapped = tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<AdminRoleRecord>(&raw).ok())
                    .filter(|prev| prev.key_epoch == up.key_epoch)
                    .map(|prev| prev.wrapped_for_admins)
                    .unwrap_or_default();
                for (aid, w) in up.wrapped_for_admins {
                    merged_wrapped.insert(aid.trim().to_ascii_lowercase(), w);
                }
                let mut perms: Vec<String> = if role_low == "superadmin" {
                    vec!["*".to_string()]
                } else {
                    up.permissions
                        .into_iter()
                        .map(|p| p.trim().to_ascii_lowercase())
                        .filter(|p| !p.is_empty())
                        .collect()
                };
                perms.sort();
                perms.dedup();

                let rec = AdminRoleRecord {
                    role_name: role_low.clone(),
                    permissions: perms,
                    key_epoch: up.key_epoch,
                    role_x25519_pubkey_hex: up.role_x25519_pubkey_hex.trim().to_ascii_lowercase(),
                    wrapped_for_superadmin_role: up.wrapped_for_superadmin_role,
                    wrapped_for_admins: merged_wrapped,
                    signed_cert_json: cert_bytes.clone(),
                    updated_at_lsn: lsn,
                    updated_at_hlc: hlc_ts,
                };
                let raw = bincode::serialize(&rec).unwrap_or_default();
                let _ = tree.insert(&self.storage, overlay, &key, &raw, true);

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: up.key_epoch,
                        action: format!("upsert_role({role_low}): {}", up.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertAdminAccount { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "UpsertAdminAccount rejected: no superadmin governance policy configured"
                            .into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let up = verifier
                    .verify_upsert_admin_account(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let aid_low = up.admin_id.trim().to_ascii_lowercase();
                let acc_tree = BPlusTree::new(SPACE_ADMIN_ACCOUNTS);
                let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(aid_low.clone())]);

                let existing = acc_tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<AdminAccountRecord>(&raw).ok());

                let mut norm_roles: Vec<String> = up
                    .roles
                    .into_iter()
                    .map(|r| r.trim().to_ascii_lowercase())
                    .filter(|r| !r.is_empty())
                    .collect();
                norm_roles.sort();
                norm_roles.dedup();

                // Guardrail: if this update removes `"superadmin"` from an existing active superadmin,
                // confirm active superadmin count does not drop below M (`threshold`)!
                if existing.as_ref().is_some_and(AdminAccountRecord::is_superadmin)
                    && !norm_roles.iter().any(|r| r == "superadmin")
                {
                    if let Some((threshold, cur_ops)) = verifier.active_superadmin_policy() {
                        let old_pk = existing.as_ref().unwrap().ed25519_pubkey;
                        let remaining = cur_ops.iter().filter(|p| **p != old_pk).count();
                        if remaining < threshold.max(2) {
                            return Err(CmdOutcome::Rejected {
                                code: RejectCode::AssertionFailed,
                                message: format!(
                                    "Cannot remove 'superadmin' role from '{aid_low}': remaining active superadmins ({remaining}) would drop below threshold M={threshold}"
                                ),
                            });
                        }
                    }
                }

                let mut norm_perms: Vec<String> = up
                    .direct_permissions
                    .into_iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect();
                norm_perms.sort();
                norm_perms.dedup();

                let rec = AdminAccountRecord {
                    admin_id: aid_low.clone(),
                    label: up.label.trim().to_string(),
                    ed25519_pubkey: up.ed25519_pubkey,
                    x25519_pubkey: up.x25519_pubkey,
                    roles: norm_roles.clone(),
                    direct_permissions: norm_perms,
                    max_decrypt_grants_per_min: up.max_decrypt_grants_per_min,
                    created_at_lsn: existing.as_ref().map_or(lsn, |e| e.created_at_lsn),
                    updated_at_lsn: lsn,
                    revoked_at_hlc: 0,
                    revoked_reason: None,
                    decrypt_window_start_ms: 0,
                    decrypt_window_count: 0,
                };
                let raw = bincode::serialize(&rec).unwrap_or_default();
                let _ = acc_tree.insert(&self.storage, overlay, &key, &raw, true);

                // Merge any supplied `wrapped_role_keys` (`role_name -> hw_role_admin_v1:...`) into `SPACE_ADMIN_ROLES`!
                if !up.wrapped_role_keys.is_empty() {
                    let role_tree = BPlusTree::new(SPACE_ADMIN_ROLES);
                    let _ = role_tree.ensure_initialized(&self.storage, overlay);
                    for (rname, wrapped) in up.wrapped_role_keys {
                        let rl = rname.trim().to_ascii_lowercase();
                        let rkey = encode_sortable_key(&[Value::Text(rl)]);
                        if let Ok(Some(rbytes)) = role_tree.get(&self.storage, Some(overlay), &rkey) {
                            if let Ok(mut rrec) = bincode::deserialize::<AdminRoleRecord>(&rbytes) {
                                rrec.wrapped_for_admins.insert(aid_low.clone(), wrapped);
                                rrec.updated_at_lsn = lsn;
                                rrec.updated_at_hlc = hlc_ts;
                                let enc = bincode::serialize(&rrec).unwrap_or_default();
                                let _ = role_tree.insert(&self.storage, overlay, &rkey, &enc, true);
                            }
                        }
                    }
                }

                // Sync active `"superadmin"` keyset with live multisig governance if changed!
                self.sync_superadmins_from_accounts_overlay(overlay, &verifier);

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: lsn,
                        action: format!("upsert_admin({aid_low}, roles={norm_roles:?}): {}", up.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RevokeAdminAccount { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "RevokeAdminAccount rejected: no superadmin governance policy configured"
                            .into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let rev = verifier
                    .verify_revoke_admin_account(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let aid_low = rev.admin_id.trim().to_ascii_lowercase();
                let acc_tree = BPlusTree::new(SPACE_ADMIN_ACCOUNTS);
                let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(aid_low.clone())]);
                let Some(raw_existing) = acc_tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Admin account '{aid_low}' not found"),
                    });
                };
                let mut rec: AdminAccountRecord =
                    bincode::deserialize(&raw_existing).map_err(|e| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: e.to_string(),
                    })?;

                if rec.is_superadmin() {
                    if let Some((threshold, cur_ops)) = verifier.active_superadmin_policy() {
                        let remaining = cur_ops
                            .iter()
                            .filter(|p| **p != rec.ed25519_pubkey)
                            .count();
                        if remaining < threshold.max(2) {
                            return Err(CmdOutcome::Rejected {
                                code: RejectCode::AssertionFailed,
                                message: format!(
                                    "Cannot revoke superadmin '{aid_low}': remaining active superadmins ({remaining}) would drop below threshold M={threshold}"
                                ),
                            });
                        }
                    }
                }

                rec.revoked_at_hlc = hlc_ts.max(1);
                rec.revoked_reason = Some(rev.reason.clone());
                rec.updated_at_lsn = lsn;
                let raw_new = bincode::serialize(&rec).unwrap_or_default();
                let _ = acc_tree.insert(&self.storage, overlay, &key, &raw_new, true);

                // Scrub revoked admin's wrapped role keys from `SPACE_ADMIN_ROLES`
                let role_tree = BPlusTree::new(SPACE_ADMIN_ROLES);
                if let Ok(rows) = role_tree.range_scan(&self.storage, Some(overlay), None, None) {
                    for (rkey, rbytes) in rows {
                        if let Ok(mut rrec) = bincode::deserialize::<AdminRoleRecord>(&rbytes) {
                            if rrec.wrapped_for_admins.remove(&aid_low).is_some() {
                                let enc = bincode::serialize(&rrec).unwrap_or_default();
                                let _ = role_tree.insert(&self.storage, overlay, &rkey, &enc, true);
                            }
                        }
                    }
                }

                self.sync_superadmins_from_accounts_overlay(overlay, &verifier);

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: lsn,
                        action: format!("revoke_admin({aid_low}): {}", rev.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertServiceRole { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "UpsertServiceRole rejected: no superadmin governance policy configured".into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let up = verifier
                    .verify_upsert_service_role(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let role_low = up.role_name.trim().to_ascii_lowercase();
                if role_low == "superadmin" {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "service_role cannot be named 'superadmin'".into(),
                    });
                }
                if up.mode == ServiceAccessMode::MutateOnly
                    && (!up.query_tables.is_empty() || !up.stream_tables.is_empty())
                {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: format!(
                            "service_role '{role_low}' is mutate_only and cannot carry query_tables or stream_tables"
                        ),
                    });
                }
                if up.mode == ServiceAccessMode::QueryOnly
                    && up.permissions.iter().any(|p| {
                        let pl = p.trim().to_ascii_lowercase();
                        !pl.is_empty()
                            && !pl.starts_with("sql:read_redacted:")
                            && !pl.starts_with("e2ee:decrypt:")
                            && !pl.ends_with(":decrypt")
                    })
                {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: format!(
                            "service_role '{role_low}' is query_only and cannot carry mutation permissions"
                        ),
                    });
                }

                let tree = BPlusTree::new(SPACE_SERVICE_ROLES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(role_low.clone())]);

                let mut merged_wrapped = tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<ServiceRoleRecord>(&raw).ok())
                    .filter(|prev| prev.key_epoch == up.key_epoch)
                    .map(|prev| prev.wrapped_for_services)
                    .unwrap_or_default();
                for (sid, w) in up.wrapped_for_services {
                    merged_wrapped.insert(sid.trim().to_ascii_lowercase(), w);
                }

                let mut q_tables: Vec<String> = up
                    .query_tables
                    .into_iter()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect();
                q_tables.sort();
                q_tables.dedup();

                let s_tables: Vec<String> = up
                    .stream_tables
                    .into_iter()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect();

                let mut perms: Vec<String> = up
                    .permissions
                    .into_iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect();
                perms.sort();
                perms.dedup();

                let rec = ServiceRoleRecord {
                    role_name: role_low.clone(),
                    mode: up.mode,
                    query_tables: q_tables,
                    stream_tables: s_tables,
                    permissions: perms,
                    key_epoch: up.key_epoch,
                    role_x25519_pubkey_hex: up.role_x25519_pubkey_hex.trim().to_ascii_lowercase(),
                    wrapped_for_services: merged_wrapped,
                    signed_cert_json: cert_bytes.clone(),
                    updated_at_lsn: lsn,
                    updated_at_hlc: hlc_ts,
                };
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&rec).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: up.key_epoch,
                        action: format!(
                            "upsert_service_role({role_low}, mode={}): {}",
                            up.mode.as_str(),
                            up.reason
                        ),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertServiceAccount { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "UpsertServiceAccount rejected: no superadmin governance policy configured".into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let up = verifier
                    .verify_upsert_service_account(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let sid_low = up.service_id.trim().to_ascii_lowercase();
                if up
                    .service_roles
                    .iter()
                    .any(|r| r.trim().eq_ignore_ascii_case("superadmin"))
                {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "ServicePrincipal cannot be assigned 'superadmin'".into(),
                    });
                }

                let acc_tree = BPlusTree::new(SPACE_SERVICE_ACCOUNTS);
                let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(sid_low.clone())]);
                let existing = acc_tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<ServiceAccountRecord>(&raw).ok());

                let mut norm_roles: Vec<String> = up
                    .service_roles
                    .into_iter()
                    .map(|r| r.trim().to_ascii_lowercase())
                    .filter(|r| !r.is_empty())
                    .collect();
                norm_roles.sort();
                norm_roles.dedup();

                let mut norm_qt: Vec<String> = up
                    .extra_query_tables
                    .into_iter()
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect();
                norm_qt.sort();
                norm_qt.dedup();

                let norm_st: Vec<String> = up
                    .extra_stream_tables
                    .into_iter()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect();

                let mut norm_perms: Vec<String> = up
                    .extra_permissions
                    .into_iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect();
                norm_perms.sort();
                norm_perms.dedup();

                let rec = ServiceAccountRecord {
                    service_id: sid_low.clone(),
                    label: up.label.trim().to_string(),
                    ed25519_pubkey: up.ed25519_pubkey,
                    x25519_pubkey: up.x25519_pubkey,
                    mode_override: up.mode_override,
                    service_roles: norm_roles.clone(),
                    extra_query_tables: norm_qt,
                    extra_stream_tables: norm_st,
                    extra_permissions: norm_perms,
                    max_decrypt_grants_per_min: up.max_decrypt_grants_per_min,
                    created_at_lsn: existing.as_ref().map_or(lsn, |e| e.created_at_lsn),
                    updated_at_lsn: lsn,
                    revoked_at_hlc: 0,
                    revoked_reason: None,
                    decrypt_window_start_ms: 0,
                    decrypt_window_count: 0,
                };
                let _ = acc_tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&rec).unwrap_or_default(),
                    true,
                );

                if !up.wrapped_role_keys.is_empty() {
                    let role_tree = BPlusTree::new(SPACE_SERVICE_ROLES);
                    let _ = role_tree.ensure_initialized(&self.storage, overlay);
                    for (rname, wrapped) in up.wrapped_role_keys {
                        let rl = rname.trim().to_ascii_lowercase();
                        let rkey = encode_sortable_key(&[Value::Text(rl)]);
                        if let Ok(Some(rbytes)) = role_tree.get(&self.storage, Some(overlay), &rkey)
                        {
                            if let Ok(mut rrec) =
                                bincode::deserialize::<ServiceRoleRecord>(&rbytes)
                            {
                                rrec.wrapped_for_services.insert(sid_low.clone(), wrapped);
                                rrec.updated_at_lsn = lsn;
                                rrec.updated_at_hlc = hlc_ts;
                                let _ = role_tree.insert(
                                    &self.storage,
                                    overlay,
                                    &rkey,
                                    &bincode::serialize(&rrec).unwrap_or_default(),
                                    true,
                                );
                            }
                        }
                    }
                }

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: lsn,
                        action: format!(
                            "upsert_service({sid_low}, roles={norm_roles:?}): {}",
                            up.reason
                        ),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RevokeServiceAccount { cert_bytes } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "RevokeServiceAccount rejected: no superadmin governance policy configured".into(),
                    });
                };
                let wave_now_ms = hlc_ts >> 16;
                let rev = verifier
                    .verify_revoke_service_account(cert_bytes, wave_now_ms)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;
                let sid_low = rev.service_id.trim().to_ascii_lowercase();
                let acc_tree = BPlusTree::new(SPACE_SERVICE_ACCOUNTS);
                let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(sid_low.clone())]);
                let Some(mut rec) = acc_tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<ServiceAccountRecord>(&raw).ok())
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Unknown service principal '{sid_low}'"),
                    });
                };
                rec.revoked_at_hlc = hlc_ts.max(1);
                rec.revoked_reason = Some(rev.reason.clone());
                rec.updated_at_lsn = lsn;
                let _ = acc_tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&rec).unwrap_or_default(),
                    true,
                );

                // Scrub revoked service principal's wrapped role keys from `SPACE_SERVICE_ROLES`
                let role_tree = BPlusTree::new(SPACE_SERVICE_ROLES);
                if let Ok(rows) = role_tree.range_scan(&self.storage, Some(overlay), None, None) {
                    for (rk, rraw) in rows {
                        if let Ok(mut rrec) = bincode::deserialize::<ServiceRoleRecord>(&rraw) {
                            if rrec.wrapped_for_services.remove(&sid_low).is_some() {
                                rrec.updated_at_lsn = lsn;
                                rrec.updated_at_hlc = hlc_ts;
                                let _ = role_tree.insert(
                                    &self.storage,
                                    overlay,
                                    &rk,
                                    &bincode::serialize(&rrec).unwrap_or_default(),
                                    true,
                                );
                            }
                        }
                    }
                }

                Ok((
                    CmdOutcome::GovernanceUpdated {
                        lsn,
                        epoch: lsn,
                        action: format!("revoke_service({sid_low}): {}", rev.reason),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RequestServiceDecryptionGrant {
                service_id,
                target_principal_id,
                scope_id,
                reason,
                nonce,
                timestamp_ms,
                req_bytes,
                service_sig,
                allowed_roles,
                pfs_session_id,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Service decryption grant rejected: no governance policy configured".into(),
                    });
                };
                if reason.trim().is_empty() {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Decryption grant requires a non-empty audit 'reason'".into(),
                    });
                }
                let Some(mut svc) =
                    self.resolve_service_account_on(&self.storage, Some(overlay), service_id)
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("Unknown service principal '{service_id}'"),
                    });
                };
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
                let s_roles_map = Self::read_all_service_roles_on(&self.storage, Some(overlay));
                if !svc.effective_mode(&s_roles_map).allows_queries_and_streams() {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!(
                            "Service principal '{}' is mutate_only and cannot request @e2ee decryption grants",
                            svc.service_id
                        ),
                    });
                }
                if svc.max_decrypt_grants_per_min == 0 {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!(
                            "Service principal '{}' has @e2ee decryption disabled (max_decrypt_grants_per_min == 0)",
                            svc.service_id
                        ),
                    });
                }

                let digest = canonical_admin_req_digest_storage(
                    pfs_session_id.as_deref(),
                    "POST /service/v1/e2ee/decrypt-grant",
                    service_id,
                    nonce,
                    *timestamp_ms,
                    req_bytes,
                );
                verifier
                    .verify_admin_ed25519_sig(&svc.ed25519_pubkey, &digest, service_sig)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;

                let scope_low = scope_id.trim().to_ascii_lowercase();
                let role_allowed_by_schema = allowed_roles.is_empty()
                    || allowed_roles.iter().any(|ar| {
                        svc.service_roles
                            .iter()
                            .any(|held| held.eq_ignore_ascii_case(ar))
                    });
                let authorized = role_allowed_by_schema
                    && (svc
                        .service_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&scope_low))
                        || svc.has_permission(&s_roles_map, &format!("e2ee:decrypt:{scope_low}"))
                        || svc.has_permission(&s_roles_map, &format!("{scope_low}:decrypt")));
                if !authorized {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!(
                            "Service principal '{}' (service_roles={:?}) is not authorized to decrypt scope '{scope_low}'",
                            svc.service_id, svc.service_roles
                        ),
                    });
                }

                let cap = svc.max_decrypt_grants_per_min;
                let acc_tree = BPlusTree::new(SPACE_SERVICE_ACCOUNTS);
                let acc_key = encode_sortable_key(&[Value::Text(svc.service_id.to_ascii_lowercase())]);
                let now_ms = (hlc_ts >> 16).max(*timestamp_ms);
                if now_ms.saturating_sub(svc.decrypt_window_start_ms) >= 60_000 {
                    svc.decrypt_window_start_ms = now_ms;
                    svc.decrypt_window_count = 0;
                }
                if svc.decrypt_window_count >= cap {
                    let trip_msg = format!(
                        "AUTO-FROZEN: Service principal '{}' exceeded decryption velocity circuit breaker ({cap}/min) on scope '{scope_low}'",
                        svc.service_id
                    );
                    svc.revoked_at_hlc = hlc_ts.max(1);
                    svc.revoked_reason = Some(trip_msg.clone());
                    svc.updated_at_lsn = lsn;
                    let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                    let _ = acc_tree.insert(
                        &self.storage,
                        overlay,
                        &acc_key,
                        &bincode::serialize(&svc).unwrap_or_default(),
                        true,
                    );

                    *event_seq += 1;
                    let audit = DecryptionAuditRecord {
                        audit_lsn: lsn,
                        seq: *event_seq,
                        hlc_ts,
                        admin_id: format!("service:{}", svc.service_id),
                        admin_roles: svc.service_roles.clone(),
                        target_principal_id: target_principal_id.clone(),
                        scope_id: scope_low,
                        key_epoch: 0,
                        reason: reason.clone(),
                        outcome: "CIRCUIT_BREAKER_AUTO_FROZEN".to_string(),
                    };
                    let audit_tree = BPlusTree::new(SPACE_DECRYPTION_AUDIT);
                    let _ = audit_tree.ensure_initialized(&self.storage, overlay);
                    let akey = encode_sortable_key(&[
                        Value::BigInt(lsn as i64),
                        Value::BigInt(*event_seq as i64),
                    ]);
                    let _ = audit_tree.insert(
                        &self.storage,
                        overlay,
                        &akey,
                        &bincode::serialize(&audit).unwrap_or_default(),
                        true,
                    );
                    return Ok((
                        CmdOutcome::DecryptionCircuitBreakerTripped {
                            lsn,
                            admin_id: svc.service_id,
                            message: trip_msg,
                        },
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                svc.decrypt_window_count += 1;
                let _ = acc_tree.insert(
                    &self.storage,
                    overlay,
                    &acc_key,
                    &bincode::serialize(&svc).unwrap_or_default(),
                    true,
                );

                let Some(grant) = Self::get_principal_scope_grant_on(
                    &self.storage,
                    Some(overlay),
                    target_principal_id,
                    &scope_low,
                ) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!(
                            "No @e2ee scope grant found for principal '{target_principal_id}' on scope '{scope_low}'"
                        ),
                    });
                };

                *event_seq += 1;
                let audit = DecryptionAuditRecord {
                    audit_lsn: lsn,
                    seq: *event_seq,
                    hlc_ts,
                    admin_id: format!("service:{}", svc.service_id),
                    admin_roles: svc.service_roles.clone(),
                    target_principal_id: target_principal_id.clone(),
                    scope_id: scope_low.clone(),
                    key_epoch: grant.key_epoch,
                    reason: reason.clone(),
                    outcome: "GRANTED".to_string(),
                };
                let audit_tree = BPlusTree::new(SPACE_DECRYPTION_AUDIT);
                let _ = audit_tree.ensure_initialized(&self.storage, overlay);
                let akey = encode_sortable_key(&[
                    Value::BigInt(lsn as i64),
                    Value::BigInt(*event_seq as i64),
                ]);
                let _ = audit_tree.insert(
                    &self.storage,
                    overlay,
                    &akey,
                    &bincode::serialize(&audit).unwrap_or_default(),
                    true,
                );

                let sid_low = svc.service_id.to_ascii_lowercase();
                let role_rec = s_roles_map.get(&scope_low);
                Ok((
                    CmdOutcome::DecryptionGrantIssued {
                        lsn,
                        scope_id: scope_low,
                        key_epoch: grant.key_epoch,
                        wrapped_scope_key: grant.wrapped_scope_key,
                        role_wrapped_for_admin: role_rec
                            .and_then(|r| r.wrapped_for_services.get(&sid_low).cloned()),
                        role_wrapped_for_superadmin: None,
                        superadmin_epoch: None,
                        superadmin_wrapped_for_admin: None,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RequestDecryptionGrant {
                admin_id,
                target_principal_id,
                scope_id,
                reason,
                nonce,
                timestamp_ms,
                req_bytes,
                admin_sig,
                allowed_roles,
                pfs_session_id,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Decryption grant rejected: no admin governance policy configured"
                            .into(),
                    });
                };
                if reason.trim().is_empty() {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Decryption grant requires a non-empty audit 'reason'".into(),
                    });
                }
                let Some(mut admin) =
                    self.resolve_admin_account_on(&self.storage, Some(overlay), admin_id)
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("Unknown admin account '{admin_id}'"),
                    });
                };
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

                let digest = canonical_admin_req_digest_storage(
                    pfs_session_id.as_deref(),
                    "POST /admin/v1/e2ee/decrypt-grant",
                    admin_id,
                    nonce,
                    *timestamp_ms,
                    req_bytes,
                );
                verifier
                    .verify_admin_ed25519_sig(&admin.ed25519_pubkey, &digest, admin_sig)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;

                let scope_low = scope_id.trim().to_ascii_lowercase();
                let roles_map = Self::read_all_admin_roles_on(&self.storage, Some(overlay));
                let authorized = admin.is_superadmin()
                    || (!allowed_roles.is_empty()
                        && admin.satisfies_auth(&roles_map, allowed_roles, &[]))
                    || admin.roles.iter().any(|r| r.eq_ignore_ascii_case(&scope_low))
                    || admin.has_permission(&roles_map, &format!("e2ee:decrypt:{scope_low}"))
                    || admin.has_permission(&roles_map, &format!("{scope_low}:decrypt"));
                if !authorized {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!(
                            "Admin '{}' (roles={:?}) is not authorized to decrypt scope '{scope_low}'",
                            admin.admin_id, admin.roles
                        ),
                    });
                }

                // Consensus Decryption-Velocity Circuit Breaker:
                // Operational sub-admins default to `DEFAULT_OPERATIONAL_ADMIN_MAX_DECRYPT_PER_MIN` (30/min).
                // Exceeding the limit deterministically auto-freezes the compromised operational admin key across all nodes!
                let velocity_cap = if admin.is_superadmin() {
                    admin.max_decrypt_grants_per_min
                } else {
                    Some(
                        admin
                            .max_decrypt_grants_per_min
                            .unwrap_or(DEFAULT_OPERATIONAL_ADMIN_MAX_DECRYPT_PER_MIN),
                    )
                };
                let acc_tree = BPlusTree::new(SPACE_ADMIN_ACCOUNTS);
                let acc_key = encode_sortable_key(&[Value::Text(admin.admin_id.to_ascii_lowercase())]);
                let persisted_in_acc_tree = acc_tree
                    .get(&self.storage, Some(overlay), &acc_key)
                    .ok()
                    .flatten()
                    .is_some();

                if let Some(cap) = velocity_cap {
                    let now_ms = (hlc_ts >> 16).max(*timestamp_ms);
                    if now_ms.saturating_sub(admin.decrypt_window_start_ms) >= 60_000 {
                        admin.decrypt_window_start_ms = now_ms;
                        admin.decrypt_window_count = 0;
                    }
                    if admin.decrypt_window_count >= cap {
                        let trip_msg = format!(
                            "AUTO-FROZEN: Admin '{}' exceeded decryption velocity circuit breaker ({cap}/min) on scope '{scope_low}'",
                            admin.admin_id
                        );
                        admin.revoked_at_hlc = hlc_ts.max(1);
                        admin.revoked_reason = Some(trip_msg.clone());
                        admin.updated_at_lsn = lsn;
                        let _ = acc_tree.ensure_initialized(&self.storage, overlay);
                        let enc_acc = bincode::serialize(&admin).unwrap_or_default();
                        let _ = acc_tree.insert(&self.storage, overlay, &acc_key, &enc_acc, true);

                        *event_seq += 1;
                        let audit = DecryptionAuditRecord {
                            audit_lsn: lsn,
                            seq: *event_seq,
                            hlc_ts,
                            admin_id: admin.admin_id.clone(),
                            admin_roles: admin.roles.clone(),
                            target_principal_id: target_principal_id.clone(),
                            scope_id: scope_low,
                            key_epoch: 0,
                            reason: reason.clone(),
                            outcome: "CIRCUIT_BREAKER_AUTO_FROZEN".to_string(),
                        };
                        let audit_tree = BPlusTree::new(SPACE_DECRYPTION_AUDIT);
                        let _ = audit_tree.ensure_initialized(&self.storage, overlay);
                        let akey = encode_sortable_key(&[
                            Value::BigInt(lsn as i64),
                            Value::BigInt(*event_seq as i64),
                        ]);
                        let _ = audit_tree.insert(
                            &self.storage,
                            overlay,
                            &akey,
                            &bincode::serialize(&audit).unwrap_or_default(),
                            true,
                        );

                        return Ok((
                            CmdOutcome::DecryptionCircuitBreakerTripped {
                                lsn,
                                admin_id: admin.admin_id,
                                message: trip_msg,
                            },
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                    admin.decrypt_window_count += 1;
                    if persisted_in_acc_tree {
                        let enc_acc = bincode::serialize(&admin).unwrap_or_default();
                        let _ = acc_tree.insert(&self.storage, overlay, &acc_key, &enc_acc, true);
                    }
                }

                let Some(grant) = Self::get_principal_scope_grant_on(
                    &self.storage,
                    Some(overlay),
                    target_principal_id,
                    &scope_low,
                ) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!(
                            "No @e2ee scope grant found for principal '{target_principal_id}' on scope '{scope_low}'"
                        ),
                    });
                };

                *event_seq += 1;
                let audit = DecryptionAuditRecord {
                    audit_lsn: lsn,
                    seq: *event_seq,
                    hlc_ts,
                    admin_id: admin.admin_id.clone(),
                    admin_roles: admin.roles.clone(),
                    target_principal_id: target_principal_id.clone(),
                    scope_id: scope_low.clone(),
                    key_epoch: grant.key_epoch,
                    reason: reason.clone(),
                    outcome: "GRANTED".to_string(),
                };
                let audit_tree = BPlusTree::new(SPACE_DECRYPTION_AUDIT);
                let _ = audit_tree.ensure_initialized(&self.storage, overlay);
                let akey = encode_sortable_key(&[
                    Value::BigInt(lsn as i64),
                    Value::BigInt(*event_seq as i64),
                ]);
                let _ = audit_tree.insert(
                    &self.storage,
                    overlay,
                    &akey,
                    &bincode::serialize(&audit).unwrap_or_default(),
                    true,
                );

                let aid_low = admin.admin_id.to_ascii_lowercase();
                let role_rec = roles_map.get(&scope_low);
                let super_rec = roles_map.get("superadmin");

                Ok((
                    CmdOutcome::DecryptionGrantIssued {
                        lsn,
                        scope_id: scope_low,
                        key_epoch: grant.key_epoch,
                        wrapped_scope_key: grant.wrapped_scope_key,
                        role_wrapped_for_admin: role_rec
                            .and_then(|r| r.wrapped_for_admins.get(&aid_low).cloned()),
                        role_wrapped_for_superadmin: role_rec
                            .and_then(|r| r.wrapped_for_superadmin_role.clone()),
                        superadmin_epoch: super_rec.map(|r| r.key_epoch),
                        superadmin_wrapped_for_admin: super_rec
                            .and_then(|r| r.wrapped_for_admins.get(&aid_low).cloned()),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::ReportValidatorThreats {
                reporter_node_id,
                batch_nonce,
                timestamp_ms,
                observations,
                validator_sig,
            } => {
                if observations.is_empty() || observations.len() > 64 {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "ReportValidatorThreats batch must contain 1..=64 observations"
                            .into(),
                    });
                }
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Validator threat verifier not configured".into(),
                    });
                };
                let proof = canonical_validator_threat_proof_bytes(
                    *reporter_node_id,
                    batch_nonce,
                    *timestamp_ms,
                    observations,
                );
                let f_plus_1 = verifier
                    .verify_validator_threat_report(*reporter_node_id, &proof, validator_sig)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;

                let wave_now_ms = (hlc_ts >> 16).max(*timestamp_ms);
                let tree = BPlusTree::new(SPACE_SECURITY_THREATS);
                let _ = tree.ensure_initialized(&self.storage, overlay);

                // Deterministic TTL garbage collection so expired ephemeral bans never bloat disk
                if let Ok(existing_rows) = tree.range_scan(&self.storage, Some(overlay), None, None)
                {
                    for (k, raw) in existing_rows {
                        if let Ok(rec) = bincode::deserialize::<SecurityThreatRecord>(&raw) {
                            if !rec.is_active_at(wave_now_ms) {
                                let _ = tree.delete(&self.storage, overlay, &k);
                            }
                        }
                    }
                }

                for obs in observations {
                    let (norm_subj, is_wide_cidr) =
                        validate_threat_subject(&obs.subject).map_err(|message| {
                            CmdOutcome::Rejected {
                                code: RejectCode::SchemaOrParseError,
                                message,
                            }
                        })?;
                    if is_wide_cidr {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::Unauthorized,
                            message: format!(
                                "Byzantine guardrail: validator auto-report cannot ban wide CIDR '{norm_subj}'"
                            ),
                        });
                    }
                    let key = encode_sortable_key(&[Value::Text(norm_subj.clone())]);
                    let prev = tree
                        .get(&self.storage, Some(overlay), &key)
                        .ok()
                        .flatten()
                        .and_then(|raw| bincode::deserialize::<SecurityThreatRecord>(&raw).ok())
                        .filter(|r| r.is_active_at(wave_now_ms));

                    // Never override an explicit admin Allowlist or permanent manual HardDrop!
                    if let Some(ref p) = prev {
                        if p.action == ThreatEnforcementAction::Allowlist
                            || (p.action == ThreatEnforcementAction::HardDrop && p.expires_at_ms == 0)
                        {
                            continue;
                        }
                    }

                    let mut reporters = prev
                        .as_ref()
                        .map(|p| p.reporters.clone())
                        .unwrap_or_default();
                    if !reporters.contains(reporter_node_id) {
                        reporters.push(*reporter_node_id);
                        reporters.sort_unstable();
                    }
                    let total_strikes = prev
                        .as_ref()
                        .map_or(0u64, |p| p.total_strikes)
                        .saturating_add(obs.local_strikes.max(1));

                    // Byzantine-safe auto-escalation:
                    // - 1 validator (`< f + 1`) -> preemptive `PenaltyBox` across all nodes
                    // - `>= f + 1` independent validators -> escalates to full `HardDrop`!
                    let action = if prev
                        .as_ref()
                        .is_some_and(|p| p.action == ThreatEnforcementAction::HardDrop)
                        || reporters.len() >= f_plus_1.max(2)
                    {
                        ThreatEnforcementAction::HardDrop
                    } else {
                        ThreatEnforcementAction::PenaltyBox
                    };

                    // Exponential backoff TTL: 5 min -> 1 hr -> 24 hr
                    let ttl_ms: u64 = if total_strikes >= 30 || reporters.len() >= f_plus_1.max(2) {
                        24 * 3_600 * 1_000
                    } else if total_strikes >= 15 {
                        3_600 * 1_000
                    } else {
                        5 * 60 * 1_000
                    };
                    let expires_at_ms = prev
                        .as_ref()
                        .map_or(0, |p| p.expires_at_ms)
                        .max(wave_now_ms.saturating_add(ttl_ms));

                    let updated = SecurityThreatRecord {
                        subject: norm_subj,
                        action,
                        violation_kind: obs.violation_kind.clone(),
                        reason: obs.reason.clone(),
                        total_strikes,
                        reporters,
                        manual_admin: prev.as_ref().and_then(|p| p.manual_admin.clone()),
                        first_seen_ms: prev.as_ref().map_or(wave_now_ms, |p| p.first_seen_ms),
                        last_seen_ms: wave_now_ms,
                        expires_at_ms,
                        updated_at_lsn: lsn,
                    };
                    let _ = tree.insert(
                        &self.storage,
                        overlay,
                        &key,
                        &bincode::serialize(&updated).unwrap_or_default(),
                        true,
                    );
                }

                let active =
                    Self::read_active_security_threats_on(&self.storage, Some(overlay), wave_now_ms);
                let count = active.len();
                verifier.sync_active_security_threats(active);
                Ok((
                    CmdOutcome::SecurityThreatsUpdated {
                        lsn,
                        active_threats: count,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::AdminMutateSecurityThreat {
                admin_id,
                subject,
                action,
                ttl_ms,
                reason,
                nonce,
                timestamp_ms,
                req_bytes,
                admin_sig,
                pfs_session_id,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Admin threat governance not configured".into(),
                    });
                };
                let Some(admin) =
                    self.resolve_admin_account_on(&self.storage, Some(overlay), admin_id)
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("Unknown admin account '{admin_id}'"),
                    });
                };
                if !admin.is_active() {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("Admin '{}' is revoked/frozen", admin.admin_id),
                    });
                }
                let ep_id = if action.is_some() {
                    "POST /admin/v1/security/threats/ban"
                } else {
                    "POST /admin/v1/security/threats/unban"
                };
                let digest = canonical_admin_req_digest_storage(
                    pfs_session_id.as_deref(),
                    ep_id,
                    admin_id,
                    nonce,
                    *timestamp_ms,
                    req_bytes,
                );
                verifier
                    .verify_admin_ed25519_sig(&admin.ed25519_pubkey, &digest, admin_sig)
                    .map_err(|msg| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: msg,
                    })?;

                let (norm_subj, is_wide_cidr) =
                    validate_threat_subject(subject).map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message,
                    })?;
                let roles_map = Self::read_all_admin_roles_on(&self.storage, Some(overlay));
                let req_perm = if action.is_some() {
                    "security:ban"
                } else {
                    "security:unban"
                };
                if !admin.has_permission(&roles_map, req_perm) {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: format!("Admin '{}' lacks '{req_perm}' permission", admin.admin_id),
                    });
                }
                if (is_wide_cidr || *action == Some(ThreatEnforcementAction::Allowlist))
                    && !admin.is_superadmin()
                {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Wide CIDR rules and Allowlist overrides require superadmin privileges".into(),
                    });
                }

                let wave_now_ms = (hlc_ts >> 16).max(*timestamp_ms);
                let tree = BPlusTree::new(SPACE_SECURITY_THREATS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(norm_subj.clone())]);

                match action {
                    Some(enf_action) => {
                        let expires_at_ms = match ttl_ms {
                            None | Some(0) => 0,
                            Some(d) => wave_now_ms.saturating_add(*d),
                        };
                        let rec = SecurityThreatRecord {
                            subject: norm_subj,
                            action: *enf_action,
                            violation_kind: "manual_admin_rule".to_string(),
                            reason: reason.clone(),
                            total_strikes: 1,
                            reporters: Vec::new(),
                            manual_admin: Some(admin.admin_id.clone()),
                            first_seen_ms: wave_now_ms,
                            last_seen_ms: wave_now_ms,
                            expires_at_ms,
                            updated_at_lsn: lsn,
                        };
                        let _ = tree.insert(
                            &self.storage,
                            overlay,
                            &key,
                            &bincode::serialize(&rec).unwrap_or_default(),
                            true,
                        );
                    }
                    None => {
                        let _ = tree.delete(&self.storage, overlay, &key);
                    }
                }

                let active =
                    Self::read_active_security_threats_on(&self.storage, Some(overlay), wave_now_ms);
                let count = active.len();
                verifier.sync_active_security_threats(active);
                Ok((
                    CmdOutcome::SecurityThreatsUpdated {
                        lsn,
                        active_threats: count,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::ConfigureAutoscale {
                platform,
                policy,
                standby_hosts,
            } => {
                if policy.min_core_validators < 3
                    || policy.scale_down_threshold_pct >= policy.scale_up_threshold_pct
                    || policy.scale_up_threshold_pct > 100
                {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Invalid AutoscalePolicyConfig thresholds (require min_core_validators >= 3 and scale_down < scale_up <= 100)".into(),
                    });
                }
                let state_tree = BPlusTree::new(SPACE_AUTOSCALE_STATE);
                let _ = state_tree.ensure_initialized(&self.storage, overlay);
                let root_key = encode_sortable_key(&[Value::Text("autoscale_v1".into())]);
                let mut state = state_tree
                    .get(&self.storage, Some(overlay), &root_key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedAutoscaleState>(&raw).ok())
                    .unwrap_or_default();

                state.enabled = true;
                state.platform = platform.clone();
                state.policy = policy.clone();
                state.standby_hosts = standby_hosts.clone();
                let _ = state_tree.insert(
                    &self.storage,
                    overlay,
                    &root_key,
                    &bincode::serialize(&state).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::AutoscaleUpdated {
                        lsn,
                        trimmed_median_load_pct: state.last_trimmed_median_load_pct,
                        desired_elastic_replicas: state.desired_elastic_replicas,
                        active_replicas: state.active_replica_ids.len(),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::ReportNodeTelemetry { sample, node_sig } => {
                if sample.load_pct > 100 {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "NodeLoadSample.load_pct must be in 0..=100".into(),
                    });
                }
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Autoscale signature verifier not configured".into(),
                    });
                };

                let state_tree = BPlusTree::new(SPACE_AUTOSCALE_STATE);
                let _ = state_tree.ensure_initialized(&self.storage, overlay);
                let root_key = encode_sortable_key(&[Value::Text("autoscale_v1".into())]);
                let mut state = state_tree
                    .get(&self.storage, Some(overlay), &root_key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedAutoscaleState>(&raw).ok())
                    .unwrap_or_default();

                let elastic_pk = if sample.is_elastic_replica {
                    if !state.active_replica_ids.contains(&sample.node_id) {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::Unauthorized,
                            message: format!(
                                "Elastic replica {} does not hold an active autoscale lease",
                                sample.node_id
                            ),
                        });
                    }
                    let Some(spec) = state
                        .standby_hosts
                        .iter()
                        .find(|h| h.replica_node_id == sample.node_id)
                    else {
                        return Err(CmdOutcome::Rejected {
                            code: RejectCode::Unauthorized,
                            message: format!("Unknown elastic replica {}", sample.node_id),
                        });
                    };
                    Some(spec.replica_ed25519_pubkey)
                } else {
                    None
                };

                let proof = canonical_node_telemetry_proof_bytes(sample);
                let (max_f, _quorum_q, _core_n) = verifier
                    .verify_node_autoscale_signature(sample.node_id, elastic_pk, &proof, node_sig)
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;

                let hlc_ms = hlc_ts >> 16;
                let wave_now_ms = if hlc_ms > 0 {
                    hlc_ms
                } else {
                    sample.timestamp_ms
                };
                let tel_tree = BPlusTree::new(SPACE_NODE_TELEMETRY);
                let _ = tel_tree.ensure_initialized(&self.storage, overlay);

                // 1. Upsert latest per-node telemetry slot (`tag = 0`) + append historical row (`tag = 1`)
                let mut persisted_sample = sample.clone();
                persisted_sample.timestamp_ms = wave_now_ms;
                let raw_sample = bincode::serialize(&persisted_sample).unwrap_or_default();
                let latest_key =
                    encode_sortable_key(&[Value::BigInt(0), Value::BigInt(sample.node_id as i64)]);
                let hist_key = encode_sortable_key(&[
                    Value::BigInt(1),
                    Value::BigInt(wave_now_ms as i64),
                    Value::BigInt(sample.node_id as i64),
                ]);
                let _ = tel_tree.insert(&self.storage, overlay, &latest_key, &raw_sample, true);
                let _ = tel_tree.insert(&self.storage, overlay, &hist_key, &raw_sample, true);

                // 2. Deterministic time-series retention pruning (TTL + hard 2,048-row cap -> zero disk bloat)
                let retention_ms = if state.policy.telemetry_retention_ms > 0 {
                    state.policy.telemetry_retention_ms
                } else {
                    24 * 3_600 * 1_000
                };
                let hist_start = encode_sortable_key(&[
                    Value::BigInt(1),
                    Value::BigInt(0),
                    Value::BigInt(0),
                ]);
                if let Ok(hist_rows) =
                    tel_tree.range_scan(&self.storage, Some(overlay), Some(&hist_start), None)
                {
                    let excess = hist_rows.len().saturating_sub(2_048);
                    for (idx, (k, v)) in hist_rows.into_iter().enumerate() {
                        let expired = bincode::deserialize::<NodeLoadSample>(&v)
                            .map(|r| wave_now_ms.saturating_sub(r.timestamp_ms) > retention_ms)
                            .unwrap_or(true);
                        if idx < excess || expired {
                            let _ = tel_tree.delete(&self.storage, overlay, &k);
                        } else {
                            break;
                        }
                    }
                }

                // 3. Evaluate Byzantine-safe `(f + 1)` trimmed-median load across Core Validators!
                if state.enabled {
                    let latest_end = encode_sortable_key(&[Value::BigInt(1), Value::BigInt(0)]);
                    let mut core_loads: Vec<u8> = Vec::new();
                    if let Ok(latest_rows) =
                        tel_tree.range_scan(&self.storage, Some(overlay), None, Some(&latest_end))
                    {
                        for (_, raw) in latest_rows {
                            if let Ok(s) = bincode::deserialize::<NodeLoadSample>(&raw) {
                                if !s.is_elastic_replica
                                    && wave_now_ms.saturating_sub(s.timestamp_ms)
                                        <= state.policy.sample_stale_ms
                                {
                                    core_loads.push(s.load_pct);
                                }
                            }
                        }
                    }
                    core_loads.sort_unstable();
                    let min_honest_samples = (2 * max_f) + 1;
                    if core_loads.len() >= min_honest_samples {
                        let trimmed = &core_loads[max_f..core_loads.len() - max_f];
                        let median_load = trimmed[trimmed.len() / 2];
                        state.last_trimmed_median_load_pct = median_load;

                        if median_load >= state.policy.scale_up_threshold_pct {
                            state.low_load_since_ms = None;
                            let since = *state.high_load_since_ms.get_or_insert(wave_now_ms);
                            if wave_now_ms.saturating_sub(since) >= state.policy.scale_up_sustain_ms
                                && (state.active_replica_ids.len() as u32)
                                    < state.policy.max_elastic_replicas
                            {
                                let next_host = state
                                    .standby_hosts
                                    .iter()
                                    .find(|h| !state.active_replica_ids.contains(&h.replica_node_id))
                                    .cloned();
                                if let Some(host) = next_host {
                                    state
                                        .draining_replica_ids
                                        .retain(|&id| id != host.replica_node_id);
                                    state.active_replica_ids.push(host.replica_node_id);
                                    state.desired_elastic_replicas =
                                        state.active_replica_ids.len() as u32;
                                    state.next_lease_epoch += 1;
                                    let lease = AutoscaleLeaseRecord {
                                        platform: state.platform.clone(),
                                        lease_epoch: state.next_lease_epoch,
                                        action: AutoscaleAction::ActivateElasticReplica,
                                        replica_node_id: host.replica_node_id,
                                        standby_agent_url: host.standby_agent_url,
                                        replica_https_addr: host.replica_https_addr,
                                        replica_mesh_addr: host.replica_mesh_addr,
                                        replica_ed25519_pubkey: host.replica_ed25519_pubkey,
                                        issued_at_ms: wave_now_ms,
                                        expires_at_ms: wave_now_ms
                                            .saturating_add(state.policy.lease_ttl_ms),
                                        validator_signatures: BTreeMap::new(),
                                    };
                                    state.leases.insert(host.replica_node_id, lease);
                                    state.high_load_since_ms = Some(wave_now_ms);
                                    state.last_scale_change_ms = wave_now_ms;
                                }
                            }
                        } else if median_load <= state.policy.scale_down_threshold_pct {
                            state.high_load_since_ms = None;
                            if !state.active_replica_ids.is_empty() {
                                let since = *state.low_load_since_ms.get_or_insert(wave_now_ms);
                                if wave_now_ms.saturating_sub(since)
                                    >= state.policy.scale_down_cooldown_ms
                                {
                                    // Scale down 1 Elastic Replica toward the 5-node Core Validator floor
                                    if let Some(rid) = state.active_replica_ids.pop() {
                                        state.desired_elastic_replicas =
                                            state.active_replica_ids.len() as u32;
                                        if !state.draining_replica_ids.contains(&rid) {
                                            state.draining_replica_ids.push(rid);
                                        }
                                        // Purge retired replica's latest telemetry slot
                                        let r_key = encode_sortable_key(&[
                                            Value::BigInt(0),
                                            Value::BigInt(rid as i64),
                                        ]);
                                        let _ = tel_tree.delete(&self.storage, overlay, &r_key);
                                        if let Some(host) = state
                                            .standby_hosts
                                            .iter()
                                            .find(|h| h.replica_node_id == rid)
                                            .cloned()
                                        {
                                            state.next_lease_epoch += 1;
                                            let lease = AutoscaleLeaseRecord {
                                                platform: state.platform.clone(),
                                                lease_epoch: state.next_lease_epoch,
                                                action:
                                                    AutoscaleAction::DrainAndWipeElasticReplica,
                                                replica_node_id: rid,
                                                standby_agent_url: host.standby_agent_url,
                                                replica_https_addr: host.replica_https_addr,
                                                replica_mesh_addr: host.replica_mesh_addr,
                                                replica_ed25519_pubkey: host.replica_ed25519_pubkey,
                                                issued_at_ms: wave_now_ms,
                                                expires_at_ms: wave_now_ms
                                                    .saturating_add(state.policy.lease_ttl_ms),
                                                validator_signatures: BTreeMap::new(),
                                            };
                                            state.leases.insert(rid, lease);
                                        }
                                        state.low_load_since_ms = Some(wave_now_ms);
                                        state.last_scale_change_ms = wave_now_ms;
                                    }
                                }
                            } else {
                                state.low_load_since_ms = None;
                            }
                        } else {
                            // Deadband between scale_down_threshold_pct and scale_up_threshold_pct
                            state.high_load_since_ms = None;
                            state.low_load_since_ms = None;
                        }
                    }

                    let _ = state_tree.insert(
                        &self.storage,
                        overlay,
                        &root_key,
                        &bincode::serialize(&state).unwrap_or_default(),
                        true,
                    );
                }

                Ok((
                    CmdOutcome::AutoscaleUpdated {
                        lsn,
                        trimmed_median_load_pct: state.last_trimmed_median_load_pct,
                        desired_elastic_replicas: state.desired_elastic_replicas,
                        active_replicas: state.active_replica_ids.len(),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::EndorseAutoscaleLease {
                replica_node_id,
                lease_epoch,
                validator_node_id,
                validator_sig,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Autoscale signature verifier not configured".into(),
                    });
                };
                let state_tree = BPlusTree::new(SPACE_AUTOSCALE_STATE);
                let _ = state_tree.ensure_initialized(&self.storage, overlay);
                let root_key = encode_sortable_key(&[Value::Text("autoscale_v1".into())]);
                let Some(mut state) = state_tree
                    .get(&self.storage, Some(overlay), &root_key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedAutoscaleState>(&raw).ok())
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: "Autoscale state not initialized".into(),
                    });
                };
                let Some(lease) = state.leases.get_mut(replica_node_id) else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("No autoscale lease for replica {replica_node_id}"),
                    });
                };
                if lease.lease_epoch != *lease_epoch {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::WriteConflict,
                        message: format!(
                            "Stale lease endorsement epoch {} (active epoch is {})",
                            lease_epoch, lease.lease_epoch
                        ),
                    });
                }
                let proof = lease.canonical_proof_bytes();
                verifier
                    .verify_node_autoscale_signature(*validator_node_id, None, &proof, validator_sig)
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
                lease
                    .validator_signatures
                    .insert(*validator_node_id, validator_sig.clone());
                let _ = state_tree.insert(
                    &self.storage,
                    overlay,
                    &root_key,
                    &bincode::serialize(&state).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::AutoscaleUpdated {
                        lsn,
                        trimmed_median_load_pct: state.last_trimmed_median_load_pct,
                        desired_elastic_replicas: state.desired_elastic_replicas,
                        active_replicas: state.active_replica_ids.len(),
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertAcmeChallenge {
                record,
                validator_sig,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Validator signature verifier not configured".into(),
                    });
                };
                let proof = canonical_acme_challenge_proof_bytes(record);
                verifier
                    .verify_node_autoscale_signature(
                        record.proposer_node_id,
                        None,
                        &proof,
                        validator_sig,
                    )
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
                let hlc_ms = hlc_ts >> 16;
                let wave_now_ms = if hlc_ms > 0 {
                    hlc_ms
                } else {
                    record.expires_at_ms.saturating_sub(1)
                };
                let tree = BPlusTree::new(SPACE_ACME_CHALLENGES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                if let Ok(rows) = tree.range_scan(&self.storage, Some(overlay), None, None) {
                    for (k, raw) in rows {
                        let expired = bincode::deserialize::<AcmeChallengeRecord>(&raw)
                            .map(|r| !r.is_active_at(wave_now_ms))
                            .unwrap_or(true);
                        if expired {
                            let _ = tree.delete(&self.storage, overlay, &k);
                        }
                    }
                }
                let key = encode_sortable_key(&[Value::Text(record.challenge_id.clone())]);
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(record).unwrap_or_default(),
                    true,
                );
                let cur_epoch = self
                    .latest_cluster_tls_bundle()
                    .map(|b| b.bundle_epoch)
                    .unwrap_or(0);
                Ok((
                    CmdOutcome::AcmeTlsUpdated {
                        lsn,
                        bundle_epoch: cur_epoch,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::MarkAcmeDnsChallengeReady {
                challenge_id,
                publisher_node_id,
                validator_sig,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Validator signature verifier not configured".into(),
                    });
                };
                let proof = canonical_acme_dns_ready_proof_bytes(challenge_id, *publisher_node_id);
                verifier
                    .verify_node_autoscale_signature(*publisher_node_id, None, &proof, validator_sig)
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
                let tree = BPlusTree::new(SPACE_ACME_CHALLENGES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(challenge_id.clone())]);
                let Some(mut rec) = tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<AcmeChallengeRecord>(&raw).ok())
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Unknown ACME challenge '{challenge_id}'"),
                    });
                };
                rec.dns_published_by_node = Some(*publisher_node_id);
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&rec).unwrap_or_default(),
                    true,
                );
                let cur_epoch = self
                    .latest_cluster_tls_bundle()
                    .map(|b| b.bundle_epoch)
                    .unwrap_or(0);
                Ok((
                    CmdOutcome::AcmeTlsUpdated {
                        lsn,
                        bundle_epoch: cur_epoch,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::RemoveAcmeChallenge {
                challenge_id,
                validator_node_id,
                validator_sig,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Validator signature verifier not configured".into(),
                    });
                };
                let proof = canonical_acme_remove_proof_bytes(challenge_id, *validator_node_id);
                verifier
                    .verify_node_autoscale_signature(*validator_node_id, None, &proof, validator_sig)
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
                let tree = BPlusTree::new(SPACE_ACME_CHALLENGES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(challenge_id.clone())]);
                let _ = tree.delete(&self.storage, overlay, &key);
                let cur_epoch = self
                    .latest_cluster_tls_bundle()
                    .map(|b| b.bundle_epoch)
                    .unwrap_or(0);
                Ok((
                    CmdOutcome::AcmeTlsUpdated {
                        lsn,
                        bundle_epoch: cur_epoch,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpsertClusterTlsBundle {
                bundle,
                validator_sig,
            } => {
                let Some(verifier) = self.rollback_cert_verifier() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message: "Validator signature verifier not configured".into(),
                    });
                };
                let proof = canonical_cluster_tls_bundle_proof_bytes(bundle);
                verifier
                    .verify_node_autoscale_signature(
                        bundle.issued_by_node_id,
                        None,
                        &proof,
                        validator_sig,
                    )
                    .map_err(|message| CmdOutcome::Rejected {
                        code: RejectCode::Unauthorized,
                        message,
                    })?;
                let tree = BPlusTree::new(SPACE_TLS_CERTIFICATES);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key_str = if bundle.cert_slot_id.is_empty()
                    || bundle.cert_slot_id == DEFAULT_PLATFORM_TLS_SLOT
                {
                    "active_cluster_tls_v1".to_string()
                } else {
                    format!("slot:{}", bundle.cert_slot_id)
                };
                let root_key = encode_sortable_key(&[Value::Text(key_str)]);
                let prev_epoch = tree
                    .get(&self.storage, Some(overlay), &root_key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedClusterTlsBundle>(&raw).ok())
                    .map(|b| b.bundle_epoch)
                    .unwrap_or(0);
                if bundle.bundle_epoch <= prev_epoch {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::WriteConflict,
                        message: format!(
                            "Stale TLS bundle_epoch {} <= active bundle_epoch {} for slot '{}'",
                            bundle.bundle_epoch, prev_epoch, bundle.cert_slot_id
                        ),
                    });
                }
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &root_key,
                    &bincode::serialize(bundle).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::AcmeTlsUpdated {
                        lsn,
                        bundle_epoch: bundle.bundle_epoch,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::DeployHostedApp { cert_bytes } => {
                let Some(bridge) = self.hosted_app_bridge() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Multi-app virtual hosting bridge is not enabled on this node".into(),
                    });
                };
                let existing = Self::read_hosted_apps_on(&self.storage, Some(overlay));
                let next_slot_id = existing
                    .iter()
                    .map(|a| a.app_slot_id)
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .filter(|&s| s <= 4095)
                    .ok_or_else(|| CmdOutcome::Rejected {
                        code: RejectCode::AssertionFailed,
                        message: "Maximum hosted app slot capacity (4095) reached".into(),
                    })?;
                let (rec, app_lsn) = bridge.validate_and_deploy_app(
                    cert_bytes,
                    next_slot_id,
                    &existing,
                    lsn,
                    hlc_ts,
                    sync_wal,
                )?;
                let tree = BPlusTree::new(SPACE_HOSTED_APPS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(rec.app_id.clone())]);
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&rec).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::HostedAppUpdated {
                        lsn,
                        app_id: rec.app_id,
                        action: "deployed".into(),
                        app_lsn,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::ManageHostedAppLifecycle { cert_bytes } => {
                let Some(bridge) = self.hosted_app_bridge() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Multi-app virtual hosting bridge is not enabled on this node".into(),
                    });
                };
                let existing = Self::read_hosted_apps_on(&self.storage, Some(overlay));
                let (app_id, updated_opt, action, app_lsn) =
                    bridge.validate_and_manage_lifecycle(cert_bytes, &existing, lsn, hlc_ts)?;
                let tree = BPlusTree::new(SPACE_HOSTED_APPS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(app_id.clone())]);
                match updated_opt {
                    Some(rec) => {
                        let _ = tree.insert(
                            &self.storage,
                            overlay,
                            &key,
                            &bincode::serialize(&rec).unwrap_or_default(),
                            true,
                        );
                    }
                    None => {
                        let _ = tree.delete(&self.storage, overlay, &key);
                        // Also remove any app-specific TLS bundle slot if retired!
                        let tls_tree = BPlusTree::new(SPACE_TLS_CERTIFICATES);
                        let tls_key = encode_sortable_key(&[Value::Text(format!("slot:app:{app_id}"))]);
                        let _ = tls_tree.delete(&self.storage, overlay, &tls_key);
                    }
                }
                Ok((
                    CmdOutcome::HostedAppUpdated {
                        lsn,
                        app_id,
                        action,
                        app_lsn,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::UpgradeHostedAppSchema { app_id, cert_bytes } => {
                let Some(bridge) = self.hosted_app_bridge() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Multi-app virtual hosting bridge is not enabled on this node".into(),
                    });
                };
                let app_low = app_id.trim().to_ascii_lowercase();
                let tree = BPlusTree::new(SPACE_HOSTED_APPS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(app_low.clone())]);
                let Some(current) = tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedHostedAppRecord>(&raw).ok())
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Hosted app '{app_low}' not found"),
                    });
                };
                let (updated, app_lsn) = bridge.validate_and_upgrade_schema(
                    &app_low,
                    cert_bytes,
                    &current,
                    lsn,
                    hlc_ts,
                    sync_wal,
                )?;
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&updated).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::HostedAppUpdated {
                        lsn,
                        app_id: app_low,
                        action: format!("schema_upgraded(epoch={})", updated.schema_epoch),
                        app_lsn,
                    },
                    Vec::new(),
                    Vec::new(),
                ))
            }
            CmdPayload::PublishHostedAppStaticBundle { app_id, cert_bytes } => {
                let Some(bridge) = self.hosted_app_bridge() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Multi-app virtual hosting bridge is not enabled on this node".into(),
                    });
                };
                let app_low = app_id.trim().to_ascii_lowercase();
                let tree = BPlusTree::new(SPACE_HOSTED_APPS);
                let _ = tree.ensure_initialized(&self.storage, overlay);
                let key = encode_sortable_key(&[Value::Text(app_low.clone())]);
                let Some(current) = tree
                    .get(&self.storage, Some(overlay), &key)
                    .ok()
                    .flatten()
                    .and_then(|raw| bincode::deserialize::<PersistedHostedAppRecord>(&raw).ok())
                else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::NotFound,
                        message: format!("Hosted app '{app_low}' not found"),
                    });
                };
                let (updated, pins) = bridge.validate_and_publish_static_bundle(
                    &app_low,
                    cert_bytes,
                    &current,
                    lsn,
                    hlc_ts,
                )?;
                let rel_ep = updated
                    .static_web_bundle
                    .as_ref()
                    .map(|b| b.release_epoch)
                    .unwrap_or(0);
                let _ = tree.insert(
                    &self.storage,
                    overlay,
                    &key,
                    &bincode::serialize(&updated).unwrap_or_default(),
                    true,
                );
                Ok((
                    CmdOutcome::HostedAppUpdated {
                        lsn,
                        app_id: app_low,
                        action: format!("static_bundle_published(epoch={rel_ep})"),
                        app_lsn: 0,
                    },
                    Vec::new(),
                    pins,
                ))
            }
            CmdPayload::ScopedAppCommand {
                app_id,
                inner_idempotency_key,
                inner_payload,
            } => {
                let Some(bridge) = self.hosted_app_bridge() else {
                    return Err(CmdOutcome::Rejected {
                        code: RejectCode::SchemaOrParseError,
                        message: "Multi-app virtual hosting bridge is not enabled on this node".into(),
                    });
                };
                let inner_cmd = StateMachineCmd {
                    idempotency_key: inner_idempotency_key.clone(),
                    payload: (**inner_payload).clone(),
                };
                let out = bridge.apply_scoped_app_cmd(app_id, &inner_cmd, hlc_ts, sync_wal)?;
                Ok((out, Vec::new(), Vec::new()))
            }
        }
    }

    fn sync_superadmins_from_accounts_overlay(
        &self,
        overlay: &mut SavepointOverlay,
        verifier: &Arc<dyn RollbackCertVerifier>,
    ) {
        let Some((threshold, mut current_ops)) = verifier.active_superadmin_policy() else {
            return;
        };
        let all_acc = Self::read_all_admin_accounts_on(&self.storage, Some(overlay));
        // Add any active account holding `"superadmin"` and remove any revoked/demoted account!
        for acc in all_acc.values() {
            if acc.is_superadmin() {
                if !current_ops.contains(&acc.ed25519_pubkey) {
                    current_ops.push(acc.ed25519_pubkey);
                }
            } else {
                current_ops.retain(|p| *p != acc.ed25519_pubkey);
            }
        }
        if current_ops.len() >= threshold.max(2) {
            let mut state = Self::read_governance_state_on(&self.storage, Some(overlay))
                .ok()
                .flatten()
                .unwrap_or_default();
            state.threshold = threshold;
            state.operator_pubkeys = current_ops.clone();
            let gov_tree = BPlusTree::new(SPACE_GOVERNANCE_POLICY);
            let _ = gov_tree.ensure_initialized(&self.storage, overlay);
            let key = encode_sortable_key(&[Value::Text("active_policy".into())]);
            let _ = gov_tree.insert(
                &self.storage,
                overlay,
                &key,
                &bincode::serialize(&state).unwrap_or_default(),
                true,
            );
            verifier.sync_active_superadmin_pubkeys(threshold, current_ops);
        }
    }
}

fn decode_hex_32_opt(s: &str) -> Option<[u8; 32]> {
    let t = s.trim();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn canonical_admin_req_digest_storage(
    pfs_session_id: Option<&str>,
    endpoint_id: &str,
    admin_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    req_bytes: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    if let Some(sid) = pfs_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        h.update(b"HW_HWS_PFS_ADMIN_REQ_V1\0");
        h.update(&(sid.len() as u32).to_le_bytes());
        h.update(sid.as_bytes());
    } else {
        h.update(b"HW_HWS_ADMIN_REQ_V1\0");
    }
    for part in [
        endpoint_id.as_bytes(),
        admin_id.trim().to_ascii_lowercase().as_bytes(),
        nonce.as_bytes(),
    ] {
        h.update(&(part.len() as u32).to_le_bytes());
        h.update(part);
    }
    h.update(&timestamp_ms.to_le_bytes());
    h.update(&(req_bytes.len() as u32).to_le_bytes());
    h.update(req_bytes);
    *h.finalize().as_bytes()
}

/// Computes (and optionally applies into `overlay`) a forward-committed compensating rollback to
/// `target_lsn` using immutable hot `<table>_history` rows in reverse `(block_lsn DESC, seq DESC)` order.
/// Never deletes or rewrites `<table>_history` WORM audit rows.
fn compute_and_apply_compensating_rollback(
    source: &impl PageSource,
    overlay: &mut SavepointOverlay,
    current_catalog: &Catalog,
    target_lsn: u64,
    new_wave_lsn: u64,
    skip_tables: &[String],
    apply_changes: bool,
) -> Result<(bool, Vec<String>, Vec<String>, u64, u64), HeartwoodDbError> {
    let target = AsOfTarget::Lsn(target_lsn);

    // Verify no destructive DROP TABLE / DROP COLUMN occurred after `target_lsn`
    let cat_hist_tree = BPlusTree::new(SPACE_CATALOG_HISTORY);
    for (k_bytes, prev_cat_bytes) in cat_hist_tree.range_scan(
        source,
        if apply_changes { Some(&*overlay) } else { None },
        None,
        None,
    )? {
        if k_bytes.len() >= 18 {
            let ddl_lsn = u64::from_be_bytes(k_bytes[1..9].try_into().unwrap()) ^ (1u64 << 63);
            let ddl_hlc = u64::from_be_bytes(k_bytes[10..18].try_into().unwrap()) ^ (1u64 << 63);
            if target.is_after_cutoff(ddl_lsn, ddl_hlc) {
                let target_cat = Catalog::from_bytes_or_default(Some(&prev_cat_bytes))?;
                for (tbl_name, target_tbl) in &target_cat.tables {
                    if target_tbl.is_history_table || tbl_name.starts_with('_') {
                        continue;
                    }
                    let Some(curr_tbl) = current_catalog.tables.get(tbl_name) else {
                        return Err(HeartwoodDbError::IrreversibleHistoricalDdl(format!(
                            "Table '{tbl_name}' was dropped after LSN {target_lsn}"
                        )));
                    };
                    for tc in &target_tbl.columns {
                        if curr_tbl.column_index(&tc.name).is_none() {
                            return Err(HeartwoodDbError::IrreversibleHistoricalDdl(format!(
                                "Column '{tbl_name}.{}' was dropped after LSN {target_lsn}",
                                tc.name
                            )));
                        }
                    }
                }
                break;
            }
        }
    }

    let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
    let mut pinned_blobs: BTreeMap<String, BlobPinRecord> = BTreeMap::new();
    for (_, raw) in pin_tree.range_scan(
        source,
        if apply_changes { Some(&*overlay) } else { None },
        None,
        None,
    )? {
        if let Ok(rec) = bincode::deserialize::<BlobPinRecord>(&raw) {
            pinned_blobs.insert(rec.manifest.blob_id.clone(), rec);
        }
    }
    let resolve_blob = |bid: &str| -> Option<heartwood_btree::BlobManifestRef> {
        pinned_blobs.get(bid).map(|p| p.manifest.clone())
    };

    let mut tables_rolled_back = Vec::new();
    let mut unversioned_tables = Vec::new();
    let mut total_events = 0u64;
    let mut total_rows = 0u64;

    for (tbl_name, curr_tbl) in &current_catalog.tables {
        if curr_tbl.is_history_table
            || tbl_name.starts_with('_')
            || skip_tables.iter().any(|s| s.eq_ignore_ascii_case(tbl_name))
        {
            continue;
        }
        if !curr_tbl.history.enabled {
            unversioned_tables.push(tbl_name.clone());
            continue;
        }
        let Some(ref h_name) = curr_tbl.history_table_name else {
            continue;
        };
        let Some(curr_hist) = current_catalog.tables.get(h_name) else {
            continue;
        };

        let hist_layout = curr_hist.tuple_layout();
        let hist_tree = BPlusTree::new(curr_hist.space_id);
        let mut to_undo: Vec<(u64, u32, u64, Vec<Value>)> = Vec::new();
        for (_, raw_h) in hist_tree.range_scan(
            source,
            if apply_changes { Some(&*overlay) } else { None },
            None,
            None,
        )? {
            let (_, h_vals) = hist_layout.decode_all_with_version(&raw_h)?;
            let row_lsn = h_vals[1].as_i128().unwrap_or(0) as u64;
            let row_seq = h_vals[2].as_i128().unwrap_or(0) as u32;
            let row_hlc = h_vals[4].as_i128().unwrap_or(0) as u64;
            if target.is_after_cutoff(row_lsn, row_hlc) {
                to_undo.push((row_lsn, row_seq, row_hlc, h_vals));
            }
        }
        if to_undo.is_empty() {
            continue;
        }

        tables_rolled_back.push(tbl_name.clone());
        to_undo.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
        total_events += to_undo.len() as u64;

        let curr_layout = curr_tbl.tuple_layout();
        let curr_tree = BPlusTree::new(curr_tbl.space_id);
        let orig_entries = curr_tree.range_scan(
            source,
            if apply_changes { Some(&*overlay) } else { None },
            None,
            None,
        )?;
        let mut live_rows: BTreeMap<Vec<u8>, (u64, Vec<Value>)> = BTreeMap::new();
        for (pk_bytes, raw_tuple) in &orig_entries {
            let (ver, vals) = curr_layout.decode_all_with_version(raw_tuple)?;
            live_rows.insert(pk_bytes.clone(), (ver, vals));
        }
        let orig_pks: Vec<Vec<u8>> = orig_entries.iter().map(|(k, _)| k.clone()).collect();

        let changed_col_idx = curr_hist
            .column_index("changed_fields")
            .unwrap_or_else(|| curr_hist.columns.len().saturating_sub(2));
        let prev_ver_col_idx = curr_hist.column_index("prev_ver");
        let prev_fields_col_idx = curr_hist.column_index("prev_fields");

        for (_lsn, _seq, _hlc, h_vals) in &to_undo {
            let op_str = match &h_vals[3] {
                Value::Text(s) => s.as_str(),
                _ => "",
            };
            let prev_ver = prev_ver_col_idx
                .and_then(|idx| h_vals.get(idx))
                .and_then(Value::as_i128)
                .map(|n| n.max(0) as u64)
                .unwrap_or(0);
            let changed_jv = h_vals[changed_col_idx].to_json();
            let prev_jv_opt = prev_fields_col_idx
                .and_then(|idx| h_vals.get(idx))
                .filter(|v| !v.is_null())
                .map(Value::to_json);
            let entity_pk_bytes =
                encode_history_entity_pk(curr_tbl, &h_vals[0], &changed_jv, &resolve_blob)?;

            match op_str {
                "INSERT" => {
                    live_rows.remove(&entity_pk_bytes);
                }
                "DELETE" => {
                    let mut restored = vec![Value::Null; curr_tbl.columns.len()];
                    if curr_tbl.pk_indices.len() == 1 {
                        restored[curr_tbl.pk_indices[0]] = h_vals[0].clone();
                    }
                    if let serde_json::Value::Object(ref map) = changed_jv {
                        for (c_name, jv) in map {
                            if let Some(c_idx) = curr_tbl.column_index(c_name) {
                                restored[c_idx] = history_json_to_typed_value(
                                    &curr_tbl.name,
                                    c_name,
                                    curr_tbl.columns[c_idx].data_type,
                                    jv,
                                    &resolve_blob,
                                )?;
                            }
                        }
                    }
                    for (c_idx, col) in curr_tbl.columns.iter().enumerate() {
                        if col.not_null && restored[c_idx].is_null() {
                            restored[c_idx] = default_placeholder_for_type(col.data_type);
                        }
                    }
                    let pk_vals: Vec<Value> = curr_tbl
                        .pk_indices
                        .iter()
                        .map(|&i| restored[i].clone())
                        .collect();
                    live_rows.insert(
                        encode_sortable_key(&pk_vals),
                        (prev_ver.max(1), restored),
                    );
                }
                "CREDIT" | "DEBIT" | "UPDATE" => {
                    if let Some((_, mut cur_vals)) = live_rows.remove(&entity_pk_bytes) {
                        let mut h_idx = 5;
                        while h_idx + 1 < changed_col_idx {
                            let base_col_name =
                                curr_hist.columns[h_idx].name.trim_end_matches("_delta");
                            if let Some(c_idx) = curr_tbl.column_index(base_col_name) {
                                let delta = h_vals[h_idx].as_i128().unwrap_or(0);
                                if delta != 0 {
                                    let cur_amt = cur_vals[c_idx].as_i128().unwrap_or(0);
                                    let before_amt = cur_amt.saturating_sub(delta);
                                    cur_vals[c_idx] = if curr_tbl.columns[c_idx].data_type
                                        == heartwood_btree::DataType::Ledger
                                    {
                                        Value::Ledger(before_amt)
                                    } else {
                                        Value::BigInt(before_amt as i64)
                                    };
                                }
                            }
                            h_idx += 2;
                        }
                        if let Some(serde_json::Value::Object(ref prev_map)) = prev_jv_opt {
                            for (c_name, old_jv) in prev_map {
                                if let Some(c_idx) = curr_tbl.column_index(c_name) {
                                    cur_vals[c_idx] = history_json_to_typed_value(
                                        &curr_tbl.name,
                                        c_name,
                                        curr_tbl.columns[c_idx].data_type,
                                        old_jv,
                                        &resolve_blob,
                                    )?;
                                }
                            }
                        }
                        let prev_pk_vals: Vec<Value> = curr_tbl
                            .pk_indices
                            .iter()
                            .map(|&i| cur_vals[i].clone())
                            .collect();
                        live_rows.insert(
                            encode_sortable_key(&prev_pk_vals),
                            (prev_ver.max(1), cur_vals),
                        );
                    }
                }
                _ => {}
            }
        }

        // Count rows added/modified/removed
        let mut changed_count = 0u64;
        for (pk_b, raw_orig) in &orig_entries {
            match live_rows.get(pk_b) {
                None => changed_count += 1,
                Some((_, new_vals)) => {
                    if let Ok(orig_vals) = curr_layout.decode_all(raw_orig) {
                        if &orig_vals != new_vals {
                            changed_count += 1;
                        }
                    }
                }
            }
        }
        for pk_b in live_rows.keys() {
            if !orig_pks.contains(pk_b) {
                changed_count += 1;
            }
        }
        total_rows += changed_count;

        if apply_changes {
            // Wipe secondary indexes & base table live keys, then re-insert restored rows at `new_wave_lsn`
            for pk_b in &orig_pks {
                let _ = curr_tree.delete(source, overlay, pk_b)?;
            }
            for ix in &curr_tbl.indexes {
                let ix_tree = BPlusTree::new(ix.space_id);
                let ix_keys: Vec<Vec<u8>> = ix_tree
                    .range_scan(source, Some(overlay), None, None)?
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect();
                for ik in ix_keys {
                    let _ = ix_tree.delete(source, overlay, &ik)?;
                }
            }
            for (pk_b, (_, vals)) in &live_rows {
                let enc = curr_layout.encode_with_version(new_wave_lsn, vals)?;
                curr_tree.insert(source, overlay, pk_b, &enc, true)?;
                for ix in &curr_tbl.indexes {
                    insert_into_index(source, overlay, &curr_tbl.name, ix, vals, pk_b)?;
                }
            }
        }
    }

    Ok((
        apply_changes,
        tables_rolled_back,
        unversioned_tables,
        total_events,
        total_rows,
    ))
}

fn collect_archivable_history_rows(
    source: &impl PageSource,
    base_table: &TableSchema,
    hist_table: &TableSchema,
    current_hlc_ts: u64,
) -> Result<Vec<(Vec<u8>, Vec<Value>)>, HeartwoodDbError> {
    let Some(hlc_ix) = hist_table.indexes.get(1) else {
        return Ok(Vec::new());
    };
    let ix_entries = BPlusTree::new(hlc_ix.space_id).range_scan(source, None, None, None)?;
    if ix_entries.is_empty() {
        return Ok(Vec::new());
    }

    let hist_tree = BPlusTree::new(hist_table.space_id);
    let hist_layout = hist_table.tuple_layout();
    let mut chronological = Vec::with_capacity(ix_entries.len());
    let mut total_hot_bytes = 0u64;

    for (_, pk_bytes) in ix_entries {
        if let Some(tuple_bytes) = hist_tree.get(source, None, &pk_bytes)? {
            let row_sz = (pk_bytes.len() + tuple_bytes.len()) as u64;
            total_hot_bytes += row_sz;
            let vals = hist_layout.decode_all(&tuple_bytes)?;
            let row_hlc = vals[4].as_i128().unwrap_or(0) as u64;
            chronological.push((row_hlc, row_sz, tuple_bytes, vals));
        }
    }

    let time_cutoff = base_table
        .history
        .hot_duration_ms
        .map(|hot_ms| current_hlc_ts.saturating_sub(hot_ms));
    let mut excess_bytes = base_table
        .history
        .hot_max_bytes
        .map(|max_b| total_hot_bytes.saturating_sub(max_b))
        .unwrap_or(0);

    let mut archivable = Vec::new();
    for (row_hlc, row_bytes, tuple_bytes, vals) in chronological {
        let expired_by_age = time_cutoff.is_some_and(|cut| row_hlc <= cut);
        let expired_by_size = excess_bytes > 0;
        if expired_by_age || expired_by_size {
            excess_bytes = excess_bytes.saturating_sub(row_bytes);
            archivable.push((tuple_bytes, vals));
        } else {
            break;
        }
    }

    Ok(archivable)
}

fn prune_expired_timeseries_rows(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    ts_table: &TableSchema,
    cutoff_ts: i64,
    max_rows: usize,
) -> Result<u64, HeartwoodDbError> {
    let Some(ref ts_col_name) = ts_table.timeseries_ts_col else {
        return Ok(0);
    };
    let Some(ts_col_idx) = ts_table.column_index(ts_col_name) else {
        return Ok(0);
    };
    let base_tree = BPlusTree::new(ts_table.space_id);
    let layout = ts_table.tuple_layout();
    let end_key = encode_sortable_key(&[Value::Timestamp(cutoff_ts)]);

    // Gather expired PKs via the `(ts_col)` index (or direct PK scan if `ts_col` is leading PK)
    let expired_pks: Vec<Vec<u8>> = if let Some(ts_ix) = ts_table
        .indexes
        .iter()
        .find(|ix| ix.col_indices.first() == Some(&ts_col_idx))
    {
        let ix_tree = BPlusTree::new(ts_ix.space_id);
        let mut pks = Vec::new();
        for (ix_key, pk_bytes) in ix_tree.range_scan(storage, Some(overlay), None, None)? {
            if pks.len() >= max_rows {
                break;
            }
            // Compare sortable timestamp prefix against `cutoff_ts`
            if ix_key.len() >= end_key.len() && ix_key[..end_key.len()] <= end_key[..] {
                pks.push(pk_bytes);
            } else if ix_key.len() >= end_key.len() {
                break;
            }
        }
        pks
    } else {
        let mut pks = Vec::new();
        for (pk_bytes, raw) in base_tree.range_scan(storage, Some(overlay), None, None)? {
            if pks.len() >= max_rows {
                break;
            }
            if let Ok(Value::Timestamp(t)) = layout.decode_column(&raw, ts_col_idx) {
                if t <= cutoff_ts {
                    pks.push(pk_bytes);
                }
            }
        }
        pks
    };

    let mut pruned = 0u64;
    for pk_bytes in expired_pks {
        let Some(raw) = base_tree.delete(storage, overlay, &pk_bytes)? else {
            continue;
        };
        if let Ok(vals) = layout.decode_all(&raw) {
            for ix in &ts_table.indexes {
                let mut ix_vals = Vec::with_capacity(ix.col_indices.len() + 1);
                for &c_idx in &ix.col_indices {
                    ix_vals.push(vals[c_idx].clone());
                }
                let mut ix_key = encode_sortable_key(&ix_vals);
                if !ix.unique {
                    ix_key.extend_from_slice(&pk_bytes);
                }
                let _ = BPlusTree::new(ix.space_id).delete(storage, overlay, &ix_key);
            }
        }
        pruned += 1;
    }
    Ok(pruned)
}

fn prune_archived_hot_rows(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    hist_table: &TableSchema,
    max_hlc_inclusive: u64,
    max_rows: usize,
) -> Result<u64, HeartwoodDbError> {
    let Some(hlc_ix) = hist_table.indexes.get(1) else {
        return Ok(0);
    };
    let hlc_ix_tree = BPlusTree::new(hlc_ix.space_id);
    let lsn_ix_tree = hist_table.indexes.first().map(|ix| BPlusTree::new(ix.space_id));

    let ix_entries = hlc_ix_tree.range_scan(storage, Some(overlay), None, None)?;
    let hist_tree = BPlusTree::new(hist_table.space_id);
    let hist_layout = hist_table.tuple_layout();
    let mut pruned = 0u64;

    for (hlc_composite_key, pk_bytes) in ix_entries {
        if pruned as usize >= max_rows {
            break;
        }
        let Some(tuple_bytes) = hist_tree.get(storage, Some(overlay), &pk_bytes)? else {
            continue;
        };
        let row = hist_layout.decode_all(&tuple_bytes)?;
        let row_hlc = row[4].as_i128().unwrap_or(0) as u64;
        if row_hlc > max_hlc_inclusive {
            break;
        }

        hlc_ix_tree.delete(storage, overlay, &hlc_composite_key)?;
        if let (Some(lsn_tree), Some(lsn_ix_schema)) = (lsn_ix_tree, hist_table.indexes.first()) {
            let key_vals: Vec<Value> = lsn_ix_schema
                .col_indices
                .iter()
                .map(|&i| row[i].clone())
                .collect();
            let mut lsn_composite = encode_sortable_key(&key_vals);
            lsn_composite.extend_from_slice(&pk_bytes);
            lsn_tree.delete(storage, overlay, &lsn_composite)?;
        }
        hist_tree.delete(storage, overlay, &pk_bytes)?;
        pruned += 1;
    }

    Ok(pruned)
}

fn compute_table_worm_retain_until(table: &TableSchema, hlc_ts: u64) -> u64 {
    if !table.history.enabled || !table.history.immutable_worm {
        return 0;
    }
    let dur = table
        .history
        .archive_duration_ms
        .or(table.history.hot_duration_ms)
        .unwrap_or(DEFAULT_WORM_SEVEN_YEARS_MS);
    hlc_ts.saturating_add(dur)
}

fn persist_blob_pin_in_overlay(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    manifest: &heartwood_btree::BlobManifestRef,
    retain_until_hlc: u64,
) -> Result<(), HeartwoodDbError> {
    let pin_tree = BPlusTree::new(SPACE_BLOB_MANIFESTS);
    let key = encode_sortable_key(&[Value::Text(manifest.blob_id.clone())]);
    let mut rec = if let Some(existing_bytes) = pin_tree.get(storage, Some(overlay), &key)? {
        bincode::deserialize::<BlobPinRecord>(&existing_bytes)
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?
    } else {
        BlobPinRecord {
            manifest: manifest.clone(),
            ref_count: 0,
            retain_until_hlc: 0,
        }
    };
    rec.ref_count = rec.ref_count.saturating_add(1);
    rec.retain_until_hlc = rec.retain_until_hlc.max(retain_until_hlc);
    let encoded = bincode::serialize(&rec)
        .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
    pin_tree.insert(storage, overlay, &key, &encoded, true)?;
    Ok(())
}

fn encode_idempotency_record(
    hlc_ts: u64,
    outcome: &CmdOutcome,
) -> Result<Vec<u8>, HeartwoodDbError> {
    let rec = StoredIdempotencyRecord {
        hlc_ts,
        outcome: outcome.clone(),
    };
    let body =
        bincode::serialize(&rec).map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&IDEMPOTENCY_RECORD_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_idempotency_record(raw: &[u8]) -> Result<(u64, CmdOutcome), HeartwoodDbError> {
    if raw.starts_with(&IDEMPOTENCY_RECORD_MAGIC) {
        let rec: StoredIdempotencyRecord = bincode::deserialize(&raw[4..])
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        Ok((rec.hlc_ts, rec.outcome))
    } else {
        let outcome: CmdOutcome = bincode::deserialize(raw)
            .map_err(|e| HeartwoodDbError::Serialization(e.to_string()))?;
        Ok((0, outcome))
    }
}

#[inline]
fn ttl_ms_to_hlc_delta(wave_hlc_ts: u64, ttl_ms: u64) -> u64 {
    // Live Mysticeti-BFT waves pack 48-bit physical Unix ms into the upper bits (`physical_ms << 16`),
    // whereas standalone storage unit tests may pass synthetic unpacked millisecond counters (`< 2^40`).
    if (wave_hlc_ts >> 16) >= 100_000_000_000 {
        ttl_ms.saturating_mul(1u64 << 16)
    } else {
        ttl_ms
    }
}

fn prune_expired_system_rings_deterministic(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    wave_hlc_ts: u64,
    idemp_ttl_ms: u64,
    nosql_ttl_ms: u64,
) -> Result<(), HeartwoodDbError> {
    // 1. Prune up to `MAX_TTL_PRUNE_PER_WAVE` expired `SPACE_TX_IDEMPOTENCY` entries via `SPACE_TX_IDEMPOTENCY_EXPIRY`
    let idemp_ttl_hlc = ttl_ms_to_hlc_delta(wave_hlc_ts, idemp_ttl_ms);
    if idemp_ttl_hlc > 0 && wave_hlc_ts > idemp_ttl_hlc {
        let cutoff_hlc = wave_hlc_ts - idemp_ttl_hlc;
        let end_key = encode_sortable_key(&[Value::BigInt(cutoff_hlc.saturating_add(1) as i64)]);
        let exp_tree = BPlusTree::new(SPACE_TX_IDEMPOTENCY_EXPIRY);
        let idemp_tree = BPlusTree::new(SPACE_TX_IDEMPOTENCY);

        let expired_batch = exp_tree.range_scan_limit(
            storage,
            Some(overlay),
            None,
            Some(&end_key),
            Some(MAX_TTL_PRUNE_PER_WAVE),
        )?;
        for (exp_key, exp_val) in expired_batch {
            let Ok((entry_hlc, idemp_str)) = bincode::deserialize::<(u64, String)>(&exp_val) else {
                exp_tree.delete(storage, overlay, &exp_key)?;
                continue;
            };
            if entry_hlc > cutoff_hlc {
                break;
            }
            exp_tree.delete(storage, overlay, &exp_key)?;
            let idemp_key = encode_sortable_key(&[Value::Text(idemp_str)]);
            if let Some(cur_bytes) = idemp_tree.get(storage, Some(overlay), &idemp_key)? {
                if let Ok((cur_hlc, _)) = decode_idempotency_record(&cur_bytes) {
                    if cur_hlc <= cutoff_hlc {
                        idemp_tree.delete(storage, overlay, &idemp_key)?;
                    }
                }
            }
        }
    }

    // 2. Prune up to `MAX_TTL_PRUNE_PER_WAVE` expired `SPACE_NOSQL_EVENTS` changefeed ring entries
    let nosql_ttl_hlc = ttl_ms_to_hlc_delta(wave_hlc_ts, nosql_ttl_ms);
    if nosql_ttl_hlc > 0 && wave_hlc_ts > nosql_ttl_hlc {
        let cutoff_hlc = wave_hlc_ts - nosql_ttl_hlc;
        let nosql_ev_tree = BPlusTree::new(SPACE_NOSQL_EVENTS);
        let oldest_batch = nosql_ev_tree.range_scan_limit(
            storage,
            Some(overlay),
            None,
            None,
            Some(MAX_TTL_PRUNE_PER_WAVE),
        )?;
        for (ev_key, ev_raw) in oldest_batch {
            let Ok(ev) = serde_json::from_slice::<ChangeEvent>(&ev_raw) else {
                nosql_ev_tree.delete(storage, overlay, &ev_key)?;
                continue;
            };
            if ev.hlc_ts <= cutoff_hlc {
                nosql_ev_tree.delete(storage, overlay, &ev_key)?;
            } else {
                break;
            }
        }
    }

    Ok(())
}

fn persist_nosql_event(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    ev: &ChangeEvent,
) -> Result<(), CmdOutcome> {
    let tree = BPlusTree::new(SPACE_NOSQL_EVENTS);
    tree.ensure_initialized(storage, overlay)
        .map_err(|e| CmdOutcome::Rejected {
            code: RejectCode::SchemaOrParseError,
            message: e.to_string(),
        })?;
    let key = encode_sortable_key(&[
        Value::BigInt(ev.lsn as i64),
        Value::BigInt(ev.seq as i64),
    ]);
    let bytes = serde_json::to_vec(ev).unwrap_or_default();
    tree.insert(storage, overlay, &key, &bytes, true)
        .map_err(|e| CmdOutcome::Rejected {
            code: RejectCode::SchemaOrParseError,
            message: e.to_string(),
        })?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct StoredNoSqlDoc {
    id: String,
    #[serde(flatten)]
    doc: serde_json::Value,
}

#[derive(Debug, Default, Clone)]
struct ArchivePruningFilter {
    entity_id_eq: Option<String>,
    min_hlc: Option<u64>,
    max_hlc: Option<u64>,
    min_lsn: Option<u64>,
    max_lsn: Option<u64>,
}

impl ArchivePruningFilter {
    fn matches(&self, seg: &HistoryArchiveSegment) -> bool {
        seg.matches_filter(
            self.entity_id_eq.as_deref(),
            self.min_hlc,
            self.max_hlc,
            self.min_lsn,
            self.max_lsn,
        )
    }
}

fn extract_archive_pruning_filter(
    where_opt: Option<&heartwood_sql::ast::Expr>,
    hist_schema: &TableSchema,
    params: &SqlParams,
    hlc_ts: u64,
) -> ArchivePruningFilter {
    let mut filter = ArchivePruningFilter::default();
    if let Some(expr) = where_opt {
        collect_archive_predicates(expr, hist_schema, params, hlc_ts, &mut filter);
    }
    filter
}

fn collect_archive_predicates(
    expr: &heartwood_sql::ast::Expr,
    hist_schema: &TableSchema,
    params: &SqlParams,
    hlc_ts: u64,
    out: &mut ArchivePruningFilter,
) {
    use heartwood_sql::ast::{BinaryOp, Expr};
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            collect_archive_predicates(left, hist_schema, params, hlc_ts, out);
            collect_archive_predicates(right, hist_schema, params, hlc_ts, out);
        }
        Expr::Binary { left, op, right } => {
            if let Expr::Column { name, .. } = left.as_ref() {
                if let Some(val) = eval_const_param_expr(right, params, hlc_ts) {
                    apply_col_archive_bound(name, *op, false, val, hist_schema, out);
                }
            } else if let Expr::Column { name, .. } = right.as_ref() {
                if let Some(val) = eval_const_param_expr(left, params, hlc_ts) {
                    apply_col_archive_bound(name, *op, true, val, hist_schema, out);
                }
            }
        }
        _ => {}
    }
}

fn apply_col_archive_bound(
    col_name: &str,
    op: heartwood_sql::ast::BinaryOp,
    col_on_rhs: bool,
    val: Value,
    hist_schema: &TableSchema,
    out: &mut ArchivePruningFilter,
) {
    use heartwood_sql::ast::BinaryOp;
    if val.is_null() {
        return;
    }
    let effective_op = if col_on_rhs {
        match op {
            BinaryOp::Lt => BinaryOp::Gt,
            BinaryOp::Lte => BinaryOp::Gte,
            BinaryOp::Gt => BinaryOp::Lt,
            BinaryOp::Gte => BinaryOp::Lte,
            other => other,
        }
    } else {
        op
    };

    if col_name.eq_ignore_ascii_case("entity_id") && effective_op == BinaryOp::Eq {
        let normalized = if let Some(col0) = hist_schema.columns.first() {
            coerce_to_column_type(&hist_schema.name, "entity_id", col0.data_type, val.clone())
                .unwrap_or(val)
        } else {
            val
        };
        out.entity_id_eq = Some(format_pk_string(&[normalized]));
    } else if col_name.eq_ignore_ascii_case("hlc_ts") {
        if let Some(n) = val.as_i128().and_then(|v| u64::try_from(v).ok()) {
            match effective_op {
                BinaryOp::Eq => {
                    out.min_hlc = Some(out.min_hlc.map_or(n, |cur| cur.max(n)));
                    out.max_hlc = Some(out.max_hlc.map_or(n, |cur| cur.min(n)));
                }
                BinaryOp::Gt => {
                    let lo = n.saturating_add(1);
                    out.min_hlc = Some(out.min_hlc.map_or(lo, |cur| cur.max(lo)));
                }
                BinaryOp::Gte => {
                    out.min_hlc = Some(out.min_hlc.map_or(n, |cur| cur.max(n)));
                }
                BinaryOp::Lt => {
                    let hi = n.saturating_sub(1);
                    out.max_hlc = Some(out.max_hlc.map_or(hi, |cur| cur.min(hi)));
                }
                BinaryOp::Lte => {
                    out.max_hlc = Some(out.max_hlc.map_or(n, |cur| cur.min(n)));
                }
                _ => {}
            }
        }
    } else if col_name.eq_ignore_ascii_case("block_lsn") {
        if let Some(n) = val.as_i128().and_then(|v| u64::try_from(v).ok()) {
            match effective_op {
                BinaryOp::Eq => {
                    out.min_lsn = Some(out.min_lsn.map_or(n, |cur| cur.max(n)));
                    out.max_lsn = Some(out.max_lsn.map_or(n, |cur| cur.min(n)));
                }
                BinaryOp::Gt => {
                    let lo = n.saturating_add(1);
                    out.min_lsn = Some(out.min_lsn.map_or(lo, |cur| cur.max(lo)));
                }
                BinaryOp::Gte => {
                    out.min_lsn = Some(out.min_lsn.map_or(n, |cur| cur.max(n)));
                }
                BinaryOp::Lt => {
                    let hi = n.saturating_sub(1);
                    out.max_lsn = Some(out.max_lsn.map_or(hi, |cur| cur.min(hi)));
                }
                BinaryOp::Lte => {
                    out.max_lsn = Some(out.max_lsn.map_or(n, |cur| cur.min(n)));
                }
                _ => {}
            }
        }
    }
}

fn eval_const_param_expr(
    expr: &heartwood_sql::ast::Expr,
    params: &SqlParams,
    hlc_ts: u64,
) -> Option<Value> {
    use heartwood_sql::ast::Expr;
    match expr {
        Expr::Null => Some(Value::Null),
        Expr::Bool(b) => Some(Value::Bool(*b)),
        Expr::Int(n) => Some(Value::BigInt(*n)),
        Expr::Float(f) => Some(Value::Double(*f)),
        Expr::String(s) => Some(Value::Text(s.clone())),
        Expr::PositionalParam(idx) => params.positional.get(idx.saturating_sub(1)).cloned(),
        Expr::NamedParam(name) => {
            if name == "hlc_now" {
                Some(
                    params
                        .named
                        .get("hlc_now")
                        .cloned()
                        .unwrap_or(Value::Timestamp(hlc_ts as i64)),
                )
            } else {
                params.named.get(name).cloned()
            }
        }
        _ => None,
    }
}

fn matches_name_filter(target: &str, filter: Option<&str>) -> bool {
    match filter {
        None | Some("*") | Some("") => true,
        Some(f) => target.eq_ignore_ascii_case(f),
    }
}

pub fn eval_change_event_predicate(expr: &heartwood_sql::ast::Expr, ev: &ChangeEvent) -> bool {
    eval_change_expr_val(expr, ev) == Value::Bool(true)
}

fn eval_change_expr_val(expr: &heartwood_sql::ast::Expr, ev: &ChangeEvent) -> Value {
    use heartwood_sql::ast::{BinaryOp, Expr, UnaryOp};
    match expr {
        Expr::Null => Value::Null,
        Expr::Bool(b) => Value::Bool(*b),
        Expr::Int(n) => Value::BigInt(*n),
        Expr::Float(f) => Value::Double(*f),
        Expr::String(s) => Value::Text(s.clone()),
        Expr::Column { table, name } => resolve_change_event_field(ev, table.as_deref(), name),
        Expr::Unary { op, expr: inner } => {
            let v = eval_change_expr_val(inner, ev);
            match op {
                UnaryOp::Not => match v {
                    Value::Bool(b) => Value::Bool(!b),
                    _ => Value::Null,
                },
                UnaryOp::Neg => match v {
                    Value::BigInt(n) => Value::BigInt(n.wrapping_neg()),
                    Value::Ledger(n) => Value::Ledger(n.wrapping_neg()),
                    Value::Double(f) => Value::Double(-f),
                    _ => Value::Null,
                },
            }
        }
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            let is_n = eval_change_expr_val(inner, ev).is_null();
            Value::Bool(if *negated { !is_n } else { is_n })
        }
        Expr::InList {
            expr: e,
            list,
            negated,
        } => {
            let v = eval_change_expr_val(e, ev);
            if v.is_null() {
                return Value::Null;
            }
            let found = list
                .iter()
                .map(|it| eval_change_expr_val(it, ev))
                .any(|cand| compare_change_vals(&v, &cand) == Some(std::cmp::Ordering::Equal));
            Value::Bool(if *negated { !found } else { found })
        }
        Expr::Binary { left, op, right } => match op {
            BinaryOp::And => {
                let l = eval_change_expr_val(left, ev);
                if l == Value::Bool(false) {
                    return Value::Bool(false);
                }
                let r = eval_change_expr_val(right, ev);
                if r == Value::Bool(false) {
                    return Value::Bool(false);
                }
                if l == Value::Bool(true) && r == Value::Bool(true) {
                    Value::Bool(true)
                } else {
                    Value::Null
                }
            }
            BinaryOp::Or => {
                let l = eval_change_expr_val(left, ev);
                if l == Value::Bool(true) {
                    return Value::Bool(true);
                }
                let r = eval_change_expr_val(right, ev);
                if r == Value::Bool(true) {
                    return Value::Bool(true);
                }
                if l == Value::Bool(false) && r == Value::Bool(false) {
                    Value::Bool(false)
                } else {
                    Value::Null
                }
            }
            BinaryOp::JsonGet | BinaryOp::JsonGetText => {
                let doc_val = eval_change_expr_val(left, ev);
                let key_val = eval_change_expr_val(right, ev);
                let jdoc = match doc_val {
                    Value::JsonDoc(d) => d,
                    Value::Text(s) => serde_json::from_str(&s).unwrap_or(serde_json::Value::Null),
                    _ => return Value::Null,
                };
                let target = match key_val {
                    Value::Text(k) => jdoc.get(&k).cloned(),
                    Value::BigInt(i) if i >= 0 => jdoc.get(i as usize).cloned(),
                    _ => None,
                };
                match target {
                    None | Some(serde_json::Value::Null) => Value::Null,
                    Some(sub) if *op == BinaryOp::JsonGetText => match sub {
                        serde_json::Value::String(s) => Value::Text(s),
                        other => Value::Text(other.to_string()),
                    },
                    Some(sub) => json_to_sql_value(&sub),
                }
            }
            BinaryOp::Like | BinaryOp::NotLike => {
                let (Value::Text(s), Value::Text(pat)) =
                    (eval_change_expr_val(left, ev), eval_change_expr_val(right, ev))
                else {
                    return Value::Null;
                };
                let m = simple_sql_like(&s, &pat);
                Value::Bool(if *op == BinaryOp::NotLike { !m } else { m })
            }
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
                let l = eval_change_expr_val(left, ev);
                let r = eval_change_expr_val(right, ev);
                if let (Some(a), Some(b)) = (l.as_i128(), r.as_i128()) {
                    let res = match op {
                        BinaryOp::Add => a.checked_add(b),
                        BinaryOp::Sub => a.checked_sub(b),
                        BinaryOp::Mul => a.checked_mul(b),
                        BinaryOp::Div if b != 0 => a.checked_div(b),
                        BinaryOp::Rem if b != 0 => a.checked_rem(b),
                        _ => None,
                    };
                    res.map(Value::Ledger).unwrap_or(Value::Null)
                } else {
                    Value::Null
                }
            }
            BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::Lte
            | BinaryOp::Gt
            | BinaryOp::Gte => {
                let l = eval_change_expr_val(left, ev);
                let r = eval_change_expr_val(right, ev);
                let Some(ord) = compare_change_vals(&l, &r) else {
                    return Value::Null;
                };
                let b = match op {
                    BinaryOp::Eq => ord == std::cmp::Ordering::Equal,
                    BinaryOp::Neq => ord != std::cmp::Ordering::Equal,
                    BinaryOp::Lt => ord == std::cmp::Ordering::Less,
                    BinaryOp::Lte => ord != std::cmp::Ordering::Greater,
                    BinaryOp::Gt => ord == std::cmp::Ordering::Greater,
                    BinaryOp::Gte => ord != std::cmp::Ordering::Less,
                    _ => false,
                };
                Value::Bool(b)
            }
        },
        Expr::FuncCall { name, args } => {
            if name.eq_ignore_ascii_case("LOWER") && args.len() == 1 {
                if let Value::Text(s) = eval_change_expr_val(&args[0], ev) {
                    return Value::Text(s.to_lowercase());
                }
            } else if name.eq_ignore_ascii_case("UPPER") && args.len() == 1 {
                if let Value::Text(s) = eval_change_expr_val(&args[0], ev) {
                    return Value::Text(s.to_uppercase());
                }
            } else if name.eq_ignore_ascii_case("COALESCE") {
                for a in args {
                    let v = eval_change_expr_val(a, ev);
                    if !v.is_null() {
                        return v;
                    }
                }
            }
            Value::Null
        }
        _ => Value::Null,
    }
}

fn resolve_change_event_field(
    ev: &ChangeEvent,
    qualifier: Option<&str>,
    name: &str,
) -> Value {
    if let Some(q) = qualifier {
        if q.eq_ignore_ascii_case("new") {
            return lookup_json_field_ci(ev.new_val.as_ref(), name).unwrap_or(Value::Null);
        }
        if q.eq_ignore_ascii_case("old") {
            return lookup_json_field_ci(ev.old_val.as_ref(), name).unwrap_or(Value::Null);
        }
        if q.eq_ignore_ascii_case("changed") {
            return lookup_json_field_ci(Some(&ev.changed_fields), name).unwrap_or(Value::Null);
        }
        if q.eq_ignore_ascii_case("context") {
            return lookup_json_field_ci(ev.context.as_ref(), name).unwrap_or(Value::Null);
        }
    }

    if let Some(v) = lookup_json_field_ci(ev.new_val.as_ref(), name)
        .or_else(|| lookup_json_field_ci(ev.old_val.as_ref(), name))
        .or_else(|| lookup_json_field_ci(Some(&ev.changed_fields), name))
    {
        return v;
    }

    if let Some(base) = name.strip_suffix("_delta") {
        if let Some((_, d, _)) = ev
            .ledger_deltas
            .iter()
            .find(|(c, _, _)| c.eq_ignore_ascii_case(base))
        {
            return Value::Ledger(*d);
        }
    }
    if let Some(base) = name.strip_suffix("_after") {
        if let Some((_, _, a)) = ev
            .ledger_deltas
            .iter()
            .find(|(c, _, _)| c.eq_ignore_ascii_case(base))
        {
            return Value::Ledger(*a);
        }
    }

    if name.eq_ignore_ascii_case("op") {
        Value::Text(ev.op.clone())
    } else if name.eq_ignore_ascii_case("pk") || name.eq_ignore_ascii_case("entity_id") {
        Value::Text(ev.pk.clone())
    } else if name.eq_ignore_ascii_case("lsn") || name.eq_ignore_ascii_case("block_lsn") {
        Value::BigInt(ev.lsn as i64)
    } else if name.eq_ignore_ascii_case("hlc_ts") {
        Value::BigInt(ev.hlc_ts as i64)
    } else if name.eq_ignore_ascii_case("target") {
        Value::Text(ev.target.clone())
    } else if name.eq_ignore_ascii_case("context") {
        ev.context
            .as_ref()
            .map(json_to_sql_value)
            .unwrap_or(Value::Null)
    } else if name.eq_ignore_ascii_case("new") || name.eq_ignore_ascii_case("new_val") {
        ev.new_val
            .as_ref()
            .map(json_to_sql_value)
            .unwrap_or(Value::Null)
    } else if name.eq_ignore_ascii_case("old") || name.eq_ignore_ascii_case("old_val") {
        ev.old_val
            .as_ref()
            .map(json_to_sql_value)
            .unwrap_or(Value::Null)
    } else if name.eq_ignore_ascii_case("changed") || name.eq_ignore_ascii_case("changed_fields") {
        json_to_sql_value(&ev.changed_fields)
    } else {
        Value::Null
    }
}

fn lookup_json_field_ci(doc_opt: Option<&serde_json::Value>, field: &str) -> Option<Value> {
    let serde_json::Value::Object(map) = doc_opt? else {
        return None;
    };
    if let Some(v) = map.get(field) {
        return Some(json_to_sql_value(v));
    }
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map(|(_, v)| json_to_sql_value(v))
}

fn compare_change_vals(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    if a.is_null() || b.is_null() {
        return None;
    }
    if let (Some(ia), Some(ib)) = (a.as_i128(), b.as_i128()) {
        return Some(ia.cmp(&ib));
    }
    match (a, b) {
        (Value::Text(sa), Value::Text(sb)) => Some(sa.cmp(sb)),
        (Value::Bool(ba), Value::Bool(bb)) => Some(ba.cmp(bb)),
        (Value::Double(fa), Value::Double(fb)) => fa.partial_cmp(fb),
        (Value::Double(fa), other) => other.as_i128().and_then(|ib| fa.partial_cmp(&(ib as f64))),
        (other, Value::Double(fb)) => other.as_i128().and_then(|ia| (ia as f64).partial_cmp(fb)),
        _ => None,
    }
}

fn simple_sql_like(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn encode_history_entity_pk(
    table: &TableSchema,
    entity_id_val: &Value,
    changed_jv: &serde_json::Value,
    resolve_blob: &dyn Fn(&str) -> Option<heartwood_btree::BlobManifestRef>,
) -> Result<Vec<u8>, HeartwoodDbError> {
    if table.pk_indices.len() == 1 {
        return Ok(encode_sortable_key(std::slice::from_ref(entity_id_val)));
    }
    if let Value::Text(arr_str) = entity_id_val {
        if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(arr_str)
        {
            if arr.len() == table.pk_indices.len() {
                let mut pk_vals = Vec::with_capacity(arr.len());
                for (jv, &col_idx) in arr.iter().zip(table.pk_indices.iter()) {
                    pk_vals.push(history_json_to_typed_value(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        jv,
                        resolve_blob,
                    )?);
                }
                return Ok(encode_sortable_key(&pk_vals));
            }
        }
    }
    let mut pk_vals = Vec::with_capacity(table.pk_indices.len());
    for &col_idx in &table.pk_indices {
        let col = &table.columns[col_idx];
        let jv = changed_jv
            .get(&col.name)
            .unwrap_or(&serde_json::Value::Null);
        pk_vals.push(history_json_to_typed_value(
            &table.name,
            &col.name,
            col.data_type,
            jv,
            resolve_blob,
        )?);
    }
    Ok(encode_sortable_key(&pk_vals))
}

fn contains_ddl_keyword(sql: &str) -> bool {
    if sql.len() < 4 {
        return false;
    }
    let upper = sql.to_ascii_uppercase();
    upper.contains("CREATE ") || upper.contains("ALTER ") || upper.contains("DROP ")
}

fn map_sql_err_to_outcome(err: SqlError) -> CmdOutcome {
    match err {
        SqlError::UniqueViolation { target } => CmdOutcome::Rejected {
            code: RejectCode::UniqueConstraint,
            message: format!("UNIQUE constraint failed: {target}"),
        },
        SqlError::ForeignKeyViolation { details } => CmdOutcome::Rejected {
            code: RejectCode::ForeignKeyConstraint,
            message: details,
        },
        SqlError::NotNullViolation { table, column } => CmdOutcome::Rejected {
            code: RejectCode::NotNullConstraint,
            message: format!("NOT NULL constraint failed: {table}.{column}"),
        },
        SqlError::AssertionFailed { message } => CmdOutcome::Rejected {
            code: RejectCode::AssertionFailed,
            message,
        },
        SqlError::IllegalBlindOverwrite { table, column } => CmdOutcome::Rejected {
            code: RejectCode::IllegalBlindOverwrite,
            message: format!(
                "Illegal blind overwrite on algebraic column '{table}.{column}': use CREDIT or DEBIT"
            ),
        },
        SqlError::LedgerBoundViolation {
            table,
            column,
            attempted,
            min_bound,
            max_bound,
        } => CmdOutcome::Rejected {
            code: RejectCode::LedgerBoundViolation,
            message: format!(
                "LEDGER bound violation on '{table}.{column}': {attempted} outside [{min_bound:?}, {max_bound:?}]"
            ),
        },
        SqlError::WriteConflict {
            table,
            pk,
            expected_ver,
            actual_ver,
        } => CmdOutcome::Rejected {
            code: RejectCode::WriteConflict,
            message: format!(
                "Concurrent write conflict on '{table}' (pk={pk}): expected version {expected_ver}, found {actual_ver}"
            ),
        },
        SqlError::ImmutableHistoryTable(tbl) => CmdOutcome::Rejected {
            code: RejectCode::ImmutableHistoryTable,
            message: format!("Immutable Heartwood history table '{tbl}' cannot be mutated"),
        },
        other => CmdOutcome::Rejected {
            code: RejectCode::SchemaOrParseError,
            message: other.to_string(),
        },
    }
}
