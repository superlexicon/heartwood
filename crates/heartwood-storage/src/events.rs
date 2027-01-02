use std::collections::BTreeMap;

use heartwood_btree::BlobManifestRef;
use heartwood_sql::{QueryResultSet, SqlParams};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    SqlTable,
    NoSqlCollection,
    WormArchive,
}

impl SourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SqlTable => "sql_table",
            Self::NoSqlCollection => "nosql_collection",
            Self::WormArchive => "worm_archive",
        }
    }
}

/// Unified changefeed event derived directly from `<table>_history` + `1.5 us` Living-Ring hydration
/// (zero duplicate `_event_log` storage!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub lsn: u64,
    pub seq: u32,
    pub hlc_ts: u64,
    pub source_kind: SourceKind,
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

/// Cold WORM-locked history archive manifest stored in `SPACE_HISTORY_ARCHIVES`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryArchiveSegment {
    pub segment_id: String,
    pub history_table: String,
    pub source_table: String,
    pub row_count: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub min_hlc_ts: u64,
    pub max_hlc_ts: u64,
    pub worm_retain_until_hlc: u64,
    pub blob_manifest: BlobManifestRef,
    /// 256-byte (2,048-bit) 4-hash `BLAKE3` Bloom filter over archived `entity_id` keys,
    /// enabling $O(1)$ cold WORM segment pruning before any disk/network chunk read or decryption.
    #[serde(default)]
    pub entity_bloom_256: Vec<u8>,
}

pub const ARCHIVE_BLOOM_BYTES: usize = 256;
const ARCHIVE_BLOOM_BITS: u16 = (ARCHIVE_BLOOM_BYTES * 8) as u16; // 2048 bits

impl HistoryArchiveSegment {
    pub fn build_entity_bloom(entity_keys: &[String]) -> Vec<u8> {
        let mut bloom = vec![0u8; ARCHIVE_BLOOM_BYTES];
        for key in entity_keys {
            let digest = blake3::hash(key.as_bytes());
            let b = digest.as_bytes();
            for k in 0..4 {
                let bit = u16::from_le_bytes([b[2 * k], b[2 * k + 1]]) & (ARCHIVE_BLOOM_BITS - 1);
                bloom[(bit >> 3) as usize] |= 1u8 << (bit & 7);
            }
        }
        bloom
    }

    pub fn might_contain_entity(&self, entity_key: &str) -> bool {
        if self.entity_bloom_256.len() != ARCHIVE_BLOOM_BYTES {
            return true;
        }
        let digest = blake3::hash(entity_key.as_bytes());
        let b = digest.as_bytes();
        for k in 0..4 {
            let bit = u16::from_le_bytes([b[2 * k], b[2 * k + 1]]) & (ARCHIVE_BLOOM_BITS - 1);
            if (self.entity_bloom_256[(bit >> 3) as usize] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn matches_filter(
        &self,
        entity_id_eq: Option<&str>,
        min_hlc: Option<u64>,
        max_hlc: Option<u64>,
        min_lsn: Option<u64>,
        max_lsn: Option<u64>,
    ) -> bool {
        if let Some(lo) = min_hlc {
            if self.max_hlc_ts < lo {
                return false;
            }
        }
        if let Some(hi) = max_hlc {
            if self.min_hlc_ts > hi {
                return false;
            }
        }
        if let Some(lo) = min_lsn {
            if self.max_lsn < lo {
                return false;
            }
        }
        if let Some(hi) = max_lsn {
            if self.min_lsn > hi {
                return false;
            }
        }
        if let Some(eid) = entity_id_eq {
            if !self.might_contain_entity(eid) {
                return false;
            }
        }
        true
    }
}

/// Distributed L7 edge enforcement tier replicated in `SPACE_SECURITY_THREATS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatEnforcementAction {
    /// Preemptive Penalty Box: unauthenticated `/admin/*` probes are blocked (`403`), and
    /// unauthenticated `/auth/v1/pki/handshake` & `/auth/v1/register` calls must solve a stateless
    /// `BLAKE3` Proof-of-Work challenge (`428`), while existing valid `Ed25519`-authenticated users
    /// sharing a mobile CGNAT / Wi-Fi IP continue uninterrupted.
    PenaltyBox,
    /// Full L7 edge drop (`403 Forbidden`) before body decryption or route matching.
    HardDrop,
    /// Explicit admin allowlist exemption from IP/subnet `PenaltyBox` and `HardDrop`.
    Allowlist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorThreatObservation {
    /// Canonical subject (`"ip:198.51.100.77"` or `"cidr:198.51.100.0/24"` or `"cidr:2001:db8::/48"`).
    pub subject: String,
    pub violation_kind: String,
    pub reason: String,
    pub local_strikes: u64,
}

/// Coalesced validator-signed realtime load telemetry row persisted in `SPACE_NODE_TELEMETRY`
/// (`_cluster_node_telemetry`) with automatic TTL retention pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLoadSample {
    pub node_id: u64,
    pub is_elastic_replica: bool,
    pub timestamp_ms: u64,
    pub rps: u32,
    pub active_sse_streams: u32,
    pub pfs_handshakes_per_sec: u32,
    pub inflight_requests: u32,
    /// Composite node saturation score (`0..=100%`).
    pub load_pct: u8,
    pub bft_commit_p95_us: u64,
    pub applied_lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoscalePolicyConfig {
    /// Immutable Core BFT Validator floor (default `5`; cluster NEVER scales below this floor).
    pub min_core_validators: u32,
    pub max_elastic_replicas: u32,
    pub scale_up_threshold_pct: u8,
    pub scale_down_threshold_pct: u8,
    pub scale_up_sustain_ms: u64,
    pub scale_down_cooldown_ms: u64,
    pub sample_stale_ms: u64,
    pub telemetry_retention_ms: u64,
    pub lease_ttl_ms: u64,
}

impl Default for AutoscalePolicyConfig {
    fn default() -> Self {
        Self {
            min_core_validators: 5,
            max_elastic_replicas: 16,
            scale_up_threshold_pct: 70,
            scale_down_threshold_pct: 25,
            scale_up_sustain_ms: 30_000,
            scale_down_cooldown_ms: 300_000,
            sample_stale_ms: 20_000,
            telemetry_retention_ms: 24 * 3_600 * 1_000,
            lease_ttl_ms: 15 * 60 * 1_000,
        }
    }
}

/// Pre-registered dormant standby host (`hwood standby-agent`) eligible to host a non-voting
/// Elastic Edge-Replica upon receiving a `>= Q` (`4-of-5`) quorum-signed `AutoscaleLeaseCert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandbyHostSpec {
    pub replica_node_id: u64,
    pub standby_agent_url: String,
    pub replica_https_addr: String,
    pub replica_mesh_addr: String,
    pub replica_ed25519_pubkey: [u8; 32],
    pub failure_domain: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoscaleAction {
    ActivateElasticReplica,
    DrainAndWipeElasticReplica,
}

/// Replicated `Q`-of-`N` Core Validator quorum-signed lease certificate stored in `SPACE_AUTOSCALE_STATE`
/// and delivered to `hwood standby-agent` (`POST /agent/v1/lease/apply`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoscaleLeaseRecord {
    pub platform: String,
    pub lease_epoch: u64,
    pub action: AutoscaleAction,
    pub replica_node_id: u64,
    pub standby_agent_url: String,
    pub replica_https_addr: String,
    pub replica_mesh_addr: String,
    pub replica_ed25519_pubkey: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// `validator_node_id -> 64-byte Ed25519 signature` over `canonical_autoscale_lease_proof_bytes`.
    pub validator_signatures: BTreeMap<u64, Vec<u8>>,
}

impl AutoscaleLeaseRecord {
    pub fn canonical_proof_bytes(&self) -> Vec<u8> {
        canonical_autoscale_lease_proof_bytes(
            &self.platform,
            self.lease_epoch,
            self.action,
            self.replica_node_id,
            &self.standby_agent_url,
            &self.replica_https_addr,
            &self.replica_mesh_addr,
            &self.replica_ed25519_pubkey,
            self.issued_at_ms,
            self.expires_at_ms,
        )
    }

    pub fn is_quorum_certified(&self, quorum_size: usize) -> bool {
        self.validator_signatures.len() >= quorum_size.max(1)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedAutoscaleState {
    pub enabled: bool,
    pub platform: String,
    pub policy: AutoscalePolicyConfig,
    pub standby_hosts: Vec<StandbyHostSpec>,
    pub desired_elastic_replicas: u32,
    pub active_replica_ids: Vec<u64>,
    pub draining_replica_ids: Vec<u64>,
    pub last_trimmed_median_load_pct: u8,
    pub high_load_since_ms: Option<u64>,
    pub low_load_since_ms: Option<u64>,
    pub last_scale_change_ms: u64,
    pub next_lease_epoch: u64,
    pub leases: BTreeMap<u64, AutoscaleLeaseRecord>,
}

pub fn canonical_node_telemetry_proof_bytes(sample: &NodeLoadSample) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(b"HW_NODE_TELEMETRY_V1\0");
    buf.extend_from_slice(&sample.node_id.to_le_bytes());
    buf.push(u8::from(sample.is_elastic_replica));
    buf.extend_from_slice(&sample.timestamp_ms.to_le_bytes());
    buf.extend_from_slice(&sample.rps.to_le_bytes());
    buf.extend_from_slice(&sample.active_sse_streams.to_le_bytes());
    buf.extend_from_slice(&sample.pfs_handshakes_per_sec.to_le_bytes());
    buf.extend_from_slice(&sample.inflight_requests.to_le_bytes());
    buf.push(sample.load_pct);
    buf.extend_from_slice(&sample.bft_commit_p95_us.to_le_bytes());
    buf.extend_from_slice(&sample.applied_lsn.to_le_bytes());
    buf
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_autoscale_lease_proof_bytes(
    platform: &str,
    lease_epoch: u64,
    action: AutoscaleAction,
    replica_node_id: u64,
    standby_agent_url: &str,
    replica_https_addr: &str,
    replica_mesh_addr: &str,
    replica_ed25519_pubkey: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"HW_AUTOSCALE_LEASE_CERT_V1\0");
    for s in [
        platform,
        standby_agent_url,
        replica_https_addr,
        replica_mesh_addr,
    ] {
        let b = s.as_bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&lease_epoch.to_le_bytes());
    buf.push(match action {
        AutoscaleAction::ActivateElasticReplica => 1,
        AutoscaleAction::DrainAndWipeElasticReplica => 2,
    });
    buf.extend_from_slice(&replica_node_id.to_le_bytes());
    buf.extend_from_slice(replica_ed25519_pubkey);
    buf.extend_from_slice(&issued_at_ms.to_le_bytes());
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

// =============================================================================
// BFT-Replicated ACME Challenge Store (`SPACE_ACME_CHALLENGES`) & `X25519`-Sealed
// Cluster WebPKI TLS Certificate Bundle (`SPACE_TLS_CERTIFICATES`)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeChallengeKind {
    TlsAlpn01,
    Dns01Route53,
    Http01,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeChallengeRecord {
    pub challenge_id: String,
    pub kind: AcmeChallengeKind,
    pub domain: String,
    pub token: String,
    pub key_authorization: String,
    pub sha256_digest: [u8; 32],
    pub proposer_node_id: u64,
    pub dns_published_by_node: Option<u64>,
    pub expires_at_ms: u64,
}

impl AcmeChallengeRecord {
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        now_ms <= self.expires_at_ms
    }
}

pub const DEFAULT_PLATFORM_TLS_SLOT: &str = "_platform";
pub const DEFAULT_ONLINE_ROLLBACK_MAX_EVENTS: u64 = 50_000;

fn default_tls_cert_slot_id() -> String {
    DEFAULT_PLATFORM_TLS_SLOT.to_string()
}

/// Replicated WebPKI TLS certificate bundle (`SPACE_TLS_CERTIFICATES`) whose private key is
/// `ChaCha20-Poly1305`-encrypted under a random 32-byte `cert_dek` and sealed per-node via
/// birational `Ed25519 -> X25519` keyboxes (`wrapped_cert_deks`), ensuring zero plaintext private
/// key bytes ever appear in BFT vertices, WAL, `.hwd` pages, or forensic exports!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedClusterTlsBundle {
    #[serde(default = "default_tls_cert_slot_id")]
    pub cert_slot_id: String,
    pub bundle_epoch: u64,
    pub domains: Vec<String>,
    pub cert_chain_pem: String,
    pub encrypted_key_pem_hex: String,
    pub key_nonce_hex: String,
    /// `node_id -> hw_tls_node_v1:<eph_pub>:<nonce>:<ct>` sealed exclusively to each authorized
    /// Core Validator and registered Standby Elastic Replica.
    pub wrapped_cert_deks: BTreeMap<u64, String>,
    pub issued_by_node_id: u64,
    pub issued_at_ms: u64,
    pub not_after_ms: u64,
    pub renew_after_ms: u64,
}

pub fn canonical_acme_challenge_proof_bytes(rec: &AcmeChallengeRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"HW_ACME_CHALLENGE_UPSERT_V1\0");
    for s in [
        rec.challenge_id.as_str(),
        rec.domain.as_str(),
        rec.token.as_str(),
        rec.key_authorization.as_str(),
    ] {
        let b = s.as_bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(b);
    }
    buf.push(match rec.kind {
        AcmeChallengeKind::TlsAlpn01 => 1,
        AcmeChallengeKind::Dns01Route53 => 2,
        AcmeChallengeKind::Http01 => 3,
    });
    buf.extend_from_slice(&rec.sha256_digest);
    buf.extend_from_slice(&rec.proposer_node_id.to_le_bytes());
    buf.extend_from_slice(&rec.expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_acme_dns_ready_proof_bytes(challenge_id: &str, publisher_node_id: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + challenge_id.len());
    buf.extend_from_slice(b"HW_ACME_DNS_READY_V1\0");
    buf.extend_from_slice(&(challenge_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(challenge_id.as_bytes());
    buf.extend_from_slice(&publisher_node_id.to_le_bytes());
    buf
}

pub fn canonical_acme_remove_proof_bytes(challenge_id: &str, validator_node_id: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + challenge_id.len());
    buf.extend_from_slice(b"HW_ACME_CHALLENGE_REMOVE_V1\0");
    buf.extend_from_slice(&(challenge_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(challenge_id.as_bytes());
    buf.extend_from_slice(&validator_node_id.to_le_bytes());
    buf
}

pub fn canonical_cluster_tls_bundle_proof_bytes(bundle: &PersistedClusterTlsBundle) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"HW_CLUSTER_TLS_BUNDLE_V1\0");
    if !bundle.cert_slot_id.is_empty() && bundle.cert_slot_id != DEFAULT_PLATFORM_TLS_SLOT {
        h.update(b"SLOT:");
        h.update(&(bundle.cert_slot_id.len() as u32).to_le_bytes());
        h.update(bundle.cert_slot_id.as_bytes());
    }
    h.update(&bundle.bundle_epoch.to_le_bytes());
    h.update(&(bundle.domains.len() as u32).to_le_bytes());
    for d in &bundle.domains {
        h.update(&(d.len() as u32).to_le_bytes());
        h.update(d.as_bytes());
    }
    h.update(bundle.cert_chain_pem.as_bytes());
    h.update(bundle.encrypted_key_pem_hex.as_bytes());
    h.update(bundle.key_nonce_hex.as_bytes());
    for (&nid, w) in &bundle.wrapped_cert_deks {
        h.update(&nid.to_le_bytes());
        h.update(w.as_bytes());
    }
    h.update(&bundle.issued_by_node_id.to_le_bytes());
    h.update(&bundle.issued_at_ms.to_le_bytes());
    h.update(&bundle.not_after_ms.to_le_bytes());
    h.update(&bundle.renew_after_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

// =============================================================================
// Multi-App Virtual Hosting (`SPACE_HOSTED_APPS`) & `BLAKE3` Static Web Bundles
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAssetEntry {
    pub content_type: String,
    pub size_bytes: u64,
    pub blake3_hex: String,
    pub cache_control: String,
    pub blob_manifest: BlobManifestRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticWebBundleManifest {
    pub release_epoch: u64,
    /// Normalized URL path (e.g. `"/index.html"`, `"/app.wasm"`) -> `BLAKE3`-verified asset entry.
    pub files: BTreeMap<String, StaticAssetEntry>,
    /// Optional SPA fallback path (e.g. `Some("/index.html")`) for client-side routes.
    pub spa_fallback_path: Option<String>,
    pub content_security_policy: Option<String>,
    pub published_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedHostedAppRecord {
    pub app_id: String,
    pub app_slot_id: u16,
    pub display_name: String,
    pub domains: Vec<String>,
    pub hws_source: String,
    pub schema_epoch: u64,
    /// When `Some(primary_app_id)`, this subdomain API shares `primary_app_id`'s `HeartwoodDatabase`,
    /// `BlobVault`, and `M`-of-`N` Superadmin governance while maintaining isolated `.hws` endpoints,
    /// `max_rps_quota`, `allowed_cors_origins`, and zero-downtime hot schema/static-bundle upgrades.
    #[serde(default)]
    pub shared_vault_id: Option<String>,
    /// When `true`, Platform Superadmins can manage quotas, suspension, or retirement,
    /// but can NEVER replace the app's `M_app`-of-`N_app` Superadmin keys.
    pub sovereign_governance: bool,
    pub suspended: bool,
    pub max_rps_quota: Option<u32>,
    pub allowed_cors_origins: Vec<String>,
    pub app_superadmin_threshold: usize,
    pub app_superadmin_pubkeys: Vec<[u8; 32]>,
    pub app_superadmin_epoch: u64,
    pub allow_superadmin_key_reset: bool,
    pub require_encrypted_payloads: bool,
    pub online_rollback_max_events: u64,
    pub static_web_bundle: Option<StaticWebBundleManifest>,
    pub created_at_lsn: u64,
    pub updated_at_lsn: u64,
}

impl PersistedHostedAppRecord {
    pub fn effective_vault_id(&self) -> &str {
        self.shared_vault_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.app_id)
    }

    pub fn is_secondary_shared_vault_api(&self) -> bool {
        self.shared_vault_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case(&self.app_id))
    }
}

/// Deterministic command replicated through Mysticeti-BFT waves and applied sequentially.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMachineCmd {
    pub idempotency_key: String,
    pub payload: CmdPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CmdPayload {
    SqlMutation {
        sql: String,
        params: SqlParams,
        #[serde(default)]
        base_read_lsn: Option<u64>,
    },
    NoSqlPut {
        collection: String,
        doc_id: String,
        document: serde_json::Value,
        overwrite: bool,
    },
    NoSqlDelete {
        collection: String,
        doc_id: String,
    },
    PinBlobManifest {
        manifest: BlobManifestRef,
        retain_until_hlc: u64,
    },
    /// Pass-through `Ed25519`-signed `.hws` endpoint mutation carrying ONLY the client's canonical
    /// payload and signature (never attacker-supplied SQL!). Every validator verifies the client's
    /// signature once and compiles the deterministic SQL from its own immutable `.hws` schema.
    SignedEndpointCall {
        endpoint_id: String,
        principal_id: String,
        key_id: String,
        nonce: String,
        timestamp_ms: u64,
        req_bytes: Vec<u8>,
        client_sig: Vec<u8>,
        #[serde(default)]
        pfs_session_id: Option<String>,
    },
    ArchiveHistoryRows {
        history_table: String,
        max_hlc_inclusive: u64,
        max_rows: usize,
        segment: HistoryArchiveSegment,
    },
    /// Deterministically compacts expired points (`ts <= cutoff_ts`) from an append-only
    /// `CREATE TIME SERIES TABLE` using its `(ts_col)` index.
    DropExpiredTimeSeries {
        table: String,
        cutoff_ts: i64,
        max_rows: usize,
    },
    /// Forward-committed, `m`-of-`n` `GovernanceAuthority`-certified compensating rollback.
    /// Restores live table rows to `target_lsn` while keeping `<table>_history` WORM rows intact
    /// and appending an immutable audit entry in `SPACE_ROLLBACK_AUDIT`.
    RollbackToLsn {
        cert_bytes: Vec<u8>,
        #[serde(default)]
        skip_tables: Vec<String>,
    },
    /// Live `M`-of-`N` superadmin rotation (`epoch == prev_epoch + 1`, PoP-verified new keys).
    RotateSuperadmins {
        cert_bytes: Vec<u8>,
    },
    /// Emergency account freeze (`1`-of-`N` superadmin) or unfreeze (`M`-of-`N` superadmins).
    SetAccountFreeze {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified destructive contract-phase DDL (`DROP TABLE` / `DROP COLUMN`).
    AuthorizedDestructiveDdl {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified live runtime security policy update across all nodes.
    UpdateRuntimePolicy {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified creation/update of an Admin Role & its public/wrapped `X25519` keys.
    UpsertAdminRole {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified onboarding/update of a multi-role Admin account.
    UpsertAdminAccount {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified revocation of an Admin account across all nodes.
    RevokeAdminAccount {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified creation/update of a dedicated non-human Side-App `service_role`
    /// (`query_only` | `mutate_only` | `query_and_mutate`) in `SPACE_SERVICE_ROLES`.
    UpsertServiceRole {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified onboarding/update of a non-human `ServicePrincipal` Side-App
    /// account in `SPACE_SERVICE_ACCOUNTS` (strictly isolated from human `/admin/v1/*` and `superadmin`).
    UpsertServiceAccount {
        cert_bytes: Vec<u8>,
    },
    /// `M`-of-`N` superadmin-certified revocation of a `ServicePrincipal` Side-App account.
    RevokeServiceAccount {
        cert_bytes: Vec<u8>,
    },
    /// Audited `@e2ee` decryption grant requested by an explicitly authorized `ServicePrincipal`
    /// (`max_decrypt_grants_per_min > 0`, off by default for Side Apps!), guarded by its own
    /// consensus decryption-velocity circuit breaker!
    RequestServiceDecryptionGrant {
        service_id: String,
        target_principal_id: String,
        scope_id: String,
        reason: String,
        nonce: String,
        timestamp_ms: u64,
        req_bytes: Vec<u8>,
        service_sig: Vec<u8>,
        #[serde(default)]
        allowed_roles: Vec<String>,
        #[serde(default)]
        pfs_session_id: Option<String>,
    },
    /// `1`-of-any-authorized-admin (`kyc_admin` or `superadmin`) audited request to retrieve a user's
    /// wrapped `@e2ee` scope key, protected by a consensus decryption-velocity circuit breaker!
    RequestDecryptionGrant {
        admin_id: String,
        target_principal_id: String,
        scope_id: String,
        reason: String,
        nonce: String,
        timestamp_ms: u64,
        req_bytes: Vec<u8>,
        admin_sig: Vec<u8>,
        /// Roles declared by `.hws` schema as allowed to decrypt `scope_id` (always includes `"superadmin"`).
        #[serde(default)]
        allowed_roles: Vec<String>,
        #[serde(default)]
        pfs_session_id: Option<String>,
    },
    /// Rate-capped, validator-`Ed25519`-signed batch of observed attack strikes for preemptive
    /// cross-node L7 blocking (`1` validator -> `PenaltyBox`; `>= f + 1` validators -> `HardDrop`).
    ReportValidatorThreats {
        reporter_node_id: u64,
        batch_nonce: String,
        timestamp_ms: u64,
        observations: Vec<ValidatorThreatObservation>,
        validator_sig: Vec<u8>,
    },
    /// `1`-of-Authorized-Admin signed security threat ban (`action: Some(...)`) or unban (`action: None`).
    AdminMutateSecurityThreat {
        admin_id: String,
        subject: String,
        action: Option<ThreatEnforcementAction>,
        ttl_ms: Option<u64>,
        reason: String,
        nonce: String,
        timestamp_ms: u64,
        req_bytes: Vec<u8>,
        admin_sig: Vec<u8>,
        #[serde(default)]
        pfs_session_id: Option<String>,
    },
    /// Registers or updates the cluster's elastic autoscaling policy and standby host pool.
    ConfigureAutoscale {
        platform: String,
        policy: AutoscalePolicyConfig,
        standby_hosts: Vec<StandbyHostSpec>,
    },
    /// Coalesced validator/replica-signed realtime load telemetry sample persisted in
    /// `SPACE_NODE_TELEMETRY` (`_cluster_node_telemetry`) driving `(f + 1)` trimmed-median hysteresis.
    ReportNodeTelemetry {
        sample: NodeLoadSample,
        node_sig: Vec<u8>,
    },
    /// Core Validator `Ed25519` endorsement signature assembling a `>= Q` (`4-of-5`) quorum-certified
    /// `AutoscaleLeaseRecord` in `SPACE_AUTOSCALE_STATE`.
    EndorseAutoscaleLease {
        replica_node_id: u64,
        lease_epoch: u64,
        validator_node_id: u64,
        validator_sig: Vec<u8>,
    },
    /// Core Validator-signed short-lived ACME challenge (`TLS-ALPN-01`, Route 53 `DNS-01`, or `HTTP-01`)
    /// replicated across all `5 + K` nodes in `SPACE_ACME_CHALLENGES`.
    UpsertAcmeChallenge {
        record: AcmeChallengeRecord,
        validator_sig: Vec<u8>,
    },
    /// Marks a Route 53 `DNS-01` challenge `INSYNC` after the AWS publisher node updates `Z_ACME_ONLY`.
    MarkAcmeDnsChallengeReady {
        challenge_id: String,
        publisher_node_id: u64,
        validator_sig: Vec<u8>,
    },
    /// Cleans up a completed ACME challenge from `SPACE_ACME_CHALLENGES`.
    RemoveAcmeChallenge {
        challenge_id: String,
        validator_node_id: u64,
        validator_sig: Vec<u8>,
    },
    /// Atomically publishes an `X25519`-sealed WebPKI TLS certificate bundle into `SPACE_TLS_CERTIFICATES`
    /// for instant `0 ms` hot-reload across all Core Validators and Elastic Edge-Replicas.
    UpsertClusterTlsBundle {
        bundle: PersistedClusterTlsBundle,
        validator_sig: Vec<u8>,
    },
    /// Tier-1 Platform `M_plat`-of-`N_plat` Superadmin deployment of a new isolated virtual-hosted
    /// `.hws` application (`data/apps/<app_id>/`) with PoP-verified `M_app`-of-`N_app` App Superadmins.
    DeployHostedApp {
        cert_bytes: Vec<u8>,
    },
    /// Tier-1 Platform `M_plat`-of-`N_plat` Superadmin lifecycle management (`Suspend`, `Resume`,
    /// `UpdateQuotaAndDomains`, `RetireAndZeroWipe`, or non-sovereign `RecoverAppSuperadmins`).
    ManageHostedAppLifecycle {
        cert_bytes: Vec<u8>,
    },
    /// Tier-2 Per-App `M_app`-of-`N_app` Superadmin zero-downtime live `.hws` schema upgrade.
    UpgradeHostedAppSchema {
        app_id: String,
        cert_bytes: Vec<u8>,
    },
    /// Tier-2 Per-App `M_app`-of-`N_app` Superadmin atomic `BLAKE3` Static Web/WASM Bundle publish.
    PublishHostedAppStaticBundle {
        app_id: String,
        cert_bytes: Vec<u8>,
    },
    /// Routes a deterministic mutation, RBAC update, or surgical rollback exclusively into
    /// `app_id`'s isolated `HeartwoodDatabase` vault (`data/apps/<app_id>/`).
    ScopedAppCommand {
        app_id: String,
        inner_idempotency_key: String,
        inner_payload: Box<CmdPayload>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectCode {
    UniqueConstraint,
    ForeignKeyConstraint,
    NotNullConstraint,
    AssertionFailed,
    IllegalBlindOverwrite,
    LedgerBoundViolation,
    WriteConflict,
    ImmutableHistoryTable,
    WormRetentionLocked,
    SchemaOrParseError,
    NotFound,
    Unauthorized,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CmdOutcome {
    SqlOk {
        lsn: u64,
        rows_affected: u64,
        #[serde(default)]
        returning: Option<QueryResultSet>,
    },
    DocOk {
        lsn: u64,
        doc_id: String,
    },
    BlobPinned {
        lsn: u64,
        blob_id: String,
    },
    HistoryArchived {
        lsn: u64,
        rows_archived: u64,
        segment_id: String,
    },
    TimeSeriesPruned {
        lsn: u64,
        table: String,
        rows_pruned: u64,
    },
    RolledBack {
        lsn: u64,
        target_lsn: u64,
        tables_rolled_back: Vec<String>,
        events_reversed: u64,
        rows_affected: u64,
    },
    GovernanceUpdated {
        lsn: u64,
        epoch: u64,
        action: String,
    },
    AccountFreezeChanged {
        lsn: u64,
        principal_id: String,
        frozen: bool,
    },
    DecryptionGrantIssued {
        lsn: u64,
        scope_id: String,
        key_epoch: u64,
        wrapped_scope_key: String,
        role_wrapped_for_admin: Option<String>,
        role_wrapped_for_superadmin: Option<String>,
        superadmin_epoch: Option<u64>,
        superadmin_wrapped_for_admin: Option<String>,
    },
    DecryptionCircuitBreakerTripped {
        lsn: u64,
        admin_id: String,
        message: String,
    },
    SecurityThreatsUpdated {
        lsn: u64,
        active_threats: usize,
    },
    AutoscaleUpdated {
        lsn: u64,
        trimmed_median_load_pct: u8,
        desired_elastic_replicas: u32,
        active_replicas: usize,
    },
    AcmeTlsUpdated {
        lsn: u64,
        bundle_epoch: u64,
    },
    HostedAppUpdated {
        lsn: u64,
        app_id: String,
        action: String,
        app_lsn: u64,
    },
    Rejected {
        code: RejectCode,
        message: String,
    },
}
