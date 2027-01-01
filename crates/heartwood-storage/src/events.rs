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
    Rejected {
        code: RejectCode,
        message: String,
    },
}
