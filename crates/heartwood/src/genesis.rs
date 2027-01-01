//! Fail-Closed First-Run Cluster Genesis Configuration (`cluster_genesis.json`).
//!
//! Enforces that every new Heartwood deployment explicitly defines:
//! - Cluster identity (`platform`, `nodes`, initial `members` roster)
//! - `N >= 2` distinct superadmin `Ed25519` public keys (with labels & optional/required PoP sigs)
//! - `M` rollback multisig threshold (`2 <= M <= N`) — single-superadmin rollback is impossible
//! - Durability (`sync_wal`, `require_signed_blob_urls`, `disk_encryption_enabled`)
//! - Network edge defaults (unified single `http_port`, internal peer `mesh_port`, CORS, rate limit)
//! - Retention defaults (`worm_compaction_interval_secs`, `idempotency_ttl_hours`, `nosql_event_ttl_days`)
//! - Tamper-evident `genesis_blake3_hex` digest binding all genesis parameters together.

use std::collections::HashSet;
use std::path::Path;

use heartwood_bft::{PeerNode, RollbackMultisigPolicy};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SUPERADMIN_POP_DOMAIN: &[u8] = b"HW_GOV_V1\0SUPERADMIN_POP:";

#[derive(Debug, Error)]
pub enum GenesisError {
    #[error("Genesis I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Genesis JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid cluster genesis configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperadminEntry {
    pub label: String,
    pub pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x25519_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pop_sig_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisGovernance {
    pub superadmin_count: usize,
    pub rollback_threshold: usize,
    /// Defaults to `false` (strict zero-custody: superadmins cannot reset user keys).
    /// Set to `true` only if you want `M`-of-`N` superadmin recovery when a user loses BOTH keys.
    #[serde(default)]
    pub allow_superadmin_key_reset: bool,
    pub superadmins: Vec<SuperadminEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisDurability {
    pub sync_wal: bool,
    pub require_signed_blob_urls: bool,
    pub disk_encryption_enabled: bool,
}

/// Cluster-wide security enforcement profile.
/// In `AllOrNothing` mode, every layer from API envelope encryption -> mTLS PKI -> BFT governance ->
/// ChaCha20-Poly1305 disk encryption (`redo.wal`, `.hwd`, `checkpoint.manifest`, `dag.wal`, `dag_meta.json`,
/// `BlobVault`) is mandatory, and nodes fail closed at startup if any single layer is omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    #[default]
    Standard,
    AllOrNothing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisNetwork {
    pub http_port: u16,
    pub mesh_port: u16,
    #[serde(default)]
    pub allowed_cors_origins: Vec<String>,
    pub public_rate_limit_rps: Option<u32>,
    /// Rejects any plaintext `.hws` / `/auth/v1/*` / `/admin/v1/*` / SSE request lacking `x-hw-envelope-ticket`.
    #[serde(default)]
    pub require_encrypted_payloads: bool,
    /// Enables native TLS 1.3 directly on the unified `http_listen` port.
    #[serde(default)]
    pub public_enable_tls: bool,
    /// Enforces BFT Multi-Provider Isolation (`<= f` validators per cloud/host failure domain).
    #[serde(default)]
    pub enforce_multi_provider_isolation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisRetention {
    pub worm_compaction_interval_secs: u64,
    pub idempotency_ttl_hours: u64,
    pub nosql_event_ttl_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterGenesisConfig {
    pub platform: String,
    pub nodes: usize,
    #[serde(default)]
    pub security_profile: SecurityProfile,
    pub members: Vec<PeerNode>,
    pub governance: GenesisGovernance,
    pub durability: GenesisDurability,
    pub network: GenesisNetwork,
    pub retention: GenesisRetention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_hws_path: Option<String>,
    #[serde(default)]
    pub genesis_blake3_hex: String,
}

/// Canonical domain-separated proof-of-possession message signed by each superadmin
/// during initial cluster setup (`hwood superadmin-sign-pop` / `hwood init`).
pub fn canonical_superadmin_pop_bytes(platform: &str, label: &str, pubkey_hex: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + platform.len() + label.len() + pubkey_hex.len());
    buf.extend_from_slice(SUPERADMIN_POP_DOMAIN);
    for part in [platform, label, pubkey_hex] {
        let b = part.as_bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(b);
    }
    buf
}

fn decode_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], GenesisError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(GenesisError::Validation(format!(
            "Invalid hex length for {field}: expected {}, got {}",
            N * 2,
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| GenesisError::Validation(format!("Invalid hex for {field}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| GenesisError::Validation(format!("Expected {N} raw bytes for {field}")))
}

impl ClusterGenesisConfig {
    /// Computes the tamper-evident `BLAKE3` digest over all immutable genesis parameters
    /// (excluding `genesis_blake3_hex` itself).
    pub fn compute_genesis_blake3_hex(&self) -> Result<String, GenesisError> {
        let mut clone = self.clone();
        clone.genesis_blake3_hex.clear();
        let canonical = serde_json::to_vec(&clone)?;
        let mut h = blake3::Hasher::new();
        h.update(b"HW_CLUSTER_GENESIS_V1\0");
        h.update(&canonical);
        Ok(h.finalize().to_hex().to_string())
    }

    /// Computes and seals `genesis_blake3_hex`.
    pub fn seal(&mut self) -> Result<(), GenesisError> {
        self.genesis_blake3_hex = self.compute_genesis_blake3_hex()?;
        Ok(())
    }

    /// Validates all genesis invariants and returns the ready-to-use `RollbackMultisigPolicy`.
    /// When `require_pop` is `true`, every one of the `N` superadmins must present a valid
    /// `Ed25519` proof-of-possession signature over `canonical_superadmin_pop_bytes(...)`.
    pub fn validate(&self, require_pop: bool) -> Result<RollbackMultisigPolicy, GenesisError> {
        if self.platform.trim().is_empty() {
            return Err(GenesisError::Validation(
                "Genesis 'platform' must be non-empty".into(),
            ));
        }
        if self.nodes == 0 || self.members.len() != self.nodes {
            return Err(GenesisError::Validation(format!(
                "Genesis 'nodes' ({}) must be >= 1 and match members.len() ({})",
                self.nodes,
                self.members.len()
            )));
        }
        let n = self.governance.superadmin_count;
        let m = self.governance.rollback_threshold;
        if n < 2 {
            return Err(GenesisError::Validation(format!(
                "superadmin_count (N) must be >= 2 (got {n})"
            )));
        }
        if self.governance.superadmins.len() != n {
            return Err(GenesisError::Validation(format!(
                "Expected exactly N={n} superadmin public keys, got {}",
                self.governance.superadmins.len()
            )));
        }
        if m < 2 || m > n {
            return Err(GenesisError::Validation(format!(
                "rollback_threshold (M={m}) must satisfy 2 <= M <= N ({n})"
            )));
        }
        if self.security_profile == SecurityProfile::AllOrNothing {
            if !self.durability.disk_encryption_enabled {
                return Err(GenesisError::Validation(
                    "AllOrNothing security profile requires durability.disk_encryption_enabled = true"
                        .into(),
                ));
            }
            if !self.durability.require_signed_blob_urls {
                return Err(GenesisError::Validation(
                    "AllOrNothing security profile requires durability.require_signed_blob_urls = true"
                        .into(),
                ));
            }
            if !self.network.require_encrypted_payloads {
                return Err(GenesisError::Validation(
                    "AllOrNothing security profile requires network.require_encrypted_payloads = true"
                        .into(),
                ));
            }
            if !self.network.enforce_multi_provider_isolation {
                return Err(GenesisError::Validation(
                    "AllOrNothing security profile requires network.enforce_multi_provider_isolation = true"
                        .into(),
                ));
            }
        }
        if self.network.enforce_multi_provider_isolation
            || self.security_profile == SecurityProfile::AllOrNothing
        {
            heartwood_bft::validate_multi_provider_diversity(&self.members)
                .map_err(|e| GenesisError::Validation(e.to_string()))?;
        }

        let mut seen_labels = HashSet::new();
        let mut seen_pubkeys = HashSet::new();
        let mut operator_pubkeys = Vec::with_capacity(n);
        for sa in &self.governance.superadmins {
            let lbl = sa.label.trim();
            if lbl.is_empty() {
                return Err(GenesisError::Validation(
                    "Superadmin label must be non-empty".into(),
                ));
            }
            if !seen_labels.insert(lbl.to_ascii_lowercase()) {
                return Err(GenesisError::Validation(format!(
                    "Duplicate superadmin label '{lbl}'"
                )));
            }
            let pk = decode_hex_fixed::<32>(&sa.pubkey_hex, &format!("superadmin '{lbl}' pubkey"))?;
            if !seen_pubkeys.insert(pk) {
                return Err(GenesisError::Validation(format!(
                    "Duplicate superadmin public key detected for '{lbl}'"
                )));
            }
            match sa.pop_sig_hex.as_deref() {
                Some(sig_hex) => {
                    let sig = decode_hex_fixed::<64>(
                        sig_hex,
                        &format!("superadmin '{lbl}' pop_sig_hex"),
                    )?;
                    let msg = canonical_superadmin_pop_bytes(
                        &self.platform,
                        lbl,
                        &sa.pubkey_hex.trim().to_ascii_lowercase(),
                    );
                    let verifier = UnparsedPublicKey::new(&ED25519, &pk);
                    verifier.verify(&msg, &sig).map_err(|_| {
                        GenesisError::Validation(format!(
                            "Superadmin '{lbl}' Ed25519 proof-of-possession signature verification failed"
                        ))
                    })?;
                }
                None if require_pop => {
                    return Err(GenesisError::Validation(format!(
                        "Superadmin '{lbl}' is missing required proof-of-possession signature (pop_sig_hex)"
                    )));
                }
                None => {}
            }
            operator_pubkeys.push(pk);
        }

        if !self.genesis_blake3_hex.is_empty() {
            let expected = self.compute_genesis_blake3_hex()?;
            if self.genesis_blake3_hex != expected {
                return Err(GenesisError::Validation(format!(
                    "genesis_blake3_hex mismatch: file tampered (expected {expected}, got {})",
                    self.genesis_blake3_hex
                )));
            }
        }

        Ok(RollbackMultisigPolicy {
            threshold: m,
            operator_pubkeys,
        })
    }

    pub fn load_and_validate(
        path: impl AsRef<Path>,
        require_pop: bool,
    ) -> Result<(Self, RollbackMultisigPolicy), GenesisError> {
        let raw = std::fs::read(path)?;
        let cfg: Self = serde_json::from_slice(&raw)?;
        let policy = cfg.validate(require_pop)?;
        Ok((cfg, policy))
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), GenesisError> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use heartwood_bft::{GovernanceAuthority, NodeSigningIdentity};
    use ring::signature::Ed25519KeyPair;

    use super::*;

    fn signed_superadmin(platform: &str, label: &str, seed: [u8; 32]) -> SuperadminEntry {
        let gov = GovernanceAuthority::from_seed_bytes(&seed).unwrap();
        let pk_hex = hex::encode(gov.public_key_bytes());
        let msg = canonical_superadmin_pop_bytes(platform, label, &pk_hex);
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let sig_hex = hex::encode(kp.sign(&msg).as_ref());
        SuperadminEntry {
            label: label.to_string(),
            pubkey_hex: pk_hex,
            x25519_pubkey_hex: None,
            pop_sig_hex: Some(sig_hex),
        }
    }

    fn base_valid_genesis() -> ClusterGenesisConfig {
        let platform = "acme-prod";
        let members = (1..=5u64)
            .map(|id| PeerNode {
                node_id: id,
                mesh_addr: format!("10.0.0.{id}:19080"),
                http_addr: format!("http://10.0.0.{id}:18080"),
                ed25519_pubkey: NodeSigningIdentity::derive_peer_pubkey(b"seed", id),
                failure_domain: format!("provider-{id}"),
            })
            .collect();
        let mut cfg = ClusterGenesisConfig {
            platform: platform.into(),
            nodes: 5,
            security_profile: SecurityProfile::AllOrNothing,
            members,
            governance: GenesisGovernance {
                superadmin_count: 3,
                rollback_threshold: 2,
                allow_superadmin_key_reset: false,
                superadmins: vec![
                    signed_superadmin(platform, "cto", [0x11; 32]),
                    signed_superadmin(platform, "sec-lead", [0x22; 32]),
                    signed_superadmin(platform, "sre-lead", [0x33; 32]),
                ],
            },
            durability: GenesisDurability {
                sync_wal: true,
                require_signed_blob_urls: true,
                disk_encryption_enabled: true,
            },
            network: GenesisNetwork {
                http_port: 18080,
                mesh_port: 19080,
                allowed_cors_origins: vec!["https://app.acme.io".into()],
                public_rate_limit_rps: Some(500),
                require_encrypted_payloads: true,
                public_enable_tls: true,
                enforce_multi_provider_isolation: true,
            },
            retention: GenesisRetention {
                worm_compaction_interval_secs: 60,
                idempotency_ttl_hours: 24,
                nosql_event_ttl_days: 90,
            },
            schema_hws_path: None,
            genesis_blake3_hex: String::new(),
        };
        cfg.seal().unwrap();
        cfg
    }

    #[test]
    fn validates_n3_m2_genesis_with_pop_and_rejects_misconfigs_and_tampering() {
        let valid = base_valid_genesis();
        let policy = valid.validate(true).unwrap();
        assert_eq!(policy.threshold, 2);
        assert_eq!(policy.operator_pubkeys.len(), 3);

        // 1. Reject M = 1 (single superadmin)
        let mut bad_m = valid.clone();
        bad_m.governance.rollback_threshold = 1;
        bad_m.seal().unwrap();
        assert!(bad_m.validate(true).is_err());

        // 2. Reject M > N
        let mut bad_mn = valid.clone();
        bad_mn.governance.rollback_threshold = 4;
        bad_mn.seal().unwrap();
        assert!(bad_mn.validate(true).is_err());

        // 3. Reject missing superadmin key (2 supplied when N=3)
        let mut bad_n = valid.clone();
        bad_n.governance.superadmins.pop();
        bad_n.seal().unwrap();
        assert!(bad_n.validate(true).is_err());

        // 4. Reject duplicate pubkeys even under different labels
        let mut dup_pk = valid.clone();
        dup_pk.governance.superadmins[1].pubkey_hex =
            dup_pk.governance.superadmins[0].pubkey_hex.clone();
        dup_pk.seal().unwrap();
        assert!(dup_pk.validate(true).is_err());

        // 5. Reject missing PoP when require_pop == true
        let mut no_pop = valid.clone();
        no_pop.governance.superadmins[0].pop_sig_hex = None;
        no_pop.seal().unwrap();
        assert!(no_pop.validate(true).is_err());

        // 6. Reject invalid PoP signature
        let mut bad_pop = valid.clone();
        bad_pop.governance.superadmins[0].pop_sig_hex = Some(hex::encode([0xAAu8; 64]));
        bad_pop.seal().unwrap();
        assert!(bad_pop.validate(true).is_err());

        // 7. Reject post-seal tampering!
        let mut tampered = valid.clone();
        tampered.durability.sync_wal = false;
        assert!(tampered.validate(true).is_err());

        // 8. Reject AllOrNothing 5-node (f=1) genesis when 2 validators share the same provider!
        let mut colocated = valid.clone();
        colocated.members[1].failure_domain = colocated.members[0].failure_domain.clone();
        colocated.seal().unwrap();
        assert!(colocated.validate(true).is_err());
    }
}
