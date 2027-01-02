use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use heartwood_btree::Value;
use heartwood_sql::SqlParams;
use heartwood_storage::{CmdPayload, StateMachineCmd};
use heartwood_wal::PageDiskCipher;
use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

const DAG_WAL_MAGIC: [u8; 4] = *b"DWAL";
const DAG_COMMIT_MAGIC: [u8; 4] = *b"DWCM";
const DAG_WAL_ENC_MAGIC: [u8; 4] = *b"DWAE";
const DAG_COMMIT_ENC_MAGIC: [u8; 4] = *b"DWCE";
const ENCRYPTED_DAG_META_MAGIC: [u8; 8] = *b"HWDGENC1";
const DAG_COMMIT_PAYLOAD_LEN: usize = 69;
const WIRE_VERTEX_MAGIC: [u8; 4] = *b"DWBV";
const WIRE_BATCH_MAGIC: [u8; 4] = *b"DWBB";
const SIGNING_DOMAIN_TAG: &[u8] = b"HEARTWOOD-MYSTICETI-BFT-V3:";
const GOVERNANCE_DOMAIN_TAG: &[u8] = b"HEARTWOOD-GOVERNANCE-V3:";

#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("DAG WAL I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Storage state-machine error: {0}")]
    Storage(#[from] heartwood_storage::HeartwoodDbError),
    #[error("Byzantine invalid Ed25519 signature or tampered digest from author {author} at round {round}")]
    ByzantineSignatureInvalid { author: u64, round: u64 },
    #[error("Byzantine equivocation detected: author {author} signed two conflicting vertices at round {round}")]
    ByzantineEquivocation { author: u64, round: u64 },
    #[error("Invalid DAG vertex structure from author {author} at round {round}: {reason}")]
    InvalidVertex {
        author: u64,
        round: u64,
        reason: String,
    },
    #[error("Unknown author node {0} not in cluster BFT roster")]
    UnknownAuthor(u64),
    #[error("BFT quorum unavailable: {0}")]
    QuorumUnavailable(String),
    #[error("Mesh transport error: {0}")]
    Transport(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Node is draining or stopped")]
    NodeStopped,
}

/// Cryptographic identity & network endpoints of a cluster voting peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerNode {
    pub node_id: u64,
    pub mesh_addr: String,
    pub http_addr: String,
    pub ed25519_pubkey: [u8; 32],
    /// Independent infrastructure/cloud provider or failure domain (e.g. `"aws"`, `"gcp"`,
    /// `"azure"`, `"hetzner"`, `"oci"`). In Multi-Provider Isolation / `AllOrNothing` mode,
    /// no single provider may hold `> f` validators (`<= 1` per provider in a 5-node cluster).
    #[serde(default)]
    pub failure_domain: String,
}

/// Local `Ed25519` vertex signing keypair powered by `ring` (+ birational `mlock` `X25519` key).
pub struct NodeSigningIdentity {
    node_id: u64,
    keypair: Ed25519KeyPair,
    pubkey: [u8; 32],
    x25519_secret: heartwood_wal::LockedSecret32,
}

impl NodeSigningIdentity {
    pub fn from_seed_bytes(node_id: u64, seed: &[u8; 32]) -> Result<Self, ConsensusError> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|e| ConsensusError::Serialization(format!("Invalid Ed25519 seed: {e}")))?;
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(keypair.public_key().as_ref());
        let sha512 = ring::digest::digest(&ring::digest::SHA512, seed);
        let mut clamped = [0u8; 32];
        clamped.copy_from_slice(&sha512.as_ref()[0..32]);
        clamped[0] &= 248;
        clamped[31] = (clamped[31] & 127) | 64;
        let x25519_secret = heartwood_wal::LockedSecret32::from_mut_and_wipe(&mut clamped);
        Ok(Self {
            node_id,
            keypair,
            pubkey,
            x25519_secret,
        })
    }

    /// Generates a fresh cryptographically random 32-byte `Ed25519` validator identity (`ring::rand::SystemRandom`)
    /// so no two nodes share any private key derivation secret.
    pub fn generate_random(node_id: u64) -> Result<(Self, [u8; 32]), ConsensusError> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).map_err(|_| {
            ConsensusError::Serialization("OS CSPRNG failed generating Ed25519 seed".into())
        })?;
        let ident = Self::from_seed_bytes(node_id, &seed)?;
        Ok((ident, seed))
    }

    /// Loads an isolated 32-byte `Ed25519` seed (raw 32 bytes or 64-character hex) from `path`.
    pub fn load_from_keyfile(
        node_id: u64,
        path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusError> {
        let seed = read_seed_file_32(path.as_ref())?;
        Self::from_seed_bytes(node_id, &seed)
    }

    /// Loads an existing isolated per-node `Ed25519` keyfile or generates & writes a fresh CSPRNG
    /// 32-byte seed file (`0600` owner-only permissions on Unix).
    pub fn load_or_generate_keyfile(
        node_id: u64,
        path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusError> {
        let path = path.as_ref();
        if path.exists() {
            return Self::load_from_keyfile(node_id, path);
        }
        let (ident, seed) = Self::generate_random(node_id)?;
        write_secret_seed_file_32(path, &seed)?;
        Ok(ident)
    }

    /// Derives a node's `Ed25519` keypair from `(platform_secret, node_id)` using keyed `BLAKE3`
    /// (convenience helper for single-command local dev/test clusters).
    pub fn from_platform_seed(
        platform_secret: &[u8],
        node_id: u64,
    ) -> Result<Self, ConsensusError> {
        let seed = derive_ed25519_seed(platform_secret, node_id);
        Self::from_seed_bytes(node_id, &seed)
    }

    pub fn derive_peer_pubkey(platform_secret: &[u8], node_id: u64) -> [u8; 32] {
        let seed = derive_ed25519_seed(platform_secret, node_id);
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).expect("valid 32-byte Ed25519 seed");
        let mut out = [0u8; 32];
        out.copy_from_slice(kp.public_key().as_ref());
        out
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pubkey
    }

    pub fn x25519_secret_bytes(&self) -> [u8; 32] {
        *self.x25519_secret.as_bytes()
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(SIGNING_DOMAIN_TAG.len() + 32);
        msg.extend_from_slice(SIGNING_DOMAIN_TAG);
        msg.extend_from_slice(digest);
        self.keypair.sign(&msg).as_ref().to_vec()
    }
}

/// Verifies a validator/replica `Ed25519` proof signature produced via `MysticetiNode::sign_node_proof`.
pub fn verify_node_proof_signature(
    expected_pubkey: &[u8; 32],
    proof_bytes: &[u8],
    sig: &[u8],
) -> bool {
    let digest = *blake3::hash(proof_bytes).as_bytes();
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN_TAG.len() + 32);
    msg.extend_from_slice(SIGNING_DOMAIN_TAG);
    msg.extend_from_slice(&digest);
    UnparsedPublicKey::new(&ED25519, expected_pubkey)
        .verify(&msg, sig)
        .is_ok()
}

/// Portable JSON-serializable `>= Q` (`4-of-5`) Core Validator quorum-signed lease certificate
/// presented over HTTP/HTTPS to `hwood standby-agent` (`POST /agent/v1/lease/apply`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoscaleLeaseCert {
    pub platform: String,
    pub lease_epoch: u64,
    pub action: heartwood_storage::AutoscaleAction,
    pub replica_node_id: u64,
    pub standby_agent_url: String,
    pub replica_https_addr: String,
    pub replica_mesh_addr: String,
    pub replica_ed25519_pubkey_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// `validator_node_id -> hex-encoded 64-byte Ed25519 signature`
    pub validator_signatures: BTreeMap<u64, String>,
}

impl AutoscaleLeaseCert {
    pub fn from_record(rec: &heartwood_storage::AutoscaleLeaseRecord) -> Self {
        let mut sigs = BTreeMap::new();
        for (&vid, raw_sig) in &rec.validator_signatures {
            sigs.insert(
                vid,
                raw_sig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            );
        }
        Self {
            platform: rec.platform.clone(),
            lease_epoch: rec.lease_epoch,
            action: rec.action,
            replica_node_id: rec.replica_node_id,
            standby_agent_url: rec.standby_agent_url.clone(),
            replica_https_addr: rec.replica_https_addr.clone(),
            replica_mesh_addr: rec.replica_mesh_addr.clone(),
            replica_ed25519_pubkey_hex: rec
                .replica_ed25519_pubkey
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            issued_at_ms: rec.issued_at_ms,
            expires_at_ms: rec.expires_at_ms,
            validator_signatures: sigs,
        }
    }

    pub fn decode_replica_pubkey(&self) -> Result<[u8; 32], String> {
        let s = self.replica_ed25519_pubkey_hex.trim();
        if s.len() != 64 {
            return Err("replica_ed25519_pubkey_hex must be 64 hex chars".into());
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("Invalid hex in replica_ed25519_pubkey_hex: {e}"))?;
        }
        Ok(out)
    }

    /// Cryptographically verifies that `>= quorum_size` (`4` of `5`) DISTINCT pinned Core Validators
    /// signed this exact `(platform, lease_epoch, action, replica_node_id, addrs, expires_at_ms)` lease!
    pub fn verify(
        &self,
        expected_platform: &str,
        core_validators: &[PeerNode],
        quorum_size: usize,
        now_ms: u64,
    ) -> Result<usize, String> {
        if self.platform != expected_platform {
            return Err(format!(
                "AutoscaleLeaseCert platform mismatch: expected '{expected_platform}', got '{}'",
                self.platform
            ));
        }
        if now_ms > self.expires_at_ms {
            return Err(format!(
                "AutoscaleLeaseCert expired at {} (now={now_ms})",
                self.expires_at_ms
            ));
        }
        let replica_pk = self.decode_replica_pubkey()?;
        let proof = heartwood_storage::canonical_autoscale_lease_proof_bytes(
            &self.platform,
            self.lease_epoch,
            self.action,
            self.replica_node_id,
            &self.standby_agent_url,
            &self.replica_https_addr,
            &self.replica_mesh_addr,
            &replica_pk,
            self.issued_at_ms,
            self.expires_at_ms,
        );
        let mut valid_signers = 0usize;
        for (vid, sig_hex) in &self.validator_signatures {
            let Some(peer) = core_validators.iter().find(|p| p.node_id == *vid) else {
                continue;
            };
            let s = sig_hex.trim();
            if s.len() != 128 {
                continue;
            }
            let mut sig_bytes = [0u8; 64];
            let mut ok_hex = true;
            for i in 0..64 {
                match u8::from_str_radix(&s[i * 2..i * 2 + 2], 16) {
                    Ok(b) => sig_bytes[i] = b,
                    Err(_) => {
                        ok_hex = false;
                        break;
                    }
                }
            }
            if ok_hex && verify_node_proof_signature(&peer.ed25519_pubkey, &proof, &sig_bytes) {
                valid_signers += 1;
            }
        }
        let req_q = quorum_size.max(1);
        if valid_signers < req_q {
            return Err(format!(
                "Insufficient Core Validator quorum signatures on AutoscaleLeaseCert: got {valid_signers}, require >= {req_q}"
            ));
        }
        Ok(valid_signers)
    }
}

fn derive_ed25519_seed(platform_secret: &[u8], node_id: u64) -> [u8; 32] {
    let key_hash = *blake3::hash(platform_secret).as_bytes();
    let mut hasher = blake3::Hasher::new_keyed(&key_hash);
    hasher.update(b"heartwood-ed25519-bft-node:");
    hasher.update(&node_id.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes exact BFT (`N >= 4`, production default `N = 5 -> Q = 4, f = 1`) or CFT dev (`N < 4`) quorum bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumPolicy {
    pub total_nodes: usize,
    pub max_faults: usize,
    pub quorum_size: usize,
    pub bft_mode: bool,
}

impl QuorumPolicy {
    pub fn compute(member_count: usize) -> Self {
        let n = member_count.max(1);
        if n >= 4 {
            let f = (n - 1) / 3;
            // ceil((n + f + 1) / 2) == (n + f + 2) / 2 in integer arithmetic
            let q = (n + f + 2) / 2;
            Self {
                total_nodes: n,
                max_faults: f,
                quorum_size: q,
                bft_mode: true,
            }
        } else {
            let f = (n - 1) / 2;
            let q = (n / 2) + 1;
            Self {
                total_nodes: n,
                max_faults: f,
                quorum_size: q,
                bft_mode: false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VertexId {
    pub round: u64,
    pub author: u64,
    pub digest: [u8; 32],
}

/// Self-verifying cryptographic proof that a Byzantine validator signed two conflicting
/// `DagVertex` payloads at the exact same `(round, author)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub vertex_a: DagVertex,
    pub vertex_b: DagVertex,
}

impl EquivocationProof {
    pub fn offender(&self) -> u64 {
        self.vertex_a.author
    }

    pub fn round(&self) -> u64 {
        self.vertex_a.round
    }

    /// Cryptographically verifies that both vertices carry genuine `Ed25519` signatures from
    /// `expected_pubkey` for the same `(round, author)` with distinct `BLAKE3` digests.
    pub fn verify(&self, expected_pubkey: &[u8; 32]) -> Result<(), ConsensusError> {
        if self.vertex_a.author != self.vertex_b.author
            || self.vertex_a.round != self.vertex_b.round
            || self.vertex_a.round == 0
            || self.vertex_a.digest == self.vertex_b.digest
        {
            return Err(ConsensusError::InvalidVertex {
                author: self.vertex_a.author,
                round: self.vertex_a.round,
                reason: "Malformed EquivocationProof (author/round mismatch or identical digest)"
                    .into(),
            });
        }
        self.vertex_a.verify_crypto(expected_pubkey)?;
        self.vertex_b.verify_crypto(expected_pubkey)?;
        Ok(())
    }
}

/// Offline `m`-of-`n` multisig policy required to authorize live cluster-wide compensating
/// rollbacks (`RollbackToLsn`). Prevents any single compromised operator key or API node from
/// rolling back production state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackMultisigPolicy {
    pub threshold: usize,
    pub operator_pubkeys: Vec<[u8; 32]>,
}

/// Signed `m`-of-`n` certificate authorizing a deterministic compensating rollback to `target_lsn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackCert {
    pub target_lsn: u64,
    pub expected_head_lsn: u64,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    /// Distinct `(operator_pubkey, ed25519_sig_64)` approvals.
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Computes the canonical `GovernanceAuthority` bytes signed by each approving operator for `RollbackToLsn`.
pub fn canonical_rollback_cert_bytes(
    target_lsn: u64,
    expected_head_lsn: u64,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"ROLLBACK_TO_LSN:");
    buf.extend_from_slice(&target_lsn.to_le_bytes());
    buf.extend_from_slice(&expected_head_lsn.to_le_bytes());
    buf.extend_from_slice(&(reason.len() as u32).to_le_bytes());
    buf.extend_from_slice(reason.as_bytes());
    buf.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
    buf.extend_from_slice(nonce.as_bytes());
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

/// Magic prefix tagging `M`-of-`N` superadmin approval bundles inside `GovernanceEvent::admin_sig`.
pub const MULTISIG_APPROVALS_MAGIC: &[u8] = b"HWMS1";
pub const SUPERADMIN_POP_DOMAIN_BFT: &[u8] = b"HW_GOV_V1\0SUPERADMIN_POP:";

/// New superadmin entry inside `RotateSuperadminsCert`, carrying a mandatory offline
/// `Ed25519` proof-of-possession signature so operators can never rotate into an unowned key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertifiedSuperadminSpec {
    pub label: String,
    pub pubkey_hex: String,
    pub pop_sig_hex: String,
}

/// Signed `M`-of-`N` superadmin certificate rotating the active superadmin keyset and/or threshold `M`.
/// Requires `epoch == current_epoch + 1` and PoP verification on every new superadmin key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateSuperadminsCert {
    pub epoch: u64,
    pub platform: String,
    pub new_threshold: usize,
    pub new_superadmins: Vec<CertifiedSuperadminSpec>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed emergency account freeze (`freeze == true`: `1`-of-`N` superadmin for instant breach
/// containment) or unfreeze (`freeze == false`: strict `M`-of-`N` superadmins).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFreezeCert {
    pub principal_id: String,
    pub freeze: bool,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed `M`-of-`N` superadmin certificate required to execute destructive contract-phase DDL
/// (`DROP TABLE` or `ALTER TABLE ... DROP COLUMN`) when cluster governance is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestructiveDdlCert {
    pub sql: String,
    pub expected_head_lsn: u64,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed `M`-of-`N` superadmin certificate updating live cluster security policy across all nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimePolicyCert {
    pub epoch: u64,
    pub allowed_cors_origins: Vec<String>,
    pub public_rate_limit_rps: Option<u32>,
    pub allow_superadmin_key_reset: bool,
    pub require_encrypted_payloads: bool,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed `M`-of-`N` superadmin certificate authorizing live local disk DEK rotation on `node_id`
/// committed to `BLAKE3(new_dek)` (so the raw 32-byte DEK never enters the shared BFT DAG).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateNodeDekCert {
    pub node_id: u64,
    pub new_dek_blake3_hex: String,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

pub fn canonical_rotate_superadmins_bytes(
    epoch: u64,
    platform: &str,
    new_threshold: usize,
    new_superadmins: &[CertifiedSuperadminSpec],
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"ROTATE_SUPERADMINS:");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&(new_threshold as u32).to_le_bytes());
    buf.extend_from_slice(&(platform.len() as u32).to_le_bytes());
    buf.extend_from_slice(platform.as_bytes());
    buf.extend_from_slice(&(new_superadmins.len() as u32).to_le_bytes());
    for sa in new_superadmins {
        for p in [&sa.label, &sa.pubkey_hex, &sa.pop_sig_hex] {
            buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
            buf.extend_from_slice(p.as_bytes());
        }
    }
    for p in [reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_account_freeze_bytes(
    principal_id: &str,
    freeze: bool,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(if freeze {
        b"FREEZE_PRINCIPAL:"
    } else {
        b"UNFREEZE_PRINCIPAL:"
    });
    for p in [principal_id, reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_destructive_ddl_bytes(
    sql: &str,
    expected_head_lsn: u64,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"DESTRUCTIVE_DDL:");
    let sql_hash = blake3::hash(sql.trim().as_bytes());
    buf.extend_from_slice(sql_hash.as_bytes());
    buf.extend_from_slice(&expected_head_lsn.to_le_bytes());
    for p in [reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_runtime_policy_bytes(
    epoch: u64,
    allowed_cors_origins: &[String],
    public_rate_limit_rps: Option<u32>,
    allow_superadmin_key_reset: bool,
    require_encrypted_payloads: bool,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"RUNTIME_POLICY:");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&(allowed_cors_origins.len() as u32).to_le_bytes());
    for o in allowed_cors_origins {
        buf.extend_from_slice(&(o.len() as u32).to_le_bytes());
        buf.extend_from_slice(o.as_bytes());
    }
    buf.push(u8::from(public_rate_limit_rps.is_some()));
    buf.extend_from_slice(&public_rate_limit_rps.unwrap_or(0).to_le_bytes());
    buf.push(u8::from(allow_superadmin_key_reset));
    buf.push(u8::from(require_encrypted_payloads));
    for p in [reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_rotate_dek_bytes(
    node_id: u64,
    new_dek_blake3_hex: &str,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"ROTATE_NODE_DEK:");
    buf.extend_from_slice(&node_id.to_le_bytes());
    for p in [new_dek_blake3_hex, reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

fn parse_hex_fixed_bft<const N: usize>(s: &str, label: &str) -> Result<[u8; N], ConsensusError> {
    let t = s.trim();
    if t.len() != N * 2 {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!("Invalid hex length for {label}: expected {}, got {}", N * 2, t.len()),
        });
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).map_err(|_| {
            ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("Invalid hex digit in {label}"),
            }
        })?;
    }
    Ok(out)
}

/// Verifies an `M`-of-`N` `RotateSuperadminsCert` against `current_policy`, checks PoP on every
/// new superadmin key, and returns `(verified_old_signers, new_policy)`.
pub fn verify_rotate_superadmins_cert(
    current_policy: &RollbackMultisigPolicy,
    cert: &RotateSuperadminsCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, RollbackMultisigPolicy), ConsensusError> {
    if cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() || cert.platform.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RotateSuperadminsCert requires non-empty platform, reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RotateSuperadminsCert is missing expiration or has expired".into(),
        });
    }
    let new_n = cert.new_superadmins.len();
    if new_n < 2 || cert.new_threshold < 2 || cert.new_threshold > new_n {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "RotateSuperadminsCert requires N >= 2 and 2 <= M <= N (got M={}, N={new_n})",
                cert.new_threshold
            ),
        });
    }
    let mut new_pks: Vec<[u8; 32]> = Vec::with_capacity(new_n);
    let mut new_labels: Vec<String> = Vec::with_capacity(new_n);
    for sa in &cert.new_superadmins {
        let lbl = sa.label.trim();
        if lbl.is_empty() || new_labels.iter().any(|l| l.eq_ignore_ascii_case(lbl)) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("Invalid or duplicate superadmin label '{lbl}'"),
            });
        }
        new_labels.push(lbl.to_string());
        let pk = parse_hex_fixed_bft::<32>(&sa.pubkey_hex, "new superadmin pubkey")?;
        if new_pks.contains(&pk) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("Duplicate new superadmin public key for '{lbl}'"),
            });
        }
        let sig = parse_hex_fixed_bft::<64>(&sa.pop_sig_hex, "new superadmin pop_sig")?;
        let pk_low = sa.pubkey_hex.trim().to_ascii_lowercase();
        let mut pop_msg = Vec::with_capacity(128);
        pop_msg.extend_from_slice(SUPERADMIN_POP_DOMAIN_BFT);
        for part in [cert.platform.as_str(), lbl, pk_low.as_str()] {
            let b = part.as_bytes();
            pop_msg.extend_from_slice(&(b.len() as u32).to_le_bytes());
            pop_msg.extend_from_slice(b);
        }
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&pop_msg, &sig)
            .map_err(|_| ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("New superadmin '{lbl}' PoP signature verification failed"),
            })?;
        new_pks.push(pk);
    }

    let msg = canonical_rotate_superadmins_bytes(
        cert.epoch,
        &cert.platform,
        cert.new_threshold,
        &cert.new_superadmins,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    let signers = verify_multisig_bytes(current_policy, &msg, &cert.approvals, "RotateSuperadminsCert")?;
    Ok((
        signers,
        RollbackMultisigPolicy {
            threshold: cert.new_threshold,
            operator_pubkeys: new_pks,
        },
    ))
}

/// Verifies `AccountFreezeCert`:
/// - `freeze == true`: requires `>= 1` valid superadmin approval (instant emergency breach kill switch!)
/// - `freeze == false`: requires `>= M` (`M >= 2`) distinct superadmin approvals to unfreeze!
pub fn verify_account_freeze_cert(
    policy: &RollbackMultisigPolicy,
    cert: &AccountFreezeCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    verify_account_freeze_cert_ext(policy, &[], cert, now_ms)
}

/// Extended `AccountFreezeCert` verifier:
/// - `freeze == false` (`unfreeze`): strictly requires `M`-of-`N` (`M >= 2`) `superadmin` approvals.
/// - `freeze == true` (`freeze`): accepts `>= 1` valid signature from any `superadmin` OR any active
///   operational admin holding permission `"accounts:freeze"` (`extra_freeze_pubkeys`).
pub fn verify_account_freeze_cert_ext(
    policy: &RollbackMultisigPolicy,
    extra_freeze_pubkeys: &[[u8; 32]],
    cert: &AccountFreezeCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.principal_id.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "AccountFreezeCert requires non-empty principal_id, reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "AccountFreezeCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_account_freeze_bytes(
        &cert.principal_id,
        cert.freeze,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    if !cert.freeze {
        return verify_multisig_bytes(policy, &msg, &cert.approvals, "AccountUnfreezeCert");
    }
    if policy.operator_pubkeys.len() < 2 || policy.threshold < 2 {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "Cluster superadmin policy invalid (< 2 operators)".into(),
        });
    }
    let mut verified = Vec::new();
    for (pk, sig) in &cert.approvals {
        if !policy.operator_pubkeys.contains(pk) && !extra_freeze_pubkeys.contains(pk) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: "AccountFreezeCert signed by unauthorized operator".into(),
            });
        }
        if verified.contains(pk) {
            continue;
        }
        UnparsedPublicKey::new(&ED25519, pk)
            .verify(&msg, sig)
            .map_err(|_| ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: "AccountFreezeCert Ed25519 signature invalid".into(),
            })?;
        verified.push(*pk);
    }
    if verified.is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "AccountFreezeCert requires >= 1 valid authorized admin signature".into(),
        });
    }
    Ok(verified)
}

pub const ADMIN_ACCOUNT_POP_DOMAIN_BFT: &[u8] = b"HW_GOV_V1\0ADMIN_ACCOUNT_POP:";

/// Signed `M`-of-`N` (`M >= 2`) superadmin certificate creating or updating an Admin Role
/// (`permissions`, epoch-versioned public `X25519` encryption key, and wrapped role key envelopes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertAdminRoleCert {
    pub role_name: String,
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_for_superadmin_role: Option<String>,
    #[serde(default)]
    pub wrapped_for_admins: BTreeMap<String, String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed `M`-of-`N` (`M >= 2`) superadmin certificate onboarding or updating a multi-role Admin
/// account (e.g. `roles: ["kyc_admin"]`, `["kyc_admin", "support_admin"]`, or `["superadmin", "kyc_admin"]`)
/// with fine-grained `direct_permissions`, decryption velocity cap, and `Ed25519` PoP binding `x25519_pubkey_hex`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertAdminAccountCert {
    pub admin_id: String,
    pub label: String,
    pub ed25519_pubkey_hex: String,
    pub x25519_pubkey_hex: String,
    pub admin_pop_sig_hex: String,
    pub roles: Vec<String>,
    #[serde(default)]
    pub direct_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decrypt_grants_per_min: Option<u32>,
    #[serde(default)]
    pub wrapped_role_keys: BTreeMap<String, String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Signed `M`-of-`N` (`M >= 2`) superadmin certificate revoking an Admin account across all nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeAdminAccountCert {
    pub admin_id: String,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

pub fn canonical_admin_account_pop_bytes(
    admin_id: &str,
    ed25519_pubkey_hex: &str,
    x25519_pubkey_hex: &str,
) -> Vec<u8> {
    let aid = admin_id.trim().to_ascii_lowercase();
    let ed = ed25519_pubkey_hex.trim().to_ascii_lowercase();
    let x = x25519_pubkey_hex.trim().to_ascii_lowercase();
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(ADMIN_ACCOUNT_POP_DOMAIN_BFT);
    for p in [aid.as_str(), ed.as_str(), x.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf
}

pub fn canonical_upsert_admin_role_bytes(cert: &UpsertAdminRoleCert) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"UPSERT_ADMIN_ROLE:");
    let rname = cert.role_name.trim().to_ascii_lowercase();
    buf.extend_from_slice(&(rname.len() as u32).to_le_bytes());
    buf.extend_from_slice(rname.as_bytes());
    buf.extend_from_slice(&cert.key_epoch.to_le_bytes());
    let xhex = cert.role_x25519_pubkey_hex.trim().to_ascii_lowercase();
    buf.extend_from_slice(&(xhex.len() as u32).to_le_bytes());
    buf.extend_from_slice(xhex.as_bytes());
    buf.extend_from_slice(&(cert.permissions.len() as u32).to_le_bytes());
    for p in &cert.permissions {
        let pl = p.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(pl.len() as u32).to_le_bytes());
        buf.extend_from_slice(pl.as_bytes());
    }
    let sup_w = cert.wrapped_for_superadmin_role.as_deref().unwrap_or("");
    buf.extend_from_slice(&(sup_w.len() as u32).to_le_bytes());
    buf.extend_from_slice(sup_w.as_bytes());
    buf.extend_from_slice(&(cert.wrapped_for_admins.len() as u32).to_le_bytes());
    for (aid, w) in &cert.wrapped_for_admins {
        let al = aid.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(al.len() as u32).to_le_bytes());
        buf.extend_from_slice(al.as_bytes());
        buf.extend_from_slice(&(w.len() as u32).to_le_bytes());
        buf.extend_from_slice(w.as_bytes());
    }
    for p in [cert.reason.as_str(), cert.nonce.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&cert.expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_upsert_admin_account_bytes(cert: &UpsertAdminAccountCert) -> Vec<u8> {
    let mut buf = Vec::with_capacity(320);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"UPSERT_ADMIN_ACCOUNT:");
    let aid = cert.admin_id.trim().to_ascii_lowercase();
    let ed = cert.ed25519_pubkey_hex.trim().to_ascii_lowercase();
    let x = cert.x25519_pubkey_hex.trim().to_ascii_lowercase();
    let pop = cert.admin_pop_sig_hex.trim().to_ascii_lowercase();
    for p in [aid.as_str(), cert.label.trim(), ed.as_str(), x.as_str(), pop.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&(cert.roles.len() as u32).to_le_bytes());
    for r in &cert.roles {
        let rl = r.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(rl.len() as u32).to_le_bytes());
        buf.extend_from_slice(rl.as_bytes());
    }
    buf.extend_from_slice(&(cert.direct_permissions.len() as u32).to_le_bytes());
    for dp in &cert.direct_permissions {
        let dl = dp.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(dl.len() as u32).to_le_bytes());
        buf.extend_from_slice(dl.as_bytes());
    }
    buf.push(u8::from(cert.max_decrypt_grants_per_min.is_some()));
    buf.extend_from_slice(&cert.max_decrypt_grants_per_min.unwrap_or(0).to_le_bytes());
    buf.extend_from_slice(&(cert.wrapped_role_keys.len() as u32).to_le_bytes());
    for (r, w) in &cert.wrapped_role_keys {
        let rl = r.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(rl.len() as u32).to_le_bytes());
        buf.extend_from_slice(rl.as_bytes());
        buf.extend_from_slice(&(w.len() as u32).to_le_bytes());
        buf.extend_from_slice(w.as_bytes());
    }
    for p in [cert.reason.as_str(), cert.nonce.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&cert.expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_revoke_admin_account_bytes(
    admin_id: &str,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"REVOKE_ADMIN_ACCOUNT:");
    let aid = admin_id.trim().to_ascii_lowercase();
    for p in [aid.as_str(), reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn verify_upsert_admin_role_cert(
    policy: &RollbackMultisigPolicy,
    cert: &UpsertAdminRoleCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, [u8; 32]), ConsensusError> {
    if cert.role_name.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
        || cert.key_epoch == 0
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertAdminRoleCert requires non-empty role_name, reason, nonce, and key_epoch >= 1"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertAdminRoleCert is missing expiration or has expired".into(),
        });
    }
    let role_x25519 = parse_hex_fixed_bft::<32>(&cert.role_x25519_pubkey_hex, "role_x25519_pubkey_hex")?;
    let msg = canonical_upsert_admin_role_bytes(cert);
    let signers = verify_multisig_bytes(policy, &msg, &cert.approvals, "UpsertAdminRoleCert")?;
    Ok((signers, role_x25519))
}

pub fn verify_upsert_admin_account_cert(
    policy: &RollbackMultisigPolicy,
    cert: &UpsertAdminAccountCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, [u8; 32], [u8; 32]), ConsensusError> {
    if cert.admin_id.trim().is_empty()
        || cert.label.trim().is_empty()
        || cert.roles.is_empty()
        || cert.roles.iter().any(|r| r.trim().is_empty())
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertAdminAccountCert requires non-empty admin_id, label, >= 1 role, reason, and nonce"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertAdminAccountCert is missing expiration or has expired".into(),
        });
    }
    let ed_pk = parse_hex_fixed_bft::<32>(&cert.ed25519_pubkey_hex, "admin ed25519_pubkey_hex")?;
    let x_pk = parse_hex_fixed_bft::<32>(&cert.x25519_pubkey_hex, "admin x25519_pubkey_hex")?;
    let pop_sig = parse_hex_fixed_bft::<64>(&cert.admin_pop_sig_hex, "admin_pop_sig_hex")?;
    let pop_msg = canonical_admin_account_pop_bytes(
        &cert.admin_id,
        &cert.ed25519_pubkey_hex,
        &cert.x25519_pubkey_hex,
    );
    UnparsedPublicKey::new(&ED25519, &ed_pk)
        .verify(&pop_msg, &pop_sig)
        .map_err(|_| ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "Admin '{}' Ed25519 proof-of-possession signature verification failed",
                cert.admin_id
            ),
        })?;

    let msg = canonical_upsert_admin_account_bytes(cert);
    let signers = verify_multisig_bytes(policy, &msg, &cert.approvals, "UpsertAdminAccountCert")?;
    Ok((signers, ed_pk, x_pk))
}

pub fn verify_revoke_admin_account_cert(
    policy: &RollbackMultisigPolicy,
    cert: &RevokeAdminAccountCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.admin_id.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RevokeAdminAccountCert requires non-empty admin_id, reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RevokeAdminAccountCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_revoke_admin_account_bytes(
        &cert.admin_id,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "RevokeAdminAccountCert")
}

// =============================================================================
// Dedicated Machine Side-App Governance Certificates (`service_role` & `ServicePrincipal`)
// =============================================================================

pub const SERVICE_ACCOUNT_POP_DOMAIN_BFT: &[u8] = b"HW_SERVICE_ACCOUNT_POP_V1\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertServiceRoleCert {
    pub role_name: String,
    pub mode: heartwood_sql::ServiceAccessMode,
    #[serde(default)]
    pub query_tables: Vec<String>,
    #[serde(default)]
    pub stream_tables: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub key_epoch: u64,
    pub role_x25519_pubkey_hex: String,
    #[serde(default)]
    pub wrapped_for_services: BTreeMap<String, String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertServiceAccountCert {
    pub service_id: String,
    pub label: String,
    pub ed25519_pubkey_hex: String,
    pub x25519_pubkey_hex: String,
    pub service_pop_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<heartwood_sql::ServiceAccessMode>,
    pub service_roles: Vec<String>,
    #[serde(default)]
    pub extra_query_tables: Vec<String>,
    #[serde(default)]
    pub extra_stream_tables: Vec<String>,
    #[serde(default)]
    pub extra_permissions: Vec<String>,
    /// Defaults to `0` (`@e2ee` decryption disabled unless explicitly set `> 0`!).
    #[serde(default)]
    pub max_decrypt_grants_per_min: u32,
    #[serde(default)]
    pub wrapped_role_keys: BTreeMap<String, String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeServiceAccountCert {
    pub service_id: String,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

pub fn canonical_service_account_pop_bytes(
    service_id: &str,
    ed25519_pubkey_hex: &str,
    x25519_pubkey_hex: &str,
) -> Vec<u8> {
    let sid = service_id.trim().to_ascii_lowercase();
    let ed = ed25519_pubkey_hex.trim().to_ascii_lowercase();
    let x = x25519_pubkey_hex.trim().to_ascii_lowercase();
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(SERVICE_ACCOUNT_POP_DOMAIN_BFT);
    for p in [sid.as_str(), ed.as_str(), x.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf
}

pub fn canonical_upsert_service_role_bytes(cert: &UpsertServiceRoleCert) -> Vec<u8> {
    let mut buf = Vec::with_capacity(320);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"UPSERT_SERVICE_ROLE:");
    let rname = cert.role_name.trim().to_ascii_lowercase();
    let mode_s = cert.mode.as_str();
    let xhex = cert.role_x25519_pubkey_hex.trim().to_ascii_lowercase();
    for p in [rname.as_str(), mode_s, xhex.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&cert.key_epoch.to_le_bytes());
    for list in [&cert.query_tables, &cert.stream_tables, &cert.permissions] {
        buf.extend_from_slice(&(list.len() as u32).to_le_bytes());
        for item in list {
            let clean = item.trim().to_ascii_lowercase();
            buf.extend_from_slice(&(clean.len() as u32).to_le_bytes());
            buf.extend_from_slice(clean.as_bytes());
        }
    }
    buf.extend_from_slice(&(cert.wrapped_for_services.len() as u32).to_le_bytes());
    for (sid, w) in &cert.wrapped_for_services {
        let sl = sid.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(sl.len() as u32).to_le_bytes());
        buf.extend_from_slice(sl.as_bytes());
        buf.extend_from_slice(&(w.len() as u32).to_le_bytes());
        buf.extend_from_slice(w.as_bytes());
    }
    for p in [cert.reason.as_str(), cert.nonce.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&cert.expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_upsert_service_account_bytes(cert: &UpsertServiceAccountCert) -> Vec<u8> {
    let mut buf = Vec::with_capacity(384);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"UPSERT_SERVICE_ACCOUNT:");
    let sid = cert.service_id.trim().to_ascii_lowercase();
    let ed = cert.ed25519_pubkey_hex.trim().to_ascii_lowercase();
    let x = cert.x25519_pubkey_hex.trim().to_ascii_lowercase();
    let pop = cert.service_pop_sig_hex.trim().to_ascii_lowercase();
    let mode_tag = cert.mode_override.map(|m| m.as_str()).unwrap_or("");
    for p in [
        sid.as_str(),
        cert.label.trim(),
        ed.as_str(),
        x.as_str(),
        pop.as_str(),
        mode_tag,
    ] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    for list in [
        &cert.service_roles,
        &cert.extra_query_tables,
        &cert.extra_stream_tables,
        &cert.extra_permissions,
    ] {
        buf.extend_from_slice(&(list.len() as u32).to_le_bytes());
        for item in list {
            let clean = item.trim().to_ascii_lowercase();
            buf.extend_from_slice(&(clean.len() as u32).to_le_bytes());
            buf.extend_from_slice(clean.as_bytes());
        }
    }
    buf.extend_from_slice(&cert.max_decrypt_grants_per_min.to_le_bytes());
    buf.extend_from_slice(&(cert.wrapped_role_keys.len() as u32).to_le_bytes());
    for (r, w) in &cert.wrapped_role_keys {
        let rl = r.trim().to_ascii_lowercase();
        buf.extend_from_slice(&(rl.len() as u32).to_le_bytes());
        buf.extend_from_slice(rl.as_bytes());
        buf.extend_from_slice(&(w.len() as u32).to_le_bytes());
        buf.extend_from_slice(w.as_bytes());
    }
    for p in [cert.reason.as_str(), cert.nonce.as_str()] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&cert.expires_at_ms.to_le_bytes());
    buf
}

pub fn canonical_revoke_service_account_bytes(
    service_id: &str,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"REVOKE_SERVICE_ACCOUNT:");
    let sid = service_id.trim().to_ascii_lowercase();
    for p in [sid.as_str(), reason, nonce] {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

pub fn verify_upsert_service_role_cert(
    policy: &RollbackMultisigPolicy,
    cert: &UpsertServiceRoleCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, [u8; 32]), ConsensusError> {
    let rname = cert.role_name.trim().to_ascii_lowercase();
    if rname.is_empty()
        || rname == "superadmin"
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
        || cert.key_epoch == 0
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertServiceRoleCert requires non-empty non-superadmin role_name, reason, nonce, and key_epoch >= 1".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertServiceRoleCert is missing expiration or has expired".into(),
        });
    }
    let role_x25519 =
        parse_hex_fixed_bft::<32>(&cert.role_x25519_pubkey_hex, "role_x25519_pubkey_hex")?;
    let msg = canonical_upsert_service_role_bytes(cert);
    let signers = verify_multisig_bytes(policy, &msg, &cert.approvals, "UpsertServiceRoleCert")?;
    Ok((signers, role_x25519))
}

pub fn verify_upsert_service_account_cert(
    policy: &RollbackMultisigPolicy,
    cert: &UpsertServiceAccountCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, [u8; 32], [u8; 32]), ConsensusError> {
    if cert.service_id.trim().is_empty()
        || cert.label.trim().is_empty()
        || (cert.service_roles.is_empty() && cert.mode_override.is_none())
        || cert
            .service_roles
            .iter()
            .any(|r| r.trim().is_empty() || r.trim().eq_ignore_ascii_case("superadmin"))
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertServiceAccountCert requires non-empty service_id, label, non-superadmin service_roles (or mode_override), reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpsertServiceAccountCert is missing expiration or has expired".into(),
        });
    }
    let ed_pk = parse_hex_fixed_bft::<32>(&cert.ed25519_pubkey_hex, "service ed25519_pubkey_hex")?;
    let x_pk = parse_hex_fixed_bft::<32>(&cert.x25519_pubkey_hex, "service x25519_pubkey_hex")?;
    let pop_sig = parse_hex_fixed_bft::<64>(&cert.service_pop_sig_hex, "service_pop_sig_hex")?;
    let pop_msg = canonical_service_account_pop_bytes(
        &cert.service_id,
        &cert.ed25519_pubkey_hex,
        &cert.x25519_pubkey_hex,
    );
    UnparsedPublicKey::new(&ED25519, &ed_pk)
        .verify(&pop_msg, &pop_sig)
        .map_err(|_| ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "Service principal '{}' Ed25519 proof-of-possession signature verification failed",
                cert.service_id
            ),
        })?;
    let msg = canonical_upsert_service_account_bytes(cert);
    let signers =
        verify_multisig_bytes(policy, &msg, &cert.approvals, "UpsertServiceAccountCert")?;
    Ok((signers, ed_pk, x_pk))
}

pub fn verify_revoke_service_account_cert(
    policy: &RollbackMultisigPolicy,
    cert: &RevokeServiceAccountCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.service_id.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RevokeServiceAccountCert requires non-empty service_id, reason, and nonce"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RevokeServiceAccountCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_revoke_service_account_bytes(
        &cert.service_id,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "RevokeServiceAccountCert")
}

pub fn verify_destructive_ddl_cert(
    policy: &RollbackMultisigPolicy,
    cert: &DestructiveDdlCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.sql.trim().is_empty() || cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "DestructiveDdlCert requires non-empty sql, reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "DestructiveDdlCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_destructive_ddl_bytes(
        &cert.sql,
        cert.expected_head_lsn,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "DestructiveDdlCert")
}

pub fn verify_runtime_policy_cert(
    policy: &RollbackMultisigPolicy,
    cert: &RuntimePolicyCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RuntimePolicyCert requires non-empty reason and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RuntimePolicyCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_runtime_policy_bytes(
        cert.epoch,
        &cert.allowed_cors_origins,
        cert.public_rate_limit_rps,
        cert.allow_superadmin_key_reset,
        cert.require_encrypted_payloads,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "RuntimePolicyCert")
}

pub fn verify_rotate_dek_cert(
    policy: &RollbackMultisigPolicy,
    cert: &RotateNodeDekCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RotateNodeDekCert requires non-empty reason and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RotateNodeDekCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_rotate_dek_bytes(
        cert.node_id,
        &cert.new_dek_blake3_hex,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "RotateNodeDekCert")
}

/// Signed `M`-of-`N` superadmin certificate authorizing replacement of a user principal's
/// lost `device` + `recovery` keys (only honored when `allow_superadmin_key_reset == true`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyResetCert {
    pub principal_id: String,
    pub device_key_id: String,
    pub device_pubkey: String,
    pub device_label: String,
    pub device_sig: String,
    pub recovery_key_id: String,
    pub recovery_pubkey: String,
    pub recovery_label: String,
    pub recovery_sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_wrapped_udk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_wrapped_udk: Option<String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    /// Distinct `(operator_pubkey, ed25519_sig_64)` superadmin approvals.
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Computes canonical bytes signed by each superadmin for `POST /admin/v1/keys/reset`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_key_reset_cert_bytes(
    principal_id: &str,
    device_key_id: &str,
    device_pubkey: &str,
    recovery_key_id: &str,
    recovery_pubkey: &str,
    reason: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + reason.len() + nonce.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"KEY_RESET:");
    for part in [
        principal_id,
        device_key_id,
        device_pubkey,
        recovery_key_id,
        recovery_pubkey,
        reason,
        nonce,
    ] {
        let b = part.as_bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf
}

fn default_true_bft() -> bool {
    true
}

/// Returns the isolated cryptographic platform scope (`"<platform>::app::<app_id>"`) used for
/// Per-App `M_app`-of-`N_app` Superadmin PoPs and `RotateSuperadminsCert` inside a virtual-hosted app.
pub fn app_scoped_platform_id(cluster_platform: &str, app_id: &str) -> String {
    format!(
        "{}::app::{}",
        cluster_platform.trim(),
        app_id.trim().to_ascii_lowercase()
    )
}

/// Computes the canonical `Ed25519` Proof-of-Possession bytes signed by each initial or rotated
/// Per-App Superadmin key for `app_id` on `cluster_platform`.
pub fn canonical_app_superadmin_pop_bytes(
    cluster_platform: &str,
    app_id: &str,
    label: &str,
    pubkey_hex: &str,
) -> Vec<u8> {
    let scoped_plat = app_scoped_platform_id(cluster_platform, app_id);
    let lbl = label.trim();
    let pk_low = pubkey_hex.trim().to_ascii_lowercase();
    let mut pop_msg = Vec::with_capacity(144);
    pop_msg.extend_from_slice(SUPERADMIN_POP_DOMAIN_BFT);
    for part in [scoped_plat.as_str(), lbl, pk_low.as_str()] {
        let b = part.as_bytes();
        pop_msg.extend_from_slice(&(b.len() as u32).to_le_bytes());
        pop_msg.extend_from_slice(b);
    }
    pop_msg
}

/// Tier-1 Platform `M_plat`-of-`N_plat` Superadmin certificate deploying an isolated virtual-hosted
/// `.hws` application (`data/apps/<app_id>/`) with PoP-verified `M_app`-of-`N_app` App Superadmins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployHostedAppCert {
    pub platform: String,
    pub app_id: String,
    pub display_name: String,
    pub domains: Vec<String>,
    pub hws_source: String,
    /// Optional primary hosted application `app_id` whose database vault (`HeartwoodDatabase`,
    /// `BlobVault`, and `M`-of-`N` Superadmin policy) this subdomain API attaches to in RAM.
    /// When `None` (default), deploys an isolated database vault (`data/apps/<app_id>/`).
    #[serde(default)]
    pub shared_vault_id: Option<String>,
    /// When `true` (default for external tenants), Platform Superadmins can never override or
    /// replace this app's `M_app`-of-`N_app` App Superadmin keys.
    #[serde(default = "default_true_bft")]
    pub sovereign_governance: bool,
    pub max_rps_quota: Option<u32>,
    #[serde(default)]
    pub allowed_cors_origins: Vec<String>,
    pub app_superadmin_threshold: usize,
    pub app_superadmins: Vec<CertifiedSuperadminSpec>,
    #[serde(default)]
    pub allow_superadmin_key_reset: bool,
    #[serde(default = "default_true_bft")]
    pub require_encrypted_payloads: bool,
    #[serde(default)]
    pub online_rollback_max_events: Option<u64>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostedAppLifecycleOp {
    Suspend,
    Resume,
    UpdateQuotaAndDomains {
        domains: Vec<String>,
        max_rps_quota: Option<u32>,
    },
    RetireAndZeroWipe,
    /// Permitted ONLY when the app was deployed with `sovereign_governance == false`.
    RecoverAppSuperadmins {
        new_threshold: usize,
        new_superadmins: Vec<CertifiedSuperadminSpec>,
    },
}

/// Tier-1 Platform `M_plat`-of-`N_plat` Superadmin infrastructure lifecycle certificate for `app_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedAppLifecycleCert {
    pub platform: String,
    pub app_id: String,
    pub operation: HostedAppLifecycleOp,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Tier-2 Per-App `M_app`-of-`N_app` App Superadmin live zero-downtime `.hws` schema upgrade certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeHostedAppSchemaCert {
    pub app_id: String,
    pub next_schema_epoch: u64,
    pub new_hws_source: String,
    #[serde(default)]
    pub migration_sql: Vec<String>,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

/// Tier-2 Per-App `M_app`-of-`N_app` App Superadmin atomic `BLAKE3` Static Web/WASM Bundle release certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishHostedAppStaticBundleCert {
    pub app_id: String,
    pub bundle: heartwood_storage::StaticWebBundleManifest,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

pub fn canonical_deploy_hosted_app_bytes(cert: &DeployHostedAppCert) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(GOVERNANCE_DOMAIN_TAG);
    h.update(b"DEPLOY_HOSTED_APP_V1\0");
    let app_low = cert.app_id.trim().to_ascii_lowercase();
    for s in [
        cert.platform.trim(),
        app_low.as_str(),
        cert.display_name.trim(),
        cert.reason.as_str(),
        cert.nonce.as_str(),
    ] {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.update(&(cert.domains.len() as u32).to_le_bytes());
    for d in &cert.domains {
        let dl = d.trim().trim_end_matches('.').to_ascii_lowercase();
        h.update(&(dl.len() as u32).to_le_bytes());
        h.update(dl.as_bytes());
    }
    h.update(blake3::hash(cert.hws_source.as_bytes()).as_bytes());
    h.update(&[
        u8::from(cert.sovereign_governance),
        u8::from(cert.max_rps_quota.is_some()),
        u8::from(cert.allow_superadmin_key_reset),
        u8::from(cert.require_encrypted_payloads),
        u8::from(cert.online_rollback_max_events.is_some()),
    ]);
    h.update(&cert.max_rps_quota.unwrap_or(0).to_le_bytes());
    h.update(&cert.online_rollback_max_events.unwrap_or(0).to_le_bytes());
    h.update(&(cert.allowed_cors_origins.len() as u32).to_le_bytes());
    for o in &cert.allowed_cors_origins {
        h.update(&(o.len() as u32).to_le_bytes());
        h.update(o.as_bytes());
    }
    h.update(&(cert.app_superadmin_threshold as u32).to_le_bytes());
    h.update(&(cert.app_superadmins.len() as u32).to_le_bytes());
    for sa in &cert.app_superadmins {
        for p in [&sa.label, &sa.pubkey_hex, &sa.pop_sig_hex] {
            h.update(&(p.len() as u32).to_le_bytes());
            h.update(p.as_bytes());
        }
    }
    if let Some(ref sv) = cert
        .shared_vault_id
        .as_ref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        h.update(b"SHARED_VAULT_V1\0");
        h.update(&(sv.len() as u32).to_le_bytes());
        h.update(sv.as_bytes());
    }
    h.update(&cert.expires_at_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

pub fn canonical_hosted_app_lifecycle_bytes(cert: &HostedAppLifecycleCert) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(GOVERNANCE_DOMAIN_TAG);
    h.update(b"HOSTED_APP_LIFECYCLE_V1\0");
    let app_low = cert.app_id.trim().to_ascii_lowercase();
    for s in [
        cert.platform.trim(),
        app_low.as_str(),
        cert.reason.as_str(),
        cert.nonce.as_str(),
    ] {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    match &cert.operation {
        HostedAppLifecycleOp::Suspend => {
            h.update(b"OP:SUSPEND");
        }
        HostedAppLifecycleOp::Resume => {
            h.update(b"OP:RESUME");
        }
        HostedAppLifecycleOp::RetireAndZeroWipe => {
            h.update(b"OP:RETIRE_AND_WIPE");
        }
        HostedAppLifecycleOp::UpdateQuotaAndDomains {
            domains,
            max_rps_quota,
        } => {
            h.update(b"OP:UPDATE_QUOTA_DOMAINS");
            h.update(&(domains.len() as u32).to_le_bytes());
            for d in domains {
                let dl = d.trim().trim_end_matches('.').to_ascii_lowercase();
                h.update(&(dl.len() as u32).to_le_bytes());
                h.update(dl.as_bytes());
            }
            h.update(&[u8::from(max_rps_quota.is_some())]);
            h.update(&max_rps_quota.unwrap_or(0).to_le_bytes());
        }
        HostedAppLifecycleOp::RecoverAppSuperadmins {
            new_threshold,
            new_superadmins,
        } => {
            h.update(b"OP:RECOVER_APP_SUPERADMINS");
            h.update(&(*new_threshold as u32).to_le_bytes());
            h.update(&(new_superadmins.len() as u32).to_le_bytes());
            for sa in new_superadmins {
                for p in [&sa.label, &sa.pubkey_hex, &sa.pop_sig_hex] {
                    h.update(&(p.len() as u32).to_le_bytes());
                    h.update(p.as_bytes());
                }
            }
        }
    }
    h.update(&cert.expires_at_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

pub fn canonical_upgrade_hosted_app_schema_bytes(cert: &UpgradeHostedAppSchemaCert) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(GOVERNANCE_DOMAIN_TAG);
    h.update(b"UPGRADE_HOSTED_APP_SCHEMA_V1\0");
    let app_low = cert.app_id.trim().to_ascii_lowercase();
    for s in [app_low.as_str(), cert.reason.as_str(), cert.nonce.as_str()] {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.update(&cert.next_schema_epoch.to_le_bytes());
    h.update(blake3::hash(cert.new_hws_source.as_bytes()).as_bytes());
    h.update(&(cert.migration_sql.len() as u32).to_le_bytes());
    for sql in &cert.migration_sql {
        h.update(blake3::hash(sql.as_bytes()).as_bytes());
    }
    h.update(&cert.expires_at_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

pub fn canonical_publish_hosted_app_static_bundle_bytes(
    cert: &PublishHostedAppStaticBundleCert,
) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(GOVERNANCE_DOMAIN_TAG);
    h.update(b"PUBLISH_HOSTED_APP_STATIC_BUNDLE_V1\0");
    let app_low = cert.app_id.trim().to_ascii_lowercase();
    for s in [app_low.as_str(), cert.reason.as_str(), cert.nonce.as_str()] {
        h.update(&(s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }
    h.update(&cert.bundle.release_epoch.to_le_bytes());
    h.update(&(cert.bundle.files.len() as u32).to_le_bytes());
    for (path, entry) in &cert.bundle.files {
        for p in [
            path.as_str(),
            entry.content_type.as_str(),
            entry.blake3_hex.as_str(),
            entry.cache_control.as_str(),
            entry.blob_manifest.blob_id.as_str(),
            entry.blob_manifest.mime_type.as_str(),
        ] {
            h.update(&(p.len() as u32).to_le_bytes());
            h.update(p.as_bytes());
        }
        h.update(&entry.size_bytes.to_le_bytes());
        h.update(&entry.blob_manifest.total_size.to_le_bytes());
        h.update(&(entry.blob_manifest.chunk_hashes.len() as u32).to_le_bytes());
        for ch in &entry.blob_manifest.chunk_hashes {
            h.update(&(ch.len() as u32).to_le_bytes());
            h.update(ch.as_bytes());
        }
    }
    let fb = cert.bundle.spa_fallback_path.as_deref().unwrap_or("");
    h.update(&(fb.len() as u32).to_le_bytes());
    h.update(fb.as_bytes());
    let csp = cert.bundle.content_security_policy.as_deref().unwrap_or("");
    h.update(&(csp.len() as u32).to_le_bytes());
    h.update(csp.as_bytes());
    h.update(&cert.expires_at_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

fn verify_app_superadmin_specs(
    cluster_platform: &str,
    app_id: &str,
    threshold: usize,
    specs: &[CertifiedSuperadminSpec],
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    let n = specs.len();
    if n < 2 || threshold < 2 || threshold > n {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "Hosted app '{app_id}' superadmin policy requires N >= 2 and 2 <= M <= N (got M={threshold}, N={n})"
            ),
        });
    }
    let mut pks = Vec::with_capacity(n);
    let mut labels = Vec::with_capacity(n);
    for sa in specs {
        let lbl = sa.label.trim();
        if lbl.is_empty() || labels.iter().any(|l: &String| l.eq_ignore_ascii_case(lbl)) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("Invalid or duplicate app superadmin label '{lbl}'"),
            });
        }
        labels.push(lbl.to_string());
        let pk = parse_hex_fixed_bft::<32>(&sa.pubkey_hex, "app superadmin pubkey")?;
        if pks.contains(&pk) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("Duplicate app superadmin public key for '{lbl}'"),
            });
        }
        let sig = parse_hex_fixed_bft::<64>(&sa.pop_sig_hex, "app superadmin pop_sig")?;
        let pop_msg =
            canonical_app_superadmin_pop_bytes(cluster_platform, app_id, lbl, &sa.pubkey_hex);
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&pop_msg, &sig)
            .map_err(|_| ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!(
                    "App superadmin '{lbl}' PoP signature verification failed for app '{app_id}'"
                ),
            })?;
        pks.push(pk);
    }
    Ok(pks)
}

pub fn verify_deploy_hosted_app_cert(
    platform_policy: &RollbackMultisigPolicy,
    expected_platform: &str,
    cert: &DeployHostedAppCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, Vec<[u8; 32]>), ConsensusError> {
    let app_low = cert.app_id.trim().to_ascii_lowercase();
    if cert.platform.trim() != expected_platform.trim() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "DeployHostedAppCert platform '{}' does not match cluster platform '{}'",
                cert.platform, expected_platform
            ),
        });
    }
    if app_low.len() < 2
        || app_low.len() > 48
        || app_low.starts_with('_')
        || !app_low
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "Invalid app_id '{}': must be 2..=48 [a-z0-9_-] and not start with '_'",
                cert.app_id
            ),
        });
    }
    if cert.domains.is_empty()
        || cert.hws_source.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "DeployHostedAppCert requires non-empty domains, hws_source, reason, and nonce"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "DeployHostedAppCert is missing expiration or has expired".into(),
        });
    }
    let shared_vault_opt = cert
        .shared_vault_id
        .as_ref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref sv) = shared_vault_opt {
        if sv == &app_low {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!(
                    "shared_vault_id '{sv}' cannot reference app_id '{app_low}' itself; use None for a primary vault"
                ),
            });
        }
    }
    let app_sa_pks = if shared_vault_opt.is_some()
        && cert.app_superadmins.is_empty()
        && cert.app_superadmin_threshold == 0
    {
        // Secondary API attaching to an existing primary vault inherits the vault's M-of-N Superadmin policy.
        Vec::new()
    } else {
        verify_app_superadmin_specs(
            expected_platform,
            &app_low,
            cert.app_superadmin_threshold,
            &cert.app_superadmins,
        )?
    };
    let msg = canonical_deploy_hosted_app_bytes(cert);
    let plat_signers =
        verify_multisig_bytes(platform_policy, &msg, &cert.approvals, "DeployHostedAppCert")?;
    Ok((plat_signers, app_sa_pks))
}

pub fn verify_hosted_app_lifecycle_cert(
    platform_policy: &RollbackMultisigPolicy,
    expected_platform: &str,
    cert: &HostedAppLifecycleCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, Option<Vec<[u8; 32]>>), ConsensusError> {
    if cert.platform.trim() != expected_platform.trim() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "HostedAppLifecycleCert platform '{}' does not match cluster platform '{}'",
                cert.platform, expected_platform
            ),
        });
    }
    if cert.app_id.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "HostedAppLifecycleCert requires non-empty app_id, reason, and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "HostedAppLifecycleCert is missing expiration or has expired".into(),
        });
    }
    let recovered_pks = if let HostedAppLifecycleOp::RecoverAppSuperadmins {
        new_threshold,
        ref new_superadmins,
    } = cert.operation
    {
        let app_low = cert.app_id.trim().to_ascii_lowercase();
        Some(verify_app_superadmin_specs(
            expected_platform,
            &app_low,
            new_threshold,
            new_superadmins,
        )?)
    } else {
        None
    };
    let msg = canonical_hosted_app_lifecycle_bytes(cert);
    let signers = verify_multisig_bytes(
        platform_policy,
        &msg,
        &cert.approvals,
        "HostedAppLifecycleCert",
    )?;
    Ok((signers, recovered_pks))
}

pub fn verify_upgrade_hosted_app_schema_cert(
    app_policy: &RollbackMultisigPolicy,
    expected_app_id: &str,
    cert: &UpgradeHostedAppSchemaCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if !cert
        .app_id
        .trim()
        .eq_ignore_ascii_case(expected_app_id.trim())
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "UpgradeHostedAppSchemaCert app_id '{}' does not match target app '{expected_app_id}'",
                cert.app_id
            ),
        });
    }
    if cert.new_hws_source.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpgradeHostedAppSchemaCert requires non-empty new_hws_source, reason, and nonce"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "UpgradeHostedAppSchemaCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_upgrade_hosted_app_schema_bytes(cert);
    verify_multisig_bytes(
        app_policy,
        &msg,
        &cert.approvals,
        "UpgradeHostedAppSchemaCert",
    )
}

pub fn verify_publish_hosted_app_static_bundle_cert(
    app_policy: &RollbackMultisigPolicy,
    expected_app_id: &str,
    cert: &PublishHostedAppStaticBundleCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if !cert
        .app_id
        .trim()
        .eq_ignore_ascii_case(expected_app_id.trim())
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "PublishHostedAppStaticBundleCert app_id '{}' does not match target app '{expected_app_id}'",
                cert.app_id
            ),
        });
    }
    if cert.bundle.files.is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
    {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "PublishHostedAppStaticBundleCert requires >= 1 static file, reason, and nonce"
                .into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "PublishHostedAppStaticBundleCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_publish_hosted_app_static_bundle_bytes(cert);
    verify_multisig_bytes(
        app_policy,
        &msg,
        &cert.approvals,
        "PublishHostedAppStaticBundleCert",
    )
}

/// Shared `M`-of-`N` verifier requiring `threshold >= 2` distinct authorized superadmins.
pub fn verify_multisig_bytes(
    policy: &RollbackMultisigPolicy,
    msg: &[u8],
    approvals: &[([u8; 32], Vec<u8>)],
    context: &str,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    let mut distinct_ops: Vec<[u8; 32]> = Vec::new();
    for pk in &policy.operator_pubkeys {
        if !distinct_ops.contains(pk) {
            distinct_ops.push(*pk);
        }
    }
    if policy.threshold < 2 || distinct_ops.len() < 2 {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "{context}: multisig policy requires threshold >= 2 distinct operators (single-superadmin power is prohibited)"
            ),
        });
    }
    if policy.threshold > distinct_ops.len() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "{context}: invalid threshold {} > {} distinct operators",
                policy.threshold,
                distinct_ops.len()
            ),
        });
    }
    let mut verified_signers: Vec<[u8; 32]> = Vec::new();
    for (pk, sig) in approvals {
        if !distinct_ops.contains(pk) {
            return Err(ConsensusError::InvalidVertex {
                author: 0,
                round: 0,
                reason: format!("{context}: signature from unauthorized operator key"),
            });
        }
        if verified_signers.contains(pk) {
            continue;
        }
        let verifier = UnparsedPublicKey::new(&ED25519, pk);
        verifier.verify(msg, sig).map_err(|_| ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!("{context}: operator Ed25519 signature verification failed"),
        })?;
        verified_signers.push(*pk);
    }
    if verified_signers.len() < policy.threshold {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "{context}: insufficient approvals (got {}, need {} of {})",
                verified_signers.len(),
                policy.threshold,
                distinct_ops.len()
            ),
        });
    }
    Ok(verified_signers)
}

pub fn encode_multisig_approvals(approvals: &[([u8; 32], Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 * approvals.len());
    out.extend_from_slice(MULTISIG_APPROVALS_MAGIC);
    out.extend_from_slice(&serde_json::to_vec(approvals).unwrap_or_default());
    out
}

pub fn decode_multisig_approvals(raw: &[u8]) -> Result<Vec<([u8; 32], Vec<u8>)>, ConsensusError> {
    let Some(body) = raw.strip_prefix(MULTISIG_APPROVALS_MAGIC) else {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "Expected HWMS1 multisig approval bundle (single-key governance sig rejected)"
                .into(),
        });
    };
    serde_json::from_slice(body).map_err(|e| ConsensusError::InvalidVertex {
        author: 0,
        round: 0,
        reason: format!("Invalid HWMS1 multisig approval payload: {e}"),
    })
}

/// Verifies an `M`-of-`N` `KeyResetCert` against `policy` and deterministic `now_ms`.
pub fn verify_key_reset_cert(
    policy: &RollbackMultisigPolicy,
    cert: &KeyResetCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "KeyResetCert requires non-empty reason and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "KeyResetCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_key_reset_cert_bytes(
        &cert.principal_id,
        &cert.device_key_id,
        &cert.device_pubkey,
        &cert.recovery_key_id,
        &cert.recovery_pubkey,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "KeyResetCert")
}

/// Verifies an `m`-of-`n` `RollbackCert` against `policy` and `now_ms`.
/// Returns the deduplicated list of verified operator public keys.
pub fn verify_rollback_cert(
    policy: &RollbackMultisigPolicy,
    cert: &RollbackCert,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, ConsensusError> {
    if cert.reason.trim().is_empty() || cert.nonce.trim().is_empty() {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RollbackCert requires non-empty reason and nonce".into(),
        });
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: "RollbackCert is missing expiration or has expired".into(),
        });
    }
    let msg = canonical_rollback_cert_bytes(
        cert.target_lsn,
        cert.expected_head_lsn,
        &cert.reason,
        &cert.nonce,
        cert.expires_at_ms,
    );
    verify_multisig_bytes(policy, &msg, &cert.approvals, "RollbackCert")
}

/// Offline / administrator `Ed25519` governance root keypair required to authorize cluster roster
/// mutations (`UpsertPeer` / `RemovePeer`) and `m`-of-`n` rollbacks (`RollbackToLsn`).
pub struct GovernanceAuthority {
    seed: [u8; 32],
    keypair: Ed25519KeyPair,
    pubkey: [u8; 32],
}

impl GovernanceAuthority {
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Result<Self, ConsensusError> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|e| {
            ConsensusError::Serialization(format!("Invalid governance Ed25519 seed: {e}"))
        })?;
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(keypair.public_key().as_ref());
        Ok(Self {
            seed: *seed,
            keypair,
            pubkey,
        })
    }

    pub fn generate() -> Result<Self, ConsensusError> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).map_err(|_| {
            ConsensusError::Serialization("OS CSPRNG failed generating governance seed".into())
        })?;
        Self::from_seed_bytes(&seed)
    }

    pub fn load_from_keyfile(path: impl AsRef<Path>) -> Result<Self, ConsensusError> {
        let seed = read_seed_file_32(path.as_ref())?;
        Self::from_seed_bytes(&seed)
    }

    pub fn load_or_generate_keyfile(path: impl AsRef<Path>) -> Result<Self, ConsensusError> {
        let path = path.as_ref();
        if path.exists() {
            return Self::load_from_keyfile(path);
        }
        let auth = Self::generate()?;
        write_secret_seed_file_32(path, &auth.seed)?;
        Ok(auth)
    }

    pub fn seed_bytes(&self) -> [u8; 32] {
        self.seed
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pubkey
    }

    pub fn sign_bytes(&self, msg: &[u8]) -> Vec<u8> {
        self.keypair.sign(msg).as_ref().to_vec()
    }

    pub fn sign_upsert_peer(&self, peer: &PeerNode) -> Vec<u8> {
        let msg = canonical_upsert_peer_gov_bytes(peer);
        self.keypair.sign(&msg).as_ref().to_vec()
    }

    pub fn sign_remove_peer(&self, node_id: u64) -> Vec<u8> {
        let msg = canonical_remove_peer_gov_bytes(node_id);
        self.keypair.sign(&msg).as_ref().to_vec()
    }

    pub fn sign_rollback_cert(
        &self,
        target_lsn: u64,
        expected_head_lsn: u64,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_rollback_cert_bytes(
            target_lsn,
            expected_head_lsn,
            reason,
            nonce,
            expires_at_ms,
        );
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_upsert_peer_approval(&self, peer: &PeerNode) -> ([u8; 32], Vec<u8>) {
        (self.pubkey, self.sign_upsert_peer(peer))
    }

    pub fn sign_remove_peer_approval(&self, node_id: u64) -> ([u8; 32], Vec<u8>) {
        (self.pubkey, self.sign_remove_peer(node_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_rotate_superadmins_cert(
        &self,
        epoch: u64,
        platform: &str,
        new_threshold: usize,
        new_superadmins: &[CertifiedSuperadminSpec],
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_rotate_superadmins_bytes(
            epoch,
            platform,
            new_threshold,
            new_superadmins,
            reason,
            nonce,
            expires_at_ms,
        );
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_account_freeze_cert(
        &self,
        principal_id: &str,
        freeze: bool,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_account_freeze_bytes(principal_id, freeze, reason, nonce, expires_at_ms);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_destructive_ddl_cert(
        &self,
        sql: &str,
        expected_head_lsn: u64,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg =
            canonical_destructive_ddl_bytes(sql, expected_head_lsn, reason, nonce, expires_at_ms);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_runtime_policy_cert(
        &self,
        epoch: u64,
        allowed_cors_origins: &[String],
        public_rate_limit_rps: Option<u32>,
        allow_superadmin_key_reset: bool,
        require_encrypted_payloads: bool,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_runtime_policy_bytes(
            epoch,
            allowed_cors_origins,
            public_rate_limit_rps,
            allow_superadmin_key_reset,
            require_encrypted_payloads,
            reason,
            nonce,
            expires_at_ms,
        );
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_rotate_dek_cert(
        &self,
        node_id: u64,
        new_dek_blake3_hex: &str,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg =
            canonical_rotate_dek_bytes(node_id, new_dek_blake3_hex, reason, nonce, expires_at_ms);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_upsert_admin_role_cert(&self, cert: &UpsertAdminRoleCert) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_upsert_admin_role_bytes(cert);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_upsert_admin_account_cert(
        &self,
        cert: &UpsertAdminAccountCert,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_upsert_admin_account_bytes(cert);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn sign_revoke_admin_account_cert(
        &self,
        admin_id: &str,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_revoke_admin_account_bytes(admin_id, reason, nonce, expires_at_ms);
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_key_reset_cert(
        &self,
        principal_id: &str,
        device_key_id: &str,
        device_pubkey: &str,
        recovery_key_id: &str,
        recovery_pubkey: &str,
        reason: &str,
        nonce: &str,
        expires_at_ms: u64,
    ) -> ([u8; 32], Vec<u8>) {
        let msg = canonical_key_reset_cert_bytes(
            principal_id,
            device_key_id,
            device_pubkey,
            recovery_key_id,
            recovery_pubkey,
            reason,
            nonce,
            expires_at_ms,
        );
        (self.pubkey, self.keypair.sign(&msg).as_ref().to_vec())
    }

    pub fn verify_upsert_peer_auth(
        admin_pubkey: Option<&[u8; 32]>,
        multisig_policy: Option<&RollbackMultisigPolicy>,
        peer: &PeerNode,
        sig: &[u8],
    ) -> Result<(), ConsensusError> {
        if let Some(policy) = multisig_policy {
            let approvals = decode_multisig_approvals(sig)?;
            let msg = canonical_upsert_peer_gov_bytes(peer);
            verify_multisig_bytes(policy, &msg, &approvals, "UpsertPeer")?;
            return Ok(());
        }
        if let Some(pk) = admin_pubkey {
            return Self::verify_upsert_peer_sig(pk, peer, sig);
        }
        Ok(())
    }

    pub fn verify_remove_peer_auth(
        admin_pubkey: Option<&[u8; 32]>,
        multisig_policy: Option<&RollbackMultisigPolicy>,
        node_id: u64,
        sig: &[u8],
    ) -> Result<(), ConsensusError> {
        if let Some(policy) = multisig_policy {
            let approvals = decode_multisig_approvals(sig)?;
            let msg = canonical_remove_peer_gov_bytes(node_id);
            verify_multisig_bytes(policy, &msg, &approvals, "RemovePeer")?;
            return Ok(());
        }
        if let Some(pk) = admin_pubkey {
            return Self::verify_remove_peer_sig(pk, node_id, sig);
        }
        Ok(())
    }

    pub fn verify_upsert_peer_sig(
        admin_pubkey: &[u8; 32],
        peer: &PeerNode,
        sig: &[u8],
    ) -> Result<(), ConsensusError> {
        let msg = canonical_upsert_peer_gov_bytes(peer);
        let verifier = UnparsedPublicKey::new(&ED25519, admin_pubkey);
        verifier.verify(&msg, sig).map_err(|_| ConsensusError::InvalidVertex {
            author: peer.node_id,
            round: 0,
            reason: format!(
                "Invalid or missing GovernanceAuthority Ed25519 signature for UpsertPeer(node={})",
                peer.node_id
            ),
        })
    }

    pub fn verify_remove_peer_sig(
        admin_pubkey: &[u8; 32],
        node_id: u64,
        sig: &[u8],
    ) -> Result<(), ConsensusError> {
        let msg = canonical_remove_peer_gov_bytes(node_id);
        let verifier = UnparsedPublicKey::new(&ED25519, admin_pubkey);
        verifier.verify(&msg, sig).map_err(|_| ConsensusError::InvalidVertex {
            author: node_id,
            round: 0,
            reason: format!(
                "Invalid or missing GovernanceAuthority Ed25519 signature for RemovePeer(node={node_id})"
            ),
        })
    }
}

fn canonical_upsert_peer_gov_bytes(peer: &PeerNode) -> Vec<u8> {
    let mut buf = Vec::with_capacity(144 + peer.failure_domain.len());
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"UPSERT_PEER:");
    buf.extend_from_slice(&peer.node_id.to_le_bytes());
    buf.extend_from_slice(&(peer.mesh_addr.len() as u32).to_le_bytes());
    buf.extend_from_slice(peer.mesh_addr.as_bytes());
    buf.extend_from_slice(&(peer.http_addr.len() as u32).to_le_bytes());
    buf.extend_from_slice(peer.http_addr.as_bytes());
    buf.extend_from_slice(&peer.ed25519_pubkey);
    buf.extend_from_slice(&(peer.failure_domain.len() as u32).to_le_bytes());
    buf.extend_from_slice(peer.failure_domain.as_bytes());
    buf
}

/// Enforces the BFT Multi-Provider / Failure-Domain Isolation invariant:
/// - Requires BFT mode (`N >= 4`, `f = (N - 1) / 3 >= 1`).
/// - Every validator must declare a non-empty `failure_domain` (cloud/host provider).
/// - No single provider/failure domain may hold `> f` validators (so in a 5-node `f = 1, Q = 4`
///   cluster, every single validator MUST reside in a distinct provider — max 1 per provider!).
pub fn validate_multi_provider_diversity(members: &[PeerNode]) -> Result<(), ConsensusError> {
    let qp = QuorumPolicy::compute(members.len());
    if !qp.bft_mode || qp.max_faults == 0 {
        return Err(ConsensusError::InvalidVertex {
            author: 0,
            round: 0,
            reason: format!(
                "Multi-provider BFT isolation requires >= 4 validators (f >= 1), got N={}",
                members.len()
            ),
        });
    }
    let mut by_domain: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for m in members {
        let dom = m.failure_domain.trim().to_ascii_lowercase();
        if dom.is_empty() {
            return Err(ConsensusError::InvalidVertex {
                author: m.node_id,
                round: 0,
                reason: format!(
                    "Multi-provider isolation violation: validator node {} has an empty failure_domain (provider)",
                    m.node_id
                ),
            });
        }
        by_domain.entry(dom).or_default().push(m.node_id);
    }
    for (dom, node_ids) in &by_domain {
        if node_ids.len() > qp.max_faults {
            return Err(ConsensusError::InvalidVertex {
                author: node_ids[0],
                round: 0,
                reason: format!(
                    "Multi-provider isolation violation: provider '{}' holds {} validators {:?}, exceeding BFT max_faults f={} for N={} (max {} validator(s) allowed per provider)",
                    dom,
                    node_ids.len(),
                    node_ids,
                    qp.max_faults,
                    qp.total_nodes,
                    qp.max_faults
                ),
            });
        }
    }
    Ok(())
}

fn canonical_remove_peer_gov_bytes(node_id: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(GOVERNANCE_DOMAIN_TAG);
    buf.extend_from_slice(b"REMOVE_PEER:");
    buf.extend_from_slice(&node_id.to_le_bytes());
    buf
}

fn read_seed_file_32(path: &Path) -> Result<[u8; 32], ConsensusError> {
    let raw = std::fs::read(path)?;
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    let trimmed = std::str::from_utf8(&raw)
        .map_err(|_| {
            ConsensusError::Serialization(format!(
                "Expected 32 raw bytes or 64-char hex seed in {}",
                path.display()
            ))
        })?
        .trim();
    if trimmed.len() == 64 {
        let mut seed = [0u8; 32];
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
                ConsensusError::Serialization(format!(
                    "Invalid hex digit in Ed25519 seed file {}",
                    path.display()
                ))
            })?;
        }
        return Ok(seed);
    }
    Err(ConsensusError::Serialization(format!(
        "Invalid Ed25519 keyfile length {} in {} (expected 32 bytes or 64 hex chars)",
        raw.len(),
        path.display()
    )))
}

fn write_secret_seed_file_32(path: &Path, seed: &[u8; 32]) -> Result<(), ConsensusError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(seed)?;
    file.sync_all()?;
    Ok(())
}

/// Consensus-replicated BFT governance & slashing events committed deterministically in DAG waves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GovernanceEvent {
    SlashEquivocator(EquivocationProof),
    UpsertPeer {
        peer: PeerNode,
        #[serde(default)]
        admin_sig: Vec<u8>,
    },
    RemovePeer {
        node_id: u64,
        #[serde(default)]
        admin_sig: Vec<u8>,
    },
}

/// Signed `Mysticeti-BFT` Causal DAG Vertex proposed concurrently by every active peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagVertex {
    pub round: u64,
    pub author: u64,
    pub hlc_ts: u64,
    pub parents: Vec<VertexId>,
    pub txs: Vec<StateMachineCmd>,
    #[serde(default)]
    pub governance: Vec<GovernanceEvent>,
    pub digest: [u8; 32],
    pub signature: Vec<u8>,
}

impl DagVertex {
    pub fn new_signed(
        identity: &NodeSigningIdentity,
        round: u64,
        hlc_ts: u64,
        parents: Vec<VertexId>,
        txs: Vec<StateMachineCmd>,
    ) -> Self {
        Self::new_signed_with_governance(identity, round, hlc_ts, parents, txs, Vec::new())
    }

    pub fn new_signed_with_governance(
        identity: &NodeSigningIdentity,
        round: u64,
        hlc_ts: u64,
        mut parents: Vec<VertexId>,
        txs: Vec<StateMachineCmd>,
        governance: Vec<GovernanceEvent>,
    ) -> Self {
        parents.sort();
        parents.dedup();
        let digest = compute_vertex_digest_with_governance(
            round,
            identity.node_id(),
            hlc_ts,
            &parents,
            &txs,
            &governance,
        );
        let signature = identity.sign_digest(&digest);
        Self {
            round,
            author: identity.node_id(),
            hlc_ts,
            parents,
            txs,
            governance,
            digest,
            signature,
        }
    }

    pub fn id(&self) -> VertexId {
        VertexId {
            round: self.round,
            author: self.author,
            digest: self.digest,
        }
    }

    /// Cryptographically verifies `BLAKE3` causal content digest AND `Ed25519` author signature.
    pub fn verify_crypto(&self, expected_pubkey: &[u8; 32]) -> Result<(), ConsensusError> {
        let expected_digest = compute_vertex_digest_with_governance(
            self.round,
            self.author,
            self.hlc_ts,
            &self.parents,
            &self.txs,
            &self.governance,
        );
        if expected_digest != self.digest {
            return Err(ConsensusError::ByzantineSignatureInvalid {
                author: self.author,
                round: self.round,
            });
        }

        let mut msg = Vec::with_capacity(SIGNING_DOMAIN_TAG.len() + 32);
        msg.extend_from_slice(SIGNING_DOMAIN_TAG);
        msg.extend_from_slice(&self.digest);

        let verifier = UnparsedPublicKey::new(&ED25519, expected_pubkey);
        verifier.verify(&msg, &self.signature).map_err(|_| {
            ConsensusError::ByzantineSignatureInvalid {
                author: self.author,
                round: self.round,
            }
        })
    }

    /// Compact zero-JSON binary wire & WAL encoding (`DWBV` format: `320` bytes for 4-parent witness/vote/cert vertices).
    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.parents.len() * 48 + self.txs.len() * 160);
        out.extend_from_slice(&WIRE_VERTEX_MAGIC);
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(&self.author.to_le_bytes());
        out.extend_from_slice(&self.hlc_ts.to_le_bytes());
        out.extend_from_slice(&(self.parents.len() as u32).to_le_bytes());
        for p in &self.parents {
            out.extend_from_slice(&p.round.to_le_bytes());
            out.extend_from_slice(&p.author.to_le_bytes());
            out.extend_from_slice(&p.digest);
        }

        out.extend_from_slice(&(self.txs.len() as u32).to_le_bytes());
        for cmd in &self.txs {
            write_len_bytes(&mut out, cmd.idempotency_key.as_bytes());
            match &cmd.payload {
                CmdPayload::SqlMutation {
                    sql,
                    params,
                    base_read_lsn,
                } if sql_params_are_scalar_binary(params) => {
                    out.push(0x01);
                    write_len_bytes(&mut out, sql.as_bytes());
                    match base_read_lsn {
                        None => out.push(0),
                        Some(lsn) => {
                            out.push(1);
                            out.extend_from_slice(&lsn.to_le_bytes());
                        }
                    }
                    out.extend_from_slice(&(params.positional.len() as u32).to_le_bytes());
                    for v in &params.positional {
                        encode_scalar_value(&mut out, v);
                    }
                    out.extend_from_slice(&(params.named.len() as u32).to_le_bytes());
                    for (k, v) in &params.named {
                        write_len_bytes(&mut out, k.as_bytes());
                        encode_scalar_value(&mut out, v);
                    }
                }
                other => {
                    out.push(0x02);
                    let json_b = serde_json::to_vec(other).unwrap_or_default();
                    write_len_bytes(&mut out, &json_b);
                }
            }
        }

        if self.governance.is_empty() {
            out.extend_from_slice(&0u32.to_le_bytes());
        } else {
            let gov_b = serde_json::to_vec(&self.governance).unwrap_or_default();
            out.extend_from_slice(&(gov_b.len() as u32).to_le_bytes());
            out.extend_from_slice(&gov_b);
        }

        out.extend_from_slice(&self.digest);
        write_len_bytes(&mut out, &self.signature);
        out
    }

    pub fn decode_wire(raw: &[u8]) -> Result<Self, ConsensusError> {
        if raw.len() >= 4 && raw[0..4] == WIRE_VERTEX_MAGIC {
            let mut r = BinCursor { buf: raw, pos: 4 };
            let round = r.read_u64()?;
            let author = r.read_u64()?;
            let hlc_ts = r.read_u64()?;
            let parent_cnt = r.read_u32()? as usize;
            let mut parents = Vec::with_capacity(parent_cnt.min(256));
            for _ in 0..parent_cnt {
                let pr = r.read_u64()?;
                let pa = r.read_u64()?;
                let pd = r.read_fixed_32()?;
                parents.push(VertexId {
                    round: pr,
                    author: pa,
                    digest: pd,
                });
            }

            let tx_cnt = r.read_u32()? as usize;
            let mut txs = Vec::with_capacity(tx_cnt.min(1024));
            for _ in 0..tx_cnt {
                let idempotency_key = r.read_str()?.to_owned();
                let tag = r.read_u8()?;
                let payload = match tag {
                    0x01 => {
                        let sql = r.read_str()?.to_owned();
                        let base_read_lsn = match r.read_u8()? {
                            0 => None,
                            1 => Some(r.read_u64()?),
                            _ => {
                                return Err(ConsensusError::Serialization(
                                    "Invalid base_read_lsn tag in DWBV".into(),
                                ));
                            }
                        };
                        let pos_cnt = r.read_u32()? as usize;
                        let mut positional = Vec::with_capacity(pos_cnt.min(256));
                        for _ in 0..pos_cnt {
                            positional.push(decode_scalar_value(&mut r)?);
                        }
                        let named_cnt = r.read_u32()? as usize;
                        let mut named = BTreeMap::new();
                        for _ in 0..named_cnt {
                            let k = r.read_str()?.to_owned();
                            let v = decode_scalar_value(&mut r)?;
                            named.insert(k, v);
                        }
                        CmdPayload::SqlMutation {
                            sql,
                            params: SqlParams { positional, named },
                            base_read_lsn,
                        }
                    }
                    0x02 => {
                        let json_slice = r.read_len_slice()?;
                        serde_json::from_slice(json_slice)
                            .map_err(|e| ConsensusError::Serialization(e.to_string()))?
                    }
                    other => {
                        return Err(ConsensusError::Serialization(format!(
                            "Unknown DWBV payload tag {other:#x}"
                        )));
                    }
                };
                txs.push(StateMachineCmd {
                    idempotency_key,
                    payload,
                });
            }

            let gov_byte_len = r.read_u32()? as usize;
            let governance = if gov_byte_len == 0 {
                Vec::new()
            } else {
                let gov_slice = r.read_exact(gov_byte_len)?;
                serde_json::from_slice(gov_slice)
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?
            };

            let digest = r.read_fixed_32()?;
            let signature = r.read_len_slice()?.to_vec();

            Ok(Self {
                round,
                author,
                hlc_ts,
                parents,
                txs,
                governance,
                digest,
                signature,
            })
        } else {
            serde_json::from_slice(raw).map_err(|e| ConsensusError::Serialization(e.to_string()))
        }
    }

    /// Encodes 1 or more vertices in topological order into a single gRPC payload (`DWBV` or `DWBB`).
    pub fn encode_wire_batch(vertices: &[Self]) -> Vec<u8> {
        if vertices.len() == 1 {
            return vertices[0].encode_wire();
        }
        let mut out = Vec::with_capacity(8 + vertices.len() * 360);
        out.extend_from_slice(&WIRE_BATCH_MAGIC);
        out.extend_from_slice(&(vertices.len() as u32).to_le_bytes());
        for v in vertices {
            let enc = v.encode_wire();
            write_len_bytes(&mut out, &enc);
        }
        out
    }

    /// Decodes a single vertex (`DWBV` or JSON) or a multi-vertex topological bundle (`DWBB`).
    pub fn decode_wire_batch(raw: &[u8]) -> Result<Vec<Self>, ConsensusError> {
        if raw.len() >= 8 && raw[0..4] == WIRE_BATCH_MAGIC {
            let mut r = BinCursor { buf: raw, pos: 4 };
            let count = r.read_u32()? as usize;
            let mut out = Vec::with_capacity(count.min(256));
            for _ in 0..count {
                let item_slice = r.read_len_slice()?;
                out.push(Self::decode_wire(item_slice)?);
            }
            Ok(out)
        } else {
            Ok(vec![Self::decode_wire(raw)?])
        }
    }
}

pub fn compute_vertex_digest(
    round: u64,
    author: u64,
    hlc_ts: u64,
    parents: &[VertexId],
    txs: &[StateMachineCmd],
) -> [u8; 32] {
    compute_vertex_digest_with_governance(round, author, hlc_ts, parents, txs, &[])
}

pub fn compute_vertex_digest_with_governance(
    round: u64,
    author: u64,
    hlc_ts: u64,
    parents: &[VertexId],
    txs: &[StateMachineCmd],
    governance: &[GovernanceEvent],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"HW_DAG_VERTEX_V3");
    h.update(&round.to_le_bytes());
    h.update(&author.to_le_bytes());
    h.update(&hlc_ts.to_le_bytes());
    h.update(&(parents.len() as u32).to_le_bytes());
    for p in parents {
        h.update(&p.round.to_le_bytes());
        h.update(&p.author.to_le_bytes());
        h.update(&p.digest);
    }
    h.update(&(txs.len() as u32).to_le_bytes());
    for cmd in txs {
        h.update(&(cmd.idempotency_key.len() as u32).to_le_bytes());
        h.update(cmd.idempotency_key.as_bytes());
        match &cmd.payload {
            CmdPayload::SqlMutation {
                sql,
                params,
                base_read_lsn,
            } if sql_params_are_scalar_binary(params) => {
                h.update(&[0x01]);
                h.update(&(sql.len() as u32).to_le_bytes());
                h.update(sql.as_bytes());
                match base_read_lsn {
                    None => {
                        h.update(&[0]);
                    }
                    Some(lsn) => {
                        h.update(&[1]);
                        h.update(&lsn.to_le_bytes());
                    }
                }
                h.update(&(params.positional.len() as u32).to_le_bytes());
                for v in &params.positional {
                    hash_scalar_value(&mut h, v);
                }
                h.update(&(params.named.len() as u32).to_le_bytes());
                for (k, v) in &params.named {
                    h.update(&(k.len() as u32).to_le_bytes());
                    h.update(k.as_bytes());
                    hash_scalar_value(&mut h, v);
                }
            }
            other => {
                h.update(&[0x02]);
                let tx_bytes = serde_json::to_vec(other).unwrap_or_default();
                h.update(&(tx_bytes.len() as u32).to_le_bytes());
                h.update(&tx_bytes);
            }
        }
    }
    if !governance.is_empty() {
        let gov_bytes = serde_json::to_vec(governance).unwrap_or_default();
        h.update(b"GOV:");
        h.update(&(gov_bytes.len() as u64).to_le_bytes());
        h.update(&gov_bytes);
    }
    *h.finalize().as_bytes()
}

#[inline]
fn value_is_scalar_binary(v: &Value) -> bool {
    !matches!(v, Value::Blob(_) | Value::JsonDoc(_))
}

#[inline]
fn sql_params_are_scalar_binary(p: &SqlParams) -> bool {
    p.positional.iter().all(value_is_scalar_binary)
        && p.named.values().all(value_is_scalar_binary)
}

#[inline]
fn write_len_bytes(out: &mut Vec<u8>, slice: &[u8]) {
    out.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    out.extend_from_slice(slice);
}

fn encode_scalar_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.push(0),
        Value::Bool(b) => {
            out.push(1);
            out.push(u8::from(*b));
        }
        Value::BigInt(n) => {
            out.push(2);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Ledger(n) => {
            out.push(3);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Double(f) => {
            out.push(4);
            out.extend_from_slice(&f.to_le_bytes());
        }
        Value::Timestamp(ts) => {
            out.push(5);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        Value::Uuid(u) => {
            out.push(6);
            out.extend_from_slice(u.as_bytes());
        }
        Value::Text(s) => {
            out.push(7);
            write_len_bytes(out, s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(8);
            write_len_bytes(out, b);
        }
        Value::Blob(_) | Value::JsonDoc(_) => unreachable!("filtered by sql_params_are_scalar_binary"),
    }
}

fn hash_scalar_value(h: &mut blake3::Hasher, v: &Value) {
    match v {
        Value::Null => {
            h.update(&[0]);
        }
        Value::Bool(b) => {
            h.update(&[1, u8::from(*b)]);
        }
        Value::BigInt(n) => {
            h.update(&[2]);
            h.update(&n.to_le_bytes());
        }
        Value::Ledger(n) => {
            h.update(&[3]);
            h.update(&n.to_le_bytes());
        }
        Value::Double(f) => {
            h.update(&[4]);
            h.update(&f.to_le_bytes());
        }
        Value::Timestamp(ts) => {
            h.update(&[5]);
            h.update(&ts.to_le_bytes());
        }
        Value::Uuid(u) => {
            h.update(&[6]);
            h.update(u.as_bytes());
        }
        Value::Text(s) => {
            h.update(&[7]);
            h.update(&(s.len() as u32).to_le_bytes());
            h.update(s.as_bytes());
        }
        Value::Bytes(b) => {
            h.update(&[8]);
            h.update(&(b.len() as u32).to_le_bytes());
            h.update(b);
        }
        Value::Blob(_) | Value::JsonDoc(_) => unreachable!(),
    }
}

struct BinCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinCursor<'a> {
    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ConsensusError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ConsensusError::Serialization("DWBV cursor overflow".into()))?;
        if end > self.buf.len() {
            return Err(ConsensusError::Serialization(
                "Unexpected EOF decoding DWBV vertex".into(),
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, ConsensusError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, ConsensusError> {
        Ok(u32::from_le_bytes(self.read_exact(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, ConsensusError> {
        Ok(u64::from_le_bytes(self.read_exact(8)?.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> Result<i64, ConsensusError> {
        Ok(i64::from_le_bytes(self.read_exact(8)?.try_into().unwrap()))
    }

    fn read_i128(&mut self) -> Result<i128, ConsensusError> {
        Ok(i128::from_le_bytes(self.read_exact(16)?.try_into().unwrap()))
    }

    fn read_fixed_16(&mut self) -> Result<[u8; 16], ConsensusError> {
        Ok(self.read_exact(16)?.try_into().unwrap())
    }

    fn read_fixed_32(&mut self) -> Result<[u8; 32], ConsensusError> {
        Ok(self.read_exact(32)?.try_into().unwrap())
    }

    fn read_len_slice(&mut self) -> Result<&'a [u8], ConsensusError> {
        let len = self.read_u32()? as usize;
        self.read_exact(len)
    }

    fn read_str(&mut self) -> Result<&'a str, ConsensusError> {
        let s = self.read_len_slice()?;
        std::str::from_utf8(s).map_err(|e| ConsensusError::Serialization(e.to_string()))
    }
}

fn decode_scalar_value(r: &mut BinCursor<'_>) -> Result<Value, ConsensusError> {
    match r.read_u8()? {
        0 => Ok(Value::Null),
        1 => Ok(Value::Bool(r.read_u8()? != 0)),
        2 => Ok(Value::BigInt(r.read_i64()?)),
        3 => Ok(Value::Ledger(r.read_i128()?)),
        4 => Ok(Value::Double(f64::from_le_bytes(
            r.read_exact(8)?.try_into().unwrap(),
        ))),
        5 => Ok(Value::Timestamp(r.read_i64()?)),
        6 => Ok(Value::Uuid(Uuid::from_bytes(r.read_fixed_16()?))),
        7 => Ok(Value::Text(r.read_str()?.to_owned())),
        8 => Ok(Value::Bytes(r.read_len_slice()?.to_vec())),
        other => Err(ConsensusError::Serialization(format!(
            "Invalid DWBV Value tag {other}"
        ))),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DagPersistentMeta {
    pub next_undecided_round: u64,
    #[serde(default)]
    pub next_undecided_slot: u32,
    pub committed_wave_lsn: u64,
    pub members: Vec<PeerNode>,
    #[serde(default)]
    pub pruned_through_round: u64,
    #[serde(default)]
    pub quarantined_nodes: Vec<u64>,
    #[serde(default)]
    pub committed_round_anchors: Vec<VertexId>,
}

/// Zero-allocation 69-byte wave commit cursor appended inline to `dag.wal` (`DWCM` frame),
/// eliminating per-wave `dag_meta.json.tmp` inode creation and APFS directory `rename` locks!
#[derive(Debug, Clone, Copy)]
pub struct DagCommitCursor {
    pub next_undecided_round: u64,
    pub next_undecided_slot: u32,
    pub committed_wave_lsn: u64,
    pub anchor_vid: Option<VertexId>,
}

/// Crash-safe CRC32-framed append-only WAL for signed `DagVertex` records and `DWCM` commit cursors,
/// featuring lock-free OS append decoupling + group-commit `fdatasync` coalescing when `sync_on_append == true`.
pub struct DagWalStore {
    dir: PathBuf,
    wal_file: Mutex<(File, u64)>,
    sync_file: Mutex<File>,
    flushed_to_os_pos: AtomicU64,
    synced_to_disk_pos: AtomicU64,
    sync_on_append: bool,
    disk_cipher: RwLock<Option<Arc<PageDiskCipher>>>,
}

fn build_dag_wal_cipher(dek: [u8; 32]) -> Arc<PageDiskCipher> {
    let derived = blake3::derive_key("heartwood-v3-dag-wal-at-rest-chacha20poly1305", &dek);
    Arc::new(PageDiskCipher::new(derived))
}

impl DagWalStore {
    pub fn open(
        dir: impl AsRef<Path>,
        sync_on_append: bool,
    ) -> Result<(Self, DagPersistentMeta, Vec<DagVertex>), ConsensusError> {
        Self::open_with_applied_lsn(dir, sync_on_append, None)
    }

    pub fn open_with_applied_lsn(
        dir: impl AsRef<Path>,
        sync_on_append: bool,
        max_applied_lsn: Option<u64>,
    ) -> Result<(Self, DagPersistentMeta, Vec<DagVertex>), ConsensusError> {
        Self::open_with_options(dir, sync_on_append, max_applied_lsn, None)
    }

    pub fn open_with_options(
        dir: impl AsRef<Path>,
        sync_on_append: bool,
        max_applied_lsn: Option<u64>,
        disk_dek: Option<[u8; 32]>,
    ) -> Result<(Self, DagPersistentMeta, Vec<DagVertex>), ConsensusError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let cipher_opt = disk_dek.map(build_dag_wal_cipher);

        let meta_path = dir.join("dag_meta.json");
        let mut meta: DagPersistentMeta = if meta_path.exists() {
            let bytes = std::fs::read(&meta_path)?;
            if bytes.starts_with(&ENCRYPTED_DAG_META_MAGIC) {
                let Some(ref c) = cipher_opt else {
                    return Err(ConsensusError::Serialization(
                        "Encrypted dag_meta.json opened without disk_encryption_key".into(),
                    ));
                };
                let plain = c
                    .decrypt_frame(b"HW_DAG_META_V3", &bytes[8..])
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
                serde_json::from_slice(&plain)
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?
            } else if cipher_opt.is_some() {
                return Err(ConsensusError::Serialization(
                    "Unencrypted dag_meta.json opened with disk_encryption_key (All-or-Nothing mismatch)"
                        .into(),
                ));
            } else {
                serde_json::from_slice(&bytes).unwrap_or_default()
            }
        } else {
            DagPersistentMeta::default()
        };

        let wal_path = dir.join("dag.wal");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&wal_path)?;

        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;

        let mut cursor = 0usize;
        let mut valid_len = 0usize;
        let mut vertices = Vec::new();

        while cursor + 12 <= raw.len() {
            let magic: [u8; 4] = raw[cursor..cursor + 4].try_into().unwrap();
            let is_plain = magic == DAG_WAL_MAGIC || magic == DAG_COMMIT_MAGIC;
            let is_enc = magic == DAG_WAL_ENC_MAGIC || magic == DAG_COMMIT_ENC_MAGIC;
            if !is_plain && !is_enc {
                break;
            }
            if is_enc && cipher_opt.is_none() {
                return Err(ConsensusError::Serialization(
                    "Encrypted dag.wal opened without disk_encryption_key".into(),
                ));
            }
            if is_plain && cipher_opt.is_some() {
                return Err(ConsensusError::Serialization(
                    "Unencrypted dag.wal opened with disk_encryption_key (All-or-Nothing mismatch)"
                        .into(),
                ));
            }
            let payload_len =
                u32::from_le_bytes(raw[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            let expected_crc =
                u32::from_le_bytes(raw[cursor + 8..cursor + 12].try_into().unwrap());
            let frame_end = cursor + 12 + payload_len;
            if frame_end > raw.len() {
                break;
            }
            let raw_slice = &raw[cursor + 12..frame_end];
            if crc32fast::hash(raw_slice) != expected_crc {
                break;
            }
            let decrypted_buf;
            let slice: &[u8] = if let Some(ref c) = cipher_opt {
                let aad: &[u8] = if magic == DAG_WAL_ENC_MAGIC {
                    b"HW_DAG_VERTEX_V3"
                } else {
                    b"HW_DAG_CURSOR_V3"
                };
                decrypted_buf = c
                    .decrypt_frame(aad, raw_slice)
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
                &decrypted_buf
            } else {
                raw_slice
            };

            if magic == DAG_WAL_MAGIC || magic == DAG_WAL_ENC_MAGIC {
                if let Ok(v) = DagVertex::decode_wire(slice) {
                    vertices.push(v);
                    valid_len = frame_end;
                    cursor = frame_end;
                } else {
                    break;
                }
            } else if slice.len() == DAG_COMMIT_PAYLOAD_LEN {
                let next_r = u64::from_le_bytes(slice[0..8].try_into().unwrap());
                let next_s = u32::from_le_bytes(slice[8..12].try_into().unwrap());
                let lsn = u64::from_le_bytes(slice[12..20].try_into().unwrap());
                let has_anchor = slice[20] != 0;
                if max_applied_lsn.is_none_or(|max_l| lsn <= max_l) {
                    if (next_r, next_s) >= (meta.next_undecided_round, meta.next_undecided_slot) {
                        meta.next_undecided_round = next_r;
                        meta.next_undecided_slot = next_s;
                    }
                    if lsn > meta.committed_wave_lsn {
                        meta.committed_wave_lsn = lsn;
                    }
                    if has_anchor {
                        let ar = u64::from_le_bytes(slice[21..29].try_into().unwrap());
                        let aa = u64::from_le_bytes(slice[29..37].try_into().unwrap());
                        let mut ad = [0u8; 32];
                        ad.copy_from_slice(&slice[37..69]);
                        let avid = VertexId {
                            round: ar,
                            author: aa,
                            digest: ad,
                        };
                        if !meta.committed_round_anchors.contains(&avid) {
                            meta.committed_round_anchors.push(avid);
                        }
                    }
                }
                valid_len = frame_end;
                cursor = frame_end;
            } else {
                break;
            }
        }

        if valid_len < raw.len() {
            file.set_len(valid_len as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        let sync_handle = file.try_clone()?;
        let init_pos = valid_len as u64;

        Ok((
            Self {
                dir,
                wal_file: Mutex::new((file, init_pos)),
                sync_file: Mutex::new(sync_handle),
                flushed_to_os_pos: AtomicU64::new(init_pos),
                synced_to_disk_pos: AtomicU64::new(init_pos),
                sync_on_append,
                disk_cipher: RwLock::new(cipher_opt),
            },
            meta,
            vertices,
        ))
    }

    pub fn is_encrypted(&self) -> bool {
        self.disk_cipher.read().is_some()
    }

    /// Live zero-downtime DEK rotation for `dag_meta.json` and `dag.wal`.
    pub fn rotate_disk_encryption_key(
        &self,
        new_dek: [u8; 32],
        meta: &DagPersistentMeta,
        retained: &[DagVertex],
    ) -> Result<(), ConsensusError> {
        *self.disk_cipher.write() = Some(build_dag_wal_cipher(new_dek));
        self.save_meta(meta)?;
        self.compact_vertices(retained)?;
        Ok(())
    }

    pub fn append_vertex(&self, vertex: &DagVertex) -> Result<(), ConsensusError> {
        self.append_vertex_with_sync(vertex, self.sync_on_append)
    }

    /// Appends a verified remote vertex to `dag.wal` OS buffers without blocking passive
    /// `BroadcastVertex` transport acks on an immediate disk barrier; physical flush occurs
    /// automatically in one coalesced `sync_data()` before this node emits/signs any child vertex
    /// (`append_vertex`) or finalizes a wave (`sync_flushed`).
    pub fn append_vertex_buffered(&self, vertex: &DagVertex) -> Result<(), ConsensusError> {
        self.append_vertex_with_sync(vertex, false)
    }

    fn encode_vertex_frame(&self, vertex: &DagVertex) -> Result<Vec<u8>, ConsensusError> {
        let raw_payload = vertex.encode_wire();
        let cipher_opt = self.disk_cipher.read().clone();
        let (magic, payload) = if let Some(c) = cipher_opt {
            let enc = c
                .encrypt_frame(b"HW_DAG_VERTEX_V3", &raw_payload)
                .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
            (DAG_WAL_ENC_MAGIC, enc)
        } else {
            (DAG_WAL_MAGIC, raw_payload)
        };
        let crc = crc32fast::hash(&payload);
        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&magic);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    fn append_vertex_with_sync(
        &self,
        vertex: &DagVertex,
        sync_disk: bool,
    ) -> Result<(), ConsensusError> {
        let frame = self.encode_vertex_frame(vertex)?;
        self.append_raw_frame_opts(&frame, sync_disk)
    }

    /// Flushes all buffered `dag.wal` frames up to `flushed_to_os_pos` when `sync_on_append` is active.
    pub fn sync_flushed(&self) -> Result<(), ConsensusError> {
        if !self.sync_on_append {
            return Ok(());
        }
        let target_pos = self.flushed_to_os_pos.load(Ordering::Acquire);
        if self.synced_to_disk_pos.load(Ordering::Acquire) >= target_pos {
            return Ok(());
        }
        let sf = self.sync_file.lock();
        if self.synced_to_disk_pos.load(Ordering::Acquire) >= target_pos {
            return Ok(());
        }
        let upto = self.flushed_to_os_pos.load(Ordering::Acquire);
        sf.sync_data()?;
        self.synced_to_disk_pos.store(upto, Ordering::Release);
        Ok(())
    }

    /// Appends a fixed 81-byte `DWCM` wave commit cursor directly to the open `dag.wal` descriptor
    /// with zero heap allocation and zero directory `rename` syscalls!
    /// Because every `DagVertex` in `dag.wal` and the committed `redo.wal` batch have already been
    /// synced to disk when `sync_on_append == true`, this cursor hint piggybacks on OS/subsequent
    /// flushes without adding an extra sequential `fdatasync` syscall.
    pub fn append_commit_cursor(&self, cur: &DagCommitCursor) -> Result<(), ConsensusError> {
        let mut raw_payload = [0u8; DAG_COMMIT_PAYLOAD_LEN];
        raw_payload[0..8].copy_from_slice(&cur.next_undecided_round.to_le_bytes());
        raw_payload[8..12].copy_from_slice(&cur.next_undecided_slot.to_le_bytes());
        raw_payload[12..20].copy_from_slice(&cur.committed_wave_lsn.to_le_bytes());
        if let Some(avid) = cur.anchor_vid {
            raw_payload[20] = 1;
            raw_payload[21..29].copy_from_slice(&avid.round.to_le_bytes());
            raw_payload[29..37].copy_from_slice(&avid.author.to_le_bytes());
            raw_payload[37..69].copy_from_slice(&avid.digest);
        }
        let cipher_opt = self.disk_cipher.read().clone();
        if let Some(c) = cipher_opt {
            let enc = c
                .encrypt_frame(b"HW_DAG_CURSOR_V3", &raw_payload)
                .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
            let crc = crc32fast::hash(&enc);
            let mut frame = Vec::with_capacity(12 + enc.len());
            frame.extend_from_slice(&DAG_COMMIT_ENC_MAGIC);
            frame.extend_from_slice(&(enc.len() as u32).to_le_bytes());
            frame.extend_from_slice(&crc.to_le_bytes());
            frame.extend_from_slice(&enc);
            self.append_raw_frame_opts(&frame, false)
        } else {
            let mut frame = [0u8; 12 + DAG_COMMIT_PAYLOAD_LEN];
            frame[0..4].copy_from_slice(&DAG_COMMIT_MAGIC);
            frame[4..8].copy_from_slice(&(DAG_COMMIT_PAYLOAD_LEN as u32).to_le_bytes());
            let crc = crc32fast::hash(&raw_payload);
            frame[8..12].copy_from_slice(&crc.to_le_bytes());
            frame[12..12 + DAG_COMMIT_PAYLOAD_LEN].copy_from_slice(&raw_payload);
            self.append_raw_frame_opts(&frame, false)
        }
    }

    fn append_raw_frame_opts(&self, frame: &[u8], sync_disk: bool) -> Result<(), ConsensusError> {
        let target_pos = {
            let mut guard = self.wal_file.lock();
            guard.0.write_all(frame)?;
            guard.1 += frame.len() as u64;
            let end_pos = guard.1;
            self.flushed_to_os_pos.store(end_pos, Ordering::Release);
            end_pos
        };

        if sync_disk {
            if self.synced_to_disk_pos.load(Ordering::Acquire) >= target_pos {
                return Ok(());
            }
            let sf = self.sync_file.lock();
            if self.synced_to_disk_pos.load(Ordering::Acquire) >= target_pos {
                return Ok(());
            }
            let upto = self.flushed_to_os_pos.load(Ordering::Acquire);
            sf.sync_data()?;
            self.synced_to_disk_pos.store(upto, Ordering::Release);
        }
        Ok(())
    }

    pub fn save_meta(&self, meta: &DagPersistentMeta) -> Result<(), ConsensusError> {
        let raw_bytes = serde_json::to_vec(meta)
            .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
        let cipher_opt = self.disk_cipher.read().clone();
        let disk_bytes = if let Some(c) = cipher_opt {
            let enc = c
                .encrypt_frame(b"HW_DAG_META_V3", &raw_bytes)
                .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
            let mut out = Vec::with_capacity(ENCRYPTED_DAG_META_MAGIC.len() + enc.len());
            out.extend_from_slice(&ENCRYPTED_DAG_META_MAGIC);
            out.extend_from_slice(&enc);
            out
        } else {
            raw_bytes
        };
        let tmp = self.dir.join("dag_meta.json.tmp");
        let dst = self.dir.join("dag_meta.json");
        std::fs::write(&tmp, &disk_bytes)?;
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    }

    /// Crash-safe atomic `dag.wal` compaction retaining only unpruned epoch/window vertices.
    pub fn compact_vertices(&self, retained: &[DagVertex]) -> Result<(), ConsensusError> {
        let mut buf = Vec::with_capacity(retained.len() * 400);
        for vertex in retained {
            buf.extend_from_slice(&self.encode_vertex_frame(vertex)?);
        }

        let mut lock = self.wal_file.lock();
        let mut sync_lock = self.sync_file.lock();
        let tmp_path = self.dir.join("dag.wal.compact.tmp");
        let wal_path = self.dir.join("dag.wal");
        {
            let mut tmp_file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            tmp_file.write_all(&buf)?;
            tmp_file.sync_all()?;
        }
        std::fs::rename(&tmp_path, &wal_path)?;

        let mut reopened = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&wal_path)?;
        reopened.seek(SeekFrom::End(0))?;
        let reopened_sync = reopened.try_clone()?;
        let new_pos = buf.len() as u64;
        *lock = (reopened, new_pos);
        *sync_lock = reopened_sync;
        self.flushed_to_os_pos.store(new_pos, Ordering::Release);
        self.synced_to_disk_pos.store(new_pos, Ordering::Release);
        Ok(())
    }
}
