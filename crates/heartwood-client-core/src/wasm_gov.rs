//! Pure-Rust, Zero-OS-Dependency `wasm32-unknown-unknown` Governance & Quorum Verifiers.
//!
//! Eliminates pulling server-only crates (`heartwood-bft` -> `heartwood-storage` -> `axum` / `tokio/full`)
//! into Browser WebAssembly builds while maintaining 100% byte-for-byte wire and signature parity.

use std::collections::{BTreeMap, HashSet};

use heartwood_wal::wipe_slice;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

const GOVERNANCE_DOMAIN_TAG: &[u8] = b"HEARTWOOD-GOVERNANCE-V3:";
const BFT_NODE_SIGN_DOMAIN: &[u8] = b"HEARTWOOD-MYSTICETI-BFT-V3:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerNode {
    pub node_id: u64,
    pub mesh_addr: String,
    pub http_addr: String,
    pub ed25519_pubkey: [u8; 32],
    #[serde(default)]
    pub failure_domain: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumPolicy {
    pub total_nodes: usize,
    pub max_byzantine_faults: usize,
    pub quorum_size: usize,
    pub bft_active: bool,
}

impl QuorumPolicy {
    pub fn compute(total_nodes: usize) -> Self {
        let n = total_nodes.max(1);
        if n >= 4 {
            let f = (n - 1) / 3;
            Self {
                total_nodes: n,
                max_byzantine_faults: f,
                quorum_size: n - f,
                bft_active: true,
            }
        } else {
            let f = (n - 1) / 2;
            Self {
                total_nodes: n,
                max_byzantine_faults: f,
                quorum_size: (n / 2) + 1,
                bft_active: false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoscaleAction {
    ActivateElasticReplica,
    DrainAndWipeElasticReplica,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoscaleLeaseCert {
    pub platform: String,
    pub lease_epoch: u64,
    pub action: AutoscaleAction,
    pub replica_node_id: u64,
    pub standby_agent_url: String,
    pub replica_https_addr: String,
    pub replica_mesh_addr: String,
    pub replica_ed25519_pubkey_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub validator_signatures: BTreeMap<u64, String>,
}

impl AutoscaleLeaseCert {
    pub fn decode_replica_pubkey(&self) -> Result<[u8; 32], String> {
        parse_hex_fixed::<32>(&self.replica_ed25519_pubkey_hex, "replica_ed25519_pubkey_hex")
    }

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
        let mut proof = Vec::with_capacity(256);
        proof.extend_from_slice(b"HW_AUTOSCALE_LEASE_CERT_V1\0");
        for s in [
            self.platform.as_str(),
            self.standby_agent_url.as_str(),
            self.replica_https_addr.as_str(),
            self.replica_mesh_addr.as_str(),
        ] {
            let b = s.as_bytes();
            proof.extend_from_slice(&(b.len() as u32).to_le_bytes());
            proof.extend_from_slice(b);
        }
        proof.extend_from_slice(&self.lease_epoch.to_le_bytes());
        proof.push(match self.action {
            AutoscaleAction::ActivateElasticReplica => 1,
            AutoscaleAction::DrainAndWipeElasticReplica => 2,
        });
        proof.extend_from_slice(&self.replica_node_id.to_le_bytes());
        proof.extend_from_slice(&replica_pk);
        proof.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        proof.extend_from_slice(&self.expires_at_ms.to_le_bytes());

        let mut domain_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + proof.len());
        domain_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
        domain_msg.extend_from_slice(&proof);

        let mut valid_signers = 0usize;
        for (vid, sig_hex) in &self.validator_signatures {
            let Some(peer) = core_validators.iter().find(|p| p.node_id == *vid) else {
                continue;
            };
            if let Ok(sig_bytes) = parse_hex_fixed::<64>(sig_hex, "validator_sig") {
                if UnparsedPublicKey::new(&ED25519, peer.ed25519_pubkey)
                    .verify(&domain_msg, &sig_bytes)
                    .is_ok()
                {
                    valid_signers += 1;
                }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackMultisigPolicy {
    pub threshold: usize,
    pub operator_pubkeys: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackCert {
    pub target_lsn: u64,
    pub expected_head_lsn: u64,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFreezeCert {
    pub principal_id: String,
    pub freeze: bool,
    pub reason: String,
    pub nonce: String,
    pub expires_at_ms: u64,
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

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

pub struct GovernanceAuthority {
    seed: [u8; 32],
    keypair: Ed25519KeyPair,
    pubkey: [u8; 32],
}

impl Drop for GovernanceAuthority {
    fn drop(&mut self) {
        wipe_slice(&mut self.seed);
    }
}

impl GovernanceAuthority {
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Result<Self, String> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| "Invalid Ed25519 seed bytes".to_string())?;
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(kp.public_key().as_ref());
        Ok(Self {
            seed: *seed,
            keypair: kp,
            pubkey,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pubkey
    }

    pub fn sign_bytes(&self, msg: &[u8]) -> Vec<u8> {
        self.keypair.sign(msg).as_ref().to_vec()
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
        (self.pubkey, self.sign_bytes(&msg))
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
        (self.pubkey, self.sign_bytes(&msg))
    }
}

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

fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let t = s.trim();
    if t.len() != N * 2 {
        return Err(format!("{label} must be {} hex characters", N * 2));
    }
    let decoded = hex::decode(t).map_err(|e| format!("Invalid hex in {label}: {e}"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn verify_upsert_admin_role_cert(
    policy: &RollbackMultisigPolicy,
    cert: &UpsertAdminRoleCert,
    now_ms: u64,
) -> Result<(Vec<[u8; 32]>, [u8; 32]), String> {
    if cert.role_name.trim().is_empty()
        || cert.reason.trim().is_empty()
        || cert.nonce.trim().is_empty()
        || cert.key_epoch == 0
    {
        return Err(
            "UpsertAdminRoleCert requires non-empty role_name, reason, nonce, and key_epoch >= 1"
                .into(),
        );
    }
    if cert.expires_at_ms == 0 || (now_ms > 0 && now_ms > cert.expires_at_ms) {
        return Err("UpsertAdminRoleCert is missing expiration or has expired".into());
    }
    if policy.threshold < 2 {
        return Err("Superadmin multisig threshold must be >= 2".into());
    }
    let role_x25519 = parse_hex_fixed::<32>(&cert.role_x25519_pubkey_hex, "role_x25519_pubkey_hex")?;
    let msg = canonical_upsert_admin_role_bytes(cert);
    let mut seen = HashSet::new();
    let mut signers = Vec::new();
    for (pk, sig) in &cert.approvals {
        if sig.len() != 64 || !policy.operator_pubkeys.contains(pk) || !seen.insert(*pk) {
            continue;
        }
        if UnparsedPublicKey::new(&ED25519, pk).verify(&msg, sig).is_ok() {
            signers.push(*pk);
        }
    }
    if signers.len() < policy.threshold {
        return Err(format!(
            "UpsertAdminRoleCert requires >= {} valid superadmin approvals, got {}",
            policy.threshold,
            signers.len()
        ));
    }
    Ok((signers, role_x25519))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_gov_canonical_bytes_and_signatures_match_native_heartwood_bft_byte_for_byte() {
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let w_g1 = GovernanceAuthority::from_seed_bytes(&s1).unwrap();
        let w_g2 = GovernanceAuthority::from_seed_bytes(&s2).unwrap();
        let n_g1 = heartwood_bft::GovernanceAuthority::from_seed_bytes(&s1).unwrap();
        let n_g2 = heartwood_bft::GovernanceAuthority::from_seed_bytes(&s2).unwrap();

        assert_eq!(w_g1.public_key_bytes(), n_g1.public_key_bytes());
        assert_eq!(
            w_g1.sign_rollback_cert(10, 15, "audit", "n1", 99_999),
            n_g1.sign_rollback_cert(10, 15, "audit", "n1", 99_999)
        );
        assert_eq!(
            w_g1.sign_account_freeze_cert("acc-1", false, "cleared", "n2", 99_999),
            n_g1.sign_account_freeze_cert("acc-1", false, "cleared", "n2", 99_999)
        );

        let x_hex = hex::encode([0x55u8; 32]);
        let mut w_role = UpsertAdminRoleCert {
            role_name: "kyc_admin".into(),
            permissions: vec!["kyc:read".into()],
            key_epoch: 1,
            role_x25519_pubkey_hex: x_hex.clone(),
            wrapped_for_superadmin_role: None,
            wrapped_for_admins: BTreeMap::new(),
            reason: "init".into(),
            nonce: "role-1".into(),
            expires_at_ms: 500_000,
            approvals: Vec::new(),
        };
        let n_role = heartwood_bft::UpsertAdminRoleCert {
            role_name: "kyc_admin".into(),
            permissions: vec!["kyc:read".into()],
            key_epoch: 1,
            role_x25519_pubkey_hex: x_hex,
            wrapped_for_superadmin_role: None,
            wrapped_for_admins: BTreeMap::new(),
            reason: "init".into(),
            nonce: "role-1".into(),
            expires_at_ms: 500_000,
            approvals: Vec::new(),
        };
        let w_msg = canonical_upsert_admin_role_bytes(&w_role);
        let n_msg = heartwood_bft::canonical_upsert_admin_role_bytes(&n_role);
        assert_eq!(w_msg, n_msg);

        w_role.approvals = vec![
            (n_g1.public_key_bytes(), n_g1.sign_bytes(&n_msg)),
            (n_g2.public_key_bytes(), n_g2.sign_bytes(&n_msg)),
        ];
        let pol = RollbackMultisigPolicy {
            threshold: 2,
            operator_pubkeys: vec![w_g1.public_key_bytes(), w_g2.public_key_bytes()],
        };
        let (signers, verified_x) = verify_upsert_admin_role_cert(&pol, &w_role, 100_000).unwrap();
        assert_eq!(signers.len(), 2);
        assert_eq!(verified_x, [0x55u8; 32]);
    }
}
