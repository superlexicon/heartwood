use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::ast::HwsError;

/// Domain separation prefix for ALL signed `.hws` HTTP requests (GET, POST, PUT, DELETE, and SSE streams).
/// Every client SDK in any language needs only this single signing scheme.
pub const HWS_REQ_SIGN_DOMAIN: &[u8] = b"HW_HWS_REQ_V1\0";

/// Domain separation prefix for PFS session-bound `.hws` HTTP requests (`x-hw-pfs-session`).
/// Prevents cross-session signature transplant across distinct PFS `X25519` tunnels.
pub const HWS_PFS_REQ_SIGN_DOMAIN: &[u8] = b"HW_HWS_PFS_REQ_V1\0";

/// Domain separation prefix for signed operational Admin requests (`x-hw-admin-id`).
pub const HWS_ADMIN_REQ_SIGN_DOMAIN: &[u8] = b"HW_HWS_ADMIN_REQ_V1\0";

/// Domain separation prefix for PFS session-bound operational Admin requests (`x-hw-pfs-session`).
pub const HWS_PFS_ADMIN_REQ_SIGN_DOMAIN: &[u8] = b"HW_HWS_PFS_ADMIN_REQ_V1\0";

/// HTTP header binding an `Ed25519` request signature strictly to the active PFS `session_id`.
pub const HDR_PFS_SESSION_BIND: &str = "x-hw-pfs-session";

/// Supported key roles inside `<principal>_keys` for dual-key self-custodial auth.
pub const KEY_ROLE_DEVICE: &str = "device";
pub const KEY_ROLE_RECOVERY: &str = "recovery";

/// Maximum allowed clock skew for signed request timestamps against the consensus wave `hlc_ts` (5 minutes).
pub const HWS_MAX_TIMESTAMP_SKEW_MS: u64 = 5 * 60 * 1_000;

/// Validates a `<principal>_keys.key_role` value (`"device"` or `"recovery"`).
pub fn validate_key_role(role: &str) -> Result<&'static str, HwsError> {
    match role.trim().to_ascii_lowercase().as_str() {
        KEY_ROLE_DEVICE => Ok(KEY_ROLE_DEVICE),
        KEY_ROLE_RECOVERY => Ok(KEY_ROLE_RECOVERY),
        other => Err(HwsError::Validation(format!(
            "Invalid key_role '{other}' (expected 'device' or 'recovery')"
        ))),
    }
}

/// Canonical payload bytes signed by both the `device` key and the `recovery` key during
/// `POST /auth/v1/register` (and optional recovery key additions). Using the same
/// `HW_HWS_REQ_V1\0` request domain binds both keys strictly to this principal and to each other.
pub fn canonical_dual_key_proof_bytes(
    principal_id: &str,
    device_key_id: &str,
    device_pubkey: &str,
    recovery_key_id: &str,
    recovery_pubkey: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    for part in [
        "DUAL_KEY_V1",
        principal_id,
        device_key_id,
        device_pubkey,
        recovery_key_id,
        recovery_pubkey,
    ] {
        let b = part.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

/// Verifies a dual-key (`device` + `recovery`) registration proof-of-possession:
/// - Both keys must have distinct `key_id`s and distinct 32-byte `Ed25519` public keys.
/// - Both private keys must produce valid `Ed25519` signatures over the canonical
///   `HW_HWS_REQ_V1\0` digest binding `(endpoint_id, principal_id, key_id, nonce, timestamp_ms, proof_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_dual_key_proof(
    endpoint_id: &str,
    principal_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    device_key_id: &str,
    device_pubkey_hex: &str,
    device_sig_hex: &str,
    recovery_key_id: &str,
    recovery_pubkey_hex: &str,
    recovery_sig_hex: &str,
) -> Result<([u8; 32], [u8; 32]), HwsError> {
    if device_key_id.trim().is_empty() || recovery_key_id.trim().is_empty() {
        return Err(HwsError::Validation(
            "Both device_key_id and recovery_key_id must be non-empty".into(),
        ));
    }
    if device_key_id.eq_ignore_ascii_case(recovery_key_id) {
        return Err(HwsError::Validation(
            "device_key_id and recovery_key_id must be distinct".into(),
        ));
    }
    let dev_pk = decode_ed25519_pubkey_hex(device_pubkey_hex)?;
    let rec_pk = decode_ed25519_pubkey_hex(recovery_pubkey_hex)?;
    if dev_pk == rec_pk {
        return Err(HwsError::Validation(
            "device_pubkey and recovery_pubkey must be two distinct keys".into(),
        ));
    }
    let dev_sig = decode_ed25519_sig_hex(device_sig_hex)?;
    let rec_sig = decode_ed25519_sig_hex(recovery_sig_hex)?;

    let proof_bytes = canonical_dual_key_proof_bytes(
        principal_id,
        device_key_id,
        device_pubkey_hex,
        recovery_key_id,
        recovery_pubkey_hex,
    );
    let dev_digest = canonical_request_digest(
        endpoint_id,
        principal_id,
        device_key_id,
        nonce,
        timestamp_ms,
        &proof_bytes,
    );
    verify_ed25519_digest(&dev_pk, &dev_digest, &dev_sig).map_err(|_| {
        HwsError::Unauthorized("device_sig Ed25519 proof-of-possession failed".into())
    })?;
    let rec_digest = canonical_request_digest(
        endpoint_id,
        principal_id,
        recovery_key_id,
        nonce,
        timestamp_ms,
        &proof_bytes,
    );
    verify_ed25519_digest(&rec_pk, &rec_digest, &rec_sig).map_err(|_| {
        HwsError::Unauthorized("recovery_sig Ed25519 proof-of-possession failed".into())
    })?;
    Ok((dev_pk, rec_pk))
}

/// Portable signed `.hws` mutation envelope that travels verbatim across the `Mysticeti-BFT` DAG
/// so peer validators verify the client's `Ed25519` signature directly against the canonical payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedHwsCall {
    pub endpoint_id: String,
    pub principal_id: String,
    pub key_id: String,
    pub nonce: String,
    pub timestamp_ms: u64,
    pub req_bytes: Vec<u8>,
    pub client_sig: Vec<u8>,
}

/// Computes the canonical `BLAKE3` digest signed by a client's `Ed25519` device key for `.hws` mutations:
/// `BLAKE3("HW_HWS_REQ_V1\0" || len(ep) || ep || len(pid) || pid || len(kid) || kid || len(nonce) || nonce || ts_le64 || len(body) || body)`
pub fn canonical_request_digest(
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    req_bytes: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HWS_REQ_SIGN_DOMAIN);
    feed_lp(&mut h, endpoint_id.as_bytes());
    feed_lp(&mut h, principal_id.as_bytes());
    feed_lp(&mut h, key_id.as_bytes());
    feed_lp(&mut h, nonce.as_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    feed_lp(&mut h, req_bytes);
    *h.finalize().as_bytes()
}

/// Computes the canonical `BLAKE3` digest signed by a client's `Ed25519` device key, optionally
/// cryptographically bound to the active PFS `session_id` (`x-hw-pfs-session`):
pub fn canonical_request_digest_with_pfs(
    pfs_session_id: Option<&str>,
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    req_bytes: &[u8],
) -> [u8; 32] {
    let Some(sid) = pfs_session_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return canonical_request_digest(
            endpoint_id,
            principal_id,
            key_id,
            nonce,
            timestamp_ms,
            req_bytes,
        );
    };
    let mut h = blake3::Hasher::new();
    h.update(HWS_PFS_REQ_SIGN_DOMAIN);
    feed_lp(&mut h, sid.as_bytes());
    feed_lp(&mut h, endpoint_id.as_bytes());
    feed_lp(&mut h, principal_id.as_bytes());
    feed_lp(&mut h, key_id.as_bytes());
    feed_lp(&mut h, nonce.as_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    feed_lp(&mut h, req_bytes);
    *h.finalize().as_bytes()
}

/// Computes the canonical `BLAKE3` digest signed by an Admin's `Ed25519` key for `1`-of-admin
/// operational requests:
/// `BLAKE3("HW_HWS_ADMIN_REQ_V1\0" || len(ep) || ep || len(admin_id) || admin_id || len(nonce) || nonce || ts_le64 || len(body) || body)`
pub fn canonical_admin_request_digest(
    endpoint_id: &str,
    admin_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    req_bytes: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(HWS_ADMIN_REQ_SIGN_DOMAIN);
    feed_lp(&mut h, endpoint_id.as_bytes());
    feed_lp(&mut h, admin_id.trim().to_ascii_lowercase().as_bytes());
    feed_lp(&mut h, nonce.as_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    feed_lp(&mut h, req_bytes);
    *h.finalize().as_bytes()
}

/// Computes the canonical `BLAKE3` digest signed by an Admin's `Ed25519` key, optionally
/// cryptographically bound to the active PFS `session_id` (`x-hw-pfs-session`).
pub fn canonical_admin_request_digest_with_pfs(
    pfs_session_id: Option<&str>,
    endpoint_id: &str,
    admin_id: &str,
    nonce: &str,
    timestamp_ms: u64,
    req_bytes: &[u8],
) -> [u8; 32] {
    let Some(sid) = pfs_session_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return canonical_admin_request_digest(
            endpoint_id,
            admin_id,
            nonce,
            timestamp_ms,
            req_bytes,
        );
    };
    let mut h = blake3::Hasher::new();
    h.update(HWS_PFS_ADMIN_REQ_SIGN_DOMAIN);
    feed_lp(&mut h, sid.as_bytes());
    feed_lp(&mut h, endpoint_id.as_bytes());
    feed_lp(&mut h, admin_id.trim().to_ascii_lowercase().as_bytes());
    feed_lp(&mut h, nonce.as_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    feed_lp(&mut h, req_bytes);
    *h.finalize().as_bytes()
}

#[inline]
fn feed_lp(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

pub fn decode_ed25519_pubkey_hex(pubkey_hex: &str) -> Result<[u8; 32], HwsError> {
    let trimmed = pubkey_hex.trim();
    if trimmed.len() != 64 {
        return Err(HwsError::Unauthorized(format!(
            "Invalid Ed25519 public key hex length: expected 64, got {}",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| HwsError::Unauthorized(format!("Invalid Ed25519 pubkey hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| HwsError::Unauthorized("Ed25519 public key must be 32 bytes".into()))
}

pub fn decode_ed25519_sig_hex(sig_hex: &str) -> Result<[u8; 64], HwsError> {
    let trimmed = sig_hex.trim();
    if trimmed.len() != 128 {
        return Err(HwsError::Unauthorized(format!(
            "Invalid Ed25519 signature hex length: expected 128, got {}",
            trimmed.len()
        )));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| HwsError::Unauthorized(format!("Invalid Ed25519 signature hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| HwsError::Unauthorized("Ed25519 signature must be 64 bytes".into()))
}

pub fn verify_ed25519_digest(
    pubkey_bytes: &[u8; 32],
    digest: &[u8; 32],
    sig_bytes: &[u8],
) -> Result<(), HwsError> {
    if sig_bytes.len() != 64 {
        return Err(HwsError::Unauthorized(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            sig_bytes.len()
        )));
    }
    let pk = UnparsedPublicKey::new(&ED25519, pubkey_bytes);
    pk.verify(digest, sig_bytes)
        .map_err(|_| HwsError::Unauthorized("Ed25519 client signature verification failed".into()))
}

/// Convenience helper for Rust clients & integration tests to produce a valid Ed25519 signature.
pub fn sign_digest_with_seed(seed: &[u8; 32], digest: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed).expect("valid 32-byte ed25519 seed");
    let pubkey: [u8; 32] = kp
        .public_key()
        .as_ref()
        .try_into()
        .expect("32-byte ed25519 pubkey");
    let sig: [u8; 64] = kp
        .sign(digest)
        .as_ref()
        .try_into()
        .expect("64-byte ed25519 signature");
    (pubkey, sig)
}

pub fn pubkey_hex_from_seed(seed: &[u8; 32]) -> String {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed).expect("valid 32-byte ed25519 seed");
    hex::encode(kp.public_key().as_ref())
}
