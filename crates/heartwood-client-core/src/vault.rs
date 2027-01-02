//! Zeroizing In-Memory Key Custody & Hardware-Keystore-Sealed Vault Envelopes.
//!
//! Private keys (`Ed25519` device/admin seeds, `X25519` secrets, `UserDataKey`) exist ONLY inside
//! Rust memory behind opaque integer handles (`u64`) and are wiped via volatile writes on drop.
//! Persistent storage on iOS/macOS/Android/Windows/Linux/Web holds only an AEAD-sealed
//! `hw_client_vault_v1:<nonce>:<ct>` blob wrapped under a 32-byte hardware keystore key.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use crate::gov_types::GovernanceAuthority;
use heartwood_schema::{UserDataKey, derive_admin_x25519_keypair_from_seed};
use heartwood_wal::{LockedSecret32, harden_process_memory};
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::pfs::PfsClusterTransport;

pub const CLIENT_VAULT_PREFIX: &str = "hw_client_vault_v1";
pub const RECOVERY_KIT_PREFIX: &str = "hw_recovery_kit_v1";

/// Deterministically overwrites sensitive secret bytes in memory so the compiler cannot elide the wipe.
pub fn wipe_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// 32-byte secret seed pinned in an isolated `mlock`ed page (`LockedSecret32`) that
/// deterministically volatile-wipes and `munlock`s itself from RAM when dropped.
#[derive(Clone)]
pub struct ZeroizingSeed32(pub LockedSecret32);

impl ZeroizingSeed32 {
    pub fn generate() -> Result<Self, String> {
        harden_process_memory();
        let rng = SystemRandom::new();
        let mut b = [0u8; 32];
        rng.fill(&mut b)
            .map_err(|_| "CSPRNG seed generation failed".to_string())?;
        Ok(Self(LockedSecret32::from_mut_and_wipe(&mut b)))
    }

    pub fn from_array(mut arr: [u8; 32]) -> Self {
        harden_process_memory();
        Self(LockedSecret32::from_mut_and_wipe(&mut arr))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        harden_process_memory();
        let mut v = hex::decode(hex_str.trim())
            .map_err(|e| format!("Invalid 32-byte hex key: {e}"))?;
        if v.len() != 32 {
            wipe_bytes(&mut v);
            return Err(format!("Expected 32-byte key (64 hex chars), got {} bytes", v.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&v);
        wipe_bytes(&mut v);
        Ok(Self(LockedSecret32::from_mut_and_wipe(&mut arr)))
    }
}

#[derive(Serialize, Deserialize)]
pub struct SealedDeviceVaultPayload {
    pub platform: String,
    pub account_id: String,
    pub email: String,
    pub display_name: String,
    pub key_id: String,
    pub key_role: String,
    pub device_seed_hex: String,
}

impl Drop for SealedDeviceVaultPayload {
    fn drop(&mut self) {
        // Best-effort wipe of serialized seed string buffer before deallocation
        let bytes = unsafe { self.device_seed_hex.as_bytes_mut() };
        wipe_bytes(bytes);
    }
}

/// Seals a device credential payload under the 32-byte OS Hardware Keystore wrapping key
/// (`Secure Enclave` / `StrongBox` / `DPAPI` / `libsecret` / non-extractable `WebCrypto`).
pub fn seal_device_vault(
    wrapping_key_hex: &str,
    payload: &SealedDeviceVaultPayload,
) -> Result<String, String> {
    let wk = ZeroizingSeed32::from_hex(wrapping_key_hex)?;
    let aead = ChaCha20Poly1305::new(Key::from_slice(wk.0.as_bytes()));
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| "CSPRNG nonce failure".to_string())?;
    let mut pt = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let aad = format!("HW_LOCAL_VAULT_V1:{}", payload.platform);
    let ct_res = aead.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &pt,
            aad: aad.as_bytes(),
        },
    );
    wipe_bytes(&mut pt);
    let ct = ct_res.map_err(|_| "Vault AEAD seal failed".to_string())?;
    Ok(format!(
        "{CLIENT_VAULT_PREFIX}:{}:{}",
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

pub fn unseal_device_vault(
    expected_platform: &str,
    wrapping_key_hex: &str,
    sealed_blob: &str,
) -> Result<SealedDeviceVaultPayload, String> {
    let wk = ZeroizingSeed32::from_hex(wrapping_key_hex)?;
    let parts: Vec<&str> = sealed_blob.trim().split(':').collect();
    if parts.len() != 3 || parts[0] != CLIENT_VAULT_PREFIX {
        return Err("Malformed sealed_vault_blob prefix".into());
    }
    let nonce = hex::decode(parts[1]).map_err(|e| e.to_string())?;
    if nonce.len() != 12 {
        return Err("Vault nonce must be 12 bytes".into());
    }
    let ct = hex::decode(parts[2]).map_err(|e| e.to_string())?;
    let aead = ChaCha20Poly1305::new(Key::from_slice(wk.0.as_bytes()));
    let aad = format!("HW_LOCAL_VAULT_V1:{expected_platform}");
    let mut pt = aead
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            "Hardware keystore wrapping key failed to unseal vault (wrong key or tampered vault)"
                .to_string()
        })?;
    let parsed: Result<SealedDeviceVaultPayload, _> = serde_json::from_slice(&pt);
    wipe_bytes(&mut pt);
    let payload = parsed.map_err(|e| format!("Invalid vault payload JSON: {e}"))?;
    if payload.platform != expected_platform {
        return Err(format!(
            "Vault platform '{}' does not match connected cluster '{}'",
            payload.platform, expected_platform
        ));
    }
    Ok(payload)
}

/// Formats the one-time offline Paper Recovery Backup Kit (`hw_recovery_kit_v1:<account_id>:<key_id>:<seed_hex>`).
pub fn encode_recovery_backup_kit(account_id: &str, recovery_key_id: &str, seed: &[u8; 32]) -> String {
    format!(
        "{RECOVERY_KIT_PREFIX}:{account_id}:{recovery_key_id}:{}",
        hex::encode(seed)
    )
}

pub fn decode_recovery_backup_kit(kit: &str) -> Result<(String, String, ZeroizingSeed32), String> {
    let parts: Vec<&str> = kit.trim().split(':').collect();
    if parts.len() != 4 || parts[0] != RECOVERY_KIT_PREFIX {
        return Err(format!(
            "Expected recovery kit format '{RECOVERY_KIT_PREFIX}:<account_id>:<recovery_key_id>:<64_hex_seed>'"
        ));
    }
    let seed = ZeroizingSeed32::from_hex(parts[3])?;
    Ok((parts[1].to_string(), parts[2].to_string(), seed))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptedSseEventDto {
    pub event_type: String,
    pub lsn: u64,
    pub seq: u64,
    pub event_hash: String,
    pub served_by_endpoint: String,
    pub payload: serde_json::Value,
}

pub struct ActiveSseSubscription {
    pub stream_name: String,
    pub events: Arc<Mutex<VecDeque<DecryptedSseEventDto>>>,
    pub stop_tx: Option<oneshot::Sender<()>>,
}

impl Drop for ActiveSseSubscription {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Unlocked user session living exclusively inside Rust memory.
pub struct UserVaultSession {
    pub cluster: Arc<PfsClusterTransport>,
    pub account_id: String,
    pub email: String,
    pub display_name: String,
    pub key_id: String,
    pub key_role: String,
    pub pubkey_hex: String,
    pub device_seed: ZeroizingSeed32,
    pub udk: UserDataKey,
    pub udk_raw_for_wipe: ZeroizingSeed32,
    pub sse: Mutex<Option<ActiveSseSubscription>>,
}

/// Unlocked operational admin / superadmin session living exclusively inside Rust memory.
pub struct AdminVaultSession {
    pub cluster: Arc<PfsClusterTransport>,
    pub admin_id: String,
    pub authority: GovernanceAuthority,
    pub ed25519_pubkey_hex: String,
    pub x25519_secret: ZeroizingSeed32,
    pub x25519_pubkey_hex: String,
}

impl AdminVaultSession {
    pub fn from_seed_hex(
        cluster: Arc<PfsClusterTransport>,
        admin_id: String,
        seed_hex: &str,
    ) -> Result<Self, String> {
        let seed = ZeroizingSeed32::from_hex(seed_hex)?;
        let authority = GovernanceAuthority::from_seed_bytes(&seed.0).map_err(|e| e.to_string())?;
        let ed_hex = hex::encode(authority.public_key_bytes());
        let (mut x_sec, x_pub) = derive_admin_x25519_keypair_from_seed(&seed.0);
        let x25519_secret = ZeroizingSeed32(LockedSecret32::from_mut_and_wipe(&mut x_sec));
        Ok(Self {
            cluster,
            admin_id,
            authority,
            ed25519_pubkey_hex: ed_hex,
            x25519_secret,
            x25519_pubkey_hex: hex::encode(x_pub),
        })
    }
}
