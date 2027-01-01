//! Client-Side Zero-Knowledge End-to-End Column Encryption (`@e2ee`), Multi-Role Admin Scope
//! Key Escrow (`@e2ee(decrypt_by: [...])`), and Dual-Key `UserDataKey` (`UDK`) Wrapping.
//!
//! Ensures that even if an attacker compromises a database host OS as `root` and dumps active DBMS
//! memory (`B+Tree` pages, MVCC snapshots, `<table>_history`, or `redo.wal`), `@e2ee` columns contain
//! ONLY `ChaCha20-Poly1305` ciphertexts and **zero private keys exist on any Heartwood validator**:
//!
//! - **Bare `@e2ee` (User-Only Zero-Knowledge)**:
//!   Encrypted directly under the user's 32-byte `UserDataKey` (`UDK`) as `hw_e2ee_v1:<nonce>:<ct>`.
//!   Only the user's `device` and offline `recovery` keys hold `wrapped_udk`. Neither operational
//!   admins nor `superadmin` can decrypt bare `@e2ee` columns.
//! - **Role-Scoped `@e2ee(decrypt_by: [kyc_admin, ...])` (Compartmentalized Admin + Superadmin Escrow)**:
//!   The client derives a compartmentalized 32-byte `ScopeDataKey` (`SDK = BLAKE3_KDF(UDK, scope_id)`)
//!   — never exposing their master `UDK` — encrypts the column as
//!   `hw_e2ee_role_v1:<scope_id>:<epoch>:<nonce>:<ct>`, and seals `SDK` via RFC 7748 `X25519` +
//!   `ChaCha20-Poly1305` (`hw_scope_x25519_v1:...`) to the role's public `X25519` encryption key.
//!   - **Any `1` authorized operational admin** (e.g. `kyc_admin`) unseals their role's `X25519`
//!     secret using their personal admin seed and decrypts the scoped column client-side.
//!   - **Any `1` `superadmin`** unseals `superadmin`'s role `X25519` secret -> unseals the sub-role's
//!     `wrapped_for_superadmin_role` envelope -> unseals `SDK` and decrypts client-side (`1`-of-any
//!     authorized admin, with an immutable BFT audit log entry committed on every grant fetch).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use heartwood_sql::executor::is_valid_e2ee_text_envelope;
use heartwood_wal::{LockedSecret32, wipe_slice};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::{SecureRandom, SystemRandom};

use crate::ast::HwsError;

pub const ROLE_SUPERADMIN: &str = "superadmin";
pub const E2EE_ENVELOPE_PREFIX: &str = "hw_e2ee_v1:";
pub const E2EE_ROLE_ENVELOPE_PREFIX: &str = "hw_e2ee_role_v1:";
pub const E2EE_BYTES_MAGIC: &[u8; 8] = b"HWE2EE1\0";
pub const E2EE_BLOB_MIME: &str = "application/x-heartwood-e2ee-v1";
/// Block bucket size (`64` bytes) to which `@e2ee` and `@e2ee(decrypt_by: [...])` plaintexts are
/// padded before `ChaCha20-Poly1305` encryption so fields within the same 64-byte bucket (e.g.
/// `0..=56` bytes) produce identical `80`-byte ciphertexts (`160` hex chars), eliminating
/// plaintext-length side-channel inference on wire and disk.
pub const E2EE_PADDING_BLOCK_BYTES: usize = 64;
const E2EE_PAD_MAGIC: [u8; 4] = *b"HWP1";
pub const UDK_SEED_WRAP_PREFIX: &str = "hw_udk_seed_v1:";
pub const UDK_X25519_WRAP_PREFIX: &str = "hw_udk_x25519_v1:";
pub const SCOPE_GRANT_X25519_PREFIX: &str = "hw_scope_x25519_v1:";
pub const ROLE_ADMIN_WRAP_PREFIX: &str = "hw_role_admin_v1:";
pub const ROLE_SUPER_WRAP_PREFIX: &str = "hw_role_super_v1:";
pub const CLUSTER_TLS_NODE_WRAP_PREFIX: &str = "hw_tls_node_v1:";

// -----------------------------------------------------------------------------
// Pure-Rust Constant-Time RFC 7748 X25519 Montgomery Ladder (GF(2^255 - 19))
// -----------------------------------------------------------------------------

type Fe = [i64; 16];

const X25519_BASEPOINT_9: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

const FE_121665: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[inline]
fn car25519(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

#[inline]
fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack25519(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[0..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// RFC 7748 constant-time `X25519(scalar, u_coordinate)` Diffie-Hellman scalar multiplication.
pub fn x25519_scalarmult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(point);
    let mut a: Fe = [0; 16];
    a[0] = 1;
    let mut b = x;
    let mut c: Fe = [0; 16];
    let mut d: Fe = [0; 16];
    d[0] = 1;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &FE_121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e2);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    let c_inv = fe_inv(&c);
    let out = fe_mul(&a, &c_inv);
    pack25519(&out)
}

/// Computes the 32-byte `X25519` public key `X25519(secret, 9)` from a 32-byte static secret.
pub fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    x25519_scalarmult(secret, &X25519_BASEPOINT_9)
}

/// Generates a fresh CSPRNG 32-byte static `X25519` `(secret, pubkey)` pair (e.g. for a `Role` encryption key).
pub fn generate_x25519_keypair() -> Result<([u8; 32], [u8; 32]), HwsError> {
    let rng = SystemRandom::new();
    let mut secret = [0u8; 32];
    rng.fill(&mut secret)
        .map_err(|_| HwsError::Validation("OS CSPRNG failed generating X25519 secret".into()))?;
    let pubkey = x25519_public_from_secret(&secret);
    Ok((secret, pubkey))
}

/// Deterministically derives an Admin's static `X25519` `(secret, pubkey)` encryption keypair
/// from their offline 32-byte `Ed25519` admin seed using domain-separated `BLAKE3`.
pub fn derive_admin_x25519_keypair_from_seed(ed25519_seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let secret = blake3::derive_key("HW_ADMIN_X25519_SECRET_V1", ed25519_seed);
    let pubkey = x25519_public_from_secret(&secret);
    (secret, pubkey)
}

/// Converts a 32-byte RFC 8032 `Ed25519` private seed into its birationally equivalent clamped
/// 32-byte `X25519` private scalar (`SHA-512(seed)[0..32]`), matching `ed25519_pubkey_to_x25519`.
pub fn ed25519_seed_to_x25519_secret(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA512, ed25519_seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest.as_ref()[0..32]);
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    scalar
}

/// Converts a 32-byte RFC 8032 `Ed25519` public key (`y` coordinate) into its birationally
/// equivalent 32-byte Montgomery `X25519` public key `u = (1 + y) * (1 - y)^(-1) mod (2^255 - 19)`,
/// enabling a node to seal `X25519` keyboxes directly to any validator or standby replica knowing
/// only its pinned `Ed25519` public key!
pub fn ed25519_pubkey_to_x25519(ed25519_pk: &[u8; 32]) -> Result<[u8; 32], HwsError> {
    let y = unpack25519(ed25519_pk);
    let mut one: Fe = [0; 16];
    one[0] = 1;
    let one_minus_y = fe_sub(&one, &y);
    let denom_bytes = pack25519(&one_minus_y);
    if is_all_zero_32(&denom_bytes) {
        return Err(HwsError::RequestInvalid(
            "Rejected identity/low-order Ed25519 public key (y == 1)".into(),
        ));
    }
    let one_plus_y = fe_add(&one, &y);
    let inv_denom = fe_inv(&one_minus_y);
    let u = pack25519(&fe_mul(&one_plus_y, &inv_denom));
    if is_all_zero_32(&u) {
        return Err(HwsError::RequestInvalid(
            "Rejected low-order Ed25519 public key mapping to u == 0".into(),
        ));
    }
    Ok(u)
}

pub fn decode_x25519_pubkey_hex(raw: &str) -> Result<[u8; 32], HwsError> {
    let t = raw.trim();
    if t.len() != 64 {
        return Err(HwsError::RequestInvalid(format!(
            "Invalid X25519 public key hex length: expected 64, got {}",
            t.len()
        )));
    }
    let bytes = hex::decode(t)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid X25519 pubkey hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| HwsError::RequestInvalid("X25519 pubkey must be 32 bytes".into()))
}

fn is_all_zero_32(b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &x in b {
        acc |= x;
    }
    acc == 0
}

pub fn seal_key32_to_static_x25519(
    prefix: &str,
    aad: &str,
    key32: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
) -> Result<String, HwsError> {
    let (mut eph_sec, eph_pub) = generate_x25519_keypair()?;
    let shared = x25519_scalarmult(&eph_sec, recipient_x25519_pub);
    for b in &mut eph_sec {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    if is_all_zero_32(&shared) {
        return Err(HwsError::RequestInvalid(
            "Rejected low-order X25519 public key".into(),
        ));
    }
    let mut h = blake3::Hasher::new_derive_key("HW_STATIC_X25519_KEYBOX_V1");
    h.update(&shared);
    h.update(&eph_pub);
    h.update(recipient_x25519_pub);
    let kek = *h.finalize().as_bytes();

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
    let nonce = random_nonce_12()?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: key32,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| HwsError::Validation("X25519 keybox AEAD seal failed".into()))?;
    Ok(format!(
        "{prefix}{}:{}:{}",
        hex::encode(eph_pub),
        hex::encode(nonce),
        hex::encode(ct)
    ))
}

pub fn open_key32_with_static_x25519(
    prefix: &str,
    aad: &str,
    envelope: &str,
    recipient_x25519_secret: &[u8; 32],
) -> Result<[u8; 32], HwsError> {
    validate_x25519_keybox_str("x25519_keybox", prefix, envelope)?;
    let rest = envelope
        .strip_prefix(prefix)
        .ok_or_else(|| HwsError::RequestInvalid(format!("Expected prefix '{prefix}'")))?;
    let mut parts = rest.split(':');
    let eph_hex = parts.next().unwrap();
    let nonce_hex = parts.next().unwrap();
    let ct_hex = parts.next().unwrap();
    let eph_pub: [u8; 32] = hex::decode(eph_hex)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid eph pub hex: {e}")))?
        .try_into()
        .map_err(|_| HwsError::RequestInvalid("Ephemeral X25519 key must be 32 bytes".into()))?;
    let nonce = hex::decode(nonce_hex)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid nonce hex: {e}")))?;
    let ct = hex::decode(ct_hex)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid ct hex: {e}")))?;

    let recipient_pub = x25519_public_from_secret(recipient_x25519_secret);
    let shared = x25519_scalarmult(recipient_x25519_secret, &eph_pub);
    if is_all_zero_32(&shared) {
        return Err(HwsError::Unauthorized(
            "Rejected low-order ephemeral X25519 public key".into(),
        ));
    }
    let mut h = blake3::Hasher::new_derive_key("HW_STATIC_X25519_KEYBOX_V1");
    h.update(&shared);
    h.update(&eph_pub);
    h.update(&recipient_pub);
    let kek = *h.finalize().as_bytes();

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            HwsError::Unauthorized(
                "X25519 keybox unseal failed (wrong private key or tampered AAD)".into(),
            )
        })?;
    pt.try_into()
        .map_err(|_| HwsError::RequestInvalid("Unsealed key was not 32 bytes".into()))
}

pub fn validate_x25519_keybox_str(
    field_name: &str,
    expected_prefix: &str,
    val: &str,
) -> Result<(), HwsError> {
    if let Some(rest) = val.strip_prefix(expected_prefix) {
        let mut parts = rest.split(':');
        if let (Some(eph_hex), Some(nonce_hex), Some(ct_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if eph_hex.len() == 64
                && eph_hex.bytes().all(|b| b.is_ascii_hexdigit())
                && nonce_hex.len() == 24
                && nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
                && ct_hex.len() == 96
                && ct_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Ok(());
            }
        }
    }
    Err(HwsError::RequestInvalid(format!(
        "Invalid {field_name}: expected '{expected_prefix}<64hex>:<24hex>:<96hex>'"
    )))
}

// -----------------------------------------------------------------------------
// Canonical Scope Naming & Multi-Role Key Hierarchy Helpers
// -----------------------------------------------------------------------------

/// Computes the canonical scope identifier for `@e2ee(decrypt_by: [...])`.
/// Because `superadmin` automatically inherits decryption over all role-escrowed `@e2ee` columns,
/// `["kyc_admin"]` and `["kyc_admin", "superadmin"]` normalize to the same scope `"kyc_admin"`,
/// whereas `["superadmin"]` alone normalizes to `"superadmin"`.
pub fn canonical_e2ee_scope_id(decrypt_roles: &[String]) -> Option<String> {
    let mut non_super: Vec<String> = decrypt_roles
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty() && r != ROLE_SUPERADMIN)
        .collect();
    non_super.sort();
    non_super.dedup();
    if !non_super.is_empty() {
        return Some(non_super.join("+"));
    }
    let has_super = decrypt_roles
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case(ROLE_SUPERADMIN));
    if has_super {
        Some(ROLE_SUPERADMIN.to_string())
    } else {
        None
    }
}

/// Validates that a string targeting an `@e2ee` `TEXT` field is a well-formed AEAD envelope
/// and matches user-only (`hw_e2ee_v1:`) vs. role-scoped (`hw_e2ee_role_v1:<expected_scope>:`)!
pub fn validate_e2ee_envelope_str(field_name: &str, val: &str) -> Result<(), HwsError> {
    if !is_valid_e2ee_text_envelope(val) {
        return Err(HwsError::RequestInvalid(format!(
            "Field '{field_name}' is marked @e2ee and must be an encrypted 'hw_e2ee_v1:...' or 'hw_e2ee_role_v1:...' envelope (plaintext rejected)"
        )));
    }
    Ok(())
}

pub fn validate_scoped_e2ee_envelope_str(
    field_name: &str,
    expected_scope: Option<&str>,
    val: &str,
) -> Result<(), HwsError> {
    validate_e2ee_envelope_str(field_name, val)?;
    match expected_scope {
        None => {
            if !val.starts_with(E2EE_ENVELOPE_PREFIX) {
                return Err(HwsError::RequestInvalid(format!(
                    "User-only @e2ee field '{field_name}' must use 'hw_e2ee_v1:...' envelope"
                )));
            }
        }
        Some(scope) => {
            let prefix = format!("{E2EE_ROLE_ENVELOPE_PREFIX}{scope}:");
            if !val.starts_with(&prefix) {
                return Err(HwsError::RequestInvalid(format!(
                    "Role-escrowed @e2ee field '{field_name}' requires scope '{scope}' ('{prefix}<epoch>:<nonce>:<ct>')"
                )));
            }
        }
    }
    Ok(())
}

/// Seals a Role's 32-byte `role_x25519_secret` to an authorized Admin's `admin_x25519_pub` (`hw_role_admin_v1:...`).
pub fn seal_role_secret_for_admin(
    role_name: &str,
    key_epoch: u64,
    admin_id: &str,
    role_x25519_secret: &[u8; 32],
    admin_x25519_pub: &[u8; 32],
) -> Result<String, HwsError> {
    let aad = format!(
        "HW_ROLE_ADMIN_KEY_V1:{}:{}:{}",
        role_name.trim().to_ascii_lowercase(),
        key_epoch,
        admin_id.trim().to_ascii_lowercase()
    );
    seal_key32_to_static_x25519(
        ROLE_ADMIN_WRAP_PREFIX,
        &aad,
        role_x25519_secret,
        admin_x25519_pub,
    )
}

/// Unseals a Role's 32-byte `role_x25519_secret` using an Admin's personal `admin_x25519_secret`.
pub fn open_role_secret_as_admin(
    role_name: &str,
    key_epoch: u64,
    admin_id: &str,
    wrapped: &str,
    admin_x25519_secret: &[u8; 32],
) -> Result<[u8; 32], HwsError> {
    let aad = format!(
        "HW_ROLE_ADMIN_KEY_V1:{}:{}:{}",
        role_name.trim().to_ascii_lowercase(),
        key_epoch,
        admin_id.trim().to_ascii_lowercase()
    );
    open_key32_with_static_x25519(
        ROLE_ADMIN_WRAP_PREFIX,
        &aad,
        wrapped,
        admin_x25519_secret,
    )
}

/// Seals an operational Role's `role_x25519_secret` (e.g. `kyc_admin`) to the `superadmin` role's
/// `superadmin_role_x25519_pub` (`hw_role_super_v1:...`) so any `1` active `superadmin` inherits
/// decryption over all operational role scopes without re-wrapping user records!
pub fn seal_subrole_secret_for_superadmin_role(
    role_name: &str,
    key_epoch: u64,
    superadmin_epoch: u64,
    role_x25519_secret: &[u8; 32],
    superadmin_role_x25519_pub: &[u8; 32],
) -> Result<String, HwsError> {
    let aad = format!(
        "HW_ROLE_SUPER_ESCROW_V1:{}:{}:{}",
        role_name.trim().to_ascii_lowercase(),
        key_epoch,
        superadmin_epoch
    );
    seal_key32_to_static_x25519(
        ROLE_SUPER_WRAP_PREFIX,
        &aad,
        role_x25519_secret,
        superadmin_role_x25519_pub,
    )
}

pub fn open_subrole_secret_with_superadmin_role(
    role_name: &str,
    key_epoch: u64,
    superadmin_epoch: u64,
    wrapped: &str,
    superadmin_role_x25519_secret: &[u8; 32],
) -> Result<[u8; 32], HwsError> {
    let aad = format!(
        "HW_ROLE_SUPER_ESCROW_V1:{}:{}:{}",
        role_name.trim().to_ascii_lowercase(),
        key_epoch,
        superadmin_epoch
    );
    open_key32_with_static_x25519(
        ROLE_SUPER_WRAP_PREFIX,
        &aad,
        wrapped,
        superadmin_role_x25519_secret,
    )
}

/// Unseals a user's compartmentalized 32-byte `ScopeDataKey` (`hw_scope_x25519_v1:...`) using the
/// authorized role's 32-byte `role_x25519_secret`.
pub fn open_user_scope_grant_with_role_secret(
    principal_id: &str,
    scope_id: &str,
    key_epoch: u64,
    wrapped_grant: &str,
    role_x25519_secret: &[u8; 32],
) -> Result<[u8; 32], HwsError> {
    let aad = canonical_scope_grant_aad(principal_id, scope_id, key_epoch);
    open_key32_with_static_x25519(
        SCOPE_GRANT_X25519_PREFIX,
        &aad,
        wrapped_grant,
        role_x25519_secret,
    )
}

/// Decrypts a role-scoped `@e2ee(decrypt_by: [...])` column ciphertext (`hw_e2ee_role_v1:...`)
/// using the unsealed 32-byte `scope_key`, verifying `(scope_id, key_epoch, principal_id, sql_table, column)` AAD!
pub fn decrypt_scoped_column_with_scope_key(
    scope_key: &[u8; 32],
    principal_id: &str,
    sql_table: &str,
    column: &str,
    envelope: &str,
) -> Result<Vec<u8>, HwsError> {
    validate_e2ee_envelope_str(column, envelope)?;
    let rest = envelope.strip_prefix(E2EE_ROLE_ENVELOPE_PREFIX).ok_or_else(|| {
        HwsError::RequestInvalid("Expected hw_e2ee_role_v1:<scope>:<epoch>:<nonce>:<ct>".into())
    })?;
    let mut parts = rest.split(':');
    let scope_id = parts
        .next()
        .ok_or_else(|| HwsError::RequestInvalid("Missing scope_id".into()))?;
    let epoch: u64 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HwsError::RequestInvalid("Invalid scope key_epoch".into()))?;
    let nonce_hex = parts
        .next()
        .ok_or_else(|| HwsError::RequestInvalid("Missing nonce".into()))?;
    let ct_hex = parts
        .next()
        .ok_or_else(|| HwsError::RequestInvalid("Missing ciphertext".into()))?;
    let nonce = hex::decode(nonce_hex)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid E2EE nonce: {e}")))?;
    let ct = hex::decode(ct_hex)
        .map_err(|e| HwsError::RequestInvalid(format!("Invalid E2EE ciphertext: {e}")))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(scope_key));
    let aad = canonical_scoped_e2ee_col_aad(scope_id, epoch, principal_id, sql_table, column);
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            HwsError::Unauthorized(format!(
                "Scoped @e2ee decryption failed for '{sql_table}.{column}' (wrong scope key or AAD tamper detected)"
            ))
        })?;
    unpad_e2ee_plaintext(pt)
}

pub fn decrypt_scoped_column_str_with_scope_key(
    scope_key: &[u8; 32],
    principal_id: &str,
    sql_table: &str,
    column: &str,
    envelope: &str,
) -> Result<String, HwsError> {
    let bytes = decrypt_scoped_column_with_scope_key(scope_key, principal_id, sql_table, column, envelope)?;
    String::from_utf8(bytes)
        .map_err(|e| HwsError::RequestInvalid(format!("Decrypted @e2ee UTF-8 error: {e}")))
}

/// Validates that a `wrapped_udk` string stored on `<principal>_keys` is a well-formed
/// 32-byte `UserDataKey` AEAD ciphertext (`hw_udk_seed_v1:...` or `hw_udk_x25519_v1:...`).
pub fn validate_wrapped_udk_str(field_name: &str, val: &str) -> Result<(), HwsError> {
    if let Some(rest) = val.strip_prefix(UDK_SEED_WRAP_PREFIX) {
        let Some((nonce_hex, ct_hex)) = rest.split_once(':') else {
            return Err(HwsError::RequestInvalid(format!(
                "Malformed {field_name}: expected hw_udk_seed_v1:<24-hex-nonce>:<96-hex-ct>"
            )));
        };
        if nonce_hex.len() == 24
            && nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            && ct_hex.len() == 96
            && ct_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(());
        }
    } else if val.starts_with(UDK_X25519_WRAP_PREFIX) {
        return validate_x25519_keybox_str(field_name, UDK_X25519_WRAP_PREFIX, val);
    }
    Err(HwsError::RequestInvalid(format!(
        "Invalid {field_name}: expected 'hw_udk_seed_v1:<24hex>:<96hex>' or 'hw_udk_x25519_v1:<64hex>:<24hex>:<96hex>'"
    )))
}

fn canonical_e2ee_col_aad(principal_id: &str, sql_table: &str, column: &str) -> String {
    format!(
        "HW_E2EE_COL_V1:{}:{}:{}",
        principal_id.trim().to_ascii_lowercase(),
        sql_table.trim().to_ascii_lowercase(),
        column.trim().to_ascii_lowercase()
    )
}

fn canonical_scoped_e2ee_col_aad(
    scope_id: &str,
    key_epoch: u64,
    principal_id: &str,
    sql_table: &str,
    column: &str,
) -> String {
    format!(
        "HW_E2EE_ROLE_COL_V1:{}:{}:{}:{}:{}",
        scope_id.trim().to_ascii_lowercase(),
        key_epoch,
        principal_id.trim().to_ascii_lowercase(),
        sql_table.trim().to_ascii_lowercase(),
        column.trim().to_ascii_lowercase()
    )
}

fn canonical_scope_grant_aad(principal_id: &str, scope_id: &str, key_epoch: u64) -> String {
    format!(
        "HW_SCOPE_GRANT_V1:{}:{}:{}",
        principal_id.trim().to_ascii_lowercase(),
        scope_id.trim().to_ascii_lowercase(),
        key_epoch
    )
}

fn canonical_udk_wrap_aad(principal_id: &str, key_id: &str) -> String {
    format!(
        "HW_UDK_WRAP_V1:{}:{}",
        principal_id.trim().to_ascii_lowercase(),
        key_id.trim()
    )
}

fn random_nonce_12() -> Result<[u8; 12], HwsError> {
    let rng = SystemRandom::new();
    let mut n = [0u8; 12];
    rng.fill(&mut n)
        .map_err(|_| HwsError::Validation("OS CSPRNG failed generating 12-byte AEAD nonce".into()))?;
    Ok(n)
}

fn pad_e2ee_plaintext(plaintext: &[u8]) -> Result<Vec<u8>, HwsError> {
    let orig_len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| HwsError::RequestInvalid("@e2ee plaintext exceeds u32 max".into()))?;
    let framed_len = 8usize
        .checked_add(plaintext.len())
        .ok_or_else(|| HwsError::RequestInvalid("@e2ee padded length overflow".into()))?;
    let padded_len = framed_len
        .max(E2EE_PADDING_BLOCK_BYTES)
        .next_multiple_of(E2EE_PADDING_BLOCK_BYTES);
    let mut buf = vec![0u8; padded_len];
    buf[0..4].copy_from_slice(&E2EE_PAD_MAGIC);
    buf[4..8].copy_from_slice(&orig_len_u32.to_le_bytes());
    buf[8..8 + plaintext.len()].copy_from_slice(plaintext);
    Ok(buf)
}

fn unpad_e2ee_plaintext(mut decrypted: Vec<u8>) -> Result<Vec<u8>, HwsError> {
    if decrypted.len() >= E2EE_PADDING_BLOCK_BYTES
        && decrypted.len().is_multiple_of(E2EE_PADDING_BLOCK_BYTES)
        && decrypted[0..4] == E2EE_PAD_MAGIC
    {
        let orig_len =
            u32::from_le_bytes([decrypted[4], decrypted[5], decrypted[6], decrypted[7]]) as usize;
        if 8usize.saturating_add(orig_len) > decrypted.len()
            || !decrypted[8 + orig_len..].iter().all(|&b| b == 0)
        {
            wipe_slice(&mut decrypted);
            return Err(HwsError::RequestInvalid(
                "Corrupted @e2ee HWP1 length-hiding padding frame".into(),
            ));
        }
        let out = decrypted[8..8 + orig_len].to_vec();
        wipe_slice(&mut decrypted);
        return Ok(out);
    }
    Ok(decrypted)
}

/// Client-custodied 32-byte symmetric Master Data Key (`ChaCha20-Poly1305`) for `@e2ee` columns.
/// Stored in an isolated `mlock`ed, volatile-zeroizing `LockedSecret32` page; never transmitted in
/// plaintext to any Heartwood validator or admin.
#[derive(Clone, PartialEq, Eq)]
pub struct UserDataKey(LockedSecret32);

impl std::fmt::Debug for UserDataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserDataKey([REDACTED])")
    }
}

impl UserDataKey {
    pub fn generate() -> Result<Self, HwsError> {
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| HwsError::Validation("OS CSPRNG failed generating UserDataKey".into()))?;
        Ok(Self(LockedSecret32::from_mut_and_wipe(&mut key)))
    }

    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        Self(LockedSecret32::from_mut_and_wipe(&mut bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Deterministically derives a compartmentalized 32-byte `ScopeDataKey` for a role-escrowed
    /// `@e2ee(decrypt_by: [...])` scope (`scope_id`, e.g. `"kyc_admin"`).
    /// Sharing this derived `ScopeDataKey` with `kyc_admin` NEVER exposes the user's master `UDK`
    /// or any other scope!
    pub fn derive_scope_key(&self, scope_id: &str) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(self.0.as_bytes());
        h.update(b"HW_UDK_SCOPE_KEY_V1\0");
        h.update(scope_id.trim().to_ascii_lowercase().as_bytes());
        *h.finalize().as_bytes()
    }

    /// Seals the compartmentalized 32-byte `ScopeDataKey` for `scope_id` to a Role's public `X25519`
    /// encryption key (`hw_scope_x25519_v1:...`) for submission in `scope_grants`.
    pub fn seal_scope_grant_for_role(
        &self,
        principal_id: &str,
        scope_id: &str,
        key_epoch: u64,
        role_x25519_pub: &[u8; 32],
    ) -> Result<String, HwsError> {
        let mut sdk = self.derive_scope_key(scope_id);
        let aad = canonical_scope_grant_aad(principal_id, scope_id, key_epoch);
        let res = seal_key32_to_static_x25519(SCOPE_GRANT_X25519_PREFIX, &aad, &sdk, role_x25519_pub);
        wipe_slice(&mut sdk);
        res
    }

    /// Encrypts a role-escrowed `@e2ee(decrypt_by: [...])` column into
    /// `hw_e2ee_role_v1:<scope_id>:<key_epoch>:<24-hex-nonce>:<ct-hex>` using `64`-byte length-hiding padding.
    pub fn encrypt_scoped_column(
        &self,
        scope_id: &str,
        key_epoch: u64,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        plaintext: &[u8],
    ) -> Result<String, HwsError> {
        let norm_scope = scope_id.trim().to_ascii_lowercase();
        let mut sdk = self.derive_scope_key(&norm_scope);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&sdk));
        wipe_slice(&mut sdk);
        let nonce = random_nonce_12()?;
        let aad = canonical_scoped_e2ee_col_aad(&norm_scope, key_epoch, principal_id, sql_table, column);
        let mut padded = pad_e2ee_plaintext(plaintext)?;
        let ct_res = cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded,
                aad: aad.as_bytes(),
            },
        );
        wipe_slice(&mut padded);
        let ct = ct_res
            .map_err(|_| HwsError::Validation("Scoped @e2ee AEAD encryption failed".into()))?;
        Ok(format!(
            "{E2EE_ROLE_ENVELOPE_PREFIX}{norm_scope}:{key_epoch}:{}:{}",
            hex::encode(nonce),
            hex::encode(ct)
        ))
    }

    pub fn encrypt_scoped_column_str(
        &self,
        scope_id: &str,
        key_epoch: u64,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        plaintext: &str,
    ) -> Result<String, HwsError> {
        self.encrypt_scoped_column(
            scope_id,
            key_epoch,
            principal_id,
            sql_table,
            column,
            plaintext.as_bytes(),
        )
    }

    /// Decrypts either a user-only `hw_e2ee_v1:...` OR a role-scoped `hw_e2ee_role_v1:<scope>:...`
    /// column envelope as the owning user (deriving `SDK` automatically from `UDK` when scoped!).
    pub fn wrap_for_seed(
        &self,
        principal_id: &str,
        key_id: &str,
        ed25519_seed: &[u8; 32],
    ) -> Result<String, HwsError> {
        let kek = blake3::derive_key("HW_UDK_SEED_WRAP_V1", ed25519_seed);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let nonce = random_nonce_12()?;
        let aad = canonical_udk_wrap_aad(principal_id, key_id);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: self.0.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| HwsError::Validation("UDK seed-wrap AEAD encryption failed".into()))?;
        Ok(format!(
            "{UDK_SEED_WRAP_PREFIX}{}:{}",
            hex::encode(nonce),
            hex::encode(ct)
        ))
    }

    pub fn unwrap_with_seed(
        wrapped: &str,
        principal_id: &str,
        key_id: &str,
        ed25519_seed: &[u8; 32],
    ) -> Result<Self, HwsError> {
        validate_wrapped_udk_str("wrapped_udk", wrapped)?;
        let rest = wrapped.strip_prefix(UDK_SEED_WRAP_PREFIX).ok_or_else(|| {
            HwsError::Unauthorized("wrapped_udk is not a seed-wrapped hw_udk_seed_v1 envelope".into())
        })?;
        let (nonce_hex, ct_hex) = rest
            .split_once(':')
            .ok_or_else(|| HwsError::RequestInvalid("Malformed hw_udk_seed_v1".into()))?;
        let nonce = hex::decode(nonce_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid UDK nonce hex: {e}")))?;
        let ct = hex::decode(ct_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid UDK ciphertext hex: {e}")))?;
        let kek = blake3::derive_key("HW_UDK_SEED_WRAP_V1", ed25519_seed);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let aad = canonical_udk_wrap_aad(principal_id, key_id);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                HwsError::Unauthorized(
                    "UDK unwrap failed (wrong seed, tampered ciphertext, or mismatched principal/key_id)"
                        .into(),
                )
            })?;
        let mut arr: [u8; 32] = pt
            .try_into()
            .map_err(|_| HwsError::RequestInvalid("Unwrapped UDK was not 32 bytes".into()))?;
        Ok(Self(LockedSecret32::from_mut_and_wipe(&mut arr)))
    }

    pub fn seal_for_device_x25519(
        &self,
        principal_id: &str,
        target_key_id: &str,
        recipient_x25519_pub: &[u8; 32],
    ) -> Result<String, HwsError> {
        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| HwsError::Validation("Failed generating ephemeral X25519 key".into()))?;
        let eph_pub = eph_priv
            .compute_public_key()
            .map_err(|_| HwsError::Validation("Failed computing ephemeral X25519 pubkey".into()))?;
        let mut eph_pub_bytes = [0u8; 32];
        eph_pub_bytes.copy_from_slice(eph_pub.as_ref());

        let peer = UnparsedPublicKey::new(&X25519, recipient_x25519_pub);
        let kek = agree_ephemeral(eph_priv, &peer, |shared| {
            let mut h = blake3::Hasher::new_derive_key("HW_UDK_X25519_BOX_V1");
            h.update(shared);
            h.update(&eph_pub_bytes);
            h.update(recipient_x25519_pub);
            *h.finalize().as_bytes()
        })
        .map_err(|_| HwsError::RequestInvalid("Invalid recipient X25519 public key".into()))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let nonce = random_nonce_12()?;
        let aad = canonical_udk_wrap_aad(principal_id, target_key_id);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: self.0.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| HwsError::Validation("UDK X25519 seal failed".into()))?;
        Ok(format!(
            "{UDK_X25519_WRAP_PREFIX}{}:{}:{}",
            hex::encode(eph_pub_bytes),
            hex::encode(nonce),
            hex::encode(ct)
        ))
    }

    pub fn open_for_device_x25519(
        wrapped: &str,
        principal_id: &str,
        target_key_id: &str,
        recipient_x25519_secret: &[u8; 32],
    ) -> Result<Self, HwsError> {
        validate_wrapped_udk_str("wrapped_udk", wrapped)?;
        let rest = wrapped.strip_prefix(UDK_X25519_WRAP_PREFIX).ok_or_else(|| {
            HwsError::RequestInvalid("Expected hw_udk_x25519_v1 envelope".into())
        })?;
        let mut parts = rest.split(':');
        let eph_hex = parts
            .next()
            .ok_or_else(|| HwsError::RequestInvalid("Missing eph pubkey".into()))?;
        let nonce_hex = parts
            .next()
            .ok_or_else(|| HwsError::RequestInvalid("Missing nonce".into()))?;
        let ct_hex = parts
            .next()
            .ok_or_else(|| HwsError::RequestInvalid("Missing ciphertext".into()))?;
        let eph_pub: [u8; 32] = hex::decode(eph_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid eph pubkey hex: {e}")))?
            .try_into()
            .map_err(|_| HwsError::RequestInvalid("Ephemeral pubkey must be 32 bytes".into()))?;
        let nonce = hex::decode(nonce_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid nonce hex: {e}")))?;
        let ct = hex::decode(ct_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid ct hex: {e}")))?;

        let recipient_pub = x25519_public_from_secret(recipient_x25519_secret);
        let shared = x25519_scalarmult(recipient_x25519_secret, &eph_pub);
        if is_all_zero_32(&shared) {
            return Err(HwsError::Unauthorized(
                "Rejected low-order ephemeral X25519 public key".into(),
            ));
        }
        let mut h = blake3::Hasher::new_derive_key("HW_UDK_X25519_BOX_V1");
        h.update(&shared);
        h.update(&eph_pub);
        h.update(&recipient_pub);
        let kek = *h.finalize().as_bytes();

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let aad = canonical_udk_wrap_aad(principal_id, target_key_id);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                HwsError::Unauthorized(
                    "UDK X25519 unseal failed (wrong device key or tampered AAD)".into(),
                )
            })?;
        let mut arr: [u8; 32] = pt
            .try_into()
            .map_err(|_| HwsError::RequestInvalid("Unsealed UDK was not 32 bytes".into()))?;
        Ok(Self(LockedSecret32::from_mut_and_wipe(&mut arr)))
    }

    pub fn encrypt_column(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        plaintext: &[u8],
    ) -> Result<String, HwsError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.0.as_bytes()));
        let nonce = random_nonce_12()?;
        let aad = canonical_e2ee_col_aad(principal_id, sql_table, column);
        let mut padded = pad_e2ee_plaintext(plaintext)?;
        let ct_res = cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded,
                aad: aad.as_bytes(),
            },
        );
        wipe_slice(&mut padded);
        let ct = ct_res
            .map_err(|_| HwsError::Validation("Column @e2ee AEAD encryption failed".into()))?;
        Ok(format!(
            "{E2EE_ENVELOPE_PREFIX}{}:{}",
            hex::encode(nonce),
            hex::encode(ct)
        ))
    }

    pub fn encrypt_column_str(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        plaintext: &str,
    ) -> Result<String, HwsError> {
        self.encrypt_column(principal_id, sql_table, column, plaintext.as_bytes())
    }

    pub fn decrypt_column(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        envelope: &str,
    ) -> Result<Vec<u8>, HwsError> {
        validate_e2ee_envelope_str(column, envelope)?;
        if let Some(rest) = envelope.strip_prefix(E2EE_ROLE_ENVELOPE_PREFIX) {
            let scope_id = rest
                .split(':')
                .next()
                .ok_or_else(|| HwsError::RequestInvalid("Malformed hw_e2ee_role_v1".into()))?;
            let mut sdk = self.derive_scope_key(scope_id);
            let res = decrypt_scoped_column_with_scope_key(
                &sdk,
                principal_id,
                sql_table,
                column,
                envelope,
            );
            wipe_slice(&mut sdk);
            return res;
        }
        let rest = envelope
            .strip_prefix(E2EE_ENVELOPE_PREFIX)
            .ok_or_else(|| HwsError::RequestInvalid("Missing hw_e2ee_v1 prefix".into()))?;
        let (nonce_hex, ct_hex) = rest
            .split_once(':')
            .ok_or_else(|| HwsError::RequestInvalid("Malformed hw_e2ee_v1 envelope".into()))?;
        let nonce = hex::decode(nonce_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid E2EE nonce: {e}")))?;
        let ct = hex::decode(ct_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid E2EE ciphertext: {e}")))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.0.as_bytes()));
        let aad = canonical_e2ee_col_aad(principal_id, sql_table, column);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                HwsError::Unauthorized(format!(
                    "@e2ee decryption failed for '{sql_table}.{column}' (wrong UDK or cross-row/cross-column AAD tamper detected)"
                ))
            })?;
        unpad_e2ee_plaintext(pt)
    }

    pub fn decrypt_column_str(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        envelope: &str,
    ) -> Result<String, HwsError> {
        let bytes = self.decrypt_column(principal_id, sql_table, column, envelope)?;
        String::from_utf8(bytes)
            .map_err(|e| HwsError::RequestInvalid(format!("Decrypted @e2ee UTF-8 error: {e}")))
    }

    pub fn encrypt_binary_column(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, HwsError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.0.as_bytes()));
        let nonce = random_nonce_12()?;
        let aad = canonical_e2ee_col_aad(principal_id, sql_table, column);
        let mut padded = pad_e2ee_plaintext(plaintext)?;
        let ct_res = cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded,
                aad: aad.as_bytes(),
            },
        );
        wipe_slice(&mut padded);
        let ct = ct_res
            .map_err(|_| HwsError::Validation("Binary @e2ee AEAD encryption failed".into()))?;
        let mut out = Vec::with_capacity(8 + 12 + ct.len());
        out.extend_from_slice(E2EE_BYTES_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_binary_column(
        &self,
        principal_id: &str,
        sql_table: &str,
        column: &str,
        frame: &[u8],
    ) -> Result<Vec<u8>, HwsError> {
        if !frame.starts_with(E2EE_BYTES_MAGIC) || frame.len() < 8 + 12 + 16 {
            return Err(HwsError::RequestInvalid(format!(
                "Invalid HWE2EE1 binary frame for '{sql_table}.{column}'"
            )));
        }
        let nonce = &frame[8..20];
        let ct = &frame[20..];
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.0.as_bytes()));
        let aad = canonical_e2ee_col_aad(principal_id, sql_table, column);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                HwsError::Unauthorized(format!(
                    "Binary @e2ee decryption failed for '{sql_table}.{column}' (wrong UDK or AAD tamper)"
                ))
            })?;
        unpad_e2ee_plaintext(pt)
    }
}

pub struct DevicePairingReceiver {
    key_id: String,
    priv_key: EphemeralPrivateKey,
    pub_bytes: [u8; 32],
}

impl DevicePairingReceiver {
    pub fn generate(key_id: impl Into<String>) -> Result<Self, HwsError> {
        let rng = SystemRandom::new();
        let priv_key = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| HwsError::Validation("Failed generating pairing X25519 key".into()))?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| HwsError::Validation("Failed computing pairing X25519 pubkey".into()))?;
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(pub_key.as_ref());
        Ok(Self {
            key_id: key_id.into(),
            priv_key,
            pub_bytes,
        })
    }

    pub fn x25519_pubkey_bytes(&self) -> [u8; 32] {
        self.pub_bytes
    }

    pub fn open_sealed_udk(self, principal_id: &str, wrapped: &str) -> Result<UserDataKey, HwsError> {
        validate_wrapped_udk_str("wrapped_udk", wrapped)?;
        let rest = wrapped.strip_prefix(UDK_X25519_WRAP_PREFIX).ok_or_else(|| {
            HwsError::RequestInvalid("Expected hw_udk_x25519_v1 sealed UDK envelope".into())
        })?;
        let mut parts = rest.split(':');
        let eph_hex = parts.next().unwrap();
        let nonce_hex = parts.next().unwrap();
        let ct_hex = parts.next().unwrap();
        let eph_pub_vec = hex::decode(eph_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid ephemeral X25519 hex: {e}")))?;
        let nonce = hex::decode(nonce_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid nonce hex: {e}")))?;
        let ct = hex::decode(ct_hex)
            .map_err(|e| HwsError::RequestInvalid(format!("Invalid ciphertext hex: {e}")))?;

        let my_pub = self.pub_bytes;
        let peer = UnparsedPublicKey::new(&X25519, &eph_pub_vec);
        let kek = agree_ephemeral(self.priv_key, &peer, |shared| {
            let mut h = blake3::Hasher::new_derive_key("HW_UDK_X25519_BOX_V1");
            h.update(shared);
            h.update(&eph_pub_vec);
            h.update(&my_pub);
            *h.finalize().as_bytes()
        })
        .map_err(|_| HwsError::Unauthorized("X25519 UDK unseal key agreement failed".into()))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let aad = canonical_udk_wrap_aad(principal_id, &self.key_id);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                HwsError::Unauthorized(
                    "X25519 UDK unseal AEAD verification failed (wrong key or tampered AAD)".into(),
                )
            })?;
        let mut arr: [u8; 32] = pt
            .try_into()
            .map_err(|_| HwsError::RequestInvalid("Unsealed UDK was not 32 bytes".into()))?;
        Ok(UserDataKey(LockedSecret32::from_mut_and_wipe(&mut arr)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_64_byte_block_padding_hides_short_vs_medium_plaintext_lengths() {
        let udk = UserDataKey::generate().unwrap();
        let pid = "acc_alice_001";

        // 0..=56 byte plaintexts all fit inside the first 64-byte HWP1 block (`80`-byte AEAD ct = `160` hex chars)
        let ct_empty = udk.encrypt_column_str(pid, "account", "note", "").unwrap();
        let ct_1b = udk.encrypt_column_str(pid, "account", "note", "A").unwrap();
        let ct_ssn = udk
            .encrypt_column_str(pid, "account", "note", "SSN-123-45-6789")
            .unwrap();
        let ct_56b = udk
            .encrypt_column_str(pid, "account", "note", &"X".repeat(56))
            .unwrap();

        assert_eq!(ct_empty.len(), ct_1b.len());
        assert_eq!(ct_1b.len(), ct_ssn.len());
        assert_eq!(ct_ssn.len(), ct_56b.len());
        // Prefix `hw_e2ee_v1:` (11) + nonce (24) + `:` (1) + 80-byte ct hex (160) = 196 chars
        assert_eq!(ct_1b.len(), 11 + 24 + 1 + 160);

        // Role-scoped `@e2ee(decrypt_by: [kyc_admin])` obeys the exact same 64-byte length hiding!
        let s_short = udk
            .encrypt_scoped_column_str("kyc_admin", 1, pid, "account", "tax_id", "SG-1")
            .unwrap();
        let s_long = udk
            .encrypt_scoped_column_str(
                "kyc_admin",
                1,
                pid,
                "account",
                "tax_id",
                "US-EIN-99-88776655-VERIFIED-CORP-ENTITY",
            )
            .unwrap();
        assert_eq!(s_short.len(), s_long.len());

        // 57..=120 byte plaintexts advance uniformly to the 128-byte block (`144`-byte ct = `288` hex chars)
        let ct_57b = udk
            .encrypt_column_str(pid, "account", "note", &"Y".repeat(57))
            .unwrap();
        let ct_120b = udk
            .encrypt_column_str(pid, "account", "note", &"Z".repeat(120))
            .unwrap();
        assert_eq!(ct_57b.len(), ct_120b.len());
        assert_eq!(ct_57b.len(), 11 + 24 + 1 + 288);

        // Exact round-trip recovery including binary frames ending in `0x80 0x00`!
        assert_eq!(
            udk.decrypt_column_str(pid, "account", "note", &ct_empty)
                .unwrap(),
            ""
        );
        assert_eq!(
            udk.decrypt_column_str(pid, "account", "note", &ct_1b)
                .unwrap(),
            "A"
        );
        assert_eq!(
            udk.decrypt_column_str(pid, "account", "note", &ct_57b)
                .unwrap(),
            "Y".repeat(57)
        );
        assert_eq!(
            udk.decrypt_column_str(pid, "account", "tax_id", &s_long)
                .unwrap(),
            "US-EIN-99-88776655-VERIFIED-CORP-ENTITY"
        );

        let tricky_bin = [0x00u8, 0x80, 0x00, 0xFF, 0x80, 0x00];
        let bin_ct = udk
            .encrypt_binary_column(pid, "kyc", "raw_doc", &tricky_bin)
            .unwrap();
        assert_eq!(bin_ct.len(), 8 + 12 + 80);
        assert_eq!(
            udk.decrypt_binary_column(pid, "kyc", "raw_doc", &bin_ct)
                .unwrap(),
            tricky_bin
        );
    }

    #[test]
    fn ed25519_to_x25519_birational_map_matches_ring_keypair_and_seals_node_keyboxes() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        for b in [0x11u8, 0x42, 0x7F, 0xA9, 0xFE] {
            let mut seed = [0u8; 32];
            for (idx, slot) in seed.iter_mut().enumerate() {
                *slot = b.wrapping_add((idx as u8).wrapping_mul(17));
            }
            let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
            let mut ed_pk = [0u8; 32];
            ed_pk.copy_from_slice(kp.public_key().as_ref());

            let x_sec = ed25519_seed_to_x25519_secret(&seed);
            let x_pub_from_sec = x25519_public_from_secret(&x_sec);
            let x_pub_from_ed = ed25519_pubkey_to_x25519(&ed_pk).unwrap();
            assert_eq!(
                x_pub_from_sec, x_pub_from_ed,
                "Birational Ed25519->X25519 public key MUST match clamped SHA-512(seed)[0..32] X25519 scalar!"
            );

            let cert_dek = [b ^ 0x5A; 32];
            let aad = "HW_CLUSTER_TLS_DEK_V1:epoch=1:node=101";
            let box_str = seal_key32_to_static_x25519(
                CLUSTER_TLS_NODE_WRAP_PREFIX,
                aad,
                &cert_dek,
                &x_pub_from_ed,
            )
            .unwrap();
            let unwrapped = open_key32_with_static_x25519(
                CLUSTER_TLS_NODE_WRAP_PREFIX,
                aad,
                &box_str,
                &x_sec,
            )
            .unwrap();
            assert_eq!(unwrapped, cert_dek);
        }
    }
}
