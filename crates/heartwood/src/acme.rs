//! Built-In BFT-Replicated RFC 8555 ACME v2 + Port-`443` `TLS-ALPN-01` (RFC 8737) + Pure-Rust
//! AWS SigV4 Route 53 `DNS-01` Wildcard SSL Certificate Manager.
//!
//! Architectural & Security Guarantees:
//! 1. **Split-Trust Boundary (`443` WebPKI Outer + `19080` Private `PlatformRootCa` Mesh):**
//!    Internal validator-to-validator mesh (`19080`) NEVER trusts public CAs. Public HTTPS (`443`)
//!    uses automated WebPKI certificates so browsers (`Flutter Web / WASM`, `fetch`, `EventSource`)
//!    connect natively, while Heartwood's inner `Ed25519`-pinned `X25519` PFS envelope encryption
//!    guarantees even a compromised public SSL CA cannot MITM or decrypt Heartwood traffic.
//! 2. **Single-Proposer Issuance + `X25519`-Sealed BFT Distribution (`SPACE_TLS_CERTIFICATES`):**
//!    Only 1 healthy Core Validator places an ACME order per renewal cycle (`2/3` certificate
//!    lifetime — ready for both 90-day and 47-day certificates). The private TLS key is encrypted
//!    under a random 32-byte `cert_dek` and sealed into per-node birational `Ed25519 -> X25519`
//!    keyboxes (`wrapped_cert_deks`) for all 5 Core Validators and registered Standby Elastic
//!    Replicas—giving newly awakened Elastic Replicas **`0 ms` HTTPS readiness** from the BFT
//!    snapshot with **zero plaintext private key bytes** in state, WAL, or forensic exports!
//! 3. **Single Best Challenge Auto-Routing:**
//!    - **Explicit Domains (`api.yourdomain.com`)** -> Port-`443` `TLS-ALPN-01` (`acme-tls/1`) +
//!      `/.well-known/acme-challenge/{token}` backed by `SPACE_ACME_CHALLENGES` (zero Port `80`
//!      required, zero DNS credentials, works across 5-IP multi-value DNS!).
//!    - **Wildcard Domains (`*.yourdomain.com`)** -> BFT-delegated AWS Route 53 `DNS-01` (`Z_ACME_ONLY`
//!      `_acme-challenge` `CNAME` sub-zone isolation via keyless EC2 `IMDSv2` IAM Role or scoped
//!      credentials on the AWS validator ONLY—zero AWS keys on GCP, Azure, Hetzner, or OCI!).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Path as AxumPath;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use heartwood_bft::MysticetiNode;
use heartwood_schema::{
    CLUSTER_TLS_NODE_WRAP_PREFIX, ed25519_pubkey_to_x25519, open_key32_with_static_x25519,
    seal_key32_to_static_x25519,
};
use heartwood_storage::{
    AcmeChallengeKind, AcmeChallengeRecord, CmdPayload, HeartwoodDatabase,
    PersistedClusterTlsBundle, StateMachineCmd, canonical_acme_challenge_proof_bytes,
    canonical_acme_dns_ready_proof_bytes, canonical_acme_remove_proof_bytes,
    canonical_cluster_tls_bundle_proof_bytes,
};
use heartwood_wal::wipe_slice;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as RingKeyPair};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::envelope::{DynamicTlsCertResolver, hostname_matches_cert_domains};
use crate::security::verify_signed_admin_headers;

pub const LETS_ENCRYPT_PROD_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const DEFAULT_ROUTE53_ENDPOINT: &str = "https://route53.amazonaws.com";
pub const DEFAULT_EC2_IMDS_ENDPOINT: &str = "http://169.254.169.254";

// =============================================================================
// Pure-Rust RFC 5280 ASN.1 DER X.509 `Validity` (`notBefore` / `notAfter`) Parser
// =============================================================================

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if (first_len & 0x80) == 0 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

/// Howard Hinnant's Gregorian civil-date to Unix epoch days algorithm (exact across all leap years).
fn days_from_civil_utc(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_two_digits(b: &[u8]) -> Option<u32> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some(((b[0] - b'0') as u32) * 10 + ((b[1] - b'0') as u32))
}

fn parse_asn1_time_ms(tag: u8, raw: &[u8]) -> Option<u64> {
    if !raw.ends_with(b"Z") {
        return None;
    }
    let body = &raw[..raw.len() - 1];
    let (year, rest) = match tag {
        // RFC 5280 §4.1.2.5.1 UTCTime: YYMMDDHHMMSSZ (YY >= 50 => 19YY, YY < 50 => 20YY)
        0x17 => {
            if body.len() < 10 {
                return None;
            }
            let yy = parse_two_digits(&body[0..2])? as i64;
            let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (yr, &body[2..])
        }
        // RFC 5280 §4.1.2.5.2 GeneralizedTime: YYYYMMDDHHMMSS[.fff]Z
        0x18 => {
            if body.len() < 12 {
                return None;
            }
            let hi = parse_two_digits(&body[0..2])? as i64;
            let lo = parse_two_digits(&body[2..4])? as i64;
            (hi * 100 + lo, &body[4..])
        }
        _ => return None,
    };
    if rest.len() < 8 {
        return None;
    }
    let month = parse_two_digits(&rest[0..2])?;
    let day = parse_two_digits(&rest[2..4])?;
    let hour = parse_two_digits(&rest[4..6])?;
    let min = parse_two_digits(&rest[6..8])?;
    let sec = if rest.len() >= 10 {
        parse_two_digits(&rest[8..10])?
    } else {
        0
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }
    let days = days_from_civil_utc(year, month, day);
    let total_secs = days
        .saturating_mul(86_400)
        .saturating_add((hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64));
    if total_secs < 0 {
        return Some(0);
    }
    Some((total_secs as u64).saturating_mul(1_000))
}

/// Parses `(not_before_ms, not_after_ms)` directly from a DER-encoded RFC 5280 X.509 certificate.
pub fn parse_x509_der_validity_ms(cert_der: &[u8]) -> Option<(u64, u64)> {
    let (0x30, cert_seq, _) = read_der_tlv(cert_der)? else {
        return None;
    };
    let (0x30, tbs_seq, _) = read_der_tlv(cert_seq)? else {
        return None;
    };
    let (first_tag, _, mut cursor) = read_der_tlv(tbs_seq)?;
    if first_tag == 0xA0 {
        // Explicit `[0] Version` present (v2/v3); consume `serialNumber` next
        let (0x02, _, next) = read_der_tlv(cursor)? else {
            return None;
        };
        cursor = next;
    } else if first_tag != 0x02 {
        return None;
    }
    // Skip `signature AlgorithmIdentifier` (`0x30`) and `issuer Name` (`0x30`)
    let (0x30, _, next) = read_der_tlv(cursor)? else {
        return None;
    };
    let (0x30, _, next) = read_der_tlv(next)? else {
        return None;
    };
    let (0x30, validity_seq, _) = read_der_tlv(next)? else {
        return None;
    };
    let (nb_tag, nb_raw, val_rest) = read_der_tlv(validity_seq)?;
    let (na_tag, na_raw, _) = read_der_tlv(val_rest)?;
    let nb_ms = parse_asn1_time_ms(nb_tag, nb_raw)?;
    let na_ms = parse_asn1_time_ms(na_tag, na_raw)?;
    Some((nb_ms, na_ms))
}

/// Parses `(not_before_ms, not_after_ms)` from the leaf (first) X.509 certificate in a PEM chain,
/// enabling automatic `2/3`-lifetime renewal across 90-day, 47-day (CA/B Forum SC-081), and 6-day certs.
pub fn parse_x509_pem_validity_ms(cert_chain_pem: &str) -> Option<(u64, u64)> {
    let mut reader = std::io::BufReader::new(cert_chain_pem.as_bytes());
    let first_cert = rustls_pemfile::certs(&mut reader).next()?.ok()?;
    parse_x509_der_validity_ms(first_cert.as_ref())
}

type HmacSha256 = Hmac<Sha256>;

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// =============================================================================
// Pure-Rust RFC 4648 §5 Base64URL (No Padding) Codec
// =============================================================================

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 63) as usize] as char);
    }
    out
}

pub fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for ch in clean.bytes() {
        let val: u32 = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a' + 26) as u32,
            b'0'..=b'9' => (ch - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(format!("Invalid base64url character '{}'", ch as char)),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

// =============================================================================
// Configuration Types (`AcmeClusterOptions` & `Route53Dns01Config`)
// =============================================================================

#[derive(Clone)]
pub enum Route53CredentialsMode {
    /// Keyless EC2 Instance Profile via AWS `IMDSv2` (`169.254.169.254`) on the AWS validator only.
    Ec2ImdsV2 { imds_base_url: String },
    /// Scoped IAM credentials restricted strictly to `TXT` records on `Z_ACME_ONLY`.
    Static {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    },
}

impl std::fmt::Debug for Route53CredentialsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ec2ImdsV2 { imds_base_url } => f
                .debug_struct("Ec2ImdsV2")
                .field("imds_base_url", imds_base_url)
                .finish(),
            Self::Static { access_key_id, .. } => f
                .debug_struct("Static")
                .field("access_key_id", access_key_id)
                .field("secret_access_key", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Route53Dns01Config {
    /// Dedicated challenge hosted zone ID (`Z_ACME_ONLY`, e.g. `"Z0123456789ABCDEF"`).
    pub challenge_hosted_zone_id: String,
    /// Optional delegated `CNAME` target FQDN inside `Z_ACME_ONLY`
    /// (e.g. `"_acme-challenge.acme-zone.yourdomain.com"`). When `None`, updates
    /// `"_acme-challenge.<base_domain>"` directly in `challenge_hosted_zone_id`.
    pub cname_record_fqdn: Option<String>,
    /// Defaults to `"https://route53.amazonaws.com"`.
    pub endpoint_base_url: String,
    /// Defaults to `"us-east-1"` (AWS global Route 53 SigV4 signing region).
    pub region: String,
    pub credentials: Route53CredentialsMode,
}

impl Route53Dns01Config {
    pub fn keyless_ec2_imds(
        challenge_hosted_zone_id: impl Into<String>,
        cname_record_fqdn: Option<String>,
    ) -> Self {
        Self {
            challenge_hosted_zone_id: challenge_hosted_zone_id.into(),
            cname_record_fqdn,
            endpoint_base_url: DEFAULT_ROUTE53_ENDPOINT.to_string(),
            region: "us-east-1".to_string(),
            credentials: Route53CredentialsMode::Ec2ImdsV2 {
                imds_base_url: DEFAULT_EC2_IMDS_ENDPOINT.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct AcmeClusterOptions {
    pub directory_url: String,
    pub domains: Vec<String>,
    pub contact_emails: Vec<String>,
    /// Optional custom Root CA PEM for verifying the ACME server (used for Pebble / local tests).
    pub acme_ca_root_pem: Option<String>,
    /// Configured ONLY on the AWS validator(s) authorized to publish `TXT` challenges into `Z_ACME_ONLY`.
    /// Non-AWS validators (`GCP`, `Azure`, `Hetzner`, `OCI`) leave this `None` (zero AWS keys!).
    pub route53_dns01: Option<Route53Dns01Config>,
    pub check_interval: Duration,
    /// Nominal certificate validity duration in ms (`90` days default); renews at `2/3` lifetime.
    pub cert_validity_hint_ms: u64,
    /// Optional preferred proposer node ID (e.g. `Some(1)`), with automatic staggered failover
    /// (`rank * proposer_failover_step_ms`) to healthy sibling Core Validators if offline!
    pub prefer_proposer_node_id: Option<u64>,
    pub proposer_failover_step_ms: u64,
}

impl AcmeClusterOptions {
    pub fn lets_encrypt_production(domains: Vec<String>, contact_emails: Vec<String>) -> Self {
        Self {
            directory_url: LETS_ENCRYPT_PROD_DIRECTORY.to_string(),
            domains,
            contact_emails,
            acme_ca_root_pem: None,
            route53_dns01: None,
            check_interval: Duration::from_secs(60),
            cert_validity_hint_ms: 90 * 86_400_000,
            prefer_proposer_node_id: None,
            proposer_failover_step_ms: 15_000,
        }
    }
}

// =============================================================================
// `X25519`-Sealed Cluster TLS Bundle Encryption & Zero-Plaintext Node Unsealing
// =============================================================================

fn tls_key_pem_aad(bundle_epoch: u64) -> String {
    format!("HW_CLUSTER_TLS_KEY_PEM_V1:epoch={bundle_epoch}")
}

fn tls_node_slot_aad(bundle_epoch: u64, node_id: u64) -> String {
    format!("HW_CLUSTER_TLS_NODE_SLOT_V1:epoch={bundle_epoch}:node={node_id}")
}

/// Encrypts `key_pem` under a fresh CSPRNG 32-byte `cert_dek` and seals `cert_dek` exclusively to
/// the pinned `Ed25519 -> X25519` public keys of all Core Validators and Standby Elastic Replicas.
#[allow(clippy::too_many_arguments)]
pub fn seal_cluster_tls_bundle(
    bundle_epoch: u64,
    domains: Vec<String>,
    cert_chain_pem: String,
    key_pem: &str,
    recipients: &[(u64, [u8; 32])],
    issued_by_node_id: u64,
    issued_at_ms: u64,
    not_after_ms: u64,
) -> anyhow::Result<PersistedClusterTlsBundle> {
    seal_tls_bundle_for_slot(
        heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT,
        bundle_epoch,
        domains,
        cert_chain_pem,
        key_pem,
        recipients,
        issued_by_node_id,
        issued_at_ms,
        not_after_ms,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn seal_tls_bundle_for_slot(
    cert_slot_id: &str,
    bundle_epoch: u64,
    domains: Vec<String>,
    cert_chain_pem: String,
    key_pem: &str,
    recipients: &[(u64, [u8; 32])],
    issued_by_node_id: u64,
    issued_at_ms: u64,
    not_after_ms: u64,
) -> anyhow::Result<PersistedClusterTlsBundle> {
    let rng = SystemRandom::new();
    let mut cert_dek = [0u8; 32];
    rng.fill(&mut cert_dek)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating cluster TLS cert_dek"))?;
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating cluster TLS nonce"))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cert_dek));
    let aad = tls_key_pem_aad(bundle_epoch);
    let ct_res = cipher.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: key_pem.as_bytes(),
            aad: aad.as_bytes(),
        },
    );
    let ct = match ct_res {
        Ok(c) => c,
        Err(_) => {
            wipe_slice(&mut cert_dek);
            anyhow::bail!("AEAD seal failed encrypting cluster TLS private key");
        }
    };

    let mut wrapped_cert_deks = BTreeMap::new();
    for &(nid, ed_pk) in recipients {
        if wrapped_cert_deks.contains_key(&nid) {
            continue;
        }
        if let Ok(x_pub) = ed25519_pubkey_to_x25519(&ed_pk) {
            let slot_aad = tls_node_slot_aad(bundle_epoch, nid);
            if let Ok(box_str) = seal_key32_to_static_x25519(
                CLUSTER_TLS_NODE_WRAP_PREFIX,
                &slot_aad,
                &cert_dek,
                &x_pub,
            ) {
                wrapped_cert_deks.insert(nid, box_str);
            }
        }
    }
    wipe_slice(&mut cert_dek);

    if wrapped_cert_deks.is_empty() {
        anyhow::bail!("seal_cluster_tls_bundle produced zero recipient keyboxes");
    }

    let lifetime = not_after_ms.saturating_sub(issued_at_ms);
    let renew_after_ms = issued_at_ms.saturating_add((lifetime * 2) / 3);

    Ok(PersistedClusterTlsBundle {
        cert_slot_id: if cert_slot_id.is_empty() {
            heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string()
        } else {
            cert_slot_id.to_string()
        },
        bundle_epoch,
        domains,
        cert_chain_pem,
        encrypted_key_pem_hex: hex::encode(ct),
        key_nonce_hex: hex::encode(nonce),
        wrapped_cert_deks,
        issued_by_node_id,
        issued_at_ms,
        not_after_ms,
        renew_after_ms,
    })
}

/// Unwraps this node's `X25519` keybox from `bundle`, decrypts `key_pem` transiently in RAM,
/// hot-swaps `resolver`, and volatile-wipes all secret key material before returning!
pub fn unseal_and_apply_tls_bundle_for_node(
    bundle: &PersistedClusterTlsBundle,
    my_node_id: u64,
    mut my_x25519_secret: [u8; 32],
    resolver: &DynamicTlsCertResolver,
) -> anyhow::Result<()> {
    let Some(wrapped_box) = bundle.wrapped_cert_deks.get(&my_node_id) else {
        wipe_slice(&mut my_x25519_secret);
        anyhow::bail!(
            "Cluster TLS bundle epoch {} has no X25519 keybox for node {my_node_id}",
            bundle.bundle_epoch
        );
    };
    let slot_aad = tls_node_slot_aad(bundle.bundle_epoch, my_node_id);
    let dek_res = open_key32_with_static_x25519(
        CLUSTER_TLS_NODE_WRAP_PREFIX,
        &slot_aad,
        wrapped_box,
        &my_x25519_secret,
    );
    wipe_slice(&mut my_x25519_secret);
    let mut cert_dek = dek_res.map_err(|e| anyhow::anyhow!("TLS keybox unwrap failed: {e}"))?;

    let nonce = hex::decode(bundle.key_nonce_hex.trim());
    let ct = hex::decode(bundle.encrypted_key_pem_hex.trim());
    let (Ok(nonce), Ok(ct)) = (nonce, ct) else {
        wipe_slice(&mut cert_dek);
        anyhow::bail!("Malformed hex in PersistedClusterTlsBundle");
    };
    if nonce.len() != 12 {
        wipe_slice(&mut cert_dek);
        anyhow::bail!("Invalid 12-byte nonce in PersistedClusterTlsBundle");
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cert_dek));
    wipe_slice(&mut cert_dek);
    let aad = tls_key_pem_aad(bundle.bundle_epoch);
    let mut plain_key_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("Failed decrypting cluster TLS private key PEM"))?;

    let apply_res = match std::str::from_utf8(&plain_key_bytes) {
        Ok(key_pem_str) => resolver.hot_swap_slot_pem(
            &bundle.cert_slot_id,
            bundle.bundle_epoch,
            bundle.domains.clone(),
            &bundle.cert_chain_pem,
            key_pem_str,
        ),
        Err(e) => Err(anyhow::anyhow!("Invalid UTF-8 in TLS key PEM: {e}")),
    };
    wipe_slice(&mut plain_key_bytes);
    apply_res
}

pub fn sync_all_tls_bundles_for_node(
    bft: &MysticetiNode,
    resolver: &DynamicTlsCertResolver,
) {
    let my_id = bft.node_id();
    let bundles = bft.db().list_all_tls_bundles();
    let mut active_slots = BTreeSet::new();
    for bundle in bundles {
        let slot_id = if bundle.cert_slot_id.is_empty() {
            heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string()
        } else {
            bundle.cert_slot_id.clone()
        };
        active_slots.insert(slot_id.clone());
        if bundle.bundle_epoch > resolver.slot_bundle_epoch(&slot_id) {
            if let Err(e) = unseal_and_apply_tls_bundle_for_node(
                &bundle,
                my_id,
                bft.node_x25519_secret_bytes(),
                resolver,
            ) {
                tracing::warn!(
                    node_id = my_id,
                    slot = %slot_id,
                    epoch = bundle.bundle_epoch,
                    "TLS bundle hot-swap skipped: {e}"
                );
            }
        }
    }
    for loaded_slot in resolver.active_slot_ids() {
        if loaded_slot != heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT
            && !active_slots.contains(&loaded_slot)
        {
            resolver.remove_slot(&loaded_slot);
        }
    }
}

// =============================================================================
// Zero-Delay BFT TLS Bundle Watcher (Runs on Every Core Validator & Elastic Replica)
// =============================================================================

pub fn spawn_tls_bundle_watcher(
    bft: Arc<MysticetiNode>,
    resolver: Arc<DynamicTlsCertResolver>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let db = bft.db().clone();
        let mut lsn_rx = db.subscribe_applied_lsn();

        // Apply immediately on boot if persisted/streamed BFT TLS bundles already exist!
        sync_all_tls_bundles_for_node(&bft, &resolver);

        loop {
            if lsn_rx.changed().await.is_err() {
                break;
            }
            sync_all_tls_bundles_for_node(&bft, &resolver);
        }
    })
}

// =============================================================================
// Pure-Rust AWS Signature Version 4 Route 53 `DNS-01` Client (`Z_ACME_ONLY`)
// =============================================================================

struct ResolvedAwsCreds {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl Drop for ResolvedAwsCreds {
    fn drop(&mut self) {
        // Best-effort zeroization of transient secret access key bytes
        unsafe {
            wipe_slice(self.secret_access_key.as_bytes_mut());
            if let Some(ref mut tok) = self.session_token {
                wipe_slice(tok.as_bytes_mut());
            }
        }
    }
}

#[derive(Deserialize)]
struct ImdsCredsDto {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "Token")]
    token: Option<String>,
}

async fn resolve_route53_credentials(
    http: &reqwest::Client,
    mode: &Route53CredentialsMode,
) -> anyhow::Result<ResolvedAwsCreds> {
    match mode {
        Route53CredentialsMode::Static {
            access_key_id,
            secret_access_key,
            session_token,
        } => Ok(ResolvedAwsCreds {
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
            session_token: session_token.clone(),
        }),
        Route53CredentialsMode::Ec2ImdsV2 { imds_base_url } => {
            let base = imds_base_url.trim_end_matches('/');
            let imds_tok = http
                .put(format!("{base}/latest/api/token"))
                .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;
            let roles_txt = http
                .get(format!(
                    "{base}/latest/meta-data/iam/security-credentials/"
                ))
                .header("X-aws-ec2-metadata-token", imds_tok.trim())
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;
            let role_name = roles_txt
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("EC2 IMDSv2 returned no attached IAM role"))?;
            let dto: ImdsCredsDto = http
                .get(format!(
                    "{base}/latest/meta-data/iam/security-credentials/{role_name}"
                ))
                .header("X-aws-ec2-metadata-token", imds_tok.trim())
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            Ok(ResolvedAwsCreds {
                access_key_id: dto.access_key_id,
                secret_access_key: dto.secret_access_key,
                session_token: dto.token,
            })
        }
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Formats Unix seconds into ISO-8601 basic UTC `(YYYYMMDD, YYYYMMDD'T'HHMMSS'Z')` for AWS SigV4.
fn format_sigv4_timestamp(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm (proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_s = format!("{year:04}{m:02}{d:02}");
    let amz_s = format!("{date_s}T{hour:02}{min:02}{sec:02}Z");
    (date_s, amz_s)
}

fn extract_host_from_url(base_url: &str) -> String {
    let after_scheme = base_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(base_url);
    after_scheme
        .split('/')
        .next()
        .unwrap_or("route53.amazonaws.com")
        .to_string()
}

async fn send_route53_sigv4_request(
    http: &reqwest::Client,
    cfg: &Route53Dns01Config,
    creds: &ResolvedAwsCreds,
    method: reqwest::Method,
    uri_path: &str,
    xml_body: &[u8],
) -> anyhow::Result<String> {
    let base = cfg.endpoint_base_url.trim_end_matches('/');
    let host = extract_host_from_url(base);
    let now_secs = current_unix_ms() / 1_000;
    let (date_stamp, amz_date) = format_sigv4_timestamp(now_secs);
    let payload_hash = sha256_hex(xml_body);

    let mut canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_string();
    if let Some(ref tok) = creds.session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }

    let canonical_request = format!(
        "{}\n{uri_path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.as_str()
    );
    let credential_scope = format!("{date_stamp}/{}/route53/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut k_secret = Vec::with_capacity(4 + creds.secret_access_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(creds.secret_access_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    wipe_slice(&mut k_secret);
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"route53");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut rb = http
        .request(method, format!("{base}{uri_path}"))
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", auth_header);
    if let Some(ref tok) = creds.session_token {
        rb = rb.header("x-amz-security-token", tok);
    }
    if !xml_body.is_empty() {
        rb = rb
            .header("Content-Type", "application/xml")
            .body(xml_body.to_vec());
    }
    let resp = rb.send().await?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Route 53 API {uri_path} failed ({code}): {body}");
    }
    Ok(resp.text().await?)
}

fn build_route53_txt_change_xml(action: &str, fqdn: &str, txt_values: &[String]) -> String {
    let clean_fqdn = if fqdn.ends_with('.') {
        fqdn.to_string()
    } else {
        format!("{fqdn}.")
    };
    let mut records_xml = String::new();
    for val in txt_values {
        records_xml.push_str(&format!(
            "<ResourceRecord><Value>\"{val}\"</Value></ResourceRecord>"
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ChangeBatch>
    <Changes>
      <Change>
        <Action>{action}</Action>
        <ResourceRecordSet>
          <Name>{clean_fqdn}</Name>
          <Type>TXT</Type>
          <TTL>60</TTL>
          <ResourceRecords>{records_xml}</ResourceRecords>
        </ResourceRecordSet>
      </Change>
    </Changes>
  </ChangeBatch>
</ChangeResourceRecordSetsRequest>"#
    )
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

async fn apply_route53_txt_and_wait_insync(
    http: &reqwest::Client,
    cfg: &Route53Dns01Config,
    action: &str,
    fqdn: &str,
    txt_values: &[String],
) -> anyhow::Result<()> {
    let creds = resolve_route53_credentials(http, &cfg.credentials).await?;
    let zone = cfg
        .challenge_hosted_zone_id
        .trim_start_matches("/hostedzone/");
    let xml = build_route53_txt_change_xml(action, fqdn, txt_values);
    let resp_xml = send_route53_sigv4_request(
        http,
        cfg,
        &creds,
        reqwest::Method::POST,
        &format!("/2013-04-01/hostedzone/{zone}/rrset"),
        xml.as_bytes(),
    )
    .await?;

    if let Some(change_id) = extract_xml_tag(&resp_xml, "Id") {
        let clean_id = change_id.trim_start_matches('/');
        // AWS Route 53 global edge propagation (`GetChange == INSYNC`) typically takes 35–75 s.
        // Poll quickly at first so local mock tests complete in < 5 ms, then back off to 1 s polls.
        let deadline = Instant::now() + Duration::from_secs(110);
        let mut poll_idx = 0u32;
        while Instant::now() < deadline {
            if resp_xml.contains("<Status>INSYNC</Status>") {
                return Ok(());
            }
            let poll_xml = send_route53_sigv4_request(
                http,
                cfg,
                &creds,
                reqwest::Method::GET,
                &format!("/2013-04-01/{clean_id}"),
                b"",
            )
            .await?;
            if extract_xml_tag(&poll_xml, "Status") == Some("INSYNC") {
                return Ok(());
            }
            poll_idx = poll_idx.saturating_add(1);
            let sleep_dur = if poll_idx <= 8 {
                Duration::from_millis(120)
            } else {
                Duration::from_millis(1_000)
            };
            tokio::time::sleep(sleep_dur).await;
        }
        anyhow::bail!("Timed out waiting for Route 53 change {clean_id} to reach INSYNC");
    }
    Ok(())
}

// =============================================================================
// RFC 8555 ACME v2 Client (`ES256` JWS, `TLS-ALPN-01`, `HTTP-01`, Route 53 `DNS-01`)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeOrderResponse {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeChallengeDto {
    #[serde(rename = "type")]
    ch_type: String,
    url: String,
    token: String,
    #[allow(dead_code)]
    #[serde(default)]
    status: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeAuthorizationResponse {
    status: String,
    identifier: AcmeIdentifier,
    #[serde(default)]
    wildcard: Option<bool>,
    challenges: Vec<AcmeChallengeDto>,
}

pub struct AcmeAccountClient {
    http: reqwest::Client,
    dir: AcmeDirectory,
    directory_url: String,
    contacts: Vec<String>,
    keypair: EcdsaKeyPair,
    jwk_value: serde_json::Value,
    jwk_thumbprint: String,
    account_kid: Option<String>,
    cached_nonce: Mutex<Option<String>>,
}

fn acme_account_secret_filename(directory_url: &str, contacts: &[String]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"HW_ACME_ACCOUNT_KEY_ID_V1:");
    h.update(directory_url.trim().as_bytes());
    for c in contacts {
        h.update(b"|");
        h.update(c.trim().to_ascii_lowercase().as_bytes());
    }
    let hex = h.finalize().to_hex();
    format!("acme_account_{}.hwsec", &hex[..16])
}

impl AcmeAccountClient {
    async fn connect_with_storage_cache(
        http: reqwest::Client,
        directory_url: &str,
        contacts: &[String],
        db: Option<&HeartwoodDatabase>,
    ) -> anyhow::Result<Self> {
        let dir: AcmeDirectory = http
            .get(directory_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let rng = SystemRandom::new();
        let secret_fname = acme_account_secret_filename(directory_url, contacts);
        let secret_aad = format!("HW_LOCAL_SECRET_V1:{secret_fname}");

        let loaded_pkcs8 = db.and_then(|d| {
            d.storage()
                .open_local_secret_file(&secret_fname, secret_aad.as_bytes())
                .ok()
                .flatten()
        });

        let (mut pkcs8_bytes, generated_fresh) = match loaded_pkcs8 {
            Some(bytes)
                if EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &bytes, &rng)
                    .is_ok() =>
            {
                (bytes, false)
            }
            _ => {
                let generated_pkcs8 =
                    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                        .map_err(|_| anyhow::anyhow!("Failed generating ACME P-256 account keypair"))?;
                (generated_pkcs8.as_ref().to_vec(), true)
            }
        };

        let keypair_res =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
                .map_err(|_| anyhow::anyhow!("Failed loading ACME P-256 PKCS#8"));
        if generated_fresh {
            if let Some(d) = db {
                let _ = d.storage().seal_local_secret_file(
                    &secret_fname,
                    secret_aad.as_bytes(),
                    &pkcs8_bytes,
                );
            }
        }
        wipe_slice(&mut pkcs8_bytes);
        let keypair = keypair_res?;
        let pub_bytes = keypair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            anyhow::bail!("Unexpected SEC1 uncompressed P-256 public key length");
        }
        let x_b64 = base64url_encode(&pub_bytes[1..33]);
        let y_b64 = base64url_encode(&pub_bytes[33..65]);

        // RFC 7638 canonical JWK thumbprint (exact lexicographical key order, zero whitespace)
        let canonical_jwk =
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
        let mut sha = Sha256::new();
        sha.update(canonical_jwk.as_bytes());
        let jwk_thumbprint = base64url_encode(&sha.finalize());

        let jwk_value = serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": x_b64,
            "y": y_b64,
        });

        let mut client = Self {
            http,
            dir,
            directory_url: directory_url.to_string(),
            contacts: contacts.to_vec(),
            keypair,
            jwk_value,
            jwk_thumbprint,
            account_kid: None,
            cached_nonce: Mutex::new(None),
        };

        let contact_uris: Vec<String> = contacts
            .iter()
            .map(|e| {
                if e.starts_with("mailto:") {
                    e.clone()
                } else {
                    format!("mailto:{e}")
                }
            })
            .collect();
        let acct_payload = serde_json::json!({
            "termsOfServiceAgreed": true,
            "contact": contact_uris,
        });
        let new_acct_url = client.dir.new_account.clone();
        let (headers, _body) = client.signed_jws_post(&new_acct_url, Some(&acct_payload)).await?;
        let kid = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("ACME newAccount response missing Location header"))?;
        client.account_kid = Some(kid);
        Ok(client)
    }

    async fn take_or_fetch_nonce(&self) -> anyhow::Result<String> {
        if let Some(n) = self.cached_nonce.lock().take() {
            return Ok(n);
        }
        let resp = self.http.head(&self.dir.new_nonce).send().await?;
        if let Some(n) = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
        {
            return Ok(n.to_string());
        }
        let get_resp = self.http.get(&self.dir.new_nonce).send().await?;
        get_resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("ACME newNonce missing Replay-Nonce header"))
    }

    async fn signed_jws_post(
        &self,
        url: &str,
        payload_opt: Option<&serde_json::Value>,
    ) -> anyhow::Result<(reqwest::header::HeaderMap, Vec<u8>)> {
        let rng = SystemRandom::new();
        for attempt in 0..2 {
            let nonce = self.take_or_fetch_nonce().await?;
            let protected = match &self.account_kid {
                Some(kid) => serde_json::json!({
                    "alg": "ES256",
                    "kid": kid,
                    "nonce": nonce,
                    "url": url,
                }),
                None => serde_json::json!({
                    "alg": "ES256",
                    "jwk": self.jwk_value,
                    "nonce": nonce,
                    "url": url,
                }),
            };
            let protected_b64 = base64url_encode(&serde_json::to_vec(&protected)?);
            let payload_b64 = match payload_opt {
                Some(v) => base64url_encode(&serde_json::to_vec(v)?),
                None => String::new(), // POST-as-GET per RFC 8555 §6.3
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let sig = self
                .keypair
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| anyhow::anyhow!("ACME ES256 JWS sign failed"))?;
            let sig_b64 = base64url_encode(sig.as_ref());
            let jws_body = serde_json::to_vec(&serde_json::json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": sig_b64,
            }))?;

            let resp = self
                .http
                .post(url)
                .header("Content-Type", "application/jose+json")
                .body(jws_body)
                .send()
                .await?;
            if let Some(next_n) = resp
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
            {
                *self.cached_nonce.lock() = Some(next_n.to_string());
            }
            let status = resp.status();
            let hdrs = resp.headers().clone();
            let bytes = resp.bytes().await?.to_vec();
            if status.is_success() {
                return Ok((hdrs, bytes));
            }
            let err_txt = String::from_utf8_lossy(&bytes);
            if attempt == 0 && err_txt.contains("badNonce") {
                continue;
            }
            anyhow::bail!("ACME request to {url} failed ({status}): {err_txt}");
        }
        anyhow::bail!("ACME request to {url} exhausted badNonce retries")
    }
}

/// Executes one complete cluster-wide ACME certificate issuance/renewal order, seals the private
/// key into per-node `X25519` keyboxes, and commits `UpsertClusterTlsBundle` to `SPACE_TLS_CERTIFICATES`!
pub async fn run_single_acme_issuance_cycle(
    bft: &Arc<MysticetiNode>,
    opts: &AcmeClusterOptions,
    extra_standby_recipients: &[(u64, [u8; 32])],
) -> anyhow::Result<u64> {
    run_single_acme_issuance_cycle_for_slot(
        bft,
        opts,
        heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT,
        &opts.domains,
        extra_standby_recipients,
    )
    .await
}

pub async fn run_single_acme_issuance_cycle_for_slot(
    bft: &Arc<MysticetiNode>,
    opts: &AcmeClusterOptions,
    cert_slot_id: &str,
    target_domains: &[String],
    extra_standby_recipients: &[(u64, [u8; 32])],
) -> anyhow::Result<u64> {
    let mut one_shot_cache: Option<Arc<AcmeAccountClient>> = None;
    run_single_acme_issuance_cycle_for_slot_cached(
        bft,
        opts,
        cert_slot_id,
        target_domains,
        extra_standby_recipients,
        &mut one_shot_cache,
    )
    .await
}

async fn run_single_acme_issuance_cycle_for_slot_cached(
    bft: &Arc<MysticetiNode>,
    opts: &AcmeClusterOptions,
    cert_slot_id: &str,
    target_domains: &[String],
    extra_standby_recipients: &[(u64, [u8; 32])],
    account_cache: &mut Option<Arc<AcmeAccountClient>>,
) -> anyhow::Result<u64> {
    if target_domains.is_empty() {
        anyhow::bail!("ACME target_domains must not be empty");
    }

    let acme = match account_cache {
        Some(existing)
            if existing.directory_url == opts.directory_url
                && existing.contacts == opts.contact_emails =>
        {
            Arc::clone(existing)
        }
        _ => {
            let mut http_builder = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(6))
                .timeout(Duration::from_secs(20));
            if let Some(ref pem) = opts.acme_ca_root_pem {
                let cert = reqwest::Certificate::from_pem(pem.as_bytes())?;
                http_builder = http_builder.add_root_certificate(cert);
            }
            let http = http_builder.build()?;
            let connected = Arc::new(
                AcmeAccountClient::connect_with_storage_cache(
                    http,
                    &opts.directory_url,
                    &opts.contact_emails,
                    Some(bft.db()),
                )
                .await?,
            );
            *account_cache = Some(Arc::clone(&connected));
            connected
        }
    };

    let identifiers: Vec<serde_json::Value> = target_domains
        .iter()
        .map(|d| serde_json::json!({ "type": "dns", "value": d }))
        .collect();
    let order_req = serde_json::json!({ "identifiers": identifiers });
    let (order_hdrs, order_bytes) = acme
        .signed_jws_post(&acme.dir.new_order, Some(&order_req))
        .await?;
    let order_url = order_hdrs
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut order: AcmeOrderResponse = serde_json::from_slice(&order_bytes)?;

    let my_id = bft.node_id();
    let order_has_wildcard = target_domains.iter().any(|d| d.trim().starts_with("*."));
    let mut published_challenge_ids: Vec<String> = Vec::new();

    let authz_loop_res: anyhow::Result<()> = async {
        for authz_url in &order.authorizations {
            let (_, authz_bytes) = acme.signed_jws_post(authz_url, None).await?;
            let authz: AcmeAuthorizationResponse = serde_json::from_slice(&authz_bytes)?;
            if authz.status == "valid" {
                continue;
            }
            let is_wildcard =
                authz.wildcard.unwrap_or(false) || authz.identifier.value.starts_with("*.");
            let base_domain = authz
                .identifier
                .value
                .trim_start_matches("*.")
                .to_ascii_lowercase();

            // Single Best Design Pattern Auto-Routing:
            // - Wildcard order (`*.domain` + optional base `domain` sharing `_acme-challenge.domain` CNAME)
            //   -> BFT-delegated Route 53 `DNS-01` on `Z_ACME_ONLY`
            // - Explicit domain order -> Port-443 `TLS-ALPN-01` (with `HTTP-01` fallback)
            let (kind, ch_dto) = if is_wildcard || order_has_wildcard {
                let c = authz
                    .challenges
                    .iter()
                    .find(|c| c.ch_type == "dns-01")
                    .ok_or_else(|| {
                        anyhow::anyhow!("ACME CA did not offer dns-01 for {base_domain}")
                    })?;
                (AcmeChallengeKind::Dns01Route53, c.clone())
            } else if let Some(c) = authz.challenges.iter().find(|c| c.ch_type == "tls-alpn-01") {
                (AcmeChallengeKind::TlsAlpn01, c.clone())
            } else if let Some(c) = authz.challenges.iter().find(|c| c.ch_type == "http-01") {
                (AcmeChallengeKind::Http01, c.clone())
            } else {
                anyhow::bail!("No supported ACME challenge offered for {base_domain}");
            };

            let key_auth = format!("{}.{}", ch_dto.token, acme.jwk_thumbprint);
            let mut sha = Sha256::new();
            sha.update(key_auth.as_bytes());
            let sha256_digest: [u8; 32] = sha.finalize().into();

            let challenge_id =
                format!("acme:{}:{}:{}", base_domain, ch_dto.ch_type, ch_dto.token);
            let now_ms = current_unix_ms();
            let rec = AcmeChallengeRecord {
                challenge_id: challenge_id.clone(),
                kind,
                domain: base_domain.clone(),
                token: ch_dto.token.clone(),
                key_authorization: key_auth,
                sha256_digest,
                proposer_node_id: my_id,
                dns_published_by_node: None,
                expires_at_ms: now_ms + 10 * 60_000,
            };
            let proof = canonical_acme_challenge_proof_bytes(&rec);
            let sig = bft.sign_node_proof(&proof);
            bft.submit_write(StateMachineCmd {
                idempotency_key: format!("acme:ch:upsert:{challenge_id}"),
                payload: CmdPayload::UpsertAcmeChallenge {
                    record: rec,
                    validator_sig: sig,
                },
            })
            .await?;
            published_challenge_ids.push(challenge_id.clone());

            // If `Dns01Route53`, wait up to 120 s (Route 53 global INSYNC SLA) for the cluster's
            // AWS Route 53 publisher validator to write the `TXT` RRSet to `Z_ACME_ONLY`!
            if kind == AcmeChallengeKind::Dns01Route53 {
                let dns_deadline = Instant::now() + Duration::from_secs(120);
                let mut wait_ticks = 0u32;
                loop {
                    let ready = bft
                        .db()
                        .active_acme_challenges(current_unix_ms())
                        .iter()
                        .any(|r| {
                            r.challenge_id == challenge_id && r.dns_published_by_node.is_some()
                        });
                    if ready {
                        break;
                    }
                    if Instant::now() >= dns_deadline {
                        anyhow::bail!(
                            "Timed out waiting for AWS Route 53 validator to publish DNS-01 TXT for {base_domain}"
                        );
                    }
                    wait_ticks = wait_ticks.saturating_add(1);
                    let sleep_dur = if wait_ticks <= 15 {
                        Duration::from_millis(80)
                    } else {
                        Duration::from_millis(500)
                    };
                    tokio::time::sleep(sleep_dur).await;
                }
            } else {
                // Brief settle window so `(N - Q)` tail peers and active Elastic Replicas also apply
                // `SPACE_ACME_CHALLENGES` before the ACME CA's multi-perspective probe connects!
                tokio::time::sleep(Duration::from_millis(90)).await;
            }

            // Trigger ACME CA validation (`POST challenge.url` with `{}`)
            let empty_obj = serde_json::json!({});
            let _ = acme.signed_jws_post(&ch_dto.url, Some(&empty_obj)).await?;

            // Poll authorization until `"valid"` (90 s multi-perspective CAA/VA validation deadline)
            let auth_deadline = Instant::now() + Duration::from_secs(90);
            let mut poll_ticks = 0u32;
            loop {
                let (_, poll_bytes) = acme.signed_jws_post(authz_url, None).await?;
                let polled: AcmeAuthorizationResponse = serde_json::from_slice(&poll_bytes)?;
                if polled.status == "valid" {
                    break;
                }
                if polled.status == "invalid" {
                    anyhow::bail!(
                        "ACME authorization became invalid for {}: {}",
                        base_domain,
                        String::from_utf8_lossy(&poll_bytes)
                    );
                }
                if Instant::now() >= auth_deadline {
                    anyhow::bail!("Timed out waiting for ACME authorization on {base_domain}");
                }
                poll_ticks = poll_ticks.saturating_add(1);
                let sleep_dur = if poll_ticks <= 12 {
                    Duration::from_millis(80)
                } else {
                    Duration::from_millis(750)
                };
                tokio::time::sleep(sleep_dur).await;
            }
        }
        Ok(())
    }
    .await;

    // Always clean up published ACME challenges from `SPACE_ACME_CHALLENGES` (on both success AND
    // failure) so failed orders immediately trigger Route 53 `DELETE` and never leave stale state!
    for cid in &published_challenge_ids {
        let rm_proof = canonical_acme_remove_proof_bytes(cid, my_id);
        let rm_sig = bft.sign_node_proof(&rm_proof);
        let _ = bft
            .submit_write(StateMachineCmd {
                idempotency_key: format!("acme:ch:rm:{cid}"),
                payload: CmdPayload::RemoveAcmeChallenge {
                    challenge_id: cid.clone(),
                    validator_node_id: my_id,
                    validator_sig: rm_sig,
                },
            })
            .await;
    }
    authz_loop_res?;

    // Generate isolated P-256 TLS private key + PKCS#10 CSR and finalize order!
    let cert_kp = rcgen::KeyPair::generate()?;
    let csr_params = rcgen::CertificateParams::new(target_domains.to_vec())?;
    let csr = csr_params.serialize_request(&cert_kp)?;
    let finalize_body = serde_json::json!({
        "csr": base64url_encode(csr.der().as_ref()),
    });
    let (_, fin_bytes) = acme
        .signed_jws_post(&order.finalize, Some(&finalize_body))
        .await?;
    order = serde_json::from_slice(&fin_bytes)?;

    if order.status != "valid" || order.certificate.is_none() {
        let Some(ref poll_order_url) = order_url else {
            anyhow::bail!("ACME order pending after finalize without Location URL");
        };
        let ord_deadline = Instant::now() + Duration::from_secs(90);
        let mut ord_ticks = 0u32;
        loop {
            let (_, ob) = acme.signed_jws_post(poll_order_url, None).await?;
            order = serde_json::from_slice(&ob)?;
            if order.status == "valid" && order.certificate.is_some() {
                break;
            }
            if order.status == "invalid" {
                anyhow::bail!("ACME order failed after finalize");
            }
            if Instant::now() >= ord_deadline {
                anyhow::bail!("Timed out waiting for ACME certificate issuance");
            }
            ord_ticks = ord_ticks.saturating_add(1);
            let sleep_dur = if ord_ticks <= 12 {
                Duration::from_millis(80)
            } else {
                Duration::from_millis(750)
            };
            tokio::time::sleep(sleep_dur).await;
        }
    }

    let cert_url = order
        .certificate
        .ok_or_else(|| anyhow::anyhow!("ACME valid order missing certificate URL"))?;
    let (_, cert_pem_bytes) = acme.signed_jws_post(&cert_url, None).await?;
    let cert_chain_pem = String::from_utf8(cert_pem_bytes)?;
    let mut raw_key_pem = cert_kp.serialize_pem();

    // Collect recipient `Ed25519` pubkeys: all Core Validators + all registered Standby Elastic Replicas!
    let st = bft.status();
    let mut recipients: Vec<(u64, [u8; 32])> = st
        .members
        .iter()
        .map(|m| (m.node_id, m.ed25519_pubkey))
        .collect();
    if let Some(astate) = bft.db().autoscale_state() {
        for sh in &astate.standby_hosts {
            recipients.push((sh.replica_node_id, sh.replica_ed25519_pubkey));
        }
    }
    for &(rid, rpk) in extra_standby_recipients {
        recipients.push((rid, rpk));
    }

    let next_epoch = bft
        .db()
        .latest_tls_bundle_for_slot(cert_slot_id)
        .map(|b| b.bundle_epoch + 1)
        .unwrap_or(1);
    let issued_at_ms = current_unix_ms();
    let hint_validity_ms = opts.cert_validity_hint_ms.max(60_000);
    let hint_not_after_ms = issued_at_ms.saturating_add(hint_validity_ms);
    let not_after_ms = match parse_x509_pem_validity_ms(&cert_chain_pem) {
        Some((_cert_nb_ms, cert_na_ms)) if cert_na_ms > issued_at_ms => {
            // Trust the issued X.509 leaf certificate's real cryptographic `Validity.notAfter`
            // (so 90-day, 47-day SC-081, and 6-day Let's Encrypt profiles renew at 2/3 of their
            // true lifetime automatically!), capping at `hint_not_after_ms` only for synthetic
            // multi-year mock/dev CA certs (> 400 days) or explicit shorter operator ceilings.
            let max_public_ca_horizon_ms = issued_at_ms.saturating_add(400 * 86_400_000);
            if cert_na_ms > max_public_ca_horizon_ms {
                hint_not_after_ms
            } else {
                cert_na_ms.min(hint_not_after_ms)
            }
        }
        _ => hint_not_after_ms,
    };

    let bundle_res = seal_tls_bundle_for_slot(
        cert_slot_id,
        next_epoch,
        target_domains.to_vec(),
        cert_chain_pem,
        &raw_key_pem,
        &recipients,
        my_id,
        issued_at_ms,
        not_after_ms,
    );
    unsafe {
        wipe_slice(raw_key_pem.as_bytes_mut());
    }
    let bundle = bundle_res?;

    let bundle_proof = canonical_cluster_tls_bundle_proof_bytes(&bundle);
    let bundle_sig = bft.sign_node_proof(&bundle_proof);
    let outcome = bft
        .submit_write(StateMachineCmd {
            idempotency_key: format!("acme:bundle:{cert_slot_id}:epoch:{next_epoch}:{my_id}"),
            payload: CmdPayload::UpsertClusterTlsBundle {
                bundle,
                validator_sig: bundle_sig,
            },
        })
        .await?;
    if let heartwood_storage::CmdOutcome::Rejected { code, message } = outcome {
        anyhow::bail!("UpsertClusterTlsBundle rejected for slot '{cert_slot_id}' ({code:?}): {message}");
    }

    Ok(next_epoch)
}

// =============================================================================
// Background Single-Proposer ACME Renewal + AWS Route 53 Publisher Daemon
// =============================================================================

struct AbortOnDrop(Option<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn spawn_route53_dns01_publisher_task(
    bft: Arc<MysticetiNode>,
    r53_cfg: Route53Dns01Config,
    acme_ca_root_pem: Option<String>,
    tick: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut r53_http_builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15));
        if let Some(ref pem) = acme_ca_root_pem {
            if let Ok(cert) = reqwest::Certificate::from_pem(pem.as_bytes()) {
                r53_http_builder = r53_http_builder.add_root_certificate(cert);
            }
        }
        let r53_http = r53_http_builder.build().unwrap_or_default();
        let mut published_r53_records: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut lsn_rx = bft.db().subscribe_applied_lsn();

        loop {
            tokio::select! {
                _ = tokio::time::sleep(tick) => {}
                _ = lsn_rx.changed() => {}
            }
            if bft.is_draining() {
                break;
            }
            let now_ms = current_unix_ms();
            let active_chs = bft.db().active_acme_challenges(now_ms);
            let mut desired_by_fqdn: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut unready_ids: Vec<(String, String)> = Vec::new();

            for ch in &active_chs {
                if ch.kind != AcmeChallengeKind::Dns01Route53 {
                    continue;
                }
                let fqdn = r53_cfg
                    .cname_record_fqdn
                    .clone()
                    .unwrap_or_else(|| format!("_acme-challenge.{}", ch.domain));
                let txt_val = base64url_encode(&ch.sha256_digest);
                desired_by_fqdn
                    .entry(fqdn.clone())
                    .or_default()
                    .insert(txt_val);
                if ch.dns_published_by_node.is_none() {
                    unready_ids.push((ch.challenge_id.clone(), fqdn));
                }
            }

            // Publish new/changed `TXT` RRSets and wait for Route 53 `INSYNC`
            for (fqdn, val_set) in &desired_by_fqdn {
                let vals: Vec<String> = val_set.iter().cloned().collect();
                let already_synced = published_r53_records.get(fqdn) == Some(&vals);
                if !already_synced {
                    if let Err(e) = apply_route53_txt_and_wait_insync(
                        &r53_http, &r53_cfg, "UPSERT", fqdn, &vals,
                    )
                    .await
                    {
                        tracing::warn!(fqdn, "Route 53 DNS-01 UPSERT failed: {e}");
                        continue;
                    }
                    published_r53_records.insert(fqdn.clone(), vals);
                }
            }

            // Mark newly `INSYNC` challenges ready in BFT so the proposing validator can finalize!
            let my_id = bft.node_id();
            for (cid, fqdn) in unready_ids {
                if published_r53_records.contains_key(&fqdn) {
                    let proof = canonical_acme_dns_ready_proof_bytes(&cid, my_id);
                    let sig = bft.sign_node_proof(&proof);
                    let _ = bft
                        .submit_write(StateMachineCmd {
                            idempotency_key: format!("acme:r53:ready:{cid}:{my_id}"),
                            payload: CmdPayload::MarkAcmeDnsChallengeReady {
                                challenge_id: cid,
                                publisher_node_id: my_id,
                                validator_sig: sig,
                            },
                        })
                        .await;
                }
            }

            // Cleanly `DELETE` any `TXT` RRSet from `Z_ACME_ONLY` whose challenges completed/expired
            let stale_fqdns: Vec<String> = published_r53_records
                .keys()
                .filter(|f| !desired_by_fqdn.contains_key(*f))
                .cloned()
                .collect();
            for fqdn in stale_fqdns {
                if let Some(prev_vals) = published_r53_records.remove(&fqdn) {
                    let _ = apply_route53_txt_and_wait_insync(
                        &r53_http, &r53_cfg, "DELETE", &fqdn, &prev_vals,
                    )
                    .await;
                }
            }
        }
    })
}

/// Computes jittered exponential backoff after a failed ACME issuance/renewal attempt on a slot
/// so `lsn_rx.changed()` BFT waves never trigger a retry storm against Let's Encrypt's
/// `5 failed validations / account / hostname / hour` rate limit.
pub fn compute_acme_backoff_delay(
    check_interval: Duration,
    consecutive_failures: u32,
    node_id: u64,
    slot_id: &str,
) -> Duration {
    let (base_ms, cap_ms): (u64, u64) = if check_interval >= Duration::from_secs(5) {
        // Production: 30 s -> 1 m -> 2 m -> 4 m -> 8 m -> 15 m cap
        (30_000, 15 * 60_000)
    } else {
        // Fast test harness (`check_interval < 5s`): 8x check_interval (min 800 ms), cap 30 s
        let b = (check_interval.as_millis() as u64)
            .saturating_mul(8)
            .max(800);
        (b, 30_000)
    };
    let shift = consecutive_failures.saturating_sub(1).min(10);
    let scaled_ms = base_ms.saturating_mul(1u64 << shift).min(cap_ms);

    // Deterministic 0..=20% jitter so multiple slots or nodes never synchronize retries
    let mut jh = blake3::Hasher::new();
    jh.update(b"HW_ACME_BACKOFF_JITTER_V1");
    jh.update(&node_id.to_le_bytes());
    jh.update(&consecutive_failures.to_le_bytes());
    jh.update(slot_id.as_bytes());
    let jbytes = jh.finalize();
    let rand_u16 = u16::from_le_bytes([jbytes.as_bytes()[0], jbytes.as_bytes()[1]]) as u64;
    let max_jitter_ms = (scaled_ms / 5).max(1);
    let jitter_ms = rand_u16 % max_jitter_ms;

    Duration::from_millis(scaled_ms.saturating_add(jitter_ms).min(cap_ms))
}

pub fn spawn_acme_daemon(
    bft: Arc<MysticetiNode>,
    opts: AcmeClusterOptions,
    extra_standby_recipients: Vec<(u64, [u8; 32])>,
    manual_trigger: Arc<Notify>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if bft.is_elastic_replica() {
            return;
        }
        let tick = opts.check_interval.max(Duration::from_millis(60));

        // Run the AWS Route 53 `Z_ACME_ONLY` `DNS-01` publisher on its own independent task so
        // even if the AWS validator itself proposes or renews an ACME order, it never blocks
        // Route 53 `TXT` publication while awaiting `dns_published_by_node.is_some()`!
        let _r53_guard = AbortOnDrop(opts.route53_dns01.clone().map(|r53_cfg| {
            spawn_route53_dns01_publisher_task(
                Arc::clone(&bft),
                r53_cfg,
                opts.acme_ca_root_pem.clone(),
                tick,
            )
        }));

        let mut lsn_rx = bft.db().subscribe_applied_lsn();
        let mut quorum_ready = false;
        let mut account_cache: Option<Arc<AcmeAccountClient>> = None;
        let mut slot_backoff: BTreeMap<String, (u32, Instant)> = BTreeMap::new();
        let mut slot_first_due_at: BTreeMap<String, Instant> = BTreeMap::new();

        loop {
            let mut forced = false;
            tokio::select! {
                _ = tokio::time::sleep(tick) => {}
                _ = lsn_rx.changed() => {}
                _ = manual_trigger.notified() => { forced = true; }
            }
            if bft.is_draining() {
                break;
            }
            if forced {
                // Operator-signed `POST /admin/v1/tls/renew` resets per-slot failure cooldowns immediately.
                slot_backoff.clear();
            }

            if !quorum_ready {
                if bft.ensure_linearizable_lsn().await.is_ok() {
                    quorum_ready = true;
                } else if !forced {
                    continue;
                }
            }

            let now_ms = current_unix_ms();

            // Determine our staggered proposer rank (`0` = primary proposer, `1..` = automatic failover!)
            let st = bft.status();
            let my_id = st.node_id;
            let mut ordered_candidates: Vec<u64> = st
                .members
                .iter()
                .filter(|m| !st.quarantined_nodes.contains(&m.node_id))
                .map(|m| m.node_id)
                .collect();
            ordered_candidates.sort_unstable();
            if let Some(pref) = opts.prefer_proposer_node_id {
                if let Some(pos) = ordered_candidates.iter().position(|&id| id == pref) {
                    ordered_candidates.remove(pos);
                    ordered_candidates.insert(0, pref);
                }
            }
            let Some(my_rank) = ordered_candidates.iter().position(|&id| id == my_id) else {
                continue;
            };
            let required_wait_ms =
                (my_rank as u64).saturating_mul(opts.proposer_failover_step_ms);

            // Build desired certificate slots:
            // 1. Primary cluster certificate (`"_platform"`) when `opts.domains` is non-empty
            // 2. Any active hosted app whose custom domains are NOT already covered by `opts.domains`
            //    (subdomains covered by a platform wildcard reuse `"_platform"` with 0 extra ACME orders!)
            let mut desired_slots: Vec<(String, Vec<String>)> = Vec::new();
            if !opts.domains.is_empty() {
                desired_slots.push((
                    heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string(),
                    opts.domains.clone(),
                ));
            }
            for app in bft.db().list_hosted_apps() {
                if app.suspended || app.domains.is_empty() {
                    continue;
                }
                let all_covered_by_platform = !opts.domains.is_empty()
                    && app
                        .domains
                        .iter()
                        .all(|d| hostname_matches_cert_domains(d, &opts.domains));
                if !all_covered_by_platform {
                    desired_slots.push((format!("app:{}", app.app_id), app.domains.clone()));
                }
            }

            for (slot_id, slot_domains) in desired_slots {
                let current_bundle = bft.db().latest_tls_bundle_for_slot(&slot_id);
                let domains_covered = current_bundle.as_ref().is_some_and(|b| {
                    slot_domains
                        .iter()
                        .all(|d| hostname_matches_cert_domains(d, &b.domains))
                });
                let due_since_ms = match &current_bundle {
                    None => {
                        let first = *slot_first_due_at
                            .entry(slot_id.clone())
                            .or_insert_with(Instant::now);
                        Some(first.elapsed().as_millis() as u64)
                    }
                    Some(_) if !domains_covered => {
                        let first = *slot_first_due_at
                            .entry(slot_id.clone())
                            .or_insert_with(Instant::now);
                        Some(first.elapsed().as_millis() as u64)
                    }
                    Some(_) if forced => Some(u64::MAX / 2),
                    Some(b) if now_ms >= b.renew_after_ms => Some(now_ms - b.renew_after_ms),
                    _ => {
                        slot_first_due_at.remove(&slot_id);
                        None
                    }
                };
                let Some(overdue_ms) = due_since_ms else {
                    continue;
                };
                if !forced && overdue_ms < required_wait_ms {
                    continue;
                };
                if !forced {
                    if let Some(&(_, retry_not_before)) = slot_backoff.get(&slot_id) {
                        if Instant::now() < retry_not_before {
                            continue;
                        }
                    }
                }
                match run_single_acme_issuance_cycle_for_slot_cached(
                    &bft,
                    &opts,
                    &slot_id,
                    &slot_domains,
                    &extra_standby_recipients,
                    &mut account_cache,
                )
                .await
                {
                    Ok(_) => {
                        slot_backoff.remove(&slot_id);
                        slot_first_due_at.remove(&slot_id);
                    }
                    Err(e) => {
                        let next_failures = slot_backoff
                            .get(&slot_id)
                            .map(|(n, _)| n.saturating_add(1))
                            .unwrap_or(1);
                        let backoff_dur = compute_acme_backoff_delay(
                            opts.check_interval,
                            next_failures,
                            my_id,
                            &slot_id,
                        );
                        slot_backoff
                            .insert(slot_id.clone(), (next_failures, Instant::now() + backoff_dur));
                        tracing::warn!(
                            node_id = my_id,
                            slot = %slot_id,
                            consecutive_failures = next_failures,
                            backoff_ms = backoff_dur.as_millis() as u64,
                            "ACME TLS issuance/renewal cycle failed; entering exponential backoff: {e}"
                        );
                    }
                }
            }
        }
    })
}

// =============================================================================
// Public `HTTP-01` Challenge Route & Signed Admin TLS Inspection / Renewal Routes
// =============================================================================

pub fn acme_public_router(db: HeartwoodDatabase) -> Router {
    Router::new().route(
        "/.well-known/acme-challenge/{token}",
        get(move |AxumPath(token): AxumPath<String>| {
            let db = db.clone();
            async move {
                match db.find_acme_http01_challenge(&token, current_unix_ms()) {
                    Some(rec) => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        rec.key_authorization,
                    )
                        .into_response(),
                    None => (StatusCode::NOT_FOUND, "ACME challenge not found").into_response(),
                }
            }
        }),
    )
}

pub fn acme_admin_router(
    bft: Arc<MysticetiNode>,
    db: HeartwoodDatabase,
    resolver: Option<Arc<DynamicTlsCertResolver>>,
    manual_trigger: Option<Arc<Notify>>,
) -> Router {
    let db_status = db.clone();
    let bft_status = Arc::clone(&bft);
    let res_status = resolver.clone();

    Router::new()
        .route(
            "/admin/v1/tls/status",
            get(move |headers: HeaderMap| {
                let db = db_status.clone();
                let bft = Arc::clone(&bft_status);
                let resolver = res_status.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/tls/status",
                        &headers,
                        b"",
                        &[],
                        &["ops:metrics".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    let now_ms = current_unix_ms();
                    let bundle = db.latest_cluster_tls_bundle();
                    let challenges = db.active_acme_challenges(now_ms);
                    let (live_epoch, live_domains, live_blake3, live_slots) = match resolver {
                        Some(ref r) => {
                            let slots: Vec<serde_json::Value> = r
                                .list_loaded_slots()
                                .into_iter()
                                .map(|s| {
                                    serde_json::json!({
                                        "cert_slot_id": s.cert_slot_id,
                                        "bundle_epoch": s.bundle_epoch,
                                        "domains": s.domains,
                                        "x509_blake3_hex": hex::encode(s.x509_blake3),
                                    })
                                })
                                .collect();
                            (
                                r.active_bundle_epoch(),
                                r.active_domains(),
                                Some(r.active_x509_blake3_hex()),
                                slots,
                            )
                        }
                        None => (0, Vec::new(), None, Vec::new()),
                    };
                    let mut candidate_slot_ids =
                        vec![heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string()];
                    for app in db.list_hosted_apps() {
                        candidate_slot_ids.push(format!("app:{}", app.app_id));
                    }
                    let mut persisted_slots = Vec::new();
                    for sid in candidate_slot_ids {
                        if let Some(b) = db.latest_tls_bundle_for_slot(&sid) {
                            persisted_slots.push(serde_json::json!({
                                "cert_slot_id": sid,
                                "bundle_epoch": b.bundle_epoch,
                                "domains": b.domains,
                                "issued_by_node_id": b.issued_by_node_id,
                                "issued_at_ms": b.issued_at_ms,
                                "not_after_ms": b.not_after_ms,
                                "renew_after_ms": b.renew_after_ms,
                                "sealed_recipient_node_ids": b.wrapped_cert_deks.keys().copied().collect::<Vec<_>>(),
                            }));
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "node_id": bft.node_id(),
                            "live_bundle_epoch": live_epoch,
                            "live_domains": live_domains,
                            "live_x509_blake3_hex": live_blake3,
                            "live_slots": live_slots,
                            "persisted_bundle": bundle.map(|b| serde_json::json!({
                                "bundle_epoch": b.bundle_epoch,
                                "domains": b.domains,
                                "issued_by_node_id": b.issued_by_node_id,
                                "issued_at_ms": b.issued_at_ms,
                                "not_after_ms": b.not_after_ms,
                                "renew_after_ms": b.renew_after_ms,
                                "sealed_recipient_node_ids": b.wrapped_cert_deks.keys().copied().collect::<Vec<_>>(),
                            })),
                            "persisted_slots": persisted_slots,
                            "active_acme_challenges": challenges.len(),
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/admin/v1/tls/renew",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let db = db.clone();
                let trigger = manual_trigger.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "POST /admin/v1/tls/renew",
                        &headers,
                        &body,
                        &[],
                        &["ops:tls".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    let Some(ref trig) = trigger else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "ACME TLS automation is not enabled on this node" })),
                        )
                            .into_response();
                    };
                    trig.notify_one();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "ok": true, "triggered": true })),
                    )
                        .into_response()
                }
            }),
        )
}
