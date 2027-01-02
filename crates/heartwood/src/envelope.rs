//! Full-Stack PKI & Perfect-Forward-Secrecy (PFS) Request/Response/SSE Envelope Encryption.
//!
//! 1. **Native TLS 1.3 & Strict SPIFFE mTLS Listener (`RustlsAxumListener`)**:
//!    - Built on `tokio-rustls` + `rustls` (`ring` crypto provider) with `h2` + `http/1.1` ALPN
//!      and a 3-second per-connection TLS handshake timeout (Slowloris-proof).
//!    - Supports mandatory X.509 client-certificate verification (`WebPkiClientVerifier`) anchored
//!      strictly to `PlatformRootCa` (`spiffe://<platform>/admin/<label>`) on `admin_listen`.
//! 2. **Application-Layer PFS Envelope Encryption (`X25519` + `BLAKE3-KDF` + `ChaCha20-Poly1305`)**:
//!    - `POST /auth/v1/pki/handshake` performs an ephemeral-ephemeral `X25519` key exchange
//!      (`ring::agreement::EphemeralPrivateKey`, destroyed immediately after key derivation) signed
//!      by the validator's `Ed25519` identity key (`NodeSigningIdentity`).
//!    - Emits a stateless AEAD-sealed `session_ticket` so encrypted sessions seamlessly load-balance
//!      across all `5+` nodes behind an untrusted CDN / CloudFront / L7 reverse proxy with zero
//!      sticky sessions and zero plaintext payload, query-string, response, or SSE leakage.
//!    - When `require_encrypted_payloads` is active (`SecurityProfile::AllOrNothing`), any
//!      unencrypted API/auth/SSE request is rejected immediately (`403 Forbidden`).

use std::collections::VecDeque;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dashmap::DashMap;
use futures_util::StreamExt;
use heartwood_bft::MysticetiNode;
use heartwood_mesh::{NodeMtlsIdentity, ensure_rustls_crypto_provider};
use heartwood_schema::{
    HDR_PFS_SESSION_BIND, generate_x25519_keypair, open_key32_with_static_x25519,
    seal_key32_to_static_x25519,
};
use parking_lot::{Mutex, RwLock};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey as X25519PeerKey, X25519, agree_ephemeral};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey as Ed25519Verifier};
use rustls::RootCertStore;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use uuid::Uuid;

pub const HDR_ENVELOPE_TICKET: &str = "x-hw-envelope-ticket";
pub const HDR_ENVELOPE_NONCE: &str = "x-hw-envelope-nonce";
pub const HDR_ENVELOPE_AUTH: &str = "x-hw-envelope-auth";
pub const HDR_ENC_QUERY: &str = "x-hw-enc-query";
pub const HDR_ENVELOPE_SSE: &str = "x-hw-envelope-sse";
const BFT_NODE_SIGN_DOMAIN: &[u8] = b"HEARTWOOD-MYSTICETI-BFT-V3:";
const DEFAULT_PFS_SESSION_TTL_MS: u64 = 15 * 60 * 1_000;
pub const PFS_TICKET_EPOCH_DURATION_MS: u64 = 15 * 60 * 1_000;
const PFS_TICKET_SLOT_PREFIX: &str = "hw_pfs_slot_v2:";
const MAX_OPENED_TICKET_CACHE: usize = 65_536;
/// Hard ceiling on simultaneous in-flight TLS 1.3 / mTLS handshakes per listener, shedding raw L4
/// connection floods in $O(1)$ before allocating `rustls::ServerConnection` state.
pub const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 2_048;

#[derive(Debug, Clone)]
pub struct LoadedTlsSlot {
    pub cert_slot_id: String,
    pub bundle_epoch: u64,
    pub domains: Vec<String>,
    pub x509_blake3: [u8; 32],
    pub ck: Arc<CertifiedKey>,
}

#[derive(Debug, Clone)]
pub struct NegotiatedTlsConnInfo {
    pub sni: Option<String>,
    pub x509_blake3: [u8; 32],
    pub covered_domains: Vec<String>,
}

pub fn normalize_hostname_only(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    let host_part = if let Some(rest) = t.strip_prefix('[') {
        rest.split(']')
            .next()
            .map(|ip6| format!("[{ip6}]"))
            .unwrap_or_default()
    } else {
        t.split(':').next().unwrap_or("").to_string()
    };
    host_part.trim_end_matches('.').to_ascii_lowercase()
}

pub fn extract_request_hostname(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(h) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let clean = normalize_hostname_only(h);
        if !clean.is_empty() {
            return Some(clean);
        }
    }
    uri.host()
        .map(normalize_hostname_only)
        .filter(|s| !s.is_empty())
}

/// RFC 6125 single-label wildcard + exact domain matcher (`"*.example.com"` covers `"a.example.com"`,
/// not `"a.b.example.com"` or `"example.com"`).
pub fn hostname_matches_cert_domains(hostname: &str, covered_domains: &[String]) -> bool {
    let host = normalize_hostname_only(hostname);
    if host.is_empty() || covered_domains.is_empty() {
        return true;
    }
    for pat in covered_domains {
        let clean_pat = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean_pat.is_empty() {
            continue;
        }
        if host == clean_pat {
            return true;
        }
        if let Some(suffix) = clean_pat.strip_prefix("*.") {
            // RFC 6125 / WebPKI requires at least two labels in a wildcard base (`*.example.com`,
            // never a single-label TLD like `*.localhost` or `*.com`).
            if suffix.contains('.') {
                if let Some(prefix_dot) = host.strip_suffix(suffix) {
                    if let Some(label) = prefix_dot.strip_suffix('.') {
                        if !label.is_empty() && !label.contains('.') {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Zero-downtime hot-reloading multi-domain SNI TLS 1.3 certificate resolver (`ResolvesServerCert`) that:
/// 1. Atomically swaps renewed BFT-replicated WebPKI / Let's Encrypt certificate chains in RAM
///    per `cert_slot_id` (`"_platform"` + custom-domain `"app:<app_id>"` slots, `0` dropped streams).
/// 2. Answers RFC 8737 `TLS-ALPN-01` (`acme-tls/1`) validation handshakes directly on port `443`
///    from `SPACE_ACME_CHALLENGES` (port `80` stays closed, zero external Certbot required).
pub struct DynamicTlsCertResolver {
    active_cert: RwLock<Arc<CertifiedKey>>,
    active_x509_blake3: RwLock<[u8; 32]>,
    active_epoch: AtomicU64,
    active_domains: RwLock<Vec<String>>,
    slot_certs: DashMap<String, Arc<LoadedTlsSlot>>,
    db: RwLock<Option<heartwood_storage::HeartwoodDatabase>>,
    pfs_state: RwLock<Option<PfsEnvelopeState>>,
    alpn_cache: DashMap<(String, [u8; 32]), Arc<CertifiedKey>>,
}

impl std::fmt::Debug for DynamicTlsCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicTlsCertResolver")
            .field("active_epoch", &self.active_epoch.load(Ordering::Relaxed))
            .finish()
    }
}

#[allow(deprecated)]
fn certified_key_from_pem(cert_chain_pem: &str, key_pem: &str) -> anyhow::Result<CertifiedKey> {
    ensure_rustls_crypto_provider();
    let mut cert_reader = BufReader::new(cert_chain_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("No X.509 certificates found in cert_chain_pem");
    }
    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("No private key found in key_pem"))?;
    let provider = rustls::crypto::ring::default_provider();
    let ck = CertifiedKey::from_der(certs, priv_key, &provider)?;
    Ok(ck)
}

impl DynamicTlsCertResolver {
    pub fn from_initial_identity(identity: &NodeMtlsIdentity) -> anyhow::Result<Arc<Self>> {
        let ck = certified_key_from_pem(&identity.cert_pem, &identity.key_pem)?;
        let init_hash = *blake3::hash(identity.cert_pem.as_bytes()).as_bytes();
        Ok(Arc::new(Self {
            active_cert: RwLock::new(Arc::new(ck)),
            active_x509_blake3: RwLock::new(init_hash),
            active_epoch: AtomicU64::new(0),
            active_domains: RwLock::new(Vec::new()),
            slot_certs: DashMap::new(),
            db: RwLock::new(None),
            pfs_state: RwLock::new(None),
            alpn_cache: DashMap::new(),
        }))
    }

    pub fn slot_bundle_epoch(&self, cert_slot_id: &str) -> u64 {
        if cert_slot_id.is_empty()
            || cert_slot_id == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT
        {
            return self.active_bundle_epoch();
        }
        self.slot_certs
            .get(cert_slot_id)
            .map(|s| s.bundle_epoch)
            .unwrap_or(0)
    }

    pub fn active_slot_ids(&self) -> Vec<String> {
        self.slot_certs.iter().map(|e| e.key().clone()).collect()
    }

    pub fn remove_slot(&self, cert_slot_id: &str) {
        if cert_slot_id != heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT {
            self.slot_certs.remove(cert_slot_id);
        }
    }

    pub fn list_loaded_slots(&self) -> Vec<LoadedTlsSlot> {
        let mut out: Vec<LoadedTlsSlot> = self
            .slot_certs
            .iter()
            .map(|e| (**e.value()).clone())
            .collect();
        out.sort_by(|a, b| a.cert_slot_id.cmp(&b.cert_slot_id));
        out
    }

    pub fn resolve_slot_for_sni(&self, sni_opt: Option<&str>) -> Option<Arc<LoadedTlsSlot>> {
        let sni = sni_opt
            .map(normalize_hostname_only)
            .filter(|s| !s.is_empty());
        if let Some(ref host) = sni {
            // 1. Prefer exact domain match (prioritizing dedicated app slots over `_platform`)
            let mut exact_hit: Option<Arc<LoadedTlsSlot>> = None;
            for entry in self.slot_certs.iter() {
                let slot = entry.value();
                let is_exact = slot.domains.iter().any(|d| {
                    d.trim()
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(host)
                });
                if is_exact {
                    let prefer = match &exact_hit {
                        None => true,
                        Some(prev) => {
                            let prev_is_plat = prev.cert_slot_id
                                == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT;
                            let cur_is_plat = slot.cert_slot_id
                                == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT;
                            (prev_is_plat && !cur_is_plat)
                                || (prev_is_plat == cur_is_plat
                                    && slot.bundle_epoch > prev.bundle_epoch)
                        }
                    };
                    if prefer {
                        exact_hit = Some(Arc::clone(slot));
                    }
                }
            }
            if exact_hit.is_some() {
                return exact_hit;
            }

            // 2. Wildcard match (`*.domain`)
            let mut wild_hit: Option<Arc<LoadedTlsSlot>> = None;
            for entry in self.slot_certs.iter() {
                let slot = entry.value();
                if hostname_matches_cert_domains(host, &slot.domains) {
                    let prefer = match &wild_hit {
                        None => true,
                        Some(prev) => {
                            let prev_is_plat = prev.cert_slot_id
                                == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT;
                            let cur_is_plat = slot.cert_slot_id
                                == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT;
                            (prev_is_plat && !cur_is_plat)
                                || (prev_is_plat == cur_is_plat
                                    && slot.bundle_epoch > prev.bundle_epoch)
                        }
                    };
                    if prefer {
                        wild_hit = Some(Arc::clone(slot));
                    }
                }
            }
            if wild_hit.is_some() {
                return wild_hit;
            }
        }
        self.slot_certs
            .get(heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT)
            .map(|e| Arc::clone(e.value()))
    }

    pub fn negotiated_info_for_sni(&self, sni_opt: Option<&str>) -> NegotiatedTlsConnInfo {
        if let Some(slot) = self.resolve_slot_for_sni(sni_opt) {
            return NegotiatedTlsConnInfo {
                sni: sni_opt.map(str::to_string),
                x509_blake3: slot.x509_blake3,
                covered_domains: slot.domains.clone(),
            };
        }
        NegotiatedTlsConnInfo {
            sni: sni_opt.map(str::to_string),
            x509_blake3: *self.active_x509_blake3.read(),
            covered_domains: self.active_domains.read().clone(),
        }
    }

    pub fn bind_runtime(
        &self,
        db: heartwood_storage::HeartwoodDatabase,
        pfs_state: PfsEnvelopeState,
    ) {
        let cur_hash = *self.active_x509_blake3.read();
        pfs_state.set_node_x509_blake3(cur_hash);
        *self.db.write() = Some(db);
        *self.pfs_state.write() = Some(pfs_state);
    }

    pub fn active_bundle_epoch(&self) -> u64 {
        self.active_epoch.load(Ordering::Acquire)
    }

    pub fn active_domains(&self) -> Vec<String> {
        self.active_domains.read().clone()
    }

    pub fn active_x509_blake3_hex(&self) -> String {
        hex::encode(*self.active_x509_blake3.read())
    }

    /// Atomically hot-swaps the active X.509 certificate chain + private signing key in RAM
    /// for the primary cluster slot (`"_platform"`) without dropping in-flight connections.
    pub fn hot_swap_pem(
        &self,
        bundle_epoch: u64,
        domains: Vec<String>,
        cert_chain_pem: &str,
        key_pem: &str,
    ) -> anyhow::Result<()> {
        self.hot_swap_slot_pem(
            heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT,
            bundle_epoch,
            domains,
            cert_chain_pem,
            key_pem,
        )
    }

    /// Atomically hot-swaps an SNI certificate slot (`"_platform"` or `"app:<app_id>"`) in RAM.
    pub fn hot_swap_slot_pem(
        &self,
        cert_slot_id: &str,
        bundle_epoch: u64,
        domains: Vec<String>,
        cert_chain_pem: &str,
        key_pem: &str,
    ) -> anyhow::Result<()> {
        let slot_key = if cert_slot_id.is_empty() {
            heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string()
        } else {
            cert_slot_id.to_string()
        };
        let ck = Arc::new(certified_key_from_pem(cert_chain_pem, key_pem)?);
        let new_hash = *blake3::hash(cert_chain_pem.as_bytes()).as_bytes();
        let loaded = Arc::new(LoadedTlsSlot {
            cert_slot_id: slot_key.clone(),
            bundle_epoch,
            domains: domains.clone(),
            x509_blake3: new_hash,
            ck: Arc::clone(&ck),
        });
        self.slot_certs.insert(slot_key.clone(), loaded);
        if slot_key == heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT {
            *self.active_cert.write() = ck;
            *self.active_x509_blake3.write() = new_hash;
            *self.active_domains.write() = domains;
            self.active_epoch.store(bundle_epoch, Ordering::Release);
            if let Some(ref pfs) = *self.pfs_state.read() {
                pfs.set_node_x509_blake3(new_hash);
            }
        }
        Ok(())
    }

    #[allow(deprecated)]
    fn build_or_get_acme_alpn_cert(
        &self,
        sni: &str,
        sha256_digest: [u8; 32],
    ) -> Option<Arc<CertifiedKey>> {
        let clean_sni = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean_sni.is_empty() {
            return None;
        }
        let cache_key = (clean_sni.clone(), sha256_digest);
        if let Some(hit) = self.alpn_cache.get(&cache_key) {
            return Some(Arc::clone(hit.value()));
        }
        let kp = rcgen::KeyPair::generate().ok()?;
        let mut params = rcgen::CertificateParams::new(vec![clean_sni]).ok()?;
        params
            .custom_extensions
            .push(rcgen::CustomExtension::new_acme_identifier(&sha256_digest));
        let cert = params.self_signed(&kp).ok()?;
        let cert_pem = cert.pem();
        let key_pem = kp.serialize_pem();
        let mut cert_reader = BufReader::new(cert_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<_, _>>()
            .ok()?;
        let mut key_reader = BufReader::new(key_pem.as_bytes());
        let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .ok()
            .flatten()?;
        let provider = rustls::crypto::ring::default_provider();
        let signing_key = provider.key_provider.load_private_key(priv_key).ok()?;
        // Construct `CertifiedKey::new` directly because `webpki::ParsedCertificate` inside
        // `CertifiedKey::from_der` rejects RFC 8737's critical `id-pe-acmeIdentifier` extension!
        let ck = CertifiedKey::new(certs, signing_key);
        let arc_ck = Arc::new(ck);
        if self.alpn_cache.len() > 128 {
            self.alpn_cache.clear();
        }
        self.alpn_cache.insert(cache_key, Arc::clone(&arc_ck));
        Some(arc_ck)
    }
}

impl ResolvesServerCert for DynamicTlsCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offers_acme_alpn = client_hello
            .alpn()
            .is_some_and(|mut it| it.any(|proto| proto == b"acme-tls/1"));
        if offers_acme_alpn {
            if let (Some(sni), Some(db)) = (client_hello.server_name(), self.db.read().clone()) {
                let now_ms = current_ms();
                if let Some(ch) = db.find_acme_tls_alpn01_challenge(sni, now_ms) {
                    if let Some(acme_ck) = self.build_or_get_acme_alpn_cert(sni, ch.sha256_digest) {
                        return Some(acme_ck);
                    }
                }
            }
        }
        if let Some(slot) = self.resolve_slot_for_sni(client_hello.server_name()) {
            return Some(Arc::clone(&slot.ck));
        }
        Some(Arc::clone(&self.active_cert.read()))
    }
}

/// Builds a hot-reloadable `rustls::ServerConfig` backed by `DynamicTlsCertResolver` with
/// `h2`, `http/1.1`, and RFC 8737 `acme-tls/1` ALPN support on port `443`.
#[allow(deprecated)]
pub fn build_dynamic_rustls_server_config(
    resolver: Arc<DynamicTlsCertResolver>,
    enable_acme_alpn: bool,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(ring_provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = if enable_acme_alpn {
        vec![
            b"h2".to_vec(),
            b"http/1.1".to_vec(),
            b"acme-tls/1".to_vec(),
        ]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(Arc::new(cfg))
}

/// Builds a `rustls` TLS 1.3 (+1.2 fallback) `ServerConfig` with `h2` & `http/1.1` ALPN.
/// When `require_client_mtls == true`, connections without a valid `PlatformRootCa`-signed
/// client X.509 certificate are rejected during the TLS handshake before any HTTP parsing.
#[allow(deprecated)]
pub fn build_rustls_server_config(
    identity: &NodeMtlsIdentity,
    require_client_mtls: bool,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();

    let mut cert_reader = BufReader::new(identity.cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("No X.509 certificates found in NodeMtlsIdentity cert_pem");
    }

    let mut key_reader = BufReader::new(identity.key_pem.as_bytes());
    let priv_key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("No private key found in NodeMtlsIdentity key_pem"))?;

    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if require_client_mtls {
        let mut ca_reader = BufReader::new(identity.ca_pem.as_bytes());
        let ca_certs: Vec<_> = rustls_pemfile::certs(&mut ca_reader).collect::<Result<_, _>>()?;
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots.add(c)?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&ring_provider),
        )
        .build()?;
        rustls::ServerConfig::builder_with_provider(ring_provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, priv_key)?
    } else {
        rustls::ServerConfig::builder_with_provider(ring_provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, priv_key)?
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Per-connection TLS stream wrapper tracking negotiated SNI & served X.509 certificate metadata
/// for RFC 9110 §15.5.20 `421 Misdirected Request` enforcement and per-domain PFS X.509 pinning.
pub struct TrackedTlsStream {
    inner: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    registry: Option<Arc<DashMap<SocketAddr, NegotiatedTlsConnInfo>>>,
}

impl Drop for TrackedTlsStream {
    fn drop(&mut self) {
        if let Some(ref reg) = self.registry {
            reg.remove(&self.peer_addr);
        }
    }
}

impl tokio::io::AsyncRead for TrackedTlsStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TrackedTlsStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Slowloris-safe async TLS 1.3 / mTLS listener implementing `axum::serve::Listener`.
pub struct RustlsAxumListener {
    local_addr: SocketAddr,
    accepted_rx: mpsc::Receiver<(TrackedTlsStream, SocketAddr)>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl RustlsAxumListener {
    pub async fn bind(
        addr: SocketAddr,
        tls_cfg: Arc<rustls::ServerConfig>,
    ) -> anyhow::Result<Self> {
        Self::bind_with_sni_tracker(addr, tls_cfg, None, None).await
    }

    pub async fn bind_with_sni_tracker(
        addr: SocketAddr,
        tls_cfg: Arc<rustls::ServerConfig>,
        resolver: Option<Arc<DynamicTlsCertResolver>>,
        active_conns: Option<Arc<DashMap<SocketAddr, NegotiatedTlsConnInfo>>>,
    ) -> anyhow::Result<Self> {
        let tcp = TcpListener::bind(addr).await?;
        let local_addr = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let (tx, rx) = mpsc::channel(512);
        let hs_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));

        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer_addr)) = tcp.accept().await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&hs_semaphore).try_acquire_owned() else {
                    // L4 connection flood shedding: drop raw socket immediately in O(1) without spawning.
                    drop(stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                let resolver = resolver.clone();
                let active_conns = active_conns.clone();
                tokio::spawn(async move {
                    let _permit = hs_permit;
                    let _ = stream.set_nodelay(true);
                    if let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(Duration::from_secs(3), acceptor.accept(stream)).await
                    {
                        if let (Some(res), Some(reg)) = (&resolver, &active_conns) {
                            let sni = tls_stream
                                .get_ref()
                                .1
                                .server_name()
                                .map(normalize_hostname_only)
                                .filter(|s| !s.is_empty());
                            let info = res.negotiated_info_for_sni(sni.as_deref());
                            reg.insert(peer_addr, info);
                        }
                        let tracked = TrackedTlsStream {
                            inner: tls_stream,
                            peer_addr,
                            registry: active_conns,
                        };
                        let _ = tx.send((tracked, peer_addr)).await;
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            accepted_rx: rx,
            accept_task,
        })
    }
}

impl Drop for RustlsAxumListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl axum::serve::Listener for RustlsAxumListener {
    type Io = TrackedTlsStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted_rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub client_ephemeral_pubkey_hex: String,
    pub client_nonce: String,
    /// When `true` (used by multi-endpoint `PfsClusterTransport`), seals the PFS session ticket
    /// EXCLUSIVELY to this validator's volatile RAM-only `X25519` key so even a live-RAM root
    /// compromise of another validator (`f = 1`) cannot unwrap this session!
    #[serde(default)]
    pub pin_to_responder_node: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedNodeTicketPubkey {
    pub platform: String,
    pub node_id: u64,
    pub epoch_id: u64,
    pub expires_at_ms: u64,
    pub ticket_x25519_pubkey_hex: String,
    pub node_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResponse {
    pub platform: String,
    pub session_id: String,
    pub server_ephemeral_pubkey_hex: String,
    pub expires_at_ms: u64,
    pub session_ticket_hex: String,
    pub node_id: u64,
    pub node_ed25519_pubkey_hex: String,
    pub node_x509_blake3_hex: String,
    pub node_signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionTicketPayload {
    session_id: String,
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    expires_at_ms: u64,
    #[serde(default)]
    app_scope: String,
}

impl Drop for SessionTicketPayload {
    fn drop(&mut self) {
        volatile_wipe_32(&mut self.c2s_key);
        volatile_wipe_32(&mut self.s2c_key);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TicketRecipientSlot {
    node_id: u64,
    epoch_id: u64,
    wrapped_cek: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedPfsTicketV2 {
    nonce_hex: String,
    ciphertext_hex: String,
    slots: Vec<TicketRecipientSlot>,
}

fn volatile_wipe_32(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

struct RamTicketEpochKey {
    epoch_id: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
    x25519_secret: heartwood_wal::LockedSecret32,
    x25519_public: [u8; 32],
}

/// Auto-rotating 15-minute volatile RAM-only `X25519` ticket keyring.
/// NEVER derives keys from `platform_secret` and NEVER touches disk; active secrets live in
/// `mlock`ed `LockedSecret32` pages and retired epochs beyond `[current, previous]` are
/// volatile-zeroized and `munlock`ed immediately upon rotation.
struct RotatingRamTicketKeyring {
    next_epoch_id: AtomicU64,
    epochs: RwLock<VecDeque<RamTicketEpochKey>>,
}

impl RotatingRamTicketKeyring {
    fn new(now_ms: u64) -> Self {
        let (mut sk, pk) = generate_x25519_keypair().expect("CSPRNG X25519 ticket keypair");
        let mut dq = VecDeque::with_capacity(3);
        dq.push_front(RamTicketEpochKey {
            epoch_id: 1,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + PFS_TICKET_EPOCH_DURATION_MS * 2,
            x25519_secret: heartwood_wal::LockedSecret32::from_mut_and_wipe(&mut sk),
            x25519_public: pk,
        });
        Self {
            next_epoch_id: AtomicU64::new(2),
            epochs: RwLock::new(dq),
        }
    }

    fn current_or_rotate(&self, now_ms: u64) -> (u64, u64, [u8; 32]) {
        {
            let g = self.epochs.read();
            if let Some(front) = g.front() {
                if now_ms < front.created_at_ms.saturating_add(PFS_TICKET_EPOCH_DURATION_MS) {
                    return (front.epoch_id, front.expires_at_ms, front.x25519_public);
                }
            }
        }
        self.force_rotate(now_ms)
    }

    fn force_rotate(&self, now_ms: u64) -> (u64, u64, [u8; 32]) {
        let (mut sk, pk) = generate_x25519_keypair().expect("CSPRNG X25519 ticket keypair");
        let mut g = self.epochs.write();
        let eid = self.next_epoch_id.fetch_add(1, Ordering::Relaxed);
        let exp = now_ms + PFS_TICKET_EPOCH_DURATION_MS * 2;
        g.push_front(RamTicketEpochKey {
            epoch_id: eid,
            created_at_ms: now_ms,
            expires_at_ms: exp,
            x25519_secret: heartwood_wal::LockedSecret32::from_mut_and_wipe(&mut sk),
            x25519_public: pk,
        });
        // Retain ONLY `[current, previous]`; older epochs are Dropped & volatile-wiped!
        while g.len() > 2 {
            let _ = g.pop_back();
        }
        (eid, exp, pk)
    }

    fn secret_for_epoch(
        &self,
        epoch_id: u64,
        now_ms: u64,
    ) -> Option<heartwood_wal::LockedSecret32> {
        let g = self.epochs.read();
        g.iter()
            .find(|e| e.epoch_id == epoch_id && now_ms <= e.expires_at_ms)
            .map(|e| e.x25519_secret.clone())
    }

    fn has_valid_epoch(&self, epoch_id: u64, now_ms: u64) -> bool {
        let g = self.epochs.read();
        g.iter()
            .any(|e| e.epoch_id == epoch_id && now_ms <= e.expires_at_ms)
    }
}

#[derive(Clone, Copy)]
struct CachedPeerTicketPubkey {
    epoch_id: u64,
    expires_at_ms: u64,
    x25519_public: [u8; 32],
}

/// WireGuard-style (RFC 6479) 64-packet sliding anti-replay window per PFS `session_id`.
struct SlidingReplayWindow64 {
    highest_seq: u64,
    bitmap: u64,
    expires_at_ms: u64,
}

impl SlidingReplayWindow64 {
    fn new(expires_at_ms: u64) -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            expires_at_ms,
        }
    }

    fn check_and_mark(&mut self, seq: u64) -> Result<(), &'static str> {
        if seq == 0 {
            return Err("Invalid PFS packet sequence number 0");
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            Ok(())
        } else {
            let diff = self.highest_seq - seq;
            if diff >= 64 {
                return Err("PFS envelope packet sequence outside 64-packet sliding replay window");
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return Err("Replayed PFS envelope packet rejected by 64-packet sliding window");
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

fn canonical_node_ticket_pubkey_proof(
    platform: &str,
    node_id: u64,
    epoch_id: u64,
    expires_at_ms: u64,
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"HW_PFS_NODE_TICKET_KEY_V2\0");
    buf.extend_from_slice(&(platform.len() as u32).to_le_bytes());
    buf.extend_from_slice(platform.as_bytes());
    buf.extend_from_slice(&node_id.to_le_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf.extend_from_slice(x25519_pub);
    buf
}

pub fn canonical_pki_handshake_proof_bytes(
    platform: &str,
    node_id: u64,
    client_epk: &[u8; 32],
    server_epk: &[u8; 32],
    session_id: &str,
    client_nonce: &str,
    expires_at_ms: u64,
    node_x509_blake3: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"HW_PKI_PFS_HANDSHAKE_V1\0");
    for s in [platform, session_id, client_nonce] {
        let b = s.as_bytes();
        buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&node_id.to_le_bytes());
    buf.extend_from_slice(client_epk);
    buf.extend_from_slice(server_epk);
    buf.extend_from_slice(&expires_at_ms.to_le_bytes());
    buf.extend_from_slice(node_x509_blake3);
    buf
}

fn derive_directional_pfs_keys(
    shared_secret: &[u8],
    platform: &str,
    client_epk: &[u8; 32],
    server_epk: &[u8; 32],
    session_id: &str,
    expires_at_ms: u64,
) -> ([u8; 32], [u8; 32]) {
    let ss_key = *blake3::hash(shared_secret).as_bytes();
    let mut h = blake3::Hasher::new_keyed(&ss_key);
    h.update(b"HW_PFS_MASTER_KDF_V1\0");
    h.update(platform.as_bytes());
    h.update(client_epk);
    h.update(server_epk);
    h.update(session_id.as_bytes());
    h.update(&expires_at_ms.to_le_bytes());
    let master = *h.finalize().as_bytes();
    let c2s = blake3::derive_key("HW_PFS_C2S_CHACHA20POLY1305_V1", &master);
    let s2c = blake3::derive_key("HW_PFS_S2C_CHACHA20POLY1305_V1", &master);
    (c2s, s2c)
}

fn build_req_aad(session_id: &str, method: &str, path: &str) -> Vec<u8> {
    format!("HW_ENC_REQ_V1:{session_id}:{method}:{path}").into_bytes()
}

fn build_query_aad(session_id: &str, method: &str, path: &str) -> Vec<u8> {
    format!("HW_ENC_QUERY_V1:{session_id}:{method}:{path}").into_bytes()
}

fn build_resp_aad(session_id: &str, status: u16) -> Vec<u8> {
    format!("HW_ENC_RESP_V1:{session_id}:{status}").into_bytes()
}

fn build_sse_aad(session_id: &str, path: &str) -> Vec<u8> {
    format!("HW_ENC_SSE_V1:{session_id}:{path}").into_bytes()
}

pub type RequestAppScopeResolver =
    Arc<dyn Fn(&HeaderMap, &Uri) -> Option<String> + Send + Sync>;
pub type StaticAssetExemptMatcher = Arc<dyn Fn(&HeaderMap, &Uri) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct PfsEnvelopeState {
    pub platform: String,
    pub node_id: u64,
    pub node_ed25519_pubkey: [u8; 32],
    pub node_x509_blake3: Arc<RwLock<[u8; 32]>>,
    pub bft: Arc<MysticetiNode>,
    keyring: Arc<RotatingRamTicketKeyring>,
    opened_tickets: Arc<DashMap<[u8; 32], (u64, Arc<SessionTicketPayload>)>>,
    peer_ticket_pubkeys: Arc<DashMap<u64, CachedPeerTicketPubkey>>,
    peer_http: reqwest::Client,
    replay_windows: Arc<DashMap<String, Mutex<SlidingReplayWindow64>>>,
    pub require_encrypted_payloads: Arc<AtomicBool>,
    nonce_seq: Arc<AtomicU64>,
    pub active_tls_conns: Arc<DashMap<SocketAddr, NegotiatedTlsConnInfo>>,
    app_scope_resolver: Arc<RwLock<Option<RequestAppScopeResolver>>>,
    static_asset_matcher: Arc<RwLock<Option<StaticAssetExemptMatcher>>>,
}

impl PfsEnvelopeState {
    pub fn new(
        platform: String,
        _unused_platform_secret: &[u8],
        identity: &NodeMtlsIdentity,
        bft: Arc<MysticetiNode>,
        require_encrypted_payloads: Arc<AtomicBool>,
    ) -> Self {
        let node_x509_blake3 = Arc::new(RwLock::new(
            *blake3::hash(identity.cert_pem.as_bytes()).as_bytes(),
        ));
        let mut http_builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(600))
            .timeout(Duration::from_millis(900));
        if let Ok(ca_cert) = reqwest::Certificate::from_pem(identity.ca_pem.as_bytes()) {
            http_builder = http_builder.add_root_certificate(ca_cert);
        }
        let peer_http = http_builder.build().unwrap_or_else(|_| reqwest::Client::new());
        Self {
            platform,
            node_id: bft.node_id(),
            node_ed25519_pubkey: bft.signing_public_key_bytes(),
            node_x509_blake3,
            bft,
            keyring: Arc::new(RotatingRamTicketKeyring::new(current_ms())),
            opened_tickets: Arc::new(DashMap::new()),
            peer_ticket_pubkeys: Arc::new(DashMap::new()),
            peer_http,
            replay_windows: Arc::new(DashMap::new()),
            require_encrypted_payloads,
            nonce_seq: Arc::new(AtomicU64::new(1)),
            active_tls_conns: Arc::new(DashMap::new()),
            app_scope_resolver: Arc::new(RwLock::new(None)),
            static_asset_matcher: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_app_scope_resolver(&self, resolver: RequestAppScopeResolver) {
        *self.app_scope_resolver.write() = Some(resolver);
    }

    pub fn set_static_asset_matcher(&self, matcher: StaticAssetExemptMatcher) {
        *self.static_asset_matcher.write() = Some(matcher);
    }

    pub fn is_exempt_static_web_request(&self, headers: &HeaderMap, uri: &Uri) -> bool {
        if let Some(ref m) = *self.static_asset_matcher.read() {
            return m(headers, uri);
        }
        false
    }

    pub fn resolve_request_app_scope(&self, headers: &HeaderMap, uri: &Uri) -> String {
        if let Some(ref res) = *self.app_scope_resolver.read() {
            if let Some(app_id) = res(headers, uri) {
                return format!("app:{app_id}");
            }
        }
        heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT.to_string()
    }

    pub fn current_node_x509_blake3(&self) -> [u8; 32] {
        *self.node_x509_blake3.read()
    }

    pub fn set_node_x509_blake3(&self, digest: [u8; 32]) {
        *self.node_x509_blake3.write() = digest;
    }

    /// Forces an immediate RAM-only `X25519` ticket epoch rotation (retaining `[current, prev]`
    /// and volatile-wiping any older epoch private key and cached session tickets in RAM).
    pub fn force_rotate_ticket_epoch(&self) -> (u64, [u8; 32]) {
        let now = current_ms();
        let (eid, _, pk) = self.keyring.force_rotate(now);
        self.opened_tickets.retain(|_, (ep, t)| {
            self.keyring.has_valid_epoch(*ep, now) && now <= t.expires_at_ms
        });
        (eid, pk)
    }

    fn current_signed_ticket_pubkey(&self) -> SignedNodeTicketPubkey {
        let now_ms = current_ms();
        let (epoch_id, expires_at_ms, pk) = self.keyring.current_or_rotate(now_ms);
        let proof = canonical_node_ticket_pubkey_proof(
            &self.platform,
            self.node_id,
            epoch_id,
            expires_at_ms,
            &pk,
        );
        let sig = self.bft.sign_node_proof(&proof);
        SignedNodeTicketPubkey {
            platform: self.platform.clone(),
            node_id: self.node_id,
            epoch_id,
            expires_at_ms,
            ticket_x25519_pubkey_hex: hex::encode(pk),
            node_signature_hex: hex::encode(sig),
        }
    }

    async fn resolve_recipient_ticket_keys(
        &self,
        pin_to_responder_node: bool,
    ) -> Vec<(u64, u64, [u8; 32])> {
        let now_ms = current_ms();
        let (my_epoch, _, my_pk) = self.keyring.current_or_rotate(now_ms);
        let mut out = vec![(self.node_id, my_epoch, my_pk)];
        if pin_to_responder_node {
            return out;
        }

        let healthy = self.bft.active_healthy_member_nodes();
        let mut to_fetch = Vec::new();
        for peer in healthy {
            if peer.node_id == self.node_id {
                continue;
            }
            if let Some(cached) = self.peer_ticket_pubkeys.get(&peer.node_id) {
                if now_ms.saturating_add(60_000) < cached.expires_at_ms {
                    out.push((peer.node_id, cached.epoch_id, cached.x25519_public));
                    continue;
                }
            }
            to_fetch.push(peer);
        }

        for peer in to_fetch {
            let url = format!(
                "{}/auth/v1/pki/node-ticket-key",
                peer.http_addr.trim_end_matches('/')
            );
            let Ok(resp) = self.peer_http.get(&url).send().await else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(dto) = resp.json::<SignedNodeTicketPubkey>().await else {
                continue;
            };
            if dto.platform != self.platform || dto.node_id != peer.node_id || dto.expires_at_ms <= now_ms {
                continue;
            }
            let (Ok(pk_vec), Ok(sig_bytes)) = (
                hex::decode(dto.ticket_x25519_pubkey_hex.trim()),
                hex::decode(dto.node_signature_hex.trim()),
            ) else {
                continue;
            };
            let Ok(peer_x25519): Result<[u8; 32], _> = pk_vec.try_into() else {
                continue;
            };
            let proof = canonical_node_ticket_pubkey_proof(
                &self.platform,
                peer.node_id,
                dto.epoch_id,
                dto.expires_at_ms,
                &peer_x25519,
            );
            let dig = *blake3::hash(&proof).as_bytes();
            let mut signed_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + 32);
            signed_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
            signed_msg.extend_from_slice(&dig);
            if Ed25519Verifier::new(&ED25519, &peer.ed25519_pubkey)
                .verify(&signed_msg, &sig_bytes)
                .is_ok()
            {
                self.peer_ticket_pubkeys.insert(
                    peer.node_id,
                    CachedPeerTicketPubkey {
                        epoch_id: dto.epoch_id,
                        expires_at_ms: dto.expires_at_ms,
                        x25519_public: peer_x25519,
                    },
                );
                out.push((peer.node_id, dto.epoch_id, peer_x25519));
            }
        }
        out
    }

    fn next_nonce(&self) -> Result<[u8; 12], String> {
        let rng = SystemRandom::new();
        let mut prefix = [0u8; 4];
        rng.fill(&mut prefix)
            .map_err(|_| "CSPRNG nonce failure".to_string())?;
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&prefix);
        n[4..12].copy_from_slice(&seq.to_le_bytes());
        Ok(n)
    }

    fn seal_ticket(
        &self,
        payload: &SessionTicketPayload,
        recipients: &[(u64, u64, [u8; 32])],
    ) -> Result<String, String> {
        let raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let rng = SystemRandom::new();
        let mut cek = [0u8; 32];
        rng.fill(&mut cek)
            .map_err(|_| "CSPRNG CEK failure".to_string())?;
        let nonce = self.next_nonce()?;
        let body_aad = format!("HW_PFS_TICKET_BODY_V2:{}", self.platform);
        let body_aead = ChaCha20Poly1305::new(Key::from_slice(&cek));
        let ct_res = body_aead.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &raw,
                aad: body_aad.as_bytes(),
            },
        );
        let Ok(ct) = ct_res else {
            volatile_wipe_32(&mut cek);
            return Err("Failed sealing PFS session ticket body".into());
        };

        let mut slots = Vec::with_capacity(recipients.len());
        for (target_nid, target_epoch, target_x25519_pub) in recipients {
            let slot_aad = format!("HW_PFS_TICKET_SLOT_V2:{}:{target_nid}:{target_epoch}", self.platform);
            if let Ok(wrapped_cek) = seal_key32_to_static_x25519(
                PFS_TICKET_SLOT_PREFIX,
                &slot_aad,
                &cek,
                target_x25519_pub,
            ) {
                slots.push(TicketRecipientSlot {
                    node_id: *target_nid,
                    epoch_id: *target_epoch,
                    wrapped_cek,
                });
            }
        }
        volatile_wipe_32(&mut cek);
        if slots.is_empty() {
            return Err("Failed wrapping PFS ticket CEK to validator X25519 key".into());
        }
        let env = SealedPfsTicketV2 {
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ct),
            slots,
        };
        let env_json = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
        Ok(hex::encode(env_json))
    }

    fn open_ticket(
        &self,
        ticket_hex: &str,
        now_ms: u64,
    ) -> Result<Arc<SessionTicketPayload>, (String, bool)> {
        let trimmed = ticket_hex.trim();
        let cache_key = *blake3::hash(trimmed.as_bytes()).as_bytes();
        if let Some(hit) = self.opened_tickets.get(&cache_key) {
            let (epoch_id, ref cached_ticket) = *hit.value();
            if self.keyring.has_valid_epoch(epoch_id, now_ms)
                && now_ms <= cached_ticket.expires_at_ms
            {
                return Ok(Arc::clone(cached_ticket));
            }
            drop(hit);
            self.opened_tickets.remove(&cache_key);
        }

        let raw = hex::decode(trimmed)
            .map_err(|_| ("Malformed x-hw-envelope-ticket hex".to_string(), true))?;
        let env: SealedPfsTicketV2 = serde_json::from_slice(&raw)
            .map_err(|_| ("Invalid or forged x-hw-envelope-ticket".to_string(), true))?;
        let slot = env
            .slots
            .iter()
            .find(|s| s.node_id == self.node_id)
            .ok_or_else(|| {
                (
                    format!(
                        "PFS session ticket is not sealed for validator node {} (node-pinned ticket isolation)",
                        self.node_id
                    ),
                    true,
                )
            })?;
        let slot_epoch_id = slot.epoch_id;
        let sk = self
            .keyring
            .secret_for_epoch(slot_epoch_id, now_ms)
            .ok_or_else(|| {
                (
                    "PFS ticket RAM epoch has rotated and been zeroized; re-handshake required"
                        .to_string(),
                    false,
                )
            })?;
        let slot_aad = format!(
            "HW_PFS_TICKET_SLOT_V2:{}:{}:{}",
            self.platform, self.node_id, slot_epoch_id
        );
        let cek_res = open_key32_with_static_x25519(
            PFS_TICKET_SLOT_PREFIX,
            &slot_aad,
            &slot.wrapped_cek,
            sk.as_bytes(),
        );
        drop(sk);
        let mut cek =
            cek_res.map_err(|_| ("Invalid or forged x-hw-envelope-ticket".to_string(), true))?;

        let (Ok(nonce), Ok(ct)) = (hex::decode(&env.nonce_hex), hex::decode(&env.ciphertext_hex))
        else {
            volatile_wipe_32(&mut cek);
            return Err(("Malformed ticket body hex".to_string(), true));
        };
        if nonce.len() != 12 {
            volatile_wipe_32(&mut cek);
            return Err(("Malformed ticket nonce length".to_string(), true));
        }
        let body_aad = format!("HW_PFS_TICKET_BODY_V2:{}", self.platform);
        let body_aead = ChaCha20Poly1305::new(Key::from_slice(&cek));
        let plain_res = body_aead.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: body_aad.as_bytes(),
            },
        );
        volatile_wipe_32(&mut cek);
        let mut plain =
            plain_res.map_err(|_| ("Forged PFS session ticket ciphertext".to_string(), true))?;
        let ticket_res: Result<SessionTicketPayload, _> = serde_json::from_slice(&plain);
        for b in plain.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        let ticket = ticket_res.map_err(|_| ("Corrupt ticket payload".to_string(), true))?;
        if now_ms > ticket.expires_at_ms {
            return Err((
                "PFS envelope session ticket has expired; re-handshake required".into(),
                false,
            ));
        }
        let arc_ticket = Arc::new(ticket);
        if self.opened_tickets.len() >= MAX_OPENED_TICKET_CACHE {
            self.opened_tickets.retain(|_, (ep, t)| {
                self.keyring.has_valid_epoch(*ep, now_ms) && now_ms <= t.expires_at_ms
            });
            if self.opened_tickets.len() >= MAX_OPENED_TICKET_CACHE {
                self.opened_tickets.clear();
            }
        }
        self.opened_tickets
            .insert(cache_key, (slot_epoch_id, Arc::clone(&arc_ticket)));
        Ok(arc_ticket)
    }

    fn check_and_advance_pfs_nonce(
        &self,
        session_id: &str,
        expires_at_ms: u64,
        nonce_12: &[u8],
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if nonce_12.len() != 12 {
            return Err("PFS nonce must be 12 bytes");
        }
        let seq = u64::from_le_bytes(nonce_12[4..12].try_into().unwrap());
        if self.replay_windows.len() > 8_192 {
            self.replay_windows
                .retain(|_, w| w.lock().expires_at_ms > now_ms);
        }
        let entry = self
            .replay_windows
            .entry(session_id.to_string())
            .or_insert_with(|| Mutex::new(SlidingReplayWindow64::new(expires_at_ms)));
        let mut win = entry.lock();
        win.expires_at_ms = win.expires_at_ms.max(expires_at_ms);
        win.check_and_mark(seq)
    }
}

/// RFC 9110 §15.5.20 `421 Misdirected Request` check: ensures the HTTP `Host` / `:authority`
/// header is covered by the X.509 certificate negotiated on this specific TLS connection,
/// blocking SNI domain-fronting while permitting valid wildcard HTTP/2 connection coalescing!
pub fn check_tls_host_misdirected(
    st: &PfsEnvelopeState,
    peer_addr_opt: Option<SocketAddr>,
    headers: &HeaderMap,
    uri: &Uri,
) -> Option<Response> {
    let peer_addr = peer_addr_opt?;
    let conn_info = st.active_tls_conns.get(&peer_addr)?;
    if conn_info.covered_domains.is_empty() {
        return None;
    }
    let host = extract_request_hostname(headers, uri)?;
    if conn_info.sni.is_none() && host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !hostname_matches_cert_domains(&host, &conn_info.covered_domains) {
        return Some(
            (
                StatusCode::MISDIRECTED_REQUEST,
                Json(serde_json::json!({
                    "error": format!(
                        "RFC 9110 421 Misdirected Request: HTTP Host '{host}' is not covered by the TLS SNI certificate negotiated on this connection ({:?})",
                        conn_info.covered_domains
                    )
                })),
            )
                .into_response(),
        );
    }
    None
}

pub fn pfs_handshake_router(state: PfsEnvelopeState) -> Router {
    let st_key = state.clone();
    Router::new()
        .route(
            "/auth/v1/pki/handshake",
            post(move |raw_req: Request| {
                let st = state.clone();
                async move {
                    let peer_addr_opt = raw_req
                        .extensions()
                        .get::<ConnectInfo<SocketAddr>>()
                        .map(|c| c.0);
                    let headers = raw_req.headers().clone();
                    let uri = raw_req.uri().clone();
                    let Ok(body_bytes) =
                        axum::body::to_bytes(raw_req.into_body(), 64 * 1024).await
                    else {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(serde_json::json!({ "error": "Handshake request too large" })),
                        )
                            .into_response();
                    };
                    let Ok(req) = serde_json::from_slice::<HandshakeRequest>(&body_bytes) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Invalid HandshakeRequest JSON" })),
                        )
                            .into_response();
                    };
                    handle_pfs_handshake(st, peer_addr_opt, headers, uri, req).await
                }
            }),
        )
        .route(
            "/auth/v1/pki/node-ticket-key",
            get(move || {
                let st = st_key.clone();
                async move { (StatusCode::OK, Json(st.current_signed_ticket_pubkey())) }
            }),
        )
}

async fn handle_pfs_handshake(
    st: PfsEnvelopeState,
    peer_addr_opt: Option<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    req: HandshakeRequest,
) -> Response {
    if let Some(misdirected) = check_tls_host_misdirected(&st, peer_addr_opt, &headers, &uri) {
        return misdirected;
    }
    if req.client_nonce.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "client_nonce must be non-empty" })),
        )
            .into_response();
    }
    let Ok(client_epk_vec) = hex::decode(req.client_ephemeral_pubkey_hex.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid client_ephemeral_pubkey_hex" })),
        )
            .into_response();
    };
    let Ok(client_epk): Result<[u8; 32], _> = client_epk_vec.try_into() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "X25519 public key must be 32 bytes" })),
        )
            .into_response();
    };

    let rng = SystemRandom::new();
    let Ok(server_esk) = EphemeralPrivateKey::generate(&X25519, &rng) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "CSPRNG failure" })),
        )
            .into_response();
    };
    let Ok(server_epk_pub) = server_esk.compute_public_key() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "X25519 pubkey compute failed" })),
        )
            .into_response();
    };
    let mut server_epk = [0u8; 32];
    server_epk.copy_from_slice(server_epk_pub.as_ref());

    let session_id = Uuid::now_v7().to_string();
    let now_ms = current_ms();
    let expires_at_ms = now_ms + DEFAULT_PFS_SESSION_TTL_MS;

    // Perform ephemeral ECDH (`server_esk` is consumed & destroyed right here -> True PFS!)
    let peer_key = X25519PeerKey::new(&X25519, &client_epk);
    let Ok((c2s_key, s2c_key)) = agree_ephemeral(server_esk, &peer_key, |shared| {
        derive_directional_pfs_keys(
            shared,
            &st.platform,
            &client_epk,
            &server_epk,
            &session_id,
            expires_at_ms,
        )
    }) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "X25519 key agreement rejected low-order key" })),
        )
            .into_response();
    };

    let app_scope = st.resolve_request_app_scope(&headers, &uri);
    let recipients = st
        .resolve_recipient_ticket_keys(req.pin_to_responder_node)
        .await;
    let ticket_payload = SessionTicketPayload {
        session_id: session_id.clone(),
        c2s_key,
        s2c_key,
        expires_at_ms,
        app_scope,
    };
    let Ok(ticket_hex) = st.seal_ticket(&ticket_payload, &recipients) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Ticket seal failure" })),
        )
            .into_response();
    };

    let x509_digest = peer_addr_opt
        .and_then(|addr| st.active_tls_conns.get(&addr).map(|c| c.x509_blake3))
        .unwrap_or_else(|| st.current_node_x509_blake3());
    let proof_msg = canonical_pki_handshake_proof_bytes(
        &st.platform,
        st.node_id,
        &client_epk,
        &server_epk,
        &session_id,
        &req.client_nonce,
        expires_at_ms,
        &x509_digest,
    );
    let sig = st.bft.sign_node_proof(&proof_msg);

    (
        StatusCode::OK,
        Json(HandshakeResponse {
            platform: st.platform,
            session_id,
            server_ephemeral_pubkey_hex: hex::encode(server_epk),
            expires_at_ms,
            session_ticket_hex: ticket_hex,
            node_id: st.node_id,
            node_ed25519_pubkey_hex: hex::encode(st.node_ed25519_pubkey),
            node_x509_blake3_hex: hex::encode(x509_digest),
            node_signature_hex: hex::encode(sig),
        }),
    )
        .into_response()
}

/// Axum middleware transparently enforcing and processing PFS-encrypted request bodies,
/// query strings, HTTP responses, and streaming SSE `change` events.
pub async fn envelope_encryption_middleware(
    State(st): State<PfsEnvelopeState>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer_addr_opt = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    if let Some(misdirected) =
        check_tls_host_misdirected(&st, peer_addr_opt, req.headers(), req.uri())
    {
        return misdirected;
    }

    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();

    let ticket_hdr = req
        .headers()
        .get(HDR_ENVELOPE_TICKET)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let Some(ticket_hex) = ticket_hdr else {
        if req.headers().contains_key(HDR_PFS_SESSION_BIND) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "x-hw-pfs-session header cannot be used without an active PFS envelope"
                })),
            )
                .into_response();
        }
        let exempt = matches!(
            path.as_str(),
            "/healthz"
                | "/readyz"
                | "/schema/contract.json"
                | "/auth/v1/pki/handshake"
                | "/auth/v1/pki/node-ticket-key"
        ) || path.starts_with("/.well-known/acme-challenge/")
            || req.method() == axum::http::Method::OPTIONS
            || (matches!(req.method(), &axum::http::Method::GET | &axum::http::Method::HEAD)
                && st.is_exempt_static_web_request(req.headers(), req.uri()));
        if !exempt && st.require_encrypted_payloads.load(Ordering::Acquire) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "All-or-Nothing security policy requires PFS-encrypted request envelope (x-hw-envelope-ticket)"
                })),
            )
                .into_response();
        }
        return next.run(req).await;
    };

    let now_ms = current_ms();
    let ticket = match st.open_ticket(&ticket_hex, now_ms) {
        Ok(t) => t,
        Err((e, is_tamper)) => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
            if is_tamper {
                resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            }
            return resp;
        }
    };

    let req_app_scope = st.resolve_request_app_scope(req.headers(), req.uri());
    let ticket_app_scope = if ticket.app_scope.is_empty() {
        heartwood_storage::DEFAULT_PLATFORM_TLS_SLOT
    } else {
        ticket.app_scope.as_str()
    };
    if ticket_app_scope != req_app_scope {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": format!(
                    "Cross-app PFS session ticket replay rejected: ticket scope '{ticket_app_scope}' cannot access '{req_app_scope}'"
                )
            })),
        )
            .into_response();
        resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
        return resp;
    }

    // Enforce cryptographic PFS session-bound signature anti-transplant check!
    if let Some(bound_sid) = req
        .headers()
        .get(HDR_PFS_SESSION_BIND)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if bound_sid != ticket.session_id {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Cross-session signature transplant detected: x-hw-pfs-session does not match active PFS envelope session_id"
                })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        }
    }

    let c2s_aead = ChaCha20Poly1305::new(Key::from_slice(&ticket.c2s_key));

    // 1. Optional encrypted query string (`x-hw-enc-query: <nonce12_hex>:<ciphertext_hex>`)
    if let Some(enc_q) = req
        .headers()
        .get(HDR_ENC_QUERY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    {
        let Some((q_nonce_hex, q_ct_hex)) = enc_q.split_once(':') else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Malformed x-hw-enc-query" })),
            )
                .into_response();
        };
        let (Ok(qn), Ok(qct)) = (hex::decode(q_nonce_hex), hex::decode(q_ct_hex)) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid hex in x-hw-enc-query" })),
            )
                .into_response();
        };
        if qn.len() != 12 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "x-hw-enc-query nonce must be 12 bytes" })),
            )
                .into_response();
        }
        let q_aad = build_query_aad(&ticket.session_id, &method, &path);
        let Ok(plain_q_bytes) = c2s_aead.decrypt(
            Nonce::from_slice(&qn),
            Payload {
                msg: &qct,
                aad: &q_aad,
            },
        ) else {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "x-hw-enc-query AEAD authentication failed" })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        };
        if let Err(replay_err) =
            st.check_and_advance_pfs_nonce(&ticket.session_id, ticket.expires_at_ms, &qn, now_ms)
        {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": replay_err })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        }
        let Ok(plain_q) = String::from_utf8(plain_q_bytes) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Decrypted query is not UTF-8" })),
            )
                .into_response();
        };
        let new_pq = if plain_q.is_empty() {
            path.clone()
        } else {
            format!("{path}?{plain_q}")
        };
        if let Ok(new_uri) = Uri::try_from(new_pq) {
            *req.uri_mut() = new_uri;
        }
    }

    // 1b. Optional empty-body packet MAC (`x-hw-envelope-auth: <nonce12_hex>:<tag16_hex>`)
    if let Some(enc_auth) = req
        .headers()
        .get(HDR_ENVELOPE_AUTH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    {
        let Some((a_nonce_hex, a_tag_hex)) = enc_auth.split_once(':') else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Malformed x-hw-envelope-auth" })),
            )
                .into_response();
        };
        let (Ok(an), Ok(atag)) = (hex::decode(a_nonce_hex), hex::decode(a_tag_hex)) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid hex in x-hw-envelope-auth" })),
            )
                .into_response();
        };
        if an.len() != 12 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "x-hw-envelope-auth nonce must be 12 bytes" })),
            )
                .into_response();
        }
        let aad = build_req_aad(&ticket.session_id, &method, &path);
        if c2s_aead
            .decrypt(
                Nonce::from_slice(&an),
                Payload {
                    msg: &atag,
                    aad: &aad,
                },
            )
            .is_err()
        {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "x-hw-envelope-auth AEAD verification failed" })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        }
        if let Err(replay_err) =
            st.check_and_advance_pfs_nonce(&ticket.session_id, ticket.expires_at_ms, &an, now_ms)
        {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": replay_err })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        }
    }

    // 2. Decrypt request body if non-empty
    let nonce_hdr = req
        .headers()
        .get(HDR_ENVELOPE_NONCE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (mut parts, body) = req.into_parts();
    let Ok(cipher_bytes) = axum::body::to_bytes(body, 18 * 1024 * 1024).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "Encrypted request body exceeds limit" })),
        )
            .into_response();
    };
    let plain_req_bytes = if cipher_bytes.is_empty() {
        Bytes::new()
    } else {
        let Some(nh) = nonce_hdr else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Missing x-hw-envelope-nonce for encrypted body" })),
            )
                .into_response();
        };
        let Ok(nb) = hex::decode(nh.trim()) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid x-hw-envelope-nonce hex" })),
            )
                .into_response();
        };
        if nb.len() != 12 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "x-hw-envelope-nonce must be 12 bytes" })),
            )
                .into_response();
        };
        let aad = build_req_aad(&ticket.session_id, &method, &path);
        let Ok(pt) = c2s_aead.decrypt(
            Nonce::from_slice(&nb),
            Payload {
                msg: &cipher_bytes,
                aad: &aad,
            },
        ) else {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Encrypted request payload AEAD verification failed" })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        };
        if let Err(replay_err) =
            st.check_and_advance_pfs_nonce(&ticket.session_id, ticket.expires_at_ms, &nb, now_ms)
        {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": replay_err })),
            )
                .into_response();
            resp.extensions_mut().insert(crate::security::PfsAeadTamperStrike);
            return resp;
        }
        Bytes::from(pt)
    };
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    if !plain_req_bytes.is_empty()
        && !parts.headers.contains_key(axum::http::header::CONTENT_TYPE)
        && plain_req_bytes
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| matches!(b, b'{' | b'['))
    {
        parts.headers.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    let inner_req = Request::from_parts(parts, Body::from(plain_req_bytes));

    // 3. Execute inner route and encrypt outgoing response (including streaming SSE frames!)
    let resp = next.run(inner_req).await;
    let is_sse = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/event-stream"));

    if is_sse {
        let (mut r_parts, r_body) = resp.into_parts();
        r_parts
            .headers
            .insert(HDR_ENVELOPE_SSE, HeaderValue::from_static("v1"));
        let s2c_aead = Arc::new(ChaCha20Poly1305::new(Key::from_slice(&ticket.s2c_key)));
        let sse_aad = Arc::new(build_sse_aad(&ticket.session_id, &path));
        let st_sse = st.clone();

        let raw_stream = r_body.into_data_stream();
        let encrypted_stream = spawn_sse_encrypt_stream(raw_stream, s2c_aead, sse_aad, st_sse);
        return Response::from_parts(r_parts, Body::from_stream(encrypted_stream));
    }

    let status_u16 = resp.status().as_u16();
    let (mut r_parts, r_body) = resp.into_parts();
    let Ok(resp_plain) = axum::body::to_bytes(r_body, 32 * 1024 * 1024).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(resp_nonce) = st.next_nonce() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let s2c_aead = ChaCha20Poly1305::new(Key::from_slice(&ticket.s2c_key));
    let resp_aad = build_resp_aad(&ticket.session_id, status_u16);
    let Ok(resp_ct) = s2c_aead.encrypt(
        Nonce::from_slice(&resp_nonce),
        Payload {
            msg: &resp_plain,
            aad: &resp_aad,
        },
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    r_parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    r_parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(nh) = HeaderValue::from_str(&hex::encode(resp_nonce)) {
        r_parts.headers.insert(HDR_ENVELOPE_NONCE, nh);
    }
    Response::from_parts(r_parts, Body::from(resp_ct))
}

fn spawn_sse_encrypt_stream(
    mut raw_stream: axum::body::BodyDataStream,
    s2c_aead: Arc<ChaCha20Poly1305>,
    sse_aad: Arc<Vec<u8>>,
    st: PfsEnvelopeState,
) -> tokio_stream::wrappers::ReceiverStream<Result<Bytes, std::io::Error>> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(128);
    tokio::spawn(async move {
        let mut buf = String::new();
        while let Some(chunk_res) = raw_stream.next().await {
            let Ok(chunk) = chunk_res else {
                break;
            };
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(idx) = buf.find("\n\n") {
                let block = buf[..idx].to_string();
                buf.drain(..idx + 2);
                let mut out_lines = Vec::new();
                let mut data_lines = Vec::new();
                for line in block.lines() {
                    if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim_start());
                    } else {
                        out_lines.push(line.to_string());
                    }
                }
                if !data_lines.is_empty() {
                    let joined = data_lines.join("\n");
                    if let Ok(nonce) = st.next_nonce() {
                        if let Ok(ct) = s2c_aead.encrypt(
                            Nonce::from_slice(&nonce),
                            Payload {
                                msg: joined.as_bytes(),
                                aad: &sse_aad,
                            },
                        ) {
                            let wrapped = serde_json::json!({
                                "enc_v1": format!("{}:{}", hex::encode(nonce), hex::encode(ct))
                            });
                            out_lines.push(format!("data: {wrapped}"));
                        }
                    }
                }
                let mut frame = out_lines.join("\n");
                frame.push_str("\n\n");
                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                    return;
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Sealed client request artifacts produced by `ClientPfsSession::encrypt_request`.
#[derive(Debug, Clone)]
pub struct EncryptedClientRequest {
    pub ticket_hex: String,
    pub nonce_hex: Option<String>,
    pub enc_query_header: Option<String>,
    pub ciphertext_body: Vec<u8>,
}

/// Client-side / SDK session handle for PFS `X25519` + `ChaCha20-Poly1305` request, response,
/// query-string, and SSE stream encryption, cryptographically pinned to the cluster's `Ed25519`
/// validator identity roster.
#[derive(Clone)]
pub struct ClientPfsSession {
    pub platform: String,
    pub session_id: String,
    pub session_ticket_hex: String,
    pub expires_at_ms: u64,
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    seq: Arc<AtomicU64>,
}

impl ClientPfsSession {
    /// Generates a fresh single-use ephemeral `X25519` keypair for `POST /auth/v1/pki/handshake`.
    pub fn initiate(client_nonce: impl Into<String>) -> Result<(EphemeralPrivateKey, HandshakeRequest), String> {
        let rng = SystemRandom::new();
        let esk = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| "Client X25519 CSPRNG failure".to_string())?;
        let epk = esk
            .compute_public_key()
            .map_err(|_| "Client X25519 pubkey compute failure".to_string())?;
        Ok((
            esk,
            HandshakeRequest {
                client_ephemeral_pubkey_hex: hex::encode(epk.as_ref()),
                client_nonce: client_nonce.into(),
                pin_to_responder_node: false,
            },
        ))
    }

    /// Verifies the responding validator's `Ed25519` signature against the trusted cluster roster
    /// (`expected_roster_pubkeys`: `node_id -> ed25519_pubkey`), completes ephemeral `X25519` ECDH
    /// (destroying `client_esk`), and returns a stateless load-balanceable `ClientPfsSession`.
    pub fn complete(
        expected_platform: &str,
        client_esk: EphemeralPrivateKey,
        req: &HandshakeRequest,
        resp: &HandshakeResponse,
        expected_node_ed25519_pubkey: &[u8; 32],
    ) -> Result<Self, String> {
        if resp.platform != expected_platform {
            return Err(format!(
                "Platform mismatch in PKI handshake: expected '{expected_platform}', got '{}'",
                resp.platform
            ));
        }
        let client_epk: [u8; 32] = hex::decode(req.client_ephemeral_pubkey_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "client_epk 32B".to_string())?;
        let server_epk: [u8; 32] = hex::decode(resp.server_ephemeral_pubkey_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "server_epk 32B".to_string())?;
        let resp_node_pk: [u8; 32] = hex::decode(resp.node_ed25519_pubkey_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "node_pk 32B".to_string())?;
        if &resp_node_pk != expected_node_ed25519_pubkey {
            return Err("MITM detected: handshake node Ed25519 pubkey does not match cluster genesis roster!".into());
        }
        let x509_b3: [u8; 32] = hex::decode(resp.node_x509_blake3_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "x509_b3 32B".to_string())?;
        let sig_bytes = hex::decode(resp.node_signature_hex.trim()).map_err(|e| e.to_string())?;

        let proof_msg = canonical_pki_handshake_proof_bytes(
            expected_platform,
            resp.node_id,
            &client_epk,
            &server_epk,
            &resp.session_id,
            &req.client_nonce,
            resp.expires_at_ms,
            &x509_b3,
        );
        let proof_digest = *blake3::hash(&proof_msg).as_bytes();
        let mut signed_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + 32);
        signed_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
        signed_msg.extend_from_slice(&proof_digest);
        Ed25519Verifier::new(&ED25519, expected_node_ed25519_pubkey)
            .verify(&signed_msg, &sig_bytes)
            .map_err(|_| "PKI handshake validator Ed25519 signature verification failed!".to_string())?;

        let peer_key = X25519PeerKey::new(&X25519, &server_epk);
        let (c2s_key, s2c_key) = agree_ephemeral(client_esk, &peer_key, |shared| {
            derive_directional_pfs_keys(
                shared,
                expected_platform,
                &client_epk,
                &server_epk,
                &resp.session_id,
                resp.expires_at_ms,
            )
        })
        .map_err(|_| "Client X25519 key agreement failed".to_string())?;

        Ok(Self {
            platform: expected_platform.to_string(),
            session_id: resp.session_id.clone(),
            session_ticket_hex: resp.session_ticket_hex.clone(),
            expires_at_ms: resp.expires_at_ms,
            c2s_key,
            s2c_key,
            seq: Arc::new(AtomicU64::new(1)),
        })
    }

    fn next_nonce(&self) -> Result<[u8; 12], String> {
        let rng = SystemRandom::new();
        let mut prefix = [0u8; 4];
        rng.fill(&mut prefix)
            .map_err(|_| "CSPRNG failure".to_string())?;
        let s = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&prefix);
        n[4..12].copy_from_slice(&s.to_le_bytes());
        Ok(n)
    }

    pub fn encrypt_request(
        &self,
        method: &str,
        path: &str,
        query_opt: Option<&str>,
        plaintext_body: &[u8],
    ) -> Result<EncryptedClientRequest, String> {
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.c2s_key));
        let enc_query_header = if let Some(q) = query_opt.filter(|s| !s.is_empty()) {
            let qn = self.next_nonce()?;
            let q_aad = build_query_aad(&self.session_id, method, path);
            let q_ct = aead
                .encrypt(
                    Nonce::from_slice(&qn),
                    Payload {
                        msg: q.as_bytes(),
                        aad: &q_aad,
                    },
                )
                .map_err(|_| "Query AEAD encrypt failed".to_string())?;
            Some(format!("{}:{}", hex::encode(qn), hex::encode(q_ct)))
        } else {
            None
        };

        let (nonce_hex, ciphertext_body) = if plaintext_body.is_empty() {
            (None, Vec::new())
        } else {
            let n = self.next_nonce()?;
            let aad = build_req_aad(&self.session_id, method, path);
            let ct = aead
                .encrypt(
                    Nonce::from_slice(&n),
                    Payload {
                        msg: plaintext_body,
                        aad: &aad,
                    },
                )
                .map_err(|_| "Request body AEAD encrypt failed".to_string())?;
            (Some(hex::encode(n)), ct)
        };

        Ok(EncryptedClientRequest {
            ticket_hex: self.session_ticket_hex.clone(),
            nonce_hex,
            enc_query_header,
            ciphertext_body,
        })
    }

    pub fn decrypt_response(
        &self,
        status_u16: u16,
        nonce_hex: &str,
        ciphertext_body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nb = hex::decode(nonce_hex.trim()).map_err(|e| e.to_string())?;
        if nb.len() != 12 {
            return Err("Response nonce must be 12 bytes".into());
        }
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.s2c_key));
        let aad = build_resp_aad(&self.session_id, status_u16);
        aead.decrypt(
            Nonce::from_slice(&nb),
            Payload {
                msg: ciphertext_body,
                aad: &aad,
            },
        )
        .map_err(|_| "Encrypted response AEAD verification failed (tampered response!)".to_string())
    }

    pub fn decrypt_sse_data(&self, path: &str, raw_data_json: &str) -> Result<String, String> {
        let v: serde_json::Value =
            serde_json::from_str(raw_data_json).map_err(|e| e.to_string())?;
        let Some(enc_str) = v.get("enc_v1").and_then(|x| x.as_str()) else {
            return Err("Expected encrypted SSE data frame {\"enc_v1\":\"...\"}".into());
        };
        let Some((nh, cth)) = enc_str.split_once(':') else {
            return Err("Malformed enc_v1 SSE frame".into());
        };
        let nb = hex::decode(nh).map_err(|e| e.to_string())?;
        let ctb = hex::decode(cth).map_err(|e| e.to_string())?;
        if nb.len() != 12 {
            return Err("SSE nonce must be 12 bytes".into());
        }
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.s2c_key));
        let aad = build_sse_aad(&self.session_id, path);
        let pt = aead
            .decrypt(
                Nonce::from_slice(&nb),
                Payload {
                    msg: &ctb,
                    aad: &aad,
                },
            )
            .map_err(|_| "SSE frame AEAD verification failed".to_string())?;
        String::from_utf8(pt).map_err(|e| e.to_string())
    }
}

fn current_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_replay_window_64_accepts_out_of_order_and_blocks_replays_and_stale_seqs() {
        let mut win = SlidingReplayWindow64::new(999_999);
        assert!(win.check_and_mark(0).is_err(), "seq 0 must be rejected");
        assert!(win.check_and_mark(1).is_ok());
        assert!(win.check_and_mark(5).is_ok());
        // Out-of-order within 64-packet window succeeds once
        assert!(win.check_and_mark(3).is_ok());
        assert!(win.check_and_mark(4).is_ok());
        // Replaying any seen sequence number MUST fail!
        assert!(win.check_and_mark(3).is_err());
        assert!(win.check_and_mark(5).is_err());
        assert!(win.check_and_mark(1).is_err());
        // Advance far ahead -> packets >= 64 behind highest_seq MUST fail!
        assert!(win.check_and_mark(100).is_ok());
        assert!(win.check_and_mark(36).is_err()); // 100 - 36 == 64 (outside 64-bit window)
        assert!(win.check_and_mark(37).is_ok()); // 100 - 37 == 63 (inside 64-bit window)
        assert!(win.check_and_mark(37).is_err()); // replay of 37 blocked!
    }

    #[test]
    fn rotating_ram_ticket_keyring_evicts_and_wipes_retired_epochs_after_two_rotations() {
        let now = 1_700_000_000_000u64;
        let kr = RotatingRamTicketKeyring::new(now);
        let (ep1, _, pk1) = kr.current_or_rotate(now);
        assert_eq!(ep1, 1);
        let cek = [0x5Au8; 32];
        let aad = "HW_PFS_TICKET_SLOT_V2:test:1:1";
        let wrapped_ep1 =
            seal_key32_to_static_x25519(PFS_TICKET_SLOT_PREFIX, aad, &cek, &pk1).unwrap();

        // Rotation #1 (epoch 2 active, epoch 1 retained in overlap grace slot)
        let (ep2, _, _) = kr.force_rotate(now + 1_000);
        assert_eq!(ep2, 2);
        let sk1_grace = kr.secret_for_epoch(1, now + 1_000).expect("epoch 1 in grace");
        assert_eq!(
            open_key32_with_static_x25519(PFS_TICKET_SLOT_PREFIX, aad, &wrapped_ep1, &sk1_grace)
                .unwrap(),
            cek
        );

        // Rotation #2 (epoch 3 active, epoch 2 in grace; epoch 1 Dropped & volatile-wiped!)
        let (ep3, _, _) = kr.force_rotate(now + 2_000);
        assert_eq!(ep3, 3);
        assert!(
            kr.secret_for_epoch(1, now + 2_000).is_none(),
            "Retired epoch 1 key must be purged and volatile-wiped from RAM!"
        );
    }
}
