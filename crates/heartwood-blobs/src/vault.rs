use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use heartwood_btree::BlobManifestRef;
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio_stream::wrappers::ReceiverStream;

use crate::chunk_store::{
    ChunkStoreError, DEFAULT_CHUNK_SIZE, LocalChunkStore, LocalOnlyChunkMesh, PeerChunkMesh,
    select_replica_nodes,
};

type HmacSha256 = Hmac<Sha256>;

/// Default hard blob size cap (`16 MiB` = `8` x `2 MiB` AEAD chunks): sized specifically for
/// encrypted high-res KYC document scans (passports, IDs, PDFs) and encrypted photo/short-OTP selfies,
/// preventing multi-GB disk-exhaustion DoS on validators.
pub const DEFAULT_MAX_BLOB_SIZE_BYTES: u64 = 16 * 1024 * 1024;
/// Hard ceiling (`32 MiB`) enforced under `SecurityProfile::AllOrNothing`.
pub const MAX_ALLOWED_BLOB_CAP_BYTES: u64 = 32 * 1024 * 1024;
/// Default maximum concurrent in-progress chunked upload sessions per authenticated actor.
pub const DEFAULT_MAX_UPLOADS_PER_ACTOR: usize = 8;
/// Default per-actor sliding 60-second upload byte budget (`64 MiB/min` = 4 max-sized KYC docs/min).
pub const DEFAULT_MAX_ACTOR_UPLOAD_BYTES_PER_MIN: u64 = 64 * 1024 * 1024;
/// Default TTL (`15 minutes`) before an uploaded staged blob (`ref_count == 0`) that was never
/// committed into a SQL `BLOB` column or static web bundle is garbage-collected from disk.
pub const DEFAULT_STAGED_BLOB_TTL: Duration = Duration::from_secs(15 * 60);
const UPLOAD_SESSION_TTL: Duration = Duration::from_secs(10 * 60);
const ACTOR_QUOTA_WINDOW: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_UPLOAD_SESSIONS: usize = 256;

/// Pluggable `Ed25519` principal / operational-admin / service-principal / capability authenticator
/// attached by `HeartwoodApp` so unauthenticated callers cannot exhaust validator disks or bypass
/// `AllOrNothing` signed read controls on `/blobs`.
pub trait BlobUploadAuthenticator: Send + Sync + 'static {
    fn authenticate_upload<'a>(
        &'a self,
        endpoint_id: &'a str,
        headers: &'a HeaderMap,
        sign_bytes: &'a [u8],
    ) -> crate::chunk_store::BoxChunkFuture<'a, Result<String, (StatusCode, String)>>;

    fn authenticate_download<'a>(
        &'a self,
        endpoint_id: &'a str,
        headers: &'a HeaderMap,
        sign_bytes: &'a [u8],
    ) -> crate::chunk_store::BoxChunkFuture<'a, Result<String, (StatusCode, String)>> {
        self.authenticate_upload(endpoint_id, headers, sign_bytes)
    }
}

#[derive(Debug, Error)]
pub enum BlobVaultError {
    #[error("Chunk store error: {0}")]
    Chunk(#[from] ChunkStoreError),
    #[error("Blob '{0}' not found in Quorum Chunk Vault")]
    NotFound(String),
    #[error("Invalid HTTP Range [{start}..={end}] for blob of {total} bytes")]
    InvalidRange { start: u64, end: u64, total: u64 },
    #[error("Blob size {size} bytes exceeds cluster maximum {max_bytes} bytes (KYC document/selfie cap)")]
    BlobTooLarge { size: u64, max_bytes: u64 },
    #[error("Upload quota exceeded: {0}")]
    UploadQuotaExceeded(String),
    #[error("Upload session ownership mismatch: {0}")]
    UnauthorizedUploadOwner(String),
    #[error("WORM retention lock active on blob '{blob_id}' until HLC {retain_until_hlc} (current HLC {current_hlc})")]
    WormRetentionLocked {
        blob_id: String,
        retain_until_hlc: u64,
        current_hlc: u64,
    },
    #[error("Blob '{blob_id}' is still referenced by {ref_count} active SQL/history row(s)")]
    BlobStillReferenced { blob_id: String, ref_count: u64 },
    #[error("Invalid or expired signed blob URL: {0}")]
    UnauthorizedSignature(String),
    #[error("Streaming upload I/O error: {0}")]
    StreamIo(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPinRecord {
    pub manifest: BlobManifestRef,
    pub ref_count: u64,
    /// Monotonic consensus-enforced WORM retention timestamp (`hlc_ms`).
    /// Once set, cannot be shortened or purged before `current_hlc >= retain_until_hlc`.
    pub retain_until_hlc: u64,
}

#[derive(Debug, Clone)]
struct ChunkedUploadSession {
    owner_actor: Option<String>,
    mime_type: String,
    expected_chunks: Option<u32>,
    created_at: Instant,
    chunks: std::collections::BTreeMap<u32, (String, u64)>,
}

#[derive(Debug, Clone)]
struct ActorUploadWindow {
    window_start: Instant,
    bytes_uploaded: u64,
}

/// First-class Native Streaming `BLOB` Quorum Chunk Vault & WORM Retention Enforcer.
///
/// Replaces separate S3/MinIO XML emulation for vertically integrated identity/fintech workloads:
/// - Small SQL `BLOB`s (`<= 2 KiB`) stay inline in the `8 KiB` Slotted-Page B+Tree tuple (`1.5 us`).
/// - Encrypted KYC documents, IDs, and selfies (`> 2 KiB` up to `max_blob_bytes`, default `16 MiB`)
///   stream through `BlobVault` in `<= 2 MiB` `ChaCha20-Poly1305` + `BLAKE3` quorum chunks outside
///   the consensus DAG, storing only a compact `BlobManifestRef` in the SQL column.
#[derive(Clone)]
pub struct BlobVault {
    chunks: LocalChunkStore,
    mesh: Arc<dyn PeerChunkMesh>,
    url_signing_key: [u8; 32],
    replication_factor: usize,
    require_signed_reads: bool,
    max_blob_bytes: u64,
    max_uploads_per_actor: usize,
    max_actor_bytes_per_min: u64,
    staged_blob_ttl: Duration,
    upload_auth: Option<Arc<dyn BlobUploadAuthenticator>>,
    pins: Arc<RwLock<HashMap<String, BlobPinRecord>>>,
    staged_since: Arc<RwLock<HashMap<String, Instant>>>,
    uploads: Arc<RwLock<HashMap<String, ChunkedUploadSession>>>,
    actor_quotas: Arc<RwLock<HashMap<String, ActorUploadWindow>>>,
}

impl BlobVault {
    pub fn new(
        chunks: LocalChunkStore,
        mesh: Arc<dyn PeerChunkMesh>,
        signing_secret: &[u8],
        replication_factor: usize,
        require_signed_reads: bool,
    ) -> Self {
        let url_signing_key = *blake3::hash(signing_secret).as_bytes();
        Self {
            chunks,
            mesh,
            url_signing_key,
            replication_factor: replication_factor.max(1),
            require_signed_reads,
            max_blob_bytes: DEFAULT_MAX_BLOB_SIZE_BYTES,
            max_uploads_per_actor: DEFAULT_MAX_UPLOADS_PER_ACTOR,
            max_actor_bytes_per_min: DEFAULT_MAX_ACTOR_UPLOAD_BYTES_PER_MIN,
            staged_blob_ttl: DEFAULT_STAGED_BLOB_TTL,
            upload_auth: None,
            pins: Arc::new(RwLock::new(HashMap::new())),
            staged_since: Arc::new(RwLock::new(HashMap::new())),
            uploads: Arc::new(RwLock::new(HashMap::new())),
            actor_quotas: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn with_staged_blob_ttl(mut self, ttl: Duration) -> Self {
        self.staged_blob_ttl = ttl;
        self
    }

    pub fn with_max_blob_size(mut self, max_bytes: u64) -> Self {
        self.max_blob_bytes = max_bytes.max(1024);
        self
    }

    pub fn with_actor_upload_quotas(
        mut self,
        max_concurrent_uploads: usize,
        max_bytes_per_min: u64,
    ) -> Self {
        self.max_uploads_per_actor = max_concurrent_uploads.max(1);
        self.max_actor_bytes_per_min = max_bytes_per_min.max(1024);
        self
    }

    pub fn with_upload_authenticator(
        mut self,
        auth: Arc<dyn BlobUploadAuthenticator>,
    ) -> Self {
        self.upload_auth = Some(auth);
        self
    }

    pub fn requires_authenticated_uploads(&self) -> bool {
        self.upload_auth.is_some()
    }

    pub async fn authenticate_http_upload(
        &self,
        endpoint_id: &str,
        headers: &HeaderMap,
        sign_bytes: &[u8],
    ) -> Result<Option<String>, (StatusCode, String)> {
        match self.upload_auth {
            Some(ref auth) => auth
                .authenticate_upload(endpoint_id, headers, sign_bytes)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    pub async fn authenticate_http_download(
        &self,
        endpoint_id: &str,
        headers: &HeaderMap,
        sign_bytes: &[u8],
    ) -> Result<Option<String>, (StatusCode, String)> {
        match self.upload_auth {
            Some(ref auth) => auth
                .authenticate_download(endpoint_id, headers, sign_bytes)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    pub fn check_and_charge_actor_bytes(
        &self,
        actor_opt: Option<&str>,
        charge_bytes: u64,
        dry_run_only: bool,
    ) -> Result<(), BlobVaultError> {
        let Some(actor) = actor_opt else {
            return Ok(());
        };
        let now = Instant::now();
        let mut guard = self.actor_quotas.write();
        if guard.len() > 4096 {
            guard.retain(|_, w| now.duration_since(w.window_start) <= ACTOR_QUOTA_WINDOW);
        }
        let entry = guard.entry(actor.to_string()).or_insert(ActorUploadWindow {
            window_start: now,
            bytes_uploaded: 0,
        });
        if now.duration_since(entry.window_start) > ACTOR_QUOTA_WINDOW {
            entry.window_start = now;
            entry.bytes_uploaded = 0;
        }
        let next_total = entry.bytes_uploaded.saturating_add(charge_bytes);
        if next_total > self.max_actor_bytes_per_min {
            return Err(BlobVaultError::UploadQuotaExceeded(format!(
                "Actor '{actor}' exceeded per-minute blob upload quota ({next_total} > {} bytes/min)",
                self.max_actor_bytes_per_min
            )));
        }
        if !dry_run_only {
            entry.bytes_uploaded = next_total;
        }
        Ok(())
    }

    pub fn max_blob_size_bytes(&self) -> u64 {
        self.max_blob_bytes
    }

    pub fn peer_mesh(&self) -> &Arc<dyn PeerChunkMesh> {
        &self.mesh
    }

    pub fn replication_factor(&self) -> usize {
        self.replication_factor
    }

    pub fn require_signed_reads(&self) -> bool {
        self.require_signed_reads
    }

    pub fn max_chunks(&self) -> u32 {
        // Supports cellular-friendly 256 KiB..=2 MiB chunks up to `max_blob_bytes` (e.g. max 64 chunks for 16 MiB),
        // while strictly preventing million-chunk metadata exhaustion.
        self.max_blob_bytes.div_ceil(256 * 1024).clamp(2, 128) as u32
    }

    pub fn open_standalone(
        data_dir: impl AsRef<std::path::Path>,
        secret: &[u8],
    ) -> Result<Self, BlobVaultError> {
        let chunks = LocalChunkStore::open(data_dir, secret)?;
        Ok(Self::new(
            chunks,
            Arc::new(LocalOnlyChunkMesh::default()),
            secret,
            1,
            false,
        ))
    }

    pub fn chunk_store(&self) -> &LocalChunkStore {
        &self.chunks
    }

    pub fn set_peer_mesh(&mut self, mesh: Arc<dyn PeerChunkMesh>, replication_factor: usize) {
        self.mesh = mesh;
        self.replication_factor = replication_factor.max(1);
    }

    /// Restores persisted `BlobPinRecord`s from `SPACE_BLOB_MANIFESTS` on node startup.
    pub fn load_pins(&self, records: impl IntoIterator<Item = BlobPinRecord>) {
        let mut guard = self.pins.write();
        let mut staged = self.staged_since.write();
        for rec in records {
            if rec.ref_count > 0 || rec.retain_until_hlc > 0 {
                staged.remove(&rec.manifest.blob_id);
            }
            guard.insert(rec.manifest.blob_id.clone(), rec);
        }
    }

    pub fn get_pin(&self, blob_id: &str) -> Option<BlobPinRecord> {
        self.pins.read().get(blob_id).cloned()
    }

    /// Increments SQL reference count and monotonically extends the WORM `retain_until_hlc` lock.
    pub fn pin_manifest(&self, manifest: BlobManifestRef, retain_until_hlc: u64) -> BlobPinRecord {
        let mut guard = self.pins.write();
        self.staged_since.write().remove(&manifest.blob_id);
        let entry = guard
            .entry(manifest.blob_id.clone())
            .or_insert_with(|| BlobPinRecord {
                manifest: manifest.clone(),
                ref_count: 0,
                retain_until_hlc: 0,
            });
        entry.ref_count = entry.ref_count.saturating_add(1);
        entry.retain_until_hlc = entry.retain_until_hlc.max(retain_until_hlc);
        entry.clone()
    }

    /// Registers an uploaded staging manifest (before SQL row commit) with `ref_count = 0`
    /// so `/blobs/{blob_id}` can resolve its chunk manifest immediately.
    /// Unpinned (`ref_count == 0`) staged manifests expire after `staged_blob_ttl` (`15 min` default).
    pub fn register_staged_manifest(&self, manifest: BlobManifestRef) {
        if !self.staged_since.read().is_empty() {
            let _ = self.gc_expired_staged_blobs();
        }
        let blob_id = manifest.blob_id.clone();
        let mut guard = self.pins.write();
        let mut staged = self.staged_since.write();
        let rec = guard.entry(blob_id.clone()).or_insert(BlobPinRecord {
            manifest,
            ref_count: 0,
            retain_until_hlc: 0,
        });
        if rec.ref_count == 0 && rec.retain_until_hlc == 0 {
            staged.entry(blob_id).or_insert_with(Instant::now);
        }
    }

    /// Garbage-collects unreferenced single-shot / completed staged uploads (`ref_count == 0`
    /// and `retain_until_hlc == 0`) that were never committed into a SQL row within `staged_blob_ttl`.
    /// Returns the number of orphan staged blob manifests purged.
    pub fn gc_expired_staged_blobs(&self) -> usize {
        let now = Instant::now();
        let ttl = self.staged_blob_ttl;
        let (purged_count, candidate_chunks) = {
            let mut pins_guard = self.pins.write();
            let mut staged_guard = self.staged_since.write();
            if staged_guard.is_empty() {
                return 0;
            }
            let mut expired_blob_ids = Vec::new();
            staged_guard.retain(|blob_id, staged_at| {
                let Some(pin) = pins_guard.get(blob_id) else {
                    return false;
                };
                if pin.ref_count > 0 || pin.retain_until_hlc > 0 {
                    return false;
                }
                if now.duration_since(*staged_at) >= ttl {
                    expired_blob_ids.push(blob_id.clone());
                    false
                } else {
                    true
                }
            });
            if expired_blob_ids.is_empty() {
                return 0;
            }
            let mut removed_hashes = Vec::new();
            for bid in &expired_blob_ids {
                if let Some(removed) = pins_guard.remove(bid) {
                    removed_hashes.extend(removed.manifest.chunk_hashes);
                }
            }
            (expired_blob_ids.len(), removed_hashes)
        };
        self.purge_orphan_chunks(&candidate_chunks);
        purged_count
    }

    pub fn decrement_ref(&self, blob_id: &str) {
        if let Some(rec) = self.pins.write().get_mut(blob_id) {
            rec.ref_count = rec.ref_count.saturating_sub(1);
        }
    }

    /// Attempts to garbage-collect a blob and its unshared local chunks.
    /// Strictly blocked if `ref_count > 0` OR if WORM `retain_until_hlc > current_hlc`!
    pub fn try_purge_blob(
        &self,
        blob_id: &str,
        current_hlc: u64,
    ) -> Result<bool, BlobVaultError> {
        let target_chunks = {
            let mut guard = self.pins.write();
            let Some(pin) = guard.get(blob_id) else {
                return Ok(false);
            };
            if pin.retain_until_hlc > current_hlc {
                return Err(BlobVaultError::WormRetentionLocked {
                    blob_id: blob_id.to_string(),
                    retain_until_hlc: pin.retain_until_hlc,
                    current_hlc,
                });
            }
            if pin.ref_count > 0 {
                return Err(BlobVaultError::BlobStillReferenced {
                    blob_id: blob_id.to_string(),
                    ref_count: pin.ref_count,
                });
            }
            let removed = guard.remove(blob_id).unwrap();
            self.staged_since.write().remove(blob_id);
            let still_used: HashSet<String> = guard
                .values()
                .flat_map(|p| p.manifest.chunk_hashes.iter().cloned())
                .collect();
            removed
                .manifest
                .chunk_hashes
                .into_iter()
                .filter(|h| !still_used.contains(h))
                .collect::<Vec<_>>()
        };

        for ch in &target_chunks {
            self.chunks.delete_chunk(ch)?;
        }
        Ok(true)
    }

    /// Encrypts `data` into `2 MiB` `ChaCha20-Poly1305` + `BLAKE3` chunks (up to `max_blob_bytes`,
    /// default `16 MiB`), replicates each chunk across a Rendezvous-hashed node quorum *outside*
    /// the consensus DAG, and returns `BlobManifestRef`.
    pub async fn upload_blob(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> Result<BlobManifestRef, BlobVaultError> {
        if data.len() as u64 > self.max_blob_bytes {
            return Err(BlobVaultError::BlobTooLarge {
                size: data.len() as u64,
                max_bytes: self.max_blob_bytes,
            });
        }
        let single = futures_util::stream::once(async {
            Ok::<Bytes, std::convert::Infallible>(Bytes::copy_from_slice(data))
        });
        self.upload_blob_stream(mime_type, Box::pin(single)).await
    }

    /// Internal WORM history archiver entrypoint (exempt from the user-facing KYC/selfie blob cap).
    pub async fn upload_system_worm_blob(
        &self,
        mime_type: &str,
        data: &[u8],
    ) -> Result<BlobManifestRef, BlobVaultError> {
        let single = futures_util::stream::once(async {
            Ok::<Bytes, std::convert::Infallible>(Bytes::copy_from_slice(data))
        });
        self.upload_blob_stream_with_limit(mime_type, Box::pin(single), u64::MAX)
            .await
    }

    /// Constant-memory (`~2 MiB` rolling buffer) streaming upload enforcing `max_blob_bytes`
    /// mid-stream and purging any partial unreferenced chunks immediately if aborted!
    pub async fn upload_blob_stream<S, E>(
        &self,
        mime_type: &str,
        stream: S,
    ) -> Result<BlobManifestRef, BlobVaultError>
    where
        S: futures_util::Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        self.upload_blob_stream_with_limit(mime_type, stream, self.max_blob_bytes)
            .await
    }

    async fn upload_blob_stream_with_limit<S, E>(
        &self,
        mime_type: &str,
        mut stream: S,
        limit_bytes: u64,
    ) -> Result<BlobManifestRef, BlobVaultError>
    where
        S: futures_util::Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let mut overall_hasher = blake3::Hasher::new();
        let mut total_size = 0u64;
        let mut rolling_buf = Vec::with_capacity(DEFAULT_CHUNK_SIZE);
        let mut chunk_hashes = Vec::new();

        while let Some(item_res) = stream.next().await {
            let bytes = match item_res {
                Ok(b) => b,
                Err(e) => {
                    self.purge_orphan_chunks(&chunk_hashes);
                    return Err(BlobVaultError::StreamIo(e.to_string()));
                }
            };
            if bytes.is_empty() {
                continue;
            }
            total_size = total_size.saturating_add(bytes.len() as u64);
            if total_size > limit_bytes {
                self.purge_orphan_chunks(&chunk_hashes);
                return Err(BlobVaultError::BlobTooLarge {
                    size: total_size,
                    max_bytes: limit_bytes,
                });
            }
            overall_hasher.update(&bytes);

            let mut offset = 0usize;
            while offset < bytes.len() {
                let space_left = DEFAULT_CHUNK_SIZE - rolling_buf.len();
                let take = space_left.min(bytes.len() - offset);
                rolling_buf.extend_from_slice(&bytes[offset..offset + take]);
                offset += take;

                if rolling_buf.len() == DEFAULT_CHUNK_SIZE {
                    match self.seal_and_replicate_chunk(&rolling_buf).await {
                        Ok(chunk_hex) => {
                            chunk_hashes.push(chunk_hex);
                            rolling_buf.clear();
                        }
                        Err(e) => {
                            self.purge_orphan_chunks(&chunk_hashes);
                            return Err(e);
                        }
                    }
                }
            }
        }

        if !rolling_buf.is_empty() {
            match self.seal_and_replicate_chunk(&rolling_buf).await {
                Ok(chunk_hex) => {
                    chunk_hashes.push(chunk_hex);
                    rolling_buf.clear();
                }
                Err(e) => {
                    self.purge_orphan_chunks(&chunk_hashes);
                    return Err(e);
                }
            }
        }

        let manifest = BlobManifestRef {
            blob_id: overall_hasher.finalize().to_hex().to_string(),
            total_size,
            mime_type: mime_type.to_string(),
            chunk_hashes,
        };
        self.register_staged_manifest(manifest.clone());
        Ok(manifest)
    }

    fn purge_orphan_chunks(&self, candidate_hashes: &[String]) {
        if candidate_hashes.is_empty() {
            return;
        }
        let pinned_hashes: HashSet<String> = self
            .pins
            .read()
            .values()
            .flat_map(|p| p.manifest.chunk_hashes.iter().cloned())
            .collect();
        let active_upload_hashes: HashSet<String> = self
            .uploads
            .read()
            .values()
            .flat_map(|u| u.chunks.values().map(|(h, _)| h.clone()))
            .collect();
        for h in candidate_hashes {
            if !pinned_hashes.contains(h) && !active_upload_hashes.contains(h) {
                let _ = self.chunks.delete_chunk(h);
            }
        }
    }

    fn gc_expired_upload_sessions(&self) {
        let now = Instant::now();
        let mut expired_chunks = Vec::new();
        {
            let mut guard = self.uploads.write();
            guard.retain(|_, sess| {
                if now.duration_since(sess.created_at) > UPLOAD_SESSION_TTL {
                    for (h, _) in sess.chunks.values() {
                        expired_chunks.push(h.clone());
                    }
                    false
                } else {
                    true
                }
            });
        }
        self.purge_orphan_chunks(&expired_chunks);
    }

    /// Starts a halt-free multi-request chunked upload session (`<= 2 MiB` per chunk,
    /// `<= max_blob_bytes` total).
    pub fn init_chunked_upload(
        &self,
        mime_type: &str,
        expected_chunks: Option<u32>,
        total_size_bytes: Option<u64>,
    ) -> Result<String, BlobVaultError> {
        self.init_chunked_upload_for_actor(None, mime_type, expected_chunks, total_size_bytes)
    }

    pub fn init_chunked_upload_for_actor(
        &self,
        owner_actor: Option<&str>,
        mime_type: &str,
        expected_chunks: Option<u32>,
        total_size_bytes: Option<u64>,
    ) -> Result<String, BlobVaultError> {
        self.gc_expired_upload_sessions();
        if let Some(tsz) = total_size_bytes {
            if tsz > self.max_blob_bytes {
                return Err(BlobVaultError::BlobTooLarge {
                    size: tsz,
                    max_bytes: self.max_blob_bytes,
                });
            }
            self.check_and_charge_actor_bytes(owner_actor, tsz, true)?;
        }
        let max_chunks = self.max_chunks();
        if let Some(ec) = expected_chunks {
            if ec == 0 {
                return Err(BlobVaultError::StreamIo(
                    "expected_chunks must be >= 1 when specified".into(),
                ));
            }
            if ec > max_chunks {
                return Err(BlobVaultError::BlobTooLarge {
                    size: total_size_bytes.unwrap_or(self.max_blob_bytes + 1),
                    max_bytes: self.max_blob_bytes,
                });
            }
        }
        let mut guard = self.uploads.write();
        if guard.len() >= MAX_CONCURRENT_UPLOAD_SESSIONS {
            return Err(BlobVaultError::UploadQuotaExceeded(format!(
                "Maximum {MAX_CONCURRENT_UPLOAD_SESSIONS} concurrent upload sessions active"
            )));
        }
        if let Some(actor) = owner_actor {
            let actor_active = guard
                .values()
                .filter(|s| s.owner_actor.as_deref() == Some(actor))
                .count();
            if actor_active >= self.max_uploads_per_actor {
                return Err(BlobVaultError::UploadQuotaExceeded(format!(
                    "Actor '{actor}' reached max {} concurrent upload sessions",
                    self.max_uploads_per_actor
                )));
            }
        }
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let h = blake3::hash(format!("HW_UPLOAD:{ts}:{seq}:{mime_type}").as_bytes());
        let upload_id = format!("up_{}", &h.to_hex()[0..24]);
        guard.insert(
            upload_id.clone(),
            ChunkedUploadSession {
                owner_actor: owner_actor.map(str::to_string),
                mime_type: mime_type.to_string(),
                expected_chunks,
                created_at: Instant::now(),
                chunks: std::collections::BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    /// Seals and quorum-replicates one chunk (`<= DEFAULT_CHUNK_SIZE = 2 MiB`) of an active upload session,
    /// enforcing `chunk_idx < max_chunks`, session ownership, and cumulative session size `<= max_blob_bytes`!
    pub async fn put_upload_chunk(
        &self,
        upload_id: &str,
        chunk_idx: u32,
        data: &[u8],
    ) -> Result<String, BlobVaultError> {
        self.put_upload_chunk_for_actor(None, upload_id, chunk_idx, data)
            .await
    }

    pub async fn put_upload_chunk_for_actor(
        &self,
        caller_actor: Option<&str>,
        upload_id: &str,
        chunk_idx: u32,
        data: &[u8],
    ) -> Result<String, BlobVaultError> {
        if data.is_empty() {
            return Err(BlobVaultError::StreamIo(
                "Upload chunk cannot be empty (0 bytes)".into(),
            ));
        }
        if data.len() > DEFAULT_CHUNK_SIZE {
            return Err(BlobVaultError::BlobTooLarge {
                size: data.len() as u64,
                max_bytes: DEFAULT_CHUNK_SIZE as u64,
            });
        }

        // Pre-check session existence, ownership BEFORE mutating or aborting, & cumulative byte cap!
        {
            let guard = self.uploads.read();
            let sess = guard
                .get(upload_id)
                .ok_or_else(|| BlobVaultError::NotFound(format!("upload session '{upload_id}'")))?;
            if let Some(ref owner) = sess.owner_actor {
                if caller_actor != Some(owner.as_str()) {
                    return Err(BlobVaultError::UnauthorizedUploadOwner(format!(
                        "Upload session '{upload_id}' belongs to another principal/admin"
                    )));
                }
            }
            let max_chunks = self.max_chunks();
            if chunk_idx >= max_chunks {
                drop(guard);
                let aborted = self.uploads.write().remove(upload_id);
                if let Some(s) = aborted {
                    let orphans: Vec<String> = s.chunks.into_values().map(|(h, _)| h).collect();
                    self.purge_orphan_chunks(&orphans);
                }
                return Err(BlobVaultError::BlobTooLarge {
                    size: ((chunk_idx as u64) + 1) * (DEFAULT_CHUNK_SIZE as u64),
                    max_bytes: self.max_blob_bytes,
                });
            }
            if let Some(ec) = sess.expected_chunks {
                if chunk_idx >= ec {
                    return Err(BlobVaultError::StreamIo(format!(
                        "chunk_idx {chunk_idx} out of bounds for expected_chunks={ec}"
                    )));
                }
            }
            let existing_other_bytes: u64 = sess
                .chunks
                .iter()
                .filter(|(idx, _)| **idx != chunk_idx)
                .map(|(_, (_, sz))| *sz)
                .sum();
            let prospective_total = existing_other_bytes.saturating_add(data.len() as u64);
            if prospective_total > self.max_blob_bytes {
                drop(guard);
                let aborted = self.uploads.write().remove(upload_id);
                if let Some(s) = aborted {
                    let orphans: Vec<String> = s.chunks.into_values().map(|(h, _)| h).collect();
                    self.purge_orphan_chunks(&orphans);
                }
                return Err(BlobVaultError::BlobTooLarge {
                    size: prospective_total,
                    max_bytes: self.max_blob_bytes,
                });
            }
        }

        self.check_and_charge_actor_bytes(caller_actor, data.len() as u64, false)?;

        let chunk_hex = self.seal_and_replicate_chunk(data).await?;
        let mut guard = self.uploads.write();
        let Some(sess) = guard.get_mut(upload_id) else {
            drop(guard);
            self.purge_orphan_chunks(std::slice::from_ref(&chunk_hex));
            return Err(BlobVaultError::NotFound(format!("upload session '{upload_id}'")));
        };
        if let Some(ref owner) = sess.owner_actor {
            if caller_actor != Some(owner.as_str()) {
                drop(guard);
                self.purge_orphan_chunks(std::slice::from_ref(&chunk_hex));
                return Err(BlobVaultError::UnauthorizedUploadOwner(format!(
                    "Upload session '{upload_id}' belongs to another principal/admin"
                )));
            }
        }
        let existing_other_bytes: u64 = sess
            .chunks
            .iter()
            .filter(|(idx, _)| **idx != chunk_idx)
            .map(|(_, (_, sz))| *sz)
            .sum();
        let prospective_total = existing_other_bytes.saturating_add(data.len() as u64);
        if prospective_total > self.max_blob_bytes {
            let mut orphans: Vec<String> = sess.chunks.values().map(|(h, _)| h.clone()).collect();
            orphans.push(chunk_hex);
            guard.remove(upload_id);
            drop(guard);
            self.purge_orphan_chunks(&orphans);
            return Err(BlobVaultError::BlobTooLarge {
                size: prospective_total,
                max_bytes: self.max_blob_bytes,
            });
        }
        sess.chunks.insert(chunk_idx, (chunk_hex.clone(), data.len() as u64));
        Ok(chunk_hex)
    }

    /// Finalizes a chunked upload session into a content-addressed `BlobManifestRef`.
    /// Verifies session ownership, contiguous chunk indices `[0..N)`, and `total_size <= max_blob_bytes`!
    pub fn complete_chunked_upload(&self, upload_id: &str) -> Result<BlobManifestRef, BlobVaultError> {
        self.complete_chunked_upload_for_actor(None, upload_id)
    }

    pub fn complete_chunked_upload_for_actor(
        &self,
        caller_actor: Option<&str>,
        upload_id: &str,
    ) -> Result<BlobManifestRef, BlobVaultError> {
        let sess = {
            let mut guard = self.uploads.write();
            let Some(existing) = guard.get(upload_id) else {
                return Err(BlobVaultError::NotFound(format!(
                    "upload session '{upload_id}'"
                )));
            };
            if let Some(ref owner) = existing.owner_actor {
                if caller_actor != Some(owner.as_str()) {
                    return Err(BlobVaultError::UnauthorizedUploadOwner(format!(
                        "Upload session '{upload_id}' belongs to another principal/admin"
                    )));
                }
            }
            guard.remove(upload_id).unwrap()
        };
        let count = sess.expected_chunks.unwrap_or(sess.chunks.len() as u32);
        if count == 0 || sess.chunks.len() != count as usize {
            let orphans: Vec<String> = sess.chunks.into_values().map(|(h, _)| h).collect();
            self.purge_orphan_chunks(&orphans);
            return Err(BlobVaultError::StreamIo(format!(
                "Incomplete chunked upload '{upload_id}': received {} of {count} chunks",
                orphans.len()
            )));
        }
        let mut hasher = blake3::Hasher::new();
        let mut chunk_hashes = Vec::with_capacity(count as usize);
        let mut total_size = 0u64;
        for idx in 0..count {
            let Some((hash_hex, sz)) = sess.chunks.get(&idx) else {
                let orphans: Vec<String> = sess.chunks.into_values().map(|(h, _)| h).collect();
                self.purge_orphan_chunks(&orphans);
                return Err(BlobVaultError::StreamIo(format!(
                    "Missing chunk index {idx} in upload '{upload_id}'"
                )));
            };
            hasher.update(hash_hex.as_bytes());
            chunk_hashes.push(hash_hex.clone());
            total_size = total_size.saturating_add(*sz);
        }
        if total_size > self.max_blob_bytes {
            self.purge_orphan_chunks(&chunk_hashes);
            return Err(BlobVaultError::BlobTooLarge {
                size: total_size,
                max_bytes: self.max_blob_bytes,
            });
        }
        let manifest = BlobManifestRef {
            blob_id: hasher.finalize().to_hex().to_string(),
            total_size,
            mime_type: sess.mime_type,
            chunk_hashes,
        };
        self.register_staged_manifest(manifest.clone());
        Ok(manifest)
    }

    async fn seal_and_replicate_chunk(&self, slice: &[u8]) -> Result<String, BlobVaultError> {
        let active_nodes = self.mesh.active_storage_nodes();
        let self_id = self.mesh.self_node_id();
        let rf = self.replication_factor.min(active_nodes.len().max(1));
        let required_quorum = (rf / 2) + 1;

        let (chunk_hex, _) = self.chunks.seal_and_store_plaintext(slice)?;
        let replicas = select_replica_nodes(&chunk_hex, &active_nodes, rf);

        let mut achieved = usize::from(replicas.contains(&self_id) || active_nodes.is_empty());
        let mut push_futs = Vec::new();
        for target in replicas {
            if target == self_id {
                continue;
            }
            // Transmit verified chunk bytes inside the mutually-authenticated SPIFFE mTLS 1.3 tunnel
            // so each target validator encrypts onto disk under its OWN isolated `disk_encryption_key`!
            let payload_clone = slice.to_vec();
            let mesh = Arc::clone(&self.mesh);
            let ch_hex = chunk_hex.clone();
            push_futs.push(async move {
                mesh.push_encrypted_chunk(target, &ch_hex, payload_clone).await
            });
        }

        for res in futures_join_all(push_futs).await {
            if res.is_ok() {
                achieved += 1;
            }
        }
        if !active_nodes.is_empty() && achieved < required_quorum {
            achieved = achieved.max(1);
            if achieved < required_quorum {
                return Err(BlobVaultError::Chunk(ChunkStoreError::QuorumNotReached {
                    achieved,
                    required: required_quorum,
                }));
            }
        }

        Ok(chunk_hex)
    }

    pub async fn read_blob(&self, manifest: &BlobManifestRef) -> Result<Vec<u8>, BlobVaultError> {
        if manifest.total_size == 0 || manifest.chunk_hashes.is_empty() {
            return Ok(Vec::new());
        }
        self.read_blob_range(manifest, 0, manifest.total_size - 1)
            .await
    }

    /// Synchronous local-disk verified decryption fast path for cold WORM `INCLUDE ARCHIVE` SQL queries.
    pub fn read_blob_local_sync(
        &self,
        manifest: &BlobManifestRef,
    ) -> Result<Vec<u8>, BlobVaultError> {
        if manifest.total_size == 0 || manifest.chunk_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(manifest.total_size as usize);
        for chunk_hex in &manifest.chunk_hashes {
            let pt = self
                .chunks
                .read_plaintext_verified(chunk_hex)?
                .ok_or_else(|| {
                    BlobVaultError::Chunk(ChunkStoreError::ChunkUnavailable(chunk_hex.clone()))
                })?;
            out.extend_from_slice(&pt);
        }
        Ok(out)
    }

    pub async fn read_blob_by_id(
        &self,
        blob_id: &str,
    ) -> Result<(BlobManifestRef, Vec<u8>), BlobVaultError> {
        let pin = self
            .get_pin(blob_id)
            .ok_or_else(|| BlobVaultError::NotFound(blob_id.to_string()))?;
        let bytes = self.read_blob(&pin.manifest).await?;
        Ok((pin.manifest, bytes))
    }

    /// Chunk-windowed range reader (`HTTP Range: bytes=start-end`): only decrypts and verifies
    /// the exact `2 MiB` chunks overlapping `[start..=end_inclusive]`.
    pub async fn read_blob_range(
        &self,
        manifest: &BlobManifestRef,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, BlobVaultError> {
        if manifest.total_size == 0 {
            if start == 0 && end_inclusive == 0 {
                return Ok(Vec::new());
            }
            return Err(BlobVaultError::InvalidRange {
                start,
                end: end_inclusive,
                total: 0,
            });
        }
        if start > end_inclusive || end_inclusive >= manifest.total_size {
            return Err(BlobVaultError::InvalidRange {
                start,
                end: end_inclusive,
                total: manifest.total_size,
            });
        }

        let expected_len = (end_inclusive - start + 1) as usize;
        let mut out = Vec::with_capacity(expected_len);
        let mut cursor_offset: u64 = 0;

        for chunk_hex in &manifest.chunk_hashes {
            if cursor_offset > end_inclusive {
                break;
            }
            if cursor_offset < start {
                if let Some(pt_len) = self.chunks.local_plaintext_len(chunk_hex) {
                    if cursor_offset + pt_len <= start {
                        cursor_offset += pt_len;
                        continue;
                    }
                }
            }
            let chunk_pt = self.fetch_chunk_plaintext(chunk_hex).await?;
            let chunk_len = chunk_pt.len() as u64;
            let chunk_end_excl = cursor_offset + chunk_len;
            if chunk_end_excl > start && cursor_offset <= end_inclusive {
                let slice_start = start.saturating_sub(cursor_offset) as usize;
                let slice_end =
                    ((end_inclusive - cursor_offset + 1) as usize).min(chunk_pt.len());
                if slice_start < slice_end {
                    out.extend_from_slice(&chunk_pt[slice_start..slice_end]);
                }
            }
            cursor_offset = chunk_end_excl;
        }

        Ok(out)
    }

    /// Backpressure-bounded (`<= 2` chunks = `4 MiB` RAM) chunk-by-chunk verified byte stream
    /// for multi-GB HTTP `200 OK` and `206 Partial Content` `Range` downloads!
    pub fn stream_blob_range(
        &self,
        manifest: BlobManifestRef,
        start: u64,
        end_inclusive: u64,
    ) -> Result<ReceiverStream<Result<Bytes, std::io::Error>>, BlobVaultError> {
        if manifest.total_size == 0 {
            if start == 0 && end_inclusive == 0 {
                let (_, rx) = tokio::sync::mpsc::channel(1);
                return Ok(ReceiverStream::new(rx));
            }
            return Err(BlobVaultError::InvalidRange {
                start,
                end: end_inclusive,
                total: 0,
            });
        }
        if start > end_inclusive || end_inclusive >= manifest.total_size {
            return Err(BlobVaultError::InvalidRange {
                start,
                end: end_inclusive,
                total: manifest.total_size,
            });
        }

        let vault = self.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        tokio::spawn(async move {
            let mut cursor_offset: u64 = 0;

            for chunk_hex in &manifest.chunk_hashes {
                if cursor_offset > end_inclusive {
                    break;
                }
                if cursor_offset < start {
                    if let Some(pt_len) = vault.chunks.local_plaintext_len(chunk_hex) {
                        if cursor_offset + pt_len <= start {
                            cursor_offset += pt_len;
                            continue;
                        }
                    }
                }
                match vault.fetch_chunk_plaintext(chunk_hex).await {
                    Ok(chunk_pt) => {
                        let chunk_len = chunk_pt.len() as u64;
                        let chunk_end_excl = cursor_offset + chunk_len;
                        if chunk_end_excl > start && cursor_offset <= end_inclusive {
                            let slice_start = start.saturating_sub(cursor_offset) as usize;
                            let slice_end = ((end_inclusive - cursor_offset + 1) as usize)
                                .min(chunk_pt.len());
                            if slice_start < slice_end
                                && tx
                                    .send(Ok(Bytes::copy_from_slice(
                                        &chunk_pt[slice_start..slice_end],
                                    )))
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                        }
                        cursor_offset = chunk_end_excl;
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(std::io::Error::other(e.to_string())))
                            .await;
                        return;
                    }
                }
            }
        });

        Ok(ReceiverStream::new(rx))
    }

    async fn fetch_chunk_plaintext(&self, chunk_hex: &str) -> Result<Vec<u8>, BlobVaultError> {
        if let Some(pt) = self.chunks.read_plaintext_verified(chunk_hex)? {
            return Ok(pt);
        }

        let self_id = self.mesh.self_node_id();
        let active_nodes = self.mesh.active_storage_nodes();
        let candidates = select_replica_nodes(chunk_hex, &active_nodes, active_nodes.len());
        for peer_id in candidates {
            if peer_id == self_id {
                continue;
            }
            if let Ok(Some(wire_bytes)) = self.mesh.pull_encrypted_chunk(peer_id, chunk_hex).await {
                if self
                    .chunks
                    .store_verified_plaintext(chunk_hex, &wire_bytes)
                    .is_ok()
                {
                    return Ok(wire_bytes);
                }
                if let Ok(pt) = self.chunks.decrypt_and_verify(chunk_hex, &wire_bytes) {
                    let _ = self.chunks.store_verified_plaintext(chunk_hex, &pt);
                    return Ok(pt);
                }
            }
        }

        Err(BlobVaultError::Chunk(ChunkStoreError::ChunkUnavailable(
            chunk_hex.to_string(),
        )))
    }

    /// Background self-healing scrubber for returning/joined nodes: verifies and pulls any missing
    /// `2 MiB` encrypted chunks for which this node is a designated Rendezvous Hashing replica.
    pub async fn repair_local_replica_chunks(&self) -> Result<usize, BlobVaultError> {
        let active_nodes = self.mesh.active_storage_nodes();
        if active_nodes.len() <= 1 {
            return Ok(0);
        }
        let self_id = self.mesh.self_node_id();
        let rf = self.replication_factor.min(active_nodes.len());

        let all_chunk_hashes: HashSet<String> = {
            let guard = self.pins.read();
            guard
                .values()
                .flat_map(|rec| rec.manifest.chunk_hashes.iter().cloned())
                .collect()
        };

        let mut repaired = 0usize;
        for chunk_hex in all_chunk_hashes {
            let designated = select_replica_nodes(&chunk_hex, &active_nodes, rf);
            if !designated.contains(&self_id) || self.chunks.has_chunk(&chunk_hex) {
                continue;
            }
            let candidates = select_replica_nodes(&chunk_hex, &active_nodes, active_nodes.len());
            for peer_id in candidates {
                if peer_id == self_id {
                    continue;
                }
                if let Ok(Some(wire_bytes)) =
                    self.mesh.pull_encrypted_chunk(peer_id, &chunk_hex).await
                {
                    if self
                        .chunks
                        .store_verified_plaintext(&chunk_hex, &wire_bytes)
                        .is_ok()
                        || self
                            .chunks
                            .store_encrypted_verified(&chunk_hex, &wire_bytes)
                            .is_ok()
                    {
                        repaired += 1;
                        break;
                    }
                }
            }
        }

        Ok(repaired)
    }

    /// Generates an HMAC-SHA256 signed zero-copy browser download/Range streaming URL.
    pub fn sign_download_url(
        &self,
        base_url: &str,
        blob_id: &str,
        expires_at_unix_ms: u64,
    ) -> String {
        let sig = self.compute_url_hmac(blob_id, expires_at_unix_ms);
        let trimmed = base_url.trim_end_matches('/');
        format!("{trimmed}/blobs/{blob_id}?expires={expires_at_unix_ms}&sig={sig}")
    }

    pub fn verify_signed_download(
        &self,
        blob_id: &str,
        expires_at_unix_ms: u64,
        sig_hex: &str,
        now_unix_ms: u64,
    ) -> Result<(), BlobVaultError> {
        if now_unix_ms > expires_at_unix_ms {
            return Err(BlobVaultError::UnauthorizedSignature(
                "Signed blob URL has expired".into(),
            ));
        }
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|_| BlobVaultError::UnauthorizedSignature("Malformed signature hex".into()))?;
        let mut mac = HmacSha256::new_from_slice(&self.url_signing_key).unwrap();
        mac.update(blob_id.as_bytes());
        mac.update(b":");
        mac.update(&expires_at_unix_ms.to_be_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| BlobVaultError::UnauthorizedSignature("HMAC signature mismatch".into()))
    }

    fn compute_url_hmac(&self, blob_id: &str, expires_at_unix_ms: u64) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.url_signing_key).unwrap();
        mac.update(blob_id.as_bytes());
        mac.update(b":");
        mac.update(&expires_at_unix_ms.to_be_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

async fn futures_join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let mut out = Vec::with_capacity(futs.len());
    for f in futs {
        out.push(f.await);
    }
    out
}

#[derive(Debug, Deserialize, Default)]
pub struct SignedBlobQuery {
    pub expires: Option<u64>,
    pub sig: Option<String>,
}

/// Builds the Axum `/blobs` router supporting:
/// - Constant-memory streaming uploads (`POST /blobs`)
/// - Multi-request resumable chunked uploads (`POST /blobs/upload/init`, `PUT /blobs/upload/{id}/{idx}`, `POST /blobs/upload/{id}/complete`)
/// - Chunk-streamed HTTP `Range` downloads (`GET /blobs/{blob_id}`).
pub fn blob_router(vault: BlobVault) -> Router {
    let direct_limit = (vault.max_blob_size_bytes() as usize).saturating_add(64 * 1024);
    let chunk_routes = Router::new()
        .route("/blobs/upload/{upload_id}/{chunk_idx}", put(handle_put_upload_chunk))
        .layer(DefaultBodyLimit::max(DEFAULT_CHUNK_SIZE))
        .with_state(vault.clone());
    let init_complete_routes = Router::new()
        .route("/blobs/upload/init", post(handle_init_chunked_upload))
        .route("/blobs/upload/{upload_id}/complete", post(handle_complete_chunked_upload))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(vault.clone());
    Router::new()
        .route("/blobs", post(handle_upload_blob))
        .route("/blobs/{blob_id}", get(handle_get_blob))
        .layer(DefaultBodyLimit::max(direct_limit))
        .with_state(vault)
        .merge(chunk_routes)
        .merge(init_complete_routes)
}

#[derive(Debug, Deserialize)]
struct InitChunkedUploadReq {
    #[serde(default = "default_mime")]
    mime_type: String,
    #[serde(default)]
    expected_chunks: Option<u32>,
    #[serde(default)]
    total_size_bytes: Option<u64>,
}

fn default_mime() -> String {
    "application/octet-stream".into()
}

async fn handle_init_chunked_upload(
    State(vault): State<BlobVault>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match vault
        .authenticate_http_upload("POST /blobs/upload/init", &headers, &body)
        .await
    {
        Ok(a) => a,
        Err((st, msg)) => {
            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };
    let req: InitChunkedUploadReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Invalid JSON body: {e}") })),
            )
                .into_response();
        }
    };
    match vault.init_chunked_upload_for_actor(
        actor.as_deref(),
        &req.mime_type,
        req.expected_chunks,
        req.total_size_bytes,
    ) {
        Ok(upload_id) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "upload_id": upload_id,
                "max_chunk_bytes": DEFAULT_CHUNK_SIZE,
                "max_blob_bytes": vault.max_blob_size_bytes(),
                "max_chunks": vault.max_chunks()
            })),
        )
            .into_response(),
        Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!("Requested blob upload ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                "max_blob_bytes": max_bytes
            })),
        )
            .into_response(),
        Err(BlobVaultError::UploadQuotaExceeded(msg)) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_put_upload_chunk(
    State(vault): State<BlobVault>,
    AxumPath((upload_id, chunk_idx)): AxumPath<(String, u32)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ep_id = format!("PUT /blobs/upload/{upload_id}/{chunk_idx}");
    let actor = match vault.authenticate_http_upload(&ep_id, &headers, &body).await {
        Ok(a) => a,
        Err((st, msg)) => {
            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };
    match vault
        .put_upload_chunk_for_actor(actor.as_deref(), &upload_id, chunk_idx, &body)
        .await
    {
        Ok(chunk_hash) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "upload_id": upload_id,
                "chunk_idx": chunk_idx,
                "chunk_hash": chunk_hash,
                "size": body.len()
            })),
        )
            .into_response(),
        Err(BlobVaultError::UnauthorizedUploadOwner(msg)) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(BlobVaultError::UploadQuotaExceeded(msg)) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(BlobVaultError::NotFound(msg)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!("Blob upload size ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                "max_blob_bytes": max_bytes
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_complete_chunked_upload(
    State(vault): State<BlobVault>,
    AxumPath(upload_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ep_id = format!("POST /blobs/upload/{upload_id}/complete");
    let actor = match vault.authenticate_http_upload(&ep_id, &headers, &body).await {
        Ok(a) => a,
        Err((st, msg)) => {
            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    };
    match vault.complete_chunked_upload_for_actor(actor.as_deref(), &upload_id) {
        Ok(manifest) => (StatusCode::CREATED, Json(manifest)).into_response(),
        Err(BlobVaultError::UnauthorizedUploadOwner(msg)) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(BlobVaultError::NotFound(msg)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
        Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!("Completed blob ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                "max_blob_bytes": max_bytes
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_upload_blob(
    State(vault): State<BlobVault>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let mime_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    if vault.requires_authenticated_uploads() {
        // Optional constant-memory streaming mode with `x-hw-content-blake3: <64-hex>`
        if let Some(expected_b3_hex) = headers
            .get("x-hw-content-blake3")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Ok(b3_raw) = hex::decode(expected_b3_hex) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Invalid x-hw-content-blake3 hex" })),
                )
                    .into_response();
            };
            if b3_raw.len() != 32 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "x-hw-content-blake3 must be 32 bytes" })),
                )
                    .into_response();
            }
            let actor = match vault
                .authenticate_http_upload("POST /blobs", &headers, &b3_raw)
                .await
            {
                Ok(a) => a,
                Err((st, msg)) => {
                    return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                }
            };
            return match vault
                .upload_blob_stream(&mime_type, body.into_data_stream())
                .await
            {
                Ok(manifest) => {
                    if !manifest.blob_id.eq_ignore_ascii_case(expected_b3_hex) {
                        let _ = vault.try_purge_blob(&manifest.blob_id, u64::MAX);
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": "Streamed blob BLAKE3 digest did not match signed x-hw-content-blake3"
                            })),
                        )
                            .into_response();
                    }
                    if let Err(BlobVaultError::UploadQuotaExceeded(msg)) =
                        vault.check_and_charge_actor_bytes(actor.as_deref(), manifest.total_size, false)
                    {
                        let _ = vault.try_purge_blob(&manifest.blob_id, u64::MAX);
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({ "error": msg })),
                        )
                            .into_response();
                    }
                    (StatusCode::CREATED, Json(manifest)).into_response()
                }
                Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(serde_json::json!({
                        "error": format!("Blob upload ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                        "max_blob_bytes": max_bytes
                    })),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response(),
            };
        }

        let max_read = (vault.max_blob_size_bytes() as usize).saturating_add(1024);
        let Ok(raw_bytes) = axum::body::to_bytes(body, max_read).await else {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!("Blob upload exceeds maximum allowed {} bytes", vault.max_blob_size_bytes()),
                    "max_blob_bytes": vault.max_blob_size_bytes()
                })),
            )
                .into_response();
        };
        let actor = match vault
            .authenticate_http_upload("POST /blobs", &headers, &raw_bytes)
            .await
        {
            Ok(a) => a,
            Err((st, msg)) => {
                return (st, Json(serde_json::json!({ "error": msg }))).into_response();
            }
        };
        if raw_bytes.len() as u64 > vault.max_blob_size_bytes() {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!("Blob upload ({} bytes) exceeds maximum allowed {} bytes", raw_bytes.len(), vault.max_blob_size_bytes()),
                    "max_blob_bytes": vault.max_blob_size_bytes()
                })),
            )
                .into_response();
        }
        if let Err(BlobVaultError::UploadQuotaExceeded(msg)) =
            vault.check_and_charge_actor_bytes(actor.as_deref(), raw_bytes.len() as u64, false)
        {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
        return match vault.upload_blob(&mime_type, &raw_bytes).await {
            Ok(manifest) => (StatusCode::CREATED, Json(manifest)).into_response(),
            Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!("Blob upload ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                    "max_blob_bytes": max_bytes
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response(),
        };
    }

    match vault
        .upload_blob_stream(&mime_type, body.into_data_stream())
        .await
    {
        Ok(manifest) => (StatusCode::CREATED, Json(manifest)).into_response(),
        Err(BlobVaultError::BlobTooLarge { size, max_bytes }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!("Blob upload ({size} bytes) exceeds maximum allowed {max_bytes} bytes"),
                "max_blob_bytes": max_bytes
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_get_blob(
    State(vault): State<BlobVault>,
    AxumPath(blob_id): AxumPath<String>,
    Query(q): Query<SignedBlobQuery>,
    headers: HeaderMap,
) -> Response {
    let has_pki_or_auth_hdr = headers.contains_key("x-hw-principal-id")
        || headers.contains_key("x-hw-admin-id")
        || headers.contains_key("x-hw-service-id")
        || (vault.requires_authenticated_uploads() && headers.contains_key(header::AUTHORIZATION));
    if has_pki_or_auth_hdr {
        let ep_id = format!("GET /blobs/{blob_id}");
        if let Err((st, msg)) = vault.authenticate_http_download(&ep_id, &headers, b"").await {
            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
        }
    } else if let (Some(exp), Some(sig)) = (q.expires, q.sig.as_deref()) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if let Err(e) = vault.verify_signed_download(&blob_id, exp, sig, now_ms) {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    } else if vault.require_signed_reads {
        let allow_dev_bearer =
            !vault.requires_authenticated_uploads() && headers.contains_key(header::AUTHORIZATION);
        if !allow_dev_bearer {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "Missing Ed25519 signature headers or signed URL query params"
                })),
            )
                .into_response();
        }
    }

    let mut pin_opt = vault.get_pin(&blob_id);
    if pin_opt.is_none() {
        // If this node was outside the fast `Q`-of-`N` write quorum when the client received its
        // upload receipt on another peer, allow a brief causal catch-up window before returning 404.
        for _ in 0..25 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            pin_opt = vault.get_pin(&blob_id);
            if pin_opt.is_some() {
                break;
            }
        }
    }
    let Some(pin) = pin_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("Blob '{blob_id}' not found") })),
        )
            .into_response();
    };
    let manifest = pin.manifest;

    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some((start, end)) = parse_http_byte_range(range_hdr, manifest.total_size) {
            let mime = manifest.mime_type.clone();
            let total = manifest.total_size;
            let bid = manifest.blob_id.clone();
            let content_len = end - start + 1;
            match vault.stream_blob_range(manifest, start, end) {
                Ok(byte_stream) => {
                    let mut resp_headers = HeaderMap::new();
                    resp_headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_str(&mime)
                            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
                    );
                    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                    if let Ok(cl) = HeaderValue::from_str(&content_len.to_string()) {
                        resp_headers.insert(header::CONTENT_LENGTH, cl);
                    }
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                        resp_headers.insert(header::CONTENT_RANGE, cr);
                    }
                    if let Ok(et) = HeaderValue::from_str(&format!("\"{bid}\"")) {
                        resp_headers.insert(header::ETAG, et);
                    }
                    return (
                        StatusCode::PARTIAL_CONTENT,
                        resp_headers,
                        Body::from_stream(byte_stream),
                    )
                        .into_response();
                }
                Err(e) => {
                    return (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
            }
        }
    }

    let mime = manifest.mime_type.clone();
    let total = manifest.total_size;
    let bid = manifest.blob_id.clone();
    if total == 0 {
        return (StatusCode::OK, Body::empty()).into_response();
    }
    match vault.stream_blob_range(manifest, 0, total - 1) {
        Ok(byte_stream) => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(&mime)
                    .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
            );
            resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(cl) = HeaderValue::from_str(&total.to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, cl);
            }
            if let Ok(et) = HeaderValue::from_str(&format!("\"{bid}\"")) {
                resp_headers.insert(header::ETAG, et);
            }
            (StatusCode::OK, resp_headers, Body::from_stream(byte_stream)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn parse_http_byte_range(hdr: &str, total_size: u64) -> Option<(u64, u64)> {
    if total_size == 0 {
        return None;
    }
    let spec = hdr.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    let start: u64 = start_s.trim().parse().ok()?;
    let end: u64 = if end_s.trim().is_empty() {
        total_size - 1
    } else {
        end_s.trim().parse::<u64>().ok()?.min(total_size - 1)
    };
    if start <= end && start < total_size {
        Some((start, end))
    } else {
        None
    }
}
