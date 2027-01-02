use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use heartwood_wal::{LockedSecret32, wipe_slice};
use parking_lot::RwLock;
use thiserror::Error;

pub const DEFAULT_CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB immutable CAS chunks

#[derive(Debug, Error)]
pub enum ChunkStoreError {
    #[error("Chunk I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Chunk AEAD encryption/decryption failed (tampered or wrong platform key)")]
    CryptoFailure,
    #[error("Chunk BLAKE3 integrity mismatch: expected {expected}, computed {actual}")]
    IntegrityMismatch { expected: String, actual: String },
    #[error("Failed to achieve quorum chunk durability ({achieved}/{required} nodes)")]
    QuorumNotReached { achieved: usize, required: usize },
    #[error("Chunk '{0}' missing across all healthy cluster replicas")]
    ChunkUnavailable(String),
    #[error("Mesh replication error: {0}")]
    Mesh(String),
}

pub type BoxChunkFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Peer-to-peer chunk transport implemented by `heartwood-mesh` over mTLS gRPC.
pub trait PeerChunkMesh: Send + Sync + 'static {
    fn self_node_id(&self) -> u64;
    fn active_storage_nodes(&self) -> Vec<u64>;
    fn push_encrypted_chunk<'a>(
        &'a self,
        target_node_id: u64,
        blake3_hex: &'a str,
        encrypted_bytes: Vec<u8>,
    ) -> BoxChunkFuture<'a, Result<(), ChunkStoreError>>;
    fn pull_encrypted_chunk<'a>(
        &'a self,
        source_node_id: u64,
        blake3_hex: &'a str,
    ) -> BoxChunkFuture<'a, Result<Option<Vec<u8>>, ChunkStoreError>>;
}

/// Default single-node / standalone chunk mesh used when no remote peer mesh is attached yet.
pub struct LocalOnlyChunkMesh {
    pub node_id: u64,
}

impl Default for LocalOnlyChunkMesh {
    fn default() -> Self {
        Self { node_id: 1 }
    }
}

impl PeerChunkMesh for LocalOnlyChunkMesh {
    fn self_node_id(&self) -> u64 {
        self.node_id
    }

    fn active_storage_nodes(&self) -> Vec<u64> {
        vec![self.node_id]
    }

    fn push_encrypted_chunk<'a>(
        &'a self,
        _target_node_id: u64,
        _blake3_hex: &'a str,
        _encrypted_bytes: Vec<u8>,
    ) -> BoxChunkFuture<'a, Result<(), ChunkStoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn pull_encrypted_chunk<'a>(
        &'a self,
        _source_node_id: u64,
        _blake3_hex: &'a str,
    ) -> BoxChunkFuture<'a, Result<Option<Vec<u8>>, ChunkStoreError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Vault-slot-namespaced `PeerChunkMesh` adapter (`v<slot_id>:<blake3_hex>`) routing mTLS quorum
/// chunk push/pull operations into an isolated per-vault `LocalChunkStore` (`data/apps/<vault>/blob_chunks`)
/// so sibling hosted vaults never share `.chk` files or `BlobPinRecord` maps.
pub struct ScopedPeerChunkMesh {
    pub slot_id: u16,
    pub inner: Arc<dyn PeerChunkMesh>,
}

impl PeerChunkMesh for ScopedPeerChunkMesh {
    fn self_node_id(&self) -> u64 {
        self.inner.self_node_id()
    }

    fn active_storage_nodes(&self) -> Vec<u64> {
        self.inner.active_storage_nodes()
    }

    fn push_encrypted_chunk<'a>(
        &'a self,
        target_node_id: u64,
        blake3_hex: &'a str,
        encrypted_bytes: Vec<u8>,
    ) -> BoxChunkFuture<'a, Result<(), ChunkStoreError>> {
        let scoped_key = format!("v{}:{blake3_hex}", self.slot_id);
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            inner
                .push_encrypted_chunk(target_node_id, &scoped_key, encrypted_bytes)
                .await
        })
    }

    fn pull_encrypted_chunk<'a>(
        &'a self,
        source_node_id: u64,
        blake3_hex: &'a str,
    ) -> BoxChunkFuture<'a, Result<Option<Vec<u8>>, ChunkStoreError>> {
        let scoped_key = format!("v{}:{blake3_hex}", self.slot_id);
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.pull_encrypted_chunk(source_node_id, &scoped_key).await })
    }
}

/// Content-addressed (`BLAKE3`) local disk chunk store with `ChaCha20-Poly1305` encryption at rest.
///
/// Ciphertext wire format on disk & over mTLS peer sync:
/// - `[0..12]`  Convergent keyed 96-bit `Nonce` (`BLAKE3(aead_key || plaintext_hash)[0..12]`)
/// - `[12..]`   AEAD ciphertext + 16-byte Poly1305 authentication tag
///
/// On decryption, plaintext is always re-hashed with `BLAKE3` to guarantee zero silent bit-rot.
#[derive(Clone)]
pub struct LocalChunkStore {
    chunks_dir: PathBuf,
    aead_key: Arc<RwLock<LockedSecret32>>,
}

impl LocalChunkStore {
    pub fn open(
        data_dir: impl AsRef<Path>,
        platform_encryption_secret: &[u8],
    ) -> Result<Self, ChunkStoreError> {
        let chunks_dir = data_dir.as_ref().join("blob_chunks");
        std::fs::create_dir_all(&chunks_dir)?;
        let mut raw_key = *blake3::hash(platform_encryption_secret).as_bytes();
        let locked = LockedSecret32::from_mut_and_wipe(&mut raw_key);
        Ok(Self {
            chunks_dir,
            aead_key: Arc::new(RwLock::new(locked)),
        })
    }

    /// Opens a node-isolated `LocalChunkStore` encrypted strictly under this validator's
    /// local `disk_encryption_key` (never shared across nodes or derived from `platform_secret`).
    pub fn open_with_node_dek(
        data_dir: impl AsRef<Path>,
        node_disk_dek: &[u8; 32],
    ) -> Result<Self, ChunkStoreError> {
        let chunks_dir = data_dir.as_ref().join("blob_chunks");
        std::fs::create_dir_all(&chunks_dir)?;
        let mut raw_key = blake3::derive_key("HW_BLOB_CHUNK_NODE_DEK_V1", node_disk_dek);
        let locked = LockedSecret32::from_mut_and_wipe(&mut raw_key);
        Ok(Self {
            chunks_dir,
            aead_key: Arc::new(RwLock::new(locked)),
        })
    }

    fn encrypt_envelope_with_key(
        aead_key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<(String, Vec<u8>), ChunkStoreError> {
        let hash = blake3::hash(plaintext);
        let blake3_hex = hash.to_hex().to_string();

        let mut nonce_hasher = blake3::Hasher::new_keyed(aead_key);
        nonce_hasher.update(hash.as_bytes());
        let nonce_full = nonce_hasher.finalize();
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&nonce_full.as_bytes()[0..12]);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(aead_key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| ChunkStoreError::CryptoFailure)?;

        let mut envelope = Vec::with_capacity(12 + ciphertext.len());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok((blake3_hex, envelope))
    }

    fn decrypt_and_verify_with_key(
        aead_key: &[u8; 32],
        expected_blake3_hex: &str,
        encrypted_envelope: &[u8],
    ) -> Result<Vec<u8>, ChunkStoreError> {
        if encrypted_envelope.len() < 12 + 16 {
            return Err(ChunkStoreError::CryptoFailure);
        }
        let nonce = Nonce::from_slice(&encrypted_envelope[0..12]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(aead_key));
        let plaintext = cipher
            .decrypt(nonce, &encrypted_envelope[12..])
            .map_err(|_| ChunkStoreError::CryptoFailure)?;

        let actual_hex = blake3::hash(&plaintext).to_hex().to_string();
        if !actual_hex.eq_ignore_ascii_case(expected_blake3_hex) {
            return Err(ChunkStoreError::IntegrityMismatch {
                expected: expected_blake3_hex.to_string(),
                actual: actual_hex,
            });
        }
        Ok(plaintext)
    }

    /// Atomically re-encrypts every local `.chk` blob chunk file on disk under `new_node_disk_dek`
    /// (`sync_all` + atomic `rename`) and swaps the live `mlock`ed AEAD key across all cloned
    /// `BlobVault` and `TonicMtlsMesh` handles with zero downtime.
    pub fn rotate_node_dek(&self, new_node_disk_dek: &[u8; 32]) -> Result<usize, ChunkStoreError> {
        let mut key_guard = self.aead_key.write();
        let mut raw_new = blake3::derive_key("HW_BLOB_CHUNK_NODE_DEK_V1", new_node_disk_dek);
        let new_key = LockedSecret32::from_mut_and_wipe(&mut raw_new);

        let mut rotated = 0usize;
        if self.chunks_dir.exists() {
            for prefix_entry in std::fs::read_dir(&self.chunks_dir)? {
                let prefix_entry = prefix_entry?;
                let prefix_path = prefix_entry.path();
                if !prefix_path.is_dir() {
                    continue;
                }
                for file_entry in std::fs::read_dir(&prefix_path)? {
                    let file_entry = file_entry?;
                    let chk_path = file_entry.path();
                    if chk_path.extension().and_then(|e| e.to_str()) != Some("chk") {
                        continue;
                    }
                    let Some(blake3_hex) = chk_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    let mut raw_enc = Vec::new();
                    File::open(&chk_path)?.read_to_end(&mut raw_enc)?;

                    // Decrypt under current key (or crash-idempotent fallback if already rotated to `new_key`).
                    let mut plaintext = match Self::decrypt_and_verify_with_key(
                        key_guard.as_bytes(),
                        &blake3_hex,
                        &raw_enc,
                    ) {
                        Ok(pt) => pt,
                        Err(_) => Self::decrypt_and_verify_with_key(
                            new_key.as_bytes(),
                            &blake3_hex,
                            &raw_enc,
                        )?,
                    };

                    let (_, new_envelope) =
                        Self::encrypt_envelope_with_key(new_key.as_bytes(), &plaintext)?;
                    wipe_slice(&mut plaintext);

                    let tmp_path = chk_path.with_extension("rot.tmp");
                    {
                        let mut f = OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .open(&tmp_path)?;
                        f.write_all(&new_envelope)?;
                        f.sync_all()?;
                    }
                    std::fs::rename(&tmp_path, &chk_path)?;
                    rotated += 1;
                }
            }
        }

        // Dropping the previous `LockedSecret32` volatile-wipes and `munlock`s the retired key.
        *key_guard = new_key;
        Ok(rotated)
    }

    /// Verifies `BLAKE3(plaintext) == expected_blake3_hex`, encrypts under THIS node's isolated
    /// `aead_key`, and atomically commits to disk (`sync_all` + `rename`).
    pub fn store_verified_plaintext(
        &self,
        expected_blake3_hex: &str,
        plaintext: &[u8],
    ) -> Result<(), ChunkStoreError> {
        let actual_hex = blake3::hash(plaintext).to_hex().to_string();
        if !actual_hex.eq_ignore_ascii_case(expected_blake3_hex) {
            return Err(ChunkStoreError::IntegrityMismatch {
                expected: expected_blake3_hex.to_string(),
                actual: actual_hex,
            });
        }
        if self.has_chunk(expected_blake3_hex) {
            return Ok(());
        }
        let _ = self.seal_and_store_plaintext(plaintext)?;
        Ok(())
    }

    /// Hashes `plaintext` with `BLAKE3`, encrypts with `ChaCha20-Poly1305`, durably `sync_all`s locally,
    /// and returns `(blake3_hex, encrypted_envelope)` ready for parallel peer quorum replication.
    pub fn seal_and_store_plaintext(
        &self,
        plaintext: &[u8],
    ) -> Result<(String, Vec<u8>), ChunkStoreError> {
        let key_guard = self.aead_key.read();
        let (blake3_hex, envelope) =
            Self::encrypt_envelope_with_key(key_guard.as_bytes(), plaintext)?;
        self.write_verified_envelope_unlocked(&blake3_hex, &envelope)?;
        Ok((blake3_hex, envelope))
    }

    fn write_verified_envelope_unlocked(
        &self,
        blake3_hex: &str,
        encrypted_envelope: &[u8],
    ) -> Result<(), ChunkStoreError> {
        let final_path = self.chunk_path(blake3_hex);
        if final_path.exists() {
            return Ok(());
        }
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let tmp_path = final_path.with_extension("part.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(encrypted_envelope)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, &final_path)?;
        Ok(())
    }

    /// Verifies AEAD tag + plaintext `BLAKE3` hash before durably writing `encrypted_envelope` to disk.
    pub fn store_encrypted_verified(
        &self,
        blake3_hex: &str,
        encrypted_envelope: &[u8],
    ) -> Result<(), ChunkStoreError> {
        let key_guard = self.aead_key.read();
        let mut pt =
            Self::decrypt_and_verify_with_key(key_guard.as_bytes(), blake3_hex, encrypted_envelope)?;
        wipe_slice(&mut pt);
        self.write_verified_envelope_unlocked(blake3_hex, encrypted_envelope)
    }

    pub fn has_chunk(&self, blake3_hex: &str) -> bool {
        self.chunk_path(blake3_hex).exists()
    }

    /// Returns the exact plaintext byte length of a locally stored encrypted `.chk` envelope
    /// (`file_len - (12-byte nonce + 16-byte Poly1305 tag)`) via `O(1)` `fs::metadata` without
    /// reading or decrypting the chunk payload.
    pub fn local_plaintext_len(&self, blake3_hex: &str) -> Option<u64> {
        std::fs::metadata(self.chunk_path(blake3_hex))
            .ok()?
            .len()
            .checked_sub(12 + 16)
    }

    pub fn delete_chunk(&self, blake3_hex: &str) -> Result<bool, ChunkStoreError> {
        let path = self.chunk_path(blake3_hex);
        if path.exists() {
            std::fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn read_encrypted(&self, blake3_hex: &str) -> Result<Option<Vec<u8>>, ChunkStoreError> {
        let path = self.chunk_path(blake3_hex);
        if !path.exists() {
            return Ok(None);
        }
        let mut buf = Vec::new();
        File::open(path)?.read_to_end(&mut buf)?;
        Ok(Some(buf))
    }

    pub fn read_plaintext_verified(
        &self,
        blake3_hex: &str,
    ) -> Result<Option<Vec<u8>>, ChunkStoreError> {
        let key_guard = self.aead_key.read();
        let Some(enc) = self.read_encrypted(blake3_hex)? else {
            return Ok(None);
        };
        let pt = Self::decrypt_and_verify_with_key(key_guard.as_bytes(), blake3_hex, &enc)?;
        Ok(Some(pt))
    }

    pub fn decrypt_and_verify(
        &self,
        expected_blake3_hex: &str,
        encrypted_envelope: &[u8],
    ) -> Result<Vec<u8>, ChunkStoreError> {
        let key_guard = self.aead_key.read();
        Self::decrypt_and_verify_with_key(
            key_guard.as_bytes(),
            expected_blake3_hex,
            encrypted_envelope,
        )
    }

    fn chunk_path(&self, blake3_hex: &str) -> PathBuf {
        let prefix = if blake3_hex.len() >= 4 {
            &blake3_hex[0..2]
        } else {
            "00"
        };
        self.chunks_dir
            .join(prefix)
            .join(format!("{blake3_hex}.chk"))
    }
}

/// Deterministic Rendezvous Hashing (Highest Random Weight) for selecting `replication_factor`
/// target nodes across an arbitrary `x`-node cluster with minimal movement when $x$ changes.
pub fn select_replica_nodes(
    blake3_hex: &str,
    candidate_nodes: &[u64],
    replication_factor: usize,
) -> Vec<u64> {
    let mut scored: Vec<([u8; 32], u64)> = candidate_nodes
        .iter()
        .map(|&node_id| {
            let mut h = blake3::Hasher::new();
            h.update(blake3_hex.as_bytes());
            h.update(&node_id.to_le_bytes());
            (*h.finalize().as_bytes(), node_id)
        })
        .collect();
    scored.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    scored
        .into_iter()
        .take(replication_factor.max(1).min(candidate_nodes.len()))
        .map(|(_, id)| id)
        .collect()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn online_node_dek_rotation_atomically_reencrypts_all_chk_blobs_and_invalidates_old_dek() {
        let dir = tempdir().unwrap();
        let old_dek = [0x11u8; 32];
        let new_dek = [0x99u8; 32];

        let store = LocalChunkStore::open_with_node_dek(dir.path(), &old_dek).unwrap();
        let store_clone = store.clone();

        let chunk_a = b"HEARTWOOD_ENCRYPTED_PASSPORT_CHUNK_ALPHA_001";
        let chunk_b = b"HEARTWOOD_ENCRYPTED_SELFIE_CHUNK_BETA_002";
        let (hash_a, old_env_a) = store.seal_and_store_plaintext(chunk_a).unwrap();
        let (hash_b, _) = store.seal_and_store_plaintext(chunk_b).unwrap();

        let rotated = store.rotate_node_dek(&new_dek).unwrap();
        assert_eq!(rotated, 2);

        // Cloned handles (`BlobVault` / `TonicMtlsMesh`) immediately see the rotated key.
        assert_eq!(
            store_clone
                .read_plaintext_verified(&hash_a)
                .unwrap()
                .as_deref(),
            Some(&chunk_a[..])
        );
        assert_eq!(
            store_clone
                .read_plaintext_verified(&hash_b)
                .unwrap()
                .as_deref(),
            Some(&chunk_b[..])
        );

        // On-disk `.chk` bytes changed and can NO LONGER be opened with `old_dek`!
        let new_env_a = store.read_encrypted(&hash_a).unwrap().unwrap();
        assert_ne!(new_env_a, old_env_a);
        let stale_reader = LocalChunkStore::open_with_node_dek(dir.path(), &old_dek).unwrap();
        assert!(matches!(
            stale_reader.read_plaintext_verified(&hash_a),
            Err(ChunkStoreError::CryptoFailure)
        ));

        // Cold reopen with `new_dek` reads and verifies BLAKE3 cleanly.
        let fresh_reader = LocalChunkStore::open_with_node_dek(dir.path(), &new_dek).unwrap();
        assert_eq!(
            fresh_reader
                .read_plaintext_verified(&hash_a)
                .unwrap()
                .as_deref(),
            Some(&chunk_a[..])
        );
    }
}
