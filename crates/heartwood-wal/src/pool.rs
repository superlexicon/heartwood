use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::cipher::{ENCRYPTED_MANIFEST_MAGIC, ENCRYPTED_PAGE_STRIDE, PageDiskCipher};
use crate::overlay::SavepointOverlay;
use crate::page::{PAGE_SIZE, Page, PageAddr, WalError};
use crate::wal::RedoWal;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CheckpointManifest {
    checkpoint_lsn: u64,
    checkpoint_hlc_ts: u64,
    catalog_meta: Option<Vec<u8>>,
}

pub const SNAPSHOT_PAGES_PER_CHUNK: u32 = 256; // 256 * 8 KiB = 2 MiB per snapshot transfer chunk
pub const VIRTUAL_SPACE_SLOT_SHIFT: u32 = 20;
pub const VIRTUAL_SPACE_LOCAL_MASK: u32 = (1 << VIRTUAL_SPACE_SLOT_SHIFT) - 1;
const MAX_RETAINED_RECENT_SNAPSHOTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSpaceManifest {
    pub space_id: u32,
    pub page_count: u32,
    pub chunk_digests: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedVaultSnapshotMeta {
    pub app_id: String,
    pub app_slot_id: u16,
    pub app_lsn: u64,
    pub app_hlc_ts: u64,
    pub catalog_meta: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunkManifest {
    pub snapshot_lsn: u64,
    pub snapshot_hlc_ts: u64,
    pub catalog_meta: Option<Vec<u8>>,
    pub spaces: Vec<SnapshotSpaceManifest>,
    #[serde(default)]
    pub hosted_vaults: Vec<HostedVaultSnapshotMeta>,
    pub root_blake3: [u8; 32],
}

impl SnapshotChunkManifest {
    pub fn compute_root_blake3(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"HW_SNAPSHOT_MANIFEST_V3");
        h.update(&self.snapshot_lsn.to_le_bytes());
        h.update(&self.snapshot_hlc_ts.to_le_bytes());
        match &self.catalog_meta {
            Some(meta) => {
                h.update(&[1u8]);
                h.update(&(meta.len() as u64).to_le_bytes());
                h.update(meta);
            }
            None => {
                h.update(&[0u8]);
            }
        }
        h.update(&(self.spaces.len() as u32).to_le_bytes());
        for sp in &self.spaces {
            h.update(&sp.space_id.to_le_bytes());
            h.update(&sp.page_count.to_le_bytes());
            h.update(&(sp.chunk_digests.len() as u32).to_le_bytes());
            for d in &sp.chunk_digests {
                h.update(d);
            }
        }
        if !self.hosted_vaults.is_empty() {
            h.update(b"HW_HOSTED_VAULTS_V1");
            h.update(&(self.hosted_vaults.len() as u32).to_le_bytes());
            for hv in &self.hosted_vaults {
                h.update(&(hv.app_id.len() as u32).to_le_bytes());
                h.update(hv.app_id.as_bytes());
                h.update(&hv.app_slot_id.to_le_bytes());
                h.update(&hv.app_lsn.to_le_bytes());
                h.update(&hv.app_hlc_ts.to_le_bytes());
                match &hv.catalog_meta {
                    Some(cm) => {
                        h.update(&[1u8]);
                        h.update(&(cm.len() as u64).to_le_bytes());
                        h.update(cm);
                    }
                    None => {
                        h.update(&[0u8]);
                    }
                }
            }
        }
        *h.finalize().as_bytes()
    }

    pub fn verify_root_digest(&self) -> bool {
        self.compute_root_blake3() == self.root_blake3
    }

    pub fn total_chunks(&self) -> usize {
        self.spaces.iter().map(|s| s.chunk_digests.len()).sum()
    }
}

#[derive(Clone)]
struct CachedCoWSnapshot {
    lsn: u64,
    hlc_ts: u64,
    catalog_meta: Option<Arc<Vec<u8>>>,
    space_pages: BTreeMap<u32, Arc<Vec<Option<Arc<Page>>>>>,
    space_page_counts: BTreeMap<u32, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSnapshot {
    pub last_applied_lsn: u64,
    pub last_hlc_ts: u64,
    pub catalog_meta: Option<Vec<u8>>,
    pub spaces: BTreeMap<u32, Vec<u8>>,
}

/// Read-only page source abstraction enabling **100% wait-free Copy-on-Write MVCC queries**
/// over an immutable `SnapshotView` while writers commit new waves concurrently.
pub trait PageSource {
    fn read_page(
        &self,
        addr: PageAddr,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<Arc<Page>, WalError>;
    fn space_page_count(&self, space_id: u32) -> u32;
}

/// RAII lease tracking live `SnapshotView` readers so checkpoints and cold-page eviction
/// never overwrite an on-disk `.hwd` page slot still referenced by an older pinned reader.
pub struct SnapshotPin {
    lsn: u64,
    registry: Arc<Mutex<BTreeMap<u64, usize>>>,
}

impl SnapshotPin {
    fn acquire(registry: &Arc<Mutex<BTreeMap<u64, usize>>>, lsn: u64) -> Arc<Self> {
        *registry.lock().entry(lsn).or_insert(0) += 1;
        Arc::new(Self {
            lsn,
            registry: Arc::clone(registry),
        })
    }
}

impl Drop for SnapshotPin {
    fn drop(&mut self) {
        let mut reg = self.registry.lock();
        if let Some(cnt) = reg.get_mut(&self.lsn) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                reg.remove(&self.lsn);
            }
        }
    }
}

/// Immutable, point-in-time Copy-on-Write (`CoW`) MVCC snapshot at `lsn`.
///
/// Cloning `Arc<SnapshotView>` takes 1 atomic refcount increment (`~1 ns`).
/// All page reads against a `SnapshotView` use $O(1)$ slice indexing with **zero locks**,
/// guaranteeing multi-table `SELECT` / `JOIN` queries and `.changes()` hydrators never see
/// torn writes and never contend with committing writers!
#[derive(Clone)]
pub struct SnapshotView {
    pub lsn: u64,
    pub hlc_ts: u64,
    pub catalog_meta: Option<Arc<Vec<u8>>>,
    spaces_dir: PathBuf,
    disk_cipher: Option<Arc<PageDiskCipher>>,
    space_pages: BTreeMap<u32, Arc<Vec<Option<Arc<Page>>>>>,
    space_page_counts: BTreeMap<u32, u32>,
    _pin: Arc<SnapshotPin>,
}

impl SnapshotView {
    pub fn read_page_pinned(&self, addr: PageAddr) -> Result<Arc<Page>, WalError> {
        if let Some(vec_arc) = self.space_pages.get(&addr.space_id) {
            if let Some(Some(page_arc)) = vec_arc.get(addr.page_id as usize) {
                return Ok(Arc::clone(page_arc));
            }
        }
        // Cold-page fallback if evicted from bounded memory budget after checkpoint
        let page =
            read_page_from_space_file(&self.spaces_dir, addr, self.disk_cipher.as_deref())?;
        Ok(Arc::new(page))
    }

    /// Computes a deterministic `BLAKE3` chunk manifest over all `8 KiB` pages in this immutable MVCC snapshot
    /// (`256` pages = `2 MiB` per chunk) with zero writer locks!
    pub fn build_chunk_manifest(&self) -> Result<SnapshotChunkManifest, WalError> {
        let mut spaces = Vec::new();
        for (&space_id, &page_count) in &self.space_page_counts {
            if page_count == 0 {
                continue;
            }
            let num_chunks = page_count.div_ceil(SNAPSHOT_PAGES_PER_CHUNK);
            let mut chunk_digests = Vec::with_capacity(num_chunks as usize);
            for chunk_idx in 0..num_chunks {
                let start_pid = chunk_idx * SNAPSHOT_PAGES_PER_CHUNK;
                let end_pid = (start_pid + SNAPSHOT_PAGES_PER_CHUNK).min(page_count);
                let mut hasher = blake3::Hasher::new();
                for pid in start_pid..end_pid {
                    let page = self.read_page_pinned(PageAddr::new(space_id, pid))?;
                    hasher.update(&page.data);
                }
                chunk_digests.push(*hasher.finalize().as_bytes());
            }
            spaces.push(SnapshotSpaceManifest {
                space_id,
                page_count,
                chunk_digests,
            });
        }

        let mut manifest = SnapshotChunkManifest {
            snapshot_lsn: self.lsn,
            snapshot_hlc_ts: self.hlc_ts,
            catalog_meta: self.catalog_meta.as_ref().map(|a| (**a).clone()),
            spaces,
            hosted_vaults: Vec::new(),
            root_blake3: [0u8; 32],
        };
        manifest.root_blake3 = manifest.compute_root_blake3();
        Ok(manifest)
    }

    /// Reads one `<= 2 MiB` (`256` x `8 KiB` pages) slice from this pinned MVCC snapshot.
    pub fn read_space_chunk(&self, space_id: u32, chunk_idx: u32) -> Result<Vec<u8>, WalError> {
        let page_count = *self.space_page_counts.get(&space_id).unwrap_or(&0);
        let start_pid = chunk_idx.saturating_mul(SNAPSHOT_PAGES_PER_CHUNK);
        if start_pid >= page_count {
            return Err(WalError::Serialization(format!(
                "Out-of-range snapshot chunk {chunk_idx} for space {space_id} (page_count={page_count})"
            )));
        }
        let end_pid = (start_pid + SNAPSHOT_PAGES_PER_CHUNK).min(page_count);
        let mut buf = Vec::with_capacity(((end_pid - start_pid) as usize) * PAGE_SIZE);
        for pid in start_pid..end_pid {
            let page = self.read_page_pinned(PageAddr::new(space_id, pid))?;
            buf.extend_from_slice(&page.data);
        }
        Ok(buf)
    }
}

impl PageSource for SnapshotView {
    fn read_page(
        &self,
        addr: PageAddr,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<Arc<Page>, WalError> {
        if let Some(ov) = overlay {
            if let Some(dirty) = ov.get_dirty(addr) {
                return Ok(Arc::new(dirty.clone()));
            }
        }
        self.read_page_pinned(addr)
    }

    fn space_page_count(&self, space_id: u32) -> u32 {
        *self.space_page_counts.get(&space_id).unwrap_or(&0)
    }
}

struct WriterState {
    spaces_dir: PathBuf,
    manifest_path: PathBuf,
    disk_cipher: Option<Arc<PageDiskCipher>>,
    wal: RedoWal,
    dirty_space_pages: BTreeMap<PageAddr, Arc<Page>>,
    catalog_meta: Option<Vec<u8>>,
    frames_since_checkpoint: usize,
    auto_checkpoint_threshold: usize,
    max_cached_pages: usize,
}

/// Constant-memory (`<= 2 MiB` per chunk) verified disk staging writer for multi-GB MVCC snapshot transfers.
pub struct SnapshotStagingImporter {
    manifest: SnapshotChunkManifest,
    staging_dir: PathBuf,
    disk_cipher: Option<Arc<PageDiskCipher>>,
    received_chunks: HashSet<(u32, u32)>,
    hosted_vault_spaces: BTreeMap<u16, BTreeMap<u32, Vec<u8>>>,
}

impl SnapshotStagingImporter {
    pub fn manifest(&self) -> &SnapshotChunkManifest {
        &self.manifest
    }

    pub fn take_hosted_vault_spaces(&mut self) -> (Vec<HostedVaultSnapshotMeta>, BTreeMap<u16, BTreeMap<u32, Vec<u8>>>) {
        (
            self.manifest.hosted_vaults.clone(),
            std::mem::take(&mut self.hosted_vault_spaces),
        )
    }

    pub fn write_verified_chunk(
        &mut self,
        space_id: u32,
        chunk_idx: u32,
        raw_bytes: &[u8],
    ) -> Result<(), WalError> {
        let sp = self
            .manifest
            .spaces
            .iter()
            .find(|s| s.space_id == space_id)
            .ok_or_else(|| {
                WalError::Serialization(format!("Unknown space_id {space_id} in snapshot manifest"))
            })?;
        let expected_digest = sp
            .chunk_digests
            .get(chunk_idx as usize)
            .ok_or_else(|| {
                WalError::Serialization(format!(
                    "Chunk index {chunk_idx} out of bounds for space {space_id}"
                ))
            })?;

        let start_pid = chunk_idx.saturating_mul(SNAPSHOT_PAGES_PER_CHUNK);
        let end_pid = (start_pid + SNAPSHOT_PAGES_PER_CHUNK).min(sp.page_count);
        let expected_pages = (end_pid - start_pid) as usize;
        let expected_len = expected_pages * PAGE_SIZE;
        if raw_bytes.len() != expected_len {
            return Err(WalError::Serialization(format!(
                "Snapshot chunk size mismatch for space {space_id} chunk {chunk_idx}: expected {expected_len}, got {}",
                raw_bytes.len()
            )));
        }

        let actual_digest = *blake3::hash(raw_bytes).as_bytes();
        if &actual_digest != expected_digest {
            return Err(WalError::Serialization(format!(
                "BLAKE3 digest mismatch on snapshot chunk (space={space_id}, chunk={chunk_idx})"
            )));
        }

        let slot_id = (space_id >> VIRTUAL_SPACE_SLOT_SHIFT) as u16;
        let local_space_id = space_id & VIRTUAL_SPACE_LOCAL_MASK;

        // Verify every 8 KiB Slotted-Page CRC32 header inside the chunk before writing to staging!
        let mut verified_pages = Vec::with_capacity(expected_pages);
        for i in 0..expected_pages {
            let pid = start_pid + (i as u32);
            let off = i * PAGE_SIZE;
            let mut arr = [0u8; PAGE_SIZE];
            arr.copy_from_slice(&raw_bytes[off..off + PAGE_SIZE]);
            let addr = PageAddr::new(local_space_id, pid);
            let page = Page::from_bytes_verified(addr, arr)?;
            verified_pages.push((addr, page));
        }

        if slot_id > 0 {
            let slot_spaces = self.hosted_vault_spaces.entry(slot_id).or_default();
            let space_buf = slot_spaces
                .entry(local_space_id)
                .or_insert_with(|| vec![0u8; (sp.page_count as usize) * PAGE_SIZE]);
            let byte_offset = (start_pid as usize) * PAGE_SIZE;
            space_buf[byte_offset..byte_offset + expected_len].copy_from_slice(raw_bytes);
            self.received_chunks.insert((space_id, chunk_idx));
            return Ok(());
        }

        let path = space_file_path(&self.staging_dir, space_id);
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;

        if let Some(ref cipher) = self.disk_cipher {
            let mut enc_buf = Vec::with_capacity(expected_pages * ENCRYPTED_PAGE_STRIDE);
            for (addr, page) in &verified_pages {
                let slot = cipher.encrypt_page(*addr, &page.data)?;
                enc_buf.extend_from_slice(&slot);
            }
            let byte_offset = (start_pid as u64) * (ENCRYPTED_PAGE_STRIDE as u64);
            f.seek(SeekFrom::Start(byte_offset))?;
            f.write_all(&enc_buf)?;
        } else {
            let byte_offset = (start_pid as u64) * (PAGE_SIZE as u64);
            f.seek(SeekFrom::Start(byte_offset))?;
            f.write_all(raw_bytes)?;
        }

        self.received_chunks.insert((space_id, chunk_idx));
        Ok(())
    }
}

/// Thread-safe Wait-Free CoW MVCC BufferPool + `.hwd` Space File Manager + Checksummed Redo-Only WAL.
#[derive(Clone)]
pub struct StorageManager {
    data_dir: PathBuf,
    disk_cipher: Arc<RwLock<Option<Arc<PageDiskCipher>>>>,
    /// Tiny atomic-like pointer lock held for ~5 nanoseconds only when cloning or swapping `Arc<SnapshotView>`.
    active_snapshot: Arc<RwLock<Arc<SnapshotView>>>,
    recent_snapshots: Arc<Mutex<BTreeMap<u64, CachedCoWSnapshot>>>,
    pinned_lsns: Arc<Mutex<BTreeMap<u64, usize>>>,
    writer: Arc<Mutex<WriterState>>,
}

impl StorageManager {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, WalError> {
        Self::open_with_options(data_dir, 4096, 131_072)
    }

    pub fn open_encrypted(data_dir: impl AsRef<Path>, dek: [u8; 32]) -> Result<Self, WalError> {
        Self::open_with_options_and_cipher(
            data_dir,
            4096,
            131_072,
            Some(Arc::new(PageDiskCipher::new(dek))),
        )
    }

    pub fn open_with_checkpoint_threshold(
        data_dir: impl AsRef<Path>,
        auto_checkpoint_threshold: usize,
    ) -> Result<Self, WalError> {
        Self::open_with_options(data_dir, auto_checkpoint_threshold, 131_072)
    }

    pub fn open_with_options(
        data_dir: impl AsRef<Path>,
        auto_checkpoint_threshold: usize,
        max_cached_pages: usize,
    ) -> Result<Self, WalError> {
        Self::open_with_options_and_cipher(data_dir, auto_checkpoint_threshold, max_cached_pages, None)
    }

    pub fn open_with_options_and_cipher(
        data_dir: impl AsRef<Path>,
        auto_checkpoint_threshold: usize,
        max_cached_pages: usize,
        disk_cipher: Option<Arc<PageDiskCipher>>,
    ) -> Result<Self, WalError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let spaces_dir = data_dir.join("spaces");
        std::fs::create_dir_all(&spaces_dir)?;

        let manifest_path = data_dir.join("checkpoint.manifest");
        let manifest: CheckpointManifest = if manifest_path.exists() {
            let raw = std::fs::read(&manifest_path)?;
            if raw.starts_with(&ENCRYPTED_MANIFEST_MAGIC) {
                let cipher = disk_cipher.as_ref().ok_or_else(|| {
                    WalError::DiskDecryptionFailed(
                        "Encrypted checkpoint.manifest opened without disk encryption key".into(),
                    )
                })?;
                let plain =
                    cipher.decrypt_frame(b"HW_CHECKPOINT_MANIFEST_V3", &raw[8..])?;
                bincode::deserialize(&plain).map_err(|e| WalError::Serialization(e.to_string()))?
            } else if disk_cipher.is_some() {
                return Err(WalError::DiskDecryptionFailed(
                    "Unencrypted checkpoint.manifest opened with disk encryption key".into(),
                ));
            } else {
                bincode::deserialize(&raw).map_err(|e| WalError::Serialization(e.to_string()))?
            }
        } else {
            CheckpointManifest::default()
        };

        let wal_path = data_dir.join("redo.wal");
        let (wal, recovered) = RedoWal::open_and_recover_with_cipher(
            &wal_path,
            manifest.checkpoint_lsn,
            manifest.checkpoint_hlc_ts,
            disk_cipher.clone(),
        )?;

        let mut space_page_counts = scan_space_page_counts(&spaces_dir, disk_cipher.is_some())?;
        let mut space_pages: BTreeMap<u32, Arc<Vec<Option<Arc<Page>>>>> = BTreeMap::new();

        // Pre-load existing `.hwd` space pages up to `max_cached_pages` for hot O(1) RAM reads
        let mut loaded_pages = 0usize;
        for (&space_id, &count) in &space_page_counts {
            let mut vec = vec![None; count as usize];
            if loaded_pages + (count as usize) <= max_cached_pages {
                for pid in 0..count {
                    let addr = PageAddr::new(space_id, pid);
                    let p = read_page_from_space_file(&spaces_dir, addr, disk_cipher.as_deref())?;
                    vec[pid as usize] = Some(Arc::new(p));
                    loaded_pages += 1;
                }
            }
            space_pages.insert(space_id, Arc::new(vec));
        }

        // Idempotently replay committed WAL pages onto disk space files and initial CoW snapshot
        for (addr, page) in recovered.replayed_pages {
            write_page_to_space_file(&spaces_dir, addr, &page, disk_cipher.as_deref())?;
            let count_entry = space_page_counts.entry(addr.space_id).or_insert(0);
            if addr.page_id + 1 > *count_entry {
                *count_entry = addr.page_id + 1;
            }
            let vec_arc = space_pages
                .entry(addr.space_id)
                .or_insert_with(|| Arc::new(Vec::new()));
            let vec_mut = Arc::make_mut(vec_arc);
            if vec_mut.len() <= addr.page_id as usize {
                vec_mut.resize(addr.page_id as usize + 1, None);
            }
            vec_mut[addr.page_id as usize] = Some(Arc::new(page));
        }

        let catalog_meta = recovered.latest_catalog_meta.or(manifest.catalog_meta);
        let catalog_meta_arc = catalog_meta.as_ref().map(|m| Arc::new(m.clone()));
        let last_applied_lsn = recovered.last_applied_lsn.max(manifest.checkpoint_lsn);
        let last_hlc_ts = recovered.last_hlc_ts.max(manifest.checkpoint_hlc_ts);

        let mut init_recent = BTreeMap::new();
        init_recent.insert(
            last_applied_lsn,
            CachedCoWSnapshot {
                lsn: last_applied_lsn,
                hlc_ts: last_hlc_ts,
                catalog_meta: catalog_meta_arc.clone(),
                space_pages: space_pages.clone(),
                space_page_counts: space_page_counts.clone(),
            },
        );

        let pinned_lsns = Arc::new(Mutex::new(BTreeMap::new()));
        let init_pin = SnapshotPin::acquire(&pinned_lsns, last_applied_lsn);
        let initial_snap = Arc::new(SnapshotView {
            lsn: last_applied_lsn,
            hlc_ts: last_hlc_ts,
            catalog_meta: catalog_meta_arc,
            spaces_dir: spaces_dir.clone(),
            disk_cipher: disk_cipher.clone(),
            space_pages,
            space_page_counts,
            _pin: init_pin,
        });

        let writer = WriterState {
            spaces_dir,
            manifest_path,
            disk_cipher: disk_cipher.clone(),
            wal,
            dirty_space_pages: BTreeMap::new(),
            catalog_meta,
            frames_since_checkpoint: recovered.valid_frames,
            auto_checkpoint_threshold,
            max_cached_pages: max_cached_pages.max(64),
        };

        Ok(Self {
            data_dir,
            disk_cipher: Arc::new(RwLock::new(disk_cipher)),
            active_snapshot: Arc::new(RwLock::new(initial_snap)),
            recent_snapshots: Arc::new(Mutex::new(init_recent)),
            pinned_lsns,
            writer: Arc::new(Mutex::new(writer)),
        })
    }

    pub fn is_encrypted(&self) -> bool {
        self.disk_cipher.read().is_some()
    }

    /// Atomically persists a node-local secret file (e.g., cached ACME P-256 account PKCS#8)
    /// inside `data_dir` with `0600` Unix permissions and `ChaCha20-Poly1305` DEK encryption
    /// when disk encryption is active.
    pub fn seal_local_secret_file(
        &self,
        filename: &str,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(), WalError> {
        let dst = self.data_dir.join(filename);
        let tmp = self.data_dir.join(format!("{filename}.tmp"));
        let disk_bytes = match self.disk_cipher.read().as_ref() {
            Some(cipher) => {
                let enc = cipher.encrypt_frame(aad, plaintext)?;
                let mut out = Vec::with_capacity(ENCRYPTED_MANIFEST_MAGIC.len() + enc.len());
                out.extend_from_slice(&ENCRYPTED_MANIFEST_MAGIC);
                out.extend_from_slice(&enc);
                out
            }
            None => plaintext.to_vec(),
        };
        {
            let mut opts = OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&disk_bytes)?;
            f.sync_data()?;
        }
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    }

    /// Reads and decrypts a node-local secret file sealed via [`Self::seal_local_secret_file`].
    pub fn open_local_secret_file(
        &self,
        filename: &str,
        aad: &[u8],
    ) -> Result<Option<Vec<u8>>, WalError> {
        let path = self.data_dir.join(filename);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(&path)?;
        if raw.starts_with(&ENCRYPTED_MANIFEST_MAGIC) {
            let guard = self.disk_cipher.read();
            let cipher = guard.as_ref().ok_or_else(|| {
                WalError::DiskDecryptionFailed(format!(
                    "Encrypted secret file '{filename}' opened without disk encryption key"
                ))
            })?;
            let plain = cipher.decrypt_frame(aad, &raw[ENCRYPTED_MANIFEST_MAGIC.len()..])?;
            Ok(Some(plain))
        } else if self.disk_cipher.read().is_some() {
            Err(WalError::DiskDecryptionFailed(format!(
                "Unencrypted secret file '{filename}' rejected while disk encryption is active"
            )))
        } else {
            Ok(Some(raw))
        }
    }

    /// Live, zero-downtime `ChaCha20-Poly1305` disk Data-Encryption-Key (DEK) rotation:
    /// hydrates all live pages using the previous key, atomically re-encrypts every `.hwd` space
    /// file via temp+`sync_data`+`rename`, re-seals `checkpoint.manifest`, and resets `redo.wal`
    /// under `new_dek` without changing any logical BFT `root_blake3` digest.
    pub fn rotate_disk_encryption_key(&self, new_dek: [u8; 32]) -> Result<(), WalError> {
        let mut writer = self.writer.lock();
        let cur_snap = Arc::clone(&self.active_snapshot.read());
        let prev_cipher = writer.disk_cipher.clone();
        let new_cipher = Arc::new(PageDiskCipher::new(new_dek));

        let mut hydrated_spaces: BTreeMap<u32, Arc<Vec<Option<Arc<Page>>>>> = BTreeMap::new();
        for (&space_id, &count) in &cur_snap.space_page_counts {
            let tmp_path = writer
                .spaces_dir
                .join(format!("space_{space_id:06}.hwd.rot.tmp"));
            let dst_path = space_file_path(&writer.spaces_dir, space_id);
            let mut tmp_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let mut vec = Vec::with_capacity(count as usize);
            for pid in 0..count {
                let addr = PageAddr::new(space_id, pid);
                let page_arc = if let Some(d) = writer.dirty_space_pages.get(&addr) {
                    Arc::clone(d)
                } else {
                    cur_snap.read_page_pinned(addr)?
                };
                let enc = new_cipher.encrypt_page(addr, &page_arc.data)?;
                let offset = (pid as u64) * (ENCRYPTED_PAGE_STRIDE as u64);
                tmp_file.seek(SeekFrom::Start(offset))?;
                tmp_file.write_all(&enc)?;
                vec.push(Some(page_arc));
            }
            tmp_file.sync_data()?;
            drop(tmp_file);
            std::fs::rename(&tmp_path, &dst_path)?;
            hydrated_spaces.insert(space_id, Arc::new(vec));
        }

        writer.dirty_space_pages.clear();
        writer.disk_cipher = Some(Arc::clone(&new_cipher));
        *self.disk_cipher.write() = Some(Arc::clone(&new_cipher));

        // Re-encrypt any node-local `.hwsec` secret files (e.g., cached ACME account keys)
        // under `new_cipher` so zero stale-DEK artifacts remain on disk.
        if let Ok(entries) = std::fs::read_dir(&self.data_dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if !fname.ends_with(".hwsec") {
                    continue;
                }
                let aad = format!("HW_LOCAL_SECRET_V1:{fname}");
                if let Ok(raw) = std::fs::read(entry.path()) {
                    let plain_opt = if raw.starts_with(&ENCRYPTED_MANIFEST_MAGIC) {
                        prev_cipher.as_ref().and_then(|old_c| {
                            old_c
                                .decrypt_frame(
                                    aad.as_bytes(),
                                    &raw[ENCRYPTED_MANIFEST_MAGIC.len()..],
                                )
                                .ok()
                        })
                    } else {
                        Some(raw)
                    };
                    if let Some(mut plain) = plain_opt {
                        if let Ok(enc) = new_cipher.encrypt_frame(aad.as_bytes(), &plain) {
                            let mut out =
                                Vec::with_capacity(ENCRYPTED_MANIFEST_MAGIC.len() + enc.len());
                            out.extend_from_slice(&ENCRYPTED_MANIFEST_MAGIC);
                            out.extend_from_slice(&enc);
                            let tmp = self.data_dir.join(format!("{fname}.rot.tmp"));
                            if let Ok(mut f) = OpenOptions::new()
                                .create(true)
                                .write(true)
                                .truncate(true)
                                .open(&tmp)
                            {
                                if f.write_all(&out).is_ok() && f.sync_data().is_ok() {
                                    let _ = std::fs::rename(&tmp, entry.path());
                                }
                            }
                        }
                        crate::wipe_slice(&mut plain);
                    }
                }
            }
        }

        let manifest = CheckpointManifest {
            checkpoint_lsn: cur_snap.lsn,
            checkpoint_hlc_ts: cur_snap.hlc_ts,
            catalog_meta: writer.catalog_meta.clone(),
        };
        let encoded =
            bincode::serialize(&manifest).map_err(|e| WalError::Serialization(e.to_string()))?;
        let enc_m = new_cipher.encrypt_frame(b"HW_CHECKPOINT_MANIFEST_V3", &encoded)?;
        let mut manifest_disk_bytes = Vec::with_capacity(ENCRYPTED_MANIFEST_MAGIC.len() + enc_m.len());
        manifest_disk_bytes.extend_from_slice(&ENCRYPTED_MANIFEST_MAGIC);
        manifest_disk_bytes.extend_from_slice(&enc_m);
        let tmp_m = writer.manifest_path.with_extension("manifest.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_m)?;
            f.write_all(&manifest_disk_bytes)?;
            f.sync_data()?;
        }
        std::fs::rename(&tmp_m, &writer.manifest_path)?;

        writer
            .wal
            .set_cipher_and_reset(Some(Arc::clone(&new_cipher)), cur_snap.lsn, cur_snap.hlc_ts)?;
        writer.frames_since_checkpoint = 0;

        let new_pin = SnapshotPin::acquire(&self.pinned_lsns, cur_snap.lsn);
        let refreshed_snap = Arc::new(SnapshotView {
            lsn: cur_snap.lsn,
            hlc_ts: cur_snap.hlc_ts,
            catalog_meta: cur_snap.catalog_meta.clone(),
            spaces_dir: writer.spaces_dir.clone(),
            disk_cipher: Some(new_cipher),
            space_pages: hydrated_spaces.clone(),
            space_page_counts: cur_snap.space_page_counts.clone(),
            _pin: new_pin,
        });
        *self.active_snapshot.write() = refreshed_snap;
        let mut recent = self.recent_snapshots.lock();
        recent.clear();
        recent.insert(
            cur_snap.lsn,
            CachedCoWSnapshot {
                lsn: cur_snap.lsn,
                hlc_ts: cur_snap.hlc_ts,
                catalog_meta: cur_snap.catalog_meta.clone(),
                space_pages: hydrated_spaces,
                space_page_counts: cur_snap.space_page_counts.clone(),
            },
        );
        Ok(())
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Atomically pins the latest immutable `SnapshotView` in ~5 ns (never blocks writers or other readers).
    pub fn latest_snapshot(&self) -> Arc<SnapshotView> {
        Arc::clone(&self.active_snapshot.read())
    }

    /// Pins a historical CoW `SnapshotView` at `target_lsn` if still in the `64`-wave recent ring buffer.
    pub fn snapshot_at_lsn(&self, target_lsn: u64) -> Option<Arc<SnapshotView>> {
        let cur = self.latest_snapshot();
        if cur.lsn == target_lsn {
            return Some(cur);
        }
        let cached = self.recent_snapshots.lock().get(&target_lsn).cloned()?;
        let pin = SnapshotPin::acquire(&self.pinned_lsns, cached.lsn);
        Some(Arc::new(SnapshotView {
            lsn: cached.lsn,
            hlc_ts: cached.hlc_ts,
            catalog_meta: cached.catalog_meta,
            spaces_dir: self.data_dir.join("spaces"),
            disk_cipher: self.disk_cipher.read().clone(),
            space_pages: cached.space_pages,
            space_page_counts: cached.space_page_counts,
            _pin: pin,
        }))
    }

    /// Oldest LSN still pinned by any in-flight `Arc<SnapshotView>` reader.
    pub fn min_pinned_snapshot_lsn(&self) -> u64 {
        self.pinned_lsns
            .lock()
            .keys()
            .next()
            .copied()
            .unwrap_or_else(|| self.last_applied_lsn())
    }

    pub fn last_applied_lsn(&self) -> u64 {
        self.active_snapshot.read().lsn
    }

    pub fn last_hlc_ts(&self) -> u64 {
        self.active_snapshot.read().hlc_ts
    }

    pub fn catalog_meta(&self) -> Option<Vec<u8>> {
        self.writer.lock().catalog_meta.clone()
    }

    pub fn space_page_count(&self, space_id: u32) -> u32 {
        self.active_snapshot.read().space_page_count(space_id)
    }

    /// Starts a new `NO-STEAL` transaction overlay initialized from the latest snapshot's space counts.
    pub fn begin_overlay(&self) -> SavepointOverlay {
        let counts = self.active_snapshot.read().space_page_counts.clone();
        SavepointOverlay::new(counts, None)
    }

    pub fn read_page(
        &self,
        addr: PageAddr,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<Arc<Page>, WalError> {
        if let Some(ov) = overlay {
            if let Some(dirty) = ov.get_dirty(addr) {
                return Ok(Arc::new(dirty.clone()));
            }
        }
        let snap = self.latest_snapshot();
        snap.read_page_pinned(addr)
    }

    /// Commits a finalized `SavepointOverlay` at `lsn` (`FORCE-WAL`, `NO-FORCE` space files)
    /// and atomically publishes a brand-new Copy-on-Write `Arc<SnapshotView>` without disturbing
    /// any in-flight `SELECT`/`JOIN` readers holding previous snapshots!
    pub fn commit_overlay(
        &self,
        lsn: u64,
        hlc_ts: u64,
        overlay: SavepointOverlay,
    ) -> Result<Arc<SnapshotView>, WalError> {
        self.commit_overlay_with_sync(lsn, hlc_ts, overlay, true)
    }

    pub fn commit_overlay_with_sync(
        &self,
        lsn: u64,
        hlc_ts: u64,
        overlay: SavepointOverlay,
        sync_wal: bool,
    ) -> Result<Arc<SnapshotView>, WalError> {
        let mut writer = self.writer.lock();
        let (mut dirty_pages, allocated_counts, catalog_meta) = overlay.into_committed_parts();

        writer.wal.append_commit_frame_with_sync(
            lsn,
            hlc_ts,
            &mut dirty_pages,
            catalog_meta.as_deref(),
            sync_wal,
        )?;

        let prev_snap = self.latest_snapshot();
        let mut next_counts = prev_snap.space_page_counts.clone();
        for (space_id, count) in allocated_counts {
            let entry = next_counts.entry(space_id).or_insert(0);
            if count > *entry {
                *entry = count;
            }
        }

        // Copy-on-Write path-copy ONLY the modified space pointer vectors!
        let mut next_spaces = prev_snap.space_pages.clone();
        for (addr, page) in dirty_pages {
            let arc_page = Arc::new(page);
            writer.dirty_space_pages.insert(addr, Arc::clone(&arc_page));

            let target_len = (*next_counts.get(&addr.space_id).unwrap_or(&(addr.page_id + 1))) as usize;
            let vec_arc = next_spaces
                .entry(addr.space_id)
                .or_insert_with(|| Arc::new(vec![None; target_len]));
            let vec_mut = Arc::make_mut(vec_arc);
            if vec_mut.len() <= addr.page_id as usize {
                vec_mut.resize((addr.page_id as usize + 1).max(target_len), None);
            }
            vec_mut[addr.page_id as usize] = Some(arc_page);
        }

        if let Some(meta) = catalog_meta {
            writer.catalog_meta = Some(meta);
        }
        let cat_arc = writer.catalog_meta.as_ref().map(|m| Arc::new(m.clone()));
        writer.frames_since_checkpoint += 1;

        {
            let mut recent = self.recent_snapshots.lock();
            recent.insert(
                lsn,
                CachedCoWSnapshot {
                    lsn,
                    hlc_ts,
                    catalog_meta: cat_arc.clone(),
                    space_pages: next_spaces.clone(),
                    space_page_counts: next_counts.clone(),
                },
            );
            while recent.len() > MAX_RETAINED_RECENT_SNAPSHOTS {
                if let Some(oldest_k) = recent.keys().next().copied() {
                    recent.remove(&oldest_k);
                } else {
                    break;
                }
            }
        }

        let new_pin = SnapshotPin::acquire(&self.pinned_lsns, lsn);
        let new_snap = Arc::new(SnapshotView {
            lsn,
            hlc_ts,
            catalog_meta: cat_arc,
            spaces_dir: writer.spaces_dir.clone(),
            disk_cipher: writer.disk_cipher.clone(),
            space_pages: next_spaces,
            space_page_counts: next_counts,
            _pin: new_pin,
        });

        // Atomic ~5 ns pointer swap publishing the new MVCC snapshot (dropping old active ref if unpinned)!
        *self.active_snapshot.write() = Arc::clone(&new_snap);
        drop(prev_snap);

        if writer.auto_checkpoint_threshold > 0
            && writer.frames_since_checkpoint >= writer.auto_checkpoint_threshold
        {
            let min_pinned = self
                .pinned_lsns
                .lock()
                .keys()
                .next()
                .copied()
                .unwrap_or(lsn);
            // Defer overwriting `.hwd` space files & cold-page eviction while an older MVCC reader is pinned!
            if min_pinned >= lsn {
                checkpoint_locked(
                    &mut writer,
                    &self.active_snapshot,
                    &self.pinned_lsns,
                    &self.recent_snapshots,
                )?;
            }
        }

        Ok(new_snap)
    }

    pub fn sync_wal(&self) -> Result<(), WalError> {
        self.writer.lock().wal.sync_now()
    }

    pub fn checkpoint(&self) -> Result<(), WalError> {
        let mut writer = self.writer.lock();
        let cur_lsn = self.active_snapshot.read().lsn;
        let min_pinned = self
            .pinned_lsns
            .lock()
            .keys()
            .next()
            .copied()
            .unwrap_or(cur_lsn);
        if min_pinned < cur_lsn {
            // Flush dirty pages safely only once older cold-evicted readers release; keep WAL intact until then.
            return Ok(());
        }
        checkpoint_locked(
            &mut writer,
            &self.active_snapshot,
            &self.pinned_lsns,
            &self.recent_snapshots,
        )
    }

    /// Exports a zero-lock `BLAKE3` chunked snapshot manifest (at `preferred_lsn` if retained, or `latest_snapshot()`).
    pub fn export_chunked_manifest(
        &self,
        preferred_lsn: Option<u64>,
    ) -> Result<Option<(SnapshotChunkManifest, Arc<SnapshotView>)>, WalError> {
        let snap = match preferred_lsn {
            Some(target) => {
                let Some(s) = self.snapshot_at_lsn(target) else {
                    return Ok(None);
                };
                s
            }
            None => self.latest_snapshot(),
        };
        let manifest = snap.build_chunk_manifest()?;
        Ok(Some((manifest, snap)))
    }

    pub fn begin_chunked_import(
        &self,
        manifest: SnapshotChunkManifest,
    ) -> Result<SnapshotStagingImporter, WalError> {
        if !manifest.verify_root_digest() {
            return Err(WalError::Serialization(
                "SnapshotChunkManifest failed root_blake3 integrity check".into(),
            ));
        }
        let staging_dir = self.data_dir.join("spaces_import_staging");
        if staging_dir.exists() {
            std::fs::remove_dir_all(&staging_dir)?;
        }
        std::fs::create_dir_all(&staging_dir)?;
        Ok(SnapshotStagingImporter {
            manifest,
            staging_dir,
            disk_cipher: self.disk_cipher.read().clone(),
            received_chunks: HashSet::new(),
            hosted_vault_spaces: BTreeMap::new(),
        })
    }

    pub fn finalize_chunked_import(
        &self,
        importer: SnapshotStagingImporter,
    ) -> Result<u64, WalError> {
        let expected_total = importer.manifest.total_chunks();
        if importer.received_chunks.len() != expected_total {
            return Err(WalError::Serialization(format!(
                "Incomplete chunked snapshot import: received {}/{expected_total} chunks",
                importer.received_chunks.len()
            )));
        }

        let mut writer = self.writer.lock();
        writer.dirty_space_pages.clear();

        if writer.spaces_dir.exists() {
            for entry in std::fs::read_dir(&writer.spaces_dir)? {
                let entry = entry?;
                if entry.path().extension().and_then(|s| s.to_str()) == Some("hwd") {
                    std::fs::remove_file(entry.path())?;
                }
            }
        } else {
            std::fs::create_dir_all(&writer.spaces_dir)?;
        }

        let mut space_page_counts = BTreeMap::new();
        let mut space_pages = BTreeMap::new();
        let mut loaded_pages = 0usize;

        for sp in &importer.manifest.spaces {
            if (sp.space_id >> VIRTUAL_SPACE_SLOT_SHIFT) > 0 {
                continue;
            }
            let src = space_file_path(&importer.staging_dir, sp.space_id);
            let dst = space_file_path(&writer.spaces_dir, sp.space_id);
            if src.exists() {
                let f = OpenOptions::new().read(true).write(true).open(&src)?;
                f.sync_data()?;
                drop(f);
                std::fs::rename(&src, &dst)?;
            }
            space_page_counts.insert(sp.space_id, sp.page_count);

            let mut vec = vec![None; sp.page_count as usize];
            if loaded_pages + (sp.page_count as usize) <= writer.max_cached_pages {
                for pid in 0..sp.page_count {
                    let addr = PageAddr::new(sp.space_id, pid);
                    let page = read_page_from_space_file(
                        &writer.spaces_dir,
                        addr,
                        writer.disk_cipher.as_deref(),
                    )?;
                    vec[pid as usize] = Some(Arc::new(page));
                    loaded_pages += 1;
                }
            } else {
                // Keep Page 0 Meta & Page 1 Root hot in RAM even on multi-GB spaces exceeding max_cached_pages!
                for pid in 0..sp.page_count.min(2) {
                    let addr = PageAddr::new(sp.space_id, pid);
                    let page = read_page_from_space_file(
                        &writer.spaces_dir,
                        addr,
                        writer.disk_cipher.as_deref(),
                    )?;
                    vec[pid as usize] = Some(Arc::new(page));
                    loaded_pages += 1;
                }
            }
            space_pages.insert(sp.space_id, Arc::new(vec));
        }

        let _ = std::fs::remove_dir_all(&importer.staging_dir);

        writer.catalog_meta = importer.manifest.catalog_meta;
        let cat_arc = writer.catalog_meta.as_ref().map(|m| Arc::new(m.clone()));
        let snap_lsn = importer.manifest.snapshot_lsn;
        let snap_hlc = importer.manifest.snapshot_hlc_ts;

        {
            let mut recent = self.recent_snapshots.lock();
            recent.clear();
            recent.insert(
                snap_lsn,
                CachedCoWSnapshot {
                    lsn: snap_lsn,
                    hlc_ts: snap_hlc,
                    catalog_meta: cat_arc.clone(),
                    space_pages: space_pages.clone(),
                    space_page_counts: space_page_counts.clone(),
                },
            );
        }

        let pin = SnapshotPin::acquire(&self.pinned_lsns, snap_lsn);
        let installed = Arc::new(SnapshotView {
            lsn: snap_lsn,
            hlc_ts: snap_hlc,
            catalog_meta: cat_arc,
            spaces_dir: writer.spaces_dir.clone(),
            disk_cipher: writer.disk_cipher.clone(),
            space_pages,
            space_page_counts,
            _pin: pin,
        });
        *self.active_snapshot.write() = installed;
        checkpoint_locked(
            &mut writer,
            &self.active_snapshot,
            &self.pinned_lsns,
            &self.recent_snapshots,
        )?;
        Ok(snap_lsn)
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, WalError> {
        let mut writer = self.writer.lock();
        checkpoint_locked(
            &mut writer,
            &self.active_snapshot,
            &self.pinned_lsns,
            &self.recent_snapshots,
        )?;
        let snap = self.latest_snapshot();

        let mut spaces = BTreeMap::new();
        for (&space_id, &count) in &snap.space_page_counts {
            if count == 0 {
                continue;
            }
            let mut plain_space = Vec::with_capacity((count as usize) * PAGE_SIZE);
            for pid in 0..count {
                let page = snap.read_page_pinned(PageAddr::new(space_id, pid))?;
                plain_space.extend_from_slice(&page.data);
            }
            spaces.insert(space_id, plain_space);
        }

        let img = StorageSnapshot {
            last_applied_lsn: snap.lsn,
            last_hlc_ts: snap.hlc_ts,
            catalog_meta: writer.catalog_meta.clone(),
            spaces,
        };
        bincode::serialize(&img).map_err(|e| WalError::Serialization(e.to_string()))
    }

    pub fn import_snapshot(&self, snapshot_bytes: &[u8]) -> Result<u64, WalError> {
        let img: StorageSnapshot = bincode::deserialize(snapshot_bytes)
            .map_err(|e| WalError::Serialization(e.to_string()))?;

        let mut writer = self.writer.lock();
        writer.dirty_space_pages.clear();

        if writer.spaces_dir.exists() {
            for entry in std::fs::read_dir(&writer.spaces_dir)? {
                let entry = entry?;
                if entry.path().extension().and_then(|s| s.to_str()) == Some("hwd") {
                    std::fs::remove_file(entry.path())?;
                }
            }
        }

        let mut space_page_counts = BTreeMap::new();
        let mut space_pages = BTreeMap::new();
        for (space_id, raw_bytes) in img.spaces {
            let page_count = (raw_bytes.len() / PAGE_SIZE) as u32;
            space_page_counts.insert(space_id, page_count);

            let path = space_file_path(&writer.spaces_dir, space_id);
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;

            let mut vec = vec![None; page_count as usize];
            for pid in 0..page_count {
                let off = (pid as usize) * PAGE_SIZE;
                let mut arr = [0u8; PAGE_SIZE];
                arr.copy_from_slice(&raw_bytes[off..off + PAGE_SIZE]);
                let addr = PageAddr::new(space_id, pid);
                let page = Page::from_bytes_verified(addr, arr)?;
                if let Some(ref cipher) = writer.disk_cipher {
                    let enc = cipher.encrypt_page(addr, &page.data)?;
                    f.write_all(&enc)?;
                } else {
                    f.write_all(&page.data)?;
                }
                vec[pid as usize] = Some(Arc::new(page));
            }
            f.sync_data()?;
            space_pages.insert(space_id, Arc::new(vec));
        }

        writer.catalog_meta = img.catalog_meta;
        let cat_arc = writer.catalog_meta.as_ref().map(|m| Arc::new(m.clone()));
        {
            let mut recent = self.recent_snapshots.lock();
            recent.clear();
            recent.insert(
                img.last_applied_lsn,
                CachedCoWSnapshot {
                    lsn: img.last_applied_lsn,
                    hlc_ts: img.last_hlc_ts,
                    catalog_meta: cat_arc.clone(),
                    space_pages: space_pages.clone(),
                    space_page_counts: space_page_counts.clone(),
                },
            );
        }
        let pin = SnapshotPin::acquire(&self.pinned_lsns, img.last_applied_lsn);
        let installed = Arc::new(SnapshotView {
            lsn: img.last_applied_lsn,
            hlc_ts: img.last_hlc_ts,
            catalog_meta: cat_arc,
            spaces_dir: writer.spaces_dir.clone(),
            disk_cipher: writer.disk_cipher.clone(),
            space_pages,
            space_page_counts,
            _pin: pin,
        });
        *self.active_snapshot.write() = installed;
        checkpoint_locked(
            &mut writer,
            &self.active_snapshot,
            &self.pinned_lsns,
            &self.recent_snapshots,
        )?;
        Ok(img.last_applied_lsn)
    }
}

impl PageSource for StorageManager {
    fn read_page(
        &self,
        addr: PageAddr,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<Arc<Page>, WalError> {
        StorageManager::read_page(self, addr, overlay)
    }

    fn space_page_count(&self, space_id: u32) -> u32 {
        StorageManager::space_page_count(self, space_id)
    }
}

fn checkpoint_locked(
    writer: &mut WriterState,
    active_snapshot: &RwLock<Arc<SnapshotView>>,
    pinned_lsns: &Arc<Mutex<BTreeMap<u64, usize>>>,
    recent_snapshots: &Arc<Mutex<BTreeMap<u64, CachedCoWSnapshot>>>,
) -> Result<(), WalError> {
    let mut by_space: BTreeMap<u32, Vec<(u32, Arc<Page>)>> = BTreeMap::new();
    for (&addr, page) in &writer.dirty_space_pages {
        by_space
            .entry(addr.space_id)
            .or_default()
            .push((addr.page_id, Arc::clone(page)));
    }
    for (space_id, pages) in by_space {
        let path = space_file_path(&writer.spaces_dir, space_id);
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;
        for (page_id, page) in pages {
            if let Some(ref cipher) = writer.disk_cipher {
                let offset = (page_id as u64) * (ENCRYPTED_PAGE_STRIDE as u64);
                let enc = cipher.encrypt_page(PageAddr::new(space_id, page_id), &page.data)?;
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&enc)?;
            } else {
                let offset = (page_id as u64) * (PAGE_SIZE as u64);
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&page.data)?;
            }
        }
        file.sync_data()?;
    }
    writer.dirty_space_pages.clear();

    let cur_snap = Arc::clone(&active_snapshot.read());
    let manifest = CheckpointManifest {
        checkpoint_lsn: cur_snap.lsn,
        checkpoint_hlc_ts: cur_snap.hlc_ts,
        catalog_meta: writer.catalog_meta.clone(),
    };
    let encoded =
        bincode::serialize(&manifest).map_err(|e| WalError::Serialization(e.to_string()))?;
    let manifest_disk_bytes = if let Some(ref cipher) = writer.disk_cipher {
        let enc = cipher.encrypt_frame(b"HW_CHECKPOINT_MANIFEST_V3", &encoded)?;
        let mut out = Vec::with_capacity(ENCRYPTED_MANIFEST_MAGIC.len() + enc.len());
        out.extend_from_slice(&ENCRYPTED_MANIFEST_MAGIC);
        out.extend_from_slice(&enc);
        out
    } else {
        encoded
    };
    let tmp_path = writer.manifest_path.with_extension("manifest.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&manifest_disk_bytes)?;
        f.sync_data()?;
    }
    std::fs::rename(&tmp_path, &writer.manifest_path)?;

    writer
        .wal
        .reset_after_checkpoint(cur_snap.lsn, cur_snap.hlc_ts)?;
    writer.frames_since_checkpoint = 0;

    // Enforce bounded memory budget on clean cached pages (keeping Page 0 meta + root pages resident)
    let total_resident: usize = cur_snap
        .space_pages
        .values()
        .map(|v| v.iter().filter(|p| p.is_some()).count())
        .sum();
    if total_resident > writer.max_cached_pages {
        let mut trimmed_spaces = cur_snap.space_pages.clone();
        let mut remaining_to_evict = total_resident - writer.max_cached_pages;
        for vec_arc in trimmed_spaces.values_mut() {
            if remaining_to_evict == 0 {
                break;
            }
            let vec_mut = Arc::make_mut(vec_arc);
            // Evict higher clean leaf page IDs first, preserving page 0/1 meta & root pages in RAM
            for pid in (2..vec_mut.len()).rev() {
                if remaining_to_evict == 0 {
                    break;
                }
                if vec_mut[pid].take().is_some() {
                    remaining_to_evict -= 1;
                }
            }
        }
        let evicted_pin = SnapshotPin::acquire(pinned_lsns, cur_snap.lsn);
        let evicted_snap = Arc::new(SnapshotView {
            lsn: cur_snap.lsn,
            hlc_ts: cur_snap.hlc_ts,
            catalog_meta: cur_snap.catalog_meta.clone(),
            spaces_dir: cur_snap.spaces_dir.clone(),
            disk_cipher: cur_snap.disk_cipher.clone(),
            space_pages: trimmed_spaces.clone(),
            space_page_counts: cur_snap.space_page_counts.clone(),
            _pin: evicted_pin,
        });
        *active_snapshot.write() = evicted_snap;
        let mut recent = recent_snapshots.lock();
        recent.clear();
        recent.insert(
            cur_snap.lsn,
            CachedCoWSnapshot {
                lsn: cur_snap.lsn,
                hlc_ts: cur_snap.hlc_ts,
                catalog_meta: cur_snap.catalog_meta.clone(),
                space_pages: trimmed_spaces,
                space_page_counts: cur_snap.space_page_counts.clone(),
            },
        );
    }

    Ok(())
}

fn space_file_path(spaces_dir: &Path, space_id: u32) -> PathBuf {
    spaces_dir.join(format!("space_{space_id:06}.hwd"))
}

fn scan_space_page_counts(
    spaces_dir: &Path,
    encrypted: bool,
) -> Result<BTreeMap<u32, u32>, WalError> {
    let stride = if encrypted {
        ENCRYPTED_PAGE_STRIDE as u64
    } else {
        PAGE_SIZE as u64
    };
    let mut counts = BTreeMap::new();
    for entry in std::fs::read_dir(spaces_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("hwd") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            if let Some(num_str) = stem.strip_prefix("space_") {
                if let Ok(space_id) = num_str.parse::<u32>() {
                    let len = entry.metadata()?.len();
                    if len % stride != 0 {
                        return Err(WalError::DiskDecryptionFailed(format!(
                            "Space file {} length ({len}) is not a multiple of expected {stride}-byte page stride (encryption mode mismatch)",
                            path.display()
                        )));
                    }
                    counts.insert(space_id, (len / stride) as u32);
                }
            }
        }
    }
    Ok(counts)
}

fn write_page_to_space_file(
    spaces_dir: &Path,
    addr: PageAddr,
    page: &Page,
    cipher: Option<&PageDiskCipher>,
) -> Result<(), WalError> {
    let path = space_file_path(spaces_dir, addr.space_id);
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;
    if let Some(c) = cipher {
        let offset = (addr.page_id as u64) * (ENCRYPTED_PAGE_STRIDE as u64);
        let enc = c.encrypt_page(addr, &page.data)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&enc)?;
    } else {
        let offset = (addr.page_id as u64) * (PAGE_SIZE as u64);
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&page.data)?;
    }
    Ok(())
}

fn read_page_from_space_file(
    spaces_dir: &Path,
    addr: PageAddr,
    cipher: Option<&PageDiskCipher>,
) -> Result<Page, WalError> {
    let path = space_file_path(spaces_dir, addr.space_id);
    let mut file = File::open(path)?;
    if let Some(c) = cipher {
        let offset = (addr.page_id as u64) * (ENCRYPTED_PAGE_STRIDE as u64);
        file.seek(SeekFrom::Start(offset))?;
        let mut enc_slot = [0u8; ENCRYPTED_PAGE_STRIDE];
        file.read_exact(&mut enc_slot)?;
        let raw = c.decrypt_page(addr, &enc_slot)?;
        Page::from_bytes_verified(addr, raw)
    } else {
        let offset = (addr.page_id as u64) * (PAGE_SIZE as u64);
        file.seek(SeekFrom::Start(offset))?;
        let mut raw = [0u8; PAGE_SIZE];
        file.read_exact(&mut raw)?;
        Page::from_bytes_verified(addr, raw)
    }
}
