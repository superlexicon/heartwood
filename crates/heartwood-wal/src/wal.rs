use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cipher::PageDiskCipher;
use crate::page::{PAGE_SIZE, Page, PageAddr, WalError};

const WAL_FILE_MAGIC: [u8; 8] = *b"RTRSWAL1";
const WAL_ENCRYPTED_FILE_MAGIC: [u8; 8] = *b"RTRSWALE";
const FRAME_MAGIC: [u8; 4] = *b"WALF";
const ENCRYPTED_FRAME_MAGIC: [u8; 4] = *b"WALE";

/// Result of scanning and verifying the Redo-Only WAL on startup after normal shutdown or power loss.
#[derive(Debug)]
pub struct RecoveredWalState {
    pub last_applied_lsn: u64,
    pub last_hlc_ts: u64,
    pub latest_catalog_meta: Option<Vec<u8>>,
    pub replayed_pages: BTreeMap<PageAddr, Page>,
    pub valid_frames: usize,
    pub truncated_torn_tail_bytes: u64,
}

/// Append-only, rolling-BLAKE3 checksummed Redo-Only Write-Ahead Log.
///
/// Frame wire format:
/// - `[0..4]`   `FRAME_MAGIC` (`"WALF"`)
/// - `[4..12]`  `lsn: u64` LE
/// - `[12..20]` `hlc_ts: u64` LE
/// - `[20..24]` `page_count: u32` LE
/// - `[24..28]` `meta_len: u32` LE
/// - `[28..28+meta_len]` optional catalog metadata snapshot bytes
/// - `page_count` entries of:
///     - `space_id: u32` LE
///     - `page_id: u32` LE
///     - `page_bytes: [u8; 8192]` (each independently carrying its own CRC32C header)
/// - `[..32]`   `rolling_blake3: [u8; 32]` = `BLAKE3(prev_chain_hash || frame_payload_bytes)`
pub struct RedoWal {
    path: PathBuf,
    file: File,
    chain_hash: [u8; 32],
    last_lsn: u64,
    last_hlc_ts: u64,
    cipher: Option<Arc<PageDiskCipher>>,
}

impl RedoWal {
    pub fn open_and_recover(
        path: impl AsRef<Path>,
        checkpoint_lsn: u64,
        checkpoint_hlc_ts: u64,
    ) -> Result<(Self, RecoveredWalState), WalError> {
        Self::open_and_recover_with_cipher(path, checkpoint_lsn, checkpoint_hlc_ts, None)
    }

    pub fn open_and_recover_with_cipher(
        path: impl AsRef<Path>,
        checkpoint_lsn: u64,
        checkpoint_hlc_ts: u64,
        cipher: Option<Arc<PageDiskCipher>>,
    ) -> Result<(Self, RecoveredWalState), WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let encrypted = cipher.is_some();
        let expected_file_magic = if encrypted {
            WAL_ENCRYPTED_FILE_MAGIC
        } else {
            WAL_FILE_MAGIC
        };

        let exists = path.exists() && std::fs::metadata(&path)?.len() > 0;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;

        let mut chain_hash = initial_chain_hash(checkpoint_lsn, encrypted);
        let mut last_lsn = checkpoint_lsn;
        let mut last_hlc_ts = checkpoint_hlc_ts;
        let mut latest_catalog_meta = None;
        let mut replayed_pages = BTreeMap::new();
        let mut valid_frames = 0usize;
        let mut truncated_torn_tail_bytes = 0u64;

        if !exists {
            write_wal_header(&mut file, checkpoint_lsn, checkpoint_hlc_ts, encrypted)?;
            file.sync_all()?;
        } else {
            file.seek(SeekFrom::Start(0))?;
            let file_len = file.metadata()?.len();
            let mut header = [0u8; 24];
            if file_len < 24 {
                // Torn header during initial creation; reset cleanly to checkpoint.
                file.set_len(0)?;
                write_wal_header(&mut file, checkpoint_lsn, checkpoint_hlc_ts, encrypted)?;
                file.sync_all()?;
                truncated_torn_tail_bytes = file_len;
            } else {
                file.read_exact(&mut header)?;
                if header[0..8] != expected_file_magic {
                    if header[0..8] == WAL_ENCRYPTED_FILE_MAGIC || header[0..8] == WAL_FILE_MAGIC {
                        return Err(WalError::DiskDecryptionFailed(
                            "Redo WAL encryption mode mismatch (attempted to open encrypted WAL without key or plaintext WAL with key)"
                                .into(),
                        ));
                    }
                    return Err(WalError::Serialization("Corrupt WAL file header magic".into()));
                }
                let header_lsn = u64::from_le_bytes(header[8..16].try_into().unwrap());
                let header_hlc = u64::from_le_bytes(header[16..24].try_into().unwrap());
                chain_hash = initial_chain_hash(header_lsn, encrypted);
                last_lsn = header_lsn.max(checkpoint_lsn);
                last_hlc_ts = header_hlc.max(checkpoint_hlc_ts);

                let expected_frame_magic = if encrypted {
                    ENCRYPTED_FRAME_MAGIC
                } else {
                    FRAME_MAGIC
                };

                let mut valid_offset = 24u64;
                loop {
                    if valid_offset == file_len {
                        break;
                    }
                    file.seek(SeekFrom::Start(valid_offset))?;

                    let mut fixed_hdr = [0u8; 28];
                    if file_len - valid_offset < 28 + 32 {
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }
                    if file.read_exact(&mut fixed_hdr).is_err()
                        || fixed_hdr[0..4] != expected_frame_magic
                    {
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    let frame_lsn = u64::from_le_bytes(fixed_hdr[4..12].try_into().unwrap());
                    let frame_hlc = u64::from_le_bytes(fixed_hdr[12..20].try_into().unwrap());
                    let page_count = u32::from_le_bytes(fixed_hdr[20..24].try_into().unwrap()) as u64;
                    let len_field = u32::from_le_bytes(fixed_hdr[24..28].try_into().unwrap()) as u64;

                    let body_bytes_len = if encrypted {
                        len_field
                    } else {
                        len_field.saturating_add(page_count.saturating_mul((8 + PAGE_SIZE) as u64))
                    };
                    let total_frame_len = 28u64
                        .saturating_add(body_bytes_len)
                        .saturating_add(32);

                    if valid_offset.saturating_add(total_frame_len) > file_len {
                        // Power loss mid-frame! Truncate torn tail cleanly.
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    let mut body = vec![0u8; body_bytes_len as usize];
                    if file.read_exact(&mut body).is_err() {
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    let mut stored_blake3 = [0u8; 32];
                    if file.read_exact(&mut stored_blake3).is_err() {
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    let mut hasher = blake3::Hasher::new();
                    hasher.update(&chain_hash);
                    hasher.update(&fixed_hdr);
                    hasher.update(&body);
                    let computed_blake3 = *hasher.finalize().as_bytes();

                    if computed_blake3 != stored_blake3 {
                        // Checksum mismatch on uncommitted/corrupt tail frame; truncate at valid_offset.
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    // Rolling BLAKE3 confirmed complete committed frame: decrypt inner payload if `WALE`!
                    let (plain_body, meta_end) = if let Some(ref c) = cipher {
                        let aad = wal_frame_aad(frame_lsn, frame_hlc, page_count as u32);
                        let decrypted = c.decrypt_frame(&aad, &body)?;
                        if decrypted.len() < 4 {
                            return Err(WalError::DiskDecryptionFailed(
                                "Decrypted WAL frame missing meta_len header".into(),
                            ));
                        }
                        let m_len =
                            u32::from_le_bytes(decrypted[0..4].try_into().unwrap()) as usize;
                        let expected_plain_len =
                            4usize + m_len + (page_count as usize) * (8 + PAGE_SIZE);
                        if decrypted.len() != expected_plain_len {
                            return Err(WalError::DiskDecryptionFailed(
                                "Decrypted WAL frame length mismatch".into(),
                            ));
                        }
                        (decrypted[4..].to_vec(), m_len)
                    } else {
                        (body, len_field as usize)
                    };

                    // Parse and verify every 8 KiB page's individual CRC32C checksum as well.
                    let frame_meta = if meta_end > 0 {
                        Some(plain_body[0..meta_end].to_vec())
                    } else {
                        None
                    };

                    let mut cursor = meta_end;
                    let mut frame_pages = Vec::with_capacity(page_count as usize);
                    let mut page_corrupt = false;
                    for _ in 0..page_count {
                        let space_id = u32::from_le_bytes(
                            plain_body[cursor..cursor + 4].try_into().unwrap(),
                        );
                        let page_id = u32::from_le_bytes(
                            plain_body[cursor + 4..cursor + 8].try_into().unwrap(),
                        );
                        cursor += 8;
                        let mut raw_page = [0u8; PAGE_SIZE];
                        raw_page.copy_from_slice(&plain_body[cursor..cursor + PAGE_SIZE]);
                        cursor += PAGE_SIZE;

                        let addr = PageAddr::new(space_id, page_id);
                        match Page::from_bytes_verified(addr, raw_page) {
                            Ok(page) => frame_pages.push((addr, page)),
                            Err(_) => {
                                page_corrupt = true;
                                break;
                            }
                        }
                    }

                    if page_corrupt {
                        truncated_torn_tail_bytes = file_len - valid_offset;
                        break;
                    }

                    // Frame verified end-to-end!
                    chain_hash = computed_blake3;
                    if frame_lsn > last_lsn {
                        last_lsn = frame_lsn;
                        last_hlc_ts = frame_hlc;
                    }
                    if let Some(m) = frame_meta {
                        latest_catalog_meta = Some(m);
                    }
                    for (addr, page) in frame_pages {
                        replayed_pages.insert(addr, page);
                    }
                    valid_frames += 1;
                    valid_offset += total_frame_len;
                }

                if truncated_torn_tail_bytes > 0 {
                    tracing::warn!(
                        truncated_torn_tail_bytes,
                        valid_offset,
                        "Truncated torn/uncommitted tail frame from Redo WAL during crash recovery"
                    );
                    file.set_len(valid_offset)?;
                    file.sync_all()?;
                }
                file.seek(SeekFrom::End(0))?;
            }
        }

        let wal = Self {
            path,
            file,
            chain_hash,
            last_lsn,
            last_hlc_ts,
            cipher,
        };
        let state = RecoveredWalState {
            last_applied_lsn: last_lsn,
            last_hlc_ts,
            latest_catalog_meta,
            replayed_pages,
            valid_frames,
            truncated_torn_tail_bytes,
        };
        Ok((wal, state))
    }

    /// Appends an atomic Redo-Only commit frame and forces hardware persistence (`sync_data` / `F_FULLFSYNC`).
    pub fn append_commit_frame(
        &mut self,
        lsn: u64,
        hlc_ts: u64,
        dirty_pages: &mut BTreeMap<PageAddr, Page>,
        catalog_meta: Option<&[u8]>,
    ) -> Result<(), WalError> {
        self.append_commit_frame_with_sync(lsn, hlc_ts, dirty_pages, catalog_meta, true)
    }

    /// Appends an atomic Redo-Only commit frame, optionally deferring hardware disk flush when
    /// an upstream durable consensus log (`RaftLogStore`) has already synced the command batch.
    pub fn append_commit_frame_with_sync(
        &mut self,
        lsn: u64,
        hlc_ts: u64,
        dirty_pages: &mut BTreeMap<PageAddr, Page>,
        catalog_meta: Option<&[u8]>,
        sync_disk: bool,
    ) -> Result<(), WalError> {
        if lsn <= self.last_lsn {
            return Err(WalError::NonMonotonicLsn {
                attempted: lsn,
                current: self.last_lsn,
            });
        }

        let meta_bytes = catalog_meta.unwrap_or(&[]);
        let page_count = dirty_pages.len() as u32;
        let meta_len = meta_bytes.len() as u32;

        let frame_buf = if let Some(ref cipher) = self.cipher {
            let mut inner_plain =
                Vec::with_capacity(4 + meta_bytes.len() + (dirty_pages.len() * (8 + PAGE_SIZE)));
            inner_plain.extend_from_slice(&meta_len.to_le_bytes());
            inner_plain.extend_from_slice(meta_bytes);
            for (addr, page) in dirty_pages.iter_mut() {
                page.seal(lsn);
                inner_plain.extend_from_slice(&addr.space_id.to_le_bytes());
                inner_plain.extend_from_slice(&addr.page_id.to_le_bytes());
                inner_plain.extend_from_slice(&page.data);
            }
            let aad = wal_frame_aad(lsn, hlc_ts, page_count);
            let enc_body = cipher.encrypt_frame(&aad, &inner_plain)?;
            let enc_len = enc_body.len() as u32;

            let mut fixed_hdr = [0u8; 28];
            fixed_hdr[0..4].copy_from_slice(&ENCRYPTED_FRAME_MAGIC);
            fixed_hdr[4..12].copy_from_slice(&lsn.to_le_bytes());
            fixed_hdr[12..20].copy_from_slice(&hlc_ts.to_le_bytes());
            fixed_hdr[20..24].copy_from_slice(&page_count.to_le_bytes());
            fixed_hdr[24..28].copy_from_slice(&enc_len.to_le_bytes());

            let mut buf = Vec::with_capacity(28 + enc_body.len() + 32);
            buf.extend_from_slice(&fixed_hdr);
            buf.extend_from_slice(&enc_body);
            buf
        } else {
            let mut fixed_hdr = [0u8; 28];
            fixed_hdr[0..4].copy_from_slice(&FRAME_MAGIC);
            fixed_hdr[4..12].copy_from_slice(&lsn.to_le_bytes());
            fixed_hdr[12..20].copy_from_slice(&hlc_ts.to_le_bytes());
            fixed_hdr[20..24].copy_from_slice(&page_count.to_le_bytes());
            fixed_hdr[24..28].copy_from_slice(&meta_len.to_le_bytes());

            let total_len = 28 + meta_bytes.len() + (dirty_pages.len() * (8 + PAGE_SIZE)) + 32;
            let mut buf = Vec::with_capacity(total_len);
            buf.extend_from_slice(&fixed_hdr);
            buf.extend_from_slice(meta_bytes);

            for (addr, page) in dirty_pages.iter_mut() {
                page.seal(lsn);
                buf.extend_from_slice(&addr.space_id.to_le_bytes());
                buf.extend_from_slice(&addr.page_id.to_le_bytes());
                buf.extend_from_slice(&page.data);
            }
            buf
        };
        let mut frame_buf = frame_buf;

        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.chain_hash);
        hasher.update(&frame_buf);
        let next_chain_hash = *hasher.finalize().as_bytes();
        frame_buf.extend_from_slice(&next_chain_hash);

        self.file.write_all(&frame_buf)?;
        if sync_disk {
            self.file.sync_data()?;
        }

        self.chain_hash = next_chain_hash;
        self.last_lsn = lsn;
        self.last_hlc_ts = hlc_ts;
        Ok(())
    }

    pub fn sync_now(&mut self) -> Result<(), WalError> {
        self.file.sync_data()?;
        Ok(())
    }

    /// Resets the WAL after all pages up to `checkpoint_lsn` have been durably flushed to `.hwd` files.
    pub fn reset_after_checkpoint(&mut self, checkpoint_lsn: u64, checkpoint_hlc_ts: u64) -> Result<(), WalError> {
        let encrypted = self.cipher.is_some();
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        write_wal_header(&mut self.file, checkpoint_lsn, checkpoint_hlc_ts, encrypted)?;
        self.file.sync_all()?;
        self.chain_hash = initial_chain_hash(checkpoint_lsn, encrypted);
        self.last_lsn = checkpoint_lsn;
        self.last_hlc_ts = checkpoint_hlc_ts;
        Ok(())
    }

    /// Atomically swaps the WAL cipher and resets the header during live zero-downtime disk DEK rotation.
    pub fn set_cipher_and_reset(
        &mut self,
        cipher: Option<Arc<PageDiskCipher>>,
        checkpoint_lsn: u64,
        checkpoint_hlc_ts: u64,
    ) -> Result<(), WalError> {
        self.cipher = cipher;
        self.reset_after_checkpoint(checkpoint_lsn, checkpoint_hlc_ts)
    }

    pub fn last_lsn(&self) -> u64 {
        self.last_lsn
    }

    pub fn last_hlc_ts(&self) -> u64 {
        self.last_hlc_ts
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn initial_chain_hash(checkpoint_lsn: u64, encrypted: bool) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    if encrypted {
        hasher.update(&WAL_ENCRYPTED_FILE_MAGIC);
    } else {
        hasher.update(&WAL_FILE_MAGIC);
    }
    hasher.update(&checkpoint_lsn.to_le_bytes());
    *hasher.finalize().as_bytes()
}

fn write_wal_header(
    file: &mut File,
    checkpoint_lsn: u64,
    checkpoint_hlc_ts: u64,
    encrypted: bool,
) -> Result<(), WalError> {
    let mut hdr = [0u8; 24];
    if encrypted {
        hdr[0..8].copy_from_slice(&WAL_ENCRYPTED_FILE_MAGIC);
    } else {
        hdr[0..8].copy_from_slice(&WAL_FILE_MAGIC);
    }
    hdr[8..16].copy_from_slice(&checkpoint_lsn.to_le_bytes());
    hdr[16..24].copy_from_slice(&checkpoint_hlc_ts.to_le_bytes());
    file.write_all(&hdr)?;
    Ok(())
}

fn wal_frame_aad(lsn: u64, hlc_ts: u64, page_count: u32) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[0..16].copy_from_slice(b"HW_WAL_FRAME_V3:");
    aad[16..24].copy_from_slice(&lsn.to_le_bytes());
    aad[24..32].copy_from_slice(&hlc_ts.to_le_bytes());
    aad[32..36].copy_from_slice(&page_count.to_le_bytes());
    aad
}
