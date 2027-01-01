use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ring::rand::{SecureRandom, SystemRandom};

use crate::memlock::{LockedSecret32, harden_process_memory};
use crate::page::{PAGE_SIZE, PageAddr, WalError};

pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
/// On-disk slot stride for an encrypted 8 KiB B+Tree page (`12` nonce + `8,192` ciphertext + `16` Poly1305 tag = `8,220` bytes).
pub const ENCRYPTED_PAGE_STRIDE: usize = AEAD_NONCE_LEN + PAGE_SIZE + AEAD_TAG_LEN;
pub const ENCRYPTED_MANIFEST_MAGIC: [u8; 8] = *b"HWCKENC1";

/// Per-node `ChaCha20-Poly1305` AEAD disk cipher encrypting `.hwd` B+Tree space pages,
/// `redo.wal` commit frames, and `checkpoint.manifest` metadata at rest.
///
/// The resting 32-byte DEK lives exclusively inside an isolated `mlock`ed, volatile-zeroizing
/// `LockedSecret32` page rather than keeping an expanded key schedule in unlocked heap memory.
pub struct PageDiskCipher {
    dek: LockedSecret32,
    rng: SystemRandom,
    nonce_counter: AtomicU64,
}

impl PageDiskCipher {
    pub fn new(mut dek: [u8; 32]) -> Self {
        harden_process_memory();
        let locked = LockedSecret32::from_mut_and_wipe(&mut dek);
        Self {
            dek: locked,
            rng: SystemRandom::new(),
            nonce_counter: AtomicU64::new(1),
        }
    }

    /// Derives a 32-byte `ChaCha20-Poly1305` disk encryption key from arbitrary secret material via keyed `BLAKE3`.
    pub fn from_passphrase(secret: &[u8]) -> Self {
        let key = blake3::derive_key("heartwood-v3-storage-at-rest-chacha20poly1305", secret);
        Self::new(key)
    }

    #[inline]
    fn aead(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(self.dek.as_bytes()))
    }

    fn next_nonce(&self) -> Result<[u8; AEAD_NONCE_LEN], WalError> {
        let mut rand_prefix = [0u8; 4];
        self.rng.fill(&mut rand_prefix).map_err(|_| {
            WalError::DiskDecryptionFailed("OS CSPRNG failed generating AEAD nonce".into())
        })?;
        let seq = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[0..4].copy_from_slice(&rand_prefix);
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());
        Ok(nonce)
    }

    pub fn encrypt_page(
        &self,
        addr: PageAddr,
        plaintext_page: &[u8; PAGE_SIZE],
    ) -> Result<[u8; ENCRYPTED_PAGE_STRIDE], WalError> {
        let aad = page_aad(addr);
        let nonce_bytes = self.next_nonce()?;
        let ciphertext = self
            .aead()
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext_page,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                WalError::DiskDecryptionFailed(format!(
                    "AEAD page encryption failed for space={} page={}",
                    addr.space_id, addr.page_id
                ))
            })?;
        let mut out = [0u8; ENCRYPTED_PAGE_STRIDE];
        out[0..AEAD_NONCE_LEN].copy_from_slice(&nonce_bytes);
        out[AEAD_NONCE_LEN..].copy_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt_page(
        &self,
        addr: PageAddr,
        encrypted_slot: &[u8; ENCRYPTED_PAGE_STRIDE],
    ) -> Result<[u8; PAGE_SIZE], WalError> {
        let aad = page_aad(addr);
        let nonce = Nonce::from_slice(&encrypted_slot[0..AEAD_NONCE_LEN]);
        let plaintext = self
            .aead()
            .decrypt(
                nonce,
                Payload {
                    msg: &encrypted_slot[AEAD_NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                WalError::DiskDecryptionFailed(format!(
                    "ChaCha20-Poly1305 authentication failed on space={} page={} (wrong disk DEK or tampered page)",
                    addr.space_id, addr.page_id
                ))
            })?;
        let mut out = [0u8; PAGE_SIZE];
        out.copy_from_slice(&plaintext);
        Ok(out)
    }

    pub fn encrypt_frame(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, WalError> {
        let nonce_bytes = self.next_nonce()?;
        let ciphertext = self
            .aead()
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| WalError::DiskDecryptionFailed("AEAD WAL/manifest encryption failed".into()))?;
        let mut out = Vec::with_capacity(AEAD_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt_frame(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, WalError> {
        if envelope.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
            return Err(WalError::DiskDecryptionFailed(
                "Encrypted frame shorter than ChaCha20-Poly1305 header+tag".into(),
            ));
        }
        let nonce = Nonce::from_slice(&envelope[0..AEAD_NONCE_LEN]);
        self.aead()
            .decrypt(
                nonce,
                Payload {
                    msg: &envelope[AEAD_NONCE_LEN..],
                    aad,
                },
            )
            .map_err(|_| {
                WalError::DiskDecryptionFailed(
                    "ChaCha20-Poly1305 authentication failed on WAL/manifest (wrong disk DEK or tampered file)"
                        .into(),
                )
            })
    }
}

fn page_aad(addr: PageAddr) -> [u8; 19] {
    let mut aad = [0u8; 19];
    aad[0..11].copy_from_slice(b"HW_PAGE_V3:");
    aad[11..15].copy_from_slice(&addr.space_id.to_le_bytes());
    aad[15..19].copy_from_slice(&addr.page_id.to_le_bytes());
    aad
}
