use crc32fast::Hasher;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PAGE_SIZE: usize = 8192;
pub const PAGE_HEADER_SIZE: usize = 32;
pub const PAGE_MAGIC: [u8; 4] = *b"HWWD";
pub type PageId = u32;
pub const INVALID_PAGE_ID: PageId = u32::MAX;

#[derive(Debug, Error)]
pub enum WalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Page magic mismatch on space={space_id} page={page_id}")]
    BadPageMagic { space_id: u32, page_id: PageId },
    #[error("Page CRC32C checksum mismatch on space={space_id} page={page_id}: expected {expected:#010x}, got {actual:#010x}")]
    PageChecksumMismatch {
        space_id: u32,
        page_id: PageId,
        expected: u32,
        actual: u32,
    },
    #[error("Invalid page kind byte: {0}")]
    InvalidPageKind(u8),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Invalid savepoint index: {0}")]
    InvalidSavepoint(usize),
    #[error("Non-monotonic LSN commit: attempted {attempted}, current is {current}")]
    NonMonotonicLsn { attempted: u64, current: u64 },
    #[error("Disk encryption-at-rest error: {0}")]
    DiskDecryptionFailed(String),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PageKind {
    Free = 0,
    Meta = 1,
    BTreeInternal = 2,
    BTreeLeaf = 3,
    Overflow = 4,
}

impl TryFrom<u8> for PageKind {
    type Error = WalError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Free),
            1 => Ok(Self::Meta),
            2 => Ok(Self::BTreeInternal),
            3 => Ok(Self::BTreeLeaf),
            4 => Ok(Self::Overflow),
            other => Err(WalError::InvalidPageKind(other)),
        }
    }
}

/// Identifies an 8 KiB page across logical B+Tree spaces (tables, indexes, NoSQL collections, event log).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PageAddr {
    pub space_id: u32,
    pub page_id: PageId,
}

impl PageAddr {
    pub const fn new(space_id: u32, page_id: PageId) -> Self {
        Self { space_id, page_id }
    }
}

/// Aligned 8192-byte native slotted-page buffer.
///
/// Header layout (32 bytes):
/// - `[0..4]`   magic (`"RTRS"`)
/// - `[4]`      page_kind (`u8`)
/// - `[5]`      flags (`u8`)
/// - `[6..8]`   slot_count (`u16` LE)
/// - `[8..12]`  crc32c (`u32` LE over `[0..8]` and `[12..8192]`)
/// - `[12..20]` page_lsn (`u64` LE)
/// - `[20..24]` page_id (`u32` LE)
/// - `[24..28]` right_sibling (`u32` LE)
/// - `[28..30]` lower_offset (`u16` LE)
/// - `[30..32]` upper_offset (`u16` LE)
#[repr(align(64))]
#[derive(Clone)]
pub struct Page {
    pub data: [u8; PAGE_SIZE],
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("page_id", &self.page_id())
            .field("kind", &self.kind())
            .field("lsn", &self.page_lsn())
            .field("slots", &self.slot_count())
            .field("lower", &self.lower_offset())
            .field("upper", &self.upper_offset())
            .finish()
    }
}

impl Page {
    pub fn new(page_id: PageId, kind: PageKind) -> Self {
        let mut page = Self {
            data: [0u8; PAGE_SIZE],
        };
        page.data[0..4].copy_from_slice(&PAGE_MAGIC);
        page.data[4] = kind as u8;
        page.data[5] = 0;
        page.set_slot_count(0);
        page.set_page_lsn(0);
        page.set_page_id(page_id);
        page.set_right_sibling(INVALID_PAGE_ID);
        page.set_lower_offset(PAGE_HEADER_SIZE as u16);
        page.set_upper_offset(PAGE_SIZE as u16);
        page.seal(0);
        page
    }

    pub fn from_bytes_verified(addr: PageAddr, raw: [u8; PAGE_SIZE]) -> Result<Self, WalError> {
        let page = Self { data: raw };
        page.verify(addr)?;
        Ok(page)
    }

    pub fn kind(&self) -> Result<PageKind, WalError> {
        PageKind::try_from(self.data[4])
    }

    pub fn set_kind(&mut self, kind: PageKind) {
        self.data[4] = kind as u8;
    }

    pub fn flags(&self) -> u8 {
        self.data[5]
    }

    pub fn set_flags(&mut self, flags: u8) {
        self.data[5] = flags;
    }

    pub fn slot_count(&self) -> u16 {
        u16::from_le_bytes([self.data[6], self.data[7]])
    }

    pub fn set_slot_count(&mut self, count: u16) {
        self.data[6..8].copy_from_slice(&count.to_le_bytes());
    }

    pub fn stored_crc32(&self) -> u32 {
        u32::from_le_bytes([self.data[8], self.data[9], self.data[10], self.data[11]])
    }

    pub fn page_lsn(&self) -> u64 {
        u64::from_le_bytes(self.data[12..20].try_into().unwrap())
    }

    pub fn set_page_lsn(&mut self, lsn: u64) {
        self.data[12..20].copy_from_slice(&lsn.to_le_bytes());
    }

    pub fn page_id(&self) -> PageId {
        u32::from_le_bytes(self.data[20..24].try_into().unwrap())
    }

    pub fn set_page_id(&mut self, page_id: PageId) {
        self.data[20..24].copy_from_slice(&page_id.to_le_bytes());
    }

    pub fn right_sibling(&self) -> PageId {
        u32::from_le_bytes(self.data[24..28].try_into().unwrap())
    }

    pub fn set_right_sibling(&mut self, sibling: PageId) {
        self.data[24..28].copy_from_slice(&sibling.to_le_bytes());
    }

    pub fn lower_offset(&self) -> u16 {
        u16::from_le_bytes([self.data[28], self.data[29]])
    }

    pub fn set_lower_offset(&mut self, offset: u16) {
        self.data[28..30].copy_from_slice(&offset.to_le_bytes());
    }

    pub fn upper_offset(&self) -> u16 {
        u16::from_le_bytes([self.data[30], self.data[31]])
    }

    pub fn set_upper_offset(&mut self, offset: u16) {
        self.data[30..32].copy_from_slice(&offset.to_le_bytes());
    }

    pub fn free_space(&self) -> usize {
        self.upper_offset().saturating_sub(self.lower_offset()) as usize
    }

    pub fn compute_crc32(&self) -> u32 {
        let mut hasher = Hasher::new();
        hasher.update(&self.data[0..8]);
        hasher.update(&self.data[12..PAGE_SIZE]);
        hasher.finalize()
    }

    pub fn seal(&mut self, lsn: u64) {
        self.set_page_lsn(lsn);
        let crc = self.compute_crc32();
        self.data[8..12].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn verify(&self, addr: PageAddr) -> Result<(), WalError> {
        if self.data[0..4] != PAGE_MAGIC {
            return Err(WalError::BadPageMagic {
                space_id: addr.space_id,
                page_id: addr.page_id,
            });
        }
        let _ = self.kind()?;
        let expected = self.stored_crc32();
        let actual = self.compute_crc32();
        if expected != actual {
            return Err(WalError::PageChecksumMismatch {
                space_id: addr.space_id,
                page_id: addr.page_id,
                expected,
                actual,
            });
        }
        Ok(())
    }
}
