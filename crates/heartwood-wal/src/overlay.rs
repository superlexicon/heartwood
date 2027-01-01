use std::collections::BTreeMap;

use crate::page::{Page, PageAddr, PageId, PageKind, WalError};

#[derive(Clone)]
struct SavepointSnapshot {
    dirty_pages: BTreeMap<PageAddr, Page>,
    allocated_counts: BTreeMap<u32, u32>,
    catalog_meta: Option<Vec<u8>>,
}

/// In-memory `NO-STEAL` Copy-on-Write transaction buffer with nested `SAVEPOINT` support.
///
/// Uncommitted pages never touch disk or the shared `BufferPool`.
/// If one command inside a Group Commit batch violates a `UNIQUE`, `FOREIGN KEY`, or `ASSERT`
/// constraint, rolling back its `SAVEPOINT` drops its dirty page deltas in memory with zero disk I/O.
pub struct SavepointOverlay {
    dirty_pages: BTreeMap<PageAddr, Page>,
    allocated_counts: BTreeMap<u32, u32>,
    catalog_meta: Option<Vec<u8>>,
    savepoints: Vec<SavepointSnapshot>,
}

impl SavepointOverlay {
    pub fn new(base_allocated_counts: BTreeMap<u32, u32>, base_meta: Option<Vec<u8>>) -> Self {
        Self {
            dirty_pages: BTreeMap::new(),
            allocated_counts: base_allocated_counts,
            catalog_meta: base_meta,
            savepoints: Vec::new(),
        }
    }

    /// Creates a nested savepoint and returns its handle index.
    pub fn savepoint(&mut self) -> usize {
        let idx = self.savepoints.len();
        self.savepoints.push(SavepointSnapshot {
            dirty_pages: self.dirty_pages.clone(),
            allocated_counts: self.allocated_counts.clone(),
            catalog_meta: self.catalog_meta.clone(),
        });
        idx
    }

    /// Releases a savepoint (keeping all mutations made since it was opened).
    pub fn release_savepoint(&mut self, sp: usize) -> Result<(), WalError> {
        if sp >= self.savepoints.len() {
            return Err(WalError::InvalidSavepoint(sp));
        }
        self.savepoints.truncate(sp);
        Ok(())
    }

    /// Rolls back all page allocations, modifications, and catalog changes made since `sp`.
    pub fn rollback_to_savepoint(&mut self, sp: usize) -> Result<(), WalError> {
        if sp >= self.savepoints.len() {
            return Err(WalError::InvalidSavepoint(sp));
        }
        let snap = self.savepoints[sp].clone();
        self.dirty_pages = snap.dirty_pages;
        self.allocated_counts = snap.allocated_counts;
        self.catalog_meta = snap.catalog_meta;
        self.savepoints.truncate(sp);
        Ok(())
    }

    pub fn get_dirty(&self, addr: PageAddr) -> Option<&Page> {
        self.dirty_pages.get(&addr)
    }

    pub fn put_dirty(&mut self, addr: PageAddr, page: Page) {
        let next_count = addr.page_id + 1;
        let entry = self.allocated_counts.entry(addr.space_id).or_insert(0);
        if next_count > *entry {
            *entry = next_count;
        }
        self.dirty_pages.insert(addr, page);
    }

    /// Allocates a brand-new `8 KiB` page at the end of `space_id` within the transaction overlay.
    pub fn allocate_page(&mut self, space_id: u32, kind: PageKind) -> (PageAddr, Page) {
        let next_id: PageId = *self.allocated_counts.get(&space_id).unwrap_or(&0);
        self.allocated_counts.insert(space_id, next_id + 1);
        let addr = PageAddr::new(space_id, next_id);
        let page = Page::new(next_id, kind);
        self.dirty_pages.insert(addr, page.clone());
        (addr, page)
    }

    pub fn space_page_count(&self, space_id: u32) -> u32 {
        *self.allocated_counts.get(&space_id).unwrap_or(&0)
    }

    pub fn set_catalog_meta(&mut self, meta_bytes: Vec<u8>) {
        self.catalog_meta = Some(meta_bytes);
    }

    pub fn catalog_meta(&self) -> Option<&[u8]> {
        self.catalog_meta.as_deref()
    }

    pub fn is_empty(&self) -> bool {
        self.dirty_pages.is_empty() && self.catalog_meta.is_none()
    }

    pub fn into_committed_parts(
        self,
    ) -> (
        BTreeMap<PageAddr, Page>,
        BTreeMap<u32, u32>,
        Option<Vec<u8>>,
    ) {
        (self.dirty_pages, self.allocated_counts, self.catalog_meta)
    }
}
