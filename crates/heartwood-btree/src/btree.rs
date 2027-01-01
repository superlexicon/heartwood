use heartwood_wal::{
    INVALID_PAGE_ID, PAGE_HEADER_SIZE, PAGE_SIZE, Page, PageAddr, PageId, PageKind, PageSource,
    SavepointOverlay,
};

use crate::slotted::SlottedPage;
use crate::value::BTreeError;

const MAX_KEY_SIZE: usize = 1536;
const INLINE_VALUE_THRESHOLD: usize = 2048;
const OVERFLOW_POINTER_MAGIC: [u8; 4] = *b"OVFL";
const OVERFLOW_CHUNK_CAPACITY: usize = PAGE_SIZE - PAGE_HEADER_SIZE - 8;

/// Multi-level disk-backed `8 KiB` Slotted-Page B+Tree.
///
/// - Page `0` of `space_id` is a `PageKind::Meta` header storing `(root_page_id: u32, entry_count: u64)`.
/// - Internal pages store `leftmost_child` in `page.right_sibling()` and sorted `(sep_key, right_child_u32)` slots.
/// - Leaf pages store sorted `(key, inline_tuple_or_overflow_ptr)` slots and chain rightward via `page.right_sibling()`.
#[derive(Debug, Clone, Copy)]
pub struct BPlusTree {
    space_id: u32,
}

enum InsertSplit {
    None,
    Split {
        sep_key: Vec<u8>,
        right_page_id: PageId,
    },
}

impl BPlusTree {
    pub const fn new(space_id: u32) -> Self {
        Self { space_id }
    }

    pub const fn space_id(&self) -> u32 {
        self.space_id
    }

    /// Initializes Page 0 (`Meta`) and Page 1 (`BTreeLeaf` root) if the space does not exist yet.
    pub fn ensure_initialized(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
    ) -> Result<(), BTreeError> {
        if overlay.space_page_count(self.space_id) > 0
            || storage.space_page_count(self.space_id) > 0
        {
            return Ok(());
        }
        let (meta_addr, mut meta_page) = overlay.allocate_page(self.space_id, PageKind::Meta);
        let (root_addr, root_page) = overlay.allocate_page(self.space_id, PageKind::BTreeLeaf);
        debug_assert_eq!(meta_addr.page_id, 0);
        debug_assert_eq!(root_addr.page_id, 1);

        write_meta(&mut meta_page, root_addr.page_id, 0);
        overlay.put_dirty(meta_addr, meta_page);
        overlay.put_dirty(root_addr, root_page);
        Ok(())
    }

    pub fn entry_count(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<u64, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(0);
        }
        let meta = storage.read_page(PageAddr::new(self.space_id, 0), overlay)?;
        Ok(read_meta(&meta).1)
    }

    pub fn get(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, BTreeError> {
        self.get_with(storage, overlay, key, |slice| Ok::<Vec<u8>, BTreeError>(slice.to_vec()))
    }

    /// Zero-copy point lookup: invokes `f` directly on the borrowed `&[u8]` slot inside `Arc<Page>`
    /// whenever the value is inline (`<= 2 KiB`), allocating only if chained across `Overflow` pages.
    pub fn get_with<E, R>(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R, E>,
    ) -> Result<Option<R>, E>
    where
        E: From<BTreeError>,
    {
        if !self.is_initialized(storage, overlay) {
            return Ok(None);
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let leaf_id = self.descend_to_leaf(storage, overlay, root_id, key)?;
        let leaf = storage
            .read_page(PageAddr::new(self.space_id, leaf_id), overlay)
            .map_err(BTreeError::from)?;
        match SlottedPage::binary_search_key(&leaf, key) {
            Ok(slot_idx) => {
                let (_, raw_val) = SlottedPage::cell_at(&leaf, slot_idx);
                if raw_val.len() == 16 && raw_val[0..4] == OVERFLOW_POINTER_MAGIC {
                    let owned = self.resolve_value(storage, overlay, raw_val)?;
                    Ok(Some(f(&owned)?))
                } else {
                    Ok(Some(f(raw_val)?))
                }
            }
            Err(_) => Ok(None),
        }
    }

    /// Inserts or updates `(key, value)` inside the `NO-STEAL` `SavepointOverlay`.
    /// When `allow_overwrite == false`, returns `Err(BTreeError::DuplicateKey)` if `key` already exists.
    pub fn insert(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        key: &[u8],
        value: &[u8],
        allow_overwrite: bool,
    ) -> Result<Option<Vec<u8>>, BTreeError> {
        if key.len() > MAX_KEY_SIZE {
            return Err(BTreeError::KeyTooLarge {
                space_id: self.space_id,
                size: key.len(),
            });
        }
        self.ensure_initialized(storage, overlay)?;

        let encoded_val = self.prepare_inline_or_overflow(storage, overlay, value)?;
        let (root_id, count) = self.read_meta_info(storage, Some(overlay))?;

        let mut prev_val = None;
        let split = self.insert_recursive(
            storage,
            overlay,
            root_id,
            key,
            &encoded_val,
            allow_overwrite,
            &mut prev_val,
        )?;

        let mut new_root_id = root_id;
        if let InsertSplit::Split {
            sep_key,
            right_page_id,
        } = split
        {
            let (new_root_addr, mut new_root_page) =
                self.alloc_or_reuse_page(storage, overlay, PageKind::BTreeInternal)?;
            new_root_page.set_right_sibling(root_id); // leftmost_child
            let ok = SlottedPage::try_insert_at(
                &mut new_root_page,
                0,
                &sep_key,
                &right_page_id.to_le_bytes(),
            );
            debug_assert!(ok);
            overlay.put_dirty(new_root_addr, new_root_page);
            new_root_id = new_root_addr.page_id;
        }

        let new_count = if prev_val.is_none() { count + 1 } else { count };
        if new_root_id != root_id || new_count != count {
            let meta_addr = PageAddr::new(self.space_id, 0);
            let mut meta_page = (*storage.read_page(meta_addr, Some(overlay))?).clone();
            write_meta(&mut meta_page, new_root_id, new_count);
            overlay.put_dirty(meta_addr, meta_page);
        }

        Ok(prev_val)
    }

    pub fn free_page_count(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<u32, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(0);
        }
        let meta = storage.read_page(PageAddr::new(self.space_id, 0), overlay)?;
        Ok(read_free_meta(&meta).1)
    }

    pub fn delete(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, BTreeError> {
        if !self.is_initialized(storage, Some(overlay)) {
            return Ok(None);
        }
        let (mut root_id, count) = self.read_meta_info(storage, Some(overlay))?;
        let (leaf_id, ancestors) =
            self.descend_to_leaf_with_path(storage, Some(overlay), root_id, key)?;
        let leaf_addr = PageAddr::new(self.space_id, leaf_id);
        let mut leaf = (*storage.read_page(leaf_addr, Some(overlay))?).clone();

        match SlottedPage::binary_search_key(&leaf, key) {
            Ok(slot_idx) => {
                let (_, raw_old) = SlottedPage::remove_at(&mut leaf, slot_idx);
                let resolved = self.resolve_value(storage, Some(overlay), &raw_old)?;
                let remaining_slots = SlottedPage::slot_count(&leaf);
                let empty_right_sib = leaf.right_sibling();
                overlay.put_dirty(leaf_addr, leaf);

                // Reclaim chained overflow pages immediately onto the space freelist!
                self.free_overflow_chain(storage, overlay, &raw_old)?;

                // Reclaim empty non-root leaf page onto the space freelist!
                if remaining_slots == 0 && !ancestors.is_empty() {
                    self.try_unlink_empty_leaf(
                        storage,
                        overlay,
                        &mut root_id,
                        &ancestors,
                        leaf_id,
                        empty_right_sib,
                    )?;
                }

                let meta_addr = PageAddr::new(self.space_id, 0);
                let mut meta_page = (*storage.read_page(meta_addr, Some(overlay))?).clone();
                write_meta(&mut meta_page, root_id, count.saturating_sub(1));
                overlay.put_dirty(meta_addr, meta_page);

                Ok(Some(resolved))
            }
            Err(_) => Ok(None),
        }
    }

    /// Ordered forward range scan across leaf `right_sibling` links.
    pub fn range_scan(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        start_inclusive: Option<&[u8]>,
        end_inclusive: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, BTreeError> {
        self.range_scan_limit(storage, overlay, start_inclusive, end_inclusive, None)
    }

    /// Ordered forward range scan across leaf `right_sibling` links with an optional item cap (`O(limit)` leaf reads).
    pub fn range_scan_limit(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        start_inclusive: Option<&[u8]>,
        end_inclusive: Option<&[u8]>,
        limit: Option<usize>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, BTreeError> {
        if limit == Some(0) || !self.is_initialized(storage, overlay) {
            return Ok(Vec::new());
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = match start_inclusive {
            Some(start_key) => self.descend_to_leaf(storage, overlay, root_id, start_key)?,
            None => self.leftmost_leaf(storage, overlay, root_id)?,
        };

        let mut results = Vec::new();
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage.read_page(PageAddr::new(self.space_id, leaf_id), overlay)?;
            let count = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match start_inclusive {
                    Some(k) => match SlottedPage::binary_search_key(&leaf, k) {
                        Ok(idx) | Err(idx) => idx,
                    },
                    None => 0,
                }
            } else {
                0
            };

            for idx in start_slot..count {
                let (k, raw_val) = SlottedPage::cell_at(&leaf, idx);
                if let Some(end_key) = end_inclusive {
                    if k > end_key {
                        return Ok(results);
                    }
                }
                let val = self.resolve_value(storage, overlay, raw_val)?;
                results.push((k.to_vec(), val));
                if let Some(max_items) = limit {
                    if results.len() >= max_items {
                        return Ok(results);
                    }
                }
            }

            leaf_id = leaf.right_sibling();
        }

        Ok(results)
    }

    /// Returns the total live key count stored in the B+Tree metadata header in $O(1)$ (`1` page read).
    pub fn total_count(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<u64, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(0);
        }
        let (_, count) = self.read_meta_info(storage, overlay)?;
        Ok(count)
    }

    /// Zero-allocation index-only prefix key count (`SELECT COUNT(*) FROM t WHERE idx_col = $1`).
    /// Walks matching leaf slots directly without copying keys, resolving values, or touching base tuples.
    pub fn count_prefix(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        prefix: &[u8],
    ) -> Result<u64, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(0);
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = self.descend_to_leaf(storage, overlay, root_id, prefix)?;
        let mut total = 0u64;
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage.read_page(PageAddr::new(self.space_id, leaf_id), overlay)?;
            let slot_cnt = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match SlottedPage::binary_search_key(&leaf, prefix) {
                    Ok(idx) | Err(idx) => idx,
                }
            } else {
                0
            };

            for idx in start_slot..slot_cnt {
                let (k, _) = SlottedPage::cell_at(&leaf, idx);
                if !k.starts_with(prefix) {
                    return Ok(total);
                }
                total += 1;
            }
            leaf_id = leaf.right_sibling();
        }
        Ok(total)
    }

    /// Scans values (e.g. base-table `pk_bytes`) for all composite keys starting with `prefix`,
    /// stopping immediately past the prefix without cloning composite index keys.
    pub fn scan_prefix_values(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        prefix: &[u8],
    ) -> Result<Vec<Vec<u8>>, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(Vec::new());
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = self.descend_to_leaf(storage, overlay, root_id, prefix)?;
        let mut out = Vec::new();
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage.read_page(PageAddr::new(self.space_id, leaf_id), overlay)?;
            let slot_cnt = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match SlottedPage::binary_search_key(&leaf, prefix) {
                    Ok(idx) | Err(idx) => idx,
                }
            } else {
                0
            };

            for idx in start_slot..slot_cnt {
                let (k, raw_val) = SlottedPage::cell_at(&leaf, idx);
                if !k.starts_with(prefix) {
                    return Ok(out);
                }
                out.push(self.resolve_value(storage, overlay, raw_val)?);
            }
            leaf_id = leaf.right_sibling();
        }
        Ok(out)
    }

    /// Zero-copy forward range visitor across leaf `right_sibling` links.
    /// Borrows `(key_slice, val_slice)` directly from `Arc<Page>` for inline tuples without heap copies!
    /// Returning `Ok(false)` from `f` halts iteration immediately.
    pub fn visit_range_entries<E>(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        start_inclusive: Option<&[u8]>,
        end_inclusive: Option<&[u8]>,
        limit: Option<usize>,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<BTreeError>,
    {
        if limit == Some(0) || !self.is_initialized(storage, overlay) {
            return Ok(());
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = match start_inclusive {
            Some(start_key) => self.descend_to_leaf(storage, overlay, root_id, start_key)?,
            None => self.leftmost_leaf(storage, overlay, root_id)?,
        };

        let mut visited = 0usize;
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage
                .read_page(PageAddr::new(self.space_id, leaf_id), overlay)
                .map_err(BTreeError::from)?;
            let count = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match start_inclusive {
                    Some(k) => match SlottedPage::binary_search_key(&leaf, k) {
                        Ok(idx) | Err(idx) => idx,
                    },
                    None => 0,
                }
            } else {
                0
            };

            for idx in start_slot..count {
                let (k, raw_val) = SlottedPage::cell_at(&leaf, idx);
                if let Some(end_key) = end_inclusive {
                    if k > end_key {
                        return Ok(());
                    }
                }
                let keep_going = if raw_val.len() == 16 && raw_val[0..4] == OVERFLOW_POINTER_MAGIC {
                    let owned = self.resolve_value(storage, overlay, raw_val)?;
                    f(k, &owned)?
                } else {
                    f(k, raw_val)?
                };
                visited += 1;
                if !keep_going {
                    return Ok(());
                }
                if let Some(max_items) = limit {
                    if visited >= max_items {
                        return Ok(());
                    }
                }
            }

            leaf_id = leaf.right_sibling();
        }

        Ok(())
    }

    /// Zero-copy prefix value visitor (e.g. secondary index `pk_bytes` lookup without cloning index keys).
    pub fn visit_prefix_values<E>(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        prefix: &[u8],
        mut f: impl FnMut(&[u8]) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<BTreeError>,
    {
        self.visit_prefix_entries(storage, overlay, prefix, |_, val| f(val))
    }

    /// Zero-copy prefix `(key, value)` visitor: borrows inline tuples directly out of `Arc<Page>`
    /// without `Vec<u8>` heap copies, stopping immediately once keys advance past `prefix`.
    pub fn visit_prefix_entries<E>(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        prefix: &[u8],
        mut f: impl FnMut(&[u8], &[u8]) -> Result<bool, E>,
    ) -> Result<(), E>
    where
        E: From<BTreeError>,
    {
        if !self.is_initialized(storage, overlay) {
            return Ok(());
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = self.descend_to_leaf(storage, overlay, root_id, prefix)?;
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage
                .read_page(PageAddr::new(self.space_id, leaf_id), overlay)
                .map_err(BTreeError::from)?;
            let slot_cnt = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match SlottedPage::binary_search_key(&leaf, prefix) {
                    Ok(idx) | Err(idx) => idx,
                }
            } else {
                0
            };

            for idx in start_slot..slot_cnt {
                let (k, raw_val) = SlottedPage::cell_at(&leaf, idx);
                if !k.starts_with(prefix) {
                    return Ok(());
                }
                let keep_going = if raw_val.len() == 16 && raw_val[0..4] == OVERFLOW_POINTER_MAGIC {
                    let owned = self.resolve_value(storage, overlay, raw_val)?;
                    f(k, &owned)?
                } else {
                    f(k, raw_val)?
                };
                if !keep_going {
                    return Ok(());
                }
            }
            leaf_id = leaf.right_sibling();
        }
        Ok(())
    }

    /// Scans `(key, value)` pairs for all clustered keys starting with `prefix`,
    /// stopping immediately once keys advance past `prefix`.
    pub fn scan_prefix_entries(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, BTreeError> {
        if !self.is_initialized(storage, overlay) {
            return Ok(Vec::new());
        }
        let (root_id, _) = self.read_meta_info(storage, overlay)?;
        let mut leaf_id = self.descend_to_leaf(storage, overlay, root_id, prefix)?;
        let mut out = Vec::new();
        let mut first_leaf = true;

        while leaf_id != INVALID_PAGE_ID {
            let leaf = storage.read_page(PageAddr::new(self.space_id, leaf_id), overlay)?;
            let slot_cnt = SlottedPage::slot_count(&leaf);
            let start_slot = if first_leaf {
                first_leaf = false;
                match SlottedPage::binary_search_key(&leaf, prefix) {
                    Ok(idx) | Err(idx) => idx,
                }
            } else {
                0
            };

            for idx in start_slot..slot_cnt {
                let (k, raw_val) = SlottedPage::cell_at(&leaf, idx);
                if !k.starts_with(prefix) {
                    return Ok(out);
                }
                out.push((k.to_vec(), self.resolve_value(storage, overlay, raw_val)?));
            }
            leaf_id = leaf.right_sibling();
        }
        Ok(out)
    }

    fn is_initialized(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> bool {
        let ov_count = overlay
            .map(|ov| ov.space_page_count(self.space_id))
            .unwrap_or(0);
        ov_count > 0 || storage.space_page_count(self.space_id) > 0
    }

    fn read_meta_info(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
    ) -> Result<(PageId, u64), BTreeError> {
        let meta = storage.read_page(PageAddr::new(self.space_id, 0), overlay)?;
        Ok(read_meta(&meta))
    }

    fn descend_to_leaf(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        page_id: PageId,
        key: &[u8],
    ) -> Result<PageId, BTreeError> {
        Ok(self
            .descend_to_leaf_with_path(storage, overlay, page_id, key)?
            .0)
    }

    fn descend_to_leaf_with_path(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        mut page_id: PageId,
        key: &[u8],
    ) -> Result<(PageId, Vec<(PageId, Option<usize>)>), BTreeError> {
        let mut path = Vec::new();
        loop {
            let page = storage.read_page(PageAddr::new(self.space_id, page_id), overlay)?;
            match page.kind()? {
                PageKind::BTreeLeaf => return Ok((page_id, path)),
                PageKind::BTreeInternal => {
                    let (child_id, slot_opt) = find_internal_child_with_slot(&page, key);
                    path.push((page_id, slot_opt));
                    page_id = child_id;
                }
                other => {
                    return Err(BTreeError::CorruptTree {
                        space_id: self.space_id,
                        reason: format!("Unexpected page kind {other:?} during B+Tree descent"),
                    });
                }
            }
        }
    }

    fn rightmost_leaf(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        mut page_id: PageId,
    ) -> Result<PageId, BTreeError> {
        loop {
            let page = storage.read_page(PageAddr::new(self.space_id, page_id), overlay)?;
            match page.kind()? {
                PageKind::BTreeLeaf => return Ok(page_id),
                PageKind::BTreeInternal => {
                    let cnt = SlottedPage::slot_count(&page);
                    if cnt == 0 {
                        page_id = page.right_sibling();
                    } else {
                        let (_, val) = SlottedPage::cell_at(&page, cnt - 1);
                        page_id = u32::from_le_bytes(val[0..4].try_into().unwrap());
                    }
                }
                other => {
                    return Err(BTreeError::CorruptTree {
                        space_id: self.space_id,
                        reason: format!("Unexpected page kind {other:?} in rightmost_leaf"),
                    });
                }
            }
        }
    }

    fn leftmost_leaf(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        mut page_id: PageId,
    ) -> Result<PageId, BTreeError> {
        loop {
            let page = storage.read_page(PageAddr::new(self.space_id, page_id), overlay)?;
            match page.kind()? {
                PageKind::BTreeLeaf => return Ok(page_id),
                PageKind::BTreeInternal => {
                    page_id = page.right_sibling(); // leftmost_child
                }
                other => {
                    return Err(BTreeError::CorruptTree {
                        space_id: self.space_id,
                        reason: format!("Unexpected page kind {other:?} in leftmost_leaf"),
                    });
                }
            }
        }
    }

    fn insert_recursive(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        page_id: PageId,
        key: &[u8],
        encoded_val: &[u8],
        allow_overwrite: bool,
        prev_val: &mut Option<Vec<u8>>,
    ) -> Result<InsertSplit, BTreeError> {
        let addr = PageAddr::new(self.space_id, page_id);
        let page_arc = storage.read_page(addr, Some(overlay))?;

        match page_arc.kind()? {
            PageKind::BTreeLeaf => {
                let mut leaf = (*page_arc).clone();
                match SlottedPage::binary_search_key(&leaf, key) {
                    Ok(slot_idx) => {
                        if !allow_overwrite {
                            return Err(BTreeError::DuplicateKey {
                                space_id: self.space_id,
                            });
                        }
                        let (_, raw_old_slice) = SlottedPage::cell_at(&leaf, slot_idx);
                        let raw_old = raw_old_slice.to_vec();
                        *prev_val = Some(self.resolve_value(storage, Some(overlay), &raw_old)?);
                        self.free_overflow_chain(storage, overlay, &raw_old)?;

                        if SlottedPage::try_replace_at(&mut leaf, slot_idx, key, encoded_val) {
                            overlay.put_dirty(addr, leaf);
                            return Ok(InsertSplit::None);
                        }

                        // Page full on larger replacement -> split leaf entries.
                        let mut entries = SlottedPage::extract_all(&leaf);
                        entries[slot_idx] = (key.to_vec(), encoded_val.to_vec());
                        self.split_leaf(storage, overlay, addr, &mut leaf, entries)
                    }
                    Err(ins_idx) => {
                        if SlottedPage::try_insert_at(&mut leaf, ins_idx, key, encoded_val) {
                            overlay.put_dirty(addr, leaf);
                            return Ok(InsertSplit::None);
                        }

                        let mut entries = SlottedPage::extract_all(&leaf);
                        entries.insert(ins_idx, (key.to_vec(), encoded_val.to_vec()));
                        self.split_leaf(storage, overlay, addr, &mut leaf, entries)
                    }
                }
            }
            PageKind::BTreeInternal => {
                let child_id = find_internal_child(&page_arc, key);
                let child_split = self.insert_recursive(
                    storage,
                    overlay,
                    child_id,
                    key,
                    encoded_val,
                    allow_overwrite,
                    prev_val,
                )?;

                match child_split {
                    InsertSplit::None => Ok(InsertSplit::None),
                    InsertSplit::Split {
                        sep_key,
                        right_page_id,
                    } => {
                        let mut internal = (*storage.read_page(addr, Some(overlay))?).clone();
                        let ins_idx = match SlottedPage::binary_search_key(&internal, &sep_key) {
                            Ok(i) | Err(i) => i,
                        };
                        let right_bytes = right_page_id.to_le_bytes();
                        if SlottedPage::try_insert_at(
                            &mut internal,
                            ins_idx,
                            &sep_key,
                            &right_bytes,
                        ) {
                            overlay.put_dirty(addr, internal);
                            return Ok(InsertSplit::None);
                        }

                        let mut entries = SlottedPage::extract_all(&internal);
                        entries.insert(ins_idx, (sep_key, right_bytes.to_vec()));
                        self.split_internal(storage, overlay, addr, &mut internal, entries)
                    }
                }
            }
            other => Err(BTreeError::CorruptTree {
                space_id: self.space_id,
                reason: format!("Cannot insert into page kind {other:?}"),
            }),
        }
    }

    fn split_leaf(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        left_addr: PageAddr,
        left_page: &mut Page,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<InsertSplit, BTreeError> {
        let mid = entries.len() / 2;
        let (left_entries, right_entries) = entries.split_at(mid);
        let sep_key = right_entries[0].0.clone();

        let (right_addr, mut right_page) =
            self.alloc_or_reuse_page(storage, overlay, PageKind::BTreeLeaf)?;
        let old_right_sibling = left_page.right_sibling();

        SlottedPage::rebuild_from_entries(left_page, left_entries);
        left_page.set_right_sibling(right_addr.page_id);

        SlottedPage::rebuild_from_entries(&mut right_page, right_entries);
        right_page.set_right_sibling(old_right_sibling);

        overlay.put_dirty(left_addr, left_page.clone());
        overlay.put_dirty(right_addr, right_page);

        Ok(InsertSplit::Split {
            sep_key,
            right_page_id: right_addr.page_id,
        })
    }

    fn split_internal(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        left_addr: PageAddr,
        left_page: &mut Page,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<InsertSplit, BTreeError> {
        let mid = entries.len() / 2;
        let left_entries = &entries[..mid];
        let (promoted_sep_key, promoted_right_child_bytes) = &entries[mid];
        let right_leftmost_child =
            u32::from_le_bytes(promoted_right_child_bytes[0..4].try_into().unwrap());
        let right_entries = &entries[mid + 1..];

        let left_leftmost_child = left_page.right_sibling();
        SlottedPage::rebuild_from_entries(left_page, left_entries);
        left_page.set_right_sibling(left_leftmost_child);

        let (right_addr, mut right_page) =
            self.alloc_or_reuse_page(storage, overlay, PageKind::BTreeInternal)?;
        SlottedPage::rebuild_from_entries(&mut right_page, right_entries);
        right_page.set_right_sibling(right_leftmost_child);

        overlay.put_dirty(left_addr, left_page.clone());
        overlay.put_dirty(right_addr, right_page);

        Ok(InsertSplit::Split {
            sep_key: promoted_sep_key.clone(),
            right_page_id: right_addr.page_id,
        })
    }

    fn prepare_inline_or_overflow(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        value: &[u8],
    ) -> Result<Vec<u8>, BTreeError> {
        if value.len() <= INLINE_VALUE_THRESHOLD
            && (value.len() < 4 || value[0..4] != OVERFLOW_POINTER_MAGIC)
        {
            return Ok(value.to_vec());
        }

        // Spill large row/document payload across chained 8 KiB Overflow pages (reusing freelist pages!).
        let chunks: Vec<&[u8]> = if value.is_empty() {
            vec![&[]]
        } else {
            value.chunks(OVERFLOW_CHUNK_CAPACITY).collect()
        };

        let mut next_page_id = INVALID_PAGE_ID;
        for chunk in chunks.into_iter().rev() {
            let (ov_addr, mut ov_page) =
                self.alloc_or_reuse_page(storage, overlay, PageKind::Overflow)?;
            ov_page.set_right_sibling(next_page_id);
            let len = chunk.len() as u32;
            ov_page.data[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 4]
                .copy_from_slice(&len.to_le_bytes());
            ov_page.data[PAGE_HEADER_SIZE + 4..PAGE_HEADER_SIZE + 4 + chunk.len()]
                .copy_from_slice(chunk);
            overlay.put_dirty(ov_addr, ov_page);
            next_page_id = ov_addr.page_id;
        }

        let mut ptr = Vec::with_capacity(16);
        ptr.extend_from_slice(&OVERFLOW_POINTER_MAGIC);
        ptr.extend_from_slice(&next_page_id.to_le_bytes());
        ptr.extend_from_slice(&(value.len() as u64).to_le_bytes());
        Ok(ptr)
    }

    fn alloc_or_reuse_page(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        kind: PageKind,
    ) -> Result<(PageAddr, Page), BTreeError> {
        let meta_addr = PageAddr::new(self.space_id, 0);
        let meta_arc = storage.read_page(meta_addr, Some(overlay))?;
        let (free_head, free_cnt) = read_free_meta(&meta_arc);

        if free_head != 0 && free_head != INVALID_PAGE_ID {
            let freed_page =
                storage.read_page(PageAddr::new(self.space_id, free_head), Some(overlay))?;
            let next_raw = freed_page.right_sibling();
            let next_head = if next_raw == INVALID_PAGE_ID {
                0
            } else {
                next_raw
            };

            let mut meta_mut = (*meta_arc).clone();
            write_free_meta(&mut meta_mut, next_head, free_cnt.saturating_sub(1));
            overlay.put_dirty(meta_addr, meta_mut);

            let fresh = Page::new(free_head, kind);
            let addr = PageAddr::new(self.space_id, free_head);
            overlay.put_dirty(addr, fresh.clone());
            Ok((addr, fresh))
        } else {
            Ok(overlay.allocate_page(self.space_id, kind))
        }
    }

    fn push_free_page(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        freed_id: PageId,
    ) -> Result<(), BTreeError> {
        if freed_id == 0 || freed_id == INVALID_PAGE_ID {
            return Ok(());
        }
        let meta_addr = PageAddr::new(self.space_id, 0);
        let mut meta_mut = (*storage.read_page(meta_addr, Some(overlay))?).clone();
        let (old_head, free_cnt) = read_free_meta(&meta_mut);

        let mut fp = Page::new(freed_id, PageKind::Free);
        fp.set_right_sibling(if old_head == 0 {
            INVALID_PAGE_ID
        } else {
            old_head
        });
        overlay.put_dirty(PageAddr::new(self.space_id, freed_id), fp);

        write_free_meta(&mut meta_mut, freed_id, free_cnt.saturating_add(1));
        overlay.put_dirty(meta_addr, meta_mut);
        Ok(())
    }

    fn free_overflow_chain(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        raw_val: &[u8],
    ) -> Result<(), BTreeError> {
        if raw_val.len() != 16 || raw_val[0..4] != OVERFLOW_POINTER_MAGIC {
            return Ok(());
        }
        let mut cur_page_id = u32::from_le_bytes(raw_val[4..8].try_into().unwrap());
        let mut to_free = Vec::new();
        while cur_page_id != INVALID_PAGE_ID {
            let page =
                storage.read_page(PageAddr::new(self.space_id, cur_page_id), Some(overlay))?;
            to_free.push(cur_page_id);
            cur_page_id = page.right_sibling();
        }
        for pid in to_free {
            self.push_free_page(storage, overlay, pid)?;
        }
        Ok(())
    }

    fn try_unlink_empty_leaf(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        root_id: &mut PageId,
        ancestors: &[(PageId, Option<usize>)],
        empty_leaf_id: PageId,
        empty_right_sib: PageId,
    ) -> Result<(), BTreeError> {
        let Some(&(parent_id, parent_slot_opt)) = ancestors.last() else {
            return Ok(());
        };
        let parent_addr = PageAddr::new(self.space_id, parent_id);
        let mut parent = (*storage.read_page(parent_addr, Some(overlay))?).clone();
        if SlottedPage::slot_count(&parent) == 0 {
            return Ok(());
        }

        // Update predecessor leaf's `right_sibling` link if `empty_leaf_id` is not the global leftmost leaf!
        for &(anc_id, slot_opt) in ancestors.iter().rev() {
            if let Some(slot_i) = slot_opt {
                let anc_page =
                    storage.read_page(PageAddr::new(self.space_id, anc_id), Some(overlay))?;
                let left_branch = if slot_i == 0 {
                    anc_page.right_sibling()
                } else {
                    let (_, val) = SlottedPage::cell_at(&anc_page, slot_i - 1);
                    u32::from_le_bytes(val[0..4].try_into().unwrap())
                };
                let prev_leaf_id = self.rightmost_leaf(storage, Some(overlay), left_branch)?;
                let prev_addr = PageAddr::new(self.space_id, prev_leaf_id);
                let mut prev_leaf = (*storage.read_page(prev_addr, Some(overlay))?).clone();
                prev_leaf.set_right_sibling(empty_right_sib);
                overlay.put_dirty(prev_addr, prev_leaf);
                break;
            }
        }

        match parent_slot_opt {
            None => {
                // `empty_leaf_id` was `parent.right_sibling()` (`leftmost_child`); promote slot 0's child!
                let (_, first_right_bytes) = SlottedPage::remove_at(&mut parent, 0);
                let new_leftmost = u32::from_le_bytes(first_right_bytes[0..4].try_into().unwrap());
                parent.set_right_sibling(new_leftmost);
            }
            Some(slot_idx) => {
                let _ = SlottedPage::remove_at(&mut parent, slot_idx);
            }
        }

        if parent_id == *root_id && SlottedPage::slot_count(&parent) == 0 {
            *root_id = parent.right_sibling();
            self.push_free_page(storage, overlay, parent_id)?;
        } else {
            overlay.put_dirty(parent_addr, parent);
        }

        self.push_free_page(storage, overlay, empty_leaf_id)?;
        Ok(())
    }

    fn resolve_value(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        raw_val: &[u8],
    ) -> Result<Vec<u8>, BTreeError> {
        if raw_val.len() == 16 && raw_val[0..4] == OVERFLOW_POINTER_MAGIC {
            let mut cur_page_id = u32::from_le_bytes(raw_val[4..8].try_into().unwrap());
            let total_len = u64::from_le_bytes(raw_val[8..16].try_into().unwrap()) as usize;
            let mut out = Vec::with_capacity(total_len);
            while cur_page_id != INVALID_PAGE_ID {
                let page =
                    storage.read_page(PageAddr::new(self.space_id, cur_page_id), overlay)?;
                let chunk_len = u32::from_le_bytes(
                    page.data[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 4]
                        .try_into()
                        .unwrap(),
                ) as usize;
                out.extend_from_slice(
                    &page.data[PAGE_HEADER_SIZE + 4..PAGE_HEADER_SIZE + 4 + chunk_len],
                );
                cur_page_id = page.right_sibling();
            }
            Ok(out)
        } else {
            Ok(raw_val.to_vec())
        }
    }
}

fn find_internal_child(internal_page: &Page, key: &[u8]) -> PageId {
    find_internal_child_with_slot(internal_page, key).0
}

fn find_internal_child_with_slot(internal_page: &Page, key: &[u8]) -> (PageId, Option<usize>) {
    match SlottedPage::binary_search_key(internal_page, key) {
        Ok(idx) => {
            let (_, val) = SlottedPage::cell_at(internal_page, idx);
            (
                u32::from_le_bytes(val[0..4].try_into().unwrap()),
                Some(idx),
            )
        }
        Err(0) => (internal_page.right_sibling(), None), // leftmost_child
        Err(ins_idx) => {
            let (_, val) = SlottedPage::cell_at(internal_page, ins_idx - 1);
            (
                u32::from_le_bytes(val[0..4].try_into().unwrap()),
                Some(ins_idx - 1),
            )
        }
    }
}

fn write_meta(page: &mut Page, root_page_id: PageId, entry_count: u64) {
    page.data[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 4].copy_from_slice(&root_page_id.to_le_bytes());
    page.data[PAGE_HEADER_SIZE + 4..PAGE_HEADER_SIZE + 12]
        .copy_from_slice(&entry_count.to_le_bytes());
}

fn read_meta(page: &Page) -> (PageId, u64) {
    let root_id = u32::from_le_bytes(
        page.data[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 4]
            .try_into()
            .unwrap(),
    );
    let count = u64::from_le_bytes(
        page.data[PAGE_HEADER_SIZE + 4..PAGE_HEADER_SIZE + 12]
            .try_into()
            .unwrap(),
    );
    (root_id, count)
}

fn write_free_meta(page: &mut Page, free_head_id: PageId, free_page_count: u32) {
    page.data[PAGE_HEADER_SIZE + 12..PAGE_HEADER_SIZE + 16]
        .copy_from_slice(&free_head_id.to_le_bytes());
    page.data[PAGE_HEADER_SIZE + 16..PAGE_HEADER_SIZE + 20]
        .copy_from_slice(&free_page_count.to_le_bytes());
}

fn read_free_meta(page: &Page) -> (PageId, u32) {
    let head = u32::from_le_bytes(
        page.data[PAGE_HEADER_SIZE + 12..PAGE_HEADER_SIZE + 16]
            .try_into()
            .unwrap(),
    );
    let count = u32::from_le_bytes(
        page.data[PAGE_HEADER_SIZE + 16..PAGE_HEADER_SIZE + 20]
            .try_into()
            .unwrap(),
    );
    (head, count)
}
