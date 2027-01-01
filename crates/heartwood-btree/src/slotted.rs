use std::cmp::Ordering;

use heartwood_wal::{PAGE_HEADER_SIZE, PAGE_SIZE, Page};

/// Slotted-page accessor operating directly on an `8 KiB` `Page`.
///
/// Cell wire layout inside `[upper_offset..PAGE_SIZE]`:
/// - `key_len: u16` LE
/// - `val_len: u16` LE
/// - `key: [u8; key_len]`
/// - `val: [u8; val_len]`
///
/// Slot directory inside `[32..lower_offset]`:
/// - `slot_count` sorted `u16` cell start offsets.
pub struct SlottedPage;

impl SlottedPage {
    pub fn slot_count(page: &Page) -> usize {
        page.slot_count() as usize
    }

    pub fn cell_offset_at(page: &Page, slot_idx: usize) -> u16 {
        let pos = PAGE_HEADER_SIZE + slot_idx * 2;
        u16::from_le_bytes([page.data[pos], page.data[pos + 1]])
    }

    pub fn cell_at(page: &Page, slot_idx: usize) -> (&[u8], &[u8]) {
        let off = Self::cell_offset_at(page, slot_idx) as usize;
        let key_len = u16::from_le_bytes([page.data[off], page.data[off + 1]]) as usize;
        let val_len = u16::from_le_bytes([page.data[off + 2], page.data[off + 3]]) as usize;
        let key_start = off + 4;
        let val_start = key_start + key_len;
        (
            &page.data[key_start..val_start],
            &page.data[val_start..val_start + val_len],
        )
    }

    /// Binary search over sorted slots in $O(\log K)$ without deserializing values.
    pub fn binary_search_key(page: &Page, target_key: &[u8]) -> Result<usize, usize> {
        let count = Self::slot_count(page);
        let mut low = 0usize;
        let mut high = count;
        while low < high {
            let mid = low + (high - low) / 2;
            let (k, _) = Self::cell_at(page, mid);
            match k.cmp(target_key) {
                Ordering::Less => low = mid + 1,
                Ordering::Greater => high = mid,
                Ordering::Equal => return Ok(mid),
            }
        }
        Err(low)
    }

    pub fn required_bytes(key: &[u8], val: &[u8]) -> usize {
        2 /* slot u16 */ + 4 /* key_len + val_len */ + key.len() + val.len()
    }

    /// Inserts `(key, val)` at `slot_idx` if space allows (compacting dead holes if needed).
    /// Returns `false` if the `8 KiB` page is genuinely full and needs a B+Tree split.
    pub fn try_insert_at(page: &mut Page, slot_idx: usize, key: &[u8], val: &[u8]) -> bool {
        let cell_len = 4 + key.len() + val.len();
        let needed = 2 + cell_len;

        if page.free_space() < needed {
            Self::compact(page);
            if page.free_space() < needed {
                return false;
            }
        }

        let new_upper = (page.upper_offset() as usize - cell_len) as u16;
        let off = new_upper as usize;
        page.data[off..off + 2].copy_from_slice(&(key.len() as u16).to_le_bytes());
        page.data[off + 2..off + 4].copy_from_slice(&(val.len() as u16).to_le_bytes());
        page.data[off + 4..off + 4 + key.len()].copy_from_slice(key);
        page.data[off + 4 + key.len()..off + cell_len].copy_from_slice(val);
        page.set_upper_offset(new_upper);

        let count = Self::slot_count(page);
        let dir_start = PAGE_HEADER_SIZE;
        if slot_idx < count {
            let src_start = dir_start + slot_idx * 2;
            let src_end = dir_start + count * 2;
            page.data.copy_within(src_start..src_end, src_start + 2);
        }
        let pos = dir_start + slot_idx * 2;
        page.data[pos..pos + 2].copy_from_slice(&new_upper.to_le_bytes());

        page.set_slot_count((count + 1) as u16);
        page.set_lower_offset((dir_start + (count + 1) * 2) as u16);
        true
    }

    /// Replaces the cell value at `slot_idx` (same key). Returns `false` if page lacks room even after compaction.
    pub fn try_replace_at(page: &mut Page, slot_idx: usize, key: &[u8], new_val: &[u8]) -> bool {
        let cell_len = 4 + key.len() + new_val.len();
        if page.free_space() >= cell_len {
            let new_upper = (page.upper_offset() as usize - cell_len) as u16;
            let off = new_upper as usize;
            page.data[off..off + 2].copy_from_slice(&(key.len() as u16).to_le_bytes());
            page.data[off + 2..off + 4].copy_from_slice(&(new_val.len() as u16).to_le_bytes());
            page.data[off + 4..off + 4 + key.len()].copy_from_slice(key);
            page.data[off + 4 + key.len()..off + cell_len].copy_from_slice(new_val);
            page.set_upper_offset(new_upper);

            let pos = PAGE_HEADER_SIZE + slot_idx * 2;
            page.data[pos..pos + 2].copy_from_slice(&new_upper.to_le_bytes());
            return true;
        }

        // Rebuild via entries with replaced slot to reclaim old cell's bytes immediately.
        let mut entries = Self::extract_all(page);
        entries[slot_idx] = (key.to_vec(), new_val.to_vec());
        let total_needed: usize = entries
            .iter()
            .map(|(k, v)| Self::required_bytes(k, v))
            .sum();
        if PAGE_HEADER_SIZE + total_needed > PAGE_SIZE {
            return false;
        }
        Self::rebuild_from_entries(page, &entries);
        true
    }

    pub fn remove_at(page: &mut Page, slot_idx: usize) -> (Vec<u8>, Vec<u8>) {
        let (k, v) = Self::cell_at(page, slot_idx);
        let removed = (k.to_vec(), v.to_vec());
        let count = Self::slot_count(page);
        let dir_start = PAGE_HEADER_SIZE;
        if slot_idx + 1 < count {
            let src_start = dir_start + (slot_idx + 1) * 2;
            let src_end = dir_start + count * 2;
            page.data.copy_within(src_start..src_end, dir_start + slot_idx * 2);
        }
        page.set_slot_count((count - 1) as u16);
        page.set_lower_offset((dir_start + (count - 1) * 2) as u16);
        removed
    }

    pub fn extract_all(page: &Page) -> Vec<(Vec<u8>, Vec<u8>)> {
        let count = Self::slot_count(page);
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let (k, v) = Self::cell_at(page, idx);
            out.push((k.to_vec(), v.to_vec()));
        }
        out
    }

    pub fn rebuild_from_entries(page: &mut Page, entries: &[(Vec<u8>, Vec<u8>)]) {
        let page_id = page.page_id();
        let kind = page.kind().unwrap();
        let flags = page.flags();
        let right_sibling = page.right_sibling();
        let lsn = page.page_lsn();

        page.data[PAGE_HEADER_SIZE..PAGE_SIZE].fill(0);
        page.set_page_id(page_id);
        page.set_kind(kind);
        page.set_flags(flags);
        page.set_right_sibling(right_sibling);
        page.set_page_lsn(lsn);
        page.set_slot_count(0);
        page.set_lower_offset(PAGE_HEADER_SIZE as u16);
        page.set_upper_offset(PAGE_SIZE as u16);

        for (idx, (k, v)) in entries.iter().enumerate() {
            let ok = Self::try_insert_at(page, idx, k, v);
            debug_assert!(ok, "rebuild_from_entries overflowed 8 KiB page");
        }
    }

    pub fn compact(page: &mut Page) {
        let entries = Self::extract_all(page);
        Self::rebuild_from_entries(page, &entries);
    }
}
