use uuid::Uuid;

use crate::value::{BTreeError, BlobValue, DataType, Value};

pub const ROW_VER_HEADER_BYTES: usize = 8;

#[derive(Debug, Clone, Copy)]
enum SlotLoc {
    Fixed { offset: usize, len: usize },
    VarLen { dir_index: usize },
}

/// Native packed binary relational tuple layout with built-in 64-bit `row_ver` (`wave_lsn`) header.
///
/// Layout:
/// - `[0..8]`                          `row_ver: u64` LE (last wave/block LSN that mutated this row)
/// - `[8..8 + null_bitmap_bytes]`      Bit $i = 1 \implies$ column $i$ is `NULL`
/// - `[fixed_region_start..fixed_end]` Fixed-width values (`UUID`, `Ledger(i128)`, `BigInt`, `Counter`, etc.) at static $O(1)$ offsets
/// - `[varlen_dir_start..varlen_end]`  `varlen_count` entries of `(offset: u32, len: u32)` LE
/// - `[payload_start..]`               Concatenated UTF-8 strings, byte arrays, `BlobValue`, and JSON docs
#[derive(Debug, Clone)]
pub struct TupleLayout {
    types: Vec<DataType>,
    locs: Vec<SlotLoc>,
    null_bitmap_len: usize,
    fixed_end: usize,
    varlen_count: usize,
}

impl TupleLayout {
    pub fn new(types: Vec<DataType>) -> Self {
        let null_bitmap_len = (types.len() + 7) / 8;
        let mut cursor = ROW_VER_HEADER_BYTES + null_bitmap_len;
        let mut varlen_count = 0usize;
        let mut locs = Vec::with_capacity(types.len());

        for &dt in &types {
            if let Some(len) = dt.fixed_byte_len() {
                locs.push(SlotLoc::Fixed {
                    offset: cursor,
                    len,
                });
                cursor += len;
            } else {
                locs.push(SlotLoc::VarLen {
                    dir_index: varlen_count,
                });
                varlen_count += 1;
            }
        }

        Self {
            types,
            locs,
            null_bitmap_len,
            fixed_end: cursor,
            varlen_count,
        }
    }

    pub fn column_types(&self) -> &[DataType] {
        &self.types
    }

    pub fn encode(&self, values: &[Value]) -> Result<Vec<u8>, BTreeError> {
        self.encode_with_version(0, values)
    }

    pub fn encode_with_version(&self, row_ver: u64, values: &[Value]) -> Result<Vec<u8>, BTreeError> {
        if values.len() != self.types.len() {
            return Err(BTreeError::CorruptEncoding(format!(
                "Tuple arity mismatch: schema expects {} columns, got {}",
                self.types.len(),
                values.len()
            )));
        }

        let header_size = self.fixed_end + self.varlen_count * 8;
        let mut buf = vec![0u8; header_size];
        buf[0..8].copy_from_slice(&row_ver.to_le_bytes());

        for (idx, (val, &expected_dt)) in values.iter().zip(self.types.iter()).enumerate() {
            if val.is_null() {
                buf[ROW_VER_HEADER_BYTES + (idx / 8)] |= 1u8 << (idx % 8);
                continue;
            }

            match (self.locs[idx], val, expected_dt) {
                (SlotLoc::Fixed { offset, .. }, Value::Uuid(u), DataType::Uuid) => {
                    buf[offset..offset + 16].copy_from_slice(u.as_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::Ledger(v), DataType::Ledger) => {
                    buf[offset..offset + 16].copy_from_slice(&v.to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::BigInt(n), DataType::Ledger) => {
                    buf[offset..offset + 16].copy_from_slice(&(*n as i128).to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::BigInt(n), DataType::BigInt | DataType::Counter) => {
                    buf[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::Timestamp(ts), DataType::Timestamp) => {
                    buf[offset..offset + 8].copy_from_slice(&ts.to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::BigInt(ts), DataType::Timestamp) => {
                    buf[offset..offset + 8].copy_from_slice(&ts.to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::Double(f), DataType::Double) => {
                    buf[offset..offset + 8].copy_from_slice(&f.to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::BigInt(n), DataType::Double) => {
                    buf[offset..offset + 8].copy_from_slice(&(*n as f64).to_le_bytes());
                }
                (SlotLoc::Fixed { offset, .. }, Value::Bool(b), DataType::Bool) => {
                    buf[offset] = u8::from(*b);
                }
                (SlotLoc::VarLen { dir_index }, Value::Text(s), DataType::Text) => {
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, s.as_bytes());
                }
                (SlotLoc::VarLen { dir_index }, Value::Bytes(b), DataType::Bytes) => {
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, b);
                }
                (SlotLoc::VarLen { dir_index }, Value::Blob(bv), DataType::Blob) => {
                    let bytes = bincode::serialize(bv)
                        .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, &bytes);
                }
                (SlotLoc::VarLen { dir_index }, Value::Bytes(b), DataType::Blob) => {
                    let bv = BlobValue::Inline {
                        mime_type: "application/octet-stream".into(),
                        data: b.clone(),
                    };
                    let bytes = bincode::serialize(&bv)
                        .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, &bytes);
                }
                (SlotLoc::VarLen { dir_index }, Value::JsonDoc(doc), DataType::JsonDoc) => {
                    let bytes = serde_json::to_vec(doc)
                        .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, &bytes);
                }
                (SlotLoc::VarLen { dir_index }, Value::Text(s), DataType::JsonDoc) => {
                    let parsed: serde_json::Value = serde_json::from_str(s)
                        .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                    let bytes = serde_json::to_vec(&parsed)
                        .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                    write_varlen_slice(&mut buf, self.fixed_end, dir_index, &bytes);
                }
                _ => {
                    return Err(BTreeError::TypeMismatch {
                        column: format!("col_{idx}"),
                        expected: expected_dt,
                        actual: val.data_type().unwrap_or(expected_dt),
                    });
                }
            }
        }

        Ok(buf)
    }

    /// Reads the 64-bit `row_ver` (`wave_lsn`) from `[0..8]` in $O(1)$ without decoding any columns.
    pub fn decode_row_version(buf: &[u8]) -> Result<u64, BTreeError> {
        if buf.len() < ROW_VER_HEADER_BYTES {
            return Err(BTreeError::CorruptEncoding("Tuple shorter than 8-byte row_ver header".into()));
        }
        Ok(u64::from_le_bytes(buf[0..8].try_into().unwrap()))
    }

    /// Reads a single column in $O(1)$ pointer offset lookup without decoding sibling columns.
    pub fn decode_column(&self, buf: &[u8], col_idx: usize) -> Result<Value, BTreeError> {
        let header_size = self.fixed_end + self.varlen_count * 8;
        if buf.len() < header_size || col_idx >= self.types.len() {
            return Err(BTreeError::CorruptEncoding(
                "Tuple buffer shorter than header or invalid column index".into(),
            ));
        }

        if (buf[ROW_VER_HEADER_BYTES + (col_idx / 8)] & (1u8 << (col_idx % 8))) != 0 {
            return Ok(Value::Null);
        }

        let dt = self.types[col_idx];
        match self.locs[col_idx] {
            SlotLoc::Fixed { offset, len } => {
                let slice = &buf[offset..offset + len];
                match dt {
                    DataType::Uuid => {
                        let arr: [u8; 16] = slice.try_into().unwrap();
                        Ok(Value::Uuid(Uuid::from_bytes(arr)))
                    }
                    DataType::Ledger => Ok(Value::Ledger(i128::from_le_bytes(
                        slice.try_into().unwrap(),
                    ))),
                    DataType::BigInt | DataType::Counter => {
                        Ok(Value::BigInt(i64::from_le_bytes(slice.try_into().unwrap())))
                    }
                    DataType::Timestamp => Ok(Value::Timestamp(i64::from_le_bytes(
                        slice.try_into().unwrap(),
                    ))),
                    DataType::Double => {
                        Ok(Value::Double(f64::from_le_bytes(slice.try_into().unwrap())))
                    }
                    DataType::Bool => Ok(Value::Bool(slice[0] != 0)),
                    _ => unreachable!(),
                }
            }
            SlotLoc::VarLen { dir_index } => {
                let dir_pos = self.fixed_end + dir_index * 8;
                let data_off =
                    u32::from_le_bytes(buf[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
                let data_len =
                    u32::from_le_bytes(buf[dir_pos + 4..dir_pos + 8].try_into().unwrap()) as usize;
                if data_off.saturating_add(data_len) > buf.len() {
                    return Err(BTreeError::CorruptEncoding(
                        "Varlen slice exceeds tuple buffer bounds".into(),
                    ));
                }
                let raw = &buf[data_off..data_off + data_len];
                match dt {
                    DataType::Text => {
                        let s = std::str::from_utf8(raw)
                            .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                        Ok(Value::Text(s.to_owned()))
                    }
                    DataType::Bytes => Ok(Value::Bytes(raw.to_vec())),
                    DataType::Blob => {
                        let bv: BlobValue = bincode::deserialize(raw)
                            .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                        Ok(Value::Blob(bv))
                    }
                    DataType::JsonDoc => {
                        let doc: serde_json::Value = serde_json::from_slice(raw)
                            .map_err(|e| BTreeError::CorruptEncoding(e.to_string()))?;
                        Ok(Value::JsonDoc(doc))
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    pub fn decode_all(&self, buf: &[u8]) -> Result<Vec<Value>, BTreeError> {
        let mut row = Vec::with_capacity(self.types.len());
        for idx in 0..self.types.len() {
            row.push(self.decode_column(buf, idx)?);
        }
        Ok(row)
    }

    pub fn decode_all_with_version(&self, buf: &[u8]) -> Result<(u64, Vec<Value>), BTreeError> {
        let ver = Self::decode_row_version(buf)?;
        Ok((ver, self.decode_all(buf)?))
    }

    /// Selective column projection: decodes ONLY columns where `needed_cols[idx] == true`,
    /// leaving unreferenced variable-length `TEXT` / `BLOB` / `JSON` columns as `Value::Null`
    /// in $O(1)$ without heap allocations or `serde_json` parsing!
    pub fn decode_selected(
        &self,
        buf: &[u8],
        needed_cols: &[bool],
    ) -> Result<Vec<Value>, BTreeError> {
        let header_size = self.fixed_end + self.varlen_count * 8;
        if buf.len() < header_size {
            return Err(BTreeError::CorruptEncoding(
                "Tuple buffer shorter than header".into(),
            ));
        }
        let mut row = Vec::with_capacity(self.types.len());
        for idx in 0..self.types.len() {
            if needed_cols.get(idx).copied().unwrap_or(true) {
                row.push(self.decode_column(buf, idx)?);
            } else {
                row.push(Value::Null);
            }
        }
        Ok(row)
    }

    pub fn decode_selected_with_version(
        &self,
        buf: &[u8],
        needed_cols: &[bool],
    ) -> Result<(u64, Vec<Value>), BTreeError> {
        let ver = Self::decode_row_version(buf)?;
        Ok((ver, self.decode_selected(buf, needed_cols)?))
    }

    pub fn null_bitmap_len(&self) -> usize {
        self.null_bitmap_len
    }
}

fn write_varlen_slice(buf: &mut Vec<u8>, fixed_end: usize, dir_index: usize, data: &[u8]) {
    let offset = buf.len() as u32;
    let len = data.len() as u32;
    buf.extend_from_slice(data);
    let dir_pos = fixed_end + dir_index * 8;
    buf[dir_pos..dir_pos + 4].copy_from_slice(&offset.to_le_bytes());
    buf[dir_pos + 4..dir_pos + 8].copy_from_slice(&len.to_le_bytes());
}
