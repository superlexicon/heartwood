use std::cmp::Ordering;

use heartwood_wal::WalError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Threshold (`2 KiB`) up to which `BLOB` values stay inline inside the `8 KiB` Slotted-Page B+Tree tuple.
/// Larger blobs store a compact `BlobManifestRef` pointing to `2 MiB` encrypted quorum chunks.
pub const INLINE_BLOB_THRESHOLD: usize = 2048;

#[derive(Debug, Error)]
pub enum BTreeError {
    #[error("Storage WAL error: {0}")]
    Wal(#[from] WalError),
    #[error("Duplicate key violation in B+Tree space {space_id}")]
    DuplicateKey { space_id: u32 },
    #[error("Corrupt tuple or key encoding: {0}")]
    CorruptEncoding(String),
    #[error("Schema type mismatch for column '{column}': expected {expected:?}, got {actual:?}")]
    TypeMismatch {
        column: String,
        expected: DataType,
        actual: DataType,
    },
    #[error("Page overflow on space {space_id}: key too large ({size} bytes)")]
    KeyTooLarge { space_id: u32, size: usize },
    #[error("Corrupt B+Tree structure in space {space_id}: {reason}")]
    CorruptTree { space_id: u32, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataType {
    Uuid,
    BigInt,
    /// Algebraic delta-only 64-bit integer (`CREDIT`/`DEBIT`, blind `SET` prohibited).
    Counter,
    /// Algebraic delta-only 128-bit fixed-point ledger balance (`CREDIT`/`DEBIT` + bounds, blind `SET` prohibited).
    Ledger,
    Double,
    Bool,
    Timestamp,
    Text,
    Bytes,
    /// Hybrid native `BLOB` column (`<= 2 KiB` inline bytes; `> 2 KiB` pointer-backed `BlobManifestRef`).
    Blob,
    JsonDoc,
}

impl DataType {
    pub const fn fixed_byte_len(self) -> Option<usize> {
        match self {
            Self::Uuid => Some(16),
            Self::Ledger => Some(16),
            Self::BigInt | Self::Counter | Self::Double | Self::Timestamp => Some(8),
            Self::Bool => Some(1),
            Self::Text | Self::Bytes | Self::Blob | Self::JsonDoc => None,
        }
    }

    pub const fn is_algebraic_delta_only(self) -> bool {
        matches!(self, Self::Ledger | Self::Counter)
    }
}

/// Content-addressed manifest pointing to `2 MiB` `ChaCha20-Poly1305` + `BLAKE3` quorum chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobManifestRef {
    pub blob_id: String,
    pub total_size: u64,
    pub mime_type: String,
    pub chunk_hashes: Vec<String>,
}

/// First-class `BLOB` column payload stored inside a SQL tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobValue {
    Inline {
        mime_type: String,
        data: Vec<u8>,
    },
    ChunkedRef(BlobManifestRef),
}

impl BlobValue {
    pub fn total_size(&self) -> u64 {
        match self {
            Self::Inline { data, .. } => data.len() as u64,
            Self::ChunkedRef(r) => r.total_size,
        }
    }

    pub fn mime_type(&self) -> &str {
        match self {
            Self::Inline { mime_type, .. } => mime_type,
            Self::ChunkedRef(r) => &r.mime_type,
        }
    }

    pub fn blob_hash_hex(&self) -> String {
        match self {
            Self::Inline { data, .. } => blake3::hash(data).to_hex().to_string(),
            Self::ChunkedRef(r) => r.blob_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    Null,
    Uuid(Uuid),
    BigInt(i64),
    Ledger(i128),
    Double(f64),
    Bool(bool),
    Timestamp(i64),
    Text(String),
    Bytes(Vec<u8>),
    Blob(BlobValue),
    JsonDoc(serde_json::Value),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_total(other) == Ordering::Equal
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp_total(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_total(other)
    }
}

impl Value {
    pub fn data_type(&self) -> Option<DataType> {
        match self {
            Self::Null => None,
            Self::Uuid(_) => Some(DataType::Uuid),
            Self::BigInt(_) => Some(DataType::BigInt),
            Self::Ledger(_) => Some(DataType::Ledger),
            Self::Double(_) => Some(DataType::Double),
            Self::Bool(_) => Some(DataType::Bool),
            Self::Timestamp(_) => Some(DataType::Timestamp),
            Self::Text(_) => Some(DataType::Text),
            Self::Bytes(_) => Some(DataType::Bytes),
            Self::Blob(_) => Some(DataType::Blob),
            Self::JsonDoc(_) => Some(DataType::JsonDoc),
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Ledger(v) => Some(*v),
            Self::BigInt(n) => Some(*n as i128),
            Self::Timestamp(n) => Some(*n as i128),
            _ => None,
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Uuid(u) => serde_json::Value::String(u.to_string()),
            Self::BigInt(n) => serde_json::json!(*n),
            Self::Ledger(n) => {
                if let Ok(i64_val) = i64::try_from(*n) {
                    serde_json::json!(i64_val)
                } else {
                    serde_json::Value::String(n.to_string())
                }
            }
            Self::Double(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Timestamp(ts) => serde_json::json!(*ts),
            Self::Text(s) => serde_json::Value::String(s.clone()),
            Self::Bytes(b) => serde_json::Value::String(format!("0x{}", hex_encode(b))),
            Self::Blob(bv) => match bv {
                BlobValue::Inline { mime_type, data } => serde_json::json!({
                    "kind": "inline",
                    "mime_type": mime_type,
                    "size": data.len(),
                    "blake3": blake3::hash(data).to_hex().to_string(),
                    "hex": format!("0x{}", hex_encode(data)),
                }),
                BlobValue::ChunkedRef(r) => serde_json::json!({
                    "kind": "chunked_ref",
                    "blob_id": r.blob_id,
                    "mime_type": r.mime_type,
                    "size": r.total_size,
                    "total_size": r.total_size,
                    "chunks": r.chunk_hashes.len(),
                    "chunk_hashes": r.chunk_hashes,
                }),
            },
            Self::JsonDoc(doc) => doc.clone(),
        }
    }

    pub fn cmp_total(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Null, _) => Ordering::Less,
            (_, Self::Null) => Ordering::Greater,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::BigInt(a), Self::BigInt(b)) => a.cmp(b),
            (Self::Ledger(a), Self::Ledger(b)) => a.cmp(b),
            (Self::Ledger(a), Self::BigInt(b)) => a.cmp(&(*b as i128)),
            (Self::BigInt(a), Self::Ledger(b)) => (*a as i128).cmp(b),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::BigInt(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Timestamp(a), Self::BigInt(b)) => a.cmp(b),
            (Self::Double(a), Self::Double(b)) => f64_total_key(*a).cmp(&f64_total_key(*b)),
            (Self::BigInt(a), Self::Double(b)) => {
                f64_total_key(*a as f64).cmp(&f64_total_key(*b))
            }
            (Self::Double(a), Self::BigInt(b)) => {
                f64_total_key(*a).cmp(&f64_total_key(*b as f64))
            }
            (Self::Ledger(a), Self::Double(b)) => {
                f64_total_key(*a as f64).cmp(&f64_total_key(*b))
            }
            (Self::Double(a), Self::Ledger(b)) => {
                f64_total_key(*a).cmp(&f64_total_key(*b as f64))
            }
            (Self::Uuid(a), Self::Uuid(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            (Self::Blob(a), Self::Blob(b)) => a.blob_hash_hex().cmp(&b.blob_hash_hex()),
            (Self::JsonDoc(a), Self::JsonDoc(b)) => a.to_string().cmp(&b.to_string()),
            _ => type_rank(self).cmp(&type_rank(other)),
        }
    }
}

fn type_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::BigInt(_) | Value::Ledger(_) | Value::Timestamp(_) => 2,
        Value::Double(_) => 3,
        Value::Uuid(_) => 4,
        Value::Text(_) => 5,
        Value::Bytes(_) => 6,
        Value::Blob(_) => 7,
        Value::JsonDoc(_) => 8,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn f64_total_key(val: f64) -> u64 {
    let bits = if val == 0.0 { 0.0f64.to_bits() } else { val.to_bits() };
    if (bits & (1u64 << 63)) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

/// Encodes a single or composite key into lexicographically byte-sortable form so B+Tree
/// internal & leaf searches compare raw byte slices directly (`memcmp`) without deserializing.
pub fn encode_sortable_key(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 18);
    for val in values {
        match val {
            Value::Null => out.push(0x00),
            Value::Bool(b) => {
                out.push(0x01);
                out.push(u8::from(*b));
            }
            Value::BigInt(n) | Value::Timestamp(n) => {
                out.push(0x02);
                let biased = (*n as u64) ^ (1u64 << 63);
                out.extend_from_slice(&biased.to_be_bytes());
            }
            Value::Ledger(n) => {
                out.push(0x03);
                let biased = (*n as u128) ^ (1u128 << 127);
                out.extend_from_slice(&biased.to_be_bytes());
            }
            Value::Double(f) => {
                out.push(0x04);
                out.extend_from_slice(&f64_total_key(*f).to_be_bytes());
            }
            Value::Uuid(u) => {
                out.push(0x05);
                out.extend_from_slice(u.as_bytes());
            }
            Value::Text(s) => {
                out.push(0x06);
                encode_null_escaped_bytes(s.as_bytes(), &mut out);
            }
            Value::Bytes(b) => {
                out.push(0x07);
                encode_null_escaped_bytes(b, &mut out);
            }
            Value::Blob(bv) => {
                out.push(0x08);
                encode_null_escaped_bytes(bv.blob_hash_hex().as_bytes(), &mut out);
            }
            Value::JsonDoc(doc) => {
                out.push(0x09);
                let s = serde_json::to_vec(doc).unwrap_or_default();
                encode_null_escaped_bytes(&s, &mut out);
            }
        }
    }
    out
}

fn encode_null_escaped_bytes(raw: &[u8], out: &mut Vec<u8>) {
    for &b in raw {
        if b == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}
