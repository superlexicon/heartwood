use std::collections::BTreeMap;

use heartwood_btree::{DataType, TupleLayout};
use serde::{Deserialize, Serialize};

use crate::ast::{ColumnDef, CreateIndexStmt, CreateTableStmt, HistoryPolicy, SqlError};

pub const SPACE_TX_IDEMPOTENCY: u32 = 2;
pub const SPACE_BLOB_MANIFESTS: u32 = 3;
pub const SPACE_HISTORY_ARCHIVES: u32 = 4;
pub const SPACE_TX_IDEMPOTENCY_EXPIRY: u32 = 6;
pub const SPACE_CATALOG_HISTORY: u32 = 7;
pub const SPACE_ROLLBACK_AUDIT: u32 = 8;
pub const SPACE_GOVERNANCE_POLICY: u32 = 9;
pub const SPACE_FROZEN_PRINCIPALS: u32 = 10;
pub const SPACE_ADMIN_ROLES: u32 = 11;
pub const SPACE_ADMIN_ACCOUNTS: u32 = 12;
pub const SPACE_E2EE_SCOPE_GRANTS: u32 = 13;
pub const SPACE_DECRYPTION_AUDIT: u32 = 14;
pub const SPACE_SECURITY_THREATS: u32 = 15;
pub const SPACE_NODE_TELEMETRY: u32 = 16;
pub const SPACE_AUTOSCALE_STATE: u32 = 17;
pub const SPACE_ACME_CHALLENGES: u32 = 18;
pub const SPACE_TLS_CERTIFICATES: u32 = 19;
pub const SPACE_HOSTED_APPS: u32 = 20;
pub const SPACE_SERVICE_ROLES: u32 = 21;
pub const SPACE_SERVICE_ACCOUNTS: u32 = 22;
pub const FIRST_USER_SPACE_ID: u32 = 100;

/// Consensus-enforced structural blast-radius mode for non-human Side-App `service_role`s and
/// `ServicePrincipal` accounts (`SPACE_SERVICE_ROLES` / `SPACE_SERVICE_ACCOUNTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAccessMode {
    /// May execute `POST /service/v1/sql/query` (`SELECT` only) and `/service/v1/changes/*` streams
    /// (plus `_stream_acks` checkpointing); hard-blocked from all `.hws` mutations & `/blobs` uploads.
    QueryOnly,
    /// May ONLY invoke allowlisted `.hws` `auth: service(...)` mutation endpoints (and `/blobs` if
    /// granted `blobs:write`); hard-blocked from all `SELECT` queries and changefeed reads.
    MutateOnly,
    /// May execute both allowlisted table `SELECT`s/changefeeds and allowlisted `.hws` service mutations.
    QueryAndMutate,
}

impl ServiceAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueryOnly => "query_only",
            Self::MutateOnly => "mutate_only",
            Self::QueryAndMutate => "query_and_mutate",
        }
    }

    pub fn from_ident(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "query_only" | "read_only" | "readonly" => Some(Self::QueryOnly),
            "mutate_only" | "write_only" | "writeonly" => Some(Self::MutateOnly),
            "query_and_mutate" | "read_write" | "readwrite" => Some(Self::QueryAndMutate),
            _ => None,
        }
    }

    pub fn allows_queries_and_streams(self) -> bool {
        matches!(self, Self::QueryOnly | Self::QueryAndMutate)
    }

    pub fn allows_mutations_and_blobs(self) -> bool {
        matches!(self, Self::MutateOnly | Self::QueryAndMutate)
    }

    /// Combines multiple assigned `service_role` modes into the union of their capabilities.
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::QueryOnly, Self::QueryOnly) => Self::QueryOnly,
            (Self::MutateOnly, Self::MutateOnly) => Self::MutateOnly,
            _ => Self::QueryAndMutate,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub name: String,
    pub data_type: DataType,
    pub not_null: bool,
    pub redacted: bool,
    pub untracked: bool,
    #[serde(default)]
    pub e2ee: bool,
    pub ledger_min: Option<i128>,
    pub ledger_max: Option<i128>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSchema {
    pub name: String,
    pub space_id: u32,
    pub col_indices: Vec<usize>,
    pub unique: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignKeySchema {
    pub col_idx: usize,
    pub col_name: String,
    pub ref_table: String,
    pub ref_col_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub space_id: u32,
    pub columns: Vec<ColumnSchema>,
    pub pk_indices: Vec<usize>,
    pub indexes: Vec<IndexSchema>,
    pub foreign_keys: Vec<ForeignKeySchema>,
    pub history: HistoryPolicy,
    /// Auto-generated companion history table name (e.g. `Some("wallets_history")`).
    pub history_table_name: Option<String>,
    /// `true` when this table is a compiler-protected immutable Heartwood `*_history` table.
    pub is_history_table: bool,
    /// Source table name if `is_history_table == true`.
    pub history_of: Option<String>,
    /// `true` when created via `CREATE TIME SERIES TABLE` (append-only, zero `_history` double-write).
    #[serde(default)]
    pub is_timeseries: bool,
    /// Name of the `TIMESTAMP` column driving `RETENTION` compaction & clustered time ordering.
    #[serde(default)]
    pub timeseries_ts_col: Option<String>,
    /// Retention window in milliseconds (`None` = retain forever).
    #[serde(default)]
    pub retention_ms: Option<u64>,
}

impl TableSchema {
    pub fn tuple_layout(&self) -> TupleLayout {
        TupleLayout::new(self.columns.iter().map(|c| c.data_type).collect())
    }

    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }
}

/// Persistent relational, history, & NoSQL schema catalog stored atomically with B+Tree checkpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub next_space_id: u32,
    pub tables: BTreeMap<String, TableSchema>,
    pub nosql_collections: BTreeMap<String, u32>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            next_space_id: FIRST_USER_SPACE_ID,
            tables: BTreeMap::new(),
            nosql_collections: BTreeMap::new(),
        }
    }
}

impl Catalog {
    pub fn from_bytes_or_default(raw: Option<&[u8]>) -> Result<Self, SqlError> {
        match raw {
            Some(bytes) if !bytes.is_empty() => bincode::deserialize(bytes)
                .map_err(|e| SqlError::SchemaViolation(format!("Corrupt catalog metadata: {e}"))),
            _ => Ok(Self::default()),
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, SqlError> {
        bincode::serialize(self)
            .map_err(|e| SqlError::SchemaViolation(format!("Failed to encode catalog: {e}")))
    }

    pub fn alloc_space_id(&mut self) -> u32 {
        let id = self.next_space_id;
        self.next_space_id += 1;
        id
    }

    pub fn ensure_nosql_collection(&mut self, name: &str) -> (u32, bool) {
        let key = name.to_ascii_lowercase();
        if let Some(&space_id) = self.nosql_collections.get(&key) {
            (space_id, false)
        } else {
            let space_id = self.alloc_space_id();
            self.nosql_collections.insert(key, space_id);
            (space_id, true)
        }
    }

    /// Creates the Living-Ring entity table AND (if `stmt.history.enabled`) automatically generates
    /// its immutable Heartwood `<table>_history` companion table + secondary LSN/HLC indexes!
    /// Returns all newly created `TableSchema`s so the executor can initialize their B+Tree spaces.
    pub fn create_table(&mut self, stmt: &CreateTableStmt) -> Result<Vec<TableSchema>, SqlError> {
        if stmt.name.ends_with("_history") {
            return Err(SqlError::SchemaViolation(format!(
                "Table name '{}' is reserved for engine-managed Heartwood history tables",
                stmt.name
            )));
        }
        if self.tables.contains_key(&stmt.name) {
            if stmt.if_not_exists {
                return Ok(Vec::new());
            }
            return Err(SqlError::TableAlreadyExists(stmt.name.clone()));
        }

        for c in &stmt.columns {
            if c.e2ee
                && !matches!(
                    c.data_type,
                    DataType::Text | DataType::Bytes | DataType::Blob
                )
            {
                return Err(SqlError::SchemaViolation(format!(
                    "Column '{}.{}' cannot use E2EE with data type {:?} (supported: TEXT, BYTES, BLOB)",
                    stmt.name, c.name, c.data_type
                )));
            }
        }

        let columns: Vec<ColumnSchema> = stmt
            .columns
            .iter()
            .map(|c: &ColumnDef| ColumnSchema {
                name: c.name.clone(),
                data_type: c.data_type,
                not_null: c.not_null,
                redacted: c.redacted,
                untracked: c.untracked,
                e2ee: c.e2ee,
                ledger_min: c.ledger_min,
                ledger_max: c.ledger_max,
            })
            .collect();

        let mut pk_indices = Vec::with_capacity(stmt.primary_key.len());
        for pk_col in &stmt.primary_key {
            let idx = columns
                .iter()
                .position(|c| c.name == *pk_col)
                .ok_or_else(|| SqlError::UnknownColumn(pk_col.clone()))?;
            if columns[idx].e2ee {
                return Err(SqlError::SchemaViolation(format!(
                    "PRIMARY KEY column '{}.{}' cannot be marked E2EE",
                    stmt.name, pk_col
                )));
            }
            if !pk_indices.contains(&idx) {
                pk_indices.push(idx);
            }
        }

        let mut foreign_keys = Vec::new();
        for fk in &stmt.foreign_keys {
            let col_idx = columns
                .iter()
                .position(|c| c.name == fk.column)
                .ok_or_else(|| SqlError::UnknownColumn(fk.column.clone()))?;
            if columns[col_idx].e2ee {
                return Err(SqlError::SchemaViolation(format!(
                    "FOREIGN KEY column '{}.{}' cannot be marked E2EE",
                    stmt.name, fk.column
                )));
            }

            if fk.ref_table != stmt.name {
                let parent = self
                    .tables
                    .get(&fk.ref_table)
                    .ok_or_else(|| SqlError::UnknownTable(fk.ref_table.clone()))?;
                let ref_idx = parent
                    .column_index(&fk.ref_column)
                    .ok_or_else(|| SqlError::UnknownColumn(fk.ref_column.clone()))?;
                let is_pk = parent.pk_indices == vec![ref_idx];
                let is_uniq = parent
                    .indexes
                    .iter()
                    .any(|ix| ix.unique && ix.col_indices == vec![ref_idx]);
                if !is_pk && !is_uniq {
                    return Err(SqlError::SchemaViolation(format!(
                        "FOREIGN KEY target '{}.{}' must be a PRIMARY KEY or UNIQUE column",
                        fk.ref_table, fk.ref_column
                    )));
                }
            }

            foreign_keys.push(ForeignKeySchema {
                col_idx,
                col_name: fk.column.clone(),
                ref_table: fk.ref_table.clone(),
                ref_col_name: fk.ref_column.clone(),
            });
        }

        let table_space_id = self.alloc_space_id();
        let mut indexes = Vec::new();
        for (u_i, uniq_cols) in stmt.unique_constraints.iter().enumerate() {
            let mut col_indices = Vec::with_capacity(uniq_cols.len());
            for uc in uniq_cols {
                let idx = columns
                    .iter()
                    .position(|c| c.name == *uc)
                    .ok_or_else(|| SqlError::UnknownColumn(uc.clone()))?;
                if columns[idx].e2ee {
                    return Err(SqlError::SchemaViolation(format!(
                        "UNIQUE column '{}.{}' cannot be marked E2EE (randomized AEAD nonces prohibit server-side equality indexing)",
                        stmt.name, uc
                    )));
                }
                col_indices.push(idx);
            }
            if col_indices == pk_indices {
                continue;
            }
            indexes.push(IndexSchema {
                name: format!("uniq_{}_{}_{}", stmt.name, uniq_cols.join("_"), u_i),
                space_id: self.alloc_space_id(),
                col_indices,
                unique: true,
            });
        }

        let hist_table_name = if !stmt.is_timeseries && stmt.history.enabled {
            Some(format!("{}_history", stmt.name))
        } else {
            None
        };

        // For TIME SERIES tables, ensure a secondary index on `(ts_col)` exists so retention
        // compaction prunes expired points in `O(log N + expired)` without scanning the whole table!
        if stmt.is_timeseries {
            if let Some(ref ts_col) = stmt.timeseries_ts_col {
                if let Some(ts_idx) = columns.iter().position(|c| c.name.eq_ignore_ascii_case(ts_col)) {
                    let already_indexed = indexes
                        .iter()
                        .any(|ix| ix.col_indices.first() == Some(&ts_idx));
                    if !already_indexed && pk_indices.first() != Some(&ts_idx) {
                        indexes.push(IndexSchema {
                            name: format!("idx_{}_ts", stmt.name),
                            space_id: self.alloc_space_id(),
                            col_indices: vec![ts_idx],
                            unique: false,
                        });
                    }
                }
            }
        }

        let base_schema = TableSchema {
            name: stmt.name.clone(),
            space_id: table_space_id,
            columns: columns.clone(),
            pk_indices: pk_indices.clone(),
            indexes,
            foreign_keys,
            history: if stmt.is_timeseries {
                HistoryPolicy::disabled()
            } else {
                stmt.history.clone()
            },
            history_table_name: hist_table_name.clone(),
            is_history_table: false,
            history_of: None,
            is_timeseries: stmt.is_timeseries,
            timeseries_ts_col: stmt.timeseries_ts_col.clone(),
            retention_ms: stmt.retention_ms,
        };
        self.tables.insert(stmt.name.clone(), base_schema.clone());

        let mut created = vec![base_schema];

        // Auto-generate the immutable normalized Heartwood `<table>_history` companion table!
        if let Some(h_name) = hist_table_name {
            let entity_id_dt = if pk_indices.len() == 1 {
                columns[pk_indices[0]].data_type
            } else {
                DataType::Text
            };

            let mut h_cols = vec![
                ColumnSchema {
                    name: "entity_id".into(),
                    data_type: entity_id_dt,
                    not_null: true,
                    redacted: false,
                    untracked: false,
                    e2ee: false,
                    ledger_min: None,
                    ledger_max: None,
                },
                ColumnSchema {
                    name: "block_lsn".into(),
                    data_type: DataType::BigInt,
                    not_null: true,
                    redacted: false,
                    untracked: false,
                    e2ee: false,
                    ledger_min: None,
                    ledger_max: None,
                },
                ColumnSchema {
                    name: "seq".into(),
                    data_type: DataType::BigInt,
                    not_null: true,
                    redacted: false,
                    untracked: false,
                    e2ee: false,
                    ledger_min: None,
                    ledger_max: None,
                },
                ColumnSchema {
                    name: "op".into(),
                    data_type: DataType::Text,
                    not_null: true,
                    redacted: false,
                    untracked: false,
                    e2ee: false,
                    ledger_min: None,
                    ledger_max: None,
                },
                ColumnSchema {
                    name: "hlc_ts".into(),
                    data_type: DataType::Timestamp,
                    not_null: true,
                    redacted: false,
                    untracked: false,
                    e2ee: false,
                    ledger_min: None,
                    ledger_max: None,
                },
            ];

            // Native binary delta & balance_after columns for every algebraic LEDGER / COUNTER column!
            for c in &columns {
                if c.data_type.is_algebraic_delta_only() && !c.redacted && !c.untracked {
                    let delta_dt = if c.data_type == DataType::Ledger {
                        DataType::Ledger
                    } else {
                        DataType::BigInt
                    };
                    h_cols.push(ColumnSchema {
                        name: format!("{}_delta", c.name),
                        data_type: delta_dt,
                        not_null: false,
                        redacted: false,
                        untracked: false,
                        e2ee: false,
                        ledger_min: None,
                        ledger_max: None,
                    });
                    h_cols.push(ColumnSchema {
                        name: format!("{}_after", c.name),
                        data_type: delta_dt,
                        not_null: false,
                        redacted: false,
                        untracked: false,
                        e2ee: false,
                        ledger_min: None,
                        ledger_max: None,
                    });
                }
            }

            h_cols.push(ColumnSchema {
                name: "changed_fields".into(),
                data_type: DataType::JsonDoc,
                not_null: true,
                redacted: false,
                untracked: false,
                e2ee: false,
                ledger_min: None,
                ledger_max: None,
            });
            h_cols.push(ColumnSchema {
                name: "context".into(),
                data_type: DataType::JsonDoc,
                not_null: false,
                redacted: false,
                untracked: false,
                e2ee: false,
                ledger_min: None,
                ledger_max: None,
            });
            h_cols.push(ColumnSchema {
                name: "prev_ver".into(),
                data_type: DataType::BigInt,
                not_null: true,
                redacted: false,
                untracked: false,
                e2ee: false,
                ledger_min: None,
                ledger_max: None,
            });
            h_cols.push(ColumnSchema {
                name: "prev_fields".into(),
                data_type: DataType::JsonDoc,
                not_null: false,
                redacted: false,
                untracked: false,
                e2ee: false,
                ledger_min: None,
                ledger_max: None,
            });

            let h_space_id = self.alloc_space_id();
            let h_indexes = vec![
                IndexSchema {
                    name: format!("idx_{h_name}_lsn"),
                    space_id: self.alloc_space_id(),
                    col_indices: vec![1, 2], // `(block_lsn, seq)` for ordered `.changes(since_lsn)` catch-up!
                    unique: false,
                },
                IndexSchema {
                    name: format!("idx_{h_name}_hlc"),
                    space_id: self.alloc_space_id(),
                    col_indices: vec![4], // `hlc_ts` for time-range audits & HOT -> ARCHIVE rollover!
                    unique: false,
                },
            ];

            let hist_schema = TableSchema {
                name: h_name.clone(),
                space_id: h_space_id,
                columns: h_cols,
                pk_indices: vec![0, 1, 2], // `(entity_id, block_lsn, seq)` clustered chronological PK!
                indexes: h_indexes,
                foreign_keys: Vec::new(),
                history: HistoryPolicy::disabled(),
                history_table_name: None,
                is_history_table: true,
                history_of: Some(stmt.name.clone()),
                is_timeseries: false,
                timeseries_ts_col: None,
                retention_ms: None,
            };
            self.tables.insert(h_name, hist_schema.clone());
            created.push(hist_schema);
        }

        Ok(created)
    }

    pub fn add_index(&mut self, stmt: &CreateIndexStmt) -> Result<Option<IndexSchema>, SqlError> {
        let existing = {
            let tbl = self
                .tables
                .get(&stmt.table)
                .ok_or_else(|| SqlError::UnknownTable(stmt.table.clone()))?;
            if tbl.indexes.iter().any(|i| i.name == stmt.name) {
                if stmt.if_not_exists {
                    return Ok(None);
                }
                return Err(SqlError::SchemaViolation(format!(
                    "Index '{}' already exists on '{}'",
                    stmt.name, stmt.table
                )));
            }
            let mut idxs = Vec::with_capacity(stmt.columns.len());
            for c in &stmt.columns {
                let idx = tbl
                    .column_index(c)
                    .ok_or_else(|| SqlError::UnknownColumn(c.clone()))?;
                if tbl.columns[idx].e2ee {
                    return Err(SqlError::SchemaViolation(format!(
                        "Cannot create index '{}' on E2EE column '{}.{}'",
                        stmt.name, stmt.table, c
                    )));
                }
                idxs.push(idx);
            }
            idxs
        };

        let space_id = self.alloc_space_id();
        let ix = IndexSchema {
            name: stmt.name.clone(),
            space_id,
            col_indices: existing,
            unique: stmt.unique,
        };
        self.tables
            .get_mut(&stmt.table)
            .unwrap()
            .indexes
            .push(ix.clone());
        Ok(Some(ix))
    }
}
