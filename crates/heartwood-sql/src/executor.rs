use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use heartwood_btree::{
    BPlusTree, BTreeError, BlobManifestRef, BlobValue, DataType, INLINE_BLOB_THRESHOLD,
    TupleLayout, Value, encode_sortable_key,
};
use heartwood_wal::{PageSource, SavepointOverlay};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ast::{
    AggFunc, AlterTableStmt, AssertStmt, BinaryOp, DeleteStmt, Expr, InsertStmt, JoinKind,
    SelectItem, SelectStmt, SqlError, Statement, UnaryOp, UpdateStmt,
};
use crate::catalog::{Catalog, ColumnSchema, IndexSchema, TableSchema};
use crate::parser::PreparedPlanCache;
use crate::planner::{AccessPath, JoinAlgorithm, RightProbeKind, RulePlanner, choose_access_path};

/// Bound parameters passed to a deterministic SQL query or mutation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SqlParams {
    pub positional: Vec<Value>,
    pub named: BTreeMap<String, Value>,
}

impl SqlParams {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(mut self, val: impl Into<SqlParamValue>) -> Self {
        self.positional.push(val.into().0);
        self
    }

    pub fn bind_named(mut self, key: impl Into<String>, val: impl Into<SqlParamValue>) -> Self {
        self.named.insert(key.into(), val.into().0);
        self
    }

    pub fn from_json_value(v: &serde_json::Value) -> Self {
        let mut out = Self::new();
        match v {
            serde_json::Value::Array(arr) => {
                for item in arr {
                    out.positional.push(json_to_sql_value(item));
                }
            }
            serde_json::Value::Object(map) => {
                for (k, item) in map {
                    if let Ok(pos) = k.trim_start_matches('$').parse::<usize>() {
                        if pos >= 1 {
                            if out.positional.len() < pos {
                                out.positional.resize(pos, Value::Null);
                            }
                            out.positional[pos - 1] = json_to_sql_value(item);
                            continue;
                        }
                    }
                    out.named
                        .insert(k.trim_start_matches(':').to_string(), json_to_sql_value(item));
                }
            }
            _ => {}
        }
        out
    }
}

pub struct SqlParamValue(pub Value);

impl From<Value> for SqlParamValue {
    fn from(v: Value) -> Self {
        Self(v)
    }
}
impl From<Uuid> for SqlParamValue {
    fn from(u: Uuid) -> Self {
        Self(Value::Uuid(u))
    }
}
impl From<i64> for SqlParamValue {
    fn from(n: i64) -> Self {
        Self(Value::BigInt(n))
    }
}
impl From<i128> for SqlParamValue {
    fn from(n: i128) -> Self {
        Self(Value::Ledger(n))
    }
}
impl From<f64> for SqlParamValue {
    fn from(f: f64) -> Self {
        Self(Value::Double(f))
    }
}
impl From<bool> for SqlParamValue {
    fn from(b: bool) -> Self {
        Self(Value::Bool(b))
    }
}
impl From<String> for SqlParamValue {
    fn from(s: String) -> Self {
        Self(Value::Text(s))
    }
}
impl From<&str> for SqlParamValue {
    fn from(s: &str) -> Self {
        Self(Value::Text(s.to_owned()))
    }
}
impl From<&String> for SqlParamValue {
    fn from(s: &String) -> Self {
        Self(Value::Text(s.clone()))
    }
}
impl From<Vec<u8>> for SqlParamValue {
    fn from(b: Vec<u8>) -> Self {
        Self(Value::Bytes(b))
    }
}
impl From<&[u8]> for SqlParamValue {
    fn from(b: &[u8]) -> Self {
        Self(Value::Bytes(b.to_vec()))
    }
}
impl From<BlobValue> for SqlParamValue {
    fn from(bv: BlobValue) -> Self {
        Self(Value::Blob(bv))
    }
}
impl From<BlobManifestRef> for SqlParamValue {
    fn from(r: BlobManifestRef) -> Self {
        Self(Value::Blob(BlobValue::ChunkedRef(r)))
    }
}
impl From<serde_json::Value> for SqlParamValue {
    fn from(v: serde_json::Value) -> Self {
        Self(Value::JsonDoc(v))
    }
}

pub fn json_to_sql_value(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::BigInt(i)
            } else if let Some(u) = n.as_u64() {
                Value::Ledger(u as i128)
            } else if let Some(f) = n.as_f64() {
                Value::Double(f)
            } else {
                Value::Null
            }
        }
        serde_json::Value::String(s) => Value::Text(s.clone()),
        other => Value::JsonDoc(other.clone()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaOp {
    Insert,
    Update,
    Credit,
    Debit,
    Delete,
}

impl DeltaOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Credit => "CREDIT",
            Self::Debit => "DEBIT",
            Self::Delete => "DELETE",
        }
    }
}

/// Unified Living-Ring + Heartwood-History delta emitted atomically on mutation.
/// Powers both the immutable `<table>_history` audit record and real-time `.changes(since_lsn)` feeds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowDelta {
    pub table: String,
    pub op: DeltaOp,
    pub pk: String,
    pub row_ver: u64,
    pub seq: u32,
    pub old_doc: Option<serde_json::Value>,
    pub new_doc: Option<serde_json::Value>,
    pub changed_fields: serde_json::Value,
    pub context: Option<serde_json::Value>,
    /// `(column_name, signed_delta, balance_after)` for every touched `LEDGER`/`COUNTER` column.
    pub ledger_deltas: Vec<(String, i128, i128)>,
    /// Any `> 2 KiB` out-of-band `BlobManifestRef` values newly linked by this mutation.
    pub referenced_blobs: Vec<BlobManifestRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub include_archive_table: Option<String>,
}

impl QueryResultSet {
    pub fn to_json_rows(&self) -> Vec<serde_json::Value> {
        self.rows
            .iter()
            .map(|row| {
                let mut obj = serde_json::Map::with_capacity(self.columns.len());
                for (col, val) in self.columns.iter().zip(row.iter()) {
                    obj.insert(col.clone(), val.to_json());
                }
                serde_json::Value::Object(obj)
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub enum ExecutionOutput {
    Ddl,
    Mutation {
        rows_affected: u64,
        deltas: Vec<RowDelta>,
    },
    Query(QueryResultSet),
    WatchChanges {
        target: String,
        since_lsn: u64,
    },
}

pub struct SqlExecutor {
    pub cache: PreparedPlanCache,
    pub planner: RulePlanner,
}

impl Default for SqlExecutor {
    fn default() -> Self {
        Self {
            cache: PreparedPlanCache::new(),
            planner: RulePlanner::default(),
        }
    }
}

#[derive(Clone)]
struct RowSchemaMeta {
    /// `(table_qualifier, col_name)` built ONCE per query stage and shared via `Arc`.
    cols: Vec<(String, String)>,
}

impl RowSchemaMeta {
    fn empty() -> Arc<Self> {
        Arc::new(Self { cols: Vec::new() })
    }

    fn for_table(table: &TableSchema, qualifier: &str) -> Arc<Self> {
        let cols = table
            .columns
            .iter()
            .map(|c| (qualifier.to_string(), c.name.clone()))
            .collect();
        Arc::new(Self { cols })
    }

    fn extend(&self, right_table: &TableSchema, right_qualifier: &str) -> Arc<Self> {
        let mut cols = Vec::with_capacity(self.cols.len() + right_table.columns.len());
        cols.extend_from_slice(&self.cols);
        for c in &right_table.columns {
            cols.push((right_qualifier.to_string(), c.name.clone()));
        }
        Arc::new(Self { cols })
    }
}

#[derive(Clone)]
struct EvalRowContext {
    schema: Arc<RowSchemaMeta>,
    vals: Vec<Value>,
    /// `(table_qualifier, row_ver)` supporting virtual `_version` / `row_version` projections.
    vers: Vec<(String, u64)>,
}

impl EvalRowContext {
    fn empty() -> Self {
        Self {
            schema: RowSchemaMeta::empty(),
            vals: Vec::new(),
            vers: Vec::new(),
        }
    }

    fn from_table_row(
        table: &TableSchema,
        qualifier: &str,
        row_ver: u64,
        values: &[Value],
    ) -> Self {
        Self {
            schema: RowSchemaMeta::for_table(table, qualifier),
            vals: values.to_vec(),
            vers: vec![(qualifier.to_string(), row_ver)],
        }
    }

    fn with_shared_schema(
        schema: &Arc<RowSchemaMeta>,
        qualifier: &str,
        row_ver: u64,
        values: Vec<Value>,
    ) -> Self {
        Self {
            schema: Arc::clone(schema),
            vals: values,
            vers: vec![(qualifier.to_string(), row_ver)],
        }
    }

    fn extend_with_schema(
        &self,
        joined_schema: &Arc<RowSchemaMeta>,
        right_qualifier: &str,
        right_col_len: usize,
        right_ver_and_values: Option<(u64, &[Value])>,
    ) -> Self {
        let mut vals = Vec::with_capacity(self.vals.len() + right_col_len);
        vals.extend_from_slice(&self.vals);
        let mut vers = Vec::with_capacity(self.vers.len() + 1);
        vers.extend_from_slice(&self.vers);
        if let Some((r_ver, rv)) = right_ver_and_values {
            vals.extend_from_slice(rv);
            vers.push((right_qualifier.to_string(), r_ver));
        } else {
            vals.resize(self.vals.len() + right_col_len, Value::Null);
            vers.push((right_qualifier.to_string(), 0));
        }
        Self {
            schema: Arc::clone(joined_schema),
            vals,
            vers,
        }
    }

    fn resolve(&self, table_opt: Option<&str>, col_name: &str) -> Result<Value, SqlError> {
        if let Some(q) = table_opt {
            for ((t, c), v) in self.schema.cols.iter().zip(self.vals.iter()) {
                if t.eq_ignore_ascii_case(q) && c.eq_ignore_ascii_case(col_name) {
                    return Ok(v.clone());
                }
            }
            if col_name.eq_ignore_ascii_case("_version")
                || col_name.eq_ignore_ascii_case("row_version")
            {
                if let Some((_, ver)) = self.vers.iter().find(|(t, _)| t.eq_ignore_ascii_case(q)) {
                    return Ok(Value::BigInt(*ver as i64));
                }
            }
        } else {
            for ((_, c), v) in self.schema.cols.iter().zip(self.vals.iter()) {
                if c.eq_ignore_ascii_case(col_name) {
                    return Ok(v.clone());
                }
            }
            if (col_name.eq_ignore_ascii_case("_version")
                || col_name.eq_ignore_ascii_case("row_version"))
                && !self.vers.is_empty()
            {
                return Ok(Value::BigInt(self.vers[0].1 as i64));
            }
        }
        Err(SqlError::UnknownColumn(match table_opt {
            Some(t) => format!("{t}.{col_name}"),
            None => col_name.to_string(),
        }))
    }
}

enum EvaluatedAssignment {
    Standard {
        col_idx: usize,
        val: Value,
    },
    AlgebraicDelta {
        col_idx: usize,
        is_credit: bool,
        signed_delta: i128,
        next_i128: i128,
        val: Value,
    },
}

impl SqlExecutor {
    /// Executes a read-only `SELECT` query against any `PageSource` (including a zero-lock `SnapshotView`).
    pub fn execute_query_readonly(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        sql: &str,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<QueryResultSet, SqlError> {
        let stmts = self.cache.parse_cached(sql)?;
        if stmts.len() != 1 {
            return Err(SqlError::SchemaViolation(
                "Read-only query must contain exactly 1 SELECT statement".into(),
            ));
        }
        match &stmts[0] {
            Statement::Select(sel) => {
                self.exec_select(storage, overlay, catalog, sel, params, hlc_ts)
            }
            _ => Err(SqlError::SchemaViolation(
                "Only SELECT is permitted on read-only query path".into(),
            )),
        }
    }

    pub fn execute_mutation(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &mut Catalog,
        sql: &str,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>), SqlError> {
        let (n, deltas, _) = self.execute_mutation_with_returning(
            storage,
            overlay,
            catalog,
            sql,
            params,
            wave_lsn,
            hlc_ts,
            base_read_lsn,
            event_seq,
        )?;
        Ok((n, deltas))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_mutation_with_returning(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &mut Catalog,
        sql: &str,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>, Option<QueryResultSet>), SqlError> {
        let stmts = self.cache.parse_cached(sql)?;
        let mut total_affected = 0u64;
        let mut all_deltas = Vec::new();
        let mut last_returning = None;
        let mut catalog_changed = false;

        for stmt in stmts.iter() {
            match stmt {
                Statement::CreateTable(ct) => {
                    let created_schemas = catalog.create_table(ct)?;
                    if !created_schemas.is_empty() {
                        for schema in &created_schemas {
                            BPlusTree::new(schema.space_id).ensure_initialized(storage, overlay)?;
                            for ix in &schema.indexes {
                                BPlusTree::new(ix.space_id).ensure_initialized(storage, overlay)?;
                            }
                        }
                        catalog_changed = true;
                    }
                }
                Statement::CreateIndex(ci) => {
                    if let Some(existing_tbl) = catalog.tables.get(&ci.table) {
                        if existing_tbl.is_history_table {
                            return Err(SqlError::ImmutableHistoryTable(ci.table.clone()));
                        }
                    }
                    if let Some(ix) = catalog.add_index(ci)? {
                        let ix_tree = BPlusTree::new(ix.space_id);
                        ix_tree.ensure_initialized(storage, overlay)?;
                        let tbl = catalog.tables.get(&ci.table).unwrap().clone();
                        let layout = tbl.tuple_layout();
                        let tbl_tree = BPlusTree::new(tbl.space_id);
                        for (pk_bytes, tuple_bytes) in
                            tbl_tree.range_scan(storage, Some(overlay), None, None)?
                        {
                            let row = layout.decode_all(&tuple_bytes)?;
                            insert_into_index(
                                storage, overlay, &tbl.name, &ix, &row, &pk_bytes,
                            )?;
                        }
                        catalog_changed = true;
                    }
                }
                Statement::AlterTable(alt) => {
                    self.exec_alter_table(storage, overlay, catalog, alt)?;
                    catalog_changed = true;
                }
                Statement::DropTable { name, if_exists } => {
                    if let Some(tbl) = catalog.tables.get(name) {
                        if tbl.is_history_table {
                            return Err(SqlError::ImmutableHistoryTable(name.clone()));
                        }
                    }
                    if let Some(removed) = catalog.tables.remove(name) {
                        if !removed.history.immutable_worm {
                            if let Some(h_name) = removed.history_table_name {
                                catalog.tables.remove(&h_name);
                            }
                        }
                        catalog_changed = true;
                    } else if !if_exists {
                        return Err(SqlError::UnknownTable(name.clone()));
                    }
                }
                Statement::Insert(ins) => {
                    let (n, deltas, ret) = self.exec_insert(
                        storage,
                        overlay,
                        catalog,
                        ins,
                        params,
                        wave_lsn,
                        hlc_ts,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Update(upd) => {
                    let (n, deltas, ret) = self.exec_update(
                        storage,
                        overlay,
                        catalog,
                        upd,
                        params,
                        wave_lsn,
                        hlc_ts,
                        base_read_lsn,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Delete(del) => {
                    let (n, deltas, ret) = self.exec_delete(
                        storage,
                        overlay,
                        catalog,
                        del,
                        params,
                        wave_lsn,
                        hlc_ts,
                        base_read_lsn,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Assert(asrt) => {
                    self.exec_assert(storage, Some(overlay), catalog, asrt, params, hlc_ts)?;
                }
                Statement::Select(_) | Statement::WatchChanges { .. } => {
                    return Err(SqlError::SchemaViolation(
                        "SELECT / WATCH CHANGES cannot be executed as a state-machine mutation"
                            .into(),
                    ));
                }
            }
        }

        if catalog_changed {
            overlay.set_catalog_meta(catalog.to_bytes()?);
        }

        Ok((total_affected, all_deltas, last_returning))
    }

    /// Fast DML-only execution path (`INSERT` / `UPDATE` / `DELETE` / `ASSERT`) reading `&Catalog`
    /// zero-copy without cloning `Arc<Catalog>` on the hot wave commit path.
    pub fn execute_dml_readonly_catalog(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        sql: &str,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>), SqlError> {
        let (n, deltas, _) = self.execute_dml_readonly_catalog_with_returning(
            storage,
            overlay,
            catalog,
            sql,
            params,
            wave_lsn,
            hlc_ts,
            base_read_lsn,
            event_seq,
        )?;
        Ok((n, deltas))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_dml_readonly_catalog_with_returning(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        sql: &str,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>, Option<QueryResultSet>), SqlError> {
        let stmts = self.cache.parse_cached(sql)?;
        let mut total_affected = 0u64;
        let mut all_deltas = Vec::new();
        let mut last_returning = None;

        for stmt in stmts.iter() {
            match stmt {
                Statement::Insert(ins) => {
                    let (n, deltas, ret) = self.exec_insert(
                        storage,
                        overlay,
                        catalog,
                        ins,
                        params,
                        wave_lsn,
                        hlc_ts,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Update(upd) => {
                    let (n, deltas, ret) = self.exec_update(
                        storage,
                        overlay,
                        catalog,
                        upd,
                        params,
                        wave_lsn,
                        hlc_ts,
                        base_read_lsn,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Delete(del) => {
                    let (n, deltas, ret) = self.exec_delete(
                        storage,
                        overlay,
                        catalog,
                        del,
                        params,
                        wave_lsn,
                        hlc_ts,
                        base_read_lsn,
                        event_seq,
                    )?;
                    total_affected += n;
                    all_deltas.extend(deltas);
                    if ret.is_some() {
                        last_returning = ret;
                    }
                }
                Statement::Assert(asrt) => {
                    self.exec_assert(storage, Some(overlay), catalog, asrt, params, hlc_ts)?;
                }
                _ => {
                    return Err(SqlError::SchemaViolation(
                        "DDL or SELECT encountered on DML-only fast path".into(),
                    ));
                }
            }
        }
        Ok((total_affected, all_deltas, last_returning))
    }

    fn exec_alter_table(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &mut Catalog,
        alt: &AlterTableStmt,
    ) -> Result<(), SqlError> {
        match alt {
            AlterTableStmt::AddColumn { table, column } => {
                if column.not_null {
                    return Err(SqlError::SchemaViolation(
                        "Expand/Contract violation: ALTER TABLE ADD COLUMN must be nullable during zero-downtime rolling upgrades".into(),
                    ));
                }
                let tbl = catalog
                    .tables
                    .get_mut(table)
                    .ok_or_else(|| SqlError::UnknownTable(table.clone()))?;
                if tbl.is_history_table {
                    return Err(SqlError::ImmutableHistoryTable(table.clone()));
                }
                if tbl.history.enabled && column.data_type.is_algebraic_delta_only() {
                    return Err(SqlError::SchemaViolation(
                        "Cannot ADD algebraic LEDGER/COUNTER column via ALTER TABLE on a WITH HISTORY table".into(),
                    ));
                }
                if tbl.column_index(&column.name).is_some() {
                    return Err(SqlError::SchemaViolation(format!(
                        "Column '{}' already exists on '{table}'",
                        column.name
                    )));
                }
                if column.e2ee
                    && !matches!(
                        column.data_type,
                        DataType::Text | DataType::Bytes | DataType::Blob
                    )
                {
                    return Err(SqlError::SchemaViolation(format!(
                        "Column '{table}.{}' cannot use E2EE with data type {:?} (supported: TEXT, BYTES, BLOB)",
                        column.name, column.data_type
                    )));
                }
                let old_layout = tbl.tuple_layout();
                tbl.columns.push(ColumnSchema {
                    name: column.name.clone(),
                    data_type: column.data_type,
                    not_null: false,
                    redacted: column.redacted,
                    untracked: column.untracked,
                    e2ee: column.e2ee,
                    ledger_min: column.ledger_min,
                    ledger_max: column.ledger_max,
                });
                let new_layout = tbl.tuple_layout();
                let tree = BPlusTree::new(tbl.space_id);
                for (pk_bytes, raw_tuple) in tree.range_scan(storage, Some(overlay), None, None)? {
                    let (ver, mut vals) = old_layout.decode_all_with_version(&raw_tuple)?;
                    vals.push(Value::Null);
                    let reencoded = new_layout.encode_with_version(ver, &vals)?;
                    tree.insert(storage, overlay, &pk_bytes, &reencoded, true)?;
                }
                Ok(())
            }
            AlterTableStmt::DropColumn { table, column } => {
                let tbl = catalog
                    .tables
                    .get_mut(table)
                    .ok_or_else(|| SqlError::UnknownTable(table.clone()))?;
                if tbl.is_history_table {
                    return Err(SqlError::ImmutableHistoryTable(table.clone()));
                }
                let col_idx = tbl
                    .column_index(column)
                    .ok_or_else(|| SqlError::UnknownColumn(column.clone()))?;
                if tbl.pk_indices.contains(&col_idx) {
                    return Err(SqlError::SchemaViolation(
                        "Cannot DROP PRIMARY KEY column".into(),
                    ));
                }
                if tbl.history.enabled && tbl.columns[col_idx].data_type.is_algebraic_delta_only() {
                    return Err(SqlError::SchemaViolation(
                        "Cannot DROP tracked LEDGER/COUNTER column on a WITH HISTORY table".into(),
                    ));
                }
                let old_layout = tbl.tuple_layout();
                tbl.columns.remove(col_idx);
                for pk in &mut tbl.pk_indices {
                    if *pk > col_idx {
                        *pk -= 1;
                    }
                }
                tbl.indexes.retain(|ix| !ix.col_indices.contains(&col_idx));
                for ix in &mut tbl.indexes {
                    for c in &mut ix.col_indices {
                        if *c > col_idx {
                            *c -= 1;
                        }
                    }
                }
                let new_layout = tbl.tuple_layout();
                let tree = BPlusTree::new(tbl.space_id);
                for (pk_bytes, raw_tuple) in tree.range_scan(storage, Some(overlay), None, None)? {
                    let (ver, mut vals) = old_layout.decode_all_with_version(&raw_tuple)?;
                    vals.remove(col_idx);
                    let reencoded = new_layout.encode_with_version(ver, &vals)?;
                    tree.insert(storage, overlay, &pk_bytes, &reencoded, true)?;
                }
                Ok(())
            }
        }
    }

    fn exec_assert(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        asrt: &AssertStmt,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<(), SqlError> {
        let val = self.eval_expr(
            storage,
            overlay,
            catalog,
            &asrt.condition,
            &EvalRowContext::empty(),
            params,
            hlc_ts,
        )?;
        if val != Value::Bool(true) {
            return Err(SqlError::AssertionFailed {
                message: asrt.message.clone(),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_insert(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        ins: &InsertStmt,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>, Option<QueryResultSet>), SqlError> {
        let table = catalog
            .tables
            .get(&ins.table)
            .ok_or_else(|| SqlError::UnknownTable(ins.table.clone()))?;
        if table.is_history_table {
            return Err(SqlError::ImmutableHistoryTable(table.name.clone()));
        }
        let layout = table.tuple_layout();
        let tree = BPlusTree::new(table.space_id);
        let empty_ctx = EvalRowContext::empty();

        let context_json = self.eval_optional_context(
            storage,
            Some(overlay),
            catalog,
            ins.context.as_ref(),
            &empty_ctx,
            params,
            hlc_ts,
        )?;

        let col_map: Vec<usize> = match &ins.columns {
            Some(cols) => {
                let mut m = Vec::with_capacity(cols.len());
                for c in cols {
                    m.push(
                        table
                            .column_index(c)
                            .ok_or_else(|| SqlError::UnknownColumn(c.clone()))?,
                    );
                }
                m
            }
            None => (0..table.columns.len()).collect(),
        };

        let mut inserted = 0u64;
        let mut deltas = Vec::new();
        let mut returning_inputs: Vec<(u64, Vec<Value>)> = Vec::new();

        for expr_row in &ins.rows {
            if expr_row.len() != col_map.len() {
                return Err(SqlError::SchemaViolation(format!(
                    "INSERT column count ({}) does not match value count ({})",
                    col_map.len(),
                    expr_row.len()
                )));
            }

            let mut row_vals = vec![Value::Null; table.columns.len()];
            for (expr, &target_idx) in expr_row.iter().zip(col_map.iter()) {
                let raw_val = self.eval_expr(
                    storage,
                    Some(overlay),
                    catalog,
                    expr,
                    &empty_ctx,
                    params,
                    hlc_ts,
                )?;
                row_vals[target_idx] = coerce_to_column_type(
                    &table.name,
                    &table.columns[target_idx].name,
                    table.columns[target_idx].data_type,
                    raw_val,
                )?;
            }

            validate_not_null(table, &row_vals)?;
            validate_e2ee_columns(table, &row_vals)?;
            validate_ledger_bounds(table, &row_vals)?;
            check_foreign_keys_on_child_write(storage, Some(overlay), catalog, table, &row_vals)?;

            let pk_vals: Vec<Value> = table
                .pk_indices
                .iter()
                .map(|&i| row_vals[i].clone())
                .collect();
            let pk_bytes = encode_sortable_key(&pk_vals);
            let encoded_tuple = layout.encode_with_version(wave_lsn, &row_vals)?;

            let row_sp = overlay.savepoint();
            let res: Result<(), SqlError> = (|| {
                tree.insert(storage, overlay, &pk_bytes, &encoded_tuple, false)
                    .map_err(|e| match e {
                        BTreeError::DuplicateKey { .. } => SqlError::UniqueViolation {
                            target: format!("{}.PRIMARY_KEY", table.name),
                        },
                        other => SqlError::BTree(other),
                    })?;

                for ix in &table.indexes {
                    insert_into_index(storage, overlay, &table.name, ix, &row_vals, &pk_bytes)?;
                }
                Ok(())
            })();

            match res {
                Ok(()) => {
                    overlay.release_savepoint(row_sp)?;
                    inserted += 1;
                    if !ins.returning.is_empty() {
                        returning_inputs.push((wave_lsn, row_vals.clone()));
                    }
                    let referenced_blobs = collect_referenced_blobs(&row_vals);

                    if table.history.enabled {
                        *event_seq += 1;
                        let seq = *event_seq;
                        let mut changed_map = serde_json::Map::new();
                        let mut ledger_deltas = Vec::new();
                        for (c, v) in table.columns.iter().zip(row_vals.iter()) {
                            if c.redacted || c.untracked {
                                continue;
                            }
                            changed_map.insert(c.name.clone(), v.to_json());
                            if c.data_type.is_algebraic_delta_only() {
                                let amt = v.as_i128().unwrap_or(0);
                                ledger_deltas.push((c.name.clone(), amt, amt));
                            }
                        }
                        let changed_fields = serde_json::Value::Object(changed_map);

                        record_history_row(
                            storage,
                            overlay,
                            catalog,
                            table,
                            &pk_vals,
                            wave_lsn,
                            seq,
                            DeltaOp::Insert,
                            hlc_ts,
                            0,
                            None,
                            Some(&row_vals),
                            &ledger_deltas,
                            &changed_fields,
                            None,
                            context_json.as_ref(),
                        )?;

                        deltas.push(RowDelta {
                            table: table.name.clone(),
                            op: DeltaOp::Insert,
                            pk: format_pk_string(&pk_vals),
                            row_ver: wave_lsn,
                            seq,
                            old_doc: None,
                            new_doc: Some(row_to_redacted_json(table, &row_vals)),
                            changed_fields,
                            context: context_json.clone(),
                            ledger_deltas,
                            referenced_blobs,
                        });
                    } else if !referenced_blobs.is_empty() {
                        deltas.push(RowDelta {
                            table: table.name.clone(),
                            op: DeltaOp::Insert,
                            pk: format_pk_string(&pk_vals),
                            row_ver: wave_lsn,
                            seq: 0,
                            old_doc: None,
                            new_doc: None,
                            changed_fields: serde_json::Value::Null,
                            context: None,
                            ledger_deltas: Vec::new(),
                            referenced_blobs,
                        });
                    }
                }
                Err(SqlError::UniqueViolation { .. }) if ins.on_conflict_do_nothing => {
                    overlay.rollback_to_savepoint(row_sp)?;
                }
                Err(e) => {
                    overlay.rollback_to_savepoint(row_sp)?;
                    return Err(e);
                }
            }
        }

        let ret_rs = self.project_returning_rows(
            storage,
            Some(overlay),
            catalog,
            table,
            &ins.returning,
            &returning_inputs,
            params,
            hlc_ts,
        )?;
        Ok((inserted, deltas, ret_rs))
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_update(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        upd: &UpdateStmt,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>, Option<QueryResultSet>), SqlError> {
        let table = catalog
            .tables
            .get(&upd.table)
            .ok_or_else(|| SqlError::UnknownTable(upd.table.clone()))?;
        if table.is_history_table {
            return Err(SqlError::ImmutableHistoryTable(table.name.clone()));
        }
        if table.is_timeseries {
            return Err(SqlError::AppendOnlyTimeSeries(table.name.clone()));
        }
        let layout = table.tuple_layout();
        let tree = BPlusTree::new(table.space_id);

        // Compile-time / pre-scan verification of algebraic LEDGER/COUNTER rules!
        let mut assign_targets = Vec::with_capacity(upd.assignments.len());
        let mut has_non_algebraic_assignment = false;
        for (col_name, expr) in &upd.assignments {
            let idx = table
                .column_index(col_name)
                .ok_or_else(|| SqlError::UnknownColumn(col_name.clone()))?;
            let col_schema = &table.columns[idx];
            let is_credit_or_debit = matches!(
                expr,
                Expr::FuncCall { name, .. } if name == "CREDIT" || name == "DEBIT"
            );
            if col_schema.data_type.is_algebraic_delta_only() && !is_credit_or_debit {
                return Err(SqlError::IllegalBlindOverwrite {
                    table: table.name.clone(),
                    column: col_schema.name.clone(),
                });
            }
            if !col_schema.data_type.is_algebraic_delta_only() {
                if is_credit_or_debit {
                    return Err(SqlError::TypeError(format!(
                        "CREDIT/DEBIT is only valid on LEDGER or COUNTER columns, not '{}.{}'",
                        table.name, col_schema.name
                    )));
                }
                has_non_algebraic_assignment = true;
            }
            assign_targets.push((idx, expr));
        }

        let expected_ver_opt = if let Some(ref ver_expr) = upd.expected_version {
            let v = self.eval_expr(
                storage,
                Some(overlay),
                catalog,
                ver_expr,
                &EvalRowContext::empty(),
                params,
                hlc_ts,
            )?;
            let ver = v
                .as_i128()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| {
                    SqlError::TypeError(
                        "EXPECTED VERSION requires a non-negative integer".into(),
                    )
                })?;
            Some(ver)
        } else {
            None
        };

        let access = match &upd.selection {
            Some(sel) => choose_access_path(table, &table.name, sel),
            None => AccessPath::SeqScan,
        };
        let candidates = self.scan_table_with_access(
            storage,
            Some(overlay),
            catalog,
            table,
            &access,
            params,
            hlc_ts,
        )?;

        let mut updated = 0u64;
        let mut deltas = Vec::new();
        let mut returning_inputs: Vec<(u64, Vec<Value>)> = Vec::new();

        for (old_pk_bytes, old_row_ver, old_row) in candidates {
            let ctx = EvalRowContext::from_table_row(table, &table.name, old_row_ver, &old_row);
            if let Some(ref pred) = upd.selection {
                if self.eval_expr(storage, Some(overlay), catalog, pred, &ctx, params, hlc_ts)?
                    != Value::Bool(true)
                {
                    continue;
                }
            }

            let old_pk_vals: Vec<Value> = table
                .pk_indices
                .iter()
                .map(|&i| old_row[i].clone())
                .collect();

            // Enforce CAS optimistic concurrency guard (`EXPECTED VERSION` or `base_read_lsn`)!
            if let Some(exp_ver) = expected_ver_opt {
                if old_row_ver != exp_ver {
                    return Err(SqlError::WriteConflict {
                        table: table.name.clone(),
                        pk: format_pk_string(&old_pk_vals),
                        expected_ver: exp_ver,
                        actual_ver: old_row_ver,
                    });
                }
            } else if has_non_algebraic_assignment {
                if let Some(read_lsn) = base_read_lsn {
                    if old_row_ver > read_lsn {
                        return Err(SqlError::WriteConflict {
                            table: table.name.clone(),
                            pk: format_pk_string(&old_pk_vals),
                            expected_ver: read_lsn,
                            actual_ver: old_row_ver,
                        });
                    }
                }
            }

            let mut new_row = old_row.clone();
            let mut row_ledger_deltas = Vec::new();
            let mut saw_credit = false;
            let mut saw_debit = false;

            for &(col_idx, expr) in &assign_targets {
                match self.eval_update_assignment(
                    storage,
                    Some(overlay),
                    catalog,
                    table,
                    col_idx,
                    expr,
                    &old_row,
                    &ctx,
                    params,
                    hlc_ts,
                )? {
                    EvaluatedAssignment::Standard { col_idx, val } => {
                        new_row[col_idx] = val;
                    }
                    EvaluatedAssignment::AlgebraicDelta {
                        col_idx,
                        is_credit,
                        signed_delta,
                        next_i128,
                        val,
                    } => {
                        if is_credit {
                            saw_credit = true;
                        } else {
                            saw_debit = true;
                        }
                        new_row[col_idx] = val;
                        row_ledger_deltas.push((
                            table.columns[col_idx].name.clone(),
                            signed_delta,
                            next_i128,
                        ));
                    }
                }
            }

            validate_not_null(table, &new_row)?;
            validate_e2ee_columns(table, &new_row)?;
            validate_ledger_bounds(table, &new_row)?;
            check_foreign_keys_on_child_write(storage, Some(overlay), catalog, table, &new_row)?;

            let new_pk_vals: Vec<Value> = table
                .pk_indices
                .iter()
                .map(|&i| new_row[i].clone())
                .collect();
            let new_pk_bytes = encode_sortable_key(&new_pk_vals);

            if new_pk_bytes != old_pk_bytes {
                check_no_incoming_fk_references(
                    storage,
                    Some(overlay),
                    catalog,
                    table,
                    &old_row,
                )?;
            }

            for ix in &table.indexes {
                remove_from_index(storage, overlay, ix, &old_row, &old_pk_bytes)?;
            }

            let encoded_new = layout.encode_with_version(wave_lsn, &new_row)?;
            if new_pk_bytes == old_pk_bytes {
                tree.insert(storage, overlay, &new_pk_bytes, &encoded_new, true)?;
            } else {
                tree.delete(storage, overlay, &old_pk_bytes)?;
                tree.insert(storage, overlay, &new_pk_bytes, &encoded_new, false)
                    .map_err(|e| match e {
                        BTreeError::DuplicateKey { .. } => SqlError::UniqueViolation {
                            target: format!("{}.PRIMARY_KEY", table.name),
                        },
                        other => SqlError::BTree(other),
                    })?;
            }

            for ix in &table.indexes {
                insert_into_index(storage, overlay, &table.name, ix, &new_row, &new_pk_bytes)?;
            }

            updated += 1;
            if !upd.returning.is_empty() {
                returning_inputs.push((wave_lsn, new_row.clone()));
            }
            let referenced_blobs = collect_newly_referenced_blobs(&old_row, &new_row);

            if table.history.enabled {
                let mut changed_map = serde_json::Map::new();
                let mut prev_non_algebraic_map = serde_json::Map::new();
                for (i, col) in table.columns.iter().enumerate() {
                    if col.redacted || col.untracked {
                        continue;
                    }
                    if old_row[i] != new_row[i] {
                        changed_map.insert(col.name.clone(), new_row[i].to_json());
                        if !col.data_type.is_algebraic_delta_only() {
                            prev_non_algebraic_map.insert(col.name.clone(), old_row[i].to_json());
                        }
                    }
                }

                // Skip history & changefeed noise when ONLY `UNTRACKED` columns changed!
                if !changed_map.is_empty() || !row_ledger_deltas.is_empty() {
                    *event_seq += 1;
                    let seq = *event_seq;
                    let op = if !has_non_algebraic_assignment && saw_credit && !saw_debit {
                        DeltaOp::Credit
                    } else if !has_non_algebraic_assignment && saw_debit && !saw_credit {
                        DeltaOp::Debit
                    } else {
                        DeltaOp::Update
                    };
                    let context_json = self.eval_optional_context(
                        storage,
                        Some(overlay),
                        catalog,
                        upd.context.as_ref(),
                        &ctx,
                        params,
                        hlc_ts,
                    )?;
                    let changed_fields = serde_json::Value::Object(changed_map);
                    let prev_fields_opt = if prev_non_algebraic_map.is_empty() {
                        None
                    } else {
                        Some(serde_json::Value::Object(prev_non_algebraic_map))
                    };

                    record_history_row(
                        storage,
                        overlay,
                        catalog,
                        table,
                        &new_pk_vals,
                        wave_lsn,
                        seq,
                        op.clone(),
                        hlc_ts,
                        old_row_ver,
                        Some(&old_row),
                        Some(&new_row),
                        &row_ledger_deltas,
                        &changed_fields,
                        prev_fields_opt.as_ref(),
                        context_json.as_ref(),
                    )?;

                    deltas.push(RowDelta {
                        table: table.name.clone(),
                        op,
                        pk: format_pk_string(&new_pk_vals),
                        row_ver: wave_lsn,
                        seq,
                        old_doc: Some(row_to_redacted_json(table, &old_row)),
                        new_doc: Some(row_to_redacted_json(table, &new_row)),
                        changed_fields,
                        context: context_json,
                        ledger_deltas: row_ledger_deltas,
                        referenced_blobs,
                    });
                }
            } else if !referenced_blobs.is_empty() {
                deltas.push(RowDelta {
                    table: table.name.clone(),
                    op: DeltaOp::Update,
                    pk: format_pk_string(&new_pk_vals),
                    row_ver: wave_lsn,
                    seq: 0,
                    old_doc: None,
                    new_doc: None,
                    changed_fields: serde_json::Value::Null,
                    context: None,
                    ledger_deltas: Vec::new(),
                    referenced_blobs,
                });
            }
        }

        let ret_rs = self.project_returning_rows(
            storage,
            Some(overlay),
            catalog,
            table,
            &upd.returning,
            &returning_inputs,
            params,
            hlc_ts,
        )?;
        Ok((updated, deltas, ret_rs))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_update_assignment(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        table: &TableSchema,
        col_idx: usize,
        expr: &Expr,
        old_row: &[Value],
        ctx: &EvalRowContext,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<EvaluatedAssignment, SqlError> {
        let col_schema = &table.columns[col_idx];
        if let Expr::FuncCall { name, args } = expr {
            if name == "CREDIT" || name == "DEBIT" {
                if args.len() != 2 {
                    return Err(SqlError::SchemaViolation(format!(
                        "{name}() expects 2 arguments: {name}({}, amount)",
                        col_schema.name
                    )));
                }
                match &args[0] {
                    Expr::Column {
                        name: arg_col, ..
                    } if arg_col.eq_ignore_ascii_case(&col_schema.name) => {}
                    _ => {
                        return Err(SqlError::SchemaViolation(format!(
                            "{name}() first argument must match target column '{}'",
                            col_schema.name
                        )));
                    }
                }
                let amt_val =
                    self.eval_expr(storage, overlay, catalog, &args[1], ctx, params, hlc_ts)?;
                let amt = amt_val.as_i128().ok_or_else(|| {
                    SqlError::TypeError(format!("{name}() amount must be an integer"))
                })?;
                if amt < 0 {
                    return Err(SqlError::TypeError(format!(
                        "{name}() amount must be non-negative (got {amt})"
                    )));
                }

                let cur_i128 = old_row[col_idx].as_i128().unwrap_or(0);
                let is_credit = name == "CREDIT";
                let signed_delta = if is_credit { amt } else { -amt };
                let next_i128 = cur_i128.checked_add(signed_delta).ok_or_else(|| {
                    SqlError::LedgerBoundViolation {
                        table: table.name.clone(),
                        column: col_schema.name.clone(),
                        attempted: if is_credit { i128::MAX } else { i128::MIN },
                        min_bound: col_schema.ledger_min,
                        max_bound: col_schema.ledger_max,
                    }
                })?;

                check_single_ledger_bound(&table.name, col_schema, next_i128)?;

                let val = match col_schema.data_type {
                    DataType::Ledger => Value::Ledger(next_i128),
                    DataType::Counter => {
                        let next_i64 = i64::try_from(next_i128).map_err(|_| {
                            SqlError::LedgerBoundViolation {
                                table: table.name.clone(),
                                column: col_schema.name.clone(),
                                attempted: next_i128,
                                min_bound: col_schema.ledger_min,
                                max_bound: col_schema.ledger_max,
                            }
                        })?;
                        Value::BigInt(next_i64)
                    }
                    _ => unreachable!(),
                };

                return Ok(EvaluatedAssignment::AlgebraicDelta {
                    col_idx,
                    is_credit,
                    signed_delta,
                    next_i128,
                    val,
                });
            }
        }

        let raw_val = self.eval_expr(storage, overlay, catalog, expr, ctx, params, hlc_ts)?;
        let coerced = coerce_to_column_type(
            &table.name,
            &col_schema.name,
            col_schema.data_type,
            raw_val,
        )?;
        Ok(EvaluatedAssignment::Standard {
            col_idx,
            val: coerced,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_delete(
        &self,
        storage: &impl PageSource,
        overlay: &mut SavepointOverlay,
        catalog: &Catalog,
        del: &DeleteStmt,
        params: &SqlParams,
        wave_lsn: u64,
        hlc_ts: u64,
        base_read_lsn: Option<u64>,
        event_seq: &mut u32,
    ) -> Result<(u64, Vec<RowDelta>, Option<QueryResultSet>), SqlError> {
        let table = catalog
            .tables
            .get(&del.table)
            .ok_or_else(|| SqlError::UnknownTable(del.table.clone()))?;
        if table.is_history_table {
            return Err(SqlError::ImmutableHistoryTable(table.name.clone()));
        }
        if table.is_timeseries {
            return Err(SqlError::AppendOnlyTimeSeries(table.name.clone()));
        }
        let tree = BPlusTree::new(table.space_id);

        let expected_ver_opt = if let Some(ref ver_expr) = del.expected_version {
            let v = self.eval_expr(
                storage,
                Some(overlay),
                catalog,
                ver_expr,
                &EvalRowContext::empty(),
                params,
                hlc_ts,
            )?;
            let ver = v
                .as_i128()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| {
                    SqlError::TypeError(
                        "EXPECTED VERSION requires a non-negative integer".into(),
                    )
                })?;
            Some(ver)
        } else {
            None
        };

        let access = match &del.selection {
            Some(sel) => choose_access_path(table, &table.name, sel),
            None => AccessPath::SeqScan,
        };
        let candidates = self.scan_table_with_access(
            storage,
            Some(overlay),
            catalog,
            table,
            &access,
            params,
            hlc_ts,
        )?;

        let mut deleted = 0u64;
        let mut deltas = Vec::new();
        let mut returning_inputs: Vec<(u64, Vec<Value>)> = Vec::new();

        for (pk_bytes, old_row_ver, old_row) in candidates {
            let ctx = EvalRowContext::from_table_row(table, &table.name, old_row_ver, &old_row);
            if let Some(ref pred) = del.selection {
                if self.eval_expr(storage, Some(overlay), catalog, pred, &ctx, params, hlc_ts)?
                    != Value::Bool(true)
                {
                    continue;
                }
            }

            let pk_vals: Vec<Value> = table
                .pk_indices
                .iter()
                .map(|&i| old_row[i].clone())
                .collect();

            if let Some(exp_ver) = expected_ver_opt {
                if old_row_ver != exp_ver {
                    return Err(SqlError::WriteConflict {
                        table: table.name.clone(),
                        pk: format_pk_string(&pk_vals),
                        expected_ver: exp_ver,
                        actual_ver: old_row_ver,
                    });
                }
            } else if let Some(read_lsn) = base_read_lsn {
                if old_row_ver > read_lsn {
                    return Err(SqlError::WriteConflict {
                        table: table.name.clone(),
                        pk: format_pk_string(&pk_vals),
                        expected_ver: read_lsn,
                        actual_ver: old_row_ver,
                    });
                }
            }

            check_no_incoming_fk_references(storage, Some(overlay), catalog, table, &old_row)?;

            for ix in &table.indexes {
                remove_from_index(storage, overlay, ix, &old_row, &pk_bytes)?;
            }
            tree.delete(storage, overlay, &pk_bytes)?;

            deleted += 1;
            if !del.returning.is_empty() {
                returning_inputs.push((old_row_ver, old_row.clone()));
            }
            if table.history.enabled {
                *event_seq += 1;
                let seq = *event_seq;
                let mut changed_map = serde_json::Map::new();
                let mut ledger_deltas = Vec::new();
                for (c, v) in table.columns.iter().zip(old_row.iter()) {
                    if c.redacted || c.untracked {
                        continue;
                    }
                    changed_map.insert(c.name.clone(), v.to_json());
                    if c.data_type.is_algebraic_delta_only() {
                        let old_amt = v.as_i128().unwrap_or(0);
                        ledger_deltas.push((c.name.clone(), -old_amt, 0));
                    }
                }
                let changed_fields = serde_json::Value::Object(changed_map);
                let context_json = self.eval_optional_context(
                    storage,
                    Some(overlay),
                    catalog,
                    del.context.as_ref(),
                    &ctx,
                    params,
                    hlc_ts,
                )?;

                record_history_row(
                    storage,
                    overlay,
                    catalog,
                    table,
                    &pk_vals,
                    wave_lsn,
                    seq,
                    DeltaOp::Delete,
                    hlc_ts,
                    old_row_ver,
                    Some(&old_row),
                    None,
                    &ledger_deltas,
                    &changed_fields,
                    None,
                    context_json.as_ref(),
                )?;

                deltas.push(RowDelta {
                    table: table.name.clone(),
                    op: DeltaOp::Delete,
                    pk: format_pk_string(&pk_vals),
                    row_ver: wave_lsn,
                    seq,
                    old_doc: Some(row_to_redacted_json(table, &old_row)),
                    new_doc: None,
                    changed_fields,
                    context: context_json,
                    ledger_deltas,
                    referenced_blobs: Vec::new(),
                });
            }
        }

        let ret_rs = self.project_returning_rows(
            storage,
            Some(overlay),
            catalog,
            table,
            &del.returning,
            &returning_inputs,
            params,
            hlc_ts,
        )?;
        Ok((deleted, deltas, ret_rs))
    }

    #[allow(clippy::too_many_arguments)]
    fn project_returning_rows(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        table: &TableSchema,
        items: &[SelectItem],
        committed_rows: &[(u64, Vec<Value>)],
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Option<QueryResultSet>, SqlError> {
        if items.is_empty() {
            return Ok(None);
        }
        let mut columns = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            match item {
                SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                    for c in &table.columns {
                        if !c.redacted {
                            columns.push(c.name.clone());
                        }
                    }
                }
                SelectItem::Expr { expr, alias } => {
                    if let Some(a) = alias {
                        columns.push(a.clone());
                    } else if let Expr::Column { name, .. } = expr {
                        columns.push(name.clone());
                    } else {
                        columns.push(format!("col_{idx}"));
                    }
                }
            }
        }

        let shared_schema = RowSchemaMeta::for_table(table, &table.name);
        let mut rows = Vec::with_capacity(committed_rows.len());
        for (row_ver, row_vals) in committed_rows {
            let ctx = EvalRowContext::with_shared_schema(
                &shared_schema,
                &table.name,
                *row_ver,
                row_vals.clone(),
            );
            let mut projected = Vec::with_capacity(columns.len());
            for item in items {
                match item {
                    SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                        for (col, val) in table.columns.iter().zip(row_vals.iter()) {
                            if !col.redacted {
                                projected.push(val.clone());
                            }
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        projected.push(self.eval_expr(
                            storage, overlay, catalog, expr, &ctx, params, hlc_ts,
                        )?);
                    }
                }
            }
            rows.push(projected);
        }

        Ok(Some(QueryResultSet {
            columns,
            rows,
            include_archive_table: None,
        }))
    }

    fn eval_optional_context(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        ctx_expr: Option<&Expr>,
        row_ctx: &EvalRowContext,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Option<serde_json::Value>, SqlError> {
        let Some(expr) = ctx_expr else {
            return Ok(None);
        };
        let v = self.eval_expr(storage, overlay, catalog, expr, row_ctx, params, hlc_ts)?;
        match v {
            Value::Null => Ok(None),
            Value::JsonDoc(doc) => Ok(Some(doc)),
            Value::Text(s) => match serde_json::from_str::<serde_json::Value>(&s) {
                Ok(parsed) => Ok(Some(parsed)),
                Err(_) => Ok(Some(serde_json::Value::String(s))),
            },
            other => Ok(Some(other.to_json())),
        }
    }

    pub fn exec_select(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        stmt: &SelectStmt,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<QueryResultSet, SqlError> {
        self.exec_select_with_extra_rows(storage, overlay, catalog, stmt, params, hlc_ts, None)
    }

    /// Executes `SELECT`, optionally merging decrypted cold WORM archive tuples (`extra_base_rows`)
    /// when `SELECT ... FROM <table>_history INCLUDE ARCHIVE` is requested!
    #[allow(clippy::too_many_arguments)]
    pub fn exec_select_with_extra_rows(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        stmt: &SelectStmt,
        params: &SqlParams,
        hlc_ts: u64,
        extra_base_rows: Option<Vec<(u64, Vec<Value>)>>,
    ) -> Result<QueryResultSet, SqlError> {
        let base_table = catalog
            .tables
            .get(&stmt.from.name)
            .ok_or_else(|| SqlError::UnknownTable(stmt.from.name.clone()))?;
        let base_qual = stmt.from.alias.as_deref().unwrap_or(&stmt.from.name);

        let physical = self.planner.plan_select(stmt, catalog);

        // Fast Path: Index-Only Covering `SELECT COUNT(*)` when no cold archive rows are merged!
        if extra_base_rows.is_none()
            && !stmt.include_archive
            && stmt.joins.is_empty()
            && stmt.group_by.is_empty()
            && stmt.having.is_none()
            && stmt.projections.len() == 1
        {
            if let SelectItem::Expr {
                expr:
                    Expr::Aggregate {
                        func: AggFunc::CountStar,
                        ..
                    },
                alias,
            } = &stmt.projections[0]
            {
                if let Some(fast_count) = self.try_index_only_count_star(
                    storage,
                    overlay,
                    catalog,
                    base_table,
                    &physical.base_access,
                    stmt.selection.as_ref(),
                    params,
                    hlc_ts,
                )? {
                    let label = alias.clone().unwrap_or_else(|| "countstar".to_string());
                    return Ok(QueryResultSet {
                        columns: vec![label],
                        rows: vec![vec![Value::BigInt(fast_count as i64)]],
                        include_archive_table: None,
                    });
                }
            }
        }

        // Fast Path: Zero-Allocation Streaming Single-Table Column Aggregates (`SUM`, `COUNT`, `MIN`, `MAX`, `AVG`)
        // Scans leaf `Arc<Page>` slots in-place and decodes ONLY the target numeric/scalar column offset,
        // completely skipping unreferenced variable-length `TEXT` / `BLOB` / `JSON` columns!
        if extra_base_rows.is_none()
            && !stmt.include_archive
            && stmt.joins.is_empty()
            && stmt.group_by.is_empty()
            && stmt.having.is_none()
            && stmt.order_by.is_empty()
            && stmt.offset.is_none()
            && stmt.limit.is_none()
            && !stmt.projections.is_empty()
        {
            if let Some(fast_rs) = self.try_fast_single_table_aggregates(
                storage,
                overlay,
                catalog,
                stmt,
                base_table,
                base_qual,
                &physical.base_access,
                params,
                hlc_ts,
            )? {
                return Ok(fast_rs);
            }
        }

        let mut current_schema = RowSchemaMeta::for_table(base_table, base_qual);
        let base_needed = compute_needed_table_columns(stmt, base_table, base_qual);
        let base_layout = base_table.tuple_layout();
        let mut working_contexts: Vec<EvalRowContext> = Vec::new();
        self.visit_access_tuples(
            storage,
            overlay,
            catalog,
            base_table,
            &physical.base_access,
            params,
            hlc_ts,
            |raw_tuple| {
                let (row_ver, vals) =
                    decode_tuple_projected(&base_layout, raw_tuple, base_needed.as_deref())?;
                working_contexts.push(EvalRowContext::with_shared_schema(
                    &current_schema,
                    base_qual,
                    row_ver,
                    vals,
                ));
                Ok(true)
            },
        )?;

        if let Some(archived_rows) = extra_base_rows {
            for (ver, vals) in archived_rows {
                working_contexts.push(EvalRowContext::with_shared_schema(
                    &current_schema,
                    base_qual,
                    ver,
                    vals,
                ));
            }
        }

        // Execute JOIN pipeline (Index Nested-Loop, Hash Equi-Join, or General Nested-Loop)
        for j in &physical.joins {
            let right_tbl = catalog
                .tables
                .get(&j.right.name)
                .ok_or_else(|| SqlError::UnknownTable(j.right.name.clone()))?;
            let right_qual = j.right.alias.as_deref().unwrap_or(&j.right.name);
            let right_layout = right_tbl.tuple_layout();
            let right_needed = compute_needed_table_columns(stmt, right_tbl, right_qual);
            let right_tree = BPlusTree::new(right_tbl.space_id);
            let right_col_len = right_tbl.columns.len();
            let joined_schema = current_schema.extend(right_tbl, right_qual);

            let mut next_contexts = Vec::with_capacity(working_contexts.len());

            match &j.algorithm {
                JoinAlgorithm::IndexNestedLoop { right_access } => {
                    for left_ctx in &working_contexts {
                        let probe_row = match right_access {
                            RightProbeKind::Pk { left_key_expr } => {
                                let k = self.eval_expr(
                                    storage,
                                    overlay,
                                    catalog,
                                    left_key_expr,
                                    left_ctx,
                                    params,
                                    hlc_ts,
                                )?;
                                if k.is_null() {
                                    None
                                } else {
                                    let coerced = coerce_to_column_type(
                                        &right_tbl.name,
                                        &right_tbl.columns[right_tbl.pk_indices[0]].name,
                                        right_tbl.columns[right_tbl.pk_indices[0]].data_type,
                                        k,
                                    )?;
                                    let kb = encode_sortable_key(&[coerced]);
                                    right_tree.get_with(storage, overlay, &kb, |raw| {
                                        Ok::<_, SqlError>(decode_tuple_projected(
                                            &right_layout,
                                            raw,
                                            right_needed.as_deref(),
                                        )?)
                                    })?
                                }
                            }
                            RightProbeKind::UniqueIndex {
                                index_space_id,
                                left_key_expr,
                            } => {
                                let k = self.eval_expr(
                                    storage,
                                    overlay,
                                    catalog,
                                    left_key_expr,
                                    left_ctx,
                                    params,
                                    hlc_ts,
                                )?;
                                if k.is_null() {
                                    None
                                } else {
                                    let ix_tree = BPlusTree::new(*index_space_id);
                                    let kb = encode_sortable_key(&[k]);
                                    ix_tree
                                        .get_with(storage, overlay, &kb, |pk_bytes| {
                                            right_tree.get_with(
                                                storage,
                                                overlay,
                                                pk_bytes,
                                                |raw| {
                                                    Ok::<_, SqlError>(decode_tuple_projected(
                                                        &right_layout,
                                                        raw,
                                                        right_needed.as_deref(),
                                                    )?)
                                                },
                                            )
                                        })?
                                        .flatten()
                                }
                            }
                        };

                        if let Some((r_ver, r_vals)) = probe_row {
                            let merged = left_ctx.extend_with_schema(
                                &joined_schema,
                                right_qual,
                                right_col_len,
                                Some((r_ver, &r_vals)),
                            );
                            if self.eval_expr(
                                storage, overlay, catalog, &j.on, &merged, params, hlc_ts,
                            )? == Value::Bool(true)
                            {
                                next_contexts.push(merged);
                            } else if j.kind == JoinKind::Left {
                                next_contexts.push(left_ctx.extend_with_schema(
                                    &joined_schema,
                                    right_qual,
                                    right_col_len,
                                    None,
                                ));
                            }
                        } else if j.kind == JoinKind::Left {
                            next_contexts.push(left_ctx.extend_with_schema(
                                &joined_schema,
                                right_qual,
                                right_col_len,
                                None,
                            ));
                        }
                    }
                }
                JoinAlgorithm::HashEquiJoin {
                    left_key,
                    right_key,
                } => {
                    let right_only_schema = RowSchemaMeta::for_table(right_tbl, right_qual);
                    let mut build_map: HashMap<Vec<u8>, Vec<(u64, Vec<Value>)>> = HashMap::new();
                    right_tree.visit_range_entries(
                        storage,
                        overlay,
                        None,
                        None,
                        None,
                        |_, raw| -> Result<bool, SqlError> {
                            let (r_ver, r_vals) = decode_tuple_projected(
                                &right_layout,
                                raw,
                                right_needed.as_deref(),
                            )?;
                            let r_ctx = EvalRowContext::with_shared_schema(
                                &right_only_schema,
                                right_qual,
                                r_ver,
                                r_vals,
                            );
                            let rk = self.eval_expr(
                                storage, overlay, catalog, right_key, &r_ctx, params, hlc_ts,
                            )?;
                            if !rk.is_null() {
                                build_map
                                    .entry(encode_sortable_key(&[rk]))
                                    .or_default()
                                    .push((r_ver, r_ctx.vals));
                            }
                            Ok(true)
                        },
                    )?;

                    for left_ctx in &working_contexts {
                        let lk = self.eval_expr(
                            storage, overlay, catalog, left_key, left_ctx, params, hlc_ts,
                        )?;
                        let mut matched_any = false;
                        if !lk.is_null() {
                            if let Some(matches) = build_map.get(&encode_sortable_key(&[lk])) {
                                for (r_ver, r_vals) in matches {
                                    let merged = left_ctx.extend_with_schema(
                                        &joined_schema,
                                        right_qual,
                                        right_col_len,
                                        Some((*r_ver, r_vals)),
                                    );
                                    if self.eval_expr(
                                        storage, overlay, catalog, &j.on, &merged, params, hlc_ts,
                                    )? == Value::Bool(true)
                                    {
                                        matched_any = true;
                                        next_contexts.push(merged);
                                    }
                                }
                            }
                        }
                        if !matched_any && j.kind == JoinKind::Left {
                            next_contexts.push(left_ctx.extend_with_schema(
                                &joined_schema,
                                right_qual,
                                right_col_len,
                                None,
                            ));
                        }
                    }
                }
                JoinAlgorithm::NestedLoop => {
                    let mut all_right: Vec<(u64, Vec<Value>)> = Vec::new();
                    right_tree.visit_range_entries(
                        storage,
                        overlay,
                        None,
                        None,
                        None,
                        |_, raw| -> Result<bool, SqlError> {
                            all_right.push(decode_tuple_projected(
                                &right_layout,
                                raw,
                                right_needed.as_deref(),
                            )?);
                            Ok(true)
                        },
                    )?;

                    for left_ctx in &working_contexts {
                        let mut matched_any = false;
                        for (r_ver, r_vals) in &all_right {
                            let merged = left_ctx.extend_with_schema(
                                &joined_schema,
                                right_qual,
                                right_col_len,
                                Some((*r_ver, r_vals)),
                            );
                            if self.eval_expr(
                                storage, overlay, catalog, &j.on, &merged, params, hlc_ts,
                            )? == Value::Bool(true)
                            {
                                matched_any = true;
                                next_contexts.push(merged);
                            }
                        }
                        if !matched_any && j.kind == JoinKind::Left {
                            next_contexts.push(left_ctx.extend_with_schema(
                                &joined_schema,
                                right_qual,
                                right_col_len,
                                None,
                            ));
                        }
                    }
                }
            }

            current_schema = joined_schema;
            working_contexts = next_contexts;
        }

        // Apply WHERE predicate filter
        if let Some(ref where_expr) = stmt.selection {
            let mut filtered = Vec::with_capacity(working_contexts.len());
            for ctx in working_contexts {
                if self.eval_expr(
                    storage, overlay, catalog, where_expr, &ctx, params, hlc_ts,
                )? == Value::Bool(true)
                {
                    filtered.push(ctx);
                }
            }
            working_contexts = filtered;
        }

        let include_archive_table = if stmt.include_archive {
            Some(base_table.name.clone())
        } else {
            None
        };

        // Check if query uses GROUP BY, HAVING, or Aggregate functions (COUNT, SUM, MIN, MAX, AVG)
        let is_grouped = !stmt.group_by.is_empty()
            || stmt.having.is_some()
            || stmt.projections.iter().any(select_item_has_agg);

        if is_grouped {
            if stmt
                .projections
                .iter()
                .any(|p| matches!(p, SelectItem::Wildcard | SelectItem::QualifiedWildcard(_)))
            {
                return Err(SqlError::SchemaViolation(
                    "SELECT * is not permitted with GROUP BY or aggregate functions".into(),
                ));
            }

            let col_names = build_projection_names(stmt, catalog, base_table)?;

            // Partition rows into deterministic groups (`BTreeMap` keyed by sortable binary group tuple)
            let groups: Vec<(Vec<Value>, Vec<EvalRowContext>)> = if stmt.group_by.is_empty() {
                vec![(Vec::new(), working_contexts)]
            } else {
                let mut map: BTreeMap<Vec<u8>, (Vec<Value>, Vec<EvalRowContext>)> = BTreeMap::new();
                for ctx in working_contexts {
                    let mut g_vals = Vec::with_capacity(stmt.group_by.len());
                    for g_expr in &stmt.group_by {
                        g_vals.push(self.eval_expr(
                            storage, overlay, catalog, g_expr, &ctx, params, hlc_ts,
                        )?);
                    }
                    let key_bytes = encode_sortable_key(&g_vals);
                    map.entry(key_bytes)
                        .or_insert_with(|| (g_vals, Vec::new()))
                        .1
                        .push(ctx);
                }
                map.into_values().collect()
            };

            let mut projected_groups: Vec<(Vec<(Value, bool)>, Vec<Value>)> =
                Vec::with_capacity(groups.len());

            for (g_vals, g_rows) in &groups {
                if let Some(ref having_expr) = stmt.having {
                    let keep = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        having_expr,
                        &stmt.group_by,
                        g_vals,
                        g_rows,
                        &[],
                        params,
                        hlc_ts,
                    )?;
                    if keep != Value::Bool(true) {
                        continue;
                    }
                }

                let mut out_row = Vec::with_capacity(stmt.projections.len());
                let mut aliases: Vec<(String, Value)> = Vec::new();
                for item in &stmt.projections {
                    if let SelectItem::Expr { expr, alias } = item {
                        let v = self.eval_group_expr(
                            storage,
                            overlay,
                            catalog,
                            expr,
                            &stmt.group_by,
                            g_vals,
                            g_rows,
                            &[],
                            params,
                            hlc_ts,
                        )?;
                        if let Some(a) = alias {
                            aliases.push((a.clone(), v.clone()));
                        }
                        out_row.push(v);
                    }
                }

                let mut sort_keys = Vec::with_capacity(stmt.order_by.len());
                for ob in &stmt.order_by {
                    let sv = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        &ob.expr,
                        &stmt.group_by,
                        g_vals,
                        g_rows,
                        &aliases,
                        params,
                        hlc_ts,
                    )?;
                    sort_keys.push((sv, ob.asc));
                }

                projected_groups.push((sort_keys, out_row));
            }

            if !stmt.order_by.is_empty() {
                projected_groups.sort_by(|(a, _), (b, _)| {
                    for ((va, asc), (vb, _)) in a.iter().zip(b.iter()) {
                        let ord = if *asc { va.cmp(vb) } else { vb.cmp(va) };
                        if ord != std::cmp::Ordering::Equal {
                            return ord;
                        }
                    }
                    std::cmp::Ordering::Equal
                });
            }

            let empty_ctx = EvalRowContext::empty();
            let offset = if let Some(ref off_expr) = stmt.offset {
                match self.eval_expr(
                    storage, overlay, catalog, off_expr, &empty_ctx, params, hlc_ts,
                )? {
                    Value::BigInt(n) if n >= 0 => n as usize,
                    _ => 0,
                }
            } else {
                0
            };
            let limit = if let Some(ref lim_expr) = stmt.limit {
                match self.eval_expr(
                    storage, overlay, catalog, lim_expr, &empty_ctx, params, hlc_ts,
                )? {
                    Value::BigInt(n) if n >= 0 => Some(n as usize),
                    _ => None,
                }
            } else {
                None
            };

            let rows: Vec<Vec<Value>> = match limit {
                Some(lim) => projected_groups
                    .into_iter()
                    .skip(offset)
                    .take(lim)
                    .map(|(_, r)| r)
                    .collect(),
                None => projected_groups
                    .into_iter()
                    .skip(offset)
                    .map(|(_, r)| r)
                    .collect(),
            };

            return Ok(QueryResultSet {
                columns: col_names,
                rows,
                include_archive_table,
            });
        }

        // Apply ORDER BY
        if !stmt.order_by.is_empty() {
            let mut keyed: Vec<(Vec<(Value, bool)>, EvalRowContext)> =
                Vec::with_capacity(working_contexts.len());
            for ctx in working_contexts {
                let mut sort_keys = Vec::with_capacity(stmt.order_by.len());
                for ob in &stmt.order_by {
                    let v =
                        self.eval_expr(storage, overlay, catalog, &ob.expr, &ctx, params, hlc_ts)?;
                    sort_keys.push((v, ob.asc));
                }
                keyed.push((sort_keys, ctx));
            }
            keyed.sort_by(|(a, _), (b, _)| {
                for ((va, asc), (vb, _)) in a.iter().zip(b.iter()) {
                    let ord = if *asc { va.cmp(vb) } else { vb.cmp(va) };
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            });
            working_contexts = keyed.into_iter().map(|(_, c)| c).collect();
        }

        // Apply OFFSET & LIMIT
        let empty_ctx = EvalRowContext::empty();
        let offset = if let Some(ref off_expr) = stmt.offset {
            match self.eval_expr(
                storage, overlay, catalog, off_expr, &empty_ctx, params, hlc_ts,
            )? {
                Value::BigInt(n) if n >= 0 => n as usize,
                _ => 0,
            }
        } else {
            0
        };
        let limit = if let Some(ref lim_expr) = stmt.limit {
            match self.eval_expr(
                storage, overlay, catalog, lim_expr, &empty_ctx, params, hlc_ts,
            )? {
                Value::BigInt(n) if n >= 0 => Some(n as usize),
                _ => None,
            }
        } else {
            None
        };

        let sliced: Vec<EvalRowContext> = match limit {
            Some(lim) => working_contexts.into_iter().skip(offset).take(lim).collect(),
            None => working_contexts.into_iter().skip(offset).collect(),
        };

        // Determine output column names and project rows
        let col_names = build_projection_names(stmt, catalog, base_table)?;
        let mut out_rows = Vec::with_capacity(sliced.len());
        for ctx in &sliced {
            let mut row = Vec::with_capacity(col_names.len());
            for item in &stmt.projections {
                match item {
                    SelectItem::Wildcard => {
                        row.extend_from_slice(&ctx.vals);
                    }
                    SelectItem::QualifiedWildcard(q) => {
                        for ((t, _), v) in ctx.schema.cols.iter().zip(ctx.vals.iter()) {
                            if t.eq_ignore_ascii_case(q) {
                                row.push(v.clone());
                            }
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        row.push(self.eval_expr(
                            storage, overlay, catalog, expr, ctx, params, hlc_ts,
                        )?);
                    }
                }
            }
            out_rows.push(row);
        }

        Ok(QueryResultSet {
            columns: col_names,
            rows: out_rows,
            include_archive_table,
        })
    }

    /// Zero-copy B+Tree tuple visitor for `SELECT` scans and streaming aggregates:
    /// passes borrowed `&[u8]` tuple slices directly from pinned `8 KiB` `Arc<Page>`s
    /// without allocating intermediate `(pk_vec, tuple_vec)` copies!
    #[allow(clippy::too_many_arguments)]
    fn visit_access_tuples(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        table: &TableSchema,
        access: &AccessPath,
        params: &SqlParams,
        hlc_ts: u64,
        mut on_tuple: impl FnMut(&[u8]) -> Result<bool, SqlError>,
    ) -> Result<(), SqlError> {
        let tree = BPlusTree::new(table.space_id);
        let empty_ctx = EvalRowContext::empty();

        match access {
            AccessPath::PkPointLookup { key_exprs } => {
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &pk_col_idx) in key_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let pk_bytes = encode_sortable_key(&key_vals);
                let _ = tree.get_with(storage, overlay, &pk_bytes, |raw| on_tuple(raw))?;
                Ok(())
            }
            AccessPath::PkPrefixScan { prefix_exprs } => {
                let mut key_vals = Vec::with_capacity(prefix_exprs.len());
                for (expr, &pk_col_idx) in prefix_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                tree.visit_prefix_entries(storage, overlay, &prefix, |_, raw| on_tuple(raw))
            }
            AccessPath::UniqueIndexLookup {
                index_space_id,
                key_exprs,
            } => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let ix_key = encode_sortable_key(&key_vals);
                let ix_tree = BPlusTree::new(*index_space_id);
                let _ = ix_tree.get_with(storage, overlay, &ix_key, |pk_bytes| {
                    tree.get_with(storage, overlay, pk_bytes, |raw| on_tuple(raw))
                })?;
                Ok(())
            }
            AccessPath::SecondaryIndexEqScan {
                index_space_id,
                key_exprs,
            } => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                let ix_tree = BPlusTree::new(*index_space_id);
                ix_tree.visit_prefix_values(storage, overlay, &prefix, |pk_bytes| {
                    Ok(tree
                        .get_with(storage, overlay, pk_bytes, |raw| on_tuple(raw))?
                        .unwrap_or(true))
                })
            }
            AccessPath::PkRangeScan { lower, upper } => {
                let lead_pk = table.pk_indices[0];
                let start_bytes = if let Some(low_expr) = lower {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, low_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[lead_pk].name,
                        table.columns[lead_pk].data_type,
                        raw,
                    )?;
                    Some(encode_sortable_key(&[coerced]))
                } else {
                    None
                };
                let end_bytes = if let Some(up_expr) = upper {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, up_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[lead_pk].name,
                        table.columns[lead_pk].data_type,
                        raw,
                    )?;
                    let mut b = encode_sortable_key(&[coerced]);
                    b.push(0xFF);
                    Some(b)
                } else {
                    None
                };
                tree.visit_range_entries(
                    storage,
                    overlay,
                    start_bytes.as_deref(),
                    end_bytes.as_deref(),
                    None,
                    |_, raw| on_tuple(raw),
                )
            }
            AccessPath::SecondaryIndexRangeScan {
                index_space_id,
                col_idx,
                lower,
                upper,
            } => {
                let start_bytes = if let Some(low_expr) = lower {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, low_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[*col_idx].name,
                        table.columns[*col_idx].data_type,
                        raw,
                    )?;
                    Some(encode_sortable_key(&[coerced]))
                } else {
                    None
                };
                let end_bytes = if let Some(up_expr) = upper {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, up_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[*col_idx].name,
                        table.columns[*col_idx].data_type,
                        raw,
                    )?;
                    let mut b = encode_sortable_key(&[coerced]);
                    b.push(0xFF);
                    Some(b)
                } else {
                    None
                };
                let ix_tree = BPlusTree::new(*index_space_id);
                ix_tree.visit_range_entries(
                    storage,
                    overlay,
                    start_bytes.as_deref(),
                    end_bytes.as_deref(),
                    None,
                    |_, pk_bytes| {
                        Ok(tree
                            .get_with(storage, overlay, pk_bytes, |raw| on_tuple(raw))?
                            .unwrap_or(true))
                    },
                )
            }
            AccessPath::SeqScan => {
                tree.visit_range_entries(storage, overlay, None, None, None, |_, raw| on_tuple(raw))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_fast_single_table_aggregates(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        stmt: &SelectStmt,
        base_table: &TableSchema,
        base_qual: &str,
        access: &AccessPath,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Option<QueryResultSet>, SqlError> {
        let mut accs = Vec::with_capacity(stmt.projections.len());
        for item in &stmt.projections {
            let SelectItem::Expr {
                expr: Expr::Aggregate { func, arg },
                ..
            } = item
            else {
                return Ok(None);
            };
            if *func == AggFunc::CountStar {
                accs.push(StreamingAggAcc::new(AggFunc::CountStar, None));
                continue;
            }
            let Some(inner) = arg.as_deref() else {
                return Ok(None);
            };
            let Expr::Column { table: col_tbl, name } = inner else {
                return Ok(None);
            };
            if name.eq_ignore_ascii_case("_version") || name.eq_ignore_ascii_case("row_version") {
                return Ok(None);
            }
            if let Some(qt) = col_tbl {
                if !qt.eq_ignore_ascii_case(base_qual) && !qt.eq_ignore_ascii_case(&base_table.name)
                {
                    return Ok(None);
                }
            }
            let Some(c_idx) = base_table.column_index(name) else {
                return Ok(None);
            };
            accs.push(StreamingAggAcc::new(*func, Some(c_idx)));
        }

        let access_covers_where = match stmt.selection.as_ref() {
            None => true,
            Some(where_expr) => match (count_conjunct_eq_atoms(where_expr), access) {
                (Some(n), AccessPath::PkPointLookup { key_exprs })
                | (Some(n), AccessPath::UniqueIndexLookup { key_exprs, .. })
                | (Some(n), AccessPath::SecondaryIndexEqScan { key_exprs, .. }) => {
                    n == key_exprs.len()
                }
                (Some(n), AccessPath::PkPrefixScan { prefix_exprs }) => n == prefix_exprs.len(),
                _ => false,
            },
        };

        let layout = base_table.tuple_layout();
        if access_covers_where {
            self.visit_access_tuples(
                storage,
                overlay,
                catalog,
                base_table,
                access,
                params,
                hlc_ts,
                |raw_tuple| {
                    for acc in &mut accs {
                        acc.observe_tuple(&layout, raw_tuple)?;
                    }
                    Ok(true)
                },
            )?;
        } else {
            let where_expr = stmt.selection.as_ref().unwrap();
            let needed = compute_needed_table_columns(stmt, base_table, base_qual);
            let shared_schema = RowSchemaMeta::for_table(base_table, base_qual);
            self.visit_access_tuples(
                storage,
                overlay,
                catalog,
                base_table,
                access,
                params,
                hlc_ts,
                |raw_tuple| {
                    let (ver, vals) =
                        decode_tuple_projected(&layout, raw_tuple, needed.as_deref())?;
                    let ctx =
                        EvalRowContext::with_shared_schema(&shared_schema, base_qual, ver, vals);
                    if self.eval_expr(
                        storage, overlay, catalog, where_expr, &ctx, params, hlc_ts,
                    )? == Value::Bool(true)
                    {
                        for acc in &mut accs {
                            match acc.col_idx {
                                None => acc.non_null_count += 1,
                                Some(c_idx) => acc.observe_value(ctx.vals[c_idx].clone())?,
                            }
                        }
                    }
                    Ok(true)
                },
            )?;
        }

        let col_names = build_projection_names(stmt, catalog, base_table)?;
        let out_row: Vec<Value> = accs.into_iter().map(StreamingAggAcc::finalize).collect();
        Ok(Some(QueryResultSet {
            columns: col_names,
            rows: vec![out_row],
            include_archive_table: None,
        }))
    }

    fn scan_table_with_access(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        table: &TableSchema,
        access: &AccessPath,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Vec<(Vec<u8>, u64, Vec<Value>)>, SqlError> {
        let layout = table.tuple_layout();
        let tree = BPlusTree::new(table.space_id);
        let empty_ctx = EvalRowContext::empty();

        match access {
            AccessPath::PkPointLookup { key_exprs } => {
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &pk_col_idx) in key_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let pk_bytes = encode_sortable_key(&key_vals);
                if let Some(tuple_bytes) = tree.get(storage, overlay, &pk_bytes)? {
                    let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                    Ok(vec![(pk_bytes, ver, vals)])
                } else {
                    Ok(Vec::new())
                }
            }
            AccessPath::PkPrefixScan { prefix_exprs } => {
                let mut key_vals = Vec::with_capacity(prefix_exprs.len());
                for (expr, &pk_col_idx) in prefix_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                let entries = tree.scan_prefix_entries(storage, overlay, &prefix)?;
                let mut rows = Vec::with_capacity(entries.len());
                for (pk_bytes, tuple_bytes) in entries {
                    let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                    rows.push((pk_bytes, ver, vals));
                }
                Ok(rows)
            }
            AccessPath::UniqueIndexLookup {
                index_space_id,
                key_exprs,
            } => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let ix_key = encode_sortable_key(&key_vals);
                let ix_tree = BPlusTree::new(*index_space_id);
                if let Some(pk_bytes) = ix_tree.get(storage, overlay, &ix_key)? {
                    if let Some(tuple_bytes) = tree.get(storage, overlay, &pk_bytes)? {
                        let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                        return Ok(vec![(pk_bytes, ver, vals)]);
                    }
                }
                Ok(Vec::new())
            }
            AccessPath::SecondaryIndexEqScan {
                index_space_id,
                key_exprs,
            } => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                let ix_tree = BPlusTree::new(*index_space_id);
                let pk_list = ix_tree.scan_prefix_values(storage, overlay, &prefix)?;
                let mut rows = Vec::with_capacity(pk_list.len());
                for pk_bytes in pk_list {
                    if let Some(tuple_bytes) = tree.get(storage, overlay, &pk_bytes)? {
                        let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                        rows.push((pk_bytes, ver, vals));
                    }
                }
                Ok(rows)
            }
            AccessPath::PkRangeScan { lower, upper } => {
                let lead_pk = table.pk_indices[0];
                let start_bytes = if let Some(low_expr) = lower {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, low_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[lead_pk].name,
                        table.columns[lead_pk].data_type,
                        raw,
                    )?;
                    Some(encode_sortable_key(&[coerced]))
                } else {
                    None
                };
                let end_bytes = if let Some(up_expr) = upper {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, up_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[lead_pk].name,
                        table.columns[lead_pk].data_type,
                        raw,
                    )?;
                    let mut b = encode_sortable_key(&[coerced]);
                    b.push(0xFF);
                    Some(b)
                } else {
                    None
                };
                let entries = tree.range_scan(
                    storage,
                    overlay,
                    start_bytes.as_deref(),
                    end_bytes.as_deref(),
                )?;
                let mut rows = Vec::with_capacity(entries.len());
                for (pk_bytes, tuple_bytes) in entries {
                    let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                    rows.push((pk_bytes, ver, vals));
                }
                Ok(rows)
            }
            AccessPath::SecondaryIndexRangeScan {
                index_space_id,
                col_idx,
                lower,
                upper,
            } => {
                let start_bytes = if let Some(low_expr) = lower {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, low_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[*col_idx].name,
                        table.columns[*col_idx].data_type,
                        raw,
                    )?;
                    Some(encode_sortable_key(&[coerced]))
                } else {
                    None
                };
                let end_bytes = if let Some(up_expr) = upper {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, up_expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Vec::new());
                    }
                    let coerced = coerce_to_column_type(
                        &table.name,
                        &table.columns[*col_idx].name,
                        table.columns[*col_idx].data_type,
                        raw,
                    )?;
                    let mut b = encode_sortable_key(&[coerced]);
                    b.push(0xFF);
                    Some(b)
                } else {
                    None
                };
                let ix_tree = BPlusTree::new(*index_space_id);
                let entries = ix_tree.range_scan(
                    storage,
                    overlay,
                    start_bytes.as_deref(),
                    end_bytes.as_deref(),
                )?;
                let mut rows = Vec::with_capacity(entries.len());
                for (_, pk_bytes) in entries {
                    if let Some(tuple_bytes) = tree.get(storage, overlay, &pk_bytes)? {
                        let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                        rows.push((pk_bytes, ver, vals));
                    }
                }
                Ok(rows)
            }
            AccessPath::SeqScan => {
                let entries = tree.range_scan(storage, overlay, None, None)?;
                let mut rows = Vec::with_capacity(entries.len());
                for (pk_bytes, tuple_bytes) in entries {
                    let (ver, vals) = layout.decode_all_with_version(&tuple_bytes)?;
                    rows.push((pk_bytes, ver, vals));
                }
                Ok(rows)
            }
        }
    }

    fn try_index_only_count_star(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        table: &TableSchema,
        access: &AccessPath,
        where_opt: Option<&Expr>,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Option<u64>, SqlError> {
        let Some(where_expr) = where_opt else {
            return Ok(Some(
                BPlusTree::new(table.space_id).total_count(storage, overlay)?,
            ));
        };

        let Some(atom_eq_count) = count_conjunct_eq_atoms(where_expr) else {
            return Ok(None);
        };
        let empty_ctx = EvalRowContext::empty();

        match access {
            AccessPath::PkPointLookup { key_exprs } if atom_eq_count == key_exprs.len() => {
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &pk_col_idx) in key_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Some(0));
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let pk_bytes = encode_sortable_key(&key_vals);
                let found = BPlusTree::new(table.space_id)
                    .get(storage, overlay, &pk_bytes)?
                    .is_some();
                Ok(Some(u64::from(found)))
            }
            AccessPath::PkPrefixScan { prefix_exprs } if atom_eq_count == prefix_exprs.len() => {
                let mut key_vals = Vec::with_capacity(prefix_exprs.len());
                for (expr, &pk_col_idx) in prefix_exprs.iter().zip(table.pk_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Some(0));
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[pk_col_idx].name,
                        table.columns[pk_col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                let cnt = BPlusTree::new(table.space_id).count_prefix(storage, overlay, &prefix)?;
                Ok(Some(cnt))
            }
            AccessPath::UniqueIndexLookup {
                index_space_id,
                key_exprs,
            } if atom_eq_count == key_exprs.len() => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Some(0));
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let ix_key = encode_sortable_key(&key_vals);
                let found = BPlusTree::new(*index_space_id)
                    .get(storage, overlay, &ix_key)?
                    .is_some();
                Ok(Some(u64::from(found)))
            }
            AccessPath::SecondaryIndexEqScan {
                index_space_id,
                key_exprs,
            } if atom_eq_count == key_exprs.len() => {
                let ix = table
                    .indexes
                    .iter()
                    .find(|i| i.space_id == *index_space_id)
                    .unwrap();
                let mut key_vals = Vec::with_capacity(key_exprs.len());
                for (expr, &col_idx) in key_exprs.iter().zip(ix.col_indices.iter()) {
                    let raw = self.eval_expr(
                        storage, overlay, catalog, expr, &empty_ctx, params, hlc_ts,
                    )?;
                    if raw.is_null() {
                        return Ok(Some(0));
                    }
                    key_vals.push(coerce_to_column_type(
                        &table.name,
                        &table.columns[col_idx].name,
                        table.columns[col_idx].data_type,
                        raw,
                    )?);
                }
                let prefix = encode_sortable_key(&key_vals);
                let cnt =
                    BPlusTree::new(*index_space_id).count_prefix(storage, overlay, &prefix)?;
                Ok(Some(cnt))
            }
            _ => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_aggregate(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        func: AggFunc,
        arg: Option<&Expr>,
        rows: &[EvalRowContext],
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Value, SqlError> {
        if func == AggFunc::CountStar {
            return Ok(Value::BigInt(rows.len() as i64));
        }
        let arg_expr = arg.unwrap();
        let mut vals = Vec::with_capacity(rows.len());
        for ctx in rows {
            let v = self.eval_expr(storage, overlay, catalog, arg_expr, ctx, params, hlc_ts)?;
            if !v.is_null() {
                vals.push(v);
            }
        }

        match func {
            AggFunc::Count => Ok(Value::BigInt(vals.len() as i64)),
            AggFunc::CountStar => unreachable!(),
            AggFunc::Min => Ok(vals.into_iter().min().unwrap_or(Value::Null)),
            AggFunc::Max => Ok(vals.into_iter().max().unwrap_or(Value::Null)),
            AggFunc::Sum => {
                if vals.is_empty() {
                    return Ok(Value::BigInt(0));
                }
                let mut is_float = false;
                let mut is_ledger = false;
                let mut i128_sum = 0i128;
                let mut flt_sum = 0.0f64;
                for v in vals {
                    match v {
                        Value::BigInt(n) => {
                            i128_sum = i128_sum.saturating_add(n as i128);
                            flt_sum += n as f64;
                        }
                        Value::Ledger(n) => {
                            is_ledger = true;
                            i128_sum = i128_sum.saturating_add(n);
                            flt_sum += n as f64;
                        }
                        Value::Double(f) => {
                            is_float = true;
                            flt_sum += f;
                        }
                        _ => return Err(SqlError::TypeError("SUM() requires numeric column".into())),
                    }
                }
                if is_float {
                    Ok(Value::Double(flt_sum))
                } else if is_ledger {
                    Ok(Value::Ledger(i128_sum))
                } else if let Ok(i64_sum) = i64::try_from(i128_sum) {
                    Ok(Value::BigInt(i64_sum))
                } else {
                    Ok(Value::Ledger(i128_sum))
                }
            }
            AggFunc::Avg => {
                if vals.is_empty() {
                    return Ok(Value::Null);
                }
                let n = vals.len() as f64;
                let mut sum = 0.0f64;
                for v in vals {
                    match v {
                        Value::BigInt(i) => sum += i as f64,
                        Value::Ledger(l) => sum += l as f64,
                        Value::Double(f) => sum += f,
                        _ => return Err(SqlError::TypeError("AVG() requires numeric column".into())),
                    }
                }
                Ok(Value::Double(sum / n))
            }
            AggFunc::First => Ok(vals.into_iter().next().unwrap_or(Value::Null)),
            AggFunc::Last => Ok(vals.into_iter().last().unwrap_or(Value::Null)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_group_expr(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        expr: &Expr,
        group_by_exprs: &[Expr],
        group_vals: &[Value],
        group_rows: &[EvalRowContext],
        aliases: &[(String, Value)],
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Value, SqlError> {
        if let Some(idx) = group_by_exprs.iter().position(|g| g == expr) {
            return Ok(group_vals[idx].clone());
        }

        match expr {
            Expr::Aggregate { func, arg } => self.eval_aggregate(
                storage,
                overlay,
                catalog,
                *func,
                arg.as_deref(),
                group_rows,
                params,
                hlc_ts,
            ),
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::String(_)
            | Expr::PositionalParam(_)
            | Expr::NamedParam(_)
            | Expr::ScalarSubquery(_) => self.eval_expr(
                storage,
                overlay,
                catalog,
                expr,
                &EvalRowContext::empty(),
                params,
                hlc_ts,
            ),
            Expr::Column { table, name } => {
                if table.is_none() {
                    if let Some((_, val)) = aliases
                        .iter()
                        .find(|(a, _)| a.eq_ignore_ascii_case(name))
                    {
                        return Ok(val.clone());
                    }
                }
                for (idx, g_expr) in group_by_exprs.iter().enumerate() {
                    if let Expr::Column {
                        table: g_tbl,
                        name: g_name,
                    } = g_expr
                    {
                        let tbl_ok = match (table, g_tbl) {
                            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                            _ => true,
                        };
                        if tbl_ok && g_name.eq_ignore_ascii_case(name) {
                            return Ok(group_vals[idx].clone());
                        }
                    }
                }
                Err(SqlError::SchemaViolation(
                    "Mixed non-aggregated columns require GROUP BY".into(),
                ))
            }
            Expr::Unary { op, expr: inner } => {
                let v = self.eval_group_expr(
                    storage,
                    overlay,
                    catalog,
                    inner,
                    group_by_exprs,
                    group_vals,
                    group_rows,
                    aliases,
                    params,
                    hlc_ts,
                )?;
                match (op, v) {
                    (_, Value::Null) => Ok(Value::Null),
                    (UnaryOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
                    (UnaryOp::Neg, Value::BigInt(n)) => Ok(Value::BigInt(-n)),
                    (UnaryOp::Neg, Value::Ledger(n)) => Ok(Value::Ledger(-n)),
                    (UnaryOp::Neg, Value::Double(f)) => Ok(Value::Double(-f)),
                    _ => Err(SqlError::TypeError("Invalid unary operand type".into())),
                }
            }
            Expr::IsNull {
                expr: inner,
                negated,
            } => {
                let v = self.eval_group_expr(
                    storage,
                    overlay,
                    catalog,
                    inner,
                    group_by_exprs,
                    group_vals,
                    group_rows,
                    aliases,
                    params,
                    hlc_ts,
                )?;
                let is_null = v.is_null();
                Ok(Value::Bool(if *negated { !is_null } else { is_null }))
            }
            Expr::InList {
                expr: inner,
                list,
                negated,
            } => {
                let lhs = self.eval_group_expr(
                    storage,
                    overlay,
                    catalog,
                    inner,
                    group_by_exprs,
                    group_vals,
                    group_rows,
                    aliases,
                    params,
                    hlc_ts,
                )?;
                if lhs.is_null() {
                    return Ok(Value::Null);
                }
                let mut found = false;
                for item in list {
                    let rhs = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        item,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?;
                    if values_sql_eq(&lhs, &rhs) == Some(true) {
                        found = true;
                        break;
                    }
                }
                Ok(Value::Bool(if *negated { !found } else { found }))
            }
            Expr::FuncCall { name, args } => {
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    eval_args.push(self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        a,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?);
                }
                eval_scalar_function(name, eval_args)
            }
            Expr::Binary { left, op, right } => {
                if *op == BinaryOp::And {
                    let l = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        left,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?;
                    if l == Value::Bool(false) {
                        return Ok(Value::Bool(false));
                    }
                    let r = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        right,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?;
                    return Ok(match (l, r) {
                        (Value::Bool(true), Value::Bool(true)) => Value::Bool(true),
                        (_, Value::Bool(false)) => Value::Bool(false),
                        _ => Value::Null,
                    });
                }
                if *op == BinaryOp::Or {
                    let l = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        left,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?;
                    if l == Value::Bool(true) {
                        return Ok(Value::Bool(true));
                    }
                    let r = self.eval_group_expr(
                        storage,
                        overlay,
                        catalog,
                        right,
                        group_by_exprs,
                        group_vals,
                        group_rows,
                        aliases,
                        params,
                        hlc_ts,
                    )?;
                    return Ok(match (l, r) {
                        (_, Value::Bool(true)) => Value::Bool(true),
                        (Value::Bool(false), Value::Bool(false)) => Value::Bool(false),
                        _ => Value::Null,
                    });
                }
                let lv = self.eval_group_expr(
                    storage,
                    overlay,
                    catalog,
                    left,
                    group_by_exprs,
                    group_vals,
                    group_rows,
                    aliases,
                    params,
                    hlc_ts,
                )?;
                let rv = self.eval_group_expr(
                    storage,
                    overlay,
                    catalog,
                    right,
                    group_by_exprs,
                    group_vals,
                    group_rows,
                    aliases,
                    params,
                    hlc_ts,
                )?;
                eval_non_short_circuit_binary(*op, lv, rv)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_expr(
        &self,
        storage: &impl PageSource,
        overlay: Option<&SavepointOverlay>,
        catalog: &Catalog,
        expr: &Expr,
        ctx: &EvalRowContext,
        params: &SqlParams,
        hlc_ts: u64,
    ) -> Result<Value, SqlError> {
        match expr {
            Expr::Null => Ok(Value::Null),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Int(n) => Ok(Value::BigInt(*n)),
            Expr::Float(f) => Ok(Value::Double(*f)),
            Expr::String(s) => Ok(Value::Text(s.clone())),
            Expr::PositionalParam(idx) => params
                .positional
                .get(idx.saturating_sub(1))
                .cloned()
                .ok_or_else(|| SqlError::MissingParam(format!("${idx}"))),
            Expr::NamedParam(name) => {
                if name == "hlc_now" {
                    if let Some(v) = params.named.get("hlc_now") {
                        return Ok(v.clone());
                    }
                    return Ok(Value::Timestamp(hlc_ts as i64));
                }
                params
                    .named
                    .get(name)
                    .cloned()
                    .ok_or_else(|| SqlError::MissingParam(format!(":{name}")))
            }
            Expr::Column { table, name } => ctx.resolve(table.as_deref(), name),
            Expr::Unary { op, expr } => {
                let v = self.eval_expr(storage, overlay, catalog, expr, ctx, params, hlc_ts)?;
                match (op, v) {
                    (_, Value::Null) => Ok(Value::Null),
                    (UnaryOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
                    (UnaryOp::Neg, Value::BigInt(n)) => Ok(Value::BigInt(-n)),
                    (UnaryOp::Neg, Value::Ledger(n)) => Ok(Value::Ledger(-n)),
                    (UnaryOp::Neg, Value::Double(f)) => Ok(Value::Double(-f)),
                    _ => Err(SqlError::TypeError("Invalid unary operand type".into())),
                }
            }
            Expr::IsNull { expr, negated } => {
                let v = self.eval_expr(storage, overlay, catalog, expr, ctx, params, hlc_ts)?;
                let is_null = v.is_null();
                Ok(Value::Bool(if *negated { !is_null } else { is_null }))
            }
            Expr::InList {
                expr,
                list,
                negated,
            } => {
                let lhs = self.eval_expr(storage, overlay, catalog, expr, ctx, params, hlc_ts)?;
                if lhs.is_null() {
                    return Ok(Value::Null);
                }
                let mut found = false;
                for item in list {
                    let rhs =
                        self.eval_expr(storage, overlay, catalog, item, ctx, params, hlc_ts)?;
                    if values_sql_eq(&lhs, &rhs) == Some(true) {
                        found = true;
                        break;
                    }
                }
                Ok(Value::Bool(if *negated { !found } else { found }))
            }
            Expr::FuncCall { name, args } => {
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    eval_args.push(
                        self.eval_expr(storage, overlay, catalog, a, ctx, params, hlc_ts)?,
                    );
                }
                eval_scalar_function(name, eval_args)
            }
            Expr::ScalarSubquery(sub) => {
                let rs = self.exec_select(storage, overlay, catalog, sub, params, hlc_ts)?;
                if rs.rows.is_empty() || rs.rows[0].is_empty() {
                    Ok(Value::Null)
                } else {
                    Ok(rs.rows[0][0].clone())
                }
            }
            Expr::Binary { left, op, right } => {
                if *op == BinaryOp::And {
                    let l =
                        self.eval_expr(storage, overlay, catalog, left, ctx, params, hlc_ts)?;
                    if l == Value::Bool(false) {
                        return Ok(Value::Bool(false));
                    }
                    let r =
                        self.eval_expr(storage, overlay, catalog, right, ctx, params, hlc_ts)?;
                    return Ok(match (l, r) {
                        (Value::Bool(true), Value::Bool(true)) => Value::Bool(true),
                        (_, Value::Bool(false)) => Value::Bool(false),
                        _ => Value::Null,
                    });
                }
                if *op == BinaryOp::Or {
                    let l =
                        self.eval_expr(storage, overlay, catalog, left, ctx, params, hlc_ts)?;
                    if l == Value::Bool(true) {
                        return Ok(Value::Bool(true));
                    }
                    let r =
                        self.eval_expr(storage, overlay, catalog, right, ctx, params, hlc_ts)?;
                    return Ok(match (l, r) {
                        (_, Value::Bool(true)) => Value::Bool(true),
                        (Value::Bool(false), Value::Bool(false)) => Value::Bool(false),
                        _ => Value::Null,
                    });
                }

                let lv = self.eval_expr(storage, overlay, catalog, left, ctx, params, hlc_ts)?;
                let rv = self.eval_expr(storage, overlay, catalog, right, ctx, params, hlc_ts)?;
                eval_non_short_circuit_binary(*op, lv, rv)
            }
            Expr::Aggregate { .. } => Err(SqlError::SchemaViolation(
                "Aggregate expression only allowed in top-level SELECT projection".into(),
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_history_row(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    catalog: &Catalog,
    base_table: &TableSchema,
    entity_pk_vals: &[Value],
    wave_lsn: u64,
    seq: u32,
    op: DeltaOp,
    hlc_ts: u64,
    prev_row_ver: u64,
    old_row: Option<&[Value]>,
    new_row: Option<&[Value]>,
    ledger_deltas: &[(String, i128, i128)],
    changed_fields: &serde_json::Value,
    prev_fields: Option<&serde_json::Value>,
    context_json: Option<&serde_json::Value>,
) -> Result<(), SqlError> {
    let Some(ref h_name) = base_table.history_table_name else {
        return Ok(());
    };
    let hist_table = catalog
        .tables
        .get(h_name)
        .ok_or_else(|| SqlError::UnknownTable(h_name.clone()))?;

    let entity_id_val = if entity_pk_vals.len() == 1 {
        entity_pk_vals[0].clone()
    } else {
        Value::Text(format_pk_string(entity_pk_vals))
    };

    let mut h_vals = Vec::with_capacity(hist_table.columns.len());
    h_vals.push(entity_id_val);
    h_vals.push(Value::BigInt(wave_lsn as i64));
    h_vals.push(Value::BigInt(seq as i64));
    h_vals.push(Value::Text(op.as_str().to_string()));
    h_vals.push(Value::Timestamp(hlc_ts as i64));

    for (c_idx, c) in base_table.columns.iter().enumerate() {
        if c.data_type.is_algebraic_delta_only() && !c.redacted && !c.untracked {
            let (delta_i128, after_i128) =
                if let Some((_, d, a)) = ledger_deltas.iter().find(|(n, _, _)| *n == c.name) {
                    (*d, *a)
                } else {
                    let cur = new_row
                        .and_then(|r| r[c_idx].as_i128())
                        .or_else(|| old_row.and_then(|r| r[c_idx].as_i128()))
                        .unwrap_or(0);
                    (0i128, cur)
                };

            if c.data_type == DataType::Ledger {
                h_vals.push(Value::Ledger(delta_i128));
                h_vals.push(Value::Ledger(after_i128));
            } else {
                h_vals.push(Value::BigInt(delta_i128 as i64));
                h_vals.push(Value::BigInt(after_i128 as i64));
            }
        }
    }

    h_vals.push(Value::JsonDoc(changed_fields.clone()));
    h_vals.push(
        context_json
            .cloned()
            .map(Value::JsonDoc)
            .unwrap_or(Value::Null),
    );
    if hist_table.column_index("prev_ver").is_some() {
        h_vals.push(Value::BigInt(prev_row_ver as i64));
    }
    if hist_table.column_index("prev_fields").is_some() {
        h_vals.push(
            prev_fields
                .cloned()
                .map(Value::JsonDoc)
                .unwrap_or(Value::Null),
        );
    }

    let hist_pk_vals: Vec<Value> = hist_table
        .pk_indices
        .iter()
        .map(|&i| h_vals[i].clone())
        .collect();
    let hist_pk_bytes = encode_sortable_key(&hist_pk_vals);
    let hist_encoded = hist_table
        .tuple_layout()
        .encode_with_version(wave_lsn, &h_vals)?;

    let hist_tree = BPlusTree::new(hist_table.space_id);
    hist_tree.insert(storage, overlay, &hist_pk_bytes, &hist_encoded, true)?;
    for ix in &hist_table.indexes {
        insert_into_index(
            storage,
            overlay,
            &hist_table.name,
            ix,
            &h_vals,
            &hist_pk_bytes,
        )?;
    }

    Ok(())
}

fn collect_referenced_blobs(row: &[Value]) -> Vec<BlobManifestRef> {
    let mut out = Vec::new();
    for v in row {
        if let Value::Blob(BlobValue::ChunkedRef(r)) = v {
            out.push(r.clone());
        }
    }
    out
}

fn collect_newly_referenced_blobs(old_row: &[Value], new_row: &[Value]) -> Vec<BlobManifestRef> {
    let mut out = Vec::new();
    for (o, n) in old_row.iter().zip(new_row.iter()) {
        if o != n {
            if let Value::Blob(BlobValue::ChunkedRef(r)) = n {
                out.push(r.clone());
            }
        }
    }
    out
}

fn eval_arithmetic(op: BinaryOp, lv: Value, rv: Value) -> Result<Value, SqlError> {
    match (lv, rv) {
        (Value::BigInt(a), Value::BigInt(b)) => match op {
            BinaryOp::Add => Ok(Value::BigInt(a.saturating_add(b))),
            BinaryOp::Sub => Ok(Value::BigInt(a.saturating_sub(b))),
            BinaryOp::Mul => Ok(Value::BigInt(a.saturating_mul(b))),
            BinaryOp::Div => {
                if b == 0 {
                    Err(SqlError::TypeError("Division by zero".into()))
                } else {
                    Ok(Value::BigInt(a / b))
                }
            }
            BinaryOp::Rem => {
                if b == 0 {
                    Err(SqlError::TypeError("Modulo by zero".into()))
                } else {
                    Ok(Value::BigInt(a % b))
                }
            }
            _ => unreachable!(),
        },
        (Value::Ledger(a), Value::Ledger(b)) => eval_i128_arithmetic(op, a, b),
        (Value::Ledger(a), Value::BigInt(b)) => eval_i128_arithmetic(op, a, b as i128),
        (Value::BigInt(a), Value::Ledger(b)) => eval_i128_arithmetic(op, a as i128, b),
        (a, b) => {
            let fa = match a {
                Value::BigInt(i) => i as f64,
                Value::Ledger(l) => l as f64,
                Value::Double(f) => f,
                _ => return Err(SqlError::TypeError("Arithmetic requires numeric operand".into())),
            };
            let fb = match b {
                Value::BigInt(i) => i as f64,
                Value::Ledger(l) => l as f64,
                Value::Double(f) => f,
                _ => return Err(SqlError::TypeError("Arithmetic requires numeric operand".into())),
            };
            match op {
                BinaryOp::Add => Ok(Value::Double(fa + fb)),
                BinaryOp::Sub => Ok(Value::Double(fa - fb)),
                BinaryOp::Mul => Ok(Value::Double(fa * fb)),
                BinaryOp::Div => Ok(Value::Double(fa / fb)),
                BinaryOp::Rem => Ok(Value::Double(fa % fb)),
                _ => unreachable!(),
            }
        }
    }
}

fn eval_i128_arithmetic(op: BinaryOp, a: i128, b: i128) -> Result<Value, SqlError> {
    match op {
        BinaryOp::Add => Ok(Value::Ledger(a.saturating_add(b))),
        BinaryOp::Sub => Ok(Value::Ledger(a.saturating_sub(b))),
        BinaryOp::Mul => Ok(Value::Ledger(a.saturating_mul(b))),
        BinaryOp::Div => {
            if b == 0 {
                Err(SqlError::TypeError("Division by zero".into()))
            } else {
                Ok(Value::Ledger(a / b))
            }
        }
        BinaryOp::Rem => {
            if b == 0 {
                Err(SqlError::TypeError("Modulo by zero".into()))
            } else {
                Ok(Value::Ledger(a % b))
            }
        }
        _ => unreachable!(),
    }
}

fn values_sql_eq(a: &Value, b: &Value) -> Option<bool> {
    if a.is_null() || b.is_null() {
        return None;
    }
    match (a, b) {
        (Value::Uuid(u), Value::Text(s)) | (Value::Text(s), Value::Uuid(u)) => {
            Uuid::parse_str(s).ok().map(|parsed| parsed == *u)
        }
        (Value::Ledger(l), Value::BigInt(n)) | (Value::BigInt(n), Value::Ledger(l)) => {
            Some(*l == (*n as i128))
        }
        _ => Some(a == b),
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

pub fn coerce_to_column_type(
    table: &str,
    col: &str,
    target: DataType,
    val: Value,
) -> Result<Value, SqlError> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match (target, val) {
        (DataType::Uuid, Value::Uuid(u)) => Ok(Value::Uuid(u)),
        (DataType::Uuid, Value::Text(s)) => Uuid::parse_str(&s)
            .map(Value::Uuid)
            .map_err(|_| {
                SqlError::TypeError(format!("Invalid UUID literal '{s}' for {table}.{col}"))
            }),
        (DataType::BigInt, Value::BigInt(n)) => Ok(Value::BigInt(n)),
        (DataType::BigInt, Value::Ledger(l)) => i64::try_from(l)
            .map(Value::BigInt)
            .map_err(|_| SqlError::TypeError(format!("Integer overflow on {table}.{col}"))),
        (DataType::Counter, Value::BigInt(n)) => Ok(Value::BigInt(n)),
        (DataType::Counter, Value::Ledger(l)) => i64::try_from(l)
            .map(Value::BigInt)
            .map_err(|_| SqlError::TypeError(format!("Counter overflow on {table}.{col}"))),
        (DataType::Ledger, Value::Ledger(l)) => Ok(Value::Ledger(l)),
        (DataType::Ledger, Value::BigInt(n)) => Ok(Value::Ledger(n as i128)),
        (DataType::Ledger, Value::Text(s)) => s
            .parse::<i128>()
            .map(Value::Ledger)
            .map_err(|_| SqlError::TypeError(format!("Invalid i128 LEDGER literal '{s}' for {table}.{col}"))),
        (DataType::Timestamp, Value::Timestamp(ts)) => Ok(Value::Timestamp(ts)),
        (DataType::Timestamp, Value::BigInt(ts)) => Ok(Value::Timestamp(ts)),
        (DataType::Double, Value::Double(f)) => Ok(Value::Double(f)),
        (DataType::Double, Value::BigInt(n)) => Ok(Value::Double(n as f64)),
        (DataType::Bool, Value::Bool(b)) => Ok(Value::Bool(b)),
        (DataType::Text, Value::Text(s)) => Ok(Value::Text(s)),
        (DataType::Text, Value::Uuid(u)) => Ok(Value::Text(u.to_string())),
        (DataType::Bytes, Value::Bytes(b)) => Ok(Value::Bytes(b)),
        (DataType::Bytes, Value::Text(s)) => Ok(Value::Bytes(s.into_bytes())),
        (DataType::Blob, Value::Blob(bv)) => {
            if let BlobValue::Inline { ref data, .. } = bv {
                if data.len() > INLINE_BLOB_THRESHOLD {
                    return Err(SqlError::SchemaViolation(format!(
                        "Inline BLOB on {table}.{col} ({} B) exceeds {INLINE_BLOB_THRESHOLD} B threshold; upload via BlobVault for ChunkedRef",
                        data.len()
                    )));
                }
            }
            Ok(Value::Blob(bv))
        }
        (DataType::Blob, Value::Bytes(b)) => {
            if b.len() > INLINE_BLOB_THRESHOLD {
                return Err(SqlError::SchemaViolation(format!(
                    "Raw BLOB bytes on {table}.{col} ({} B) exceed {INLINE_BLOB_THRESHOLD} B inline threshold; stream via BlobVault",
                    b.len()
                )));
            }
            Ok(Value::Blob(BlobValue::Inline {
                mime_type: "application/octet-stream".into(),
                data: b,
            }))
        }
        (DataType::Blob, Value::JsonDoc(doc)) => parse_blob_from_json(table, col, &doc),
        (DataType::Blob, Value::Text(s)) => {
            if s.trim_start().starts_with('{') {
                if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&s) {
                    return parse_blob_from_json(table, col, &doc);
                }
            }
            let bytes = if let Some(hex_str) = s.strip_prefix("0x") {
                hex::decode(hex_str).map_err(|e| {
                    SqlError::TypeError(format!("Invalid hex BLOB literal on {table}.{col}: {e}"))
                })?
            } else {
                s.into_bytes()
            };
            if bytes.len() > INLINE_BLOB_THRESHOLD {
                return Err(SqlError::SchemaViolation(format!(
                    "Inline BLOB literal on {table}.{col} ({} B) exceeds {INLINE_BLOB_THRESHOLD} B threshold",
                    bytes.len()
                )));
            }
            Ok(Value::Blob(BlobValue::Inline {
                mime_type: "application/octet-stream".into(),
                data: bytes,
            }))
        }
        (DataType::JsonDoc, Value::JsonDoc(d)) => Ok(Value::JsonDoc(d)),
        (DataType::JsonDoc, Value::Text(s)) => serde_json::from_str(&s)
            .map(Value::JsonDoc)
            .map_err(|e| SqlError::TypeError(format!("Invalid JSON for {table}.{col}: {e}"))),
        (expected, actual) => Err(SqlError::TypeError(format!(
            "Type mismatch on {table}.{col}: expected {expected:?}, got {actual:?}"
        ))),
    }
}

/// Losslessly decodes a `Value::to_json()` representation back into the exact typed SQL `Value`
/// for Reverse-Delta point-in-time historical database reconstruction (`AS OF LSN` / `AS OF HLC`).
pub fn history_json_to_typed_value(
    table: &str,
    col: &str,
    target: DataType,
    jv: &serde_json::Value,
    resolve_pinned_blob: &dyn Fn(&str) -> Option<BlobManifestRef>,
) -> Result<Value, SqlError> {
    if jv.is_null() {
        return Ok(Value::Null);
    }
    match target {
        DataType::JsonDoc => Ok(Value::JsonDoc(jv.clone())),
        DataType::Bytes => {
            if let Some(s) = jv.as_str() {
                if let Some(hex_str) = s.strip_prefix("0x") {
                    let b = hex::decode(hex_str).map_err(|e| {
                        SqlError::TypeError(format!("Invalid hex Bytes in history for {table}.{col}: {e}"))
                    })?;
                    return Ok(Value::Bytes(b));
                }
                return Ok(Value::Bytes(s.as_bytes().to_vec()));
            }
            Err(SqlError::TypeError(format!(
                "Expected hex string for Bytes column {table}.{col}"
            )))
        }
        DataType::Blob => {
            if jv.get("kind").and_then(|v| v.as_str()) == Some("chunked_ref") {
                if let Some(bid) = jv.get("blob_id").and_then(|v| v.as_str()) {
                    if let Some(arr) = jv.get("chunk_hashes").and_then(|v| v.as_array()) {
                        let chunk_hashes: Vec<String> = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect();
                        let total_size = jv
                            .get("total_size")
                            .or_else(|| jv.get("size"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let mime_type = jv
                            .get("mime_type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("application/octet-stream")
                            .to_string();
                        return Ok(Value::Blob(BlobValue::ChunkedRef(BlobManifestRef {
                            blob_id: bid.to_string(),
                            total_size,
                            mime_type,
                            chunk_hashes,
                        })));
                    }
                    if let Some(pinned) = resolve_pinned_blob(bid) {
                        return Ok(Value::Blob(BlobValue::ChunkedRef(pinned)));
                    }
                }
            }
            parse_blob_from_json(table, col, jv)
        }
        DataType::Double => jv
            .as_f64()
            .map(Value::Double)
            .ok_or_else(|| SqlError::TypeError(format!("Expected f64 in history for {table}.{col}"))),
        DataType::Timestamp => jv
            .as_i64()
            .map(Value::Timestamp)
            .ok_or_else(|| SqlError::TypeError(format!("Expected i64 timestamp in history for {table}.{col}"))),
        other => coerce_to_column_type(table, col, other, json_to_sql_value(jv)),
    }
}

pub fn default_placeholder_for_type(dt: DataType) -> Value {
    match dt {
        DataType::Uuid => Value::Uuid(Uuid::nil()),
        DataType::BigInt | DataType::Counter => Value::BigInt(0),
        DataType::Ledger => Value::Ledger(0),
        DataType::Double => Value::Double(0.0),
        DataType::Bool => Value::Bool(false),
        DataType::Timestamp => Value::Timestamp(0),
        DataType::Text => Value::Text("[REDACTED]".into()),
        DataType::Bytes => Value::Bytes(Vec::new()),
        DataType::Blob => Value::Blob(BlobValue::Inline {
            mime_type: "application/octet-stream".into(),
            data: Vec::new(),
        }),
        DataType::JsonDoc => Value::JsonDoc(serde_json::Value::Object(serde_json::Map::new())),
    }
}

fn parse_blob_from_json(
    table: &str,
    col: &str,
    doc: &serde_json::Value,
) -> Result<Value, SqlError> {
    if let Ok(manifest) = serde_json::from_value::<BlobManifestRef>(doc.clone()) {
        return Ok(Value::Blob(BlobValue::ChunkedRef(manifest)));
    }
    if doc.get("kind").and_then(|v| v.as_str()) == Some("inline") {
        let mime_type = doc
            .get("mime_type")
            .and_then(|v| v.as_str())
            .unwrap_or("application/octet-stream")
            .to_string();
        let hex_str = doc
            .get("hex")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_start_matches("0x");
        let data = hex::decode(hex_str).map_err(|e| {
            SqlError::TypeError(format!("Invalid inline BLOB hex on {table}.{col}: {e}"))
        })?;
        if data.len() > INLINE_BLOB_THRESHOLD {
            return Err(SqlError::SchemaViolation(format!(
                "Inline BLOB JSON on {table}.{col} exceeds {INLINE_BLOB_THRESHOLD} B threshold"
            )));
        }
        return Ok(Value::Blob(BlobValue::Inline { mime_type, data }));
    }
    Err(SqlError::TypeError(format!(
        "Invalid BLOB JSON manifest for {table}.{col}"
    )))
}

fn validate_not_null(table: &TableSchema, row: &[Value]) -> Result<(), SqlError> {
    for (col, val) in table.columns.iter().zip(row.iter()) {
        if col.not_null && val.is_null() {
            return Err(SqlError::NotNullViolation {
                table: table.name.clone(),
                column: col.name.clone(),
            });
        }
    }
    Ok(())
}

/// Checks that every non-NULL cell targeting a client-side zero-knowledge `E2EE` column carries
/// a genuine authenticated AEAD envelope (`hw_e2ee_v1:<24-hex-nonce>:<ciphertext-hex>` or
/// role-escrowed `hw_e2ee_role_v1:<scope_id>:<epoch>:<24-hex-nonce>:<ciphertext-hex>`,
/// `HWE2EE1\0` binary frame, or `application/x-heartwood-e2ee*` encrypted `BlobVault` manifest)
/// so accidental plaintext can NEVER enter B+Tree RAM, MVCC snapshots, `<table>_history`, or `redo.wal`.
pub fn is_valid_e2ee_text_envelope(raw: &str) -> bool {
    if let Some(rest) = raw.strip_prefix("hw_e2ee_v1:") {
        let Some((nonce_hex, ct_hex)) = rest.split_once(':') else {
            return false;
        };
        return nonce_hex.len() == 24
            && nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            && ct_hex.len() >= 32
            && ct_hex.len().is_multiple_of(2)
            && ct_hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(rest) = raw.strip_prefix("hw_e2ee_role_v1:") {
        let mut parts = rest.split(':');
        let (Some(scope), Some(epoch_s), Some(nonce_hex), Some(ct_hex), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let valid_scope = !scope.is_empty()
            && scope
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'+'));
        let valid_epoch = epoch_s.parse::<u64>().is_ok_and(|e| e >= 1);
        return valid_scope
            && valid_epoch
            && nonce_hex.len() == 24
            && nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
            && ct_hex.len() >= 32
            && ct_hex.len().is_multiple_of(2)
            && ct_hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn validate_e2ee_columns(table: &TableSchema, row: &[Value]) -> Result<(), SqlError> {
    for (col, val) in table.columns.iter().zip(row.iter()) {
        if !col.e2ee || val.is_null() {
            continue;
        }
        let ok = match val {
            Value::Text(s) => is_valid_e2ee_text_envelope(s),
            Value::Bytes(b) => {
                (b.starts_with(b"HWE2EE1\0") && b.len() >= 8 + 12 + 16)
                    || std::str::from_utf8(b).is_ok_and(is_valid_e2ee_text_envelope)
            }
            Value::Blob(BlobValue::Inline { mime_type, data }) => {
                mime_type.starts_with("application/x-heartwood-e2ee")
                    && ((data.starts_with(b"HWE2EE1\0") && data.len() >= 8 + 12 + 16)
                        || std::str::from_utf8(data).is_ok_and(is_valid_e2ee_text_envelope))
            }
            Value::Blob(BlobValue::ChunkedRef(m)) => {
                m.mime_type.starts_with("application/x-heartwood-e2ee") && m.total_size >= 36
            }
            _ => false,
        };
        if !ok {
            return Err(SqlError::SchemaViolation(format!(
                "Column '{}.{}' is zero-knowledge E2EE and rejects plaintext or malformed envelopes",
                table.name, col.name
            )));
        }
    }
    Ok(())
}

fn validate_ledger_bounds(table: &TableSchema, row: &[Value]) -> Result<(), SqlError> {
    for (col, val) in table.columns.iter().zip(row.iter()) {
        if col.data_type.is_algebraic_delta_only() && !val.is_null() {
            if let Some(v) = val.as_i128() {
                check_single_ledger_bound(&table.name, col, v)?;
            }
        }
    }
    Ok(())
}

fn check_single_ledger_bound(
    table_name: &str,
    col: &ColumnSchema,
    val: i128,
) -> Result<(), SqlError> {
    if let Some(min_b) = col.ledger_min {
        if val < min_b {
            return Err(SqlError::LedgerBoundViolation {
                table: table_name.to_string(),
                column: col.name.clone(),
                attempted: val,
                min_bound: col.ledger_min,
                max_bound: col.ledger_max,
            });
        }
    }
    if let Some(max_b) = col.ledger_max {
        if val > max_b {
            return Err(SqlError::LedgerBoundViolation {
                table: table_name.to_string(),
                column: col.name.clone(),
                attempted: val,
                min_bound: col.ledger_min,
                max_bound: col.ledger_max,
            });
        }
    }
    Ok(())
}

pub fn insert_into_index(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    table_name: &str,
    ix: &IndexSchema,
    row: &[Value],
    pk_bytes: &[u8],
) -> Result<(), SqlError> {
    if ix.col_indices.iter().all(|&i| row[i].is_null()) {
        return Ok(());
    }
    let ix_tree = BPlusTree::new(ix.space_id);
    let mut key_vals: Vec<Value> = ix.col_indices.iter().map(|&i| row[i].clone()).collect();
    if ix.unique {
        let ix_key = encode_sortable_key(&key_vals);
        ix_tree
            .insert(storage, overlay, &ix_key, pk_bytes, false)
            .map_err(|e| match e {
                BTreeError::DuplicateKey { .. } => SqlError::UniqueViolation {
                    target: format!("{table_name}.{}", ix.name),
                },
                other => SqlError::BTree(other),
            })?;
    } else {
        let mut composite = encode_sortable_key(&key_vals);
        composite.extend_from_slice(pk_bytes);
        key_vals.clear();
        ix_tree.insert(storage, overlay, &composite, pk_bytes, true)?;
    }
    Ok(())
}

fn remove_from_index(
    storage: &impl PageSource,
    overlay: &mut SavepointOverlay,
    ix: &IndexSchema,
    row: &[Value],
    pk_bytes: &[u8],
) -> Result<(), SqlError> {
    if ix.col_indices.iter().all(|&i| row[i].is_null()) {
        return Ok(());
    }
    let ix_tree = BPlusTree::new(ix.space_id);
    let key_vals: Vec<Value> = ix.col_indices.iter().map(|&i| row[i].clone()).collect();
    if ix.unique {
        let ix_key = encode_sortable_key(&key_vals);
        ix_tree.delete(storage, overlay, &ix_key)?;
    } else {
        let mut composite = encode_sortable_key(&key_vals);
        composite.extend_from_slice(pk_bytes);
        ix_tree.delete(storage, overlay, &composite)?;
    }
    Ok(())
}

fn check_foreign_keys_on_child_write(
    storage: &impl PageSource,
    overlay: Option<&SavepointOverlay>,
    catalog: &Catalog,
    table: &TableSchema,
    row: &[Value],
) -> Result<(), SqlError> {
    for fk in &table.foreign_keys {
        let fk_val = &row[fk.col_idx];
        if fk_val.is_null() {
            continue;
        }
        let parent = catalog
            .tables
            .get(&fk.ref_table)
            .ok_or_else(|| SqlError::UnknownTable(fk.ref_table.clone()))?;
        let parent_col_idx = parent
            .column_index(&fk.ref_col_name)
            .ok_or_else(|| SqlError::UnknownColumn(fk.ref_col_name.clone()))?;
        let coerced = coerce_to_column_type(
            &parent.name,
            &fk.ref_col_name,
            parent.columns[parent_col_idx].data_type,
            fk_val.clone(),
        )?;
        let key_bytes = encode_sortable_key(&[coerced]);

        let exists = if parent.pk_indices == vec![parent_col_idx] {
            BPlusTree::new(parent.space_id)
                .get(storage, overlay, &key_bytes)?
                .is_some()
        } else if let Some(uix) = parent
            .indexes
            .iter()
            .find(|ix| ix.unique && ix.col_indices == vec![parent_col_idx])
        {
            BPlusTree::new(uix.space_id)
                .get(storage, overlay, &key_bytes)?
                .is_some()
        } else {
            false
        };

        if !exists {
            return Err(SqlError::ForeignKeyViolation {
                details: format!(
                    "{}.{} references missing parent row in {}.{}",
                    table.name, fk.col_name, fk.ref_table, fk.ref_col_name
                ),
            });
        }
    }
    Ok(())
}

fn check_no_incoming_fk_references(
    storage: &impl PageSource,
    overlay: Option<&SavepointOverlay>,
    catalog: &Catalog,
    parent_table: &TableSchema,
    parent_row: &[Value],
) -> Result<(), SqlError> {
    for child_tbl in catalog.tables.values() {
        for fk in &child_tbl.foreign_keys {
            if fk.ref_table != parent_table.name {
                continue;
            }
            let Some(parent_col_idx) = parent_table.column_index(&fk.ref_col_name) else {
                continue;
            };
            let target_val = &parent_row[parent_col_idx];
            let child_layout = child_tbl.tuple_layout();
            let child_tree = BPlusTree::new(child_tbl.space_id);

            if let Some(ix) = child_tbl
                .indexes
                .iter()
                .find(|i| i.col_indices == vec![fk.col_idx])
            {
                let prefix = encode_sortable_key(&[target_val.clone()]);
                let ix_tree = BPlusTree::new(ix.space_id);
                if ix.unique {
                    if ix_tree.get(storage, overlay, &prefix)?.is_some() {
                        return Err(SqlError::ForeignKeyViolation {
                            details: format!(
                                "Cannot delete/rekey {}.{}; still referenced by {}.{}",
                                parent_table.name, fk.ref_col_name, child_tbl.name, fk.col_name
                            ),
                        });
                    }
                } else if ix_tree.count_prefix(storage, overlay, &prefix)? > 0 {
                    return Err(SqlError::ForeignKeyViolation {
                        details: format!(
                            "Cannot delete/rekey {}.{}; still referenced by {}.{}",
                            parent_table.name, fk.ref_col_name, child_tbl.name, fk.col_name
                        ),
                    });
                }
                continue;
            }

            for (_, tuple_bytes) in child_tree.range_scan(storage, overlay, None, None)? {
                let cv = child_layout.decode_column(&tuple_bytes, fk.col_idx)?;
                if values_sql_eq(&cv, target_val) == Some(true) {
                    return Err(SqlError::ForeignKeyViolation {
                        details: format!(
                            "Cannot delete/rekey {}.{}; still referenced by {}.{}",
                            parent_table.name, fk.ref_col_name, child_tbl.name, fk.col_name
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

pub fn format_pk_string(pk_vals: &[Value]) -> String {
    if pk_vals.len() == 1 {
        match &pk_vals[0] {
            Value::Uuid(u) => u.to_string(),
            Value::Text(s) => s.clone(),
            Value::BigInt(n) => n.to_string(),
            Value::Ledger(n) => n.to_string(),
            other => other.to_json().to_string(),
        }
    } else {
        serde_json::Value::Array(pk_vals.iter().map(Value::to_json).collect()).to_string()
    }
}

/// Converts a relational tuple into a RethinkDB-style JSON document,
/// stripping any column marked `REDACTED` at the storage boundary.
pub fn row_to_redacted_json(table: &TableSchema, row: &[Value]) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(table.columns.len());
    for (col, val) in table.columns.iter().zip(row.iter()) {
        if col.redacted {
            continue;
        }
        map.insert(col.name.clone(), val.to_json());
    }
    serde_json::Value::Object(map)
}

fn count_conjunct_eq_atoms(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => Some(count_conjunct_eq_atoms(left)? + count_conjunct_eq_atoms(right)?),
        Expr::Binary {
            op: BinaryOp::Eq, ..
        } => Some(1),
        _ => None,
    }
}

struct StreamingAggAcc {
    func: AggFunc,
    col_idx: Option<usize>,
    non_null_count: u64,
    is_float: bool,
    is_ledger: bool,
    i128_sum: i128,
    flt_sum: f64,
    min_val: Option<Value>,
    max_val: Option<Value>,
    first_val: Option<Value>,
    last_val: Option<Value>,
}

impl StreamingAggAcc {
    fn new(func: AggFunc, col_idx: Option<usize>) -> Self {
        Self {
            func,
            col_idx,
            non_null_count: 0,
            is_float: false,
            is_ledger: false,
            i128_sum: 0,
            flt_sum: 0.0,
            min_val: None,
            max_val: None,
            first_val: None,
            last_val: None,
        }
    }

    fn observe_tuple(&mut self, layout: &TupleLayout, raw_tuple: &[u8]) -> Result<(), SqlError> {
        match self.col_idx {
            None => {
                self.non_null_count += 1;
                Ok(())
            }
            Some(c_idx) => {
                let val = layout.decode_column(raw_tuple, c_idx)?;
                self.observe_value(val)
            }
        }
    }

    fn observe_value(&mut self, val: Value) -> Result<(), SqlError> {
        if val.is_null() {
            return Ok(());
        }
        self.non_null_count += 1;
        match self.func {
            AggFunc::Count | AggFunc::CountStar => {}
            AggFunc::Min => match &self.min_val {
                None => self.min_val = Some(val),
                Some(cur) if val < *cur => self.min_val = Some(val),
                _ => {}
            },
            AggFunc::Max => match &self.max_val {
                None => self.max_val = Some(val),
                Some(cur) if val > *cur => self.max_val = Some(val),
                _ => {}
            },
            AggFunc::Sum => match val {
                Value::BigInt(n) => {
                    self.i128_sum = self.i128_sum.saturating_add(n as i128);
                    self.flt_sum += n as f64;
                }
                Value::Ledger(n) => {
                    self.is_ledger = true;
                    self.i128_sum = self.i128_sum.saturating_add(n);
                    self.flt_sum += n as f64;
                }
                Value::Double(f) => {
                    self.is_float = true;
                    self.flt_sum += f;
                }
                _ => return Err(SqlError::TypeError("SUM() requires numeric column".into())),
            },
            AggFunc::Avg => match val {
                Value::BigInt(i) => self.flt_sum += i as f64,
                Value::Ledger(l) => self.flt_sum += l as f64,
                Value::Double(f) => self.flt_sum += f,
                _ => return Err(SqlError::TypeError("AVG() requires numeric column".into())),
            },
            AggFunc::First => {
                if self.first_val.is_none() {
                    self.first_val = Some(val);
                }
            }
            AggFunc::Last => {
                self.last_val = Some(val);
            }
        }
        Ok(())
    }

    fn finalize(self) -> Value {
        match self.func {
            AggFunc::CountStar | AggFunc::Count => Value::BigInt(self.non_null_count as i64),
            AggFunc::Min => self.min_val.unwrap_or(Value::Null),
            AggFunc::Max => self.max_val.unwrap_or(Value::Null),
            AggFunc::Sum => {
                if self.non_null_count == 0 {
                    Value::BigInt(0)
                } else if self.is_float {
                    Value::Double(self.flt_sum)
                } else if self.is_ledger {
                    Value::Ledger(self.i128_sum)
                } else if let Ok(i64_sum) = i64::try_from(self.i128_sum) {
                    Value::BigInt(i64_sum)
                } else {
                    Value::Ledger(self.i128_sum)
                }
            }
            AggFunc::Avg => {
                if self.non_null_count == 0 {
                    Value::Null
                } else {
                    Value::Double(self.flt_sum / (self.non_null_count as f64))
                }
            }
            AggFunc::First => self.first_val.unwrap_or(Value::Null),
            AggFunc::Last => self.last_val.unwrap_or(Value::Null),
        }
    }
}

#[inline]
fn decode_tuple_projected(
    layout: &TupleLayout,
    raw: &[u8],
    needed_cols: Option<&[bool]>,
) -> Result<(u64, Vec<Value>), BTreeError> {
    match needed_cols {
        Some(mask) => layout.decode_selected_with_version(raw, mask),
        None => layout.decode_all_with_version(raw),
    }
}

/// Computes a column bitmask for `table` (`qualifier`) in `stmt`, returning `None` if all columns
/// (or `*` / `qualifier.*`) are required, or `Some(mask)` so unreferenced `TEXT`/`BLOB`/`JSON`
/// columns are skipped in $O(1)$ without heap allocation or `serde_json` parsing!
fn compute_needed_table_columns(
    stmt: &SelectStmt,
    table: &TableSchema,
    qualifier: &str,
) -> Option<Vec<bool>> {
    if table.columns.is_empty() {
        return None;
    }
    for item in &stmt.projections {
        match item {
            SelectItem::Wildcard => return None,
            SelectItem::QualifiedWildcard(q)
                if q.eq_ignore_ascii_case(qualifier) || q.eq_ignore_ascii_case(&table.name) =>
            {
                return None;
            }
            _ => {}
        }
    }

    let mut mask = vec![false; table.columns.len()];
    for item in &stmt.projections {
        if let SelectItem::Expr { expr, .. } = item {
            mark_needed_expr_cols(expr, table, qualifier, &mut mask);
        }
    }
    for j in &stmt.joins {
        mark_needed_expr_cols(&j.on, table, qualifier, &mut mask);
    }
    if let Some(ref sel) = stmt.selection {
        mark_needed_expr_cols(sel, table, qualifier, &mut mask);
    }
    for g in &stmt.group_by {
        mark_needed_expr_cols(g, table, qualifier, &mut mask);
    }
    if let Some(ref hav) = stmt.having {
        mark_needed_expr_cols(hav, table, qualifier, &mut mask);
    }
    for ob in &stmt.order_by {
        mark_needed_expr_cols(&ob.expr, table, qualifier, &mut mask);
    }

    if mask.iter().all(|&b| b) {
        None
    } else {
        Some(mask)
    }
}

fn mark_needed_expr_cols(
    expr: &Expr,
    table: &TableSchema,
    qualifier: &str,
    mask: &mut [bool],
) {
    match expr {
        Expr::Column {
            table: col_tbl,
            name,
        } => {
            let tbl_matches = match col_tbl {
                Some(qt) => {
                    qt.eq_ignore_ascii_case(qualifier) || qt.eq_ignore_ascii_case(&table.name)
                }
                None => true,
            };
            if tbl_matches {
                if let Some(idx) = table.column_index(name) {
                    mask[idx] = true;
                }
            }
        }
        Expr::Unary { expr: inner, .. } | Expr::IsNull { expr: inner, .. } => {
            mark_needed_expr_cols(inner, table, qualifier, mask);
        }
        Expr::InList { expr: inner, list, .. } => {
            mark_needed_expr_cols(inner, table, qualifier, mask);
            for item in list {
                mark_needed_expr_cols(item, table, qualifier, mask);
            }
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                mark_needed_expr_cols(a, table, qualifier, mask);
            }
        }
        Expr::Aggregate {
            arg: Some(inner), ..
        } => {
            mark_needed_expr_cols(inner, table, qualifier, mask);
        }
        Expr::Binary { left, right, .. } => {
            mark_needed_expr_cols(left, table, qualifier, mask);
            mark_needed_expr_cols(right, table, qualifier, mask);
        }
        _ => {}
    }
}

fn build_projection_names(
    stmt: &SelectStmt,
    catalog: &Catalog,
    base_table: &TableSchema,
) -> Result<Vec<String>, SqlError> {
    let mut names = Vec::new();
    for (idx, item) in stmt.projections.iter().enumerate() {
        match item {
            SelectItem::Wildcard => {
                for c in &base_table.columns {
                    names.push(c.name.clone());
                }
                for j in &stmt.joins {
                    if let Some(rt) = catalog.tables.get(&j.right.name) {
                        for c in &rt.columns {
                            names.push(format!(
                                "{}.{}",
                                j.right.alias.as_deref().unwrap_or(&rt.name),
                                c.name
                            ));
                        }
                    }
                }
            }
            SelectItem::QualifiedWildcard(q) => {
                let base_qual = stmt.from.alias.as_deref().unwrap_or(&stmt.from.name);
                if base_qual.eq_ignore_ascii_case(q) || base_table.name.eq_ignore_ascii_case(q) {
                    for c in &base_table.columns {
                        names.push(c.name.clone());
                    }
                } else {
                    for j in &stmt.joins {
                        let rq = j.right.alias.as_deref().unwrap_or(&j.right.name);
                        if rq.eq_ignore_ascii_case(q) || j.right.name.eq_ignore_ascii_case(q) {
                            if let Some(rt) = catalog.tables.get(&j.right.name) {
                                for c in &rt.columns {
                                    names.push(c.name.clone());
                                }
                            }
                        }
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                if let Some(a) = alias {
                    names.push(a.clone());
                } else if let Expr::Column { name, .. } = expr {
                    names.push(name.clone());
                } else if let Expr::Aggregate { func, .. } = expr {
                    names.push(format!("{func:?}").to_lowercase());
                } else {
                    names.push(format!("col_{idx}"));
                }
            }
        }
    }
    Ok(names)
}

fn select_item_has_agg(item: &SelectItem) -> bool {
    match item {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => false,
    }
}

fn expr_has_agg(expr: &Expr) -> bool {
    match expr {
        Expr::Aggregate { .. } => true,
        Expr::Unary { expr: inner, .. } | Expr::IsNull { expr: inner, .. } => expr_has_agg(inner),
        Expr::InList { expr: inner, list, .. } => {
            expr_has_agg(inner) || list.iter().any(expr_has_agg)
        }
        Expr::FuncCall { args, .. } => args.iter().any(expr_has_agg),
        Expr::Binary { left, right, .. } => expr_has_agg(left) || expr_has_agg(right),
        _ => false,
    }
}

fn eval_scalar_function(name: &str, eval_args: Vec<Value>) -> Result<Value, SqlError> {
    match name {
        "TIME_BUCKET" => {
            if eval_args.len() != 2 {
                return Err(SqlError::SchemaViolation(
                    "TIME_BUCKET(bucket_ms, ts) expects 2 arguments".into(),
                ));
            }
            let bucket_ms = match &eval_args[0] {
                Value::BigInt(n) if *n > 0 => *n,
                Value::Ledger(n) if *n > 0 => *n as i64,
                _ => {
                    return Err(SqlError::TypeError(
                        "TIME_BUCKET() expects a positive integer bucket_ms".into(),
                    ));
                }
            };
            match &eval_args[1] {
                Value::Timestamp(ts) => {
                    let b = *ts - ts.rem_euclid(bucket_ms);
                    Ok(Value::Timestamp(b))
                }
                Value::BigInt(ts) => {
                    let b = *ts - ts.rem_euclid(bucket_ms);
                    Ok(Value::BigInt(b))
                }
                Value::Null => Ok(Value::Null),
                _ => Err(SqlError::TypeError(
                    "TIME_BUCKET() expects a TIMESTAMP or BIGINT second argument".into(),
                )),
            }
        }
        "LOWER" => match eval_args.first() {
            Some(Value::Text(s)) => Ok(Value::Text(s.to_lowercase())),
            Some(Value::Null) => Ok(Value::Null),
            _ => Err(SqlError::TypeError("LOWER() expects TEXT".into())),
        },
        "UPPER" => match eval_args.first() {
            Some(Value::Text(s)) => Ok(Value::Text(s.to_uppercase())),
            Some(Value::Null) => Ok(Value::Null),
            _ => Err(SqlError::TypeError("UPPER() expects TEXT".into())),
        },
        "COALESCE" => {
            for v in eval_args {
                if !v.is_null() {
                    return Ok(v);
                }
            }
            Ok(Value::Null)
        }
        "BLOB_SIZE" => match eval_args.first() {
            Some(Value::Blob(bv)) => Ok(Value::BigInt(bv.total_size() as i64)),
            Some(Value::Null) => Ok(Value::Null),
            _ => Err(SqlError::TypeError("BLOB_SIZE() expects BLOB".into())),
        },
        "BLOB_ID" => match eval_args.first() {
            Some(Value::Blob(bv)) => Ok(Value::Text(bv.blob_hash_hex())),
            Some(Value::Null) => Ok(Value::Null),
            _ => Err(SqlError::TypeError("BLOB_ID() expects BLOB".into())),
        },
        "JSON_EXTRACT" => {
            if eval_args.len() != 2 {
                return Err(SqlError::SchemaViolation(
                    "JSON_EXTRACT(doc, path) expects 2 arguments".into(),
                ));
            }
            extract_json_path(&eval_args[0], &eval_args[1], false)
        }
        "JSON_TEXT" => {
            if eval_args.len() != 2 {
                return Err(SqlError::SchemaViolation(
                    "JSON_TEXT(doc, path) expects 2 arguments".into(),
                ));
            }
            extract_json_path(&eval_args[0], &eval_args[1], true)
        }
        other => Err(SqlError::TypeError(format!("Unknown SQL function '{other}'"))),
    }
}

fn eval_non_short_circuit_binary(op: BinaryOp, lv: Value, rv: Value) -> Result<Value, SqlError> {
    if lv.is_null() || rv.is_null() {
        return Ok(Value::Null);
    }

    match op {
        BinaryOp::JsonGet => extract_json_path(&lv, &rv, false),
        BinaryOp::JsonGetText => extract_json_path(&lv, &rv, true),
        BinaryOp::Eq => Ok(values_sql_eq(&lv, &rv)
            .map(Value::Bool)
            .unwrap_or(Value::Null)),
        BinaryOp::Neq => Ok(values_sql_eq(&lv, &rv)
            .map(|b| Value::Bool(!b))
            .unwrap_or(Value::Null)),
        BinaryOp::Lt => Ok(Value::Bool(lv < rv)),
        BinaryOp::Lte => Ok(Value::Bool(lv <= rv)),
        BinaryOp::Gt => Ok(Value::Bool(lv > rv)),
        BinaryOp::Gte => Ok(Value::Bool(lv >= rv)),
        BinaryOp::Like | BinaryOp::NotLike => match (&lv, &rv) {
            (Value::Text(s), Value::Text(pat)) => {
                let m = sql_like_match(s, pat);
                Ok(Value::Bool(if op == BinaryOp::NotLike { !m } else { m }))
            }
            _ => Err(SqlError::TypeError("LIKE requires TEXT operands".into())),
        },
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
            eval_arithmetic(op, lv, rv)
        }
        BinaryOp::And | BinaryOp::Or => unreachable!(),
    }
}

fn extract_json_path(
    target: &Value,
    path_val: &Value,
    as_text: bool,
) -> Result<Value, SqlError> {
    if target.is_null() || path_val.is_null() {
        return Ok(Value::Null);
    }

    let doc: serde_json::Value = match target {
        Value::JsonDoc(d) => d.clone(),
        Value::Text(s) => serde_json::from_str(s).map_err(|e| {
            SqlError::TypeError(format!("Invalid JSON text in JSON path extraction: {e}"))
        })?,
        _ => {
            return Err(SqlError::TypeError(
                "JSON extraction requires JSON or TEXT left operand".into(),
            ));
        }
    };

    let found: Option<&serde_json::Value> = match path_val {
        Value::BigInt(idx) => {
            if *idx < 0 {
                None
            } else {
                doc.get(*idx as usize)
            }
        }
        Value::Ledger(idx) => {
            if *idx < 0 {
                None
            } else {
                doc.get(*idx as usize)
            }
        }
        Value::Text(path) => {
            if path.starts_with('/') {
                doc.pointer(path)
            } else if let Some(rest) = path.strip_prefix('$') {
                resolve_jsonpath_segments(&doc, rest)
            } else {
                doc.get(path.as_str())
            }
        }
        _ => {
            return Err(SqlError::TypeError(
                "JSON path operand must be TEXT or integer index".into(),
            ));
        }
    };

    match found {
        None | Some(serde_json::Value::Null) => Ok(Value::Null),
        Some(v) if as_text => Ok(Value::Text(match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        })),
        Some(v) => Ok(Value::JsonDoc(v.clone())),
    }
}

fn resolve_jsonpath_segments<'a>(
    mut cur: &'a serde_json::Value,
    mut path: &str,
) -> Option<&'a serde_json::Value> {
    while !path.is_empty() {
        if let Some(rest) = path.strip_prefix('.') {
            path = rest;
            let end = path.find(['.', '[']).unwrap_or(path.len());
            if end == 0 {
                return None;
            }
            let key = &path[..end];
            cur = cur.get(key)?;
            path = &path[end..];
        } else if let Some(rest) = path.strip_prefix('[') {
            let close = rest.find(']')?;
            let token = rest[..close].trim().trim_matches('\'').trim_matches('"');
            if let Ok(idx) = token.parse::<usize>() {
                cur = cur.get(idx)?;
            } else {
                cur = cur.get(token)?;
            }
            path = &rest[close + 1..];
        } else {
            let end = path.find(['.', '[']).unwrap_or(path.len());
            let key = &path[..end];
            cur = cur.get(key)?;
            path = &path[end..];
        }
    }
    Some(cur)
}
