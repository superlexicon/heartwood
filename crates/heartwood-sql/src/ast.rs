use heartwood_btree::{BTreeError, DataType};
use heartwood_wal::WalError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Error)]
pub enum SqlError {
    #[error("SQL parse error at line {line}, col {col}: {message}\n  {snippet}")]
    Parse {
        line: usize,
        col: usize,
        message: String,
        snippet: String,
    },
    #[error("Distributed schema violation: {0}")]
    SchemaViolation(String),
    #[error("Immutable Heartwood history table '{0}' cannot be directly mutated or dropped")]
    ImmutableHistoryTable(String),
    #[error("Time-series table '{0}' is append-only; UPDATE and DELETE are prohibited (use RETENTION compaction)")]
    AppendOnlyTimeSeries(String),
    #[error("Illegal blind overwrite on algebraic column '{table}.{column}': use CREDIT({column}, amt) or DEBIT({column}, amt)")]
    IllegalBlindOverwrite { table: String, column: String },
    #[error("LEDGER/COUNTER bound violation on '{table}.{column}': value {attempted} violates bounds [{min_bound:?}, {max_bound:?}]")]
    LedgerBoundViolation {
        table: String,
        column: String,
        attempted: i128,
        min_bound: Option<i128>,
        max_bound: Option<i128>,
    },
    #[error("Concurrent write conflict on '{table}' (pk={pk}): expected row version {expected_ver}, found {actual_ver}")]
    WriteConflict {
        table: String,
        pk: String,
        expected_ver: u64,
        actual_ver: u64,
    },
    #[error("Unknown table '{0}'")]
    UnknownTable(String),
    #[error("Table '{0}' already exists")]
    TableAlreadyExists(String),
    #[error("Unknown column '{0}'")]
    UnknownColumn(String),
    #[error("Missing parameter binding '{0}'")]
    MissingParam(String),
    #[error("NOT NULL constraint failed: {table}.{column}")]
    NotNullViolation { table: String, column: String },
    #[error("UNIQUE constraint failed: {target}")]
    UniqueViolation { target: String },
    #[error("FOREIGN KEY constraint failed: {details}")]
    ForeignKeyViolation { details: String },
    #[error("ASSERT invariant failed: {message}")]
    AssertionFailed { message: String },
    #[error("Type error: {0}")]
    TypeError(String),
    #[error("B+Tree error: {0}")]
    BTree(#[from] BTreeError),
    #[error("WAL storage error: {0}")]
    Wal(#[from] WalError),
}

impl SqlError {
    pub fn parse_at(sql: &str, span: Span, message: impl Into<String>) -> Self {
        let line_text = sql.lines().nth(span.line.saturating_sub(1)).unwrap_or("");
        let caret_pad = " ".repeat(span.col.saturating_sub(1));
        let snippet = format!("{line_text}\n  {caret_pad}^");
        Self::Parse {
            line: span.line,
            col: span.col,
            message: message.into(),
            snippet,
        }
    }
}

/// Unified `WITH HISTORY` policy powering both immutable SQL `<table>_history` audit queries
/// and real-time `.changes(since_lsn)` streams, plus 2-tier WORM chunk archival.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPolicy {
    pub enabled: bool,
    /// Hot NVMe B+Tree retention window in milliseconds (`None` = FOREVER in hot B+Tree).
    pub hot_duration_ms: Option<u64>,
    /// Optional byte-budget safeguard on hot history (`HOT 90 DAYS MAX 250 GB`).
    pub hot_max_bytes: Option<u64>,
    /// Cold encrypted quorum chunk archive retention in milliseconds (`None` = FOREVER if archived).
    pub archive_duration_ms: Option<u64>,
    /// Consensus-enforced WORM lock preventing early deletion (`ARCHIVE 7 YEARS IMMUTABLE`).
    pub immutable_worm: bool,
}

impl Default for HistoryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            hot_duration_ms: None,
            hot_max_bytes: None,
            archive_duration_ms: None,
            immutable_worm: true,
        }
    }
}

impl HistoryPolicy {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            hot_duration_ms: None,
            hot_max_bytes: None,
            archive_duration_ms: None,
            immutable_worm: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Statement {
    CreateTable(CreateTableStmt),
    CreateIndex(CreateIndexStmt),
    AlterTable(AlterTableStmt),
    DropTable { name: String, if_exists: bool },
    Insert(InsertStmt),
    Update(UpdateStmt),
    Delete(DeleteStmt),
    Select(SelectStmt),
    Assert(AssertStmt),
    WatchChanges { target: String, since_lsn: u64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateTableStmt {
    pub name: String,
    pub if_not_exists: bool,
    pub columns: Vec<ColumnDef>,
    pub primary_key: Vec<String>,
    pub unique_constraints: Vec<Vec<String>>,
    pub foreign_keys: Vec<ForeignKeyDef>,
    pub history: HistoryPolicy,
    #[serde(default)]
    pub is_timeseries: bool,
    #[serde(default)]
    pub timeseries_ts_col: Option<String>,
    #[serde(default)]
    pub retention_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnDef {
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    pub column: String,
    pub ref_table: String,
    pub ref_column: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateIndexStmt {
    pub name: String,
    pub table: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub if_not_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AlterTableStmt {
    AddColumn { table: String, column: ColumnDef },
    DropColumn { table: String, column: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InsertStmt {
    pub table: String,
    pub columns: Option<Vec<String>>,
    pub rows: Vec<Vec<Expr>>,
    pub on_conflict_do_nothing: bool,
    pub context: Option<Expr>,
    #[serde(default)]
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateStmt {
    pub table: String,
    pub assignments: Vec<(String, Expr)>,
    pub selection: Option<Expr>,
    pub expected_version: Option<Expr>,
    pub context: Option<Expr>,
    #[serde(default)]
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeleteStmt {
    pub table: String,
    pub selection: Option<Expr>,
    pub expected_version: Option<Expr>,
    pub context: Option<Expr>,
    #[serde(default)]
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssertStmt {
    pub condition: Expr,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectStmt {
    pub projections: Vec<SelectItem>,
    pub from: TableRef,
    pub joins: Vec<JoinClause>,
    pub selection: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderByExpr>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub include_archive: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableRef {
    pub name: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinKind {
    Inner,
    Left,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub right: TableRef,
    pub on: Expr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SelectItem {
    Wildcard,
    QualifiedWildcard(String),
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderByExpr {
    pub expr: Expr,
    pub asc: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    Like,
    NotLike,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    JsonGet,
    JsonGetText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggFunc {
    CountStar,
    Count,
    Sum,
    Min,
    Max,
    Avg,
    First,
    Last,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    PositionalParam(usize),
    NamedParam(String),
    Column {
        table: Option<String>,
        name: String,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    FuncCall {
        name: String,
        args: Vec<Expr>,
    },
    Aggregate {
        func: AggFunc,
        arg: Option<Box<Expr>>,
    },
    ScalarSubquery(Box<SelectStmt>),
}
