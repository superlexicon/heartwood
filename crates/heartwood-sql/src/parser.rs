use std::sync::Arc;

use dashmap::DashMap;
use heartwood_btree::DataType;

use crate::ast::{
    AggFunc, AlterTableStmt, AssertStmt, BinaryOp, ColumnDef, CreateIndexStmt, CreateTableStmt,
    DeleteStmt, Expr, ForeignKeyDef, HistoryPolicy, InsertStmt, JoinClause, JoinKind, OrderByExpr,
    SelectItem, SelectStmt, SqlError, Statement, TableRef, UnaryOp, UpdateStmt,
};
use crate::lexer::{Token, TokenKind, ZeroCopyLexer};

pub const DEFAULT_MAX_PLAN_CACHE_ENTRIES: usize = 4096;

/// Bounded, thread-safe Prepared Statement AST Cache keyed by `BLAKE3` hash of the SQL template.
///
/// Enforces a hard memory ceiling (`max_entries`, default `4,096`) via batch clock eviction so
/// unbounded ad-hoc SQL queries can never exhaust node RAM.
#[derive(Clone)]
pub struct PreparedPlanCache {
    entries: Arc<DashMap<[u8; 32], Arc<Vec<Statement>>>>,
    max_entries: usize,
}

impl Default for PreparedPlanCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_PLAN_CACHE_ENTRIES)
    }
}

impl PreparedPlanCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn parse_cached(&self, sql: &str) -> Result<Arc<Vec<Statement>>, SqlError> {
        let key = *blake3::hash(sql.as_bytes()).as_bytes();
        if let Some(hit) = self.entries.get(&key) {
            return Ok(Arc::clone(hit.value()));
        }
        let parsed = Arc::new(parse_sql(sql)?);
        if self.entries.len() >= self.max_entries {
            let evict_batch = (self.max_entries / 8).max(1);
            let victim_keys: Vec<[u8; 32]> = self
                .entries
                .iter()
                .take(evict_batch)
                .map(|entry| *entry.key())
                .collect();
            for vk in victim_keys {
                self.entries.remove(&vk);
            }
        }
        self.entries.insert(key, Arc::clone(&parsed));
        Ok(parsed)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub fn parse_sql(sql: &str) -> Result<Vec<Statement>, SqlError> {
    let mut lexer = ZeroCopyLexer::new(sql);
    let tokens = lexer.tokenize_all()?;
    let mut parser = PrattParser {
        sql,
        tokens,
        idx: 0,
    };
    parser.parse_statements()
}

pub fn parse_one(sql: &str) -> Result<Statement, SqlError> {
    let mut stmts = parse_sql(sql)?;
    if stmts.len() != 1 {
        return Err(SqlError::SchemaViolation(format!(
            "Expected exactly 1 SQL statement, found {}",
            stmts.len()
        )));
    }
    Ok(stmts.remove(0))
}

/// Parses a standalone deterministic SQL boolean filter expression (e.g. for `.changes(WHERE ...)` pushdown)
/// and rejects any embedded subqueries or trailing statements.
pub fn parse_standalone_expr(expr_sql: &str) -> Result<Expr, SqlError> {
    let mut lexer = ZeroCopyLexer::new(expr_sql);
    let tokens = lexer.tokenize_all()?;
    let mut parser = PrattParser {
        sql: expr_sql,
        tokens,
        idx: 0,
    };
    let _ = parser.eat_kw("WHERE");
    let expr = parser.parse_expr(0)?;
    while parser.eat_kind(&TokenKind::Semicolon) {}
    if !parser.at_eof() {
        return Err(parser.err_here("Unexpected trailing tokens after filter expression"));
    }
    validate_standalone_filter_no_subquery(&expr)?;
    Ok(expr)
}

fn validate_standalone_filter_no_subquery(expr: &Expr) -> Result<(), SqlError> {
    match expr {
        Expr::ScalarSubquery(_) | Expr::Aggregate { .. } => Err(SqlError::SchemaViolation(
            "Subqueries and aggregates are not permitted in changefeed WHERE filter expressions"
                .into(),
        )),
        Expr::Unary { expr: inner, .. } | Expr::IsNull { expr: inner, .. } => {
            validate_standalone_filter_no_subquery(inner)
        }
        Expr::Binary { left, right, .. } => {
            validate_standalone_filter_no_subquery(left)?;
            validate_standalone_filter_no_subquery(right)
        }
        Expr::InList { expr: e, list, .. } => {
            validate_standalone_filter_no_subquery(e)?;
            for item in list {
                validate_standalone_filter_no_subquery(item)?;
            }
            Ok(())
        }
        Expr::FuncCall { args, .. } => {
            for a in args {
                validate_standalone_filter_no_subquery(a)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

struct PrattParser<'a> {
    sql: &'a str,
    tokens: Vec<Token<'a>>,
    idx: usize,
}

impl<'a> PrattParser<'a> {
    fn parse_statements(&mut self) -> Result<Vec<Statement>, SqlError> {
        let mut out = Vec::new();
        while !self.at_eof() {
            while self.eat_kind(&TokenKind::Semicolon) {}
            if self.at_eof() {
                break;
            }
            out.push(self.parse_statement()?);
            while self.eat_kind(&TokenKind::Semicolon) {}
        }
        Ok(out)
    }

    fn parse_statement(&mut self) -> Result<Statement, SqlError> {
        if self.eat_kw("CREATE") {
            let _ = self.eat_kw("STATE"); // Optional `CREATE STATE TABLE ...` syntactic sugar
            let is_timeseries = if self.eat_kw("TIME") {
                self.expect_kw("SERIES")?;
                true
            } else {
                self.eat_kw("TIMESERIES")
            };
            if self.eat_kw("TABLE") {
                return Ok(Statement::CreateTable(
                    self.parse_create_table_mode(is_timeseries)?,
                ));
            }
            if is_timeseries {
                return Err(self.err_here("Expected TABLE after CREATE TIME SERIES"));
            }
            let unique = self.eat_kw("UNIQUE");
            if self.eat_kw("INDEX") {
                return Ok(Statement::CreateIndex(self.parse_create_index(unique)?));
            }
            return Err(self.err_here("Expected [STATE | TIME SERIES] TABLE or [UNIQUE] INDEX after CREATE"));
        }
        if self.eat_kw("ALTER") {
            self.expect_kw("TABLE")?;
            return Ok(Statement::AlterTable(self.parse_alter_table()?));
        }
        if self.eat_kw("DROP") {
            self.expect_kw("TABLE")?;
            let if_exists = if self.eat_kw("IF") {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?.to_ascii_lowercase();
            return Ok(Statement::DropTable { name, if_exists });
        }
        if self.eat_kw("INSERT") {
            return Ok(Statement::Insert(self.parse_insert()?));
        }
        if self.eat_kw("UPDATE") {
            return Ok(Statement::Update(self.parse_update()?));
        }
        if self.eat_kw("DELETE") {
            return Ok(Statement::Delete(self.parse_delete()?));
        }
        if self.eat_kw("SELECT") {
            return Ok(Statement::Select(self.parse_select_after_kw()?));
        }
        if self.eat_kw("ASSERT") {
            return Ok(Statement::Assert(self.parse_assert()?));
        }
        if self.eat_kw("WATCH") {
            self.expect_kw("CHANGES")?;
            self.expect_kw("ON")?;
            let target = self.expect_ident()?.to_ascii_lowercase();
            let mut since_lsn = 0u64;
            if self.eat_kw("SINCE") {
                self.expect_kw("LSN")?;
                since_lsn = self.expect_u64()?;
            }
            return Ok(Statement::WatchChanges { target, since_lsn });
        }

        Err(self.err_here(
            "Expected SQL statement (CREATE, ALTER, DROP, INSERT, UPDATE, DELETE, SELECT, ASSERT, or WATCH CHANGES)",
        ))
    }

    fn parse_create_table_mode(&mut self, is_timeseries: bool) -> Result<CreateTableStmt, SqlError> {
        let if_not_exists = if self.eat_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?.to_ascii_lowercase();
        self.expect_kind(&TokenKind::LParen, "(")?;

        let mut columns = Vec::new();
        let mut primary_key = Vec::new();
        let mut unique_constraints = Vec::new();
        let mut foreign_keys = Vec::new();

        loop {
            if self.eat_kind(&TokenKind::RParen) {
                break;
            }

            if self.eat_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                let cols = self.parse_ident_paren_list()?;
                primary_key.extend(cols);
            } else if self.eat_kw("UNIQUE") {
                let cols = self.parse_ident_paren_list()?;
                unique_constraints.push(cols);
            } else if self.eat_kw("FOREIGN") {
                self.expect_kw("KEY")?;
                let cols = self.parse_ident_paren_list()?;
                if cols.len() != 1 {
                    return Err(self.err_here("Single-column FOREIGN KEY supported"));
                }
                self.expect_kw("REFERENCES")?;
                let ref_table = self.expect_ident()?.to_ascii_lowercase();
                let ref_cols = self.parse_ident_paren_list()?;
                if ref_cols.len() != 1 {
                    return Err(self.err_here("Expected single target column in REFERENCES"));
                }
                foreign_keys.push(ForeignKeyDef {
                    column: cols[0].clone(),
                    ref_table,
                    ref_column: ref_cols[0].clone(),
                });
            } else {
                let col_def = self.parse_column_def(&mut primary_key, &mut unique_constraints, &mut foreign_keys)?;
                columns.push(col_def);
            }

            if !self.eat_kind(&TokenKind::Comma) {
                self.expect_kind(&TokenKind::RParen, ")")?;
                break;
            }
        }

        let mut timeseries_ts_col = None;
        if is_timeseries {
            let ts_col = columns
                .iter()
                .find(|c| c.data_type == DataType::Timestamp)
                .map(|c| c.name.clone())
                .ok_or_else(|| {
                    SqlError::SchemaViolation(format!(
                        "TIME SERIES TABLE '{name}' must include a TIMESTAMP column"
                    ))
                })?;
            if primary_key.is_empty() {
                if let Some(series_col) = columns.iter().find(|c| c.name != ts_col) {
                    primary_key.push(series_col.name.clone());
                }
                primary_key.push(ts_col.clone());
            }
            timeseries_ts_col = Some(ts_col);
        } else if primary_key.is_empty() {
            return Err(SqlError::SchemaViolation(format!(
                "Table '{name}' must declare an explicit PRIMARY KEY (implicit rowid tables are prohibited)"
            )));
        }

        let mut retention_ms = None;
        let history = if is_timeseries {
            if self.eat_kw("RETENTION") {
                retention_ms = self.parse_duration_ms_or_forever()?;
            }
            if self.eat_kw("WITHOUT") {
                self.expect_kw("HISTORY")?;
            }
            HistoryPolicy::disabled()
        } else {
            self.parse_history_clause()?
        };

        Ok(CreateTableStmt {
            name,
            if_not_exists,
            columns,
            primary_key,
            unique_constraints,
            foreign_keys,
            history,
            is_timeseries,
            timeseries_ts_col,
            retention_ms,
        })
    }

    fn parse_column_def(
        &mut self,
        primary_key: &mut Vec<String>,
        unique_constraints: &mut Vec<Vec<String>>,
        foreign_keys: &mut Vec<ForeignKeyDef>,
    ) -> Result<ColumnDef, SqlError> {
        let col_name = self.expect_ident()?.to_ascii_lowercase();
        let (data_type, ledger_min, ledger_max) = self.parse_data_type_with_bounds()?;
        let mut not_null = false;
        let mut redacted = false;
        let mut untracked = false;
        let mut e2ee = false;

        loop {
            if self.peek_kw("AUTOINCREMENT")
                || self.peek_kw("AUTO_INCREMENT")
                || self.peek_kw("SERIAL")
            {
                return Err(self.err_here(
                    "Distributed anti-pattern banned: AUTOINCREMENT/SERIAL is prohibited; declare an explicit UUIDv7 or natural PRIMARY KEY",
                ));
            }
            if self.eat_kw("PRIMARY") {
                self.expect_kw("KEY")?;
                not_null = true;
                primary_key.push(col_name.clone());
            } else if self.eat_kw("NOT") {
                self.expect_kw("NULL")?;
                not_null = true;
            } else if self.eat_kw("NULL") {
                // explicit nullable
            } else if self.eat_kw("UNIQUE") {
                unique_constraints.push(vec![col_name.clone()]);
            } else if self.eat_kw("REDACTED") {
                redacted = true;
            } else if self.eat_kw("UNTRACKED") {
                untracked = true;
            } else if self.eat_kw("E2EE") {
                e2ee = true;
            } else if self.eat_kw("REFERENCES") {
                let ref_table = self.expect_ident()?.to_ascii_lowercase();
                let ref_cols = self.parse_ident_paren_list()?;
                if ref_cols.len() != 1 {
                    return Err(self.err_here("Expected single target column in REFERENCES"));
                }
                foreign_keys.push(ForeignKeyDef {
                    column: col_name.clone(),
                    ref_table,
                    ref_column: ref_cols[0].clone(),
                });
            } else if self.peek_kw("DEFAULT") {
                return Err(self.err_here(
                    "Implicit column DEFAULT expressions are prohibited for BFT determinism; bind explicit parameters (:hlc_now or UUIDv7) at proposal time",
                ));
            } else {
                break;
            }
        }

        Ok(ColumnDef {
            name: col_name,
            data_type,
            not_null,
            redacted,
            untracked,
            e2ee,
            ledger_min,
            ledger_max,
        })
    }

    fn parse_data_type_with_bounds(
        &mut self,
    ) -> Result<(DataType, Option<i128>, Option<i128>), SqlError> {
        let span = self.cur().span;
        let kw = self.expect_ident()?.to_ascii_uppercase();
        if kw == "SERIAL" || kw == "BIGSERIAL" {
            return Err(SqlError::parse_at(
                self.sql,
                span,
                "Distributed anti-pattern banned: SERIAL is prohibited; use UUID PRIMARY KEY",
            ));
        }
        match kw.as_str() {
            "UUID" => Ok((DataType::Uuid, None, None)),
            "BIGINT" | "INT" | "INTEGER" | "INT8" => Ok((DataType::BigInt, None, None)),
            "LEDGER" => {
                let (min_b, max_b) = self.parse_optional_algebraic_bounds(Some(0))?;
                Ok((DataType::Ledger, min_b, max_b))
            }
            "COUNTER" => {
                let (min_b, max_b) = self.parse_optional_algebraic_bounds(None)?;
                Ok((DataType::Counter, min_b, max_b))
            }
            "DOUBLE" | "FLOAT" | "REAL" | "FLOAT8" => Ok((DataType::Double, None, None)),
            "BOOL" | "BOOLEAN" => Ok((DataType::Bool, None, None)),
            "TIMESTAMP" | "TIMESTAMPTZ" => Ok((DataType::Timestamp, None, None)),
            "TEXT" | "VARCHAR" | "STRING" => {
                if self.eat_kind(&TokenKind::LParen) {
                    let _ = self.expect_u64()?;
                    self.expect_kind(&TokenKind::RParen, ")")?;
                }
                Ok((DataType::Text, None, None))
            }
            "BLOB" => Ok((DataType::Blob, None, None)),
            "BYTES" | "BYTEA" => Ok((DataType::Bytes, None, None)),
            "JSON" | "JSONB" | "JSONDOC" => Ok((DataType::JsonDoc, None, None)),
            other => Err(SqlError::parse_at(
                self.sql,
                span,
                format!("Unsupported column data type '{other}'"),
            )),
        }
    }

    /// Parses optional `(MIN <int> [, MAX <int>])` or `(<min_int>)` on `LEDGER` / `COUNTER`.
    fn parse_optional_algebraic_bounds(
        &mut self,
        default_min: Option<i128>,
    ) -> Result<(Option<i128>, Option<i128>), SqlError> {
        if !self.eat_kind(&TokenKind::LParen) {
            return Ok((default_min, None));
        }
        let mut min_b = default_min;
        let mut max_b = None;

        loop {
            if self.eat_kw("MIN") {
                min_b = Some(self.parse_signed_i128()?);
            } else if self.eat_kw("MAX") {
                max_b = Some(self.parse_signed_i128()?);
            } else {
                min_b = Some(self.parse_signed_i128()?);
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(&TokenKind::RParen, ")")?;
        Ok((min_b, max_b))
    }

    fn parse_signed_i128(&mut self) -> Result<i128, SqlError> {
        let neg = self.eat_kind(&TokenKind::Minus);
        let n = self.expect_u64()? as i128;
        Ok(if neg { -n } else { n })
    }

    /// Parses `WITH HISTORY [(HOT <dur> [MAX <bytes>], ARCHIVE <dur> [IMMUTABLE])]`,
    /// `WITHOUT HISTORY`, or legacy `WITH (CHANGEFEED = TRUE|FALSE)`.
    fn parse_history_clause(&mut self) -> Result<HistoryPolicy, SqlError> {
        if self.eat_kw("WITHOUT") {
            self.expect_kw("HISTORY")?;
            return Ok(HistoryPolicy::disabled());
        }
        if !self.eat_kw("WITH") {
            return Ok(HistoryPolicy::default());
        }

        // Legacy `WITH (CHANGEFEED = TRUE|FALSE)` compatibility
        if self.eat_kind(&TokenKind::LParen) {
            self.expect_kw("CHANGEFEED")?;
            self.expect_kind(&TokenKind::Eq, "=")?;
            let enabled = if self.eat_kw("TRUE") {
                true
            } else if self.eat_kw("FALSE") {
                false
            } else {
                return Err(self.err_here("Expected TRUE or FALSE"));
            };
            self.expect_kind(&TokenKind::RParen, ")")?;
            return Ok(if enabled {
                HistoryPolicy::default()
            } else {
                HistoryPolicy::disabled()
            });
        }

        self.expect_kw("HISTORY")?;
        let mut policy = HistoryPolicy::default();
        if !self.eat_kind(&TokenKind::LParen) {
            return Ok(policy);
        }

        loop {
            if self.eat_kw("HOT") {
                policy.hot_duration_ms = self.parse_duration_ms_or_forever()?;
                if self.eat_kw("MAX") {
                    policy.hot_max_bytes = Some(self.parse_byte_size()?);
                }
            } else if self.eat_kw("ARCHIVE") || self.eat_kw("RETENTION") {
                policy.archive_duration_ms = self.parse_duration_ms_or_forever()?;
                if self.eat_kw("IMMUTABLE") || self.eat_kw("WORM") {
                    policy.immutable_worm = true;
                }
            } else if self.eat_kw("IMMUTABLE") || self.eat_kw("WORM") {
                policy.immutable_worm = true;
            } else {
                return Err(self.err_here("Expected HOT, ARCHIVE, RETENTION, or IMMUTABLE in WITH HISTORY (...)"));
            }

            if self.eat_kw("IMMUTABLE") || self.eat_kw("WORM") {
                policy.immutable_worm = true;
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(&TokenKind::RParen, ")")?;
        Ok(policy)
    }

    fn parse_duration_ms_or_forever(&mut self) -> Result<Option<u64>, SqlError> {
        if self.eat_kw("FOREVER") {
            return Ok(None);
        }
        let qty = self.expect_u64()?;
        let unit = self.expect_ident()?.to_ascii_uppercase();
        let mult_ms = match unit.as_str() {
            "MS" | "MILLISECOND" | "MILLISECONDS" => 1u64,
            "S" | "SEC" | "SECOND" | "SECONDS" => 1_000,
            "M" | "MIN" | "MINUTE" | "MINUTES" => 60_000,
            "H" | "HOUR" | "HOURS" => 3_600_000,
            "D" | "DAY" | "DAYS" => 86_400_000,
            "Y" | "YEAR" | "YEARS" => 365 * 86_400_000,
            other => {
                return Err(self.err_here(format!(
                    "Unknown duration unit '{other}' (use SECONDS, MINUTES, HOURS, DAYS, YEARS, or FOREVER)"
                )));
            }
        };
        Ok(Some(qty.saturating_mul(mult_ms)))
    }

    fn parse_byte_size(&mut self) -> Result<u64, SqlError> {
        let qty = self.expect_u64()?;
        let unit = self.expect_ident()?.to_ascii_uppercase();
        let mult = match unit.as_str() {
            "B" | "BYTES" => 1u64,
            "KB" | "KIB" => 1024,
            "MB" | "MIB" => 1024 * 1024,
            "GB" | "GIB" => 1024 * 1024 * 1024,
            "TB" | "TIB" => 1024 * 1024 * 1024 * 1024,
            other => {
                return Err(self.err_here(format!(
                    "Unknown byte unit '{other}' (use B, KB, MB, GB, or TB)"
                )));
            }
        };
        Ok(qty.saturating_mul(mult))
    }

    fn parse_create_index(&mut self, unique: bool) -> Result<CreateIndexStmt, SqlError> {
        let if_not_exists = if self.eat_kw("IF") {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?.to_ascii_lowercase();
        self.expect_kw("ON")?;
        let table = self.expect_ident()?.to_ascii_lowercase();
        let columns = self.parse_ident_paren_list()?;
        Ok(CreateIndexStmt {
            name,
            table,
            columns,
            unique,
            if_not_exists,
        })
    }

    fn parse_alter_table(&mut self) -> Result<AlterTableStmt, SqlError> {
        let table = self.expect_ident()?.to_ascii_lowercase();
        if self.eat_kw("ADD") {
            let _ = self.eat_kw("COLUMN");
            let mut pk_dummy = Vec::new();
            let mut uniq_dummy = Vec::new();
            let mut fk_dummy = Vec::new();
            let col = self.parse_column_def(&mut pk_dummy, &mut uniq_dummy, &mut fk_dummy)?;
            Ok(AlterTableStmt::AddColumn { table, column: col })
        } else if self.eat_kw("DROP") {
            let _ = self.eat_kw("COLUMN");
            let column = self.expect_ident()?.to_ascii_lowercase();
            Ok(AlterTableStmt::DropColumn { table, column })
        } else {
            Err(self.err_here("Expected ADD [COLUMN] or DROP [COLUMN] in ALTER TABLE"))
        }
    }

    fn parse_insert(&mut self) -> Result<InsertStmt, SqlError> {
        self.expect_kw("INTO")?;
        let table = self.expect_ident()?.to_ascii_lowercase();
        let columns = if self.peek_kind(&TokenKind::LParen) {
            Some(self.parse_ident_paren_list()?)
        } else {
            None
        };
        self.expect_kw("VALUES")?;

        let mut rows = Vec::new();
        loop {
            self.expect_kind(&TokenKind::LParen, "(")?;
            let mut row = Vec::new();
            loop {
                row.push(self.parse_expr(0)?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RParen, ")")?;
            rows.push(row);
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }

        let mut on_conflict_do_nothing = false;
        let mut context = None;
        let mut returning = Vec::new();
        loop {
            if self.eat_kw("ON") {
                self.expect_kw("CONFLICT")?;
                self.expect_kw("DO")?;
                self.expect_kw("NOTHING")?;
                on_conflict_do_nothing = true;
            } else if self.eat_kw("CONTEXT") {
                context = Some(self.parse_expr(0)?);
            } else if self.eat_kw("RETURNING") {
                returning = self.parse_projection_list()?;
            } else {
                break;
            }
        }

        Ok(InsertStmt {
            table,
            columns,
            rows,
            on_conflict_do_nothing,
            context,
            returning,
        })
    }

    fn parse_update(&mut self) -> Result<UpdateStmt, SqlError> {
        let table = self.expect_ident()?.to_ascii_lowercase();
        self.expect_kw("SET")?;
        let mut assignments = Vec::new();
        loop {
            let ident = self.expect_ident()?;
            if self.eat_kind(&TokenKind::Eq) {
                let col = ident.to_ascii_lowercase();
                let val = self.parse_expr(0)?;
                assignments.push((col, val));
            } else if (ident.eq_ignore_ascii_case("CREDIT") || ident.eq_ignore_ascii_case("DEBIT"))
                && self.eat_kind(&TokenKind::LParen)
            {
                let target_col = self.expect_ident()?.to_ascii_lowercase();
                self.expect_kind(&TokenKind::Comma, ",")?;
                let delta_expr = self.parse_expr(0)?;
                self.expect_kind(&TokenKind::RParen, ")")?;
                let fn_name = ident.to_ascii_uppercase();
                let col_expr = Expr::Column {
                    table: None,
                    name: target_col.clone(),
                };
                assignments.push((
                    target_col,
                    Expr::FuncCall {
                        name: fn_name,
                        args: vec![col_expr, delta_expr],
                    },
                ));
            } else {
                return Err(self.err_here("Expected '=' or CREDIT(col, amt) / DEBIT(col, amt) in UPDATE SET"));
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        let selection = if self.eat_kw("WHERE") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let mut expected_version = None;
        let mut context = None;
        let mut returning = Vec::new();
        loop {
            if self.eat_kw("EXPECTED") {
                self.expect_kw("VERSION")?;
                expected_version = Some(self.parse_expr(0)?);
            } else if self.eat_kw("CONTEXT") {
                context = Some(self.parse_expr(0)?);
            } else if self.eat_kw("RETURNING") {
                returning = self.parse_projection_list()?;
            } else {
                break;
            }
        }

        Ok(UpdateStmt {
            table,
            assignments,
            selection,
            expected_version,
            context,
            returning,
        })
    }

    fn parse_delete(&mut self) -> Result<DeleteStmt, SqlError> {
        self.expect_kw("FROM")?;
        let table = self.expect_ident()?.to_ascii_lowercase();
        let selection = if self.eat_kw("WHERE") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let mut expected_version = None;
        let mut context = None;
        let mut returning = Vec::new();
        loop {
            if self.eat_kw("EXPECTED") {
                self.expect_kw("VERSION")?;
                expected_version = Some(self.parse_expr(0)?);
            } else if self.eat_kw("CONTEXT") {
                context = Some(self.parse_expr(0)?);
            } else if self.eat_kw("RETURNING") {
                returning = self.parse_projection_list()?;
            } else {
                break;
            }
        }
        Ok(DeleteStmt {
            table,
            selection,
            expected_version,
            context,
            returning,
        })
    }

    fn parse_assert(&mut self) -> Result<AssertStmt, SqlError> {
        let condition = self.parse_expr(0)?;
        let message = if self.eat_kw("MESSAGE") {
            self.expect_string()?
        } else {
            "Cross-row ASSERT invariant failed".to_string()
        };
        Ok(AssertStmt { condition, message })
    }

    fn parse_projection_list(&mut self) -> Result<Vec<SelectItem>, SqlError> {
        let mut projections = Vec::new();
        loop {
            if self.eat_kind(&TokenKind::Star) {
                projections.push(SelectItem::Wildcard);
            } else {
                let expr = self.parse_expr(0)?;
                if let Expr::Column {
                    table: None,
                    ref name,
                } = expr
                {
                    if self.eat_kind(&TokenKind::Dot) && self.eat_kind(&TokenKind::Star) {
                        projections.push(SelectItem::QualifiedWildcard(name.clone()));
                        if !self.eat_kind(&TokenKind::Comma) {
                            break;
                        }
                        continue;
                    }
                }
                let alias = if self.eat_kw("AS") {
                    Some(self.expect_ident()?.to_ascii_lowercase())
                } else {
                    None
                };
                projections.push(SelectItem::Expr { expr, alias });
            }
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(projections)
    }

    fn parse_select_after_kw(&mut self) -> Result<SelectStmt, SqlError> {
        let projections = self.parse_projection_list()?;

        self.expect_kw("FROM")?;
        let from = self.parse_table_ref()?;

        let mut include_archive = false;
        if self.eat_kw("INCLUDE") {
            self.expect_kw("ARCHIVE")?;
            include_archive = true;
        }

        let mut joins = Vec::new();
        loop {
            let kind = if self.eat_kw("INNER") {
                self.expect_kw("JOIN")?;
                Some(JoinKind::Inner)
            } else if self.eat_kw("JOIN") {
                Some(JoinKind::Inner)
            } else if self.eat_kw("LEFT") {
                let _ = self.eat_kw("OUTER");
                self.expect_kw("JOIN")?;
                Some(JoinKind::Left)
            } else {
                None
            };

            let Some(kind) = kind else { break };
            let right = self.parse_table_ref()?;
            self.expect_kw("ON")?;
            let on = self.parse_expr(0)?;
            joins.push(JoinClause { kind, right, on });
        }

        let selection = if self.eat_kw("WHERE") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.eat_kw("GROUP") {
            self.expect_kw("BY")?;
            loop {
                group_by.push(self.parse_expr(0)?);
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }

        let having = if self.eat_kw("HAVING") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.eat_kw("ORDER") {
            self.expect_kw("BY")?;
            loop {
                let expr = self.parse_expr(0)?;
                let asc = if self.eat_kw("DESC") {
                    false
                } else {
                    let _ = self.eat_kw("ASC");
                    true
                };
                order_by.push(OrderByExpr { expr, asc });
                if !self.eat_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }

        let limit = if self.eat_kw("LIMIT") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        let offset = if self.eat_kw("OFFSET") {
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        if !include_archive && self.eat_kw("INCLUDE") {
            self.expect_kw("ARCHIVE")?;
            include_archive = true;
        }

        Ok(SelectStmt {
            projections,
            from,
            joins,
            selection,
            group_by,
            having,
            order_by,
            limit,
            offset,
            include_archive,
        })
    }

    fn parse_table_ref(&mut self) -> Result<TableRef, SqlError> {
        let name = self.expect_ident()?.to_ascii_lowercase();
        let alias = if self.eat_kw("AS") {
            Some(self.expect_ident()?.to_ascii_lowercase())
        } else if let TokenKind::Ident(word) = self.cur().kind {
            if !is_reserved_clause_kw(word) {
                self.idx += 1;
                Some(word.to_ascii_lowercase())
            } else {
                None
            }
        } else {
            None
        };
        Ok(TableRef { name, alias })
    }

    fn parse_expr(&mut self, min_bp: u8) -> Result<Expr, SqlError> {
        let mut lhs = self.parse_prefix()?;

        loop {
            if min_bp < 40 {
                if self.eat_kw("IS") {
                    let negated = self.eat_kw("NOT");
                    self.expect_kw("NULL")?;
                    lhs = Expr::IsNull {
                        expr: Box::new(lhs),
                        negated,
                    };
                    continue;
                }

                let negated_op = if self.peek_kw("NOT")
                    && (self.peek_nth_kw(1, "IN")
                        || self.peek_nth_kw(1, "LIKE")
                        || self.peek_nth_kw(1, "BETWEEN"))
                {
                    self.idx += 1;
                    true
                } else {
                    false
                };

                if self.eat_kw("BETWEEN") {
                    let low = self.parse_expr(41)?;
                    self.expect_kw("AND")?;
                    let high = self.parse_expr(41)?;
                    let ge = Expr::Binary {
                        left: Box::new(lhs.clone()),
                        op: BinaryOp::Gte,
                        right: Box::new(low),
                    };
                    let le = Expr::Binary {
                        left: Box::new(lhs),
                        op: BinaryOp::Lte,
                        right: Box::new(high),
                    };
                    let range_expr = Expr::Binary {
                        left: Box::new(ge),
                        op: BinaryOp::And,
                        right: Box::new(le),
                    };
                    lhs = if negated_op {
                        Expr::Unary {
                            op: UnaryOp::Not,
                            expr: Box::new(range_expr),
                        }
                    } else {
                        range_expr
                    };
                    continue;
                }

                if self.eat_kw("IN") {
                    self.expect_kind(&TokenKind::LParen, "(")?;
                    let mut list = Vec::new();
                    if !self.eat_kind(&TokenKind::RParen) {
                        loop {
                            list.push(self.parse_expr(0)?);
                            if !self.eat_kind(&TokenKind::Comma) {
                                break;
                            }
                        }
                        self.expect_kind(&TokenKind::RParen, ")")?;
                    }
                    lhs = Expr::InList {
                        expr: Box::new(lhs),
                        list,
                        negated: negated_op,
                    };
                    continue;
                }

                if self.eat_kw("LIKE") {
                    let rhs = self.parse_expr(41)?;
                    lhs = Expr::Binary {
                        left: Box::new(lhs),
                        op: if negated_op {
                            BinaryOp::NotLike
                        } else {
                            BinaryOp::Like
                        },
                        right: Box::new(rhs),
                    };
                    continue;
                }
            }

            let Some((op, l_bp, r_bp)) = self.peek_infix_op() else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.idx += 1;
            let rhs = self.parse_expr(r_bp)?;
            lhs = Expr::Binary {
                left: Box::new(lhs),
                op,
                right: Box::new(rhs),
            };
        }

        Ok(lhs)
    }

    fn parse_prefix(&mut self) -> Result<Expr, SqlError> {
        if self.eat_kw("NOT") {
            let expr = self.parse_expr(30)?;
            return Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
            });
        }
        if self.eat_kind(&TokenKind::Minus) {
            let expr = self.parse_expr(70)?;
            return Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(expr),
            });
        }
        if self.eat_kw("NULL") {
            return Ok(Expr::Null);
        }
        if self.eat_kw("TRUE") {
            return Ok(Expr::Bool(true));
        }
        if self.eat_kw("FALSE") {
            return Ok(Expr::Bool(false));
        }

        if self.eat_kind(&TokenKind::LParen) {
            if self.eat_kw("SELECT") {
                let sub = self.parse_select_after_kw()?;
                self.expect_kind(&TokenKind::RParen, ")")?;
                return Ok(Expr::ScalarSubquery(Box::new(sub)));
            }
            let inner = self.parse_expr(0)?;
            self.expect_kind(&TokenKind::RParen, ")")?;
            return Ok(inner);
        }

        let tok = self.cur().clone();
        match tok.kind {
            TokenKind::IntLit(v) => {
                self.idx += 1;
                Ok(Expr::Int(v))
            }
            TokenKind::FloatLit(v) => {
                self.idx += 1;
                Ok(Expr::Float(v))
            }
            TokenKind::StringLit(s) => {
                self.idx += 1;
                Ok(Expr::String(s.into_owned()))
            }
            TokenKind::PositionalParam(i) => {
                self.idx += 1;
                Ok(Expr::PositionalParam(i))
            }
            TokenKind::NamedParam(name) => {
                self.idx += 1;
                Ok(Expr::NamedParam(name.to_string()))
            }
            TokenKind::Ident(ident) => {
                self.idx += 1;
                let upper = ident.to_ascii_uppercase();

                if self.eat_kind(&TokenKind::LParen) {
                    if matches!(upper.as_str(), "RANDOM" | "RAND") {
                        return Err(SqlError::parse_at(
                            self.sql,
                            tok.span,
                            "Non-deterministic RANDOM() is prohibited in BFT SQL; bind deterministic parameters at proposal time",
                        ));
                    }
                    if matches!(upper.as_str(), "NOW" | "CURRENT_TIMESTAMP") {
                        return Err(SqlError::parse_at(
                            self.sql,
                            tok.span,
                            "Wall-clock NOW() is prohibited in BFT SQL; use deterministic :hlc_now parameter",
                        ));
                    }

                    if upper == "COUNT" && self.eat_kind(&TokenKind::Star) {
                        self.expect_kind(&TokenKind::RParen, ")")?;
                        return Ok(Expr::Aggregate {
                            func: AggFunc::CountStar,
                            arg: None,
                        });
                    }

                    let mut args = Vec::new();
                    if !self.eat_kind(&TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr(0)?);
                            if !self.eat_kind(&TokenKind::Comma) {
                                break;
                            }
                        }
                        self.expect_kind(&TokenKind::RParen, ")")?;
                    }

                    if let Some(agg) = match upper.as_str() {
                        "COUNT" => Some(AggFunc::Count),
                        "SUM" => Some(AggFunc::Sum),
                        "MIN" => Some(AggFunc::Min),
                        "MAX" => Some(AggFunc::Max),
                        "AVG" => Some(AggFunc::Avg),
                        "FIRST" => Some(AggFunc::First),
                        "LAST" => Some(AggFunc::Last),
                        _ => None,
                    } {
                        if args.len() != 1 {
                            return Err(SqlError::parse_at(
                                self.sql,
                                tok.span,
                                format!("{upper}() expects exactly 1 argument"),
                            ));
                        }
                        return Ok(Expr::Aggregate {
                            func: agg,
                            arg: Some(Box::new(args.remove(0))),
                        });
                    }

                    return Ok(Expr::FuncCall {
                        name: upper,
                        args,
                    });
                }

                if self.peek_kind(&TokenKind::Dot) && !self.peek_nth_kind(1, &TokenKind::Star) {
                    self.idx += 1;
                    let col = self.expect_ident()?.to_ascii_lowercase();
                    return Ok(Expr::Column {
                        table: Some(ident.to_ascii_lowercase()),
                        name: col,
                    });
                }

                if upper == "CURRENT_TIMESTAMP" {
                    return Err(SqlError::parse_at(
                        self.sql,
                        tok.span,
                        "Wall-clock CURRENT_TIMESTAMP is prohibited in BFT SQL; use :hlc_now",
                    ));
                }

                Ok(Expr::Column {
                    table: None,
                    name: ident.to_ascii_lowercase(),
                })
            }
            _ => Err(self.err_here("Expected expression")),
        }
    }

    fn peek_infix_op(&self) -> Option<(BinaryOp, u8, u8)> {
        match &self.cur().kind {
            TokenKind::Ident(w) if w.eq_ignore_ascii_case("OR") => Some((BinaryOp::Or, 10, 11)),
            TokenKind::Ident(w) if w.eq_ignore_ascii_case("AND") => Some((BinaryOp::And, 20, 21)),
            TokenKind::Eq => Some((BinaryOp::Eq, 40, 41)),
            TokenKind::Neq => Some((BinaryOp::Neq, 40, 41)),
            TokenKind::Lt => Some((BinaryOp::Lt, 40, 41)),
            TokenKind::Lte => Some((BinaryOp::Lte, 40, 41)),
            TokenKind::Gt => Some((BinaryOp::Gt, 40, 41)),
            TokenKind::Gte => Some((BinaryOp::Gte, 40, 41)),
            TokenKind::Plus => Some((BinaryOp::Add, 50, 51)),
            TokenKind::Minus => Some((BinaryOp::Sub, 50, 51)),
            TokenKind::Star => Some((BinaryOp::Mul, 60, 61)),
            TokenKind::Slash => Some((BinaryOp::Div, 60, 61)),
            TokenKind::Percent => Some((BinaryOp::Rem, 60, 61)),
            TokenKind::Arrow => Some((BinaryOp::JsonGet, 65, 66)),
            TokenKind::DoubleArrow => Some((BinaryOp::JsonGetText, 65, 66)),
            _ => None,
        }
    }

    fn parse_ident_paren_list(&mut self) -> Result<Vec<String>, SqlError> {
        self.expect_kind(&TokenKind::LParen, "(")?;
        let mut list = Vec::new();
        loop {
            list.push(self.expect_ident()?.to_ascii_lowercase());
            if !self.eat_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(&TokenKind::RParen, ")")?;
        Ok(list)
    }

    fn cur(&self) -> &Token<'a> {
        &self.tokens[self.idx.min(self.tokens.len() - 1)]
    }

    fn at_eof(&self) -> bool {
        matches!(self.cur().kind, TokenKind::Eof)
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.cur().kind, TokenKind::Ident(w) if w.eq_ignore_ascii_case(kw))
    }

    fn peek_nth_kw(&self, delta: usize, kw: &str) -> bool {
        self.tokens
            .get(self.idx + delta)
            .map(|t| matches!(t.kind, TokenKind::Ident(w) if w.eq_ignore_ascii_case(kw)))
            .unwrap_or(false)
    }

    fn peek_kind(&self, target: &TokenKind<'_>) -> bool {
        std::mem::discriminant(&self.cur().kind) == std::mem::discriminant(target)
    }

    fn peek_nth_kind(&self, delta: usize, target: &TokenKind<'_>) -> bool {
        self.tokens
            .get(self.idx + delta)
            .map(|t| std::mem::discriminant(&t.kind) == std::mem::discriminant(target))
            .unwrap_or(false)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.idx += 1;
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), SqlError> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.err_here(format!("Expected keyword '{kw}'")))
        }
    }

    fn eat_kind(&mut self, target: &TokenKind<'_>) -> bool {
        if self.peek_kind(target) {
            self.idx += 1;
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, target: &TokenKind<'_>, label: &str) -> Result<(), SqlError> {
        if self.eat_kind(target) {
            Ok(())
        } else {
            Err(self.err_here(format!("Expected '{label}'")))
        }
    }

    fn expect_ident(&mut self) -> Result<&'a str, SqlError> {
        if let TokenKind::Ident(s) = self.cur().kind {
            self.idx += 1;
            Ok(s)
        } else {
            Err(self.err_here("Expected identifier"))
        }
    }

    fn expect_string(&mut self) -> Result<String, SqlError> {
        if let TokenKind::StringLit(ref s) = self.cur().kind {
            let owned = s.clone().into_owned();
            self.idx += 1;
            Ok(owned)
        } else {
            Err(self.err_here("Expected string literal"))
        }
    }

    fn expect_u64(&mut self) -> Result<u64, SqlError> {
        if let TokenKind::IntLit(v) = self.cur().kind {
            if v >= 0 {
                self.idx += 1;
                return Ok(v as u64);
            }
        }
        Err(self.err_here("Expected non-negative integer"))
    }

    fn err_here(&self, msg: impl Into<String>) -> SqlError {
        SqlError::parse_at(self.sql, self.cur().span, msg)
    }
}

fn is_reserved_clause_kw(word: &str) -> bool {
    matches!(
        word.to_ascii_uppercase().as_str(),
        "WHERE"
            | "INNER"
            | "LEFT"
            | "JOIN"
            | "ON"
            | "ORDER"
            | "LIMIT"
            | "OFFSET"
            | "GROUP"
            | "HAVING"
            | "AS"
            | "SET"
            | "VALUES"
            | "EXPECTED"
            | "CONTEXT"
            | "INCLUDE"
    )
}
