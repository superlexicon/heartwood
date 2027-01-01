use crate::ast::{BinaryOp, Expr, JoinClause, JoinKind, SelectStmt, TableRef};
use crate::catalog::{Catalog, TableSchema};

/// Physical access path chosen for scanning a table's Slotted-Page B+Tree.
#[derive(Debug, Clone)]
pub enum AccessPath {
    /// $O(\log N)$ direct primary-key lookup (`WHERE id = $1`).
    PkPointLookup { key_exprs: Vec<Expr> },
    /// Clustered composite-PK prefix scan (e.g., `WHERE entity_id = $1` on `(entity_id, block_lsn, seq)`).
    PkPrefixScan { prefix_exprs: Vec<Expr> },
    /// $O(\log N)$ lookup against a secondary `UNIQUE` index B+Tree followed by PK fetch.
    UniqueIndexLookup {
        index_space_id: u32,
        key_exprs: Vec<Expr>,
    },
    /// Prefix/equality scan against a non-unique secondary index B+Tree.
    SecondaryIndexEqScan {
        index_space_id: u32,
        key_exprs: Vec<Expr>,
    },
    /// $O(\log N + K)$ B+Tree range scan on the leading Primary Key column (`>`, `>=`, `<`, `<=`, `BETWEEN`).
    PkRangeScan {
        lower: Option<Expr>,
        upper: Option<Expr>,
    },
    /// $O(\log N + K)$ B+Tree range scan on a secondary index's leading column (`WHERE hlc_ts BETWEEN $1 AND $2`).
    SecondaryIndexRangeScan {
        index_space_id: u32,
        col_idx: usize,
        lower: Option<Expr>,
        upper: Option<Expr>,
    },
    /// Ordered leaf-chain scan over the clustered table B+Tree.
    SeqScan,
}

#[derive(Debug, Clone)]
pub enum JoinAlgorithm {
    /// Probes the right table's Primary Key or Unique Index directly in $O(\log N)$ per left row.
    IndexNestedLoop {
        right_access: RightProbeKind,
    },
    /// Builds an in-memory equi-join hash table on right join key (`left_expr = right_expr`).
    HashEquiJoin {
        left_key: Expr,
        right_key: Expr,
    },
    /// Fallback nested-loop evaluation for general boolean `ON` conditions.
    NestedLoop,
}

#[derive(Debug, Clone)]
pub enum RightProbeKind {
    Pk { left_key_expr: Expr },
    UniqueIndex {
        index_space_id: u32,
        left_key_expr: Expr,
    },
}

#[derive(Debug, Clone)]
pub struct PlannedJoin {
    pub kind: JoinKind,
    pub right: TableRef,
    pub on: Expr,
    pub algorithm: JoinAlgorithm,
}

#[derive(Debug, Clone)]
pub struct PhysicalSelectPlan {
    pub base_access: AccessPath,
    pub joins: Vec<PlannedJoin>,
}

/// Extensible optimizer rule trait so engineers can add cost-based / statistics rules incrementally.
pub trait OptimizerRule: Send + Sync {
    fn name(&self) -> &'static str;
    fn optimize(&self, stmt: &SelectStmt, catalog: &Catalog, plan: &mut PhysicalSelectPlan);
}

pub struct IndexSelectionRule;
pub struct JoinStrategyRule;

impl OptimizerRule for IndexSelectionRule {
    fn name(&self) -> &'static str {
        "index_selection"
    }

    fn optimize(&self, stmt: &SelectStmt, catalog: &Catalog, plan: &mut PhysicalSelectPlan) {
        let Some(table) = catalog.tables.get(&stmt.from.name) else {
            return;
        };
        let Some(ref where_expr) = stmt.selection else {
            return;
        };
        let base_qualifier = stmt.from.alias.as_deref().unwrap_or(&stmt.from.name);
        plan.base_access = choose_access_path(table, base_qualifier, where_expr);
    }
}

impl OptimizerRule for JoinStrategyRule {
    fn name(&self) -> &'static str {
        "join_strategy"
    }

    fn optimize(&self, _stmt: &SelectStmt, catalog: &Catalog, plan: &mut PhysicalSelectPlan) {
        for j in &mut plan.joins {
            let Some(right_tbl) = catalog.tables.get(&j.right.name) else {
                continue;
            };
            let right_qual = j.right.alias.as_deref().unwrap_or(&j.right.name);
            if let Some((left_expr, right_col_idx, right_expr)) =
                extract_equi_join_pair(&j.on, right_tbl, right_qual)
            {
                if right_tbl.pk_indices == vec![right_col_idx] {
                    j.algorithm = JoinAlgorithm::IndexNestedLoop {
                        right_access: RightProbeKind::Pk {
                            left_key_expr: left_expr,
                        },
                    };
                } else if let Some(uix) = right_tbl
                    .indexes
                    .iter()
                    .find(|ix| ix.unique && ix.col_indices == vec![right_col_idx])
                {
                    j.algorithm = JoinAlgorithm::IndexNestedLoop {
                        right_access: RightProbeKind::UniqueIndex {
                            index_space_id: uix.space_id,
                            left_key_expr: left_expr,
                        },
                    };
                } else {
                    j.algorithm = JoinAlgorithm::HashEquiJoin {
                        left_key: left_expr,
                        right_key: right_expr,
                    };
                }
            }
        }
    }
}

pub struct RulePlanner {
    rules: Vec<Box<dyn OptimizerRule>>,
}

impl Default for RulePlanner {
    fn default() -> Self {
        Self {
            rules: vec![Box::new(IndexSelectionRule), Box::new(JoinStrategyRule)],
        }
    }
}

impl RulePlanner {
    pub fn add_rule(&mut self, rule: Box<dyn OptimizerRule>) {
        self.rules.push(rule);
    }

    pub fn plan_select(&self, stmt: &SelectStmt, catalog: &Catalog) -> PhysicalSelectPlan {
        let joins = stmt
            .joins
            .iter()
            .map(|j: &JoinClause| PlannedJoin {
                kind: j.kind,
                right: j.right.clone(),
                on: j.on.clone(),
                algorithm: JoinAlgorithm::NestedLoop,
            })
            .collect();

        let mut plan = PhysicalSelectPlan {
            base_access: AccessPath::SeqScan,
            joins,
        };
        for rule in &self.rules {
            rule.optimize(stmt, catalog, &mut plan);
        }
        plan
    }
}

pub fn choose_access_path(table: &TableSchema, qualifier: &str, selection: &Expr) -> AccessPath {
    let mut eq_preds = Vec::new();
    collect_conjunct_equalities(selection, table, qualifier, &mut eq_preds);

    // 1. Primary Key full equality match -> O(log N) PK point lookup (or contiguous leading prefix scan!)
    let mut pk_exprs = Vec::with_capacity(table.pk_indices.len());
    for &pk_idx in &table.pk_indices {
        if let Some((_, expr)) = eq_preds.iter().find(|(c, _)| *c == pk_idx) {
            pk_exprs.push(expr.clone());
        } else {
            break;
        }
    }
    if pk_exprs.len() == table.pk_indices.len() {
        return AccessPath::PkPointLookup {
            key_exprs: pk_exprs,
        };
    }
    if !pk_exprs.is_empty() {
        return AccessPath::PkPrefixScan {
            prefix_exprs: pk_exprs,
        };
    }

    // 2. Unique Index full equality match -> O(log N) Unique Index lookup
    for ix in table.indexes.iter().filter(|i| i.unique) {
        let mut ix_exprs = Vec::with_capacity(ix.col_indices.len());
        for &c_idx in &ix.col_indices {
            if let Some((_, expr)) = eq_preds.iter().find(|(c, _)| *c == c_idx) {
                ix_exprs.push(expr.clone());
            }
        }
        if ix_exprs.len() == ix.col_indices.len() {
            return AccessPath::UniqueIndexLookup {
                index_space_id: ix.space_id,
                key_exprs: ix_exprs,
            };
        }
    }

    // 3. Non-unique Secondary Index equality or leading-prefix match
    let mut best_sec: Option<(u32, Vec<Expr>)> = None;
    for ix in table.indexes.iter().filter(|i| !i.unique) {
        let mut ix_exprs = Vec::with_capacity(ix.col_indices.len());
        for &c_idx in &ix.col_indices {
            if let Some((_, expr)) = eq_preds.iter().find(|(c, _)| *c == c_idx) {
                ix_exprs.push(expr.clone());
            } else {
                break;
            }
        }
        if !ix_exprs.is_empty() {
            let replace = match &best_sec {
                None => true,
                Some((_, prev)) => ix_exprs.len() > prev.len(),
            };
            if replace {
                best_sec = Some((ix.space_id, ix_exprs));
            }
        }
    }
    if let Some((index_space_id, key_exprs)) = best_sec {
        return AccessPath::SecondaryIndexEqScan {
            index_space_id,
            key_exprs,
        };
    }

    // 4. Primary Key or Secondary Index Range Pushdown (`>`, `>=`, `<`, `<=`, `BETWEEN`)
    let mut range_bounds: Vec<(usize, Option<Expr>, Option<Expr>)> = Vec::new();
    collect_conjunct_ranges(selection, table, qualifier, &mut range_bounds);

    if let Some(&lead_pk) = table.pk_indices.first() {
        if let Some((_, lower, upper)) = range_bounds.iter().find(|(c, _, _)| *c == lead_pk) {
            return AccessPath::PkRangeScan {
                lower: lower.clone(),
                upper: upper.clone(),
            };
        }
    }

    for ix in &table.indexes {
        if let Some(&lead_col) = ix.col_indices.first() {
            if let Some((_, lower, upper)) = range_bounds.iter().find(|(c, _, _)| *c == lead_col) {
                return AccessPath::SecondaryIndexRangeScan {
                    index_space_id: ix.space_id,
                    col_idx: lead_col,
                    lower: lower.clone(),
                    upper: upper.clone(),
                };
            }
        }
    }

    AccessPath::SeqScan
}

fn collect_conjunct_ranges(
    expr: &Expr,
    table: &TableSchema,
    qualifier: &str,
    out: &mut Vec<(usize, Option<Expr>, Option<Expr>)>,
) {
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            collect_conjunct_ranges(left, table, qualifier, out);
            collect_conjunct_ranges(right, table, qualifier, out);
        }
        Expr::Binary { left, op, right }
            if matches!(
                op,
                BinaryOp::Gt | BinaryOp::Gte | BinaryOp::Lt | BinaryOp::Lte
            ) =>
        {
            if let Some(col_idx) = match_table_col(left, table, qualifier) {
                if is_sargable_rhs(right, qualifier) {
                    let is_lower = matches!(op, BinaryOp::Gt | BinaryOp::Gte);
                    record_range_bound(out, col_idx, is_lower, (**right).clone());
                }
            } else if let Some(col_idx) = match_table_col(right, table, qualifier) {
                if is_sargable_rhs(left, qualifier) {
                    // `val < col` -> `col > val` (lower); `val > col` -> `col < val` (upper)
                    let is_lower = matches!(op, BinaryOp::Lt | BinaryOp::Lte);
                    record_range_bound(out, col_idx, is_lower, (**left).clone());
                }
            }
        }
        _ => {}
    }
}

fn record_range_bound(
    out: &mut Vec<(usize, Option<Expr>, Option<Expr>)>,
    col_idx: usize,
    is_lower: bool,
    bound_expr: Expr,
) {
    if let Some(entry) = out.iter_mut().find(|(c, _, _)| *c == col_idx) {
        if is_lower {
            if entry.1.is_none() {
                entry.1 = Some(bound_expr);
            }
        } else if entry.2.is_none() {
            entry.2 = Some(bound_expr);
        }
    } else if is_lower {
        out.push((col_idx, Some(bound_expr), None));
    } else {
        out.push((col_idx, None, Some(bound_expr)));
    }
}

fn collect_conjunct_equalities(
    expr: &Expr,
    table: &TableSchema,
    qualifier: &str,
    out: &mut Vec<(usize, Expr)>,
) {
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            collect_conjunct_equalities(left, table, qualifier, out);
            collect_conjunct_equalities(right, table, qualifier, out);
        }
        Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } => {
            if let Some(col_idx) = match_table_col(left, table, qualifier) {
                if is_sargable_rhs(right, qualifier) {
                    out.push((col_idx, (**right).clone()));
                }
            } else if let Some(col_idx) = match_table_col(right, table, qualifier) {
                if is_sargable_rhs(left, qualifier) {
                    out.push((col_idx, (**left).clone()));
                }
            }
        }
        _ => {}
    }
}

fn match_table_col(expr: &Expr, table: &TableSchema, qualifier: &str) -> Option<usize> {
    if let Expr::Column {
        table: ref tbl_opt,
        ref name,
    } = *expr
    {
        if let Some(q) = tbl_opt {
            if !q.eq_ignore_ascii_case(qualifier) && !q.eq_ignore_ascii_case(&table.name) {
                return None;
            }
        }
        return table.column_index(name);
    }
    None
}

fn is_sargable_rhs(expr: &Expr, qualifier: &str) -> bool {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::String(_)
        | Expr::PositionalParam(_)
        | Expr::NamedParam(_) => true,
        Expr::Column {
            table: Some(q), ..
        } => !q.eq_ignore_ascii_case(qualifier),
        _ => false,
    }
}

fn extract_equi_join_pair(
    on: &Expr,
    right_tbl: &TableSchema,
    right_qual: &str,
) -> Option<(Expr, usize, Expr)> {
    if let Expr::Binary {
        left,
        op: BinaryOp::Eq,
        right,
    } = on
    {
        if let Some(r_idx) = match_qualified_only(right, right_tbl, right_qual) {
            return Some(((**left).clone(), r_idx, (**right).clone()));
        }
        if let Some(r_idx) = match_qualified_only(left, right_tbl, right_qual) {
            return Some(((**right).clone(), r_idx, (**left).clone()));
        }
    }
    None
}

fn match_qualified_only(expr: &Expr, table: &TableSchema, qualifier: &str) -> Option<usize> {
    if let Expr::Column {
        table: Some(ref q),
        ref name,
    } = *expr
    {
        if q.eq_ignore_ascii_case(qualifier) || q.eq_ignore_ascii_case(&table.name) {
            return table.column_index(name);
        }
    }
    None
}
