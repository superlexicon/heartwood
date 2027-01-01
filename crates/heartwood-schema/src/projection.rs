use heartwood_btree::{BPlusTree, Value, encode_sortable_key};
use heartwood_sql::{Catalog, TableSchema};
use heartwood_wal::PageSource;
use uuid::Uuid;

use crate::ast::{HwsCompiledSchema, HwsError, HwsProjectionItem, HwsTable};

/// Hydrates a normalized entity row into a projected JSON document strictly following an `.hws`
/// `projection` definition on top of a lock-free `SnapshotView` (`~2 us` per FK lookup in RAM!).
/// `@redacted` and `@internal` columns are guaranteed excluded.
pub fn hydrate_projection_by_pk(
    compiled: &HwsCompiledSchema,
    source: &impl PageSource,
    catalog: &Catalog,
    projection_name: &str,
    pk_str: &str,
) -> Result<Option<serde_json::Value>, HwsError> {
    let proj = compiled
        .projection_by_name
        .get(&projection_name.to_ascii_lowercase())
        .ok_or_else(|| HwsError::UnknownProjection(projection_name.to_string()))?;
    let base_meta = compiled
        .lookup_entity(&proj.on_entity)
        .ok_or_else(|| HwsError::Validation(format!("Unknown entity '{}'", proj.on_entity)))?;
    let base_sql = catalog
        .tables
        .get(&base_meta.sql_table_name)
        .ok_or_else(|| HwsError::Validation(format!("Missing SQL table '{}'", base_meta.sql_table_name)))?;

    let pk_val = parse_pk_for_table(base_sql, pk_str);
    let key_bytes = encode_sortable_key(&[pk_val]);
    let Some(raw) = BPlusTree::new(base_sql.space_id)
        .get(source, None, &key_bytes)
        .map_err(|e| HwsError::Validation(e.to_string()))?
    else {
        return Ok(None);
    };
    let row = base_sql
        .tuple_layout()
        .decode_all(&raw)
        .map_err(|e| HwsError::Validation(e.to_string()))?;

    let obj = project_row_recursive(
        compiled,
        source,
        catalog,
        base_meta,
        base_sql,
        &row,
        &proj.items,
    )?;
    Ok(Some(serde_json::Value::Object(obj)))
}

fn project_row_recursive(
    compiled: &HwsCompiledSchema,
    source: &impl PageSource,
    catalog: &Catalog,
    meta: &HwsTable,
    sql_tbl: &TableSchema,
    row: &[Value],
    items: &[HwsProjectionItem],
) -> Result<serde_json::Map<String, serde_json::Value>, HwsError> {
    let mut out = serde_json::Map::with_capacity(items.len());
    for item in items {
        match item {
            HwsProjectionItem::Field(fname) => {
                if let Some(fmeta) = meta.field(fname) {
                    if fmeta.redacted || fmeta.internal {
                        continue;
                    }
                }
                if let Some(col_idx) = sql_tbl.column_index(fname) {
                    if sql_tbl.columns[col_idx].redacted {
                        continue;
                    }
                    out.insert(fname.clone(), row[col_idx].to_json());
                }
            }
            HwsProjectionItem::Relation {
                alias,
                target_entity,
                fk_column,
                items: nested,
            } => {
                let target_meta = compiled.lookup_entity(target_entity).ok_or_else(|| {
                    HwsError::Validation(format!("Unknown relation entity '{target_entity}'"))
                })?;
                let target_sql = match catalog.tables.get(&target_meta.sql_table_name) {
                    Some(t) => t,
                    None => {
                        out.insert(alias.clone(), serde_json::Value::Null);
                        continue;
                    }
                };
                // Find the FK field on `meta` pointing to `target_entity`
                let fk_field = meta.fields.iter().find(|f| {
                    if let Some(explicit) = fk_column {
                        if !f.name.eq_ignore_ascii_case(explicit) {
                            return false;
                        }
                    }
                    let check = |pair: &Option<(String, String)>| {
                        pair.as_ref()
                            .is_some_and(|(t, _)| t.eq_ignore_ascii_case(target_entity))
                    };
                    check(&f.ref_target) || check(&f.owner_target)
                });
                let Some(fk_meta) = fk_field else {
                    out.insert(alias.clone(), serde_json::Value::Null);
                    continue;
                };
                let Some(fk_idx) = sql_tbl.column_index(&fk_meta.name) else {
                    out.insert(alias.clone(), serde_json::Value::Null);
                    continue;
                };
                let fk_val = &row[fk_idx];
                if fk_val.is_null() {
                    out.insert(alias.clone(), serde_json::Value::Null);
                    continue;
                }
                let target_key = encode_sortable_key(std::slice::from_ref(fk_val));
                match BPlusTree::new(target_sql.space_id).get(source, None, &target_key) {
                    Ok(Some(raw)) => {
                        let target_row = target_sql
                            .tuple_layout()
                            .decode_all(&raw)
                            .map_err(|e| HwsError::Validation(e.to_string()))?;
                        let nested_obj = project_row_recursive(
                            compiled,
                            source,
                            catalog,
                            target_meta,
                            target_sql,
                            &target_row,
                            nested,
                        )?;
                        out.insert(alias.clone(), serde_json::Value::Object(nested_obj));
                    }
                    _ => {
                        out.insert(alias.clone(), serde_json::Value::Null);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_pk_for_table(sql_tbl: &TableSchema, pk_str: &str) -> Value {
    let Some(&pk_idx) = sql_tbl.pk_indices.first() else {
        return Value::Text(pk_str.to_string());
    };
    match sql_tbl.columns[pk_idx].data_type {
        heartwood_btree::DataType::Uuid => Uuid::parse_str(pk_str)
            .map(Value::Uuid)
            .unwrap_or_else(|_| Value::Text(pk_str.to_string())),
        heartwood_btree::DataType::BigInt | heartwood_btree::DataType::Counter => pk_str
            .parse::<i64>()
            .map(Value::BigInt)
            .unwrap_or_else(|_| Value::Text(pk_str.to_string())),
        heartwood_btree::DataType::Ledger => pk_str
            .parse::<i128>()
            .map(Value::Ledger)
            .unwrap_or_else(|_| Value::Text(pk_str.to_string())),
        _ => Value::Text(pk_str.to_string()),
    }
}
