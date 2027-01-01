use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{
    HwsAuth, HwsCompiledSchema, HwsEndpointBody, HwsError, HwsHistoryPolicy, HwsProjectionItem,
    HwsRole, HwsSchema, HwsServiceRole, HwsTable, HwsType, ServiceAccessMode, to_snake_case,
};
use crate::e2ee::{ROLE_SUPERADMIN, canonical_e2ee_scope_id};
use crate::parser::parse_hws;

impl HwsCompiledSchema {
    /// Parses, semantically validates, and compiles a `.hws` schema into normalized
    /// Heartwood SQL DDL, per-table owner/hidden registries, and a language-agnostic
    /// JSON contract (`GET /schema/contract.json`).
    pub fn compile(src: &str) -> Result<Self, HwsError> {
        let schema = parse_hws(src)?;
        compile_schema_ast(schema)
    }

    pub fn lookup_entity(&self, name: &str) -> Option<&HwsTable> {
        let low = name.to_ascii_lowercase();
        self.entity_by_name
            .get(&low)
            .or_else(|| self.entity_by_sql_name.get(&low))
    }

    pub fn entity_sql_name_map(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for t in self.schema.principals.iter().chain(&self.schema.entities) {
            out.insert(t.name.to_ascii_lowercase(), t.sql_table_name.clone());
            out.insert(t.sql_table_name.clone(), t.sql_table_name.clone());
        }
        out
    }
}

pub fn compile_schema_ast(schema: HwsSchema) -> Result<HwsCompiledSchema, HwsError> {
    let mut role_by_name: BTreeMap<String, HwsRole> = BTreeMap::new();
    role_by_name.insert(
        ROLE_SUPERADMIN.to_string(),
        HwsRole {
            name: ROLE_SUPERADMIN.to_string(),
            permissions: vec!["*".to_string()],
        },
    );
    for r in &schema.roles {
        let key = r.name.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(HwsError::Validation("Role name must be non-empty".into()));
        }
        if key == ROLE_SUPERADMIN {
            return Err(HwsError::Validation(
                "Role 'superadmin' is built-in and cannot be redefined".into(),
            ));
        }
        if role_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "Duplicate role declaration '{}'",
                r.name
            )));
        }
        role_by_name.insert(key, r.clone());
    }

    let mut entity_by_name = BTreeMap::new();
    let mut entity_by_sql_name = BTreeMap::new();
    let mut primary_principal = None;

    for t in schema.principals.iter().chain(&schema.entities) {
        let key = t.name.to_ascii_lowercase();
        if entity_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "Duplicate table declaration '{}'",
                t.name
            )));
        }
        if !t.is_timeseries && t.pk_field().is_none() {
            return Err(HwsError::Validation(format!(
                "Table '{}' must declare a @pk field",
                t.name
            )));
        }
        if t.is_timeseries && !t.fields.iter().any(|f| f.ty == HwsType::Timestamp) {
            return Err(HwsError::Validation(format!(
                "Timeseries table '{}' must include a TIMESTAMP field",
                t.name
            )));
        }
        if t.is_principal {
            if t.pubkey_field().is_none() {
                return Err(HwsError::Validation(format!(
                    "Principal table '{}' must declare a PUBKEY field",
                    t.name
                )));
            }
            if primary_principal.is_none() {
                primary_principal = Some(t.clone());
            }
        }
        entity_by_name.insert(key, t.clone());
        entity_by_sql_name.insert(t.sql_table_name.clone(), t.clone());
    }

    // Validate dedicated machine `service_role` declarations (strictly disjoint from human `role` & `superadmin`!)
    let mut service_role_by_name: BTreeMap<String, HwsServiceRole> = BTreeMap::new();
    for sr in &schema.service_roles {
        let key = sr.name.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(HwsError::Validation(
                "service_role name must be non-empty".into(),
            ));
        }
        if key == ROLE_SUPERADMIN {
            return Err(HwsError::Validation(
                "service_role cannot be named 'superadmin'".into(),
            ));
        }
        if role_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "service_role '{}' collides with human admin role of the same name",
                sr.name
            )));
        }
        if service_role_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "Duplicate service_role declaration '{}'",
                sr.name
            )));
        }
        if sr.mode == ServiceAccessMode::MutateOnly
            && (!sr.query_tables.is_empty() || !sr.stream_tables.is_empty())
        {
            return Err(HwsError::Validation(format!(
                "service_role '{}' has mode: mutate_only and cannot declare query_tables or stream_tables",
                sr.name
            )));
        }
        if sr.mode == ServiceAccessMode::QueryOnly && !sr.permissions.is_empty() {
            let has_mutation_perm = sr.permissions.iter().any(|p| {
                !p.starts_with("sql:read_redacted:")
                    && !p.starts_with("e2ee:decrypt:")
                    && !p.ends_with(":decrypt")
            });
            if has_mutation_perm {
                return Err(HwsError::Validation(format!(
                    "service_role '{}' has mode: query_only and cannot declare mutation/blob permissions {:?}",
                    sr.name, sr.permissions
                )));
            }
        }

        let mut normalized_q = Vec::with_capacity(sr.query_tables.len());
        for qt in &sr.query_tables {
            let low = qt.trim().to_ascii_lowercase();
            if low == "*" {
                normalized_q.push("*".to_string());
                continue;
            }
            let base = low.strip_suffix("_history").unwrap_or(low.as_str());
            let Some(tbl) = entity_by_name
                .get(base)
                .or_else(|| entity_by_sql_name.get(base))
            else {
                return Err(HwsError::Validation(format!(
                    "service_role '{}' query_tables references unknown entity '{qt}'",
                    sr.name
                )));
            };
            if low.ends_with("_history") {
                normalized_q.push(format!("{}_history", tbl.sql_table_name));
            } else {
                normalized_q.push(tbl.sql_table_name.clone());
            }
        }

        let mut normalized_s = Vec::with_capacity(sr.stream_tables.len());
        for st in &sr.stream_tables {
            let trimmed = st.trim();
            if trimmed == "*" {
                normalized_s.push("*".to_string());
                continue;
            }
            let (tbl_part, row_filter_opt) = match trimmed.split_once(':') {
                Some((t, f)) => (t.trim().to_ascii_lowercase(), Some(f.trim())),
                None => (trimmed.to_ascii_lowercase(), None),
            };
            let Some(tbl) = entity_by_name
                .get(&tbl_part)
                .or_else(|| entity_by_sql_name.get(&tbl_part))
            else {
                return Err(HwsError::Validation(format!(
                    "service_role '{}' stream_tables references unknown entity '{st}'",
                    sr.name
                )));
            };
            match row_filter_opt {
                Some(rf) if !rf.is_empty() => {
                    normalized_s.push(format!("{}:{rf}", tbl.sql_table_name));
                }
                _ => normalized_s.push(tbl.sql_table_name.clone()),
            }
        }

        service_role_by_name.insert(
            key.clone(),
            HwsServiceRole {
                name: key,
                mode: sr.mode,
                query_tables: normalized_q,
                stream_tables: normalized_s,
                permissions: sr.permissions.clone(),
            },
        );
    }

    // Validate all @ref, @owner, and @e2ee attributes
    let mut owner_columns_by_sql_table = BTreeMap::new();
    let mut hidden_columns_by_sql_table = BTreeMap::new();
    let mut e2ee_columns_by_sql_table = BTreeMap::new();
    let mut scoped_e2ee_columns_by_sql_table: BTreeMap<String, BTreeMap<String, String>> =
        BTreeMap::new();
    let mut required_e2ee_scopes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_e2ee_fields = false;
    for t in entity_by_name.values() {
        let hidden = t.hidden_column_names();
        if !hidden.is_empty() {
            hidden_columns_by_sql_table.insert(t.sql_table_name.clone(), hidden);
        }
        if t.is_principal {
            if let Some(pk) = t.pk_field() {
                owner_columns_by_sql_table.insert(t.sql_table_name.clone(), pk.name.clone());
            }
        }
        let mut tbl_e2ee_cols = Vec::new();
        let mut tbl_scoped_cols = BTreeMap::new();
        for f in &t.fields {
            if f.e2ee {
                if !matches!(f.ty, HwsType::Text | HwsType::Bytes | HwsType::Blob) {
                    return Err(HwsError::Validation(format!(
                        "Field '{}.{}' cannot combine @e2ee with type {:?} (supported static zero-knowledge types: TEXT, BYTES, BLOB)",
                        t.name, f.name, f.ty
                    )));
                }
                if f.is_pk || f.unique || f.indexed || f.ref_target.is_some() || f.owner_target.is_some() {
                    return Err(HwsError::Validation(format!(
                        "Field '{}.{}' marked @e2ee cannot also carry @pk, @unique, @index, @ref, or @owner (randomized AEAD nonces prohibit server-side indexing/joins)",
                        t.name, f.name
                    )));
                }
                for r in &f.e2ee_decrypt_roles {
                    let rl = r.trim().to_ascii_lowercase();
                    if !role_by_name.contains_key(&rl) && !service_role_by_name.contains_key(&rl) {
                        return Err(HwsError::Validation(format!(
                            "Field '{}.{}' @e2ee references undeclared role or service_role '{r}'",
                            t.name, f.name
                        )));
                    }
                }
                if let Some(scope_id) = canonical_e2ee_scope_id(&f.e2ee_decrypt_roles) {
                    let mut allowed: Vec<String> = f
                        .e2ee_decrypt_roles
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect();
                    if !allowed.iter().any(|r| r == ROLE_SUPERADMIN) {
                        allowed.push(ROLE_SUPERADMIN.to_string());
                    }
                    allowed.sort();
                    allowed.dedup();
                    required_e2ee_scopes.insert(scope_id.clone(), allowed);
                    tbl_scoped_cols.insert(f.name.clone(), scope_id);
                }
                has_e2ee_fields = true;
                tbl_e2ee_cols.push(f.name.clone());
            }
            if let Some((ref target_tbl, ref target_col)) = f.ref_target {
                let target = entity_by_name.get(&target_tbl.to_ascii_lowercase()).ok_or_else(|| {
                    HwsError::Validation(format!(
                        "Field '{}.{}' references unknown entity '{target_tbl}'",
                        t.name, f.name
                    ))
                })?;
                if target.field(target_col).is_none() {
                    return Err(HwsError::Validation(format!(
                        "Field '{}.{}' references unknown column '{target_tbl}.{target_col}'",
                        t.name, f.name
                    )));
                }
            }
            if let Some((ref target_tbl, ref target_col)) = f.owner_target {
                let target = entity_by_name.get(&target_tbl.to_ascii_lowercase()).ok_or_else(|| {
                    HwsError::Validation(format!(
                        "Field '{}.{}' @owner references unknown principal '{target_tbl}'",
                        t.name, f.name
                    ))
                })?;
                if !target.is_principal {
                    return Err(HwsError::Validation(format!(
                        "Field '{}.{}' @owner target '{target_tbl}' must be a `principal` table",
                        t.name, f.name
                    )));
                }
                if target.field(target_col).is_none() {
                    return Err(HwsError::Validation(format!(
                        "Field '{}.{}' @owner references unknown column '{target_tbl}.{target_col}'",
                        t.name, f.name
                    )));
                }
                owner_columns_by_sql_table.insert(t.sql_table_name.clone(), f.name.clone());
            }
        }
        if !tbl_e2ee_cols.is_empty() {
            e2ee_columns_by_sql_table.insert(t.sql_table_name.clone(), tbl_e2ee_cols);
        }
        if !tbl_scoped_cols.is_empty() {
            scoped_e2ee_columns_by_sql_table.insert(t.sql_table_name.clone(), tbl_scoped_cols);
        }
    }

    // Validate projections (strictly reject leaking @redacted or @internal fields!)
    let mut projection_by_name = BTreeMap::new();
    for proj in &schema.projections {
        let key = proj.name.to_ascii_lowercase();
        if projection_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "Duplicate projection '{}'",
                proj.name
            )));
        }
        let base = entity_by_name
            .get(&proj.on_entity.to_ascii_lowercase())
            .ok_or_else(|| {
                HwsError::Validation(format!(
                    "Projection '{}' targets unknown entity '{}'",
                    proj.name, proj.on_entity
                ))
            })?;
        validate_projection_items(&proj.name, base, &proj.items, &entity_by_name)?;
        projection_by_name.insert(key, proj.clone());
    }

    // Validate streams
    let mut stream_by_name = BTreeMap::new();
    for st in &schema.streams {
        let key = st.name.to_ascii_lowercase();
        if stream_by_name.contains_key(&key) {
            return Err(HwsError::Validation(format!(
                "Duplicate stream '{}'",
                st.name
            )));
        }
        if !projection_by_name.contains_key(&st.projection.to_ascii_lowercase()) {
            return Err(HwsError::Validation(format!(
                "Stream '{}' references unknown projection '{}'",
                st.name, st.projection
            )));
        }
        let target = entity_by_name
            .get(&st.entity.to_ascii_lowercase())
            .ok_or_else(|| {
                HwsError::Validation(format!(
                    "Stream '{}' references unknown entity '{}'",
                    st.name, st.entity
                ))
            })?;
        let col = target.field(&st.owner_col).ok_or_else(|| {
            HwsError::Validation(format!(
                "Stream '{}' references unknown owner column '{}.{}'",
                st.name, st.entity, st.owner_col
            ))
        })?;
        if !target.is_principal && col.owner_target.is_none() {
            return Err(HwsError::Validation(format!(
                "Stream '{}' column '{}.{}' must be marked @owner(...) or belong to a principal PK",
                st.name, st.entity, st.owner_col
            )));
        }
        stream_by_name.insert(key, st.clone());
    }

    // Validate endpoints
    let mut endpoint_by_id = BTreeMap::new();
    for ep in &schema.endpoints {
        let id = ep.endpoint_id();
        if endpoint_by_id.contains_key(&id) {
            return Err(HwsError::Validation(format!("Duplicate endpoint '{id}'")));
        }
        match ep.auth {
            HwsAuth::Admin { ref any_roles, .. } => {
                for r in any_roles {
                    if !role_by_name.contains_key(&r.to_ascii_lowercase()) {
                        return Err(HwsError::Validation(format!(
                            "Endpoint '{id}' auth: admin(...) references undeclared human role '{r}'"
                        )));
                    }
                }
            }
            HwsAuth::Service { ref any_roles, .. } => {
                let is_mutation = matches!(ep.body, HwsEndpointBody::Atomic { .. })
                    || ep.method != crate::ast::HttpMethod::Get;
                for r in any_roles {
                    let rl = r.to_ascii_lowercase();
                    let Some(sr) = service_role_by_name.get(&rl) else {
                        return Err(HwsError::Validation(format!(
                            "Endpoint '{id}' auth: service(...) references undeclared service_role '{r}'"
                        )));
                    };
                    if is_mutation && !sr.mode.allows_mutations_and_blobs() {
                        return Err(HwsError::Validation(format!(
                            "Mutation endpoint '{id}' cannot grant access to query_only service_role '{r}'"
                        )));
                    }
                    if !is_mutation && !sr.mode.allows_queries_and_streams() {
                        return Err(HwsError::Validation(format!(
                            "Query endpoint '{id}' cannot grant access to mutate_only service_role '{r}'"
                        )));
                    }
                }
            }
            _ => {}
        }
        for pf in ep.request_fields.iter().chain(&ep.response_fields) {
            if pf.e2ee {
                if !matches!(pf.ty, HwsType::Text | HwsType::Bytes | HwsType::Blob) {
                    return Err(HwsError::Validation(format!(
                        "Endpoint '{id}' field '{}' cannot combine @e2ee with type {:?} (supported: TEXT, BYTES, BLOB)",
                        pf.name, pf.ty
                    )));
                }
                for r in &pf.e2ee_decrypt_roles {
                    let rl = r.to_ascii_lowercase();
                    if !role_by_name.contains_key(&rl) && !service_role_by_name.contains_key(&rl) {
                        return Err(HwsError::Validation(format!(
                            "Endpoint '{id}' field '{}' @e2ee references undeclared role or service_role '{r}'",
                            pf.name
                        )));
                    }
                }
            }
        }
        endpoint_by_id.insert(id, ep.clone());
    }

    // Generate FK-ordered SQL DDL (tables + companion `<principal>_keys` + secondary indexes)
    let ordered_tables = topological_sort_tables(&schema, &entity_by_name)?;
    let mut ddl_parts = Vec::new();
    for t in &ordered_tables {
        ddl_parts.push(emit_table_ddl(t, &entity_by_name)?);
        for f in &t.fields {
            if f.indexed && !f.is_pk && !f.unique {
                ddl_parts.push(format!(
                    "CREATE INDEX IF NOT EXISTS idx_{}_{} ON {} ({});",
                    t.sql_table_name,
                    to_snake_case(&f.name),
                    t.sql_table_name,
                    f.name
                ));
            }
        }
        if t.is_principal {
            let kt = t.keys_sql_table_name();
            let pk_col = t.pk_field().unwrap().name.as_str();
            ddl_parts.push(format!(
                "CREATE TABLE IF NOT EXISTS {kt} (\n\
                 \x20   id UUID PRIMARY KEY,\n\
                 \x20   principal_id UUID NOT NULL REFERENCES {}({pk_col}),\n\
                 \x20   key_id TEXT NOT NULL,\n\
                 \x20   scoped_key TEXT NOT NULL UNIQUE,\n\
                 \x20   pubkey TEXT NOT NULL,\n\
                 \x20   key_role TEXT NOT NULL,\n\
                 \x20   label TEXT NOT NULL,\n\
                 \x20   wrapped_udk TEXT,\n\
                 \x20   created_at TIMESTAMP NOT NULL,\n\
                 \x20   revoked_at BIGINT NOT NULL\n\
                 ) WITH HISTORY;\n\
                 CREATE INDEX IF NOT EXISTS idx_{kt}_principal ON {kt} (principal_id);",
                t.sql_table_name
            ));
        }
    }
    if !schema.streams.is_empty()
        || !service_role_by_name.is_empty()
        || ordered_tables.iter().any(|t| t.is_principal)
    {
        ddl_parts.push(
            "CREATE TABLE IF NOT EXISTS _stream_acks (\n\
             \x20   ack_key TEXT PRIMARY KEY,\n\
             \x20   principal_id UUID NOT NULL,\n\
             \x20   key_id TEXT NOT NULL,\n\
             \x20   stream_name TEXT NOT NULL,\n\
             \x20   acked_lsn BIGINT NOT NULL,\n\
             \x20   acked_seq BIGINT NOT NULL,\n\
             \x20   event_hash TEXT NOT NULL,\n\
             \x20   acked_at BIGINT NOT NULL\n\
             ) WITH HISTORY;"
                .to_string(),
        );
    }
    let ddl_sql = ddl_parts.join("\n\n");

    let contract_json = build_contract_json(
        &schema,
        &ordered_tables,
        &role_by_name,
        &service_role_by_name,
        &required_e2ee_scopes,
        has_e2ee_fields,
    );

    Ok(HwsCompiledSchema {
        schema,
        ddl_sql,
        primary_principal,
        role_by_name,
        service_role_by_name,
        entity_by_name,
        entity_by_sql_name,
        projection_by_name,
        stream_by_name,
        endpoint_by_id,
        owner_columns_by_sql_table,
        hidden_columns_by_sql_table,
        e2ee_columns_by_sql_table,
        scoped_e2ee_columns_by_sql_table,
        required_e2ee_scopes,
        has_e2ee_fields,
        contract_json,
    })
}

fn validate_projection_items(
    proj_name: &str,
    entity: &HwsTable,
    items: &[HwsProjectionItem],
    all: &BTreeMap<String, HwsTable>,
) -> Result<(), HwsError> {
    for item in items {
        match item {
            HwsProjectionItem::Field(fname) => {
                let f = entity.field(fname).ok_or_else(|| {
                    HwsError::Validation(format!(
                        "Projection '{proj_name}' selects unknown field '{}.{}'",
                        entity.name, fname
                    ))
                })?;
                if f.redacted || f.internal {
                    return Err(HwsError::Validation(format!(
                        "Projection '{proj_name}' cannot expose @redacted or @internal field '{}.{}'",
                        entity.name, fname
                    )));
                }
            }
            HwsProjectionItem::Relation {
                alias,
                target_entity,
                fk_column,
                items: nested,
            } => {
                let target = all.get(&target_entity.to_ascii_lowercase()).ok_or_else(|| {
                    HwsError::Validation(format!(
                        "Projection '{proj_name}' relation '{alias}' references unknown entity '{target_entity}'"
                    ))
                })?;
                // Confirm a matching @ref / @owner link exists on `entity`
                let has_fk = entity.fields.iter().any(|f| {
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
                if !has_fk {
                    return Err(HwsError::Validation(format!(
                        "Projection '{proj_name}' relation '{alias}: {target_entity}' has no matching @ref/@owner on '{}'",
                        entity.name
                    )));
                }
                validate_projection_items(proj_name, target, nested, all)?;
            }
        }
    }
    Ok(())
}

fn topological_sort_tables(
    schema: &HwsSchema,
    entity_by_name: &BTreeMap<String, HwsTable>,
) -> Result<Vec<HwsTable>, HwsError> {
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut out = Vec::new();

    fn visit(
        tbl: &HwsTable,
        all: &BTreeMap<String, HwsTable>,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        out: &mut Vec<HwsTable>,
    ) -> Result<(), HwsError> {
        let k = tbl.name.to_ascii_lowercase();
        if visited.contains(&k) {
            return Ok(());
        }
        if !visiting.insert(k.clone()) {
            return Err(HwsError::Validation(format!(
                "Cyclic @ref/@owner dependency involving entity '{}'",
                tbl.name
            )));
        }
        for f in &tbl.fields {
            for dep in [&f.ref_target, &f.owner_target].into_iter().flatten() {
                if let Some(dt) = all.get(&dep.0.to_ascii_lowercase()) {
                    if dt.name.to_ascii_lowercase() != k {
                        visit(dt, all, visited, visiting, out)?;
                    }
                }
            }
        }
        visiting.remove(&k);
        visited.insert(k);
        out.push(tbl.clone());
        Ok(())
    }

    for t in schema.principals.iter().chain(&schema.entities) {
        visit(t, entity_by_name, &mut visited, &mut visiting, &mut out)?;
    }
    Ok(out)
}

fn emit_table_ddl(
    t: &HwsTable,
    entity_by_name: &BTreeMap<String, HwsTable>,
) -> Result<String, HwsError> {
    let mut col_lines = Vec::new();
    for f in &t.fields {
        let sql_ty = f.ty.to_sql_type().ok_or_else(|| {
            HwsError::Validation(format!(
                "Non-SQL type '{:?}' cannot be used in table '{}.{}'",
                f.ty, t.name, f.name
            ))
        })?;
        let mut line = format!("    {} {}", f.name, sql_ty);
        if f.is_pk {
            line.push_str(" PRIMARY KEY");
        } else {
            if !f.nullable {
                line.push_str(" NOT NULL");
            }
            if f.unique {
                line.push_str(" UNIQUE");
            }
        }
        if f.redacted {
            line.push_str(" REDACTED");
        }
        if f.e2ee {
            line.push_str(" E2EE");
        }
        if let Some((target_tbl, target_col)) = f.owner_target.as_ref().or(f.ref_target.as_ref()) {
            let target_sql = entity_by_name
                .get(&target_tbl.to_ascii_lowercase())
                .map(|x| x.sql_table_name.as_str())
                .unwrap_or(target_tbl.as_str());
            line.push_str(&format!(" REFERENCES {target_sql}({target_col})"));
        }
        col_lines.push(line);
    }

    if t.is_timeseries {
        let ret_clause = match &t.retention {
            Some(r) => format!(" RETENTION {}", expand_duration_to_sql(r)?),
            None => String::new(),
        };
        return Ok(format!(
            "CREATE TIME SERIES TABLE IF NOT EXISTS {} (\n{}\n){ret_clause};",
            t.sql_table_name,
            col_lines.join(",\n")
        ));
    }

    let hist_clause = match &t.history {
        None => String::new(),
        Some(h) => format_history_clause(h)?,
    };
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {} (\n{}\n){hist_clause};",
        t.sql_table_name,
        col_lines.join(",\n")
    ))
}

fn format_history_clause(h: &HwsHistoryPolicy) -> Result<String, HwsError> {
    if h.hot.is_none() && h.archive.is_none() {
        return Ok(" WITH HISTORY".into());
    }
    let mut parts = Vec::new();
    if let Some(ref hot) = h.hot {
        parts.push(format!("HOT {}", expand_duration_to_sql(hot)?));
    }
    if let Some(ref arch) = h.archive {
        let mut s = format!("ARCHIVE {}", expand_duration_to_sql(arch)?);
        if h.immutable {
            s.push_str(" IMMUTABLE");
        }
        parts.push(s);
    }
    Ok(format!(" WITH HISTORY ({})", parts.join(", ")))
}

fn expand_duration_to_sql(raw: &str) -> Result<String, HwsError> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(n) = s.strip_suffix('y') {
        return Ok(format!("{n} YEARS"));
    }
    if let Some(n) = s.strip_suffix('d') {
        return Ok(format!("{n} DAYS"));
    }
    if let Some(n) = s.strip_suffix('h') {
        return Ok(format!("{n} HOURS"));
    }
    if let Some(n) = s.strip_suffix("ms") {
        return Ok(format!("{n} SECONDS"));
    }
    if let Some(n) = s.strip_suffix('s') {
        return Ok(format!("{n} SECONDS"));
    }
    Err(HwsError::Validation(format!(
        "Unsupported history duration '{raw}' (use e.g. 90d, 7y, 24h)"
    )))
}

fn build_contract_json(
    schema: &HwsSchema,
    ordered_tables: &[HwsTable],
    role_by_name: &BTreeMap<String, HwsRole>,
    service_role_by_name: &BTreeMap<String, HwsServiceRole>,
    required_e2ee_scopes: &BTreeMap<String, Vec<String>>,
    has_e2ee_fields: bool,
) -> serde_json::Value {
    let roles_json: Vec<serde_json::Value> = role_by_name
        .values()
        .map(|r| {
            serde_json::json!({
                "name": r.name,
                "permissions": r.permissions,
                "is_superadmin": r.name == ROLE_SUPERADMIN,
                "governance_threshold": if r.name == ROLE_SUPERADMIN { "M-of-N" } else { "1-of-authorized-admin" },
            })
        })
        .collect();
    let service_roles_json: Vec<serde_json::Value> = service_role_by_name
        .values()
        .map(|sr| {
            serde_json::json!({
                "name": sr.name,
                "mode": sr.mode.as_str(),
                "query_tables": sr.query_tables,
                "stream_tables": sr.stream_tables,
                "permissions": sr.permissions,
            })
        })
        .collect();

    let entities: Vec<serde_json::Value> = ordered_tables
        .iter()
        .map(|t| {
            let fields: Vec<serde_json::Value> = t
                .fields
                .iter()
                .filter(|f| !f.redacted)
                .map(|f| {
                    serde_json::json!({
                        "name": f.name,
                        "type": f.ty.contract_label(),
                        "nullable": f.nullable,
                        "pk": f.is_pk,
                        "internal": f.internal,
                        "owner": f.owner_target.is_some(),
                        "unique": f.unique,
                        "e2ee": f.e2ee,
                        "e2ee_scope": canonical_e2ee_scope_id(&f.e2ee_decrypt_roles),
                    })
                })
                .collect();
            serde_json::json!({
                "name": t.name,
                "sql_table": t.sql_table_name,
                "is_principal": t.is_principal,
                "keys_table": if t.is_principal { Some(t.keys_sql_table_name()) } else { None },
                "fields": fields,
            })
        })
        .collect();

    let streams: Vec<serde_json::Value> = schema
        .streams
        .iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "sse_path": format!("/realtime/v1/{}", s.name),
                "ack_path": format!("/realtime/v1/{}/ack", s.name),
                "ack_required": s.ack_required,
                "transport": "sse",
                "projection": s.projection,
                "auth": s.auth.as_str(),
                "entity": s.entity,
                "owner_column": s.owner_col,
            })
        })
        .collect();

    let endpoints: Vec<serde_json::Value> = schema
        .endpoints
        .iter()
        .map(|e| {
            let req: Vec<serde_json::Value> = e
                .request_fields
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "name": f.name,
                        "type": f.ty.contract_label(),
                        "nullable": f.nullable,
                        "has_default": f.default.is_some(),
                        "e2ee": f.e2ee,
                    })
                })
                .collect();
            let resp: Vec<serde_json::Value> = e
                .response_fields
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "name": f.name,
                        "type": f.ty.contract_label(),
                        "nullable": f.nullable,
                        "e2ee": f.e2ee,
                    })
                })
                .collect();
            let (admin_only, admin_roles, admin_perms) = match &e.auth {
                HwsAuth::Admin {
                    any_roles,
                    required_permissions,
                }
                | HwsAuth::Service {
                    any_roles,
                    required_permissions,
                } => (true, any_roles.clone(), required_permissions.clone()),
                _ => (false, Vec::new(), Vec::new()),
            };
            serde_json::json!({
                "id": e.endpoint_id(),
                "method": e.method.as_str(),
                "path": e.path,
                "auth": e.auth.as_str(),
                "admin_auth": admin_only,
                "admin_any_roles": admin_roles,
                "admin_required_permissions": admin_perms,
                "signed": (e.auth == HwsAuth::Principal && e.method != crate::ast::HttpMethod::Get) || admin_only,
                "request": req,
                "response": resp,
            })
        })
        .collect();

    serde_json::json!({
        "schema": schema.name,
        "version": schema.version,
        "signing": {
            "algorithm": "Ed25519",
            "digest": "BLAKE3",
            "request_domain": "HW_HWS_REQ_V1\\0",
            "key_roles": ["device", "recovery"],
            "headers": [
                "x-hw-principal-id",
                "x-hw-admin-id",
                "x-hw-key-id",
                "x-hw-nonce",
                "x-hw-timestamp-ms",
                "x-hw-signature",
                "x-hw-min-lsn",
                "last-event-id"
            ]
        },
        "envelope_encryption": {
            "handshake_path": "/auth/v1/pki/handshake",
            "key_exchange": "X25519-Ephemeral-PFS",
            "server_auth": "Ed25519-Validator-PKI",
            "aead": "ChaCha20-Poly1305",
            "kdf": "BLAKE3",
            "headers": [
                "x-hw-envelope-ticket",
                "x-hw-envelope-nonce",
                "x-hw-enc-query",
                "x-hw-envelope-sse"
            ]
        },
        "client_e2ee": {
            "enabled": has_e2ee_fields,
            "aead": "ChaCha20-Poly1305",
            "text_envelope": "hw_e2ee_v1:<24-hex-nonce>:<ciphertext-and-tag-hex>",
            "role_scoped_envelope": "hw_e2ee_role_v1:<scope_id>:<epoch>:<24-hex-nonce>:<ciphertext-and-tag-hex>",
            "column_aad": "HW_E2EE_COL_V1:{principal_id}:{sql_table}:{column}",
            "required_role_scopes": required_e2ee_scopes,
            "role_keys_endpoint": "/auth/v1/e2ee/role-keys",
            "udk_wrapping": [
                "hw_udk_seed_v1:<24-hex-nonce>:<96-hex-ct>",
                "hw_udk_x25519_v1:<64-hex-eph-pub>:<24-hex-nonce>:<96-hex-ct>"
            ],
            "udk_escrow_column": "wrapped_udk"
        },
        "admin_rbac": {
            "port_isolation": "unified_single_port_pfs_and_ed25519",
            "superadmin_governance": "M-of-N",
            "operational_tasks_and_decryption": "1-of-authorized-admin (superadmin supersedes all roles)",
            "decryption_velocity_circuit_breaker": true,
            "roles": roles_json
        },
        "service_rbac": {
            "header": "x-hw-service-id",
            "modes": ["query_only", "mutate_only", "query_and_mutate"],
            "default_e2ee_decryption": "disabled (0 grants/min unless explicitly opted in)",
            "service_roles": service_roles_json
        },
        "builtin_endpoints": [
            { "method": "GET", "path": "/schema/contract.json", "auth": "public" },
            { "method": "POST", "path": "/auth/v1/pki/handshake", "auth": "public" },
            { "method": "POST", "path": "/auth/v1/register", "auth": "dual_key_proof", "signed": true },
            { "method": "GET", "path": "/auth/v1/keys", "auth": "principal", "signed": true },
            { "method": "POST", "path": "/auth/v1/keys/add", "auth": "principal", "signed": true },
            { "method": "POST", "path": "/auth/v1/keys/revoke", "auth": "principal", "signed": true }
        ],
        "entities": entities,
        "streams": streams,
        "endpoints": endpoints,
    })
}

pub fn is_hws_type_compatible_with_json(ty: &HwsType, _v: &serde_json::Value) -> bool {
    !matches!(ty, HwsType::PubKey) || _v.is_string()
}
