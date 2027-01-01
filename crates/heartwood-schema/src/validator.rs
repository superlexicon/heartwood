use std::collections::BTreeMap;

use heartwood_sql::{SqlParamValue, SqlParams};
use uuid::Uuid;

use crate::ast::{HwsDefault, HwsError, HwsParamField, HwsType, HwsValidation};
use crate::e2ee::{canonical_e2ee_scope_id, validate_scoped_e2ee_envelope_str};
use crate::signing::decode_ed25519_pubkey_hex;

/// Validates incoming JSON request body strictly against an `.hws` endpoint's request schema:
/// - Rejects unknown keys (prevents mass assignment / over-posting).
/// - Enforces required vs. optional (`?`) fields and injects `@default(...)` values.
/// - Enforces runtime types and `@validate(email | len | range)` rules.
pub fn validate_request_json(
    fields: &[HwsParamField],
    raw_json: &serde_json::Value,
    hlc_ts: u64,
) -> Result<BTreeMap<String, serde_json::Value>, HwsError> {
    let obj = match raw_json {
        serde_json::Value::Null if fields.iter().all(|f| f.nullable || f.default.is_some()) => {
            serde_json::Map::new()
        }
        serde_json::Value::Object(m) => m.clone(),
        _ => {
            return Err(HwsError::RequestInvalid(
                "Request payload must be a JSON object".into(),
            ));
        }
    };

    // Strict allow-list prevents Mass Assignment / Over-Posting attacks!
    for key in obj.keys() {
        if !fields.iter().any(|f| f.name == *key) {
            return Err(HwsError::RequestInvalid(format!(
                "Unexpected field '{key}' is not permitted by endpoint request schema"
            )));
        }
    }

    let mut out = BTreeMap::new();
    for f in fields {
        let raw_opt = obj.get(&f.name);
        let val = match raw_opt {
            None | Some(serde_json::Value::Null) => {
                if let Some(ref def) = f.default {
                    materialize_default(def, hlc_ts)
                } else if f.nullable {
                    serde_json::Value::Null
                } else {
                    return Err(HwsError::RequestInvalid(format!(
                        "Missing required field '{}'",
                        f.name
                    )));
                }
            }
            Some(v) => v.clone(),
        };

        if !val.is_null() {
            validate_value_type_and_rules(&f.name, &f.ty, &f.validate, &val)?;
            if f.e2ee && f.ty == HwsType::Text {
                if let Some(s) = val.as_str() {
                    let expected_scope = canonical_e2ee_scope_id(&f.e2ee_decrypt_roles);
                    validate_scoped_e2ee_envelope_str(&f.name, expected_scope.as_deref(), s)?;
                }
            }
        }
        out.insert(f.name.clone(), val);
    }

    Ok(out)
}

fn materialize_default(def: &HwsDefault, hlc_ts: u64) -> serde_json::Value {
    match def {
        HwsDefault::UuidV7 => serde_json::Value::String(Uuid::now_v7().to_string()),
        HwsDefault::HlcNow => serde_json::json!(hlc_ts as i64),
        HwsDefault::Int(i) => serde_json::json!(*i as i64),
        HwsDefault::Bool(b) => serde_json::Value::Bool(*b),
        HwsDefault::Text(s) => serde_json::Value::String(s.clone()),
    }
}

pub fn validate_value_type_and_rules(
    name: &str,
    ty: &HwsType,
    rules: &[HwsValidation],
    val: &serde_json::Value,
) -> Result<(), HwsError> {
    match ty {
        HwsType::Uuid => {
            let s = val.as_str().ok_or_else(|| {
                HwsError::RequestInvalid(format!("Field '{name}' must be a UUID string"))
            })?;
            Uuid::parse_str(s).map_err(|_| {
                HwsError::RequestInvalid(format!("Field '{name}' is not a valid UUID: '{s}'"))
            })?;
        }
        HwsType::Text => {
            let s = val.as_str().ok_or_else(|| {
                HwsError::RequestInvalid(format!("Field '{name}' must be a string"))
            })?;
            for r in rules {
                match r {
                    HwsValidation::Email => {
                        let ok = s.contains('@')
                            && !s.starts_with('@')
                            && !s.ends_with('@')
                            && !s.contains(char::is_whitespace)
                            && s.split_once('@').is_some_and(|(_, dom)| dom.contains('.'));
                        if !ok {
                            return Err(HwsError::RequestInvalid(format!(
                                "Field '{name}' must be a valid email address"
                            )));
                        }
                    }
                    HwsValidation::Len { min, max } => {
                        let n = s.chars().count();
                        if n < *min || n > *max {
                            return Err(HwsError::RequestInvalid(format!(
                                "Field '{name}' length {n} violates range {min}..={max}"
                            )));
                        }
                    }
                    HwsValidation::Range { .. } => {}
                }
            }
        }
        HwsType::PubKey => {
            let s = val.as_str().ok_or_else(|| {
                HwsError::RequestInvalid(format!(
                    "Field '{name}' must be a 64-character hex Ed25519 public key"
                ))
            })?;
            decode_ed25519_pubkey_hex(s)
                .map_err(|e| HwsError::RequestInvalid(format!("Field '{name}': {e}")))?;
        }
        HwsType::BigInt | HwsType::Counter | HwsType::Timestamp | HwsType::Ledger { .. } => {
            let i = val
                .as_i64()
                .map(|x| x as i128)
                .or_else(|| val.as_u64().map(|x| x as i128))
                .or_else(|| val.as_str().and_then(|s| s.parse::<i128>().ok()))
                .ok_or_else(|| {
                    HwsError::RequestInvalid(format!("Field '{name}' must be an integer"))
                })?;
            for r in rules {
                if let HwsValidation::Range { min, max } = r {
                    if i < *min || i > *max {
                        return Err(HwsError::RequestInvalid(format!(
                            "Field '{name}' value {i} violates range {min}..={max}"
                        )));
                    }
                }
            }
        }
        HwsType::Double => {
            if !val.is_number() {
                return Err(HwsError::RequestInvalid(format!(
                    "Field '{name}' must be a number"
                )));
            }
        }
        HwsType::Bool => {
            if !val.is_boolean() {
                return Err(HwsError::RequestInvalid(format!(
                    "Field '{name}' must be a boolean"
                )));
            }
        }
        HwsType::Bytes | HwsType::Blob | HwsType::Json | HwsType::List(_) | HwsType::ProjectionRef(_) => {}
    }
    Ok(())
}

pub fn json_field_to_sql_param(ty: Option<&HwsType>, v: &serde_json::Value) -> SqlParamValue {
    if v.is_null() {
        return SqlParamValue::from(heartwood_btree::Value::Null);
    }
    match ty {
        Some(HwsType::Uuid) => {
            if let Some(u) = v.as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                return SqlParamValue::from(u);
            }
        }
        Some(HwsType::Ledger { .. }) => {
            if let Some(i) = v
                .as_i64()
                .map(|x| x as i128)
                .or_else(|| v.as_u64().map(|x| x as i128))
                .or_else(|| v.as_str().and_then(|s| s.parse::<i128>().ok()))
            {
                return SqlParamValue::from(i);
            }
        }
        Some(HwsType::BigInt | HwsType::Counter | HwsType::Timestamp) => {
            if let Some(i) = v.as_i64() {
                return SqlParamValue::from(i);
            }
        }
        Some(HwsType::Blob) => {
            if let Ok(manifest) =
                serde_json::from_value::<heartwood_btree::BlobManifestRef>(v.clone())
            {
                return SqlParamValue::from(manifest);
            }
        }
        _ => {}
    }
    SqlParamValue::from(heartwood_sql::json_to_sql_value(v))
}

/// Rewrites an `.hws` SQL template (`@req.foo`, `@principal.id`, `@principal.key_id`, `==`)
/// into Heartwood SQL with positional `$1, $2, ...` parameters and normalized SQL table names!
pub fn bind_hws_sql_template(
    template: &str,
    entity_table_map: &BTreeMap<String, String>,
    req_fields: &[HwsParamField],
    req_values: &BTreeMap<String, serde_json::Value>,
    principal_id: Option<&str>,
    key_id: Option<&str>,
) -> Result<(String, SqlParams), HwsError> {
    let mut params = SqlParams::new();
    let mut sql = String::with_capacity(template.len() + 32);
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let c = chars[i];
        if c == '\'' && !in_double {
            in_single = !in_single;
            sql.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            sql.push(c);
            i += 1;
            continue;
        }
        if in_single || in_double {
            sql.push(c);
            i += 1;
            continue;
        }

        // Convert IDL `==` equality to SQL `=`
        if c == '=' && chars.get(i + 1) == Some(&'=') {
            sql.push('=');
            i += 2;
            continue;
        }

        // Replace `@req.<field>`, `@principal.id`, `@principal.key_id`
        if c == '@' {
            let start = i + 1;
            let mut end = start;
            while end < chars.len()
                && (chars[end].is_ascii_alphanumeric() || chars[end] == '_' || chars[end] == '.')
            {
                end += 1;
            }
            let ident: String = chars[start..end].iter().collect();
            if let Some(req_field) = ident.strip_prefix("req.") {
                let val = req_values.get(req_field).ok_or_else(|| {
                    HwsError::Validation(format!("Unknown @req.{req_field} placeholder in SQL template"))
                })?;
                let ty = req_fields
                    .iter()
                    .find(|f| f.name == req_field)
                    .map(|f| &f.ty);
                let idx = params.positional.len() + 1;
                params.positional.push(json_field_to_sql_param(ty, val).0);
                sql.push_str(&format!("${idx}"));
                i = end;
                continue;
            } else if ident == "principal.id" || ident == "admin.id" {
                let pid = principal_id.ok_or_else(|| {
                    HwsError::Unauthorized(format!(
                        "Endpoint references @{ident} without authenticated caller"
                    ))
                })?;
                let idx = params.positional.len() + 1;
                let pv = if ident == "principal.id" {
                    if let Ok(u) = Uuid::parse_str(pid) {
                        SqlParamValue::from(u)
                    } else {
                        SqlParamValue::from(pid)
                    }
                } else {
                    SqlParamValue::from(pid)
                };
                params.positional.push(pv.0);
                sql.push_str(&format!("${idx}"));
                i = end;
                continue;
            } else if ident == "principal.key_id" {
                let kid = key_id.ok_or_else(|| {
                    HwsError::Unauthorized("Endpoint references @principal.key_id without authenticated key".into())
                })?;
                let idx = params.positional.len() + 1;
                params.positional.push(SqlParamValue::from(kid).0);
                sql.push_str(&format!("${idx}"));
                i = end;
                continue;
            }
        }

        // Rewrite PascalCase entity names (`Wallet`, `User`, `Organization`) to normalized SQL table names
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            let mut end = i + 1;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            let word: String = chars[start..end].iter().collect();
            let prev_is_dot = start > 0 && chars[start - 1] == '.';
            let next_is_dot = chars.get(end) == Some(&'.');
            if !prev_is_dot && !next_is_dot {
                if let Some(sql_name) = entity_table_map.get(&word.to_ascii_lowercase()) {
                    let prev_word = sql.split_whitespace().last().unwrap_or("").to_ascii_uppercase();
                    if matches!(
                        prev_word.as_str(),
                        "FROM" | "INTO" | "UPDATE" | "JOIN" | "TABLE"
                    ) {
                        sql.push_str(sql_name);
                        i = end;
                        continue;
                    }
                }
            }
            sql.push_str(&word);
            i = end;
            continue;
        }

        sql.push(c);
        i += 1;
    }

    Ok((sql, params))
}
