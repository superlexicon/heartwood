use std::collections::BTreeMap;

pub use heartwood_sql::ServiceAccessMode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HwsError {
    #[error("HWS parse error at line {line}, col {col}: {message}\n  {snippet}")]
    Parse {
        line: usize,
        col: usize,
        message: String,
        snippet: String,
    },
    #[error("HWS schema validation error: {0}")]
    Validation(String),
    #[error("Request validation error: {0}")]
    RequestInvalid(String),
    #[error("Unauthorized signed request: {0}")]
    Unauthorized(String),
    #[error("Unknown HWS endpoint '{0}'")]
    UnknownEndpoint(String),
    #[error("Unknown HWS stream '{0}'")]
    UnknownStream(String),
    #[error("Unknown HWS projection '{0}'")]
    UnknownProjection(String),
}

impl HwsError {
    pub fn parse_at(src: &str, offset: usize, message: impl Into<String>) -> Self {
        let mut line = 1usize;
        let mut col = 1usize;
        for (idx, ch) in src.char_indices() {
            if idx >= offset {
                break;
            }
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        let line_text = src.lines().nth(line.saturating_sub(1)).unwrap_or("");
        let caret = " ".repeat(col.saturating_sub(1));
        Self::Parse {
            line,
            col,
            message: message.into(),
            snippet: format!("{line_text}\n  {caret}^"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsRole {
    pub name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

/// Non-human machine Side-App role (`service_role <name> { mode: ..., ... }`) strictly separated
/// from human end-user `principal`s and human operational `role`s / `superadmin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsServiceRole {
    pub name: String,
    pub mode: ServiceAccessMode,
    #[serde(default)]
    pub query_tables: Vec<String>,
    #[serde(default)]
    pub stream_tables: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsSchema {
    pub name: String,
    pub version: u32,
    #[serde(default)]
    pub roles: Vec<HwsRole>,
    #[serde(default)]
    pub service_roles: Vec<HwsServiceRole>,
    pub principals: Vec<HwsTable>,
    pub entities: Vec<HwsTable>,
    pub projections: Vec<HwsProjection>,
    pub streams: Vec<HwsStream>,
    pub endpoints: Vec<HwsEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsTable {
    pub name: String,
    pub sql_table_name: String,
    pub is_principal: bool,
    #[serde(default)]
    pub is_timeseries: bool,
    #[serde(default)]
    pub retention: Option<String>,
    pub fields: Vec<HwsField>,
    pub history: Option<HwsHistoryPolicy>,
}

impl HwsTable {
    pub fn field(&self, name: &str) -> Option<&HwsField> {
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    pub fn pk_field(&self) -> Option<&HwsField> {
        self.fields.iter().find(|f| f.is_pk)
    }

    pub fn pubkey_field(&self) -> Option<&HwsField> {
        self.fields.iter().find(|f| matches!(f.ty, HwsType::PubKey))
    }

    pub fn owner_field(&self) -> Option<&HwsField> {
        self.fields.iter().find(|f| f.owner_target.is_some())
    }

    pub fn keys_sql_table_name(&self) -> String {
        format!("{}_keys", self.sql_table_name)
    }

    pub fn hidden_column_names(&self) -> Vec<String> {
        self.fields
            .iter()
            .filter(|f| f.redacted || f.internal)
            .map(|f| f.name.clone())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsHistoryPolicy {
    pub hot: Option<String>,
    pub archive: Option<String>,
    pub immutable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsType {
    Uuid,
    Text,
    BigInt,
    Counter,
    Ledger {
        min: Option<i128>,
        max: Option<i128>,
    },
    Double,
    Bool,
    Timestamp,
    Bytes,
    Blob,
    Json,
    PubKey,
    /// Used in endpoint response schemas (e.g. `list<WalletDoc>` or `WalletDoc`).
    List(Box<HwsType>),
    ProjectionRef(String),
}

impl HwsType {
    pub fn to_sql_type(&self) -> Option<String> {
        match self {
            Self::Uuid => Some("UUID".into()),
            Self::Text | Self::PubKey => Some("TEXT".into()),
            Self::BigInt => Some("BIGINT".into()),
            Self::Counter => Some("COUNTER".into()),
            Self::Ledger { min, max } => {
                let mut parts = Vec::new();
                if let Some(m) = min {
                    parts.push(format!("MIN {m}"));
                }
                if let Some(m) = max {
                    parts.push(format!("MAX {m}"));
                }
                if parts.is_empty() {
                    Some("LEDGER".into())
                } else {
                    Some(format!("LEDGER({})", parts.join(", ")))
                }
            }
            Self::Double => Some("DOUBLE".into()),
            Self::Bool => Some("BOOL".into()),
            Self::Timestamp => Some("TIMESTAMP".into()),
            Self::Bytes => Some("BYTES".into()),
            Self::Blob => Some("BLOB".into()),
            Self::Json => Some("JSON".into()),
            Self::List(_) | Self::ProjectionRef(_) => None,
        }
    }

    pub fn contract_label(&self) -> String {
        match self {
            Self::Uuid => "uuid".into(),
            Self::Text => "text".into(),
            Self::BigInt => "bigint".into(),
            Self::Counter => "counter".into(),
            Self::Ledger { .. } => "ledger".into(),
            Self::Double => "double".into(),
            Self::Bool => "bool".into(),
            Self::Timestamp => "timestamp".into(),
            Self::Bytes => "bytes".into(),
            Self::Blob => "blob".into(),
            Self::Json => "json".into(),
            Self::PubKey => "ed25519_pubkey_hex".into(),
            Self::List(inner) => format!("list<{}>", inner.contract_label()),
            Self::ProjectionRef(name) => name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsDefault {
    UuidV7,
    HlcNow,
    Int(i128),
    Bool(bool),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsValidation {
    Email,
    Len { min: usize, max: usize },
    Range { min: i128, max: i128 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsField {
    pub name: String,
    pub ty: HwsType,
    pub nullable: bool,
    pub is_pk: bool,
    pub default: Option<HwsDefault>,
    pub unique: bool,
    pub indexed: bool,
    pub ref_target: Option<(String, String)>,
    pub owner_target: Option<(String, String)>,
    pub redacted: bool,
    pub internal: bool,
    #[serde(default)]
    pub e2ee: bool,
    #[serde(default)]
    pub e2ee_decrypt_roles: Vec<String>,
    pub validate: Vec<HwsValidation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsProjection {
    pub name: String,
    pub on_entity: String,
    pub items: Vec<HwsProjectionItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsProjectionItem {
    Field(String),
    Relation {
        alias: String,
        target_entity: String,
        fk_column: Option<String>,
        items: Vec<HwsProjectionItem>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsAuth {
    Public,
    Principal,
    Admin {
        #[serde(default)]
        any_roles: Vec<String>,
        #[serde(default)]
        required_permissions: Vec<String>,
    },
    Service {
        #[serde(default)]
        any_roles: Vec<String>,
        #[serde(default)]
        required_permissions: Vec<String>,
    },
}

impl HwsAuth {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Principal => "principal",
            Self::Admin { .. } => "admin",
            Self::Service { .. } => "service",
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin { .. })
    }

    pub fn is_service(&self) -> bool {
        matches!(self, Self::Service { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsStream {
    pub name: String,
    pub projection: String,
    pub auth: HwsAuth,
    #[serde(default)]
    pub ack_required: bool,
    pub entity: String,
    pub owner_col: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsParamField {
    pub name: String,
    pub ty: HwsType,
    pub nullable: bool,
    pub default: Option<HwsDefault>,
    #[serde(default)]
    pub e2ee: bool,
    #[serde(default)]
    pub e2ee_decrypt_roles: Vec<String>,
    pub validate: Vec<HwsValidation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwsEndpoint {
    pub method: HttpMethod,
    pub path: String,
    pub auth: HwsAuth,
    pub request_fields: Vec<HwsParamField>,
    pub response_fields: Vec<HwsParamField>,
    pub body: HwsEndpointBody,
}

impl HwsEndpoint {
    pub fn endpoint_id(&self) -> String {
        format!("{} {}", self.method.as_str(), self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsEndpointBody {
    Query { sql_template: String },
    Atomic { statements: Vec<HwsAtomicStmt> },
    RustHandler { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HwsAtomicStmt {
    Assert {
        sql_condition: String,
        status_code: u16,
        message: String,
    },
    Sql {
        sql_template: String,
    },
}

/// Fully validated, compiled `.hws` schema ready for Heartwood DDL bootstrap,
/// runtime request validation, pass-through `Ed25519` mutation execution, and
/// `O(1)` per-principal projection streaming.
#[derive(Debug, Clone)]
pub struct HwsCompiledSchema {
    pub schema: HwsSchema,
    pub ddl_sql: String,
    pub primary_principal: Option<HwsTable>,
    pub role_by_name: BTreeMap<String, HwsRole>,
    pub service_role_by_name: BTreeMap<String, HwsServiceRole>,
    pub entity_by_name: BTreeMap<String, HwsTable>,
    pub entity_by_sql_name: BTreeMap<String, HwsTable>,
    pub projection_by_name: BTreeMap<String, HwsProjection>,
    pub stream_by_name: BTreeMap<String, HwsStream>,
    pub endpoint_by_id: BTreeMap<String, HwsEndpoint>,
    pub owner_columns_by_sql_table: BTreeMap<String, String>,
    pub hidden_columns_by_sql_table: BTreeMap<String, Vec<String>>,
    pub e2ee_columns_by_sql_table: BTreeMap<String, Vec<String>>,
    pub scoped_e2ee_columns_by_sql_table: BTreeMap<String, BTreeMap<String, String>>,
    pub required_e2ee_scopes: BTreeMap<String, Vec<String>>,
    pub has_e2ee_fields: bool,
    pub contract_json: serde_json::Value,
}

pub fn to_snake_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let chars: Vec<char> = input.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower) {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}
