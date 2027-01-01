use crate::ast::{
    HttpMethod, HwsAtomicStmt, HwsAuth, HwsDefault, HwsEndpoint, HwsEndpointBody, HwsError,
    HwsField, HwsHistoryPolicy, HwsParamField, HwsProjection, HwsProjectionItem, HwsRole,
    HwsSchema, HwsServiceRole, HwsStream, HwsTable, HwsType, HwsValidation, ServiceAccessMode,
    to_snake_case,
};

pub fn parse_hws(src: &str) -> Result<HwsSchema, HwsError> {
    let mut p = HwsParser { src, pos: 0 };
    p.parse_schema()
}

struct HwsParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> HwsParser<'a> {
    fn parse_schema(&mut self) -> Result<HwsSchema, HwsError> {
        self.skip_ws_and_comments();
        let mut name = String::from("app");
        let mut version = 1u32;

        if self.peek_ident_eq("schema") {
            self.expect_ident("schema")?;
            name = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek_char() == Some('v') || self.peek_char() == Some('V') {
                self.pos += 1;
                version = self.parse_u64()? as u32;
            } else {
                version = self.parse_u64()? as u32;
            }
            self.expect_char(';')?;
        }

        let mut roles = Vec::new();
        let mut service_roles = Vec::new();
        let mut principals = Vec::new();
        let mut entities = Vec::new();
        let mut projections = Vec::new();
        let mut streams = Vec::new();
        let mut endpoints = Vec::new();

        loop {
            self.skip_ws_and_comments();
            if self.eof() {
                break;
            }
            let kw_pos = self.pos;
            let kw = self.parse_ident()?;
            match kw.as_str() {
                "role" => roles.push(self.parse_role()?),
                "service_role" => service_roles.push(self.parse_service_role()?),
                "principal" => principals.push(self.parse_table(true, false)?),
                "entity" => entities.push(self.parse_table(false, false)?),
                "timeseries" => entities.push(self.parse_table(false, true)?),
                "projection" => projections.push(self.parse_projection()?),
                "stream" => streams.push(self.parse_stream()?),
                "endpoint" => endpoints.push(self.parse_endpoint()?),
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        kw_pos,
                        format!("Expected role, service_role, principal, entity, timeseries, projection, stream, or endpoint; found '{other}'"),
                    ));
                }
            }
        }

        Ok(HwsSchema {
            name,
            version,
            roles,
            service_roles,
            principals,
            entities,
            projections,
            streams,
            endpoints,
        })
    }

    fn parse_role(&mut self) -> Result<HwsRole, HwsError> {
        let name = self.parse_ident()?.to_ascii_lowercase();
        let mut permissions = Vec::new();
        self.skip_ws_and_comments();
        if self.eat_char('{') {
            loop {
                self.skip_ws_and_comments();
                if self.eat_char('}') {
                    break;
                }
                let k_pos = self.pos;
                let k = self.parse_ident()?.to_ascii_lowercase();
                match k.as_str() {
                    "permissions" => {
                        self.expect_char(':')?;
                        self.expect_char('[')?;
                        loop {
                            self.skip_ws_and_comments();
                            if self.eat_char(']') {
                                break;
                            }
                            let perm = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                                self.parse_quoted_string()?
                            } else {
                                self.parse_ident()?
                            };
                            permissions.push(perm.trim().to_ascii_lowercase());
                            self.skip_ws_and_comments();
                            let _ = self.eat_char(',');
                        }
                    }
                    other => {
                        return Err(HwsError::parse_at(
                            self.src,
                            k_pos,
                            format!("Unexpected clause '{other}' inside role block (expected permissions: [...])"),
                        ));
                    }
                }
                self.skip_ws_and_comments();
                let _ = self.eat_char(';');
                let _ = self.eat_char(',');
            }
        }
        self.skip_ws_and_comments();
        let _ = self.eat_char(';');
        Ok(HwsRole { name, permissions })
    }

    fn parse_service_role(&mut self) -> Result<HwsServiceRole, HwsError> {
        let name_pos = self.pos;
        let name = self.parse_ident()?.to_ascii_lowercase();
        let mut mode_opt: Option<ServiceAccessMode> = None;
        let mut query_tables = Vec::new();
        let mut stream_tables = Vec::new();
        let mut permissions = Vec::new();

        self.expect_char('{')?;
        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            let k_pos = self.pos;
            let k = self.parse_ident()?.to_ascii_lowercase();
            self.expect_char(':')?;
            self.skip_ws_and_comments();
            match k.as_str() {
                "mode" | "access" => {
                    let m_pos = self.pos;
                    let m_raw = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                        self.parse_quoted_string()?
                    } else {
                        self.parse_ident()?
                    };
                    let Some(parsed_mode) = ServiceAccessMode::from_ident(&m_raw) else {
                        return Err(HwsError::parse_at(
                            self.src,
                            m_pos,
                            format!(
                                "Unknown service_role mode '{m_raw}' (expected query_only, mutate_only, or query_and_mutate)"
                            ),
                        ));
                    };
                    mode_opt = Some(parsed_mode);
                }
                "query_tables" | "read_tables" => {
                    self.expect_char('[')?;
                    loop {
                        self.skip_ws_and_comments();
                        if self.eat_char(']') {
                            break;
                        }
                        let t = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                            self.parse_quoted_string()?
                        } else if self.eat_char('*') {
                            "*".to_string()
                        } else {
                            self.parse_ident()?
                        };
                        query_tables.push(t.trim().to_string());
                        self.skip_ws_and_comments();
                        let _ = self.eat_char(',');
                    }
                }
                "stream_tables" | "changes" => {
                    self.expect_char('[')?;
                    loop {
                        self.skip_ws_and_comments();
                        if self.eat_char(']') {
                            break;
                        }
                        let t = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                            self.parse_quoted_string()?
                        } else if self.eat_char('*') {
                            "*".to_string()
                        } else {
                            self.parse_ident()?
                        };
                        stream_tables.push(t.trim().to_string());
                        self.skip_ws_and_comments();
                        let _ = self.eat_char(',');
                    }
                }
                "permissions" => {
                    self.expect_char('[')?;
                    loop {
                        self.skip_ws_and_comments();
                        if self.eat_char(']') {
                            break;
                        }
                        let perm = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                            self.parse_quoted_string()?
                        } else {
                            self.parse_ident()?
                        };
                        permissions.push(perm.trim().to_ascii_lowercase());
                        self.skip_ws_and_comments();
                        let _ = self.eat_char(',');
                    }
                }
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        k_pos,
                        format!(
                            "Unexpected clause '{other}' in service_role '{name}' (expected mode, query_tables, stream_tables, or permissions)"
                        ),
                    ));
                }
            }
            self.skip_ws_and_comments();
            let _ = self.eat_char(';');
            let _ = self.eat_char(',');
        }
        self.skip_ws_and_comments();
        let _ = self.eat_char(';');

        let Some(mode) = mode_opt else {
            return Err(HwsError::parse_at(
                self.src,
                name_pos,
                format!(
                    "service_role '{name}' must explicitly declare `mode: query_only | mutate_only | query_and_mutate`"
                ),
            ));
        };
        Ok(HwsServiceRole {
            name,
            mode,
            query_tables,
            stream_tables,
            permissions,
        })
    }

    fn parse_e2ee_optional_roles(&mut self) -> Result<Vec<String>, HwsError> {
        self.skip_ws_and_comments();
        if !self.eat_char('(') {
            return Ok(Vec::new());
        }
        let mut roles = Vec::new();
        self.skip_ws_and_comments();
        if self.eat_char(')') {
            return Ok(roles);
        }
        // Accept `@e2ee(decrypt_by: [kyc_admin, ...])`, `@e2ee(roles: [kyc_admin])`, or `@e2ee(kyc_admin)`
        let first_ident = self.parse_ident()?.to_ascii_lowercase();
        self.skip_ws_and_comments();
        if self.eat_char(':') {
            if !matches!(first_ident.as_str(), "decrypt_by" | "roles" | "role") {
                return Err(HwsError::parse_at(
                    self.src,
                    self.pos,
                    format!("Expected decrypt_by or roles in @e2ee(...), found '{first_ident}'"),
                ));
            }
            self.skip_ws_and_comments();
            if self.eat_char('[') {
                loop {
                    self.skip_ws_and_comments();
                    if self.eat_char(']') {
                        break;
                    }
                    roles.push(self.parse_ident()?.to_ascii_lowercase());
                    self.skip_ws_and_comments();
                    let _ = self.eat_char(',');
                }
            } else {
                roles.push(self.parse_ident()?.to_ascii_lowercase());
            }
            self.expect_char(')')?;
        } else {
            roles.push(first_ident);
            while self.eat_char(',') {
                self.skip_ws_and_comments();
                if self.peek_char() == Some(')') {
                    break;
                }
                roles.push(self.parse_ident()?.to_ascii_lowercase());
                self.skip_ws_and_comments();
            }
            self.expect_char(')')?;
        }
        Ok(roles)
    }

    fn parse_table(&mut self, is_principal: bool, is_timeseries: bool) -> Result<HwsTable, HwsError> {
        let name = self.parse_ident()?;
        self.skip_ws_and_comments();
        let sql_table_name = if self.peek_ident_eq("as") {
            self.expect_ident("as")?;
            self.parse_ident()?.to_ascii_lowercase()
        } else {
            to_snake_case(&name)
        };
        self.expect_char('{')?;
        let mut fields = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            fields.push(self.parse_field()?);
            self.skip_ws_and_comments();
            let _ = self.eat_char(',');
        }

        let mut retention = None;
        let history = if is_timeseries {
            self.skip_ws_and_comments();
            if self.peek_ident_eq("retention") {
                self.expect_ident("retention")?;
                self.expect_char(':')?;
                retention = Some(self.parse_duration_token()?);
            }
            None
        } else {
            self.parse_optional_history()?
        };
        self.skip_ws_and_comments();
        let _ = self.eat_char(';');

        Ok(HwsTable {
            name,
            sql_table_name,
            is_principal,
            is_timeseries,
            retention,
            fields,
            history,
        })
    }

    fn parse_field(&mut self) -> Result<HwsField, HwsError> {
        let name = self.parse_ident()?;
        self.expect_char(':')?;
        let (ty, nullable) = self.parse_type()?;
        let mut f = HwsField {
            name,
            ty,
            nullable,
            is_pk: false,
            default: None,
            unique: false,
            indexed: false,
            ref_target: None,
            owner_target: None,
            redacted: false,
            internal: false,
            e2ee: false,
            e2ee_decrypt_roles: Vec::new(),
            validate: Vec::new(),
        };

        loop {
            self.skip_ws_and_comments();
            if !self.eat_char('@') {
                break;
            }
            let attr_pos = self.pos;
            let attr = self.parse_ident()?;
            match attr.as_str() {
                "pk" => f.is_pk = true,
                "unique" => f.unique = true,
                "index" => f.indexed = true,
                "redacted" => f.redacted = true,
                "internal" => f.internal = true,
                "e2ee" => {
                    f.e2ee = true;
                    f.e2ee_decrypt_roles = self.parse_e2ee_optional_roles()?;
                }
                "default" => {
                    self.expect_char('(')?;
                    f.default = Some(self.parse_default_value()?);
                    self.expect_char(')')?;
                }
                "ref" => {
                    self.expect_char('(')?;
                    let target = self.parse_dotted_pair()?;
                    self.expect_char(')')?;
                    f.ref_target = Some(target);
                }
                "owner" => {
                    self.expect_char('(')?;
                    let target = self.parse_dotted_pair()?;
                    self.expect_char(')')?;
                    f.owner_target = Some(target);
                }
                "validate" => {
                    self.expect_char('(')?;
                    f.validate.push(self.parse_validation()?);
                    self.expect_char(')')?;
                }
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        attr_pos,
                        format!("Unknown field attribute '@{other}'"),
                    ));
                }
            }
        }
        Ok(f)
    }

    fn parse_param_field(&mut self) -> Result<HwsParamField, HwsError> {
        let name = self.parse_ident()?;
        self.expect_char(':')?;
        let (ty, nullable) = self.parse_type()?;
        let mut pf = HwsParamField {
            name,
            ty,
            nullable,
            default: None,
            e2ee: false,
            e2ee_decrypt_roles: Vec::new(),
            validate: Vec::new(),
        };
        loop {
            self.skip_ws_and_comments();
            if !self.eat_char('@') {
                break;
            }
            let attr_pos = self.pos;
            let attr = self.parse_ident()?;
            match attr.as_str() {
                "e2ee" => {
                    pf.e2ee = true;
                    pf.e2ee_decrypt_roles = self.parse_e2ee_optional_roles()?;
                }
                "default" => {
                    self.expect_char('(')?;
                    pf.default = Some(self.parse_default_value()?);
                    self.expect_char(')')?;
                }
                "validate" => {
                    self.expect_char('(')?;
                    pf.validate.push(self.parse_validation()?);
                    self.expect_char(')')?;
                }
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        attr_pos,
                        format!("Attribute '@{other}' is not allowed in request/response schemas"),
                    ));
                }
            }
        }
        Ok(pf)
    }

    fn parse_type(&mut self) -> Result<(HwsType, bool), HwsError> {
        self.skip_ws_and_comments();
        let ty_pos = self.pos;
        let raw = self.parse_ident()?;
        let upper = raw.to_ascii_uppercase();
        let ty = match upper.as_str() {
            "UUID" => HwsType::Uuid,
            "TEXT" | "STRING" => HwsType::Text,
            "BIGINT" | "INT" | "I64" => HwsType::BigInt,
            "COUNTER" => HwsType::Counter,
            "DOUBLE" | "FLOAT" | "F64" => HwsType::Double,
            "BOOL" | "BOOLEAN" => HwsType::Bool,
            "TIMESTAMP" => HwsType::Timestamp,
            "BYTES" => HwsType::Bytes,
            "BLOB" => HwsType::Blob,
            "JSON" => HwsType::Json,
            "PUBKEY" => HwsType::PubKey,
            "LEDGER" => {
                let mut min = None;
                let mut max = None;
                self.skip_ws_and_comments();
                if self.eat_char('(') {
                    loop {
                        self.skip_ws_and_comments();
                        if self.eat_char(')') {
                            break;
                        }
                        let k_pos = self.pos;
                        let k = self.parse_ident()?.to_ascii_lowercase();
                        self.expect_char(':')?;
                        let v = self.parse_i128()?;
                        match k.as_str() {
                            "min" => min = Some(v),
                            "max" => max = Some(v),
                            _ => {
                                return Err(HwsError::parse_at(
                                    self.src,
                                    k_pos,
                                    format!("Expected min or max in LEDGER(...), found '{k}'"),
                                ));
                            }
                        }
                        self.skip_ws_and_comments();
                        let _ = self.eat_char(',');
                    }
                }
                HwsType::Ledger { min, max }
            }
            "LIST" => {
                self.expect_char('<')?;
                let (inner, _) = self.parse_type()?;
                self.expect_char('>')?;
                HwsType::List(Box::new(inner))
            }
            _ if raw.chars().next().is_some_and(|c| c.is_ascii_uppercase()) => {
                let _ = ty_pos;
                HwsType::ProjectionRef(raw)
            }
            _ => {
                return Err(HwsError::parse_at(
                    self.src,
                    ty_pos,
                    format!("Unknown type '{raw}'"),
                ));
            }
        };
        self.skip_ws_and_comments();
        let nullable = self.eat_char('?');
        Ok((ty, nullable))
    }

    fn parse_default_value(&mut self) -> Result<HwsDefault, HwsError> {
        self.skip_ws_and_comments();
        if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
            return Ok(HwsDefault::Text(self.parse_quoted_string()?));
        }
        if self.peek_char().is_some_and(|c| c.is_ascii_digit() || c == '-') {
            return Ok(HwsDefault::Int(self.parse_i128()?));
        }
        let pos = self.pos;
        let id = self.parse_ident()?;
        match id.as_str() {
            "uuid_v7" => Ok(HwsDefault::UuidV7),
            "hlc_now" => Ok(HwsDefault::HlcNow),
            "true" => Ok(HwsDefault::Bool(true)),
            "false" => Ok(HwsDefault::Bool(false)),
            other => Err(HwsError::parse_at(
                self.src,
                pos,
                format!("Unsupported @default value '{other}'"),
            )),
        }
    }

    fn parse_validation(&mut self) -> Result<HwsValidation, HwsError> {
        self.skip_ws_and_comments();
        let pos = self.pos;
        let rule = self.parse_ident()?;
        match rule.as_str() {
            "email" => Ok(HwsValidation::Email),
            "len" => {
                self.expect_char(':')?;
                let min = self.parse_i128()? as usize;
                self.expect_str("..=")?;
                let max = self.parse_i128()? as usize;
                Ok(HwsValidation::Len { min, max })
            }
            "range" => {
                self.expect_char(':')?;
                let min = self.parse_i128()?;
                self.expect_str("..=")?;
                let max = self.parse_i128()?;
                Ok(HwsValidation::Range { min, max })
            }
            other => Err(HwsError::parse_at(
                self.src,
                pos,
                format!("Unknown @validate rule '{other}'"),
            )),
        }
    }

    fn parse_optional_history(&mut self) -> Result<Option<HwsHistoryPolicy>, HwsError> {
        self.skip_ws_and_comments();
        if !self.peek_ident_eq("with") {
            return Ok(None);
        }
        self.expect_ident("with")?;
        self.expect_ident("history")?;
        let mut policy = HwsHistoryPolicy {
            hot: None,
            archive: None,
            immutable: false,
        };
        self.skip_ws_and_comments();
        if self.eat_char('(') {
            loop {
                self.skip_ws_and_comments();
                if self.eat_char(')') {
                    break;
                }
                let k_pos = self.pos;
                let k = self.parse_ident()?.to_ascii_lowercase();
                self.expect_char(':')?;
                match k.as_str() {
                    "hot" => policy.hot = Some(self.parse_duration_token()?),
                    "archive" => {
                        policy.archive = Some(self.parse_duration_token()?);
                        self.skip_ws_and_comments();
                        if self.peek_ident_eq("immutable") {
                            self.expect_ident("immutable")?;
                            policy.immutable = true;
                        }
                    }
                    other => {
                        return Err(HwsError::parse_at(
                            self.src,
                            k_pos,
                            format!("Expected 'hot' or 'archive' inside history(...), found '{other}'"),
                        ));
                    }
                }
                self.skip_ws_and_comments();
                let _ = self.eat_char(',');
            }
        }
        Ok(Some(policy))
    }

    fn parse_duration_token(&mut self) -> Result<String, HwsError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(c) = self.peek_char() {
            if c.is_ascii_alphanumeric() || c == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = self.src[start..self.pos].trim().to_string();
        if s.is_empty() {
            return Err(HwsError::parse_at(self.src, start, "Expected duration (e.g. 90d, 7y)"));
        }
        Ok(s)
    }

    fn parse_projection(&mut self) -> Result<HwsProjection, HwsError> {
        let name = self.parse_ident()?;
        self.expect_ident("on")?;
        let on_entity = self.parse_ident()?;
        let items = self.parse_projection_block()?;
        self.skip_ws_and_comments();
        let _ = self.eat_char(';');
        Ok(HwsProjection {
            name,
            on_entity,
            items,
        })
    }

    fn parse_projection_block(&mut self) -> Result<Vec<HwsProjectionItem>, HwsError> {
        self.expect_char('{')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            let alias = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.eat_char(':') {
                let target_entity = self.parse_ident()?;
                self.skip_ws_and_comments();
                let fk_column = if self.eat_char('(') {
                    let fk = self.parse_ident()?;
                    self.expect_char(')')?;
                    Some(fk)
                } else {
                    None
                };
                let nested = self.parse_projection_block()?;
                items.push(HwsProjectionItem::Relation {
                    alias,
                    target_entity,
                    fk_column,
                    items: nested,
                });
            } else {
                items.push(HwsProjectionItem::Field(alias));
            }
            self.skip_ws_and_comments();
            let _ = self.eat_char(',');
        }
        Ok(items)
    }

    fn parse_stream(&mut self) -> Result<HwsStream, HwsError> {
        let name = self.parse_ident()?;
        self.expect_str("->")?;
        let projection = self.parse_ident()?;
        self.expect_ident("auth")?;
        self.expect_char(':')?;
        let auth = self.parse_auth()?;
        self.skip_ws_and_comments();
        let ack_required = if self.peek_ident_eq("ack") {
            self.expect_ident("ack")?;
            self.expect_char(':')?;
            let mode_pos = self.pos;
            let mode = self.parse_ident()?.to_ascii_lowercase();
            match mode.as_str() {
                "required" => true,
                "none" | "optional" => false,
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        mode_pos,
                        format!("Expected ack: required or ack: none, found '{other}'"),
                    ));
                }
            }
        } else {
            false
        };
        self.expect_ident("where")?;
        self.expect_char(':')?;
        let (entity, owner_col) = self.parse_dotted_pair()?;
        self.expect_str("==")?;
        self.expect_str("@principal.id")?;
        self.expect_char(';')?;
        Ok(HwsStream {
            name,
            projection,
            auth,
            ack_required,
            entity,
            owner_col,
        })
    }

    fn parse_endpoint(&mut self) -> Result<HwsEndpoint, HwsError> {
        let m_pos = self.pos;
        let m_str = self.parse_ident()?.to_ascii_uppercase();
        let method = match m_str.as_str() {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            other => {
                return Err(HwsError::parse_at(
                    self.src,
                    m_pos,
                    format!("Unsupported HTTP method '{other}'"),
                ));
            }
        };
        let path = self.parse_quoted_string()?;
        self.expect_char('{')?;

        let mut auth = HwsAuth::Principal;
        let mut request_fields = Vec::new();
        let mut response_fields = Vec::new();
        let mut body: Option<HwsEndpointBody> = None;

        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            let kw_pos = self.pos;
            let kw = self.parse_ident()?;
            match kw.as_str() {
                "auth" => {
                    self.expect_char(':')?;
                    auth = self.parse_auth()?;
                    self.skip_ws_and_comments();
                    let _ = self.eat_char(';');
                }
                "request" => {
                    request_fields = self.parse_param_block()?;
                }
                "response" => {
                    response_fields = self.parse_param_block()?;
                }
                "query" => {
                    self.expect_char(':')?;
                    let sql_template = self.read_until_char(';')?.trim().to_string();
                    self.expect_char(';')?;
                    body = Some(HwsEndpointBody::Query { sql_template });
                }
                "atomic" => {
                    let stmts = self.parse_atomic_block()?;
                    body = Some(HwsEndpointBody::Atomic { statements: stmts });
                }
                "handler" => {
                    self.expect_char(':')?;
                    self.expect_ident("rust")?;
                    self.expect_char('(')?;
                    let name = self.parse_quoted_string()?;
                    self.expect_char(')')?;
                    self.skip_ws_and_comments();
                    let _ = self.eat_char(';');
                    body = Some(HwsEndpointBody::RustHandler { name });
                }
                other => {
                    return Err(HwsError::parse_at(
                        self.src,
                        kw_pos,
                        format!("Unexpected clause '{other}' inside endpoint block"),
                    ));
                }
            }
        }

        let body = body.ok_or_else(|| {
            HwsError::Validation(format!(
                "Endpoint '{} {}' must define query:, atomic {{ ... }}, or handler: rust(...)",
                method.as_str(),
                path
            ))
        })?;

        Ok(HwsEndpoint {
            method,
            path,
            auth,
            request_fields,
            response_fields,
            body,
        })
    }

    fn parse_param_block(&mut self) -> Result<Vec<HwsParamField>, HwsError> {
        self.expect_char('{')?;
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            out.push(self.parse_param_field()?);
            self.skip_ws_and_comments();
            let _ = self.eat_char(',');
        }
        Ok(out)
    }

    fn parse_atomic_block(&mut self) -> Result<Vec<HwsAtomicStmt>, HwsError> {
        self.expect_char('{')?;
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.eat_char('}') {
                break;
            }
            if self.peek_ident_eq("assert") {
                self.expect_ident("assert")?;
                let raw = self.read_stmt_respecting_quotes_and_parens()?;
                self.expect_char(';')?;
                let (cond_part, err_part) = split_assert_else(&raw).ok_or_else(|| {
                    HwsError::parse_at(
                        self.src,
                        self.pos,
                        "Expected `else <status_code> \"<message>\"` in HWS assert statement",
                    )
                })?;
                let (status_code, message) = parse_assert_error_clause(err_part, self.src, self.pos)?;
                out.push(HwsAtomicStmt::Assert {
                    sql_condition: cond_part.trim().to_string(),
                    status_code,
                    message,
                });
            } else {
                let raw = self.read_stmt_respecting_quotes_and_parens()?;
                self.expect_char(';')?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    out.push(HwsAtomicStmt::Sql {
                        sql_template: trimmed.to_string(),
                    });
                }
            }
        }
        Ok(out)
    }

    fn parse_auth(&mut self) -> Result<HwsAuth, HwsError> {
        let pos = self.pos;
        let id = self.parse_ident()?.to_ascii_lowercase();
        match id.as_str() {
            "public" => Ok(HwsAuth::Public),
            "principal" => Ok(HwsAuth::Principal),
            mode_kw @ ("admin" | "service") => {
                let is_svc = mode_kw == "service";
                let mut any_roles = Vec::new();
                let mut required_permissions = Vec::new();
                self.skip_ws_and_comments();
                if self.eat_char('(') {
                    loop {
                        self.skip_ws_and_comments();
                        if self.eat_char(')') {
                            break;
                        }
                        let k_pos = self.pos;
                        let k = self.parse_ident()?.to_ascii_lowercase();
                        self.skip_ws_and_comments();
                        if self.eat_char(':') {
                            match k.as_str() {
                                "role" | "roles" | "any_role" => {
                                    self.skip_ws_and_comments();
                                    if self.eat_char('[') {
                                        loop {
                                            self.skip_ws_and_comments();
                                            if self.eat_char(']') {
                                                break;
                                            }
                                            any_roles.push(self.parse_ident()?.to_ascii_lowercase());
                                            self.skip_ws_and_comments();
                                            let _ = self.eat_char(',');
                                        }
                                    } else {
                                        any_roles.push(self.parse_ident()?.to_ascii_lowercase());
                                    }
                                }
                                "perm" | "perms" | "permission" | "permissions" => {
                                    self.skip_ws_and_comments();
                                    if self.eat_char('[') {
                                        loop {
                                            self.skip_ws_and_comments();
                                            if self.eat_char(']') {
                                                break;
                                            }
                                            let p = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                                                self.parse_quoted_string()?
                                            } else {
                                                self.parse_ident()?
                                            };
                                            required_permissions.push(p.trim().to_ascii_lowercase());
                                            self.skip_ws_and_comments();
                                            let _ = self.eat_char(',');
                                        }
                                    } else {
                                        let p = if self.peek_char() == Some('"') || self.peek_char() == Some('\'') {
                                            self.parse_quoted_string()?
                                        } else {
                                            self.parse_ident()?
                                        };
                                        required_permissions.push(p.trim().to_ascii_lowercase());
                                    }
                                }
                                other => {
                                    return Err(HwsError::parse_at(
                                        self.src,
                                        k_pos,
                                        format!("Expected role/roles or perm/perms in auth: admin(...), found '{other}'"),
                                    ));
                                }
                            }
                        } else {
                            // Shorthand `auth: admin(kyc_admin)`
                            any_roles.push(k);
                        }
                        self.skip_ws_and_comments();
                        let _ = self.eat_char(',');
                    }
                }
                if is_svc {
                    Ok(HwsAuth::Service {
                        any_roles,
                        required_permissions,
                    })
                } else {
                    Ok(HwsAuth::Admin {
                        any_roles,
                        required_permissions,
                    })
                }
            }
            other => Err(HwsError::parse_at(
                self.src,
                pos,
                format!("Expected auth mode public, principal, admin, or service; found '{other}'"),
            )),
        }
    }

    fn parse_dotted_pair(&mut self) -> Result<(String, String), HwsError> {
        let a = self.parse_ident()?;
        self.expect_char('.')?;
        let b = self.parse_ident()?;
        Ok((a, b))
    }

    fn parse_ident(&mut self) -> Result<String, HwsError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        let Some(first) = self.peek_char() else {
            return Err(HwsError::parse_at(self.src, self.pos, "Unexpected end of input"));
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Err(HwsError::parse_at(
                self.src,
                self.pos,
                format!("Expected identifier, found '{first}'"),
            ));
        }
        self.pos += first.len_utf8();
        while let Some(c) = self.peek_char() {
            if c.is_ascii_alphanumeric() || c == '_' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_quoted_string(&mut self) -> Result<String, HwsError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        let quote = self.peek_char().ok_or_else(|| {
            HwsError::parse_at(self.src, start, "Expected quoted string, found EOF")
        })?;
        if quote != '"' && quote != '\'' {
            return Err(HwsError::parse_at(
                self.src,
                start,
                format!("Expected quoted string, found '{quote}'"),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek_char() {
            self.pos += c.len_utf8();
            if c == '\\' {
                if let Some(esc) = self.peek_char() {
                    self.pos += esc.len_utf8();
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        other => out.push(other),
                    }
                }
            } else if c == quote {
                return Ok(out);
            } else {
                out.push(c);
            }
        }
        Err(HwsError::parse_at(self.src, start, "Unterminated quoted string"))
    }

    fn parse_u64(&mut self) -> Result<u64, HwsError> {
        let v = self.parse_i128()?;
        if v < 0 {
            return Err(HwsError::parse_at(self.src, self.pos, "Expected unsigned integer"));
        }
        Ok(v as u64)
    }

    fn parse_i128(&mut self) -> Result<i128, HwsError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        if self.peek_char() == Some('-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(c) = self.peek_char() {
            if c.is_ascii_digit() || c == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(HwsError::parse_at(self.src, start, "Expected integer literal"));
        }
        let clean: String = self.src[start..self.pos].chars().filter(|&c| c != '_').collect();
        clean
            .parse::<i128>()
            .map_err(|_| HwsError::parse_at(self.src, start, format!("Invalid integer '{clean}'")))
    }

    fn read_until_char(&mut self, stop: char) -> Result<String, HwsError> {
        let start = self.pos;
        let mut in_single = false;
        let mut in_double = false;
        while let Some(c) = self.peek_char() {
            if c == '\'' && !in_double {
                in_single = !in_single;
            } else if c == '"' && !in_single {
                in_double = !in_double;
            } else if c == stop && !in_single && !in_double {
                return Ok(self.src[start..self.pos].to_string());
            }
            self.pos += c.len_utf8();
        }
        Err(HwsError::parse_at(self.src, start, format!("Expected '{stop}' before EOF")))
    }

    fn read_stmt_respecting_quotes_and_parens(&mut self) -> Result<String, HwsError> {
        let start = self.pos;
        let mut in_single = false;
        let mut in_double = false;
        let mut depth = 0usize;
        while let Some(c) = self.peek_char() {
            if c == '\'' && !in_double {
                in_single = !in_single;
            } else if c == '"' && !in_single {
                in_double = !in_double;
            } else if !in_single && !in_double {
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth = depth.saturating_sub(1);
                } else if c == ';' && depth == 0 {
                    return Ok(self.src[start..self.pos].to_string());
                }
            }
            self.pos += c.len_utf8();
        }
        Err(HwsError::parse_at(self.src, start, "Expected ';' at end of atomic statement"))
    }

    fn skip_ws_and_comments(&mut self) {
        while !self.eof() {
            let rest = &self.src[self.pos..];
            if let Some(c) = rest.chars().next() {
                if c.is_whitespace() {
                    self.pos += c.len_utf8();
                    continue;
                }
            }
            if rest.starts_with("//") {
                if let Some(nl) = rest.find('\n') {
                    self.pos += nl + 1;
                } else {
                    self.pos = self.src.len();
                }
                continue;
            }
            if rest.starts_with("/*") {
                if let Some(end) = rest.find("*/") {
                    self.pos += end + 2;
                } else {
                    self.pos = self.src.len();
                }
                continue;
            }
            break;
        }
    }

    fn peek_ident_eq(&self, kw: &str) -> bool {
        let rest = &self.src[self.pos..];
        if !rest.starts_with(kw) {
            return false;
        }
        match rest[kw.len()..].chars().next() {
            Some(c) => !(c.is_ascii_alphanumeric() || c == '_'),
            None => true,
        }
    }

    fn expect_ident(&mut self, expected: &str) -> Result<(), HwsError> {
        let pos = self.pos;
        let got = self.parse_ident()?;
        if got != expected {
            return Err(HwsError::parse_at(
                self.src,
                pos,
                format!("Expected '{expected}', found '{got}'"),
            ));
        }
        Ok(())
    }

    fn expect_char(&mut self, ch: char) -> Result<(), HwsError> {
        self.skip_ws_and_comments();
        match self.peek_char() {
            Some(c) if c == ch => {
                self.pos += c.len_utf8();
                Ok(())
            }
            Some(c) => Err(HwsError::parse_at(
                self.src,
                self.pos,
                format!("Expected '{ch}', found '{c}'"),
            )),
            None => Err(HwsError::parse_at(
                self.src,
                self.pos,
                format!("Expected '{ch}', found EOF"),
            )),
        }
    }

    fn expect_str(&mut self, expected: &str) -> Result<(), HwsError> {
        self.skip_ws_and_comments();
        if self.src[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(HwsError::parse_at(
                self.src,
                self.pos,
                format!("Expected '{expected}'"),
            ))
        }
    }

    fn eat_char(&mut self, ch: char) -> bool {
        if self.peek_char() == Some(ch) {
            self.pos += ch.len_utf8();
            true
        } else {
            false
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn eof(&self) -> bool {
        self.pos >= self.src.len()
    }
}

fn split_assert_else(raw: &str) -> Option<(&str, &str)> {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && raw[i..].starts_with("else") {
                let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let after_ok = i + 4 == bytes.len() || !bytes[i + 4].is_ascii_alphanumeric();
                if before_ok && after_ok {
                    return Some((&raw[..i], &raw[i + 4..]));
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_assert_error_clause(err_part: &str, src: &str, offset: usize) -> Result<(u16, String), HwsError> {
    let trimmed = err_part.trim();
    let mut p = HwsParser { src: trimmed, pos: 0 };
    let code = p.parse_u64().map_err(|_| {
        HwsError::parse_at(src, offset, format!("Invalid HTTP status code in assert else: '{trimmed}'"))
    })? as u16;
    let msg = p.parse_quoted_string().map_err(|_| {
        HwsError::parse_at(src, offset, format!("Expected quoted message in assert else: '{trimmed}'"))
    })?;
    Ok((code, msg))
}
