//! Pure-Rust Async RethinkDB 2.4 (`V1_0` / SCRAM-SHA-256) Multi-Node Cluster Driver for Head-to-Head Benchmarking.

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

type HmacSha256 = Hmac<Sha256>;

const RETHINKDB_V1_0_MAGIC: u32 = 0x34c2_bdc3;

pub struct RethinkConn {
    stream: TcpStream,
    next_token: u64,
}

impl RethinkConn {
    /// Connects to a RethinkDB 2.4 node over TCP (`TCP_NODELAY` enabled) and completes SCRAM-SHA-256 auth.
    pub async fn connect(addr: &str, user: &str, password: &str) -> Result<Self> {
        let mut stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connect to RethinkDB at {addr}"))?;
        stream.set_nodelay(true)?;

        // Step 1: Send 4-byte V1_0 protocol magic
        stream.write_all(&RETHINKDB_V1_0_MAGIC.to_le_bytes()).await?;
        let greeting = read_cstring_json(&mut stream).await?;
        if greeting.get("success") != Some(&Value::Bool(true)) {
            bail!("RethinkDB greeting failed: {greeting}");
        }

        // Step 2: SCRAM-SHA-256 client-first-message
        let client_nonce = "rOprNGfwEbeRWgbNEkqO01234567";
        let client_first_bare = format!("n={user},r={client_nonce}");
        let msg1 = json!({
            "protocol_version": 0,
            "authentication_method": "SCRAM-SHA-256",
            "authentication": format!("n,,{client_first_bare}")
        });
        write_cstring_json(&mut stream, &msg1).await?;

        let challenge = read_cstring_json(&mut stream).await?;
        if challenge.get("success") != Some(&Value::Bool(true)) {
            bail!("RethinkDB auth challenge failed: {challenge}");
        }
        let server_first = challenge["authentication"]
            .as_str()
            .context("missing authentication field in server challenge")?;

        let mut combined_nonce = "";
        let mut salt_b64 = "";
        let mut iterations: u32 = 4096;
        for part in server_first.split(',') {
            if let Some(r) = part.strip_prefix("r=") {
                combined_nonce = r;
            } else if let Some(s) = part.strip_prefix("s=") {
                salt_b64 = s;
            } else if let Some(i) = part.strip_prefix("i=") {
                iterations = i.parse().unwrap_or(4096);
            }
        }
        if !combined_nonce.starts_with(client_nonce) {
            bail!("Server SCRAM nonce mismatch: {combined_nonce}");
        }

        let salt = b64_decode(salt_b64)?;
        let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
        let client_key = hmac_sha256(&salted_pw, b"Client Key");
        let stored_key = Sha256::digest(&client_key);

        let client_final_without_proof = format!("c=biws,r={combined_nonce}");
        let auth_message =
            format!("{client_first_bare},{server_first},{client_final_without_proof}");
        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_sig[i];
        }
        let proof_b64 = b64_encode(&proof);

        let msg2 = json!({
            "authentication": format!("{client_final_without_proof},p={proof_b64}")
        });
        write_cstring_json(&mut stream, &msg2).await?;

        let final_resp = read_cstring_json(&mut stream).await?;
        if final_resp.get("success") != Some(&Value::Bool(true)) {
            bail!("RethinkDB SCRAM final step failed: {final_resp}");
        }

        Ok(Self {
            stream,
            next_token: 1,
        })
    }

    /// Runs a ReQL `[1, term, opts]` command, automatically draining multi-chunk `SUCCESS_PARTIAL` (`t=3`) cursors.
    pub async fn run_query(&mut self, term: Value, opts: Value) -> Result<Value> {
        let token = self.next_token;
        self.next_token += 1;
        let query = json!([1, term, opts]);
        self.send_frame(token, &query).await?;
        let (resp_tok, mut resp) = self.recv_frame().await?;
        if resp_tok != token {
            bail!("Unexpected RethinkDB token {resp_tok} (expected {token})");
        }
        let mut t = resp["t"].as_i64().unwrap_or(0);
        if t >= 16 {
            bail!("ReQL error (t={t}): {resp}");
        }
        if t == 3 {
            // Drain remaining cursor batches via CONTINUE (`[2]`)
            let mut all_items = resp["r"].as_array().cloned().unwrap_or_default();
            while t == 3 {
                self.send_frame(token, &json!([2])).await?;
                let (ctok, next_resp) = self.recv_frame().await?;
                if ctok != token {
                    bail!("Mismatched CONTINUE token {ctok}");
                }
                t = next_resp["t"].as_i64().unwrap_or(0);
                if t >= 16 {
                    bail!("ReQL cursor error (t={t}): {next_resp}");
                }
                if let Some(arr) = next_resp["r"].as_array() {
                    all_items.extend(arr.iter().cloned());
                }
            }
            resp["t"] = json!(2);
            resp["r"] = Value::Array(all_items);
        }
        Ok(resp)
    }

    /// Returns the number of live servers registered in `rethinkdb.server_status`.
    pub async fn cluster_server_count(&mut self) -> Result<usize> {
        let term = json!([43, [[15, [[14, ["rethinkdb"]], "server_status"]]]]);
        let resp = self
            .run_query(term, json!({}))
            .await
            .context("cluster_server_count")?;
        Ok(resp["r"][0].as_u64().unwrap_or(0) as usize)
    }

    /// Inserts a single JSON document into `db.table` with configurable `durability` (`"hard"` or `"soft"`).
    pub async fn insert_doc(
        &mut self,
        db: &str,
        table: &str,
        doc: Value,
        durability: &str,
    ) -> Result<()> {
        let term = json!([56, [[15, [[14, [db]], table]], doc], {"durability": durability}]);
        let resp = self.run_query(term, json!({})).await?;
        if let Some(errs) = resp["r"][0]["errors"].as_u64() {
            if errs > 0 {
                bail!("RethinkDB insert reported errors: {resp}");
            }
        }
        Ok(())
    }

    /// Batch-inserts multiple JSON documents (`MAKE_ARRAY = 2`) into `db.table`.
    pub async fn insert_batch(
        &mut self,
        db: &str,
        table: &str,
        docs: Vec<Value>,
        durability: &str,
    ) -> Result<()> {
        let term = json!([
            56,
            [[15, [[14, [db]], table]], [2, docs]],
            {"durability": durability}
        ]);
        let resp = self.run_query(term, json!({})).await?;
        if let Some(errs) = resp["r"][0]["errors"].as_u64() {
            if errs > 0 {
                bail!("RethinkDB batch insert reported errors: {resp}");
            }
        }
        Ok(())
    }

    /// Atomically increments `balance` on a single wallet document via ReQL server-side lambda
    /// (`r.table(wallets).get(id).update(lambda r: {"balance": r["balance"] + delta}, {durability: "hard"})`)
    /// and appends an audit document to `wallets_history`.
    pub async fn credit_wallet_and_log(
        &mut self,
        db: &str,
        wallet_id: &str,
        hist_id: &str,
        delta: i64,
        durability: &str,
    ) -> Result<()> {
        let update_term = json!([
            53,
            [
                [16, [[15, [[14, [db]], "wallets"]], wallet_id]],
                [
                    69,
                    [
                        [2, [1]],
                        {
                            "balance": [
                                24,
                                [
                                    [31, [[10, [1]], "balance"]],
                                    delta
                                ]
                            ]
                        }
                    ]
                ]
            ],
            {"durability": durability}
        ]);
        let resp = self
            .run_query(update_term, json!({}))
            .await
            .context("credit_wallet_and_log UPDATE")?;
        if resp["r"][0]["errors"].as_u64().unwrap_or(0) > 0 {
            bail!("RethinkDB wallet credit failed: {resp}");
        }

        self.insert_doc(
            db,
            "wallets_history",
            json!({
                "id": hist_id,
                "entity_id": wallet_id,
                "op": if delta >= 0 { "CREDIT" } else { "DEBIT" },
                "balance_delta": delta
            }),
            durability,
        )
        .await
    }

    /// Primary-key point lookup: `r.db(db).table(table).get(id)`.
    pub async fn get_by_pk(&mut self, db: &str, table: &str, id: &str) -> Result<bool> {
        let term = json!([16, [[15, [[14, [db]], table]], id]]);
        let resp = self.run_query(term, json!({})).await.context("get_by_pk")?;
        Ok(resp["r"][0].is_object())
    }

    /// Secondary-index lookup: `r.db(db).table(table).get_all(key, {index: idx})`.
    pub async fn get_by_index(
        &mut self,
        db: &str,
        table: &str,
        index: &str,
        key: &str,
    ) -> Result<usize> {
        let term = json!([78, [[15, [[14, [db]], table]], key], {"index": index}]);
        let resp = self
            .run_query(term, json!({}))
            .await
            .context("get_by_index")?;
        Ok(resp["r"].as_array().map_or(0, Vec::len))
    }

    /// Normalized 2-table point join: `r.table(left).get_all(id).eq_join(fk, r.table(right)).zip()`.
    pub async fn eq_join_by_pk(
        &mut self,
        db: &str,
        left_table: &str,
        id: &str,
        fk_field: &str,
        right_table: &str,
    ) -> Result<usize> {
        let left_seq = json!([78, [[15, [[14, [db]], left_table]], id]]);
        let right_tbl = json!([15, [[14, [db]], right_table]]);
        let joined = json!([72, [[50, [left_seq, fk_field, right_tbl]]]]);
        let resp = self
            .run_query(joined, json!({}))
            .await
            .context("eq_join_by_pk")?;
        Ok(resp["r"].as_array().map_or(0, Vec::len))
    }

    /// Filtered count over secondary index: `r.table(table).get_all(key, {index: idx}).count()`.
    pub async fn count_by_index(
        &mut self,
        db: &str,
        table: &str,
        index: &str,
        key: &str,
    ) -> Result<i64> {
        let term = json!([
            43,
            [[78, [[15, [[14, [db]], table]], key], {"index": index}]]
        ]);
        let resp = self
            .run_query(term, json!({}))
            .await
            .context("count_by_index")?;
        Ok(resp["r"][0].as_i64().unwrap_or(0))
    }

    /// Audit sum over secondary index: `r.table(table).get_all(key, {index: idx}).sum(field)`.
    pub async fn sum_by_index(
        &mut self,
        db: &str,
        table: &str,
        index: &str,
        key: &str,
        field: &str,
    ) -> Result<i64> {
        let term = json!([
            145,
            [[78, [[15, [[14, [db]], table]], key], {"index": index}], field]
        ]);
        let resp = self
            .run_query(term, json!({}))
            .await
            .context("sum_by_index")?;
        Ok(resp["r"][0].as_i64().unwrap_or(0))
    }

    /// Opens a live `.changes({include_states: true})` stream on `db.table`, waits until RethinkDB
    /// emits `{"state": "ready"}`, immediately arms `CONTINUE` (`[2]`), and spawns a low-latency background
    /// reader returning every change notification document as soon as it arrives over TCP!
    pub async fn subscribe_changes(
        mut self,
        db: &str,
        table: &str,
    ) -> Result<mpsc::UnboundedReceiver<Value>> {
        let token = self.next_token;
        self.next_token += 1;
        let term = json!([
            152,
            [[15, [[14, [db]], table]]],
            {"include_states": true}
        ]);
        let start_frame = json!([1, term, {}]);
        self.send_frame(token, &start_frame).await?;

        loop {
            let (rtok, resp) = self.recv_frame().await?;
            if rtok != token {
                bail!("Mismatched changefeed token {rtok}");
            }
            let t = resp["t"].as_i64().unwrap_or(0);
            if t >= 16 {
                bail!("ReQL changefeed start error: {resp}");
            }
            let mut saw_ready = false;
            if let Some(arr) = resp["r"].as_array() {
                for item in arr {
                    if item.get("state").and_then(Value::as_str) == Some("ready") {
                        saw_ready = true;
                    }
                }
            }
            self.send_frame(token, &json!([2])).await?;
            if saw_ready {
                break;
            }
        }

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let _ = self.send_frame(token, &json!([2])).await;
            loop {
                match self.recv_frame().await {
                    Ok((_tok, resp)) => {
                        let t = resp["t"].as_i64().unwrap_or(0);
                        if t == 3 {
                            let _ = self.send_frame(token, &json!([2])).await;
                        }
                        if let Some(arr) = resp["r"].as_array() {
                            for item in arr {
                                if item.get("state").is_some() {
                                    continue;
                                }
                                if tx.send(item.clone()).is_err() {
                                    return;
                                }
                            }
                        }
                        if t != 3 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(rx)
    }

    async fn send_frame(&mut self, token: u64, payload: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(payload)?;
        let mut buf = Vec::with_capacity(12 + bytes.len());
        buf.extend_from_slice(&token.to_le_bytes());
        buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&bytes);
        self.stream.write_all(&buf).await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<(u64, Value)> {
        let mut hdr = [0u8; 12];
        self.stream.read_exact(&mut hdr).await?;
        let token = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).await?;
        let val: Value = serde_json::from_slice(&body)?;
        Ok((token, val))
    }
}

pub async fn reset_rethink_db(addr: &str, db: &str) -> Result<()> {
    let mut conn = RethinkConn::connect(addr, "admin", "").await?;
    let _ = conn.run_query(json!([58, [db]]), json!({})).await;
    conn.run_query(json!([57, [db]]), json!({})).await?;
    Ok(())
}

/// Creates a `replicas`-replicated table with `write_acks` (`"majority"`), secondary indexes, and waits for all replicas.
pub async fn create_rethink_cluster_table(
    addr: &str,
    db: &str,
    table: &str,
    replicas: usize,
    write_acks: &str,
    secondary_indexes: &[&str],
) -> Result<()> {
    let mut conn = RethinkConn::connect(addr, "admin", "").await?;
    conn.run_query(
        json!([
            60,
            [[14, [db]], table],
            {"replicas": replicas}
        ]),
        json!({}),
    )
    .await
    .context("TABLE_CREATE")?;

    // Set `write_acks` (`"majority"`) on `table.config()` (CONFIG=174, UPDATE=53)
    conn.run_query(
        json!([
            53,
            [[174, [[15, [[14, [db]], table]]]], {"write_acks": write_acks}]
        ]),
        json!({}),
    )
    .await
    .context("CONFIG UPDATE write_acks")?;

    for idx_name in secondary_indexes {
        conn.run_query(
            json!([75, [[15, [[14, [db]], table]], idx_name]]),
            json!({}),
        )
        .await
        .context("INDEX_CREATE")?;
    }
    if !secondary_indexes.is_empty() {
        // INDEX_WAIT = 140 (waits for all secondary indexes on `table`)
        conn.run_query(
            json!([140, [[15, [[14, [db]], table]]]]),
            json!({}),
        )
        .await
        .context("INDEX_WAIT")?;
    }

    conn.run_query(
        json!([177, [[15, [[14, [db]], table]]], {"wait_for": "all_replicas_ready"}]),
        json!({}),
    )
    .await
    .context("TABLE WAIT")?;
    Ok(())
}

async fn write_cstring_json(stream: &mut TcpStream, v: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(v)?;
    bytes.push(0);
    stream.write_all(&bytes).await?;
    Ok(())
}

async fn read_cstring_json(stream: &mut TcpStream) -> Result<Value> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            break;
        }
        buf.push(b);
    }
    Ok(serde_json::from_slice(&buf)?)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_CHARS[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_CHARS[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk.len() > 2 {
            let v2 = b64_val(chunk[2])?;
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            if chunk.len() > 3 {
                let v3 = b64_val(chunk[3])?;
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn b64_val(c: u8) -> Result<u8> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => bail!("Invalid base64 byte: {c}"),
    }
}
