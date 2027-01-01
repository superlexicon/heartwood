//! Stateless Multi-Node Load-Balanced PFS (`X25519` + `Ed25519` + `ChaCha20-Poly1305`) Transport
//! with Automatic Cross-Provider Failover and Sticky Causal `x-hw-min-lsn` Watermark Tracking.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dashmap::DashMap;
use heartwood_bft::{AutoscaleLeaseCert, PeerNode, QuorumPolicy, RollbackMultisigPolicy};
use parking_lot::RwLock;
use reqwest::Method;
use ring::agreement::{
    EphemeralPrivateKey, UnparsedPublicKey as X25519PeerKey, X25519, agree_ephemeral,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey as Ed25519Verifier};
use serde::{Deserialize, Serialize};

use crate::vault::wipe_bytes;

pub const HDR_ENVELOPE_TICKET: &str = "x-hw-envelope-ticket";
pub const HDR_ENVELOPE_NONCE: &str = "x-hw-envelope-nonce";
pub const HDR_ENVELOPE_AUTH: &str = "x-hw-envelope-auth";
pub const HDR_ENC_QUERY: &str = "x-hw-enc-query";
pub const HDR_ENVELOPE_SSE: &str = "x-hw-envelope-sse";
pub const HDR_POW_CHALLENGE: &str = "x-hw-pow-challenge";
pub const HDR_POW_SOLUTION: &str = "x-hw-pow-solution";
const BFT_NODE_SIGN_DOMAIN: &[u8] = b"HEARTWOOD-MYSTICETI-BFT-V3:";
const MAX_CLIENT_POW_BITS: u8 = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub client_ephemeral_pubkey_hex: String,
    pub client_nonce: String,
    #[serde(default)]
    pub pin_to_responder_node: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResponse {
    pub platform: String,
    pub session_id: String,
    pub server_ephemeral_pubkey_hex: String,
    pub expires_at_ms: u64,
    pub session_ticket_hex: String,
    pub node_id: u64,
    pub node_ed25519_pubkey_hex: String,
    pub node_x509_blake3_hex: String,
    pub node_signature_hex: String,
}

pub struct PfsSessionKeys {
    pub session_id: String,
    pub session_ticket_hex: String,
    pub expires_at_ms: u64,
    pub handshake_node_id: u64,
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    seq: AtomicU64,
}

impl Drop for PfsSessionKeys {
    fn drop(&mut self) {
        wipe_bytes(&mut self.c2s_key);
        wipe_bytes(&mut self.s2c_key);
    }
}

impl PfsSessionKeys {
    fn next_nonce(&self) -> Result<[u8; 12], String> {
        let rng = SystemRandom::new();
        let mut prefix = [0u8; 4];
        rng.fill(&mut prefix)
            .map_err(|_| "CSPRNG failure".to_string())?;
        let s = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&prefix);
        n[4..12].copy_from_slice(&s.to_le_bytes());
        Ok(n)
    }

    pub fn encrypt_request(
        &self,
        method: &str,
        path: &str,
        query_opt: Option<&str>,
        plaintext_body: &[u8],
    ) -> Result<
        (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Vec<u8>,
        ),
        String,
    > {
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.c2s_key));
        let enc_q = if let Some(q) = query_opt.filter(|s| !s.is_empty()) {
            let qn = self.next_nonce()?;
            let q_aad = format!("HW_ENC_QUERY_V1:{}:{method}:{path}", self.session_id);
            let q_ct = aead
                .encrypt(
                    Nonce::from_slice(&qn),
                    Payload {
                        msg: q.as_bytes(),
                        aad: q_aad.as_bytes(),
                    },
                )
                .map_err(|_| "Query AEAD encrypt failed".to_string())?;
            Some(format!("{}:{}", hex::encode(qn), hex::encode(q_ct)))
        } else {
            None
        };

        let (nonce_hex, empty_auth_hex, ct_body) = if plaintext_body.is_empty() {
            let an = self.next_nonce()?;
            let aad = format!("HW_ENC_REQ_V1:{}:{method}:{path}", self.session_id);
            let tag = aead
                .encrypt(
                    Nonce::from_slice(&an),
                    Payload {
                        msg: b"",
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| "Empty-body AEAD auth failed".to_string())?;
            (
                None,
                Some(format!("{}:{}", hex::encode(an), hex::encode(tag))),
                Vec::new(),
            )
        } else {
            let n = self.next_nonce()?;
            let aad = format!("HW_ENC_REQ_V1:{}:{method}:{path}", self.session_id);
            let ct = aead
                .encrypt(
                    Nonce::from_slice(&n),
                    Payload {
                        msg: plaintext_body,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| "Request body AEAD encrypt failed".to_string())?;
            (Some(hex::encode(n)), None, ct)
        };
        Ok((
            self.session_ticket_hex.clone(),
            nonce_hex,
            empty_auth_hex,
            enc_q,
            ct_body,
        ))
    }

    pub fn decrypt_response(
        &self,
        status_u16: u16,
        nonce_hex: &str,
        ciphertext_body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nb = hex::decode(nonce_hex.trim()).map_err(|e| e.to_string())?;
        if nb.len() != 12 {
            return Err("Response nonce must be 12 bytes".into());
        }
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.s2c_key));
        let aad = format!("HW_ENC_RESP_V1:{}:{status_u16}", self.session_id);
        aead.decrypt(
            Nonce::from_slice(&nb),
            Payload {
                msg: ciphertext_body,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Encrypted response AEAD verification failed".to_string())
    }

    pub fn decrypt_sse_data(&self, path: &str, raw_data_json: &str) -> Result<String, String> {
        let v: serde_json::Value =
            serde_json::from_str(raw_data_json).map_err(|e| e.to_string())?;
        let Some(enc_str) = v.get("enc_v1").and_then(|x| x.as_str()) else {
            return Err("Expected encrypted SSE frame {\"enc_v1\":\"...\"}".into());
        };
        let Some((nh, cth)) = enc_str.split_once(':') else {
            return Err("Malformed enc_v1 SSE frame".into());
        };
        let nb = hex::decode(nh).map_err(|e| e.to_string())?;
        let ctb = hex::decode(cth).map_err(|e| e.to_string())?;
        if nb.len() != 12 {
            return Err("SSE nonce must be 12 bytes".into());
        }
        let aead = ChaCha20Poly1305::new(Key::from_slice(&self.s2c_key));
        let aad = format!("HW_ENC_SSE_V1:{}:{path}", self.session_id);
        let pt = aead
            .decrypt(
                Nonce::from_slice(&nb),
                Payload {
                    msg: &ctb,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "SSE frame AEAD verification failed".to_string())?;
        String::from_utf8(pt).map_err(|e| e.to_string())
    }
}

/// Multi-node PFS HTTPS transport that load-balances across all 5+ validators, automatically
/// fails over if any cloud provider / validator goes offline, and threads `x-hw-min-lsn`
/// for Read-Your-Own-Writes causal consistency across nodes.
pub struct PfsClusterTransport {
    pub platform: String,
    pub endpoints: Vec<String>,
    pub roster_pubkeys: BTreeMap<u64, [u8; 32]>,
    pub pinned_superadmin_policy: Option<RollbackMultisigPolicy>,
    pub http: reqwest::Client,
    elastic_endpoints: RwLock<Vec<String>>,
    elastic_pubkeys: RwLock<BTreeMap<u64, [u8; 32]>>,
    session: RwLock<Arc<PfsSessionKeys>>,
    endpoint_sessions: DashMap<String, Arc<PfsSessionKeys>>,
    rr_cursor: AtomicUsize,
    causal_min_lsn: AtomicU64,
}

impl PfsClusterTransport {
    pub async fn connect(
        platform: String,
        ca_pem: Option<&str>,
        endpoints: Vec<String>,
        roster_hex: BTreeMap<u64, String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_with_policy(platform, ca_pem, endpoints, roster_hex, None).await
    }

    pub async fn connect_with_policy(
        platform: String,
        ca_pem: Option<&str>,
        endpoints: Vec<String>,
        roster_hex: BTreeMap<u64, String>,
        pinned_superadmin_policy: Option<RollbackMultisigPolicy>,
    ) -> Result<Arc<Self>, String> {
        if endpoints.is_empty() {
            return Err("At least one Heartwood endpoint URL is required".into());
        }
        let mut roster_pubkeys = BTreeMap::new();
        for (nid, pk_hex) in roster_hex {
            let pk_vec = hex::decode(pk_hex.trim())
                .map_err(|e| format!("Invalid roster pubkey hex for node {nid}: {e}"))?;
            let pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| format!("Roster pubkey for node {nid} must be 32 bytes"))?;
            roster_pubkeys.insert(nid, pk);
        }

        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(4))
            .pool_idle_timeout(Duration::from_secs(60));
        if let Some(pem) = ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| format!("Invalid cluster CA PEM: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder.build().map_err(|e| e.to_string())?;
        let (first_ep, keys) =
            perform_handshake(&http, &platform, &endpoints, &roster_pubkeys, true).await?;
        let keys_arc = Arc::new(keys);
        let endpoint_sessions = DashMap::new();
        endpoint_sessions.insert(first_ep, Arc::clone(&keys_arc));

        Ok(Arc::new(Self {
            platform,
            endpoints,
            roster_pubkeys,
            pinned_superadmin_policy,
            http,
            elastic_endpoints: RwLock::new(Vec::new()),
            elastic_pubkeys: RwLock::new(BTreeMap::new()),
            session: RwLock::new(keys_arc),
            endpoint_sessions,
            rr_cursor: AtomicUsize::new(0),
            causal_min_lsn: AtomicU64::new(0),
        }))
    }

    /// Snapshot of all currently active cluster endpoints (5 Core Validators + verified Elastic Replicas).
    pub fn active_endpoints(&self) -> Vec<String> {
        let el = self.elastic_endpoints.read();
        let mut all = Vec::with_capacity(self.endpoints.len() + el.len());
        all.extend(self.endpoints.iter().cloned());
        for ep in el.iter() {
            if !all.contains(ep) {
                all.push(ep.clone());
            }
        }
        all
    }

    fn combined_roster_pubkeys(&self) -> BTreeMap<u64, [u8; 32]> {
        let mut map = self.elastic_pubkeys.read().clone();
        // Pinned genesis Core Validator pubkeys ALWAYS take precedence over dynamic entries!
        for (&nid, &pk) in &self.roster_pubkeys {
            map.insert(nid, pk);
        }
        map
    }

    /// Verifies every advertised Elastic Edge-Replica's `AutoscaleLeaseCert` offline against the
    /// client's pinned genesis Core Validator `Ed25519` quorum (`Q = 4` of `5`) before routing traffic
    /// to it, and evicts sessions for any scaled-down/draining replicas!
    pub fn sync_verified_elastic_endpoints(
        &self,
        discovery_resp: &serde_json::Value,
    ) -> Result<Vec<String>, String> {
        let core_n = self.roster_pubkeys.len();
        let quorum_size = QuorumPolicy::compute(core_n).quorum_size;
        let core_peers: Vec<PeerNode> = self
            .roster_pubkeys
            .iter()
            .map(|(&node_id, &ed25519_pubkey)| PeerNode {
                node_id,
                mesh_addr: String::new(),
                http_addr: String::new(),
                ed25519_pubkey,
                failure_domain: String::new(),
            })
            .collect();

        let mut new_eps = Vec::new();
        let mut new_pks = BTreeMap::new();
        let now_ms = current_ms();

        if let Some(arr) = discovery_resp
            .get("active_elastic_replicas")
            .and_then(|v| v.as_array())
        {
            for item in arr {
                let rid = item
                    .get("replica_node_id")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| "Missing replica_node_id in endpoint discovery".to_string())?;
                if self.roster_pubkeys.contains_key(&rid) {
                    return Err(format!(
                        "MITM rejected: elastic replica {rid} collides with pinned Core Validator ID"
                    ));
                }
                let https_addr = item
                    .get("https_addr")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing https_addr on elastic replica".to_string())?;
                let cert_val = item
                    .get("lease_cert")
                    .ok_or_else(|| format!("Missing Q-of-N lease_cert on elastic replica {rid}"))?;
                let cert: AutoscaleLeaseCert = serde_json::from_value(cert_val.clone())
                    .map_err(|e| format!("Invalid AutoscaleLeaseCert on replica {rid}: {e}"))?;
                if cert.replica_node_id != rid || cert.replica_https_addr != https_addr {
                    return Err(format!(
                        "MITM mismatch between advertised replica {rid} and signed AutoscaleLeaseCert"
                    ));
                }
                cert.verify(&self.platform, &core_peers, quorum_size, now_ms)?;
                let pk = cert.decode_replica_pubkey()?;
                new_eps.push(https_addr.to_string());
                new_pks.insert(rid, pk);
            }
        }

        // Evict cached PFS sessions for any retired/scaled-down elastic replica endpoints
        let prev_eps = self.elastic_endpoints.read().clone();
        for old_ep in prev_eps {
            if !new_eps.contains(&old_ep) && !self.endpoints.contains(&old_ep) {
                self.endpoint_sessions.remove(&old_ep);
            }
        }

        *self.elastic_pubkeys.write() = new_pks;
        *self.elastic_endpoints.write() = new_eps;
        Ok(self.active_endpoints())
    }

    pub fn current_session(&self) -> Arc<PfsSessionKeys> {
        Arc::clone(&self.session.read())
    }

    pub fn causal_lsn(&self) -> u64 {
        self.causal_min_lsn.load(Ordering::Acquire)
    }

    pub fn observe_lsn(&self, lsn: u64) {
        let mut cur = self.causal_min_lsn.load(Ordering::Acquire);
        while lsn > cur {
            match self.causal_min_lsn.compare_exchange_weak(
                cur,
                lsn,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    async fn ensure_endpoint_session(&self, base: &str) -> Result<Arc<PfsSessionKeys>, String> {
        if let Some(existing) = self.endpoint_sessions.get(base) {
            if current_ms() + 15_000 < existing.expires_at_ms {
                return Ok(Arc::clone(existing.value()));
            }
        }
        let single = [base.to_string()];
        let combined_pks = self.combined_roster_pubkeys();
        let (_, fresh_keys) = perform_handshake(
            &self.http,
            &self.platform,
            &single,
            &combined_pks,
            true,
        )
        .await?;
        let fresh = Arc::new(fresh_keys);
        self.endpoint_sessions
            .insert(base.to_string(), Arc::clone(&fresh));
        *self.session.write() = Arc::clone(&fresh);
        Ok(fresh)
    }

    async fn send_once_to_endpoint(
        &self,
        base: &str,
        sess: &PfsSessionKeys,
        method: &Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
        plaintext_body: &[u8],
    ) -> Result<(u16, Vec<u8>), reqwest::Error> {
        let (ticket, nonce_opt, auth_opt, enc_q_opt, ct_body) = sess
            .encrypt_request(method.as_str(), path, query_opt, plaintext_body)
            .expect("PFS AEAD encrypt");
        let min_lsn = self.causal_lsn();
        let signed_hdrs = header_signer
            .map(|f| f(&sess.session_id))
            .unwrap_or_default();

        let mut rb = self
            .http
            .request(method.clone(), format!("{base}{path}"))
            .header(HDR_ENVELOPE_TICKET, ticket);
        if let Some(nh) = nonce_opt {
            rb = rb.header(HDR_ENVELOPE_NONCE, nh);
        }
        if let Some(ah) = auth_opt {
            rb = rb.header(HDR_ENVELOPE_AUTH, ah);
        }
        if let Some(eq) = enc_q_opt {
            rb = rb.header(HDR_ENC_QUERY, eq);
        }
        let has_min_lsn = extra_headers
            .iter()
            .chain(signed_hdrs.iter())
            .any(|(k, _)| k.eq_ignore_ascii_case("x-hw-min-lsn"));
        if min_lsn > 0 && !has_min_lsn {
            rb = rb.header("x-hw-min-lsn", min_lsn.to_string());
        }
        for (k, v) in extra_headers.iter().chain(signed_hdrs.iter()) {
            rb = rb.header(k.as_str(), v.as_str());
        }
        if !ct_body.is_empty() {
            rb = rb.body(ct_body);
        }

        let resp = rb.send().await?;
        let status = resp.status().as_u16();
        if let Some(lsn_hdr) = resp
            .headers()
            .get("x-commit-lsn")
            .or_else(|| resp.headers().get("x-applied-lsn"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            self.observe_lsn(lsn_hdr);
        }
        let resp_nonce_opt = resp
            .headers()
            .get(HDR_ENVELOPE_NONCE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let raw_bytes = resp.bytes().await?;
        let dec = if let Some(nh) = resp_nonce_opt {
            sess.decrypt_response(status, &nh, &raw_bytes)
                .unwrap_or_else(|_| raw_bytes.to_vec())
        } else {
            raw_bytes.to_vec()
        };
        Ok((status, dec))
    }

    /// Executes an encrypted PFS HTTP request pinned to a specific validator `base` URL
    /// (used for multi-chunk `/blobs/upload/{id}/{idx}` sessions).
    pub async fn request_bytes_pinned(
        &self,
        base: &str,
        method: Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
        plaintext_body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let sess = self.ensure_endpoint_session(base).await?;
        match self
            .send_once_to_endpoint(
                base,
                &sess,
                &method,
                path,
                query_opt,
                extra_headers,
                header_signer,
                plaintext_body,
            )
            .await
        {
            Ok((401, dec))
                if String::from_utf8_lossy(&dec).contains("re-handshake required") =>
            {
                self.endpoint_sessions.remove(base);
                let fresh = self.ensure_endpoint_session(base).await?;
                self.send_once_to_endpoint(
                    base,
                    &fresh,
                    &method,
                    path,
                    query_opt,
                    extra_headers,
                    header_signer,
                    plaintext_body,
                )
                .await
                .map_err(|e| format!("{base}: {e}"))
            }
            Ok(res) => Ok(res),
            Err(e) => Err(format!("{base}: {e}")),
        }
    }

    /// Executes an encrypted PFS HTTP request across the multi-node pool with round-robin load
    /// balancing and automatic transparent failover if a validator is unreachable.
    pub async fn request_bytes(
        &self,
        method: Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        plaintext_body: &[u8],
    ) -> Result<(u16, Vec<u8>, String), String> {
        self.request_bytes_with_signer(
            method,
            path,
            query_opt,
            extra_headers,
            None,
            plaintext_body,
        )
        .await
    }

    pub async fn request_bytes_with_signer(
        &self,
        method: Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
        plaintext_body: &[u8],
    ) -> Result<(u16, Vec<u8>, String), String> {
        let active_eps = self.active_endpoints();
        let start_idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let n_ep = active_eps.len();
        let mut last_net_err = String::new();

        for offset in 0..n_ep {
            let base = &active_eps[(start_idx + offset) % n_ep];
            let sess = match self.ensure_endpoint_session(base).await {
                Ok(s) => s,
                Err(e) => {
                    last_net_err = e;
                    continue;
                }
            };
            match self
                .send_once_to_endpoint(
                    base,
                    &sess,
                    &method,
                    path,
                    query_opt,
                    extra_headers,
                    header_signer,
                    plaintext_body,
                )
                .await
            {
                Ok((401, dec))
                    if String::from_utf8_lossy(&dec).contains("re-handshake required") =>
                {
                    self.endpoint_sessions.remove(base);
                    if let Ok(fresh) = self.ensure_endpoint_session(base).await {
                        if let Ok((st2, dec2)) = self
                            .send_once_to_endpoint(
                                base,
                                &fresh,
                                &method,
                                path,
                                query_opt,
                                extra_headers,
                                header_signer,
                                plaintext_body,
                            )
                            .await
                        {
                            return Ok((st2, dec2, base.clone()));
                        }
                    }
                    return Ok((401, dec, base.clone()));
                }
                Ok((status, dec)) => return Ok((status, dec, base.clone())),
                Err(e) => {
                    last_net_err = format!("{base}: {e}");
                    continue;
                }
            }
        }
        Err(format!(
            "All {} Heartwood endpoints unreachable ({last_net_err})",
            self.endpoints.len()
        ))
    }

    pub async fn request_json(
        &self,
        method: Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        payload_opt: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        self.request_json_with_signer(method, path, query_opt, extra_headers, None, payload_opt)
            .await
    }

    pub async fn request_json_with_signer(
        &self,
        method: Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
        payload_opt: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let body = match payload_opt {
            Some(v) => serde_json::to_vec(v).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let (status, bytes, served_by) = self
            .request_bytes_with_signer(
                method.clone(),
                path,
                query_opt,
                extra_headers,
                header_signer,
                &body,
            )
            .await?;
        let mut val: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            serde_json::json!({ "raw_text": String::from_utf8_lossy(&bytes).to_string() })
        });
        if !(200..300).contains(&status) {
            let msg = val
                .get("error")
                .and_then(|x| x.as_str())
                .unwrap_or("Request rejected");
            return Err(format!("HTTP {status} on {method} {path}: {msg}"));
        }
        if let Some(lsn) = val
            .get("commit_lsn")
            .and_then(|x| x.as_u64())
            .or_else(|| val.get("applied_lsn").and_then(|x| x.as_u64()))
            .or_else(|| val.get("audit_lsn").and_then(|x| x.as_u64()))
        {
            self.observe_lsn(lsn);
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("_served_by_endpoint".to_string())
                .or_insert_with(|| serde_json::Value::String(served_by));
        }
        Ok(val)
    }

    /// Opens an encrypted HTTP/2 PFS SSE stream (`GET /realtime/v1/{stream}`), failing over across
    /// validators if the first candidate is down.
    pub async fn open_encrypted_sse(
        &self,
        path: &str,
        extra_headers: &[(String, String)],
    ) -> Result<(reqwest::Response, Arc<PfsSessionKeys>, String), String> {
        self.open_encrypted_sse_with_signer(path, extra_headers, None)
            .await
    }

    pub async fn open_encrypted_sse_with_signer(
        &self,
        path: &str,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
    ) -> Result<(reqwest::Response, Arc<PfsSessionKeys>, String), String> {
        let active_eps = self.active_endpoints();
        let start_idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        let n_ep = active_eps.len();
        let min_lsn = self.causal_lsn();
        let mut last_err = String::new();

        for offset in 0..n_ep {
            let base = &active_eps[(start_idx + offset) % n_ep];
            let sess = match self.ensure_endpoint_session(base).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let (ticket, _, auth_opt, _, _) = sess.encrypt_request("GET", path, None, b"")?;
            let signed_hdrs = header_signer
                .map(|f| f(&sess.session_id))
                .unwrap_or_default();
            let mut rb = self
                .http
                .get(format!("{base}{path}"))
                .header(HDR_ENVELOPE_TICKET, ticket);
            if let Some(ah) = auth_opt {
                rb = rb.header(HDR_ENVELOPE_AUTH, ah);
            }
            let has_min_lsn = extra_headers
                .iter()
                .chain(signed_hdrs.iter())
                .any(|(k, _)| k.eq_ignore_ascii_case("x-hw-min-lsn"));
            if min_lsn > 0 && !has_min_lsn {
                rb = rb.header("x-hw-min-lsn", min_lsn.to_string());
            }
            for (k, v) in extra_headers.iter().chain(signed_hdrs.iter()) {
                rb = rb.header(k.as_str(), v.as_str());
            }
            match rb.send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        let st = resp.status().as_u16();
                        let nh = resp
                            .headers()
                            .get(HDR_ENVELOPE_NONCE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let b = resp.bytes().await.unwrap_or_default();
                        let pt = nh
                            .and_then(|n| sess.decrypt_response(st, &n, &b).ok())
                            .unwrap_or_else(|| b.to_vec());
                        return Err(format!(
                            "SSE connect HTTP {st}: {}",
                            String::from_utf8_lossy(&pt)
                        ));
                    }
                    return Ok((resp, Arc::clone(&sess), base.clone()));
                }
                Err(e) => {
                    last_err = format!("{base}: {e}");
                }
            }
        }
        Err(format!("Failed to connect SSE across all endpoints ({last_err})"))
    }
}

async fn perform_handshake(
    http: &reqwest::Client,
    expected_platform: &str,
    endpoints: &[String],
    roster_pubkeys: &BTreeMap<u64, [u8; 32]>,
    pin_to_responder_node: bool,
) -> Result<(String, PfsSessionKeys), String> {
    let mut last_err = String::new();
    for base in endpoints {
        let rng = SystemRandom::new();
        let Ok(esk) = EphemeralPrivateKey::generate(&X25519, &rng) else {
            return Err("Client X25519 CSPRNG failure".into());
        };
        let Ok(epk) = esk.compute_public_key() else {
            return Err("Client X25519 pubkey compute failure".into());
        };
        let mut nonce_b = [0u8; 16];
        let _ = rng.fill(&mut nonce_b);
        let req = HandshakeRequest {
            client_ephemeral_pubkey_hex: hex::encode(epk.as_ref()),
            client_nonce: hex::encode(nonce_b),
            pin_to_responder_node,
        };
        let mut send_res = http
            .post(format!("{base}/auth/v1/pki/handshake"))
            .json(&req)
            .send()
            .await;
        if let Ok(ref r428) = send_res {
            if r428.status().as_u16() == 428 {
                let challenge_opt = r428
                    .headers()
                    .get(HDR_POW_CHALLENGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if let Some(ch) = challenge_opt {
                    if let Some(solution) = solve_pow_bounded(&ch) {
                        send_res = http
                            .post(format!("{base}/auth/v1/pki/handshake"))
                            .header(HDR_POW_SOLUTION, solution)
                            .json(&req)
                            .send()
                            .await;
                    }
                }
            }
        }
        let resp_http = match send_res {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!("{base}: HTTP {}", r.status());
                continue;
            }
            Err(e) => {
                last_err = format!("{base}: {e}");
                continue;
            }
        };
        let resp: HandshakeResponse = match resp_http.json().await {
            Ok(j) => j,
            Err(e) => {
                last_err = format!("{base}: invalid handshake JSON: {e}");
                continue;
            }
        };
        if resp.platform != expected_platform {
            return Err(format!(
                "Platform mismatch in handshake: expected '{expected_platform}', got '{}'",
                resp.platform
            ));
        }
        let expected_pk = if roster_pubkeys.is_empty() {
            let v = hex::decode(resp.node_ed25519_pubkey_hex.trim()).map_err(|e| e.to_string())?;
            v.try_into()
                .map_err(|_| "node_ed25519_pubkey 32B".to_string())?
        } else {
            *roster_pubkeys.get(&resp.node_id).ok_or_else(|| {
                format!(
                    "Handshake node_id {} is not in trusted genesis roster!",
                    resp.node_id
                )
            })?
        };
        let client_epk: [u8; 32] = epk
            .as_ref()
            .try_into()
            .map_err(|_| "client_epk 32B".to_string())?;
        let server_epk: [u8; 32] = hex::decode(resp.server_ephemeral_pubkey_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "server_epk 32B".to_string())?;
        let x509_b3: [u8; 32] = hex::decode(resp.node_x509_blake3_hex.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "x509_b3 32B".to_string())?;
        let sig_bytes = hex::decode(resp.node_signature_hex.trim()).map_err(|e| e.to_string())?;

        let mut proof_msg = Vec::with_capacity(256);
        proof_msg.extend_from_slice(b"HW_PKI_PFS_HANDSHAKE_V1\0");
        for s in [
            expected_platform,
            resp.session_id.as_str(),
            req.client_nonce.as_str(),
        ] {
            let b = s.as_bytes();
            proof_msg.extend_from_slice(&(b.len() as u32).to_le_bytes());
            proof_msg.extend_from_slice(b);
        }
        proof_msg.extend_from_slice(&resp.node_id.to_le_bytes());
        proof_msg.extend_from_slice(&client_epk);
        proof_msg.extend_from_slice(&server_epk);
        proof_msg.extend_from_slice(&resp.expires_at_ms.to_le_bytes());
        proof_msg.extend_from_slice(&x509_b3);

        let proof_digest = *blake3::hash(&proof_msg).as_bytes();
        let mut signed_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + 32);
        signed_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
        signed_msg.extend_from_slice(&proof_digest);
        Ed25519Verifier::new(&ED25519, &expected_pk)
            .verify(&signed_msg, &sig_bytes)
            .map_err(|_| "PKI handshake validator Ed25519 signature verification failed!".to_string())?;

        let peer_key = X25519PeerKey::new(&X25519, &server_epk);
        let (c2s_key, s2c_key) = agree_ephemeral(esk, &peer_key, |shared| {
            let ss_key = *blake3::hash(shared).as_bytes();
            let mut h = blake3::Hasher::new_keyed(&ss_key);
            h.update(b"HW_PFS_MASTER_KDF_V1\0");
            h.update(expected_platform.as_bytes());
            h.update(&client_epk);
            h.update(&server_epk);
            h.update(resp.session_id.as_bytes());
            h.update(&resp.expires_at_ms.to_le_bytes());
            let master = *h.finalize().as_bytes();
            (
                blake3::derive_key("HW_PFS_C2S_CHACHA20POLY1305_V1", &master),
                blake3::derive_key("HW_PFS_S2C_CHACHA20POLY1305_V1", &master),
            )
        })
        .map_err(|_| "Client X25519 key agreement failed".to_string())?;

        return Ok((
            base.clone(),
            PfsSessionKeys {
                session_id: resp.session_id,
                session_ticket_hex: resp.session_ticket_hex,
                expires_at_ms: resp.expires_at_ms,
                handshake_node_id: resp.node_id,
                c2s_key,
                s2c_key,
                seq: AtomicU64::new(1),
            },
        ));
    }
    Err(format!("PFS handshake failed across all endpoints ({last_err})"))
}

pub(crate) fn current_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn solve_pow_bounded(challenge: &str) -> Option<String> {
    let trimmed = challenge.trim();
    let mut parts = trimmed.split(':');
    if parts.next()? != "hw_pow_v1" {
        return None;
    }
    let _ts = parts.next()?;
    let bits: u8 = parts.next()?.parse().ok()?;
    if bits > MAX_CLIENT_POW_BITS {
        return None;
    }
    for counter in 0..u64::MAX {
        let msg = format!("HW_POW_SOLVE_V1:{trimmed}:{counter}");
        let dig = blake3::hash(msg.as_bytes());
        let mut lz = 0u32;
        for &b in dig.as_bytes() {
            if b == 0 {
                lz += 8;
            } else {
                lz += b.leading_zeros();
                break;
            }
        }
        if lz >= bits as u32 {
            return Some(format!("{trimmed}:{counter}"));
        }
    }
    None
}
