//! Stateless Multi-Node Load-Balanced PFS (`X25519` + `Ed25519` + `ChaCha20-Poly1305`) Transport
//! with Automatic Cross-Provider Failover and Sticky Causal `x-hw-min-lsn` Watermark Tracking.

use std::collections::BTreeMap;
use std::net::IpAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dashmap::DashMap;
use crate::gov_types::{AutoscaleLeaseCert, PeerNode, QuorumPolicy, RollbackMultisigPolicy};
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
pub const HDR_TOPOLOGY_EPOCH: &str = "x-hw-topology-epoch";
pub const HDR_NODE_LOAD_PCT: &str = "x-hw-node-load-pct";
pub const HDR_NODE_DRAINING: &str = "x-hw-node-draining";
pub const HDR_TARGET_APP_ID: &str = "x-hw-app-id";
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointLoadTelemetry {
    pub load_pct: u8,
    pub ewma_rtt_us: u64,
    pub draining: bool,
    pub is_elastic_replica: bool,
    pub cooldown_until_ms: u64,
}

impl Default for EndpointLoadTelemetry {
    fn default() -> Self {
        Self {
            load_pct: 0,
            ewma_rtt_us: 1_000,
            draining: false,
            is_elastic_replica: false,
            cooldown_until_ms: 0,
        }
    }
}

/// Multi-node PFS HTTPS transport that load-balances across all `5 + K` validators & Elastic
/// Replicas using zero-polling `x-hw-topology-epoch` auto-discovery and Power-of-Two-Choices
/// (P2C) server-load + EWMA-RTT routing, automatically failing over in `0 ms` if any node goes
/// offline and threading `x-hw-min-lsn` for Read-Your-Own-Writes causal consistency.
pub struct PfsClusterTransport {
    pub platform: String,
    pub endpoints: Vec<String>,
    pub roster_pubkeys: BTreeMap<u64, [u8; 32]>,
    pub pinned_superadmin_policy: Option<RollbackMultisigPolicy>,
    pub virtual_host_domain: Option<String>,
    pub target_app_id: Option<String>,
    pub http: reqwest::Client,
    ca_pem: Option<String>,
    dns_overrides: BTreeMap<String, IpAddr>,
    use_per_node_vhost_clients: AtomicBool,
    per_node_vhost_clients: DashMap<String, reqwest::Client>,
    elastic_endpoints: RwLock<Vec<String>>,
    elastic_pubkeys: RwLock<BTreeMap<u64, [u8; 32]>>,
    endpoint_telemetry: DashMap<String, EndpointLoadTelemetry>,
    known_topology_epoch: AtomicU64,
    observed_remote_epoch: AtomicU64,
    force_refresh_flag: AtomicBool,
    refresh_in_progress: AtomicBool,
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
        Self::connect_with_options(
            platform,
            ca_pem,
            endpoints,
            roster_hex,
            pinned_superadmin_policy,
            None,
            &[],
        )
        .await
    }

    pub async fn connect_with_options(
        platform: String,
        ca_pem: Option<&str>,
        endpoints: Vec<String>,
        roster_hex: BTreeMap<u64, String>,
        pinned_superadmin_policy: Option<RollbackMultisigPolicy>,
        virtual_host_domain: Option<String>,
        dns_overrides: &[(String, IpAddr)],
    ) -> Result<Arc<Self>, String> {
        Self::connect_with_app_options(
            platform,
            ca_pem,
            endpoints,
            roster_hex,
            pinned_superadmin_policy,
            virtual_host_domain,
            None,
            dns_overrides,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_app_options(
        platform: String,
        ca_pem: Option<&str>,
        endpoints: Vec<String>,
        roster_hex: BTreeMap<u64, String>,
        pinned_superadmin_policy: Option<RollbackMultisigPolicy>,
        virtual_host_domain: Option<String>,
        target_app_id: Option<String>,
        dns_overrides: &[(String, IpAddr)],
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

        let clean_ca_pem = ca_pem
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut dns_map = BTreeMap::new();
        #[cfg(not(target_arch = "wasm32"))]
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(4))
            .pool_idle_timeout(Duration::from_secs(60));
        #[cfg(target_arch = "wasm32")]
        let builder = reqwest::Client::builder();
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref pem) = clean_ca_pem {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| format!("Invalid cluster CA PEM: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        for (host, ip) in dns_overrides {
            let clean_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean_host.is_empty() {
                dns_map.insert(clean_host.clone(), *ip);
                // Port `0` instructs hyper's connector to preserve each endpoint URL's own port!
                #[cfg(not(target_arch = "wasm32"))]
                {
                    builder = builder.resolve(&clean_host, SocketAddr::new(*ip, 0));
                }
            }
        }
        let clean_vhost = virtual_host_domain
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        let clean_app_id = target_app_id
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty());

        let trimmed_eps: Vec<String> = endpoints
            .into_iter()
            .map(|e| e.trim().trim_end_matches('/').to_string())
            .filter(|e| !e.is_empty())
            .collect();
        if trimmed_eps.is_empty() {
            return Err("At least one non-empty Heartwood endpoint URL is required".into());
        }

        // Detect whether endpoints share ports across distinct node IPs/hosts (such as 5 multi-cloud
        // VMs all listening on `:443`, or `127.0.0.1:443` + `[::1]:443`). When `true`, we preserve
        // each node's canonical endpoint URL as its unique P2C key (zero URL collapse!) and bind
        // WebPKI TLS SNI + HTTP `Host` per node via cached `per_node_vhost_clients`.
        let needs_per_node_vhost = if let Some(ref vhost) = clean_vhost {
            let mut seen_ports = std::collections::HashSet::new();
            let mut has_port_collision_or_distinct_host = false;
            for ep in &trimmed_eps {
                if let Some((_, host, port, _)) = parse_url_authority(ep) {
                    let is_shared_local_or_vhost =
                        host == "127.0.0.1" || host == "localhost" || host == *vhost;
                    if !is_shared_local_or_vhost || !seen_ports.insert(port) {
                        has_port_collision_or_distinct_host = true;
                        break;
                    }
                }
            }
            has_port_collision_or_distinct_host
        } else {
            false
        };

        let norm_endpoints: Vec<String> = if needs_per_node_vhost {
            trimmed_eps
        } else {
            trimmed_eps
                .into_iter()
                .map(|e| rewrite_url_hostname(&e, clean_vhost.as_deref()))
                .collect()
        };

        let http = builder.build().map_err(|e| e.to_string())?;
        let per_node_vhost_clients = DashMap::new();

        let mut first_handshake: Option<(String, PfsSessionKeys)> = None;
        let mut last_hs_err = String::new();
        for ep in &norm_endpoints {
            let (ep_http, wire_base) = resolve_vhost_client_for_endpoint(
                &http,
                clean_ca_pem.as_deref(),
                &dns_map,
                clean_vhost.as_deref(),
                &per_node_vhost_clients,
                ep,
            )
            .await?;
            match perform_handshake_single(
                &ep_http,
                &platform,
                &wire_base,
                &roster_pubkeys,
                true,
                clean_app_id.as_deref(),
            )
            .await
            {
                Ok(keys) => {
                    first_handshake = Some((ep.clone(), keys));
                    break;
                }
                Err(e) => {
                    last_hs_err = format!("{ep}: {e}");
                }
            }
        }
        let Some((first_ep, keys)) = first_handshake else {
            return Err(format!(
                "PFS handshake failed across all endpoints ({last_hs_err})"
            ));
        };

        let keys_arc = Arc::new(keys);
        let endpoint_sessions = DashMap::new();
        endpoint_sessions.insert(first_ep, Arc::clone(&keys_arc));
        let endpoint_telemetry = DashMap::new();
        for ep in &norm_endpoints {
            endpoint_telemetry.insert(ep.clone(), EndpointLoadTelemetry::default());
        }

        Ok(Arc::new(Self {
            platform,
            endpoints: norm_endpoints,
            roster_pubkeys,
            pinned_superadmin_policy,
            virtual_host_domain: clean_vhost,
            target_app_id: clean_app_id,
            http,
            ca_pem: clean_ca_pem,
            dns_overrides: dns_map,
            use_per_node_vhost_clients: AtomicBool::new(needs_per_node_vhost),
            per_node_vhost_clients,
            elastic_endpoints: RwLock::new(Vec::new()),
            elastic_pubkeys: RwLock::new(BTreeMap::new()),
            endpoint_telemetry,
            known_topology_epoch: AtomicU64::new(0),
            observed_remote_epoch: AtomicU64::new(0),
            force_refresh_flag: AtomicBool::new(false),
            refresh_in_progress: AtomicBool::new(false),
            session: RwLock::new(keys_arc),
            endpoint_sessions,
            rr_cursor: AtomicUsize::new(0),
            causal_min_lsn: AtomicU64::new(0),
        }))
    }

    fn rewrite_endpoint_vhost(&self, raw_url: &str) -> String {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if self.use_per_node_vhost_clients.load(Ordering::Acquire) {
            return trimmed.to_string();
        }
        let Some(ref vhost) = self.virtual_host_domain else {
            return trimmed.to_string();
        };
        if let Some((_, host, port, _)) = parse_url_authority(trimmed) {
            let is_shared_local_or_vhost =
                host == "127.0.0.1" || host == "localhost" || host == *vhost;
            if !is_shared_local_or_vhost {
                self.use_per_node_vhost_clients
                    .store(true, Ordering::Release);
                return trimmed.to_string();
            }
            let rewritten = rewrite_url_hostname(trimmed, Some(vhost.as_str()));
            // If an elastic replica shares a port with a distinct existing endpoint, keep it distinct!
            let collides_with_other_host = self.endpoints.iter().any(|existing| {
                existing == &rewritten
                    && parse_url_authority(existing)
                        .is_some_and(|(_, eh, ep, _)| ep == port && eh != host && eh != *vhost)
            });
            if collides_with_other_host {
                self.use_per_node_vhost_clients
                    .store(true, Ordering::Release);
                return trimmed.to_string();
            }
            return rewritten;
        }
        rewrite_url_hostname(trimmed, Some(vhost.as_str()))
    }

    async fn client_and_wire_base_for(
        &self,
        base: &str,
    ) -> Result<(reqwest::Client, String), String> {
        resolve_vhost_client_for_endpoint(
            &self.http,
            self.ca_pem.as_deref(),
            &self.dns_overrides,
            self.virtual_host_domain.as_deref(),
            &self.per_node_vhost_clients,
            base,
        )
        .await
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
                let is_ready = item
                    .get("ready_telemetry")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if !is_ready {
                    continue;
                }
                let r_load = item
                    .get("load_pct")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(100) as u8;
                let effective_ep = self.rewrite_endpoint_vhost(https_addr);
                new_eps.push(effective_ep.clone());
                new_pks.insert(rid, pk);
                self.endpoint_telemetry
                    .entry(effective_ep)
                    .and_modify(|m| {
                        m.load_pct = r_load;
                        m.draining = false;
                        m.is_elastic_replica = true;
                    })
                    .or_insert(EndpointLoadTelemetry {
                        load_pct: r_load,
                        ewma_rtt_us: 1_000,
                        draining: false,
                        is_elastic_replica: true,
                        cooldown_until_ms: 0,
                    });
            }
        }

        if let Some(loads_obj) = discovery_resp
            .get("endpoint_loads")
            .and_then(|v| v.as_object())
        {
            for (ep_url, v) in loads_obj {
                if let Some(pct) = v.as_u64() {
                    let mapped_url = self.rewrite_endpoint_vhost(ep_url);
                    let is_el = !self.endpoints.contains(&mapped_url);
                    self.endpoint_telemetry
                        .entry(mapped_url)
                        .and_modify(|m| {
                            m.load_pct = pct.min(100) as u8;
                            m.is_elastic_replica = is_el;
                        })
                        .or_insert(EndpointLoadTelemetry {
                            load_pct: pct.min(100) as u8,
                            ewma_rtt_us: 1_000,
                            draining: false,
                            is_elastic_replica: is_el,
                            cooldown_until_ms: 0,
                        });
                }
            }
        }

        if let Some(ep_epoch) = discovery_resp
            .get("topology_epoch")
            .and_then(|v| v.as_u64())
        {
            self.known_topology_epoch.store(ep_epoch, Ordering::Release);
            self.observed_remote_epoch
                .fetch_max(ep_epoch, Ordering::AcqRel);
        }

        // Evict cached PFS sessions & telemetry for any retired/scaled-down elastic replica endpoints
        let prev_eps = self.elastic_endpoints.read().clone();
        for old_ep in prev_eps {
            if !new_eps.contains(&old_ep) && !self.endpoints.contains(&old_ep) {
                self.endpoint_sessions.remove(&old_ep);
                self.endpoint_telemetry.remove(&old_ep);
            }
        }

        *self.elastic_pubkeys.write() = new_pks;
        *self.elastic_endpoints.write() = new_eps;
        Ok(self.active_endpoints())
    }

    pub fn known_topology_epoch(&self) -> u64 {
        self.known_topology_epoch.load(Ordering::Acquire)
    }

    pub fn endpoint_telemetry_snapshot(&self) -> BTreeMap<String, EndpointLoadTelemetry> {
        let mut out = BTreeMap::new();
        for entry in self.endpoint_telemetry.iter() {
            out.insert(entry.key().clone(), entry.value().clone());
        }
        out
    }

    fn endpoint_penalty_score(&self, ep: &str, prefer_elastic_for_reads: bool, has_elastic: bool) -> u64 {
        let m = self
            .endpoint_telemetry
            .get(ep)
            .map(|r| r.value().clone())
            .unwrap_or_default();
        let load_cost = (m.load_pct as u64) * 1_000;
        let rtt_cost = (m.ewma_rtt_us / 50).min(15_000);
        let role_bias = if prefer_elastic_for_reads && has_elastic && !m.is_elastic_replica {
            8_000
        } else {
            0
        };
        load_cost + rtt_cost + role_bias
    }

    /// Power-of-Two-Choices (P2C) load- and EWMA-RTT-weighted candidate ordering across `5 + K`
    /// healthy endpoints, placing draining or cooled-down nodes strictly at the failover tail!
    fn ordered_candidate_endpoints(&self, prefer_elastic_for_reads: bool) -> Vec<String> {
        let all = self.active_endpoints();
        if all.len() <= 1 {
            return all;
        }
        let now = current_ms();
        let mut healthy = Vec::with_capacity(all.len());
        let mut fallback = Vec::new();
        let mut has_healthy_elastic = false;

        for ep in all {
            let m = self
                .endpoint_telemetry
                .get(&ep)
                .map(|r| r.value().clone())
                .unwrap_or_default();
            if !m.draining && now >= m.cooldown_until_ms {
                if m.is_elastic_replica {
                    has_healthy_elastic = true;
                }
                healthy.push(ep);
            } else {
                fallback.push(ep);
            }
        }

        if healthy.len() >= 2 {
            let tick = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
            let h_len = healthy.len();
            let idx_a = tick % h_len;
            let stride = 1 + ((tick / h_len) % (h_len - 1));
            let idx_b = (idx_a + stride) % h_len;

            let score_a = self.endpoint_penalty_score(
                &healthy[idx_a],
                prefer_elastic_for_reads,
                has_healthy_elastic,
            );
            let score_b = self.endpoint_penalty_score(
                &healthy[idx_b],
                prefer_elastic_for_reads,
                has_healthy_elastic,
            );
            let (win_idx, runner_idx) = if score_a <= score_b {
                (idx_a, idx_b)
            } else {
                (idx_b, idx_a)
            };

            let winner = healthy[win_idx].clone();
            let runner = healthy[runner_idx].clone();
            let mut rest: Vec<String> = healthy
                .into_iter()
                .enumerate()
                .filter(|(i, _)| *i != win_idx && *i != runner_idx)
                .map(|(_, ep)| ep)
                .collect();
            rest.sort_by_key(|ep| {
                self.endpoint_penalty_score(ep, prefer_elastic_for_reads, has_healthy_elastic)
            });

            let mut ordered = Vec::with_capacity(2 + rest.len() + fallback.len());
            ordered.push(winner);
            ordered.push(runner);
            ordered.extend(rest);
            ordered.extend(fallback);
            return ordered;
        }

        healthy.extend(fallback);
        healthy
    }

    fn record_endpoint_failure(&self, base: &str) {
        let until = current_ms() + 1_500;
        let is_el = !self.endpoints.contains(&base.to_string());
        self.endpoint_telemetry
            .entry(base.to_string())
            .and_modify(|m| {
                m.cooldown_until_ms = until;
            })
            .or_insert(EndpointLoadTelemetry {
                cooldown_until_ms: until,
                is_elastic_replica: is_el,
                ..EndpointLoadTelemetry::default()
            });
    }

    /// Zero-polling topology auto-refresh: triggered automatically whenever any server response
    /// piggybacks a newer `x-hw-topology-epoch` or `x-hw-node-draining: 1`!
    async fn maybe_auto_refresh_topology(&self) {
        let forced = self.force_refresh_flag.swap(false, Ordering::AcqRel);
        let obs = self.observed_remote_epoch.load(Ordering::Acquire);
        let known = self.known_topology_epoch.load(Ordering::Acquire);
        if !forced && obs <= known {
            return;
        }
        if self
            .refresh_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        // Fetch `/auth/v1/cluster/endpoints` directly from one of the pinned Core Validators
        for core_ep in &self.endpoints {
            let Ok(sess) = self.ensure_endpoint_session(core_ep).await else {
                continue;
            };
            if let Ok((status, bytes)) = self
                .send_once_to_endpoint(
                    core_ep,
                    &sess,
                    &Method::GET,
                    "/auth/v1/cluster/endpoints",
                    None,
                    &[],
                    None,
                    b"",
                )
                .await
            {
                if (200..300).contains(&status) {
                    if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        let _ = self.sync_verified_elastic_endpoints(&json_val);
                        break;
                    }
                }
            }
        }
        self.refresh_in_progress.store(false, Ordering::Release);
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
        let (ep_http, wire_base) = self.client_and_wire_base_for(base).await?;
        let combined_pks = self.combined_roster_pubkeys();
        let fresh_keys = perform_handshake_single(
            &ep_http,
            &self.platform,
            &wire_base,
            &combined_pks,
            true,
            self.target_app_id.as_deref(),
        )
        .await?;
        let fresh = Arc::new(fresh_keys);
        self.endpoint_sessions
            .insert(base.to_string(), Arc::clone(&fresh));
        *self.session.write() = Arc::clone(&fresh);
        Ok(fresh)
    }

    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<(u16, Vec<u8>), String> {
        let (st, dec, _) = self
            .send_once_to_endpoint_ext(
                base,
                sess,
                method,
                path,
                query_opt,
                extra_headers,
                header_signer,
                plaintext_body,
            )
            .await?;
        Ok((st, dec))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_once_to_endpoint_ext(
        &self,
        base: &str,
        sess: &PfsSessionKeys,
        method: &Method,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
        plaintext_body: &[u8],
    ) -> Result<(u16, Vec<u8>, Option<String>), String> {
        let (ep_http, wire_base) = self.client_and_wire_base_for(base).await?;
        let (ticket, nonce_opt, auth_opt, enc_q_opt, ct_body) = sess
            .encrypt_request(method.as_str(), path, query_opt, plaintext_body)
            .expect("PFS AEAD encrypt");
        let min_lsn = self.causal_lsn();
        let signed_hdrs = header_signer
            .map(|f| f(&sess.session_id))
            .unwrap_or_default();

        let mut rb = ep_http
            .request(method.clone(), format!("{wire_base}{path}"))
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
        if let Some(ref aid) = self.target_app_id {
            let has_aid = extra_headers
                .iter()
                .chain(signed_hdrs.iter())
                .any(|(k, _)| k.eq_ignore_ascii_case(HDR_TARGET_APP_ID));
            if !has_aid {
                rb = rb.header(HDR_TARGET_APP_ID, aid.as_str());
            }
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

        #[cfg(not(target_arch = "wasm32"))]
        let t0 = Instant::now();
        #[cfg(target_arch = "wasm32")]
        let t0_ms = current_ms();
        let resp = rb.send().await.map_err(|e| e.to_string())?;
        #[cfg(not(target_arch = "wasm32"))]
        let rtt_us = (t0.elapsed().as_micros() as u64).max(1);
        #[cfg(target_arch = "wasm32")]
        let rtt_us = (current_ms().saturating_sub(t0_ms) * 1_000).max(1);
        let status = resp.status().as_u16();
        let content_range_opt = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(lsn_hdr) = resp
            .headers()
            .get("x-commit-lsn")
            .or_else(|| resp.headers().get("x-applied-lsn"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            self.observe_lsn(lsn_hdr);
        }

        // Inspect piggybacked topology epoch, server load %, and graceful drain hints!
        let remote_topo = resp
            .headers()
            .get(HDR_TOPOLOGY_EPOCH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let remote_load = resp
            .headers()
            .get(HDR_NODE_LOAD_PCT)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u8>().ok());
        let remote_draining = resp
            .headers()
            .get(HDR_NODE_DRAINING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim() == "1");
        if let Some(ep) = remote_topo {
            self.observed_remote_epoch.fetch_max(ep, Ordering::AcqRel);
        }
        if remote_draining {
            self.force_refresh_flag.store(true, Ordering::Release);
        }
        let is_el = !self.endpoints.contains(&base.to_string());
        self.endpoint_telemetry
            .entry(base.to_string())
            .and_modify(|m| {
                m.ewma_rtt_us = (m.ewma_rtt_us.saturating_mul(3) + rtt_us) / 4;
                if let Some(lp) = remote_load {
                    m.load_pct = lp.min(100);
                }
                m.draining = remote_draining;
                m.is_elastic_replica = is_el;
                m.cooldown_until_ms = 0;
            })
            .or_insert(EndpointLoadTelemetry {
                load_pct: remote_load.unwrap_or(0).min(100),
                ewma_rtt_us: rtt_us,
                draining: remote_draining,
                is_elastic_replica: is_el,
                cooldown_until_ms: 0,
            });
        let resp_nonce_opt = resp
            .headers()
            .get(HDR_ENVELOPE_NONCE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let raw_bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        let dec = if let Some(nh) = resp_nonce_opt {
            sess.decrypt_response(status, &nh, &raw_bytes)
                .unwrap_or_else(|_| raw_bytes.to_vec())
        } else {
            raw_bytes.to_vec()
        };
        Ok((status, dec, content_range_opt))
    }

    /// Executes an encrypted PFS HTTP `Range` request, returning `(status, bytes, content_range, served_by)`.
    /// When `pinned_base_opt` is `Some(ep)`, pins subsequent range chunks to the same peer session.
    pub async fn request_range_chunk_with_signer(
        &self,
        pinned_base_opt: Option<&str>,
        path: &str,
        query_opt: Option<&str>,
        range_header_val: &str,
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
    ) -> Result<(u16, Vec<u8>, Option<String>, String), String> {
        let extra = [("range".to_string(), range_header_val.to_string())];
        if let Some(base) = pinned_base_opt {
            let sess = self.ensure_endpoint_session(base).await?;
            match self
                .send_once_to_endpoint_ext(
                    base,
                    &sess,
                    &Method::GET,
                    path,
                    query_opt,
                    &extra,
                    header_signer,
                    b"",
                )
                .await
            {
                Ok((401, dec, _))
                    if String::from_utf8_lossy(&dec).contains("re-handshake required") =>
                {
                    self.endpoint_sessions.remove(base);
                    let fresh = self.ensure_endpoint_session(base).await?;
                    let (st2, dec2, cr2) = self
                        .send_once_to_endpoint_ext(
                            base,
                            &fresh,
                            &Method::GET,
                            path,
                            query_opt,
                            &extra,
                            header_signer,
                            b"",
                        )
                        .await?;
                    return Ok((st2, dec2, cr2, base.to_string()));
                }
                Ok((st, dec, cr)) => return Ok((st, dec, cr, base.to_string())),
                Err(e) => {
                    // Fail over seamlessly across healthy peers if the pinned peer went offline mid-blob!
                    self.record_endpoint_failure(base);
                    let _ = e;
                }
            }
        }

        self.maybe_auto_refresh_topology().await;
        let ordered_eps = self.ordered_candidate_endpoints(true);
        let mut last_net_err = String::new();
        for base in &ordered_eps {
            let sess = match self.ensure_endpoint_session(base).await {
                Ok(s) => s,
                Err(e) => {
                    self.record_endpoint_failure(base);
                    last_net_err = e;
                    continue;
                }
            };
            match self
                .send_once_to_endpoint_ext(
                    base,
                    &sess,
                    &Method::GET,
                    path,
                    query_opt,
                    &extra,
                    header_signer,
                    b"",
                )
                .await
            {
                Ok((401, dec, cr))
                    if String::from_utf8_lossy(&dec).contains("re-handshake required") =>
                {
                    self.endpoint_sessions.remove(base);
                    if let Ok(fresh) = self.ensure_endpoint_session(base).await {
                        if let Ok((st2, dec2, cr2)) = self
                            .send_once_to_endpoint_ext(
                                base,
                                &fresh,
                                &Method::GET,
                                path,
                                query_opt,
                                &extra,
                                header_signer,
                                b"",
                            )
                            .await
                        {
                            return Ok((st2, dec2, cr2, base.clone()));
                        }
                    }
                    return Ok((401, dec, cr, base.clone()));
                }
                Ok((st, dec, cr)) => return Ok((st, dec, cr, base.clone())),
                Err(e) => {
                    self.record_endpoint_failure(base);
                    last_net_err = format!("{base}: {e}");
                }
            }
        }
        Err(format!(
            "All {} Heartwood endpoints unreachable ({last_net_err})",
            ordered_eps.len()
        ))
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
        if path != "/auth/v1/cluster/endpoints" {
            self.maybe_auto_refresh_topology().await;
        }
        let prefer_elastic = method == Method::GET || path == "/service/v1/sql/query";
        let ordered_eps = self.ordered_candidate_endpoints(prefer_elastic);
        let mut last_net_err = String::new();

        for base in &ordered_eps {
            let sess = match self.ensure_endpoint_session(base).await {
                Ok(s) => s,
                Err(e) => {
                    self.record_endpoint_failure(base);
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
                    self.record_endpoint_failure(base);
                    last_net_err = format!("{base}: {e}");
                    continue;
                }
            }
        }
        Err(format!(
            "All {} Heartwood endpoints unreachable ({last_net_err})",
            ordered_eps.len()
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
        self.open_encrypted_sse_with_query_and_signer(path, None, extra_headers, header_signer)
            .await
    }

    pub async fn open_encrypted_sse_with_query_and_signer(
        &self,
        path: &str,
        query_opt: Option<&str>,
        extra_headers: &[(String, String)],
        header_signer: Option<&(dyn Fn(&str) -> Vec<(String, String)> + Send + Sync)>,
    ) -> Result<(reqwest::Response, Arc<PfsSessionKeys>, String), String> {
        self.maybe_auto_refresh_topology().await;
        let ordered_eps = self.ordered_candidate_endpoints(true);
        let min_lsn = self.causal_lsn();
        let mut last_err = String::new();

        for base in &ordered_eps {
            let (ep_http, wire_base) = match self.client_and_wire_base_for(base).await {
                Ok(pair) => pair,
                Err(e) => {
                    self.record_endpoint_failure(base);
                    last_err = e;
                    continue;
                }
            };
            let sess = match self.ensure_endpoint_session(base).await {
                Ok(s) => s,
                Err(e) => {
                    self.record_endpoint_failure(base);
                    last_err = e;
                    continue;
                }
            };
            let (ticket, _, auth_opt, enc_q_opt, _) =
                sess.encrypt_request("GET", path, query_opt, b"")?;
            let signed_hdrs = header_signer
                .map(|f| f(&sess.session_id))
                .unwrap_or_default();
            let mut rb = ep_http
                .get(format!("{wire_base}{path}"))
                .header(HDR_ENVELOPE_TICKET, ticket);
            if let Some(ah) = auth_opt {
                rb = rb.header(HDR_ENVELOPE_AUTH, ah);
            }
            if let Some(eq) = enc_q_opt {
                rb = rb.header(HDR_ENC_QUERY, eq);
            }
            if let Some(ref aid) = self.target_app_id {
                let has_aid = extra_headers
                    .iter()
                    .chain(signed_hdrs.iter())
                    .any(|(k, _)| k.eq_ignore_ascii_case(HDR_TARGET_APP_ID));
                if !has_aid {
                    rb = rb.header(HDR_TARGET_APP_ID, aid.as_str());
                }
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
                    self.record_endpoint_failure(base);
                    last_err = format!("{base}: {e}");
                }
            }
        }
        Err(format!("Failed to connect SSE across all endpoints ({last_err})"))
    }
}

fn parse_url_authority(raw_url: &str) -> Option<(String, String, u16, bool)> {
    let (scheme, rest) = raw_url.trim().split_once("://")?;
    let scheme_low = scheme.to_ascii_lowercase();
    let default_port = if scheme_low == "http" { 80u16 } else { 443u16 };
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip6, tail) = after_bracket.split_once(']')?;
        let host = format!("[{}]", ip6.to_ascii_lowercase());
        if let Some(port_s) = tail.strip_prefix(':') {
            let p: u16 = port_s.parse().ok()?;
            return Some((scheme_low, host, p, true));
        }
        return Some((scheme_low, host, default_port, false));
    }
    if let Some((h, port_s)) = authority.rsplit_once(':') {
        if !port_s.is_empty() && port_s.bytes().all(|b| b.is_ascii_digit()) {
            let p: u16 = port_s.parse().ok()?;
            return Some((
                scheme_low,
                h.trim_end_matches('.').to_ascii_lowercase(),
                p,
                true,
            ));
        }
    }
    Some((
        scheme_low,
        authority.trim_end_matches('.').to_ascii_lowercase(),
        default_port,
        false,
    ))
}

async fn resolve_vhost_client_for_endpoint(
    default_http: &reqwest::Client,
    ca_pem: Option<&str>,
    dns_overrides: &BTreeMap<String, IpAddr>,
    vhost_opt: Option<&str>,
    cache: &DashMap<String, reqwest::Client>,
    base: &str,
) -> Result<(reqwest::Client, String), String> {
    let trimmed = base.trim().trim_end_matches('/');
    let Some(vhost) = vhost_opt.filter(|s| !s.is_empty()) else {
        return Ok((default_http.clone(), trimmed.to_string()));
    };
    let Some((scheme, host, port, had_explicit_port)) = parse_url_authority(trimmed) else {
        return Ok((default_http.clone(), trimmed.to_string()));
    };
    let wire_base = if had_explicit_port
        || !((scheme == "https" && port == 443) || (scheme == "http" && port == 80))
    {
        format!("{scheme}://{vhost}:{port}")
    } else {
        format!("{scheme}://{vhost}")
    };
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (ca_pem, dns_overrides, cache);
        return Ok((default_http.clone(), wire_base));
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        if host == vhost {
            return Ok((default_http.clone(), wire_base));
        }
        if let Some(hit) = cache.get(trimmed) {
            return Ok((hit.value().clone(), wire_base));
        }

        let ip = if let Some(&ov_ip) = dns_overrides.get(&host) {
            ov_ip
        } else if let Ok(parsed_ip) = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            parsed_ip
        } else {
            let mut addrs = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| {
                    format!("DNS resolution failed for validator host '{host}:{port}': {e}")
                })?;
            addrs.next().map(|sa| sa.ip()).ok_or_else(|| {
                format!("No IP address resolved for validator host '{host}:{port}'")
            })?
        };

        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(4))
            .pool_idle_timeout(Duration::from_secs(60))
            .resolve(vhost, SocketAddr::new(ip, port));
        if let Some(pem) = ca_pem {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| format!("Invalid cluster CA PEM: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        let node_client = builder.build().map_err(|e| e.to_string())?;
        cache.insert(trimmed.to_string(), node_client.clone());
        Ok((node_client, wire_base))
    }
}

fn rewrite_url_hostname(raw_url: &str, vhost_opt: Option<&str>) -> String {
    let Some(vhost) = vhost_opt.filter(|s| !s.is_empty()) else {
        return raw_url.to_string();
    };
    let Some((scheme, _, port, had_explicit_port)) = parse_url_authority(raw_url) else {
        return raw_url.to_string();
    };
    if had_explicit_port
        || !((scheme == "https" && port == 443) || (scheme == "http" && port == 80))
    {
        format!("{scheme}://{vhost}:{port}")
    } else {
        format!("{scheme}://{vhost}")
    }
}

async fn perform_handshake_single(
    http: &reqwest::Client,
    expected_platform: &str,
    wire_base: &str,
    roster_pubkeys: &BTreeMap<u64, [u8; 32]>,
    pin_to_responder_node: bool,
    target_app_id: Option<&str>,
) -> Result<PfsSessionKeys, String> {
    let single = [wire_base.to_string()];
    let (_, keys) = perform_handshake_inner(
        http,
        expected_platform,
        &single,
        roster_pubkeys,
        pin_to_responder_node,
        target_app_id,
    )
    .await?;
    Ok(keys)
}

async fn perform_handshake_inner(
    http: &reqwest::Client,
    expected_platform: &str,
    endpoints: &[String],
    roster_pubkeys: &BTreeMap<u64, [u8; 32]>,
    pin_to_responder_node: bool,
    target_app_id: Option<&str>,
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
        let mut hs_rb = http
            .post(format!("{base}/auth/v1/pki/handshake"))
            .json(&req);
        if let Some(aid) = target_app_id {
            hs_rb = hs_rb.header(HDR_TARGET_APP_ID, aid);
        }
        let mut send_res = hs_rb.send().await;
        if let Ok(ref r428) = send_res {
            if r428.status().as_u16() == 428 {
                let challenge_opt = r428
                    .headers()
                    .get(HDR_POW_CHALLENGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if let Some(ch) = challenge_opt {
                    if let Some(solution) = solve_pow_bounded(&ch) {
                        let mut retry_rb = http
                            .post(format!("{base}/auth/v1/pki/handshake"))
                            .header(HDR_POW_SOLUTION, solution)
                            .json(&req);
                        if let Some(aid) = target_app_id {
                            retry_rb = retry_rb.header(HDR_TARGET_APP_ID, aid);
                        }
                        send_res = retry_rb.send().await;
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
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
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
