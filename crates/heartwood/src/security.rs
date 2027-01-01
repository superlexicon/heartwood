//! Unified Single-Port HTTP Edge Hardening, Priority Admin Lane, Multi-Role Admin RBAC,
//! Audited `@e2ee` Decryption Grants, and `M`-of-`N` Superadmin Governance Routes.
//!
//! All client, `1`-of-admin operational, and `M`-of-`N` (`M >= 2`) superadmin endpoints share the
//! single PFS-encrypted HTTPS API port behind CloudFront / L7 load balancers:
//! - **Zero Unauthenticated Ops Reads**: `/metrics`, `/cluster/status`, `/admin/v1/rollbacks`,
//!   `/admin/v1/rollback/dry-run`, `/admin/v1/accounts/frozen`, `/admin/v1/rbac/*`, and
//!   `/admin/v1/e2ee/audit` all require a valid `Ed25519`-signed admin header (`x-hw-admin-id`).
//! - **Priority Admin Lane + Pre-Auth Failure Ban**: Valid signed admin requests bypass the public
//!   user rate-limit bucket so public traffic spikes never starve incident response, while failed
//!   `401`/`403` probes against admin/ops paths trip a tight per-IP failure bucket (`429`).
//! - **Decryption Velocity Circuit Breaker**: Operational sub-admins (`kyc_admin`, etc.) are
//!   deterministically auto-frozen across all 5+ BFT nodes if `/admin/v1/e2ee/decrypt-grant`
//!   exceeds `max_decrypt_grants_per_min`.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use dashmap::DashMap;
use heartwood_bft::{
    AccountFreezeCert, DestructiveDdlCert, KeyResetCert, MysticetiNode, RevokeAdminAccountCert,
    RevokeServiceAccountCert, RollbackCert, RollbackMultisigPolicy, RotateNodeDekCert,
    RotateSuperadminsCert, RuntimePolicyCert, UpsertAdminAccountCert, UpsertAdminRoleCert,
    UpsertServiceAccountCert, UpsertServiceRoleCert, verify_account_freeze_cert_ext,
    verify_destructive_ddl_cert, verify_key_reset_cert, verify_revoke_admin_account_cert,
    verify_revoke_service_account_cert, verify_rollback_cert, verify_rotate_dek_cert,
    verify_rotate_superadmins_cert, verify_runtime_policy_cert, verify_upsert_admin_account_cert,
    verify_upsert_admin_role_cert, verify_upsert_service_account_cert,
    verify_upsert_service_role_cert,
};
use heartwood_schema::{
    HDR_PFS_SESSION_BIND, HWS_MAX_TIMESTAMP_SKEW_MS, ROLE_ADMIN_WRAP_PREFIX,
    ROLE_SUPER_WRAP_PREFIX, canonical_admin_request_digest_with_pfs, decode_ed25519_sig_hex,
    validate_x25519_keybox_str, verify_dual_key_proof, verify_ed25519_digest,
};
use heartwood_storage::{
    AdminAccountRecord, CmdOutcome, CmdPayload, HeartwoodDatabase, RejectCode,
    RollbackCertVerifier, SecurityThreatRecord, ServiceAccountRecord, StateMachineCmd,
    ThreatEnforcementAction, ValidatorThreatObservation, VerifiedAccountFreeze,
    VerifiedAdminAccountRevoke, VerifiedAdminAccountUpsert, VerifiedAdminRoleUpsert,
    VerifiedDestructiveDdl, VerifiedRollbackMeta, VerifiedRuntimePolicy,
    VerifiedServiceAccountRevoke, VerifiedServiceAccountUpsert, VerifiedServiceRoleUpsert,
    VerifiedSuperadminRotation, canonical_validator_threat_proof_bytes,
};
use parking_lot::RwLock;
use ring::signature::{ED25519, UnparsedPublicKey as Ed25519Verifier};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::AppContext;
use crate::hws_runtime::BUILTIN_ADMIN_KEY_RESET_ID;

pub const HDR_POW_CHALLENGE: &str = "x-hw-pow-challenge";
pub const HDR_POW_SOLUTION: &str = "x-hw-pow-solution";
pub const HDR_TOPOLOGY_EPOCH: &str = "x-hw-topology-epoch";
pub const HDR_NODE_LOAD_PCT: &str = "x-hw-node-load-pct";
pub const HDR_NODE_DRAINING: &str = "x-hw-node-draining";
pub const HDR_SERVICE_ID: &str = "x-hw-service-id";

/// Extracts `x-hw-admin-id` or `x-hw-service-id`, failing closed (`401`) if both are present and differ.
pub fn extract_admin_or_service_id(
    headers: &HeaderMap,
) -> Result<Option<String>, (StatusCode, String)> {
    let read_opt = |k: &str| -> Option<String> {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    match (read_opt("x-hw-admin-id"), read_opt(HDR_SERVICE_ID)) {
        (Some(a), Some(s)) => {
            if !a.eq_ignore_ascii_case(&s) {
                Err((
                    StatusCode::UNAUTHORIZED,
                    "Conflicting x-hw-admin-id and x-hw-service-id headers".to_string(),
                ))
            } else {
                Ok(Some(a))
            }
        }
        (Some(a), None) => Ok(Some(a)),
        (None, Some(s)) => Ok(Some(s)),
        (None, None) => Ok(None),
    }
}

const ADMIN_FAIL_RPS: f64 = 5.0;
const ADMIN_FAIL_BURST: f64 = 10.0;
const MAX_EPHEMERAL_BUCKETS: usize = 65_536;
const ADMIN_STRIKE_PROMOTE_THRESHOLD: u64 = 4;
const AEAD_TAMPER_PROMOTE_THRESHOLD: u64 = 2;
const FLOOD_429_PROMOTE_THRESHOLD: u64 = 8;
const BFT_NODE_SIGN_DOMAIN: &[u8] = b"HEARTWOOD-MYSTICETI-BFT-V3:";

/// Response extension marker emitted by `envelope_encryption_middleware` on AEAD authentication failure.
#[derive(Debug, Clone, Copy)]
pub struct PfsAeadTamperStrike;

/// Pure-Rust IPv4/IPv6 CIDR network prefix matcher (`198.51.100.0/24`, `2001:db8::/48`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidrNet {
    base: IpAddr,
    prefix: u8,
}

impl IpCidrNet {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim();
        let s = s.strip_prefix("cidr:").unwrap_or(s);
        if let Some((ip_s, p_s)) = s.split_once('/') {
            let base: IpAddr = ip_s
                .trim()
                .parse()
                .map_err(|_| format!("Invalid CIDR IP '{spec}'"))?;
            let prefix: u8 = p_s
                .trim()
                .parse()
                .map_err(|_| format!("Invalid CIDR prefix '{spec}'"))?;
            let max_p = if base.is_ipv4() { 32 } else { 128 };
            if prefix > max_p {
                return Err(format!("CIDR prefix {prefix} exceeds {max_p} in '{spec}'"));
            }
            Ok(Self { base, prefix })
        } else {
            let base: IpAddr = s
                .parse()
                .map_err(|_| format!("Invalid IP/CIDR '{spec}'"))?;
            let prefix = if base.is_ipv4() { 32 } else { 128 };
            Ok(Self { base, prefix })
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(b), IpAddr::V4(x)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix);
                (u32::from(b) & mask) == (u32::from(x) & mask)
            }
            (IpAddr::V6(b), IpAddr::V6(x)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix);
                (u128::from(b) & mask) == (u128::from(x) & mask)
            }
            _ => false,
        }
    }
}

fn subnet_bucket_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let masked = u32::from(v4) & 0xFFFF_FF00;
            format!("v4_24:{masked:08x}")
        }
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (u128::MAX << 80);
            format!("v6_48:{masked:032x}")
        }
    }
}

/// Solves a Heartwood stateless `BLAKE3` Proof-of-Work challenge (`hw_pow_v1:<ts>:<bits>:<ip>:<tag>`),
/// returning `<challenge>:<counter>` for the `x-hw-pow-solution` header.
pub fn solve_blake3_pow_challenge(challenge: &str) -> Option<String> {
    let mut parts = challenge.trim().split(':');
    if parts.next()? != "hw_pow_v1" {
        return None;
    }
    let _ts = parts.next()?;
    let bits: u8 = parts.next()?.parse().ok()?;
    for counter in 0..u64::MAX {
        let msg = format!("HW_POW_SOLVE_V1:{}:{counter}", challenge.trim());
        let dig = blake3::hash(msg.as_bytes());
        if leading_zero_bits(dig.as_bytes()) >= bits as u32 {
            return Some(format!("{}:{counter}", challenge.trim()));
        }
    }
    None
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut total = 0u32;
    for &b in bytes {
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros();
            break;
        }
    }
    total
}

pub type HostedAppCorsChecker =
    Arc<dyn Fn(&HeaderMap, &Uri, &str) -> Option<bool> + Send + Sync>;

/// Shared state for HTTP security headers, live-updatable default-deny CORS, per-IP & `/24`/`/48`
/// subnet token buckets, Priority Admin Lane, stateless `BLAKE3` PoW Penalty Box, and Preemptive
/// Cross-Node Threat Intelligence sharing (`SPACE_SECURITY_THREATS`).
#[derive(Clone)]
pub struct HttpSecurityState {
    pub allowed_cors_origins: Arc<RwLock<Vec<String>>>,
    hosted_app_cors_checker: Arc<RwLock<Option<HostedAppCorsChecker>>>,
    pub rate_limit_rps: Arc<RwLock<Option<u32>>>,
    buckets: Arc<DashMap<String, (f64, Instant)>>,
    strikes: Arc<DashMap<String, u64>>,
    used_pow_nonces: Arc<DashMap<String, u64>>,
    trusted_proxies: Arc<RwLock<Vec<IpCidrNet>>>,
    replicated_ip_rules: Arc<RwLock<HashMap<IpAddr, SecurityThreatRecord>>>,
    replicated_cidr_rules: Arc<RwLock<Vec<(IpCidrNet, SecurityThreatRecord)>>>,
    local_fast_penalty: Arc<DashMap<IpAddr, u64>>,
    pending_observations: Arc<DashMap<String, ValidatorThreatObservation>>,
    promote_notify: Arc<Notify>,
    pow_secret: [u8; 32],
    pow_difficulty_bits: Arc<AtomicU8>,
    window_requests: Arc<AtomicU64>,
    window_pfs_handshakes: Arc<AtomicU64>,
    inflight_requests: Arc<AtomicU64>,
    active_sse_streams: Arc<AtomicU64>,
    synthetic_load_override: Arc<RwLock<Option<u8>>>,
    last_load_pct: Arc<AtomicU8>,
    topology_epoch: Arc<AtomicU64>,
    node_draining: Arc<AtomicBool>,
}

impl HttpSecurityState {
    pub fn new(allowed_cors_origins: Vec<String>, rate_limit_rps: Option<u32>) -> Self {
        Self::new_with_edge_shield(
            allowed_cors_origins,
            rate_limit_rps,
            b"heartwood-default-pow-secret",
            Vec::new(),
            14,
        )
    }

    pub fn new_with_edge_shield(
        allowed_cors_origins: Vec<String>,
        rate_limit_rps: Option<u32>,
        platform_secret: &[u8],
        trusted_proxy_cidrs: Vec<String>,
        pow_difficulty_bits: u8,
    ) -> Self {
        let pow_secret = blake3::derive_key("HW_CLUSTER_POW_CHALLENGE_KEY_V1", platform_secret);
        let parsed_proxies: Vec<IpCidrNet> = trusted_proxy_cidrs
            .iter()
            .filter_map(|s| IpCidrNet::parse(s).ok())
            .collect();
        Self {
            allowed_cors_origins: Arc::new(RwLock::new(allowed_cors_origins)),
            hosted_app_cors_checker: Arc::new(RwLock::new(None)),
            rate_limit_rps: Arc::new(RwLock::new(rate_limit_rps)),
            buckets: Arc::new(DashMap::new()),
            strikes: Arc::new(DashMap::new()),
            used_pow_nonces: Arc::new(DashMap::new()),
            trusted_proxies: Arc::new(RwLock::new(parsed_proxies)),
            replicated_ip_rules: Arc::new(RwLock::new(HashMap::new())),
            replicated_cidr_rules: Arc::new(RwLock::new(Vec::new())),
            local_fast_penalty: Arc::new(DashMap::new()),
            pending_observations: Arc::new(DashMap::new()),
            promote_notify: Arc::new(Notify::new()),
            pow_secret,
            pow_difficulty_bits: Arc::new(AtomicU8::new(pow_difficulty_bits.clamp(8, 24))),
            window_requests: Arc::new(AtomicU64::new(0)),
            window_pfs_handshakes: Arc::new(AtomicU64::new(0)),
            inflight_requests: Arc::new(AtomicU64::new(0)),
            active_sse_streams: Arc::new(AtomicU64::new(0)),
            synthetic_load_override: Arc::new(RwLock::new(None)),
            last_load_pct: Arc::new(AtomicU8::new(0)),
            topology_epoch: Arc::new(AtomicU64::new(0)),
            node_draining: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_synthetic_load_override(&self, pct: Option<u8>) {
        let clamped = pct.map(|v| v.min(100));
        *self.synthetic_load_override.write() = clamped;
        if let Some(v) = clamped {
            self.last_load_pct.store(v, Ordering::Release);
        }
    }

    pub fn set_topology_hints(&self, epoch: u64, load_pct: u8, draining: bool) {
        self.topology_epoch.store(epoch, Ordering::Release);
        self.last_load_pct.store(load_pct.min(100), Ordering::Release);
        self.node_draining.store(draining, Ordering::Release);
    }

    pub fn sync_topology_epoch_and_drain(&self, epoch: u64, draining: bool) {
        self.topology_epoch.store(epoch, Ordering::Release);
        self.node_draining.store(draining, Ordering::Release);
    }

    pub fn sample_and_reset_telemetry_window(&self) -> (u64, u64, u32, u32, Option<u8>) {
        let reqs = self.window_requests.swap(0, Ordering::Relaxed);
        let hs = self.window_pfs_handshakes.swap(0, Ordering::Relaxed);
        let inf = self.inflight_requests.load(Ordering::Relaxed) as u32;
        let sse = self.active_sse_streams.load(Ordering::Relaxed) as u32;
        let ov = *self.synthetic_load_override.read();
        (reqs, hs, inf, sse, ov)
    }

    pub fn sync_replicated_threats(&self, active: Vec<SecurityThreatRecord>) {
        let mut ip_map = HashMap::new();
        let mut cidr_vec = Vec::new();
        for rec in active {
            if let Some(ip_s) = rec.subject.strip_prefix("ip:") {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    self.local_fast_penalty.remove(&ip);
                    ip_map.insert(ip, rec);
                }
            } else if let Ok(net) = IpCidrNet::parse(&rec.subject) {
                cidr_vec.push((net, rec));
            }
        }
        *self.replicated_ip_rules.write() = ip_map;
        *self.replicated_cidr_rules.write() = cidr_vec;
    }

    fn resolve_client_ip(&self, req: &Request) -> (Option<IpAddr>, String, bool) {
        let peer_ip_opt = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let proxies = self.trusted_proxies.read();
        let peer_is_trusted_proxy = match peer_ip_opt {
            Some(pip) => proxies.iter().any(|net| net.contains(pip)),
            None => !proxies.is_empty(),
        };
        if peer_is_trusted_proxy {
            if let Some(xff) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            {
                // Right-most non-trusted hop prevents left-hand X-Forwarded-For spoofing!
                for hop in xff.rsplit(',') {
                    if let Ok(hip) = hop.trim().parse::<IpAddr>() {
                        if !proxies.iter().any(|net| net.contains(hip)) {
                            return (Some(hip), hip.to_string(), true);
                        }
                    }
                }
            }
        }
        match peer_ip_opt {
            Some(ip) => (Some(ip), ip.to_string(), false),
            None => (None, "local".to_string(), false),
        }
    }

    fn effective_threat_action(&self, ip: IpAddr, now_ms: u64) -> Option<ThreatEnforcementAction> {
        {
            let ip_rules = self.replicated_ip_rules.read();
            if let Some(rec) = ip_rules.get(&ip) {
                if rec.is_active_at(now_ms) {
                    return Some(rec.action);
                }
            }
        }
        {
            let cidr_rules = self.replicated_cidr_rules.read();
            let mut matched: Option<ThreatEnforcementAction> = None;
            for (net, rec) in cidr_rules.iter() {
                if rec.is_active_at(now_ms) && net.contains(ip) {
                    if rec.action == ThreatEnforcementAction::Allowlist {
                        return Some(ThreatEnforcementAction::Allowlist);
                    }
                    if rec.action == ThreatEnforcementAction::HardDrop {
                        matched = Some(ThreatEnforcementAction::HardDrop);
                    } else if matched.is_none() {
                        matched = Some(rec.action);
                    }
                }
            }
            if matched.is_some() {
                return matched;
            }
        }
        if let Some(exp) = self.local_fast_penalty.get(&ip) {
            if *exp > now_ms {
                return Some(ThreatEnforcementAction::PenaltyBox);
            }
        }
        None
    }

    fn record_strike(
        &self,
        ip_opt: Option<IpAddr>,
        is_proxied_external: bool,
        violation_kind: &str,
        threshold: u64,
        reason: &str,
    ) {
        let Some(ip) = ip_opt else { return };
        // Never auto-ban direct local loopback (`127.0.0.1` / `::1`) so local health probes & reverse proxies stay safe
        if ip.is_loopback() && !is_proxied_external {
            return;
        }
        if self.strikes.len() >= MAX_EPHEMERAL_BUCKETS {
            self.strikes.clear();
        }
        let skey = format!("{violation_kind}:{ip}");
        let count = {
            let mut e = self.strikes.entry(skey).or_insert(0);
            *e += 1;
            *e
        };
        if count >= threshold {
            let now_ms = current_unix_ms();
            self.local_fast_penalty.insert(ip, now_ms + 5 * 60_000);
            let subject = format!("ip:{ip}");
            self.pending_observations
                .entry(subject.clone())
                .and_modify(|obs| {
                    obs.local_strikes = obs.local_strikes.saturating_add(1);
                })
                .or_insert_with(|| ValidatorThreatObservation {
                    subject,
                    violation_kind: violation_kind.to_string(),
                    reason: reason.to_string(),
                    local_strikes: count,
                });
            self.promote_notify.notify_one();
        }
    }

    pub fn issue_pow_challenge(&self, ip_str: &str) -> (String, u8) {
        let ts = current_unix_ms();
        let bits = self.pow_difficulty_bits.load(Ordering::Relaxed);
        let tag = self.compute_pow_tag(ts, bits, ip_str);
        (format!("hw_pow_v1:{ts}:{bits}:{ip_str}:{tag}"), bits)
    }

    pub fn verify_pow_solution(&self, ip_str: &str, solution_hdr: &str) -> bool {
        let trimmed = solution_hdr.trim();
        let Some((challenge_part, counter_s)) = trimmed.rsplit_once(':') else {
            return false;
        };
        let Ok(counter) = counter_s.parse::<u64>() else {
            return false;
        };
        let parts: Vec<&str> = challenge_part.split(':').collect();
        if parts.len() != 5 || parts[0] != "hw_pow_v1" {
            return false;
        }
        let (Ok(ts), Ok(bits)) = (parts[1].parse::<u64>(), parts[2].parse::<u8>()) else {
            return false;
        };
        let min_bits = self.pow_difficulty_bits.load(Ordering::Relaxed);
        let now_ms = current_unix_ms();
        if bits < min_bits || parts[3] != ip_str || now_ms.abs_diff(ts) > 60_000 {
            return false;
        }
        let expected_tag = self.compute_pow_tag(ts, bits, ip_str);
        if parts[4].len() != expected_tag.len()
            || parts[4]
                .bytes()
                .zip(expected_tag.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                != 0
        {
            return false;
        }
        let msg = format!("HW_POW_SOLVE_V1:{challenge_part}:{counter}");
        let dig = blake3::hash(msg.as_bytes());
        if leading_zero_bits(dig.as_bytes()) < bits as u32 {
            return false;
        }
        if self.used_pow_nonces.len() >= 16_384 {
            self.used_pow_nonces.retain(|_, exp| *exp > now_ms);
        }
        self.used_pow_nonces
            .insert(parts[4].to_string(), ts + 60_000)
            .is_none()
    }

    fn compute_pow_tag(&self, ts: u64, bits: u8, ip_str: &str) -> String {
        let mut h = blake3::Hasher::new_keyed(&self.pow_secret);
        h.update(format!("HW_POW_TAG_V1:{ts}:{bits}:{ip_str}").as_bytes());
        hex::encode(&h.finalize().as_bytes()[0..16])
    }

    /// Spawns the rate-capped, coalesced background promoter that broadcasts confirmed local
    /// attack strikes to all sibling validators via `CmdPayload::ReportValidatorThreats` so peers
    /// preemptively shield themselves before the attacker pivots nodes!
    pub fn spawn_preemptive_threat_promoter(
        &self,
        bft: Arc<MysticetiNode>,
    ) -> tokio::task::JoinHandle<()> {
        let sec = self.clone();
        tokio::spawn(async move {
            loop {
                sec.promote_notify.notified().await;
                if bft.is_draining() {
                    break;
                }
                // Brief 20 ms coalescing window so a 50,000-packet burst collapses into 1 batch
                tokio::time::sleep(Duration::from_millis(20)).await;
                if bft.is_draining() {
                    break;
                }
                let mut batch = Vec::new();
                let keys: Vec<String> = sec
                    .pending_observations
                    .iter()
                    .take(64)
                    .map(|e| e.key().clone())
                    .collect();
                for k in keys {
                    if let Some((_, obs)) = sec.pending_observations.remove(&k) {
                        batch.push(obs);
                    }
                }
                if batch.is_empty() {
                    continue;
                }
                let ts = current_unix_ms();
                let nonce = Uuid::now_v7().to_string();
                let node_id = bft.node_id();
                let proof =
                    canonical_validator_threat_proof_bytes(node_id, &nonce, ts, &batch);
                let sig = bft.sign_node_proof(&proof);
                let cmd = StateMachineCmd {
                    idempotency_key: format!("sec:vthreat:{node_id}:{nonce}"),
                    payload: CmdPayload::ReportValidatorThreats {
                        reporter_node_id: node_id,
                        batch_nonce: nonce,
                        timestamp_ms: ts,
                        observations: batch,
                        validator_sig: sig,
                    },
                };
                let _ = bft.submit_write_guaranteed_inclusion(cmd).await;
                // Strict rate cap (`<= ~6` compact batches/sec/validator) prevents consensus write amplification!
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    }

    pub fn update_live(&self, origins: Vec<String>, rps: Option<u32>) {
        *self.allowed_cors_origins.write() = origins;
        *self.rate_limit_rps.write() = rps;
        self.buckets.clear();
    }

    pub fn set_hosted_app_cors_checker(&self, checker: HostedAppCorsChecker) {
        *self.hosted_app_cors_checker.write() = Some(checker);
    }

    fn is_origin_allowed_for_req(&self, headers: &HeaderMap, uri: &Uri, origin: &str) -> bool {
        if let Some(ref checker) = *self.hosted_app_cors_checker.read() {
            if let Some(app_decision) = checker(headers, uri, origin) {
                return app_decision;
            }
        }
        self.is_origin_allowed(origin)
    }

    fn is_origin_allowed(&self, origin: &str) -> bool {
        self.allowed_cors_origins.read().iter().any(|o| o == origin)
    }

    fn check_rate_limit(&self, key: &str, rps: f64, burst: f64) -> bool {
        if self.buckets.len() >= MAX_EPHEMERAL_BUCKETS {
            self.buckets.clear();
        }
        let now = Instant::now();
        let mut entry = self.buckets.entry(key.to_string()).or_insert((burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * rps).min(burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }

    fn has_admin_fail_allowance(&self, client_ip: &str) -> bool {
        let key = format!("adm_fail:{client_ip}");
        let now = Instant::now();
        let mut entry = self.buckets.entry(key).or_insert((ADMIN_FAIL_BURST, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * ADMIN_FAIL_RPS).min(ADMIN_FAIL_BURST);
        entry.1 = now;
        entry.0 >= 1.0
    }

    fn charge_admin_auth_failure(&self, client_ip: &str) {
        let key = format!("adm_fail:{client_ip}");
        let now = Instant::now();
        let mut entry = self.buckets.entry(key).or_insert((ADMIN_FAIL_BURST, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = ((entry.0 + elapsed * ADMIN_FAIL_RPS).min(ADMIN_FAIL_BURST) - 1.0).max(0.0);
        entry.1 = now;
    }
}

/// Bridges all `heartwood_bft` `M`-of-`N` governance certificate verifiers and `Ed25519` operational
/// admin signature verification into `heartwood_storage`'s deterministic wave executor.
pub struct BftRollbackCertVerifier {
    pub live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    pub governance_admin_pubkey: Option<[u8; 32]>,
    pub bft: Arc<MysticetiNode>,
    pub sec_state: HttpSecurityState,
    pub allow_key_reset: Arc<AtomicBool>,
    pub require_encrypted_payloads: Arc<AtomicBool>,
    pub scoped_app: Option<(String, HeartwoodDatabase)>,
    pub expected_platform_scope: Option<String>,
}

impl BftRollbackCertVerifier {
    fn active_policy(&self) -> Result<RollbackMultisigPolicy, String> {
        self.live_policy
            .read()
            .clone()
            .ok_or_else(|| "No active superadmin multisig policy on node".to_string())
    }

    fn target_db(&self) -> &HeartwoodDatabase {
        match &self.scoped_app {
            Some((_, db)) => db,
            None => self.bft.db(),
        }
    }

    fn check_nonce_scope(&self, nonce: &str) -> Result<(), String> {
        match &self.scoped_app {
            Some((app_id, _)) => {
                let prefix = format!("app:{app_id}:");
                if !nonce.starts_with(&prefix) {
                    return Err(format!(
                        "Cross-app governance replay rejected: cert nonce for app '{app_id}' must start with '{prefix}'"
                    ));
                }
                Ok(())
            }
            None => {
                if nonce.starts_with("app:") {
                    return Err(
                        "Hosted-app governance certificate cannot be replayed on Tier-1 Platform governance"
                            .into(),
                    );
                }
                Ok(())
            }
        }
    }
}

impl RollbackCertVerifier for BftRollbackCertVerifier {
    fn verify_rollback_cert(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedRollbackMeta, String> {
        let policy = self.active_policy()?;
        let cert: RollbackCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid RollbackCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        let signers = verify_rollback_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedRollbackMeta {
            target_lsn: cert.target_lsn,
            expected_head_lsn: cert.expected_head_lsn,
            reason: cert.reason,
            nonce: cert.nonce,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_and_apply_superadmin_rotation(
        &self,
        cert_bytes: &[u8],
        expected_next_epoch: u64,
        now_ms: u64,
    ) -> Result<VerifiedSuperadminRotation, String> {
        let policy = self.active_policy()?;
        let cert: RotateSuperadminsCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid RotateSuperadminsCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        if let Some(ref exp_plat) = self.expected_platform_scope {
            if cert.platform.trim() != exp_plat.trim() {
                return Err(format!(
                    "RotateSuperadminsCert platform '{}' does not match expected scope '{exp_plat}'",
                    cert.platform
                ));
            }
        }
        if cert.epoch != expected_next_epoch {
            return Err(format!(
                "RotateSuperadminsCert epoch mismatch: expected {expected_next_epoch}, got {}",
                cert.epoch
            ));
        }
        let (signers, new_policy) =
            verify_rotate_superadmins_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        *self.live_policy.write() = Some(new_policy.clone());
        if self.scoped_app.is_none() {
            self.bft.set_superadmin_multisig_policy(new_policy.clone());
        }
        Ok(VerifiedSuperadminRotation {
            epoch: cert.epoch,
            new_threshold: new_policy.threshold,
            new_operator_pubkeys: new_policy.operator_pubkeys,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_account_freeze(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAccountFreeze, String> {
        let policy = self.active_policy()?;
        let cert: AccountFreezeCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid AccountFreezeCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        // Allow active operational admins holding `"accounts:freeze"` to trigger emergency freeze (`freeze == true`),
        // while `unfreeze` (`freeze == false`) strictly requires `M`-of-`N` superadmins!
        let snap = self.target_db().storage().latest_snapshot();
        let roles_map = HeartwoodDatabase::read_all_admin_roles_on(&*snap, None);
        let accounts = HeartwoodDatabase::read_all_admin_accounts_on(&*snap, None);
        let extra_freezers: Vec<[u8; 32]> = accounts
            .values()
            .filter(|a| a.is_active() && a.has_permission(&roles_map, "accounts:freeze"))
            .map(|a| a.ed25519_pubkey)
            .collect();
        let signers = verify_account_freeze_cert_ext(&policy, &extra_freezers, &cert, now_ms)
            .map_err(|e| e.to_string())?;
        Ok(VerifiedAccountFreeze {
            principal_id: cert.principal_id,
            freeze: cert.freeze,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_destructive_ddl(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedDestructiveDdl, String> {
        let policy = self.active_policy()?;
        let cert: DestructiveDdlCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid DestructiveDdlCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        let signers =
            verify_destructive_ddl_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedDestructiveDdl {
            sql: cert.sql,
            expected_head_lsn: cert.expected_head_lsn,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_and_apply_runtime_policy(
        &self,
        cert_bytes: &[u8],
        expected_next_epoch: u64,
        now_ms: u64,
    ) -> Result<VerifiedRuntimePolicy, String> {
        let policy = self.active_policy()?;
        let cert: RuntimePolicyCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid RuntimePolicyCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        if cert.epoch != expected_next_epoch {
            return Err(format!(
                "RuntimePolicyCert epoch mismatch: expected {expected_next_epoch}, got {}",
                cert.epoch
            ));
        }
        let signers =
            verify_runtime_policy_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        self.sec_state
            .update_live(cert.allowed_cors_origins.clone(), cert.public_rate_limit_rps);
        self.allow_key_reset
            .store(cert.allow_superadmin_key_reset, Ordering::Release);
        self.require_encrypted_payloads
            .store(cert.require_encrypted_payloads, Ordering::Release);
        Ok(VerifiedRuntimePolicy {
            epoch: cert.epoch,
            allowed_cors_origins: cert.allowed_cors_origins,
            public_rate_limit_rps: cert.public_rate_limit_rps,
            allow_superadmin_key_reset: cert.allow_superadmin_key_reset,
            require_encrypted_payloads: cert.require_encrypted_payloads,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_upsert_admin_role(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminRoleUpsert, String> {
        let policy = self.active_policy()?;
        let cert: UpsertAdminRoleCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid UpsertAdminRoleCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        if let Some(ref sup_w) = cert.wrapped_for_superadmin_role {
            validate_x25519_keybox_str("wrapped_for_superadmin_role", ROLE_SUPER_WRAP_PREFIX, sup_w)
                .map_err(|e| e.to_string())?;
        }
        for (aid, w) in &cert.wrapped_for_admins {
            validate_x25519_keybox_str(&format!("wrapped_for_admins[{aid}]"), ROLE_ADMIN_WRAP_PREFIX, w)
                .map_err(|e| e.to_string())?;
        }
        let (signers, _) =
            verify_upsert_admin_role_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedAdminRoleUpsert {
            role_name: cert.role_name,
            permissions: cert.permissions,
            key_epoch: cert.key_epoch,
            role_x25519_pubkey_hex: cert.role_x25519_pubkey_hex,
            wrapped_for_superadmin_role: cert.wrapped_for_superadmin_role,
            wrapped_for_admins: cert.wrapped_for_admins,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_upsert_admin_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminAccountUpsert, String> {
        let policy = self.active_policy()?;
        let cert: UpsertAdminAccountCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid UpsertAdminAccountCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        for (rname, w) in &cert.wrapped_role_keys {
            validate_x25519_keybox_str(&format!("wrapped_role_keys[{rname}]"), ROLE_ADMIN_WRAP_PREFIX, w)
                .map_err(|e| e.to_string())?;
        }
        let (signers, ed_pk, x_pk) =
            verify_upsert_admin_account_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedAdminAccountUpsert {
            admin_id: cert.admin_id,
            label: cert.label,
            ed25519_pubkey: ed_pk,
            x25519_pubkey: x_pk,
            roles: cert.roles,
            direct_permissions: cert.direct_permissions,
            max_decrypt_grants_per_min: cert.max_decrypt_grants_per_min,
            wrapped_role_keys: cert.wrapped_role_keys,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_revoke_admin_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedAdminAccountRevoke, String> {
        let policy = self.active_policy()?;
        let cert: RevokeAdminAccountCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid RevokeAdminAccountCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        let signers =
            verify_revoke_admin_account_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedAdminAccountRevoke {
            admin_id: cert.admin_id,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_upsert_service_role(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedServiceRoleUpsert, String> {
        let policy = self.active_policy()?;
        let cert: UpsertServiceRoleCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid UpsertServiceRoleCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        for (sid, w) in &cert.wrapped_for_services {
            validate_x25519_keybox_str(
                &format!("wrapped_for_services[{sid}]"),
                ROLE_ADMIN_WRAP_PREFIX,
                w,
            )
            .map_err(|e| e.to_string())?;
        }
        let (signers, _) =
            verify_upsert_service_role_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedServiceRoleUpsert {
            role_name: cert.role_name,
            mode: cert.mode,
            query_tables: cert.query_tables,
            stream_tables: cert.stream_tables,
            permissions: cert.permissions,
            key_epoch: cert.key_epoch,
            role_x25519_pubkey_hex: cert.role_x25519_pubkey_hex,
            wrapped_for_services: cert.wrapped_for_services,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_upsert_service_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedServiceAccountUpsert, String> {
        let policy = self.active_policy()?;
        let cert: UpsertServiceAccountCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid UpsertServiceAccountCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        for (rname, w) in &cert.wrapped_role_keys {
            validate_x25519_keybox_str(
                &format!("wrapped_role_keys[{rname}]"),
                ROLE_ADMIN_WRAP_PREFIX,
                w,
            )
            .map_err(|e| e.to_string())?;
        }
        let (signers, ed_pk, x_pk) = verify_upsert_service_account_cert(&policy, &cert, now_ms)
            .map_err(|e| e.to_string())?;
        Ok(VerifiedServiceAccountUpsert {
            service_id: cert.service_id,
            label: cert.label,
            ed25519_pubkey: ed_pk,
            x25519_pubkey: x_pk,
            mode_override: cert.mode_override,
            service_roles: cert.service_roles,
            extra_query_tables: cert.extra_query_tables,
            extra_stream_tables: cert.extra_stream_tables,
            extra_permissions: cert.extra_permissions,
            max_decrypt_grants_per_min: cert.max_decrypt_grants_per_min,
            wrapped_role_keys: cert.wrapped_role_keys,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_revoke_service_account(
        &self,
        cert_bytes: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedServiceAccountRevoke, String> {
        let policy = self.active_policy()?;
        let cert: RevokeServiceAccountCert = serde_json::from_slice(cert_bytes)
            .map_err(|e| format!("Invalid RevokeServiceAccountCert JSON: {e}"))?;
        self.check_nonce_scope(&cert.nonce)?;
        let signers =
            verify_revoke_service_account_cert(&policy, &cert, now_ms).map_err(|e| e.to_string())?;
        Ok(VerifiedServiceAccountRevoke {
            service_id: cert.service_id,
            reason: cert.reason,
            authorized_by: signers.into_iter().map(hex::encode).collect(),
        })
    }

    fn verify_admin_ed25519_sig(
        &self,
        pubkey: &[u8; 32],
        digest: &[u8; 32],
        sig: &[u8],
    ) -> Result<(), String> {
        verify_ed25519_digest(pubkey, digest, sig).map_err(|e| e.to_string())
    }

    fn active_superadmin_policy(&self) -> Option<(usize, Vec<[u8; 32]>)> {
        if let Some(p) = self.live_policy.read().clone() {
            return Some((p.threshold, p.operator_pubkeys));
        }
        self.governance_admin_pubkey.map(|pk| (1, vec![pk]))
    }

    fn sync_active_superadmin_pubkeys(&self, threshold: usize, active_pubkeys: Vec<[u8; 32]>) {
        if self.live_policy.read().is_some() && active_pubkeys.len() >= threshold.max(2) {
            let updated = RollbackMultisigPolicy {
                threshold,
                operator_pubkeys: active_pubkeys,
            };
            *self.live_policy.write() = Some(updated.clone());
            if self.scoped_app.is_none() {
                self.bft.set_superadmin_multisig_policy(updated);
            }
        }
    }

    fn verify_validator_threat_report(
        &self,
        reporter_node_id: u64,
        proof_bytes: &[u8],
        sig: &[u8],
    ) -> Result<usize, String> {
        let healthy = self.bft.active_healthy_member_nodes();
        let peer = healthy
            .iter()
            .find(|m| m.node_id == reporter_node_id)
            .ok_or_else(|| {
                format!("Reporter node {reporter_node_id} is not an active healthy BFT validator")
            })?;
        let dig = *blake3::hash(proof_bytes).as_bytes();
        let mut signed_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + 32);
        signed_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
        signed_msg.extend_from_slice(&dig);
        Ed25519Verifier::new(&ED25519, &peer.ed25519_pubkey)
            .verify(&signed_msg, sig)
            .map_err(|_| "Forged validator threat report Ed25519 signature".to_string())?;
        let f = self.bft.status().max_byzantine_faults;
        Ok((f + 1).max(2))
    }

    fn sync_active_security_threats(&self, active_threats: Vec<SecurityThreatRecord>) {
        self.sec_state.sync_replicated_threats(active_threats);
    }

    fn verify_node_autoscale_signature(
        &self,
        signer_node_id: u64,
        expected_elastic_pubkey: Option<[u8; 32]>,
        proof_bytes: &[u8],
        sig: &[u8],
    ) -> Result<(usize, usize, usize), String> {
        let expected_pk = match expected_elastic_pubkey {
            Some(pk) => pk,
            None => {
                let healthy = self.bft.active_healthy_member_nodes();
                healthy
                    .iter()
                    .find(|m| m.node_id == signer_node_id)
                    .map(|m| m.ed25519_pubkey)
                    .ok_or_else(|| {
                        format!("Node {signer_node_id} is not an active healthy Core Validator")
                    })?
            }
        };
        let dig = *blake3::hash(proof_bytes).as_bytes();
        let mut signed_msg = Vec::with_capacity(BFT_NODE_SIGN_DOMAIN.len() + 32);
        signed_msg.extend_from_slice(BFT_NODE_SIGN_DOMAIN);
        signed_msg.extend_from_slice(&dig);
        Ed25519Verifier::new(&ED25519, &expected_pk)
            .verify(&signed_msg, sig)
            .map_err(|_| format!("Forged autoscale Ed25519 signature from node {signer_node_id}"))?;
        let st = self.bft.status();
        Ok((st.max_byzantine_faults, st.quorum_size, st.members.len()))
    }
}

pub fn extract_pfs_session_bind(headers: &HeaderMap) -> Option<String> {
    headers
        .get(HDR_PFS_SESSION_BIND)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Verifies `1`-of-any-authorized-admin `Ed25519`-signed request headers (`x-hw-admin-id`,
/// `x-hw-nonce`, `x-hw-timestamp-ms`, `x-hw-signature`, and optional `x-hw-pfs-session`) against
/// Heartwood's replicated RBAC state.
/// Any active admin holding `"superadmin"` automatically satisfies every operational role & permission!
pub fn verify_signed_admin_headers(
    db: &HeartwoodDatabase,
    endpoint_id: &str,
    headers: &HeaderMap,
    sign_bytes: &[u8],
    any_roles: &[String],
    required_perms: &[String],
) -> Result<(AdminAccountRecord, String, u64, [u8; 64]), (StatusCode, String)> {
    let get_h = |k: &str| -> Result<String, (StatusCode, String)> {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, format!("Missing required admin header '{k}'")))
    };
    if headers.contains_key(HDR_SERVICE_ID) {
        return Err((
            StatusCode::FORBIDDEN,
            "Machine ServicePrincipals (x-hw-service-id) cannot access human admin/governance endpoints; use x-hw-admin-id".to_string(),
        ));
    }
    let raw_admin_id = get_h("x-hw-admin-id")?;
    let nonce = get_h("x-hw-nonce")?;
    let timestamp_ms: u64 = get_h("x-hw-timestamp-ms")?
        .parse()
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid x-hw-timestamp-ms".to_string()))?;
    let sig_hex = get_h("x-hw-signature")?;
    let sig_bytes = decode_ed25519_sig_hex(&sig_hex)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let pfs_sid = extract_pfs_session_bind(headers);

    let now_ms = current_unix_ms();
    if timestamp_ms == 0 || now_ms.abs_diff(timestamp_ms) > HWS_MAX_TIMESTAMP_SKEW_MS {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!(
                "Admin signature timestamp must be non-zero and within {}s skew window",
                HWS_MAX_TIMESTAMP_SKEW_MS / 1000
            ),
        ));
    }

    let snap = db.storage().latest_snapshot();
    let admin = db
        .resolve_admin_account_on(&*snap, None, &raw_admin_id)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                format!("Unknown admin account '{raw_admin_id}'"),
            )
        })?;
    if !admin.is_active() {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Admin account '{}' is revoked/frozen: {}",
                admin.admin_id,
                admin.revoked_reason.as_deref().unwrap_or("revoked")
            ),
        ));
    }

    let digest = canonical_admin_request_digest_with_pfs(
        pfs_sid.as_deref(),
        endpoint_id,
        &raw_admin_id,
        &nonce,
        timestamp_ms,
        sign_bytes,
    );
    verify_ed25519_digest(&admin.ed25519_pubkey, &digest, &sig_bytes)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    let roles_map = HeartwoodDatabase::read_all_admin_roles_on(&*snap, None);
    if !admin.satisfies_auth(&roles_map, any_roles, required_perms) {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Admin '{}' (roles={:?}) lacks required role {:?} or permission {:?}",
                admin.admin_id, admin.roles, any_roles, required_perms
            ),
        ));
    }

    // Non-BFT read/dry-run/upload endpoints enforce strict single-use `x-hw-nonce` anti-replay!
    let is_non_bft_read_or_upload = endpoint_id.starts_with("GET ")
        || endpoint_id == "POST /admin/v1/rollback/dry-run"
        || endpoint_id.contains(" /blobs");
    if is_non_bft_read_or_upload {
        db.check_and_record_read_nonce(
            "admin",
            &admin.admin_id,
            endpoint_id,
            &nonce,
            now_ms,
            HWS_MAX_TIMESTAMP_SKEW_MS * 2 + 5_000,
        )
        .map_err(|msg| (StatusCode::UNAUTHORIZED, msg))?;
    }

    Ok((admin, nonce, timestamp_ms, sig_bytes))
}

/// Verifies `Ed25519`-signed non-human Side-App `ServicePrincipal` headers (`x-hw-service-id`,
/// `x-hw-nonce`, `x-hw-timestamp-ms`, `x-hw-signature`, `x-hw-pfs-session`) strictly against
/// `SPACE_SERVICE_ACCOUNTS` + `SPACE_SERVICE_ROLES` (isolated from human `SPACE_ADMIN_ACCOUNTS`).
pub fn verify_signed_service_headers(
    db: &HeartwoodDatabase,
    endpoint_id: &str,
    headers: &HeaderMap,
    sign_bytes: &[u8],
    endpoint_is_mutation: Option<bool>,
    any_roles: &[String],
    required_perms: &[String],
) -> Result<(ServiceAccountRecord, String, u64, [u8; 64]), (StatusCode, String)> {
    if headers.contains_key("x-hw-admin-id") {
        return Err((
            StatusCode::FORBIDDEN,
            "Service endpoints strictly require 'x-hw-service-id' (not human 'x-hw-admin-id')"
                .to_string(),
        ));
    }
    let get_h = |k: &str| -> Result<String, (StatusCode, String)> {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    format!("Missing required service header '{k}'"),
                )
            })
    };
    let raw_service_id = get_h(HDR_SERVICE_ID)?;
    let nonce = get_h("x-hw-nonce")?;
    let timestamp_ms: u64 = get_h("x-hw-timestamp-ms")?
        .parse()
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid x-hw-timestamp-ms".to_string()))?;
    let sig_hex = get_h("x-hw-signature")?;
    let sig_bytes =
        decode_ed25519_sig_hex(&sig_hex).map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let pfs_sid = extract_pfs_session_bind(headers);

    let now_ms = current_unix_ms();
    if timestamp_ms == 0 || now_ms.abs_diff(timestamp_ms) > HWS_MAX_TIMESTAMP_SKEW_MS {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!(
                "Service signature timestamp must be non-zero and within {}s skew window",
                HWS_MAX_TIMESTAMP_SKEW_MS / 1000
            ),
        ));
    }

    let snap = db.storage().latest_snapshot();
    let svc = db
        .resolve_service_account_on(&*snap, None, &raw_service_id)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                format!("Unknown service principal '{raw_service_id}'"),
            )
        })?;
    if !svc.is_active() {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "Service principal '{}' is revoked/frozen: {}",
                svc.service_id,
                svc.revoked_reason.as_deref().unwrap_or("revoked")
            ),
        ));
    }

    let digest = canonical_admin_request_digest_with_pfs(
        pfs_sid.as_deref(),
        endpoint_id,
        &raw_service_id,
        &nonce,
        timestamp_ms,
        sign_bytes,
    );
    verify_ed25519_digest(&svc.ed25519_pubkey, &digest, &sig_bytes)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    let s_roles = HeartwoodDatabase::read_all_service_roles_on(&*snap, None);
    if let Some(is_mut) = endpoint_is_mutation {
        svc.satisfies_endpoint_auth(&s_roles, is_mut, any_roles, required_perms)
            .map_err(|msg| (StatusCode::FORBIDDEN, msg))?;
    }

    Ok((svc, nonce, timestamp_ms, sig_bytes))
}

fn is_admin_or_ops_path(path: &str, headers: &HeaderMap) -> bool {
    path.starts_with("/admin/")
        || path.starts_with("/platform/")
        || path.starts_with("/service/")
        || path == "/metrics"
        || path == "/cluster/status"
        || headers.contains_key("x-hw-admin-id")
        || headers.contains_key(HDR_SERVICE_ID)
}

/// Axum middleware enforcing security headers, default-deny CORS, per-IP public token buckets,
/// and the Unified Single-Port **Priority Admin Lane + Pre-Auth Failure Ban**.
pub async fn security_headers_cors_and_ratelimit(
    State(sec): State<HttpSecurityState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let origin_opt = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // 1. Default-deny CORS preflight check (per-app isolated when targeting a hosted app!)
    if method == Method::OPTIONS {
        if let Some(ref origin) = origin_opt {
            if sec.is_origin_allowed_for_req(req.headers(), req.uri(), origin) {
                let mut resp = StatusCode::NO_CONTENT.into_response();
                apply_cors_headers(&mut resp, origin);
                apply_security_headers(&mut resp);
                return resp;
            }
            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "CORS origin denied" })),
            )
                .into_response();
            apply_security_headers(&mut resp);
            return resp;
        }
    }

    let (client_ip_opt, client_ip, is_proxied_ext) = sec.resolve_client_ip(&req);
    let admin_lane = is_admin_or_ops_path(&path, req.headers());

    // 1b. Preemptive Distributed L7 Edge Shield (`< 50 ns` RAM check across replicated threats!)
    if path != "/healthz" && path != "/readyz" {
        if let Some(ip) = client_ip_opt {
            match sec.effective_threat_action(ip, current_unix_ms()) {
                Some(ThreatEnforcementAction::Allowlist) | None => {}
                Some(ThreatEnforcementAction::HardDrop) => {
                    let mut resp = (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Blocked by distributed Heartwood L7 threat shield",
                            "enforcement": "hard_drop"
                        })),
                    )
                        .into_response();
                    apply_security_headers(&mut resp);
                    return resp;
                }
                Some(ThreatEnforcementAction::PenaltyBox) => {
                    // In PenaltyBox:
                    // (a) Unsigned / unauthenticated admin & ops probes are preemptively blocked (`403`)!
                    if admin_lane
                        && !((req.headers().contains_key("x-hw-admin-id")
                            || req.headers().contains_key(HDR_SERVICE_ID))
                            && req.headers().contains_key("x-hw-signature"))
                    {
                        let mut resp = (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "Preemptively blocked by distributed L7 penalty box",
                                "enforcement": "penalty_box"
                            })),
                        )
                            .into_response();
                        apply_security_headers(&mut resp);
                        return resp;
                    }
                    // (b) Unauthenticated onboarding (`/auth/v1/pki/handshake` or plaintext `/auth/v1/register`)
                    //     requires a stateless `BLAKE3` Proof-of-Work micro-puzzle (`428 Precondition Required`),
                    //     while existing `Ed25519`-authenticated users on shared CGNAT keep working uninterrupted!
                    let needs_pow = path == "/auth/v1/pki/handshake"
                        || (path == "/auth/v1/register"
                            && !req.headers().contains_key("x-hw-envelope-ticket"));
                    if needs_pow {
                        let pow_ok = req
                            .headers()
                            .get(HDR_POW_SOLUTION)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|sol| sec.verify_pow_solution(&client_ip, sol));
                        if !pow_ok {
                            let (challenge, bits) = sec.issue_pow_challenge(&client_ip);
                            let mut resp = (
                                StatusCode::PRECONDITION_REQUIRED,
                                Json(serde_json::json!({
                                    "error": "Proof-of-Work required by distributed L7 penalty box",
                                    "enforcement": "penalty_box",
                                    "pow_challenge": challenge,
                                    "difficulty_bits": bits
                                })),
                            )
                                .into_response();
                            if let Ok(hv) = HeaderValue::from_str(&challenge) {
                                resp.headers_mut().insert(HDR_POW_CHALLENGE, hv);
                            }
                            apply_security_headers(&mut resp);
                            return resp;
                        }
                    }
                }
            }
        }
    }

    if admin_lane {
        // Priority Admin Lane: never throttled by public user load, BUT gated by a strict
        // Pre-Auth Admin Failure bucket so brute-force / invalid-sig CPU floods get 429 immediately!
        if !sec.has_admin_fail_allowance(&client_ip) {
            sec.record_strike(
                client_ip_opt,
                is_proxied_ext,
                "admin_auth_brute_force",
                ADMIN_STRIKE_PROMOTE_THRESHOLD,
                "Repeated failed authentication probes on admin/ops endpoints",
            );
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "Admin authentication failure rate limit exceeded"
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            apply_security_headers(&mut resp);
            return resp;
        }
    } else {
        // 2. Public Per-IP & Subnet (`/24` IPv4, `/48` IPv6) token-bucket rate limiter
        let cur_rps = *sec.rate_limit_rps.read();
        if let Some(base_rps) = cur_rps {
            if base_rps > 0 && path != "/healthz" && path != "/readyz" {
                let is_sensitive_public = (method == Method::POST && path == "/auth/v1/register")
                    || (method == Method::POST && path == "/blobs/upload/init")
                    || (method == Method::POST && path == "/blobs");
                let (bucket_key, rps, burst) = if is_sensitive_public {
                    let tight = (base_rps as f64 / 10.0).max(2.0);
                    (format!("pub_sens:{client_ip}"), tight, (tight * 2.0).max(10.0))
                } else {
                    let r = base_rps as f64;
                    (format!("pub:{client_ip}"), r, (r * 2.0).max(20.0))
                };
                let subnet_ok = client_ip_opt.is_none_or(|ip| {
                    let sub_r = (base_rps as f64 * 4.0).max(20.0);
                    sec.check_rate_limit(
                        &format!("sub:{}", subnet_bucket_key(ip)),
                        sub_r,
                        sub_r * 2.0,
                    )
                });
                if !subnet_ok || !sec.check_rate_limit(&bucket_key, rps, burst) {
                    sec.record_strike(
                        client_ip_opt,
                        is_proxied_ext,
                        "rate_flood_escalation",
                        FLOOD_429_PROMOTE_THRESHOLD,
                        "Sustained HTTP rate-limit flood overrun",
                    );
                    let mut resp = (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(serde_json::json!({ "error": "Rate limit exceeded" })),
                    )
                        .into_response();
                    resp.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                    apply_security_headers(&mut resp);
                    return resp;
                }
            }
        }
    }

    let is_handshake_path = req.uri().path() == "/auth/v1/pki/handshake";
    let is_sse_path = req.uri().path().starts_with("/realtime/");
    sec.window_requests.fetch_add(1, Ordering::Relaxed);
    if is_handshake_path {
        sec.window_pfs_handshakes.fetch_add(1, Ordering::Relaxed);
    }
    struct InflightGuard(Arc<AtomicU64>);
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    sec.inflight_requests.fetch_add(1, Ordering::Relaxed);
    let _inflight_guard = InflightGuard(Arc::clone(&sec.inflight_requests));
    let _sse_guard = if is_sse_path {
        sec.active_sse_streams.fetch_add(1, Ordering::Relaxed);
        Some(InflightGuard(Arc::clone(&sec.active_sse_streams)))
    } else {
        None
    };

    let req_headers_snapshot = req.headers().clone();
    let req_uri_snapshot = req.uri().clone();
    let mut resp = next.run(req).await;
    if resp.extensions().get::<PfsAeadTamperStrike>().is_some() {
        sec.record_strike(
            client_ip_opt,
            is_proxied_ext,
            "pfs_aead_tamper",
            AEAD_TAMPER_PROMOTE_THRESHOLD,
            "Tampered PFS ChaCha20-Poly1305 AEAD ciphertext or session ticket",
        );
    }
    if admin_lane && matches!(resp.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        sec.charge_admin_auth_failure(&client_ip);
        sec.record_strike(
            client_ip_opt,
            is_proxied_ext,
            "admin_auth_brute_force",
            ADMIN_STRIKE_PROMOTE_THRESHOLD,
            "Failed cryptographic authentication on admin/ops endpoint",
        );
    }
    apply_security_headers(&mut resp);
    // Piggyback zero-polling cluster topology epoch, live node load %, and graceful drain hints!
    {
        let h = resp.headers_mut();
        let topo_ep = sec.topology_epoch.load(Ordering::Acquire);
        let load_pct = sec.last_load_pct.load(Ordering::Acquire);
        if let Ok(hv) = HeaderValue::from_str(&topo_ep.to_string()) {
            h.insert(header::HeaderName::from_static(HDR_TOPOLOGY_EPOCH), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&load_pct.to_string()) {
            h.insert(header::HeaderName::from_static(HDR_NODE_LOAD_PCT), hv);
        }
        if sec.node_draining.load(Ordering::Acquire) {
            h.insert(
                header::HeaderName::from_static(HDR_NODE_DRAINING),
                HeaderValue::from_static("1"),
            );
        }
    }
    if let Some(ref origin) = origin_opt {
        if sec.is_origin_allowed_for_req(&req_headers_snapshot, &req_uri_snapshot, origin) {
            apply_cors_headers(&mut resp, origin);
        }
    }
    resp
}

fn apply_security_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

pub(crate) fn apply_cors_headers(resp: &mut Response, origin: &str) {
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(origin) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "content-type, x-hw-app-id, x-hw-principal-id, x-hw-admin-id, x-hw-service-id, x-hw-key-id, x-hw-nonce, x-hw-timestamp-ms, x-hw-signature, x-hw-min-lsn, last-event-id, x-hw-envelope-ticket, x-hw-envelope-nonce, x-hw-enc-query, x-hw-pow-solution",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("x-commit-lsn, x-applied-lsn, x-hw-app-id, x-hw-asset-blake3, x-hw-envelope-nonce, x-hw-envelope-sse, x-hw-pow-challenge, x-hw-topology-epoch, x-hw-node-load-pct, x-hw-node-draining"),
    );
}

#[derive(serde::Deserialize)]
struct RollbackDryRunReq {
    target_lsn: u64,
    #[serde(default)]
    skip_tables: Vec<String>,
}

#[derive(serde::Deserialize)]
struct RollbackExecuteReq {
    cert: RollbackCert,
    #[serde(default)]
    skip_tables: Vec<String>,
}

#[derive(serde::Deserialize)]
struct KeyResetExecuteReq {
    cert: KeyResetCert,
}

#[derive(serde::Deserialize)]
struct RotateSuperadminsReq {
    cert: RotateSuperadminsCert,
}

#[derive(serde::Deserialize)]
struct AccountFreezeReq {
    cert: AccountFreezeCert,
}

#[derive(serde::Deserialize)]
struct DestructiveDdlReq {
    cert: DestructiveDdlCert,
}

#[derive(serde::Deserialize)]
struct RuntimePolicyReq {
    cert: RuntimePolicyCert,
}

#[derive(serde::Deserialize)]
struct RotateDekReq {
    cert: RotateNodeDekCert,
    new_dek_hex: String,
}

#[derive(serde::Deserialize)]
struct UpsertRoleReq {
    cert: UpsertAdminRoleCert,
}

#[derive(serde::Deserialize)]
struct UpsertAdminReq {
    cert: UpsertAdminAccountCert,
}

#[derive(serde::Deserialize)]
struct RevokeAdminReq {
    cert: RevokeAdminAccountCert,
}

#[derive(serde::Deserialize)]
struct UpsertServiceRoleReq {
    cert: UpsertServiceRoleCert,
}

#[derive(serde::Deserialize)]
struct UpsertServiceAccountReq {
    cert: UpsertServiceAccountCert,
}

#[derive(serde::Deserialize)]
struct RevokeServiceAccountReq {
    cert: RevokeServiceAccountCert,
}

#[derive(serde::Deserialize)]
struct DecryptGrantReq {
    target_principal_id: String,
    scope: String,
    reason: String,
}

/// Opt-in `M`-of-`N` superadmin lost-both-keys recovery (`POST /admin/v1/keys/reset`).
pub fn key_reset_admin_router(
    ctx: AppContext,
    live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    allow_key_reset: Arc<AtomicBool>,
) -> Router {
    Router::new().route(
        "/admin/v1/keys/reset",
        post(move |Json(req): Json<KeyResetExecuteReq>| {
            let ctx = ctx.clone();
            let live_policy = Arc::clone(&live_policy);
            let allow_key_reset = Arc::clone(&allow_key_reset);
            async move {
                if !allow_key_reset.load(Ordering::Acquire) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Superadmin key reset is disabled (allow_superadmin_key_reset = false)"
                        })),
                    )
                        .into_response();
                }
                let Some(policy) = live_policy.read().clone() else {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                    )
                        .into_response();
                };
                let now_ms = current_unix_ms();
                if let Err(msg) = ctx.check_gov_nonce_scope(&req.cert.nonce) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": msg })),
                    )
                        .into_response();
                }
                if let Err(e) = verify_key_reset_cert(&policy, &req.cert, now_ms) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                if let Err(e) = verify_dual_key_proof(
                    BUILTIN_ADMIN_KEY_RESET_ID,
                    &req.cert.principal_id,
                    &req.cert.nonce,
                    req.cert.expires_at_ms,
                    &req.cert.device_key_id,
                    &req.cert.device_pubkey,
                    &req.cert.device_sig,
                    &req.cert.recovery_key_id,
                    &req.cert.recovery_pubkey,
                    &req.cert.recovery_sig,
                ) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                let req_bytes = match serde_json::to_vec(&req.cert) {
                    Ok(b) => b,
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                };
                let dev_sig = match heartwood_schema::decode_ed25519_sig_hex(&req.cert.device_sig) {
                    Ok(s) => s.to_vec(),
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                };
                let idemp = format!(
                    "gov:key_reset:{}:{}",
                    req.cert.principal_id, req.cert.nonce
                );
                match ctx
                    .submit_scoped_cmd(StateMachineCmd {
                        idempotency_key: idemp,
                        payload: CmdPayload::SignedEndpointCall {
                            endpoint_id: BUILTIN_ADMIN_KEY_RESET_ID.to_string(),
                            principal_id: req.cert.principal_id.clone(),
                            key_id: req.cert.device_key_id.clone(),
                            nonce: req.cert.nonce.clone(),
                            timestamp_ms: req.cert.expires_at_ms,
                            req_bytes,
                            client_sig: dev_sig,
                            pfs_session_id: None,
                        },
                    })
                    .await
                {
                    Ok(CmdOutcome::SqlOk {
                        lsn, rows_affected, ..
                    }) => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "principal_id": req.cert.principal_id,
                            "device_key_id": req.cert.device_key_id,
                            "recovery_key_id": req.cert.recovery_key_id,
                            "commit_lsn": lsn,
                            "rows_affected": rows_affected
                        })),
                    )
                        .into_response(),
                    Ok(CmdOutcome::Rejected { code, message }) => {
                        (map_gov_reject(code), Json(serde_json::json!({ "error": message })))
                            .into_response()
                    }
                    Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                        .into_response(),
                    Err(e) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response(),
                }
            }
        }),
    )
}

/// Builds all Unified Single-Port Admin Governance, RBAC, and Audited `@e2ee` Decryption-Grant routes.
pub fn rollback_admin_router(
    ctx: AppContext,
    db: HeartwoodDatabase,
    live_policy: Arc<RwLock<Option<RollbackMultisigPolicy>>>,
    required_e2ee_scopes: BTreeMap<String, Vec<String>>,
) -> Router {
    let db_list = db.clone();
    let db_dry = db.clone();
    let db_frozen = db.clone();
    let db_freeze_check = db.clone();
    let db_roles = db.clone();
    let db_admins = db.clone();
    let db_sroles = db.clone();
    let db_svcs = db.clone();
    let db_audit = db.clone();
    let db_threats = db.clone();
    let db_ban = db.clone();
    let db_unban = db.clone();
    let db_dec = db;

    let pol_rb = Arc::clone(&live_policy);
    let pol_rot_sa = Arc::clone(&live_policy);
    let pol_freeze = Arc::clone(&live_policy);
    let pol_ddl = Arc::clone(&live_policy);
    let pol_pol = Arc::clone(&live_policy);
    let pol_role_up = Arc::clone(&live_policy);
    let pol_adm_up = Arc::clone(&live_policy);
    let pol_adm_rev = Arc::clone(&live_policy);
    let pol_srole_up = Arc::clone(&live_policy);
    let pol_svc_up = Arc::clone(&live_policy);
    let pol_svc_rev = Arc::clone(&live_policy);

    let ctx_rb = ctx.clone();
    let ctx_rot_sa = ctx.clone();
    let ctx_freeze = ctx.clone();
    let ctx_ddl = ctx.clone();
    let ctx_pol = ctx.clone();
    let ctx_dek = ctx.clone();
    let ctx_role_up = ctx.clone();
    let ctx_adm_up = ctx.clone();
    let ctx_adm_rev = ctx.clone();
    let ctx_srole_up = ctx.clone();
    let ctx_svc_up = ctx.clone();
    let ctx_svc_rev = ctx.clone();
    let ctx_ban = ctx.clone();
    let ctx_unban = ctx.clone();
    let ctx_dec = ctx;
    let scopes_arc = Arc::new(required_e2ee_scopes);

    Router::new()
        .route(
            "/admin/v1/rollbacks",
            get(move |headers: HeaderMap| {
                let db = db_list.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/rollbacks",
                        &headers,
                        b"",
                        &[],
                        &["ops:rollback:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_rollback_audit() {
                        Ok(records) => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "rollbacks": records })),
                        )
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rollback/dry-run",
            post(move |headers: HeaderMap, body: Bytes| {
                let db = db_dry.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "POST /admin/v1/rollback/dry-run",
                        &headers,
                        &body,
                        &[],
                        &["ops:rollback:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    let req: RollbackDryRunReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    };
                    match db.dry_run_rollback_to_lsn(req.target_lsn, &req.skip_tables) {
                        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
                        Err(e) => (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rollback/execute",
            post(move |Json(req): Json<RollbackExecuteReq>| {
                let ctx = ctx_rb.clone();
                let pol = Arc::clone(&pol_rb);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(msg) = ctx.check_gov_nonce_scope(&req.cert.nonce) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": msg })),
                        )
                            .into_response();
                    }
                    if let Err(e) = verify_rollback_cert(&policy, &req.cert, current_unix_ms()) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!("gov:rollback:{}:{}", req.cert.target_lsn, req.cert.nonce);
                    match ctx
                        .submit_scoped_cmd(StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RollbackToLsn {
                                cert_bytes,
                                skip_tables: req.skip_tables,
                            },
                        })
                        .await
                    {
                        Ok(CmdOutcome::RolledBack {
                            lsn,
                            target_lsn,
                            tables_rolled_back,
                            events_reversed,
                            rows_affected,
                        }) => {
                            let mut resp = (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "commit_lsn": lsn,
                                    "target_lsn": target_lsn,
                                    "tables_rolled_back": tables_rolled_back,
                                    "events_reversed": events_reversed,
                                    "rows_affected": rows_affected
                                })),
                            )
                                .into_response();
                            if let Ok(hv) = HeaderValue::from_str(&lsn.to_string()) {
                                resp.headers_mut().insert("x-commit-lsn", hv);
                            }
                            resp
                        }
                        Ok(CmdOutcome::Rejected { code, message }) => {
                            (map_gov_reject(code), Json(serde_json::json!({ "error": message })))
                                .into_response()
                        }
                        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                            .into_response(),
                        Err(e) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/governance/rotate-superadmins",
            post(move |Json(req): Json<RotateSuperadminsReq>| {
                let ctx = ctx_rot_sa.clone();
                let pol = Arc::clone(&pol_rot_sa);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_rotate_superadmins_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!("gov:rot_sa:{}:{}", req.cert.epoch, req.cert.nonce);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RotateSuperadmins { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/accounts/frozen",
            get(move |headers: HeaderMap| {
                let db = db_frozen.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/accounts/frozen",
                        &headers,
                        b"",
                        &[],
                        &["accounts:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_frozen_principals() {
                        Ok(list) => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "frozen_principals": list })),
                        )
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/accounts/freeze",
            post(move |Json(req): Json<AccountFreezeReq>| {
                let ctx = ctx_freeze.clone();
                let pol = Arc::clone(&pol_freeze);
                let db = db_freeze_check.clone();
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    let extra_freezers: Vec<[u8; 32]> = {
                        let snap = db.storage().latest_snapshot();
                        let roles_map = HeartwoodDatabase::read_all_admin_roles_on(&*snap, None);
                        let accounts = HeartwoodDatabase::read_all_admin_accounts_on(&*snap, None);
                        accounts
                            .values()
                            .filter(|a| {
                                a.is_active() && a.has_permission(&roles_map, "accounts:freeze")
                            })
                            .map(|a| a.ed25519_pubkey)
                            .collect()
                    };
                    if let Err(e) = verify_account_freeze_cert_ext(
                        &policy,
                        &extra_freezers,
                        &req.cert,
                        current_unix_ms(),
                    ) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:freeze:{}:{}:{}",
                        req.cert.principal_id, req.cert.freeze, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::SetAccountFreeze { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/ddl/destructive",
            post(move |Json(req): Json<DestructiveDdlReq>| {
                let ctx = ctx_ddl.clone();
                let pol = Arc::clone(&pol_ddl);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_destructive_ddl_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!("gov:ddl:{}", req.cert.nonce);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::AuthorizedDestructiveDdl { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/policy/update",
            post(move |Json(req): Json<RuntimePolicyReq>| {
                let ctx = ctx_pol.clone();
                let pol = Arc::clone(&pol_pol);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_runtime_policy_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!("gov:policy:{}:{}", req.cert.epoch, req.cert.nonce);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::UpdateRuntimePolicy { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/roles",
            get(move |headers: HeaderMap| {
                let db = db_roles.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/rbac/roles",
                        &headers,
                        b"",
                        &[],
                        &[],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_admin_roles() {
                        Ok(roles) => (StatusCode::OK, Json(serde_json::json!({ "roles": roles })))
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rbac/roles/upsert",
            post(move |Json(req): Json<UpsertRoleReq>| {
                let ctx = ctx_role_up.clone();
                let pol = Arc::clone(&pol_role_up);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_upsert_admin_role_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    if let Some(ref sup_w) = req.cert.wrapped_for_superadmin_role {
                        if let Err(e) = validate_x25519_keybox_str(
                            "wrapped_for_superadmin_role",
                            ROLE_SUPER_WRAP_PREFIX,
                            sup_w,
                        ) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }
                    for (aid, w) in &req.cert.wrapped_for_admins {
                        if let Err(e) = validate_x25519_keybox_str(
                            &format!("wrapped_for_admins[{aid}]"),
                            ROLE_ADMIN_WRAP_PREFIX,
                            w,
                        ) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:rbac_role:{}:{}:{}",
                        req.cert.role_name, req.cert.key_epoch, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::UpsertAdminRole { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/admins",
            get(move |headers: HeaderMap| {
                let db = db_admins.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/rbac/admins",
                        &headers,
                        b"",
                        &[],
                        &["rbac:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_admin_accounts() {
                        Ok(list) => {
                            let safe: Vec<serde_json::Value> = list
                                .into_iter()
                                .map(|a| {
                                    serde_json::json!({
                                        "admin_id": a.admin_id,
                                        "label": a.label,
                                        "ed25519_pubkey_hex": hex::encode(a.ed25519_pubkey),
                                        "x25519_pubkey_hex": hex::encode(a.x25519_pubkey),
                                        "roles": a.roles,
                                        "direct_permissions": a.direct_permissions,
                                        "max_decrypt_grants_per_min": a.max_decrypt_grants_per_min,
                                        "active": a.is_active(),
                                        "revoked_at_hlc": a.revoked_at_hlc,
                                        "revoked_reason": a.revoked_reason,
                                    })
                                })
                                .collect();
                            (StatusCode::OK, Json(serde_json::json!({ "admins": safe })))
                                .into_response()
                        }
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rbac/admins/upsert",
            post(move |Json(req): Json<UpsertAdminReq>| {
                let ctx = ctx_adm_up.clone();
                let pol = Arc::clone(&pol_adm_up);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_upsert_admin_account_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    for (rname, w) in &req.cert.wrapped_role_keys {
                        if let Err(e) = validate_x25519_keybox_str(
                            &format!("wrapped_role_keys[{rname}]"),
                            ROLE_ADMIN_WRAP_PREFIX,
                            w,
                        ) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!("gov:rbac_adm_up:{}:{}", req.cert.admin_id, req.cert.nonce);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::UpsertAdminAccount { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/admins/revoke",
            post(move |Json(req): Json<RevokeAdminReq>| {
                let ctx = ctx_adm_rev.clone();
                let pol = Arc::clone(&pol_adm_rev);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(e) =
                        verify_revoke_admin_account_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:rbac_adm_rev:{}:{}",
                        req.cert.admin_id, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RevokeAdminAccount { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/service-roles",
            get(move |headers: HeaderMap| {
                let db = db_sroles.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/rbac/service-roles",
                        &headers,
                        b"",
                        &[],
                        &["rbac:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_service_roles() {
                        Ok(list) => {
                            let safe: Vec<serde_json::Value> = list
                                .into_iter()
                                .map(|r| {
                                    serde_json::json!({
                                        "role_name": r.role_name,
                                        "mode": r.mode.as_str(),
                                        "query_tables": r.query_tables,
                                        "stream_tables": r.stream_tables,
                                        "permissions": r.permissions,
                                        "key_epoch": r.key_epoch,
                                        "role_x25519_pubkey_hex": r.role_x25519_pubkey_hex,
                                    })
                                })
                                .collect();
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "service_roles": safe })),
                            )
                                .into_response()
                        }
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rbac/service-roles/upsert",
            post(move |Json(req): Json<UpsertServiceRoleReq>| {
                let ctx = ctx_srole_up.clone();
                let pol = Arc::clone(&pol_srole_up);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(msg) = ctx.check_gov_nonce_scope(&req.cert.nonce) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": msg })),
                        )
                            .into_response();
                    }
                    if let Err(e) =
                        verify_upsert_service_role_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    for (sid, w) in &req.cert.wrapped_for_services {
                        if let Err(e) = validate_x25519_keybox_str(
                            &format!("wrapped_for_services[{sid}]"),
                            ROLE_ADMIN_WRAP_PREFIX,
                            w,
                        ) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:rbac_srole_up:{}:{}",
                        req.cert.role_name, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::UpsertServiceRole { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/services",
            get(move |headers: HeaderMap| {
                let db = db_svcs.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/rbac/services",
                        &headers,
                        b"",
                        &[],
                        &["rbac:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    let snap = db.storage().latest_snapshot();
                    let s_roles = HeartwoodDatabase::read_all_service_roles_on(&*snap, None);
                    match db.list_service_accounts() {
                        Ok(list) => {
                            let safe: Vec<serde_json::Value> = list
                                .into_iter()
                                .map(|s| {
                                    serde_json::json!({
                                        "service_id": s.service_id,
                                        "label": s.label,
                                        "ed25519_pubkey_hex": hex::encode(s.ed25519_pubkey),
                                        "x25519_pubkey_hex": hex::encode(s.x25519_pubkey),
                                        "effective_mode": s.effective_mode(&s_roles).as_str(),
                                        "mode_override": s.mode_override.map(|m| m.as_str()),
                                        "service_roles": s.service_roles,
                                        "effective_query_tables": s.effective_query_tables(&s_roles),
                                        "effective_stream_specs": s.effective_stream_specs(&s_roles),
                                        "effective_permissions": s.effective_permissions(&s_roles),
                                        "max_decrypt_grants_per_min": s.max_decrypt_grants_per_min,
                                        "active": s.is_active(),
                                        "revoked_at_hlc": s.revoked_at_hlc,
                                        "revoked_reason": s.revoked_reason,
                                    })
                                })
                                .collect();
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "services": safe })),
                            )
                                .into_response()
                        }
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/rbac/services/upsert",
            post(move |Json(req): Json<UpsertServiceAccountReq>| {
                let ctx = ctx_svc_up.clone();
                let pol = Arc::clone(&pol_svc_up);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(msg) = ctx.check_gov_nonce_scope(&req.cert.nonce) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": msg })),
                        )
                            .into_response();
                    }
                    if let Err(e) =
                        verify_upsert_service_account_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    for (rname, w) in &req.cert.wrapped_role_keys {
                        if let Err(e) = validate_x25519_keybox_str(
                            &format!("wrapped_role_keys[{rname}]"),
                            ROLE_ADMIN_WRAP_PREFIX,
                            w,
                        ) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:rbac_svc_up:{}:{}",
                        req.cert.service_id, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::UpsertServiceAccount { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/rbac/services/revoke",
            post(move |Json(req): Json<RevokeServiceAccountReq>| {
                let ctx = ctx_svc_rev.clone();
                let pol = Arc::clone(&pol_svc_rev);
                async move {
                    let Some(policy) = pol.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if let Err(msg) = ctx.check_gov_nonce_scope(&req.cert.nonce) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": msg })),
                        )
                            .into_response();
                    }
                    if let Err(e) =
                        verify_revoke_service_account_cert(&policy, &req.cert, current_unix_ms())
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    let Ok(cert_bytes) = serde_json::to_vec(&req.cert) else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let idemp = format!(
                        "gov:rbac_svc_rev:{}:{}",
                        req.cert.service_id, req.cert.nonce
                    );
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RevokeServiceAccount { cert_bytes },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/e2ee/decrypt-grant",
            post(move |headers: HeaderMap, body: Bytes| {
                let ctx = ctx_dec.clone();
                let db = db_dec.clone();
                let scopes = Arc::clone(&scopes_arc);
                async move {
                    let (admin, nonce, timestamp_ms, sig_bytes) = match verify_signed_admin_headers(
                        &db,
                        "POST /admin/v1/e2ee/decrypt-grant",
                        &headers,
                        &body,
                        &[],
                        &[],
                    ) {
                        Ok(ok) => ok,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    let raw_admin_id = admin.admin_id;
                    let req: DecryptGrantReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    };
                    let scope_low = req.scope.trim().to_ascii_lowercase();
                    let allowed_roles = scopes.get(&scope_low).cloned().unwrap_or_default();
                    let pfs_session_id = extract_pfs_session_bind(&headers);
                    let idemp = format!("adm:dec:{raw_admin_id}:{nonce}");
                    match ctx
                        .submit_scoped_cmd(StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::RequestDecryptionGrant {
                                admin_id: raw_admin_id,
                                target_principal_id: req.target_principal_id,
                                scope_id: scope_low,
                                reason: req.reason,
                                nonce,
                                timestamp_ms,
                                req_bytes: body.to_vec(),
                                admin_sig: sig_bytes.to_vec(),
                                allowed_roles,
                                pfs_session_id,
                            },
                        })
                        .await
                    {
                        Ok(CmdOutcome::DecryptionGrantIssued {
                            lsn,
                            scope_id,
                            key_epoch,
                            wrapped_scope_key,
                            role_wrapped_for_admin,
                            role_wrapped_for_superadmin,
                            superadmin_epoch,
                            superadmin_wrapped_for_admin,
                        }) => (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "audit_lsn": lsn,
                                "scope": scope_id,
                                "key_epoch": key_epoch,
                                "wrapped_scope_key": wrapped_scope_key,
                                "role_wrapped_for_admin": role_wrapped_for_admin,
                                "role_wrapped_for_superadmin": role_wrapped_for_superadmin,
                                "superadmin_epoch": superadmin_epoch,
                                "superadmin_wrapped_for_admin": superadmin_wrapped_for_admin,
                            })),
                        )
                            .into_response(),
                        Ok(CmdOutcome::DecryptionCircuitBreakerTripped {
                            lsn,
                            admin_id,
                            message,
                        }) => (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({
                                "audit_lsn": lsn,
                                "admin_id": admin_id,
                                "auto_frozen": true,
                                "error": message
                            })),
                        )
                            .into_response(),
                        Ok(CmdOutcome::Rejected { code, message }) => {
                            (map_gov_reject(code), Json(serde_json::json!({ "error": message })))
                                .into_response()
                        }
                        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                            .into_response(),
                        Err(e) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/e2ee/audit",
            get(move |headers: HeaderMap| {
                let db = db_audit.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/e2ee/audit",
                        &headers,
                        b"",
                        &[],
                        &["e2ee:audit:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_decryption_audit() {
                        Ok(entries) => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "audit_entries": entries })),
                        )
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/storage/rotate-dek",
            post(move |Json(req): Json<RotateDekReq>| {
                let ctx = ctx_dek.clone();
                let live_policy = Arc::clone(&live_policy);
                async move {
                    if ctx.scoped_app_id().is_some() {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "Validator physical DEK rotation is a Tier-1 Platform Superadmin power, not a Per-App power"
                            })),
                        )
                            .into_response();
                    }
                    let Some(policy) = live_policy.read().clone() else {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": "No superadmin multisig policy active" })),
                        )
                            .into_response();
                    };
                    if req.cert.node_id != ctx.node_id() {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": format!(
                                    "RotateNodeDekCert targets node {}, but this is node {}",
                                    req.cert.node_id,
                                    ctx.node_id()
                                )
                            })),
                        )
                            .into_response();
                    }
                    let Ok(dek_vec) = hex::decode(req.new_dek_hex.trim()) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "Invalid new_dek_hex" })),
                        )
                            .into_response();
                    };
                    let Ok(new_dek): Result<[u8; 32], _> = dek_vec.try_into() else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "new_dek_hex must be 32 bytes (64 hex chars)" })),
                        )
                            .into_response();
                    };
                    let actual_b3 = blake3::hash(&new_dek).to_hex().to_string();
                    if !actual_b3.eq_ignore_ascii_case(req.cert.new_dek_blake3_hex.trim()) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "new_dek_hex does not match M-of-N signed new_dek_blake3_hex commitment"
                            })),
                        )
                            .into_response();
                    }
                    if let Err(e) = verify_rotate_dek_cert(&policy, &req.cert, current_unix_ms()) {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    match ctx.bft.rotate_local_disk_encryption_key(new_dek) {
                        Ok(()) => (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "ok": true,
                                "node_id": ctx.node_id(),
                                "new_dek_blake3_hex": actual_b3
                            })),
                        )
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/security/threats",
            get(move |headers: HeaderMap| {
                let db = db_threats.clone();
                async move {
                    if let Err((st, msg)) = verify_signed_admin_headers(
                        &db,
                        "GET /admin/v1/security/threats",
                        &headers,
                        b"",
                        &[],
                        &["security:read".to_string()],
                    ) {
                        return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                    }
                    match db.list_security_threats(current_unix_ms()) {
                        Ok(list) => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "active_threats": list })),
                        )
                            .into_response(),
                        Err(e) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": e.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/admin/v1/security/threats/ban",
            post(move |headers: HeaderMap, body: Bytes| {
                let db = db_ban.clone();
                let ctx = ctx_ban.clone();
                async move {
                    if ctx.scoped_app_id().is_some() {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "Global cluster IP/CIDR threat rules are Tier-1 Platform powers, not Per-App powers"
                            })),
                        )
                            .into_response();
                    }
                    let (adm, nonce, timestamp_ms, sig_bytes) = match verify_signed_admin_headers(
                        &db,
                        "POST /admin/v1/security/threats/ban",
                        &headers,
                        &body,
                        &[],
                        &["security:ban".to_string()],
                    ) {
                        Ok(ok) => ok,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    #[derive(serde::Deserialize)]
                    struct AdminThreatBanReq {
                        subject: String,
                        action: ThreatEnforcementAction,
                        #[serde(default)]
                        ttl_ms: Option<u64>,
                        reason: String,
                    }
                    let req: AdminThreatBanReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    };
                    let pfs_session_id = extract_pfs_session_bind(&headers);
                    let idemp = format!("sec:adm_ban:{}:{nonce}", adm.admin_id);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::AdminMutateSecurityThreat {
                                admin_id: adm.admin_id,
                                subject: req.subject,
                                action: Some(req.action),
                                ttl_ms: req.ttl_ms,
                                reason: req.reason,
                                nonce,
                                timestamp_ms,
                                req_bytes: body.to_vec(),
                                admin_sig: sig_bytes.to_vec(),
                                pfs_session_id,
                            },
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/admin/v1/security/threats/unban",
            post(move |headers: HeaderMap, body: Bytes| {
                let db = db_unban.clone();
                let ctx = ctx_unban.clone();
                async move {
                    if ctx.scoped_app_id().is_some() {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "Global cluster IP/CIDR threat rules are Tier-1 Platform powers, not Per-App powers"
                            })),
                        )
                            .into_response();
                    }
                    let (adm, nonce, timestamp_ms, sig_bytes) = match verify_signed_admin_headers(
                        &db,
                        "POST /admin/v1/security/threats/unban",
                        &headers,
                        &body,
                        &[],
                        &["security:unban".to_string()],
                    ) {
                        Ok(ok) => ok,
                        Err((st, msg)) => {
                            return (st, Json(serde_json::json!({ "error": msg }))).into_response();
                        }
                    };
                    #[derive(serde::Deserialize)]
                    struct AdminThreatUnbanReq {
                        subject: String,
                        reason: String,
                    }
                    let req: AdminThreatUnbanReq = match serde_json::from_slice(&body) {
                        Ok(r) => r,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({ "error": e.to_string() })),
                            )
                                .into_response();
                        }
                    };
                    let pfs_session_id = extract_pfs_session_bind(&headers);
                    let idemp = format!("sec:adm_unban:{}:{nonce}", adm.admin_id);
                    submit_gov_cmd(
                        &ctx,
                        StateMachineCmd {
                            idempotency_key: idemp,
                            payload: CmdPayload::AdminMutateSecurityThreat {
                                admin_id: adm.admin_id,
                                subject: req.subject,
                                action: None,
                                ttl_ms: None,
                                reason: req.reason,
                                nonce,
                                timestamp_ms,
                                req_bytes: body.to_vec(),
                                admin_sig: sig_bytes.to_vec(),
                                pfs_session_id,
                            },
                        },
                    )
                    .await
                }
            }),
        )
}

async fn submit_gov_cmd(ctx: &AppContext, cmd: StateMachineCmd) -> Response {
    match ctx.submit_scoped_cmd(cmd).await {
        Ok(CmdOutcome::GovernanceUpdated { lsn, epoch, action }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "commit_lsn": lsn,
                "epoch": epoch,
                "action": action
            })),
        )
            .into_response(),
        Ok(CmdOutcome::SecurityThreatsUpdated {
            lsn,
            active_threats,
        }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "commit_lsn": lsn,
                "active_threats": active_threats
            })),
        )
            .into_response(),
        Ok(CmdOutcome::AccountFreezeChanged {
            lsn,
            principal_id,
            frozen,
        }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "commit_lsn": lsn,
                "principal_id": principal_id,
                "frozen": frozen
            })),
        )
            .into_response(),
        Ok(CmdOutcome::Rejected { code, message }) => {
            (map_gov_reject(code), Json(serde_json::json!({ "error": message }))).into_response()
        }
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn map_gov_reject(code: RejectCode) -> StatusCode {
    match code {
        RejectCode::Unauthorized => StatusCode::FORBIDDEN,
        RejectCode::NotFound => StatusCode::NOT_FOUND,
        RejectCode::WriteConflict | RejectCode::UniqueConstraint => StatusCode::CONFLICT,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
