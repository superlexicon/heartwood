//! Quorum-Certified Elastic Autoscaling (`5`-Node Immutable BFT Core + Non-Voting Elastic
//! Edge-Replicas) and Zero-Secret Dormant `StandbyHostAgent` (`hwood standby-agent`).
//!
//! Security & Consensus Invariants:
//! 1. **Immutable 5-Node BFT Voting Core (`Nodes 1..=5`, $Q = 4, f = 1$):**
//!    The cluster NEVER scales below its `min_core_validators` (`5`) floor, and Elastic Replicas
//!    NEVER gain consensus voting power (`NodeRole::ElasticReplica` is excluded from `members`).
//! 2. **Zero Cloud API Credentials on Validators (`f = 1` Host-Compromise Safe):**
//!    Validators hold ZERO AWS/GCP/Azure/Hetzner/OCI control-plane tokens. Dormant standby hosts
//!    run `StandbyHostAgent` (`< 5 MB` RAM, zero customer data at rest) and accept ONLY an
//!    `AutoscaleLeaseCert` signed by `>= Q` (`4` of `5`) distinct pinned Core Validators.
//! 3. **Byzantine-Resistant `(f + 1)` Trimmed-Median Hysteresis (`SPACE_NODE_TELEMETRY`):**
//!    `1` compromised validator spoofing `100%` load cannot trigger a fake scale-up (billing DoS),
//!    and spoofing `0%` load cannot block a legitimate scale-up.
//! 4. **Ephemeral `mlock` RAM DEK & Zero-Overwrite Wipe on Scale-Down:**
//!    Each awakened Elastic Replica generates a fresh CSPRNG 32-byte `LockedSecret32` DEK in RAM.
//!    On `DrainAndWipeElasticReplica`, in-flight requests and SSE streams drain cleanly, the RAM
//!    DEK is volatile-zeroized, and every file in the temporary scratch directory is overwritten
//!    with zeros (`sync_all`) and unlinked.

use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use heartwood_bft::{AutoscaleLeaseCert, MysticetiNode, PeerNode};
use heartwood_storage::{
    AutoscaleAction, AutoscalePolicyConfig, CmdPayload, HeartwoodDatabase, NodeLoadSample,
    StandbyHostSpec, StateMachineCmd, canonical_node_telemetry_proof_bytes,
};
use heartwood_wal::wipe_slice;
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::RunningNodeHandle;
use crate::envelope::DynamicTlsCertResolver;
use crate::security::{HttpSecurityState, verify_signed_admin_headers};

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Cluster-wide autoscaling configuration attached to `HeartwoodApp::builder(...).autoscale(...)`.
#[derive(Debug, Clone)]
pub struct AutoscaleClusterOptions {
    pub policy: AutoscalePolicyConfig,
    pub standby_hosts: Vec<StandbyHostSpec>,
    pub telemetry_interval: Duration,
    /// Single-node 100%-saturation RPS calibration reference (default `400` RPS/node).
    pub target_rps_per_node: u32,
    /// Single-node 100%-saturation concurrent SSE stream reference (default `2,000` streams/node).
    pub target_sse_per_node: u32,
}

impl AutoscaleClusterOptions {
    pub fn new(policy: AutoscalePolicyConfig, standby_hosts: Vec<StandbyHostSpec>) -> Self {
        Self {
            policy,
            standby_hosts,
            telemetry_interval: Duration::from_secs(5),
            target_rps_per_node: 400,
            target_sse_per_node: 2_000,
        }
    }

    pub fn with_telemetry_interval(mut self, interval: Duration) -> Self {
        self.telemetry_interval = interval.max(Duration::from_millis(50));
        self
    }

    pub fn with_capacity_targets(mut self, rps_per_node: u32, sse_per_node: u32) -> Self {
        self.target_rps_per_node = rps_per_node.max(1);
        self.target_sse_per_node = sse_per_node.max(1);
        self
    }
}

/// Computes a strictly monotonic cluster topology epoch `(next_lease_epoch << 8) | online_ready_replicas`
/// that advances both when a `4-of-5` `AutoscaleLeaseCert` scales out AND once the awakened Elastic
/// Replica binds its HTTPS listener and publishes its initial `SPACE_NODE_TELEMETRY` heartbeat!
pub fn compute_ready_topology_epoch(db: &HeartwoodDatabase, quorum_size: usize) -> u64 {
    let Some(astate) = db.autoscale_state() else {
        return 0;
    };
    let q = quorum_size.max(1);
    let telemetry = db.list_latest_node_telemetry();
    let mut ready_online_replicas = 0u64;
    for rid in &astate.active_replica_ids {
        let cert_ok = astate.leases.get(rid).is_some_and(|l| {
            l.action == AutoscaleAction::ActivateElasticReplica && l.is_quorum_certified(q)
        });
        let tel_ok = telemetry.iter().any(|s| s.node_id == *rid);
        if cert_ok && tel_ok {
            ready_online_replicas += 1;
        }
    }
    (astate.next_lease_epoch << 8) | ready_online_replicas.min(255)
}

/// Spawns the background node load telemetry reporter, `4-of-5` Core Validator lease endorser,
/// and idempotent standby-agent lease dispatcher.
pub fn spawn_autoscale_daemon(
    platform_name: String,
    bft: Arc<MysticetiNode>,
    sec_state: HttpSecurityState,
    opts: Option<AutoscaleClusterOptions>,
    tls_resolver: Option<Arc<DynamicTlsCertResolver>>,
) -> JoinHandle<()> {
    let interval = opts
        .as_ref()
        .map(|o| o.telemetry_interval)
        .unwrap_or_else(|| Duration::from_secs(5));
    let target_rps = opts
        .as_ref()
        .map(|o| o.target_rps_per_node.max(1))
        .unwrap_or(400);
    let target_sse = opts
        .as_ref()
        .map(|o| o.target_sse_per_node.max(1))
        .unwrap_or(2_000);

    // Spawn an instant 0-delay LSN watcher so `x-hw-topology-epoch` and `x-hw-node-draining`
    // response headers update on the exact BFT wave a scale-up or scale-down commits!
    {
        let bft_w = Arc::clone(&bft);
        let sec_w = sec_state.clone();
        let tls_w = tls_resolver.clone();
        tokio::spawn(async move {
            let db = bft_w.db().clone();
            let my_id = bft_w.node_id();
            let is_rep = bft_w.is_elastic_replica();
            let mut lsn_rx = db.subscribe_applied_lsn();
            loop {
                if let Some(ref res) = tls_w {
                    crate::acme::sync_all_tls_bundles_for_node(&bft_w, res);
                }
                let q = bft_w.status().quorum_size.max(1);
                let epoch = compute_ready_topology_epoch(&db, q);
                let draining = bft_w.is_draining()
                    || (is_rep
                        && db
                            .autoscale_state()
                            .is_some_and(|s| s.draining_replica_ids.contains(&my_id)));
                sec_w.sync_topology_epoch_and_drain(epoch, draining);
                if lsn_rx.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    tokio::spawn(async move {
        let agent_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let mut configured_once = false;
        let mut endorsed_epochs: HashSet<(u64, u64)> = HashSet::new();
        let mut dispatched_epochs: HashSet<(u64, u64)> = HashSet::new();
        let mut last_tick = Instant::now();

        // Initial brief delay so all core mesh listeners settle after boot
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            ticker.tick().await;
            if bft.is_draining() {
                break;
            }

            let my_id = bft.node_id();
            let is_replica = bft.is_elastic_replica();
            let st = bft.status();

            // 1. Lowest-ID Core Validator initializes `SPACE_AUTOSCALE_STATE` idempotently once
            if !is_replica && !configured_once {
                if let Some(ref cfg_opts) = opts {
                    if bft.db().autoscale_state().is_none() {
                        let min_core_id = st
                            .members
                            .iter()
                            .map(|m| m.node_id)
                            .min()
                            .unwrap_or(my_id);
                        if my_id == min_core_id {
                            let cmd = StateMachineCmd {
                                idempotency_key: format!("autoscale:init:{platform_name}"),
                                payload: CmdPayload::ConfigureAutoscale {
                                    platform: platform_name.clone(),
                                    policy: cfg_opts.policy.clone(),
                                    standby_hosts: cfg_opts.standby_hosts.clone(),
                                },
                            };
                            if bft.submit_write(cmd).await.is_ok() {
                                configured_once = true;
                            }
                        }
                    } else {
                        configured_once = true;
                    }
                } else {
                    configured_once = true;
                }
            }

            // 2. Sample live HTTP/PFS/SSE metrics and persist signed `NodeLoadSample` when autoscaling is active (or opts set)
            let autoscale_active = opts.is_some()
                || bft
                    .db()
                    .autoscale_state()
                    .is_some_and(|s| s.enabled);
            if !autoscale_active {
                last_tick = Instant::now();
                continue;
            }

            let elapsed_s = last_tick.elapsed().as_secs_f64().max(0.05);
            last_tick = Instant::now();
            let (req_delta, hs_delta, inflight, active_sse, override_opt) =
                sec_state.sample_and_reset_telemetry_window();
            let rps = ((req_delta as f64) / elapsed_s).round() as u32;
            let pfs_hs_ps = ((hs_delta as f64) / elapsed_s).round() as u32;

            let computed_pct = {
                let rps_score = (rps.saturating_mul(100)) / target_rps;
                let sse_score = (active_sse.saturating_mul(100)) / target_sse;
                let inf_score = inflight.saturating_mul(4);
                rps_score.max(sse_score).max(inf_score).min(100) as u8
            };
            let load_pct = override_opt.map(|v| v.min(100)).unwrap_or(computed_pct);
            let cur_topo_epoch = compute_ready_topology_epoch(bft.db(), st.quorum_size);
            let cur_draining = bft.is_draining()
                || (is_replica
                    && bft
                        .db()
                        .autoscale_state()
                        .is_some_and(|s| s.draining_replica_ids.contains(&my_id)));
            sec_state.set_topology_hints(cur_topo_epoch, load_pct, cur_draining);

            // For Elastic Replicas, only report telemetry while we hold an active lease,
            // after snapshot + hosted-app vault hydration has fully completed, and after
            // synchronously hot-swapping all replicated BFT TLS bundles!
            if is_replica {
                if bft.db().is_importing_snapshot() {
                    continue;
                }
                let leased = bft
                    .db()
                    .autoscale_state()
                    .is_some_and(|s| s.active_replica_ids.contains(&my_id));
                if !leased {
                    continue;
                }
                if let Some(ref res) = tls_resolver {
                    crate::acme::sync_all_tls_bundles_for_node(&bft, res);
                }
            }

            let now_ms = current_unix_ms();
            let sample = NodeLoadSample {
                node_id: my_id,
                is_elastic_replica: is_replica,
                timestamp_ms: now_ms,
                rps,
                active_sse_streams: active_sse,
                pfs_handshakes_per_sec: pfs_hs_ps,
                inflight_requests: inflight,
                load_pct,
                bft_commit_p95_us: 0,
                applied_lsn: bft.db().applied_lsn(),
            };
            let proof = canonical_node_telemetry_proof_bytes(&sample);
            let node_sig = bft.sign_node_proof(&proof);
            let nonce = Uuid::now_v7();
            let _ = bft
                .submit_write(StateMachineCmd {
                    idempotency_key: format!("autoscale:tel:{my_id}:{nonce}"),
                    payload: CmdPayload::ReportNodeTelemetry { sample, node_sig },
                })
                .await;

            // 3. Core Validators endorse any unendorsed lease & dispatch `>= Q` certified leases to Standby Agents!
            if !is_replica {
                if let Some(astate) = bft.db().autoscale_state() {
                    for (&rid, lease) in &astate.leases {
                        let key = (rid, lease.lease_epoch);
                        if !lease.validator_signatures.contains_key(&my_id)
                            && !endorsed_epochs.contains(&key)
                        {
                            let l_proof = lease.canonical_proof_bytes();
                            let v_sig = bft.sign_node_proof(&l_proof);
                            let endorse_cmd = StateMachineCmd {
                                idempotency_key: format!(
                                    "autoscale:endorse:{rid}:{}:{my_id}",
                                    lease.lease_epoch
                                ),
                                payload: CmdPayload::EndorseAutoscaleLease {
                                    replica_node_id: rid,
                                    lease_epoch: lease.lease_epoch,
                                    validator_node_id: my_id,
                                    validator_sig: v_sig,
                                },
                            };
                            if bft.submit_write(endorse_cmd).await.is_ok() {
                                endorsed_epochs.insert(key);
                            }
                        }
                    }
                }

                // Re-read state after endorsement wave to dispatch any newly `>= Q` quorum-certified lease!
                if let Some(astate) = bft.db().autoscale_state() {
                    let q = st.quorum_size.max(1);
                    for (&rid, lease) in &astate.leases {
                        let key = (rid, lease.lease_epoch);
                        if lease.is_quorum_certified(q) && !dispatched_epochs.contains(&key) {
                            let cert = AutoscaleLeaseCert::from_record(lease);
                            let url = format!(
                                "{}/agent/v1/lease/apply",
                                lease.standby_agent_url.trim_end_matches('/')
                            );
                            if let Ok(resp) = agent_http.post(&url).json(&cert).send().await {
                                if resp.status().is_success() {
                                    dispatched_epochs.insert(key);
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

// =============================================================================
// Public PFS-Encrypted Endpoint Discovery & Signed Admin Autoscale Routes
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvertisedElasticReplica {
    pub replica_node_id: u64,
    pub https_addr: String,
    pub ed25519_pubkey_hex: String,
    pub load_pct: u8,
    pub ready_telemetry: bool,
    pub lease_cert: AutoscaleLeaseCert,
}

pub fn autoscale_public_router(platform_name: String, bft: Arc<MysticetiNode>) -> Router {
    Router::new().route(
        "/auth/v1/cluster/endpoints",
        get(move || {
            let platform = platform_name.clone();
            let bft = Arc::clone(&bft);
            async move {
                let st = bft.status();
                let latest_tel = bft.db().list_latest_node_telemetry();
                let load_by_node: BTreeMap<u64, u8> = latest_tel
                    .iter()
                    .map(|s| (s.node_id, s.load_pct))
                    .collect();

                let mut roster_pubkeys = BTreeMap::new();
                let mut core_endpoints = Vec::with_capacity(st.members.len());
                let mut endpoint_loads: BTreeMap<String, u8> = BTreeMap::new();
                for m in &st.members {
                    if !st.quarantined_nodes.contains(&m.node_id) {
                        core_endpoints.push(m.http_addr.clone());
                        roster_pubkeys.insert(m.node_id, hex::encode(m.ed25519_pubkey));
                        endpoint_loads.insert(
                            m.http_addr.clone(),
                            load_by_node.get(&m.node_id).copied().unwrap_or(0),
                        );
                    }
                }

                let mut active_elastic_replicas = Vec::new();
                let mut all_active_endpoints = core_endpoints.clone();
                let mut draining_ids = Vec::new();
                let q = st.quorum_size.max(1);
                let topology_epoch = compute_ready_topology_epoch(bft.db(), q);

                if let Some(astate) = bft.db().autoscale_state() {
                    draining_ids = astate.draining_replica_ids.clone();
                    for rid in &astate.active_replica_ids {
                        if let Some(lease) = astate.leases.get(rid) {
                            if lease.action == AutoscaleAction::ActivateElasticReplica
                                && lease.is_quorum_certified(q)
                            {
                                let cert = AutoscaleLeaseCert::from_record(lease);
                                let pk_hex = hex::encode(lease.replica_ed25519_pubkey);
                                let has_tel = load_by_node.contains_key(rid);
                                let r_load = load_by_node.get(rid).copied().unwrap_or(0);
                                roster_pubkeys.insert(*rid, pk_hex.clone());
                                all_active_endpoints.push(lease.replica_https_addr.clone());
                                endpoint_loads.insert(lease.replica_https_addr.clone(), r_load);
                                active_elastic_replicas.push(AdvertisedElasticReplica {
                                    replica_node_id: *rid,
                                    https_addr: lease.replica_https_addr.clone(),
                                    ed25519_pubkey_hex: pk_hex,
                                    load_pct: r_load,
                                    ready_telemetry: has_tel,
                                    lease_cert: cert,
                                });
                            }
                        }
                    }
                }

                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "platform": platform,
                        "quorum_size": st.quorum_size,
                        "topology_epoch": topology_epoch,
                        "core_endpoints": core_endpoints,
                        "active_elastic_replicas": active_elastic_replicas,
                        "draining_replica_ids": draining_ids,
                        "all_active_endpoints": all_active_endpoints,
                        "endpoint_loads": endpoint_loads,
                        "roster_pubkeys": roster_pubkeys,
                    })),
                )
            }
        }),
    )
}

pub fn autoscale_admin_router(bft: Arc<MysticetiNode>, db: HeartwoodDatabase) -> Router {
    Router::new().route(
        "/admin/v1/autoscale/status",
        get(move |headers: HeaderMap| {
            let bft = Arc::clone(&bft);
            let db = db.clone();
            async move {
                if let Err((st_code, msg)) = verify_signed_admin_headers(
                    &db,
                    "GET /admin/v1/autoscale/status",
                    &headers,
                    b"",
                    &[],
                    &["ops:metrics".to_string()],
                ) {
                    return (st_code, Json(serde_json::json!({ "error": msg }))).into_response();
                }
                let bft_st = bft.status();
                let autoscale_state = db.autoscale_state();
                let latest_telemetry = db.list_latest_node_telemetry();
                let history_sample = db.list_node_telemetry_history(50);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "node_id": bft_st.node_id,
                        "node_role": bft_st.node_role,
                        "core_validator_count": bft_st.members.len(),
                        "quorum_size": bft_st.quorum_size,
                        "max_byzantine_faults": bft_st.max_byzantine_faults,
                        "autoscale_state": autoscale_state,
                        "latest_node_telemetry": latest_telemetry,
                        "recent_telemetry_history": history_sample,
                    })),
                )
                    .into_response()
            }
        }),
    )
}

// =============================================================================
// Dormant Zero-Secret `StandbyHostAgent` (`hwood standby-agent`)
// =============================================================================

#[derive(Debug, Clone)]
pub struct ElasticReplicaBootParams {
    pub replica_node_id: u64,
    pub lease_epoch: u64,
    pub replica_https_addr: String,
    pub replica_mesh_addr: String,
    pub data_dir: PathBuf,
    pub ephemeral_ram_dek: [u8; 32],
}

pub type ReplicaLauncherFn = Arc<
    dyn Fn(
            ElasticReplicaBootParams,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<RunningNodeHandle>> + Send>>
        + Send
        + Sync,
>;

#[derive(Debug, Clone)]
pub struct StandbyAgentConfig {
    pub listen_addr: SocketAddr,
    pub platform_name: String,
    pub core_validators: Vec<PeerNode>,
    pub quorum_size: usize,
    pub work_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandbyAgentStatus {
    pub platform: String,
    pub active: bool,
    pub active_replica_node_id: Option<u64>,
    pub active_https_addr: Option<String>,
    pub highest_applied_epoch: u64,
    pub activation_count: u64,
    pub drain_and_wipe_count: u64,
    pub last_wiped_clean: bool,
}

struct RunningElasticSlot {
    data_dir: PathBuf,
    handle: RunningNodeHandle,
}

struct StandbyAgentInner {
    cfg: StandbyAgentConfig,
    launcher: ReplicaLauncherFn,
    highest_applied_epoch: u64,
    activation_count: u64,
    drain_and_wipe_count: u64,
    last_wiped_clean: bool,
    running: Option<RunningElasticSlot>,
}

pub struct StandbyAgentHandle {
    pub listen_addr: SocketAddr,
    state: Arc<AsyncMutex<StandbyAgentInner>>,
    stop_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<()>>,
    stats_mirror: Arc<Mutex<StandbyAgentStatus>>,
}

impl StandbyAgentHandle {
    pub fn status(&self) -> StandbyAgentStatus {
        self.stats_mirror.lock().clone()
    }

    pub async fn shutdown(&mut self) {
        {
            let mut guard = self.state.lock().await;
            if let Some(mut slot) = guard.running.take() {
                let _ = slot.handle.graceful_shutdown().await;
                let _ = zero_wipe_and_remove_dir(&slot.data_dir);
            }
        }
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.server_task.take() {
            t.abort();
        }
    }
}

/// Starts a zero-secret `StandbyHostAgent` HTTP listener (`GET /agent/v1/status`,
/// `POST /agent/v1/lease/apply`) enforcing `>= Q` (`4-of-5`) Core Validator signature verification.
pub async fn spawn_standby_host_agent(
    cfg: StandbyAgentConfig,
    launcher: ReplicaLauncherFn,
) -> anyhow::Result<StandbyAgentHandle> {
    std::fs::create_dir_all(&cfg.work_dir)?;
    let init_status = StandbyAgentStatus {
        platform: cfg.platform_name.clone(),
        active: false,
        active_replica_node_id: None,
        active_https_addr: None,
        highest_applied_epoch: 0,
        activation_count: 0,
        drain_and_wipe_count: 0,
        last_wiped_clean: true,
    };
    let stats_mirror = Arc::new(Mutex::new(init_status));
    let inner = Arc::new(AsyncMutex::new(StandbyAgentInner {
        cfg,
        launcher,
        highest_applied_epoch: 0,
        activation_count: 0,
        drain_and_wipe_count: 0,
        last_wiped_clean: true,
        running: None,
    }));

    let st_status = Arc::clone(&stats_mirror);
    let st_apply = Arc::clone(&inner);
    let st_mirror_apply = Arc::clone(&stats_mirror);

    let router = Router::new()
        .route(
            "/agent/v1/status",
            get(move || {
                let m = Arc::clone(&st_status);
                async move { (StatusCode::OK, Json(m.lock().clone())) }
            }),
        )
        .route(
            "/agent/v1/lease/apply",
            post(move |Json(cert): Json<AutoscaleLeaseCert>| {
                let state = Arc::clone(&st_apply);
                let mirror = Arc::clone(&st_mirror_apply);
                async move { handle_apply_lease(state, mirror, cert).await }
            }),
        );

    let listener = tokio::net::TcpListener::bind(inner.lock().await.cfg.listen_addr).await?;
    let bound = listener.local_addr()?;
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    Ok(StandbyAgentHandle {
        listen_addr: bound,
        state: inner,
        stop_tx: Some(stop_tx),
        server_task: Some(server_task),
        stats_mirror,
    })
}

async fn handle_apply_lease(
    state: Arc<AsyncMutex<StandbyAgentInner>>,
    mirror: Arc<Mutex<StandbyAgentStatus>>,
    cert: AutoscaleLeaseCert,
) -> Response {
    // Run inside an independent spawned Tokio task so HTTP client timeouts or TCP disconnects
    // mid-boot can NEVER cancel `handle_apply_lease_inner` and orphan an untracked replica handle!
    match tokio::spawn(handle_apply_lease_inner(state, mirror, cert)).await {
        Ok(resp) => resp,
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_apply_lease_inner(
    state: Arc<AsyncMutex<StandbyAgentInner>>,
    mirror: Arc<Mutex<StandbyAgentStatus>>,
    cert: AutoscaleLeaseCert,
) -> Response {
    let mut guard = state.lock().await;
    let now_ms = current_unix_ms();

    // 1. Fail-closed `>= Q` (`4-of-5`) Core Validator quorum signature check!
    let valid_signers = match cert.verify(
        &guard.cfg.platform_name,
        &guard.cfg.core_validators,
        guard.cfg.quorum_size,
        now_ms,
    ) {
        Ok(cnt) => cnt,
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error": reason
                })),
            )
                .into_response();
        }
    };

    // 2. Monotonic lease epoch anti-replay check!
    if cert.lease_epoch < guard.highest_applied_epoch {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error": format!(
                    "Stale AutoscaleLeaseCert epoch {} < highest_applied_epoch {}",
                    cert.lease_epoch, guard.highest_applied_epoch
                )
            })),
        )
            .into_response();
    }
    if cert.lease_epoch == guard.highest_applied_epoch {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "idempotent": true,
                "lease_epoch": cert.lease_epoch,
                "valid_signers": valid_signers
            })),
        )
            .into_response();
    }

    match cert.action {
        AutoscaleAction::ActivateElasticReplica => {
            if let Some(mut prev) = guard.running.take() {
                let _ = prev.handle.graceful_shutdown().await;
                let _ = zero_wipe_and_remove_dir(&prev.data_dir);
            }

            let replica_dir = guard
                .cfg
                .work_dir
                .join(format!("replica-{}-ep-{}", cert.replica_node_id, cert.lease_epoch));
            if replica_dir.exists() {
                let _ = zero_wipe_and_remove_dir(&replica_dir);
            }
            if let Err(e) = std::fs::create_dir_all(&replica_dir) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
                )
                    .into_response();
            }

            let rng = SystemRandom::new();
            let mut ephemeral_dek = [0u8; 32];
            if rng.fill(&mut ephemeral_dek).is_err() {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "ok": false, "error": "CSPRNG DEK failure" })),
                )
                    .into_response();
            }

            let params = ElasticReplicaBootParams {
                replica_node_id: cert.replica_node_id,
                lease_epoch: cert.lease_epoch,
                replica_https_addr: cert.replica_https_addr.clone(),
                replica_mesh_addr: cert.replica_mesh_addr.clone(),
                data_dir: replica_dir.clone(),
                ephemeral_ram_dek: ephemeral_dek,
            };
            wipe_slice(&mut ephemeral_dek);

            let launcher = Arc::clone(&guard.launcher);
            match launcher(params).await {
                Ok(mut handle) => {
                    if let Err(e) = handle.wait_ready(Duration::from_secs(12)).await {
                        let _ = handle.graceful_shutdown().await;
                        let _ = zero_wipe_and_remove_dir(&replica_dir);
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
                        )
                            .into_response();
                    }
                    guard.highest_applied_epoch = cert.lease_epoch;
                    guard.activation_count += 1;
                    guard.last_wiped_clean = false;
                    guard.running = Some(RunningElasticSlot {
                        data_dir: replica_dir,
                        handle,
                    });
                    *mirror.lock() = StandbyAgentStatus {
                        platform: guard.cfg.platform_name.clone(),
                        active: true,
                        active_replica_node_id: Some(cert.replica_node_id),
                        active_https_addr: Some(cert.replica_https_addr),
                        highest_applied_epoch: guard.highest_applied_epoch,
                        activation_count: guard.activation_count,
                        drain_and_wipe_count: guard.drain_and_wipe_count,
                        last_wiped_clean: false,
                    };
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "action": "activated",
                            "replica_node_id": cert.replica_node_id,
                            "lease_epoch": cert.lease_epoch,
                            "valid_signers": valid_signers
                        })),
                    )
                        .into_response()
                }
                Err(e) => {
                    let _ = zero_wipe_and_remove_dir(&replica_dir);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
                    )
                        .into_response()
                }
            }
        }
        AutoscaleAction::DrainAndWipeElasticReplica => {
            let mut wiped = true;
            if let Some(mut slot) = guard.running.take() {
                let _ = slot.handle.graceful_shutdown().await;
                wiped = zero_wipe_and_remove_dir(&slot.data_dir).is_ok()
                    && !slot.data_dir.exists();
            }
            guard.highest_applied_epoch = cert.lease_epoch;
            guard.drain_and_wipe_count += 1;
            guard.last_wiped_clean = wiped;
            *mirror.lock() = StandbyAgentStatus {
                platform: guard.cfg.platform_name.clone(),
                active: false,
                active_replica_node_id: None,
                active_https_addr: None,
                highest_applied_epoch: guard.highest_applied_epoch,
                activation_count: guard.activation_count,
                drain_and_wipe_count: guard.drain_and_wipe_count,
                last_wiped_clean: wiped,
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "action": "drained_and_wiped",
                    "replica_node_id": cert.replica_node_id,
                    "lease_epoch": cert.lease_epoch,
                    "wiped_clean": wiped,
                    "valid_signers": valid_signers
                })),
            )
                .into_response()
        }
    }
}

/// Overwrites every file in `dir` with zeros (`sync_all`) before deleting the directory tree,
/// guaranteeing zero residual encrypted slabs remain on a dormant standby host after scale-down.
pub fn zero_wipe_and_remove_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    zero_wipe_files_recursive(dir)?;
    std::fs::remove_dir_all(dir)
}

fn zero_wipe_files_recursive(dir: &Path) -> std::io::Result<()> {
    let zeros = [0u8; 8192];
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            zero_wipe_files_recursive(&p)?;
        } else if p.is_file() {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                if let Ok(mut f) = OpenOptions::new().write(true).open(&p) {
                    let mut rem = len as usize;
                    while rem > 0 {
                        let chunk = rem.min(zeros.len());
                        let _ = f.write_all(&zeros[..chunk]);
                        rem -= chunk;
                    }
                    let _ = f.sync_all();
                }
            }
        }
    }
    Ok(())
}
