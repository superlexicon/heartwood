use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use heartwood_storage::{CmdOutcome, HeartwoodDatabase, SnapshotView, StateMachineCmd};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, oneshot};

use crate::dag_wal::{
    ConsensusError, DagCommitCursor, DagPersistentMeta, DagVertex, DagWalStore, EquivocationProof,
    GovernanceAuthority, GovernanceEvent, NodeSigningIdentity, PeerNode, QuorumPolicy,
    RollbackMultisigPolicy, VertexId, compute_vertex_digest_with_governance,
    validate_multi_provider_diversity,
};
use crate::hlc::HlcClock;
use crate::transport::{
    BroadcastAck, DagTransport, ForwardedWriteResult, JoinClusterBundle, StateSnapshotDescriptor,
};

/// Operational role of a Heartwood node within the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NodeRole {
    /// Immutable voting BFT validator (`Nodes 1..=5`, $Q = 4, f = 1$).
    #[default]
    CoreValidator,
    /// Non-voting Elastic Edge-Replica (`Nodes 6..5+K`): streams verified committed waves & CoW
    /// snapshots, serves local `~1.5 us` reads, encrypted `SSE` streams, `X25519` PFS handshakes,
    /// and L7 PoW edge filtering, and forwards pre-verified mutations into the Core Validator ring.
    ElasticReplica,
}

/// Client acknowledgement guarantee level on Mysticeti-BFT writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckMode {
    /// Returns at `1.0 RTT` (2 message delays) as soon as `>= Q` signed round `r + 1` vertices
    /// reference the transaction's vertex—making wave inclusion cryptographically irreversible!
    GuaranteedInclusion,
    /// Default (`1.5 RTT`, 3 message delays): waits for Direct Commit wave linearization and
    /// deterministic CoW MVCC execution, returning the exact `CmdOutcome` (`SqlOk` / `Rejected`).
    Executed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionReceipt {
    pub vertex_id: VertexId,
    pub quorum_signers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusSnapshot {
    pub node_id: u64,
    pub protocol: String,
    pub bft_active: bool,
    pub quorum_size: usize,
    pub max_byzantine_faults: usize,
    pub current_dag_round: u64,
    pub committed_wave_lsn: u64,
    pub applied_lsn: u64,
    pub detected_equivocations: u64,
    pub rejected_forged_signatures: u64,
    pub quarantined_nodes: Vec<u64>,
    pub members: Vec<PeerNode>,
    #[serde(default)]
    pub pruned_through_round: u64,
    #[serde(default)]
    pub retained_dag_vertices: usize,
    #[serde(default)]
    pub snapshot_fast_forwards: u64,
    #[serde(default)]
    pub node_role: NodeRole,
}

#[derive(Debug, Clone)]
pub struct MysticetiConfig {
    pub node_id: u64,
    pub node_role: NodeRole,
    pub advertise_mesh: String,
    pub advertise_http: String,
    pub max_batch_txs: usize,
    /// Hard upper bound on serialized `DagVertex` size (default `1 MiB`) for halt-free gossip.
    /// Larger binaries must stream through `BlobVault` chunks (`<= 2 MiB`/chunk).
    pub max_vertex_bytes: usize,
    pub sync_wal: bool,
    /// Number of finalized DAG rounds retained in memory & `dag.wal` before epoch GC compaction.
    pub retain_rounds_window: u64,
    /// Optional `GovernanceAuthority` Ed25519 root public key required to authorize any
    /// `UpsertPeer` or `RemovePeer` roster reconfiguration across the BFT cluster (legacy single-key).
    pub governance_admin_pubkey: Option<[u8; 32]>,
    /// Unified `M`-of-`N` (`M >= 2` distinct superadmins) policy governing roster changes
    /// (`UpsertPeer` / `RemovePeer`). When set, overrides single-key `governance_admin_pubkey`.
    pub superadmin_multisig_policy: Option<RollbackMultisigPolicy>,
    /// Optional local 32-byte `ChaCha20-Poly1305` DEK encrypting `dag.wal` and `dag_meta.json` at rest.
    pub disk_encryption_key: Option<[u8; 32]>,
    /// Cloud/host provider failure domain advertised when joining dynamically (e.g. `"aws"`, `"hetzner"`).
    pub failure_domain: String,
    /// When `true`, rejects startup and any `UpsertPeer` / `RemovePeer` roster change where a
    /// single provider/failure domain holds `> f` validators (`<= 1` per provider for `N = 5`).
    pub enforce_multi_provider_isolation: bool,
    /// True when this node boots with a single self-entry to join an existing cluster via `join_via_seed_signed`.
    pub is_joining_via_seed: bool,
}

impl MysticetiConfig {
    pub fn fast_lan(node_id: u64, advertise_mesh: String, advertise_http: String) -> Self {
        Self {
            node_id,
            node_role: NodeRole::CoreValidator,
            advertise_mesh,
            advertise_http,
            max_batch_txs: 512,
            max_vertex_bytes: 1024 * 1024,
            sync_wal: false,
            retain_rounds_window: 256,
            governance_admin_pubkey: None,
            superadmin_multisig_policy: None,
            disk_encryption_key: None,
            failure_domain: String::new(),
            enforce_multi_provider_isolation: false,
            is_joining_via_seed: false,
        }
    }

    pub fn strict_durable(node_id: u64, advertise_mesh: String, advertise_http: String) -> Self {
        Self {
            node_id,
            node_role: NodeRole::CoreValidator,
            advertise_mesh,
            advertise_http,
            max_batch_txs: 512,
            max_vertex_bytes: 1024 * 1024,
            sync_wal: true,
            retain_rounds_window: 256,
            governance_admin_pubkey: None,
            superadmin_multisig_policy: None,
            disk_encryption_key: None,
            failure_domain: String::new(),
            enforce_multi_provider_isolation: false,
            is_joining_via_seed: false,
        }
    }

    pub fn with_retain_rounds_window(mut self, window: u64) -> Self {
        self.retain_rounds_window = window.max(8);
        self
    }

    pub fn with_governance_admin_pubkey(mut self, admin_pubkey: [u8; 32]) -> Self {
        self.governance_admin_pubkey = Some(admin_pubkey);
        self
    }

    pub fn with_superadmin_multisig_policy(mut self, policy: RollbackMultisigPolicy) -> Self {
        self.superadmin_multisig_policy = Some(policy);
        self
    }

    pub fn with_disk_encryption_key(mut self, dek: [u8; 32]) -> Self {
        self.disk_encryption_key = Some(dek);
        self
    }

    pub fn with_failure_domain(mut self, domain: impl Into<String>) -> Self {
        self.failure_domain = domain.into();
        self
    }

    pub fn with_multi_provider_isolation(mut self, enforce: bool) -> Self {
        self.enforce_multi_provider_isolation = enforce;
        self
    }

    pub fn with_joining_via_seed(mut self, joining: bool) -> Self {
        self.is_joining_via_seed = joining;
        self
    }

    pub fn with_node_role(mut self, role: NodeRole) -> Self {
        self.node_role = role;
        self
    }
}

struct PendingClientTx {
    cmd: StateMachineCmd,
    inclusion_tx: Option<oneshot::Sender<Result<InclusionReceipt, ConsensusError>>>,
    executed_tx: Option<oneshot::Sender<Result<CmdOutcome, ConsensusError>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorDecision {
    Undecided,
    Skipped,
    Committed(VertexId),
}

struct ReadyWave {
    anchor_round: u64,
    anchor_vid: VertexId,
    next_undecided_round: u64,
    next_undecided_slot: u32,
    wave_lsn: u64,
    wave_hlc: u64,
    vertices: Vec<DagVertex>,
}

#[derive(Clone)]
struct WaveCheckpoint {
    anchor_round: u64,
    anchor_vid: VertexId,
    next_undecided_round: u64,
    next_undecided_slot: u32,
    committed_anchors: Vec<VertexId>,
}

struct DagCoreState {
    members: BTreeMap<u64, PeerNode>,
    /// Causally-complete verified vertices (`all ancestors > pruned_through_round also in active_vertices`).
    active_vertices: HashMap<VertexId, DagVertex>,
    /// Round -> `(author -> VertexId)` primary vote slot table (at most 1 vertex per `(round, author)`).
    by_round: BTreeMap<u64, BTreeMap<u64, VertexId>>,
    /// First-seen `(round, author) -> digest` slot table enforcing strict anti-equivocation!
    author_round_digest: HashMap<(u64, u64), [u8; 32]>,
    /// First-seen signed `DagVertex` per `(round, author)` retained within the active window to build
    /// self-verifying `EquivocationProof`s whenever a conflicting vertex is observed.
    first_seen_vertices: HashMap<(u64, u64), DagVertex>,
    /// Verified vertices waiting for 1+ missing causal parents before activating.
    buffered_orphans: HashMap<VertexId, DagVertex>,
    /// Uncommitted active vertices not yet causally referenced by any higher-round active vertex
    /// (ensures weak-link parent pointers sweep late-arriving lower-round vertices into the next wave!).
    frontier_tips: BTreeSet<VertexId>,
    /// Authors caught signing two conflicting vertices at the same round (`author -> equivocation_round`).
    quarantined_equivocators: BTreeMap<u64, u64>,
    /// Authors for whom this node has already queued a `GovernanceEvent::SlashEquivocator` proof.
    slashed_proof_emitted: BTreeSet<u64>,
    /// Outgoing cluster governance events (`SlashEquivocator`, `UpsertPeer`, `RemovePeer`) to embed in next vertex.
    pending_governance: VecDeque<GovernanceEvent>,

    pruned_through_round: u64,
    last_emitted_round: u64,
    max_active_round: u64,
    next_undecided_round: u64,
    next_undecided_slot: u32,
    committed_wave_lsn: u64,
    last_wave_hlc: u64,
    committed_vertices: HashSet<VertexId>,
    committed_round_anchors: Vec<VertexId>,
    /// Multi-Slot Mysticeti decision table keyed by `(round, slot_author)`.
    anchor_decisions: BTreeMap<(u64, u64), AnchorDecision>,
    /// FIFO queue of committed waves drained strictly in LSN order under `apply_lock`.
    pending_ready_waves: VecDeque<ReadyWave>,
    /// Deterministic mapping `wave_lsn -> WaveCheckpoint` for the last 64 waves,
    /// aligning CoW MVCC state snapshots with exact multi-slot DAG causal frontiers!
    wave_checkpoints: BTreeMap<u64, WaveCheckpoint>,

    /// Outgoing local client transactions waiting to be packed into the next vertex.
    mempool: VecDeque<PendingClientTx>,
    /// Waiters for `1.0 RTT` `AckMode::GuaranteedInclusion`, keyed by proposed `VertexId`.
    inclusion_waiters:
        HashMap<VertexId, Vec<oneshot::Sender<Result<InclusionReceipt, ConsensusError>>>>,
    /// Waiters for `1.5 RTT` `AckMode::Executed`, keyed by `(VertexId, tx_index)`.
    executed_waiters:
        HashMap<(VertexId, usize), oneshot::Sender<Result<CmdOutcome, ConsensusError>>>,
}

impl DagCoreState {
    fn new(initial_members: Vec<PeerNode>, meta: &DagPersistentMeta, init_lsn: u64) -> Self {
        let mut members = BTreeMap::new();
        let source_members = if !meta.members.is_empty() {
            meta.members.clone()
        } else {
            initial_members
        };
        for m in source_members {
            members.insert(m.node_id, m);
        }
        let quarantined_set: BTreeSet<u64> = meta.quarantined_nodes.iter().copied().collect();
        let quarantined_map: BTreeMap<u64, u64> =
            meta.quarantined_nodes.iter().map(|&id| (id, 1)).collect();
        let pruned = meta.pruned_through_round;
        let (init_next_round, init_next_slot) = if meta.next_undecided_round <= pruned {
            (pruned + 1, 0)
        } else {
            (meta.next_undecided_round.max(1), meta.next_undecided_slot)
        };
        let retained_anchors: Vec<VertexId> = meta
            .committed_round_anchors
            .iter()
            .copied()
            .filter(|v| v.round > pruned)
            .collect();
        Self {
            members,
            active_vertices: HashMap::new(),
            by_round: BTreeMap::new(),
            author_round_digest: HashMap::new(),
            first_seen_vertices: HashMap::new(),
            buffered_orphans: HashMap::new(),
            frontier_tips: BTreeSet::new(),
            slashed_proof_emitted: quarantined_set,
            quarantined_equivocators: quarantined_map,
            pending_governance: VecDeque::new(),
            pruned_through_round: pruned,
            last_emitted_round: pruned,
            max_active_round: pruned,
            next_undecided_round: init_next_round,
            next_undecided_slot: init_next_slot,
            committed_wave_lsn: meta.committed_wave_lsn.max(init_lsn),
            last_wave_hlc: 0,
            committed_vertices: HashSet::new(),
            committed_round_anchors: retained_anchors,
            anchor_decisions: BTreeMap::new(),
            pending_ready_waves: VecDeque::new(),
            wave_checkpoints: BTreeMap::new(),
            mempool: VecDeque::new(),
            inclusion_waiters: HashMap::new(),
            executed_waiters: HashMap::new(),
        }
    }

    fn policy(&self) -> QuorumPolicy {
        QuorumPolicy::compute(self.members.len())
    }

    /// Deterministic rotated wave-anchor schedule for `round`:
    /// selects `ids[(round - 1) % N]` so every round coalesces all `N` concurrent proposers'
    /// vertices into a single CoW B+Tree + AEAD wave commit without multi-slot split-vote stalls!
    fn slot_authors_for_round(&self, round: u64) -> Vec<u64> {
        let ids: Vec<u64> = self.members.keys().copied().collect();
        let n = ids.len();
        if n == 0 {
            return vec![1];
        }
        vec![ids[(round.saturating_sub(1) as usize) % n]]
    }

    fn highest_quorum_round(&self, q: usize) -> u64 {
        for (&r, authors) in self.by_round.iter().rev() {
            if authors.len() >= q {
                return r;
            }
        }
        0
    }

    fn has_uncommitted_nonempty_vertices(&self) -> bool {
        self.active_vertices.iter().any(|(vid, v)| {
            (!v.txs.is_empty() || !v.governance.is_empty())
                && !self.committed_vertices.contains(vid)
        })
    }

    fn parent_is_satisfied(&self, p: &VertexId) -> bool {
        p.round <= self.pruned_through_round || self.active_vertices.contains_key(p)
    }

    fn activate_vertex_and_unblock_orphans(&mut self, v: DagVertex, self_node_id: u64) {
        let mut queue = VecDeque::new();
        queue.push_back(v);

        while let Some(cur) = queue.pop_front() {
            let vid = cur.id();
            if cur.round <= self.pruned_through_round || self.active_vertices.contains_key(&vid) {
                continue;
            }
            if cur.author == self_node_id && cur.round > self.last_emitted_round {
                self.last_emitted_round = cur.round;
            }
            if cur.round > self.max_active_round {
                self.max_active_round = cur.round;
            }
            for p in &cur.parents {
                self.frontier_tips.remove(p);
            }
            let is_primary_slot = self
                .author_round_digest
                .get(&(cur.round, cur.author))
                .is_none_or(|d| *d == cur.digest);
            let post_quarantine = self
                .quarantined_equivocators
                .get(&cur.author)
                .is_some_and(|&eq_r| cur.round >= eq_r);
            if is_primary_slot {
                if !self.committed_vertices.contains(&vid) && !post_quarantine {
                    self.frontier_tips.insert(vid);
                }
                if !post_quarantine {
                    self.by_round
                        .entry(cur.round)
                        .or_default()
                        .entry(cur.author)
                        .or_insert(vid);
                }
            }
            self.active_vertices.insert(vid, cur);

            // Check if any buffered orphan now has all parents active (or below `pruned_through_round`)!
            let ready_ids: Vec<VertexId> = self
                .buffered_orphans
                .iter()
                .filter(|(_, orph)| orph.parents.iter().all(|p| self.parent_is_satisfied(p)))
                .map(|(id, _)| *id)
                .collect();

            for rid in ready_ids {
                if let Some(orph) = self.buffered_orphans.remove(&rid) {
                    queue.push_back(orph);
                }
            }
        }
    }

    /// Fires `1.0 RTT` `AckMode::GuaranteedInclusion` waiters for any vertex in round `r`
    /// that is now referenced by `>= Q` distinct valid vertices in round `r + 1`!
    fn resolve_ready_inclusions(&mut self) {
        if self.inclusion_waiters.is_empty() {
            return;
        }
        let q = self.policy().quorum_size;
        if q <= 1 {
            let all_keys: Vec<VertexId> = self.inclusion_waiters.keys().copied().collect();
            for vid in all_keys {
                if self.active_vertices.contains_key(&vid) {
                    if let Some(waiters) = self.inclusion_waiters.remove(&vid) {
                        for tx in waiters {
                            let _ = tx.send(Ok(InclusionReceipt {
                                vertex_id: vid,
                                quorum_signers: 1,
                            }));
                        }
                    }
                }
            }
            return;
        }

        let pending_vids: Vec<VertexId> = self.inclusion_waiters.keys().copied().collect();
        for vid in pending_vids {
            let Some(next_round_map) = self.by_round.get(&(vid.round + 1)) else {
                continue;
            };
            let mut supporters = 0usize;
            for child_id in next_round_map.values() {
                if let Some(child_v) = self.active_vertices.get(child_id) {
                    if child_v.parents.contains(&vid) {
                        supporters += 1;
                    }
                }
            }
            if supporters >= q {
                if let Some(waiters) = self.inclusion_waiters.remove(&vid) {
                    for tx in waiters {
                        let _ = tx.send(Ok(InclusionReceipt {
                            vertex_id: vid,
                            quorum_signers: supporters,
                        }));
                    }
                }
            }
        }
    }

    /// Evaluates Multi-Slot Mysticeti Direct Skip, Direct Commit (`1.5 RTT` across all `N` rotated
    /// proposer slots per round), and Indirect Commit/Skip rules (`t >= s + 3`), returning all newly
    /// finalized waves in strict deterministic causal order!
    fn extract_newly_committed_waves(&mut self) -> Vec<ReadyWave> {
        let policy = self.policy();
        let q = policy.quorum_size;
        let mut waves = Vec::new();

        // Single-node standalone dev shortcut (`N == 1, Q == 1`): every local round commits immediately!
        if policy.total_nodes == 1 {
            while self.next_undecided_round <= self.max_active_round {
                let r = self.next_undecided_round;
                self.next_undecided_round += 1;
                self.next_undecided_slot = 0;
                if let Some(round_map) = self.by_round.get(&r) {
                    if let Some(&vid) = round_map.values().next() {
                        self.anchor_decisions
                            .insert((r, vid.author), AnchorDecision::Committed(vid));
                        let next_r = self.next_undecided_round;
                        let wave = self.build_wave_for_anchor(r, vid, next_r, 0);
                        waves.push(wave);
                    }
                }
            }
            return waves;
        }

        // 1. Evaluate Direct Skip & Direct Commit across all `N` slots of `[next_undecided_round ..= max_active_round]`
        for s in self.next_undecided_round..=self.max_active_round {
            let slot_authors = self.slot_authors_for_round(s);
            for anchor_author in slot_authors {
                if self
                    .anchor_decisions
                    .get(&(s, anchor_author))
                    .is_some_and(|d| *d != AnchorDecision::Undecided)
                {
                    continue;
                }
                let anchor_vid_opt = self
                    .by_round
                    .get(&s)
                    .and_then(|m| m.get(&anchor_author))
                    .copied();

                // Check votes in round `s + 1`
                let mut votes_for_anchor = HashSet::new();
                let mut non_votes_in_s1 = 0usize;
                if let Some(r_s1) = self.by_round.get(&(s + 1)) {
                    for child_vid in r_s1.values() {
                        if let Some(child_v) = self.active_vertices.get(child_vid) {
                            if let Some(avid) = anchor_vid_opt {
                                if child_v.parents.contains(&avid) {
                                    votes_for_anchor.insert(*child_vid);
                                } else {
                                    non_votes_in_s1 += 1;
                                }
                            } else if !child_v
                                .parents
                                .iter()
                                .any(|p| p.round == s && p.author == anchor_author)
                            {
                                non_votes_in_s1 += 1;
                            }
                        }
                    }
                }

                // Direct Skip Rule: `>= Q` vertices in `s + 1` do not vote for `(s, anchor_author)` ->
                // impossible for any certificate (which needs `Q` votes) to EVER exist in `s + 2`!
                if non_votes_in_s1 >= q {
                    self.anchor_decisions
                        .insert((s, anchor_author), AnchorDecision::Skipped);
                    continue;
                }

                // Direct Commit Rule: `>= Q` certificates in `s + 2`, each referencing `>= Q` voting vertices in `s + 1`!
                if let Some(avid) = anchor_vid_opt {
                    if votes_for_anchor.len() >= q {
                        if let Some(r_s2) = self.by_round.get(&(s + 2)) {
                            let mut cert_count = 0usize;
                            for cert_vid in r_s2.values() {
                                if let Some(cert_v) = self.active_vertices.get(cert_vid) {
                                    let support = cert_v
                                        .parents
                                        .iter()
                                        .filter(|p| votes_for_anchor.contains(p))
                                        .count();
                                    if support >= q {
                                        cert_count += 1;
                                    }
                                }
                            }
                            if cert_count >= q {
                                self.anchor_decisions
                                    .insert((s, anchor_author), AnchorDecision::Committed(avid));
                            }
                        }
                    }
                }
            }
        }

        // 2. Indirect Decision Rule (evaluated top-down so `future_anchor_vid` is always the unique
        //    earliest committed slot in round `t >= s + 3` with all prior slots in `[s + 3 .. (t, slot))` Skipped!):
        for s in (self.next_undecided_round..=self.max_active_round).rev() {
            let slot_authors = self.slot_authors_for_round(s);
            let any_undecided = slot_authors.iter().any(|&a| {
                self.anchor_decisions
                    .get(&(s, a))
                    .copied()
                    .unwrap_or(AnchorDecision::Undecided)
                    == AnchorDecision::Undecided
            });
            if !any_undecided {
                continue;
            }

            let mut earliest_future_commit: Option<VertexId> = None;
            'future_scan: for t in (s + 3)..=self.max_active_round {
                for f_author in self.slot_authors_for_round(t) {
                    match self
                        .anchor_decisions
                        .get(&(t, f_author))
                        .copied()
                        .unwrap_or(AnchorDecision::Undecided)
                    {
                        AnchorDecision::Skipped => continue,
                        AnchorDecision::Undecided => break 'future_scan,
                        AnchorDecision::Committed(f_vid) => {
                            earliest_future_commit = Some(f_vid);
                            break 'future_scan;
                        }
                    }
                }
            }
            let Some(future_anchor_vid) = earliest_future_commit else {
                continue;
            };

            let reachable = self.causal_ancestors_inclusive(future_anchor_vid);
            for anchor_author in slot_authors {
                let cur_dec = self
                    .anchor_decisions
                    .get(&(s, anchor_author))
                    .copied()
                    .unwrap_or(AnchorDecision::Undecided);
                if cur_dec != AnchorDecision::Undecided {
                    continue;
                }
                if let Some(avid) =
                    self.find_certified_anchor_in_subgraph(s, anchor_author, q, &reachable)
                {
                    self.anchor_decisions
                        .insert((s, anchor_author), AnchorDecision::Committed(avid));
                } else {
                    self.anchor_decisions
                        .insert((s, anchor_author), AnchorDecision::Skipped);
                }
            }
        }

        // 3. Linearize decided slots sequentially from `(next_undecided_round, next_undecided_slot)`!
        loop {
            let r = self.next_undecided_round;
            if r > self.max_active_round {
                break;
            }
            let authors = self.slot_authors_for_round(r);
            if (self.next_undecided_slot as usize) >= authors.len() {
                self.next_undecided_round += 1;
                self.next_undecided_slot = 0;
                continue;
            }
            let author = authors[self.next_undecided_slot as usize];
            let Some(&dec) = self.anchor_decisions.get(&(r, author)) else {
                break;
            };
            match dec {
                AnchorDecision::Undecided => break,
                AnchorDecision::Skipped => {
                    self.next_undecided_slot += 1;
                    if (self.next_undecided_slot as usize) >= authors.len() {
                        self.next_undecided_round += 1;
                        self.next_undecided_slot = 0;
                    }
                }
                AnchorDecision::Committed(anchor_vid) => {
                    self.next_undecided_slot += 1;
                    if (self.next_undecided_slot as usize) >= authors.len() {
                        self.next_undecided_round += 1;
                        self.next_undecided_slot = 0;
                    }
                    let next_r = self.next_undecided_round;
                    let next_s = self.next_undecided_slot;
                    let wave = self.build_wave_for_anchor(r, anchor_vid, next_r, next_s);
                    waves.push(wave);
                }
            }
        }

        waves
    }

    /// Pure Merkle-DAG subgraph certificate check: verifies whether `reachable` (`causal_ancestors_inclusive(future_anchor_vid)`)
    /// contains a round `s + 2` certificate backed by `>= Q` distinct-author round `s + 1` votes for `(round_s, anchor_author)`.
    fn find_certified_anchor_in_subgraph(
        &self,
        round_s: u64,
        anchor_author: u64,
        q: usize,
        reachable: &HashSet<VertexId>,
    ) -> Option<VertexId> {
        let candidates: Vec<VertexId> = reachable
            .iter()
            .copied()
            .filter(|vid| vid.round == round_s && vid.author == anchor_author)
            .collect();
        if candidates.is_empty() {
            return None;
        }

        for avid in candidates {
            let mut votes_by_author: BTreeMap<u64, HashSet<VertexId>> = BTreeMap::new();
            for &vid in reachable {
                if vid.round == round_s + 1 {
                    if let Some(v) = self.active_vertices.get(&vid) {
                        if v.parents.contains(&avid) {
                            votes_by_author.entry(vid.author).or_default().insert(vid);
                        }
                    }
                }
            }
            if votes_by_author.len() < q {
                continue;
            }
            let has_cert = reachable.iter().any(|&cid| {
                if cid.round != round_s + 2 {
                    return false;
                }
                let Some(cv) = self.active_vertices.get(&cid) else {
                    return false;
                };
                let mut distinct_vote_authors = HashSet::new();
                for p in &cv.parents {
                    if p.round == round_s + 1 {
                        if let Some(vset) = votes_by_author.get(&p.author) {
                            if vset.contains(p) {
                                distinct_vote_authors.insert(p.author);
                            }
                        }
                    }
                }
                distinct_vote_authors.len() >= q
            });
            if has_cert {
                return Some(avid);
            }
        }
        None
    }

    fn causal_ancestors_inclusive(&self, root_vid: VertexId) -> HashSet<VertexId> {
        let mut visited = HashSet::new();
        let mut stack = vec![root_vid];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(v) = self.active_vertices.get(&cur) {
                for &p in &v.parents {
                    if !visited.contains(&p) {
                        stack.push(p);
                    }
                }
            }
        }
        visited
    }

    fn build_wave_for_anchor(
        &mut self,
        anchor_round: u64,
        anchor_vid: VertexId,
        next_undecided_round: u64,
        next_undecided_slot: u32,
    ) -> ReadyWave {
        let mut uncommitted = Vec::new();
        let mut visited = HashSet::new();
        let mut stack = vec![anchor_vid];

        while let Some(cur) = stack.pop() {
            if cur.round <= self.pruned_through_round
                || self.committed_vertices.contains(&cur)
                || !visited.insert(cur)
            {
                continue;
            }
            if let Some(v) = self.active_vertices.get(&cur) {
                for &p in &v.parents {
                    if p.round > self.pruned_through_round
                        && !self.committed_vertices.contains(&p)
                        && !visited.contains(&p)
                    {
                        stack.push(p);
                    }
                }
                uncommitted.push(v.clone());
            }
        }

        // Canonical deterministic ordering across all replicas: `(round, hlc_ts, author, digest)`!
        uncommitted.sort_by(|a, b| {
            (a.round, a.hlc_ts, a.author, a.digest).cmp(&(b.round, b.hlc_ts, b.author, b.digest))
        });

        if !self.committed_round_anchors.contains(&anchor_vid) {
            self.committed_round_anchors.push(anchor_vid);
        }

        let mut max_hlc = self.last_wave_hlc.saturating_add(1);
        for v in &uncommitted {
            let vid = v.id();
            self.committed_vertices.insert(vid);
            self.frontier_tips.remove(&vid);
            if v.hlc_ts > max_hlc {
                max_hlc = v.hlc_ts;
            }
        }

        // Only allocate a new storage `wave_lsn` when the wave carries at least 1 transaction!
        let has_txs = uncommitted.iter().any(|v| !v.txs.is_empty());
        let wave_lsn = if has_txs {
            self.committed_wave_lsn += 1;
            self.last_wave_hlc = max_hlc;
            self.committed_wave_lsn
        } else {
            self.committed_wave_lsn
        };

        ReadyWave {
            anchor_round,
            anchor_vid,
            next_undecided_round,
            next_undecided_slot,
            wave_lsn,
            wave_hlc: max_hlc,
            vertices: uncommitted,
        }
    }
}

/// All-Peer `Mysticeti-BFT` Uncertified `Ed25519` Causal DAG Consensus Engine.
pub struct MysticetiNode {
    cfg: MysticetiConfig,
    identity: Arc<NodeSigningIdentity>,
    hlc: HlcClock,
    db: HeartwoodDatabase,
    wal: DagWalStore,
    transport: Arc<dyn DagTransport>,
    core: Mutex<DagCoreState>,
    /// Strictly serializes sequential wave state-machine execution (`wave_lsn = 1, 2, 3, ...`)!
    apply_lock: Mutex<()>,
    /// Pinned MVCC snapshots actively being streamed to catching-up peers (`lsn -> Arc<SnapshotView>`).
    exported_snapshots: Mutex<BTreeMap<u64, Arc<SnapshotView>>>,
    round_notify: Notify,
    apply_notify: Notify,
    draining: AtomicBool,
    stopped: AtomicBool,
    fast_forwarding: AtomicBool,
    detected_equivocations: AtomicU64,
    rejected_forged_signatures: AtomicU64,
    snapshot_fast_forwards: AtomicU64,
    live_multisig_policy: RwLock<Option<RollbackMultisigPolicy>>,
}

impl MysticetiNode {
    pub fn start(
        cfg: MysticetiConfig,
        identity: NodeSigningIdentity,
        dag_dir: impl AsRef<Path>,
        db: HeartwoodDatabase,
        initial_members: Vec<PeerNode>,
        transport: Arc<dyn DagTransport>,
    ) -> Result<Arc<Self>, ConsensusError> {
        let (wal, meta, recovered_vertices) = DagWalStore::open_with_options(
            dag_dir,
            cfg.sync_wal,
            Some(db.applied_lsn()),
            cfg.disk_encryption_key,
        )?;
        let mut core_state = DagCoreState::new(initial_members, &meta, db.applied_lsn());
        if cfg.node_role == NodeRole::ElasticReplica {
            // Non-voting Elastic Replicas NEVER enter `members` so Core Validator quorum Q stays invariant!
            core_state.members.remove(&cfg.node_id);
        }
        if cfg.enforce_multi_provider_isolation {
            if cfg.node_role == NodeRole::ElasticReplica {
                let active_members: Vec<PeerNode> = core_state.members.values().cloned().collect();
                validate_multi_provider_diversity(&active_members)?;
            } else if cfg.is_joining_via_seed && meta.members.is_empty() {
                if cfg.failure_domain.trim().is_empty() {
                    return Err(ConsensusError::InvalidVertex {
                        author: cfg.node_id,
                        round: 0,
                        reason: format!(
                            "Multi-provider isolation violation: joining validator node {} has an empty failure_domain",
                            cfg.node_id
                        ),
                    });
                }
            } else {
                let active_members: Vec<PeerNode> = core_state.members.values().cloned().collect();
                validate_multi_provider_diversity(&active_members)?;
            }
        }

        // Replay crash-recovered DAG vertices into causal graph
        let mut sorted_recovered = recovered_vertices;
        sorted_recovered.sort_by_key(|v| (v.round, v.author));
        for v in sorted_recovered {
            if v.round <= core_state.pruned_through_round {
                continue;
            }
            core_state
                .author_round_digest
                .entry((v.round, v.author))
                .or_insert(v.digest);
            core_state
                .first_seen_vertices
                .entry((v.round, v.author))
                .or_insert_with(|| v.clone());
            if v.parents.iter().all(|p| core_state.parent_is_satisfied(p)) {
                core_state.activate_vertex_and_unblock_orphans(v, cfg.node_id);
            } else {
                core_state.buffered_orphans.insert(v.id(), v);
            }
        }
        // Mark exact causal cones of already-persisted multi-slot anchors from `dag_meta.json` + `DWCM`
        // frames so already-applied state-machine waves are not re-applied while skipped weak-link
        // vertices remain eligible for inclusion in future waves!
        if !meta.committed_round_anchors.is_empty() {
            for &avid in &meta.committed_round_anchors {
                for cid in core_state.causal_ancestors_inclusive(avid) {
                    core_state.committed_vertices.insert(cid);
                    core_state.frontier_tips.remove(&cid);
                }
                core_state
                    .anchor_decisions
                    .insert((avid.round, avid.author), AnchorDecision::Committed(avid));
            }
            for r in (core_state.pruned_through_round + 1)..meta.next_undecided_round {
                for a in core_state.slot_authors_for_round(r) {
                    core_state
                        .anchor_decisions
                        .entry((r, a))
                        .or_insert(AnchorDecision::Skipped);
                }
            }
            if meta.next_undecided_round > core_state.pruned_through_round {
                let cur_authors = core_state.slot_authors_for_round(meta.next_undecided_round);
                for &a in cur_authors.iter().take(meta.next_undecided_slot as usize) {
                    core_state
                        .anchor_decisions
                        .entry((meta.next_undecided_round, a))
                        .or_insert(AnchorDecision::Skipped);
                }
            }
        } else {
            for (&vid, _) in &core_state.active_vertices {
                if vid.round < meta.next_undecided_round {
                    core_state.committed_vertices.insert(vid);
                    core_state.frontier_tips.remove(&vid);
                }
            }
        }
        let replay_waves = core_state.extract_newly_committed_waves();
        core_state.pending_ready_waves.extend(replay_waves);

        let init_multisig = cfg.superadmin_multisig_policy.clone();
        let node = Arc::new(Self {
            cfg,
            identity: Arc::new(identity),
            hlc: HlcClock::new(),
            db,
            wal,
            transport,
            core: Mutex::new(core_state),
            apply_lock: Mutex::new(()),
            exported_snapshots: Mutex::new(BTreeMap::new()),
            round_notify: Notify::new(),
            apply_notify: Notify::new(),
            draining: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            fast_forwarding: AtomicBool::new(false),
            detected_equivocations: AtomicU64::new(0),
            rejected_forged_signatures: AtomicU64::new(0),
            snapshot_fast_forwards: AtomicU64::new(0),
            live_multisig_policy: RwLock::new(init_multisig),
        });

        node.drain_ready_waves()?;

        node.spawn_wave_applier();
        if node.cfg.node_role == NodeRole::CoreValidator {
            node.spawn_dag_driver();
        }
        node.spawn_anti_entropy_sync();
        Ok(node)
    }

    pub fn node_id(&self) -> u64 {
        self.cfg.node_id
    }

    pub fn node_role(&self) -> NodeRole {
        self.cfg.node_role
    }

    pub fn is_elastic_replica(&self) -> bool {
        self.cfg.node_role == NodeRole::ElasticReplica
    }

    pub fn signing_public_key_bytes(&self) -> [u8; 32] {
        self.identity.public_key_bytes()
    }

    pub fn node_x25519_secret_bytes(&self) -> [u8; 32] {
        self.identity.x25519_secret_bytes()
    }

    pub fn sign_node_proof(&self, msg: &[u8]) -> Vec<u8> {
        let d = *blake3::hash(msg).as_bytes();
        self.identity.sign_digest(&d)
    }

    pub fn is_dag_encrypted(&self) -> bool {
        self.wal.is_encrypted()
    }

    pub fn superadmin_multisig_policy(&self) -> Option<RollbackMultisigPolicy> {
        self.live_multisig_policy.read().clone()
    }

    pub fn set_superadmin_multisig_policy(&self, policy: RollbackMultisigPolicy) {
        *self.live_multisig_policy.write() = Some(policy);
    }

    /// Live zero-downtime local disk Data-Encryption-Key (DEK) rotation across the DBMS
    /// storage engine (`.hwd` B+Tree pages, `redo.wal`, `checkpoint.manifest`), the BFT DAG
    /// store (`dag.wal`, `dag_meta.json`), AND the local `BlobVault` chunk store (`blob_chunks/*/*.chk`).
    pub fn rotate_local_disk_encryption_key(
        &self,
        mut new_dek: [u8; 32],
    ) -> Result<(), ConsensusError> {
        let _apply = self.apply_lock.lock();
        self.db
            .storage()
            .rotate_disk_encryption_key(new_dek)
            .map_err(heartwood_storage::HeartwoodDbError::from)?;
        self.db.rotate_blob_chunk_store_dek(&new_dek)?;
        if let Some(bridge) = self.db.hosted_app_bridge() {
            bridge.rotate_hosted_vault_deks(new_dek)?;
        }
        let (meta, retained) = {
            let g = self.core.lock();
            let meta = DagPersistentMeta {
                next_undecided_round: g.next_undecided_round,
                next_undecided_slot: g.next_undecided_slot,
                committed_wave_lsn: g.committed_wave_lsn,
                members: g.members.values().cloned().collect(),
                pruned_through_round: g.pruned_through_round,
                quarantined_nodes: g.quarantined_equivocators.keys().copied().collect(),
                committed_round_anchors: g.committed_round_anchors.clone(),
            };
            let retained: Vec<DagVertex> = g.active_vertices.values().cloned().collect();
            (meta, retained)
        };
        let res = self
            .wal
            .rotate_disk_encryption_key(new_dek, &meta, &retained);
        heartwood_wal::wipe_slice(&mut new_dek);
        res?;
        Ok(())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.identity.public_key_bytes()
    }

    pub fn db(&self) -> &HeartwoodDatabase {
        &self.db
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.draining.store(true, Ordering::Release);
        self.stopped.store(true, Ordering::Release);
        self.round_notify.notify_waiters();
        self.apply_notify.notify_waiters();
    }

    /// Zero-stall rolling-upgrade drain: in all-peer Mysticeti-BFT there is no leader bottleneck,
    /// so surviving `N - 1 >= Q` peers continue committing waves with `0 ms` interruption!
    pub async fn begin_graceful_drain(&self) {
        self.draining.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = self.drain_ready_waves();
        if self.cfg.sync_wal {
            let _ = self.db.storage().sync_wal();
        }
        self.stop();
    }

    pub fn all_member_nodes(&self) -> Vec<PeerNode> {
        self.core.lock().members.values().cloned().collect()
    }

    pub fn active_healthy_member_nodes(&self) -> Vec<PeerNode> {
        let g = self.core.lock();
        g.members
            .values()
            .filter(|m| !g.quarantined_equivocators.contains_key(&m.node_id))
            .cloned()
            .collect()
    }

    pub fn status(&self) -> ClusterStatusSnapshot {
        let g = self.core.lock();
        let policy = g.policy();
        ClusterStatusSnapshot {
            node_id: self.cfg.node_id,
            protocol: if policy.bft_mode {
                "Mysticeti-BFT (Ed25519 Uncertified Causal DAG)".into()
            } else {
                "Mysticeti-CFT (Ed25519 Causal DAG Dev Mode)".into()
            },
            bft_active: policy.bft_active_flag(),
            quorum_size: policy.quorum_size,
            max_byzantine_faults: policy.max_faults,
            current_dag_round: g.max_active_round,
            committed_wave_lsn: g.committed_wave_lsn,
            applied_lsn: self.db.applied_lsn(),
            detected_equivocations: self.detected_equivocations.load(Ordering::Relaxed),
            rejected_forged_signatures: self.rejected_forged_signatures.load(Ordering::Relaxed),
            quarantined_nodes: g.quarantined_equivocators.keys().copied().collect(),
            members: g.members.values().cloned().collect(),
            pruned_through_round: g.pruned_through_round,
            retained_dag_vertices: g.active_vertices.len(),
            snapshot_fast_forwards: self.snapshot_fast_forwards.load(Ordering::Relaxed),
            node_role: self.cfg.node_role,
        }
    }

    /// Synchronizes a newly booted `ElasticReplica` up to the `(f + 1)`-verified Core Validator
    /// quorum head LSN via chunked MVCC snapshot fast-forward + tail DAG round catch-up.
    pub async fn sync_replica_to_quorum_head(self: &Arc<Self>) -> Result<u64, ConsensusError> {
        let peers: Vec<PeerNode> = {
            let g = self.core.lock();
            g.members
                .values()
                .filter(|m| !g.quarantined_equivocators.contains_key(&m.node_id))
                .cloned()
                .collect()
        };
        if peers.is_empty() {
            return Ok(self.db.applied_lsn());
        }
        let _ = self.try_fast_forward_via_bft_snapshot(&peers).await;
        let mut head_lsns = Vec::new();
        let mut need_snap = false;
        for p in &peers {
            if let Ok(st) = self.transport.read_head_lsn(p).await {
                head_lsns.push(st.committed_wave_lsn);
                let (next_undecided, max_active) = {
                    let g = self.core.lock();
                    (g.next_undecided_round, g.max_active_round)
                };
                if st.pruned_through_round >= next_undecided
                    && st.committed_wave_lsn > self.db.applied_lsn()
                {
                    need_snap = true;
                    break;
                }
                let mut cur_r = next_undecided.min(max_active).saturating_sub(2).max(1);
                for _ in 0..32 {
                    if cur_r > st.max_round {
                        break;
                    }
                    match self.transport.fetch_vertices_from_round(p, cur_r, 250).await {
                        Ok(batch) if !batch.is_empty() => {
                            let count = batch.len();
                            let mut max_seen = cur_r;
                            for v in batch {
                                if v.round > max_seen {
                                    max_seen = v.round;
                                }
                                let _ = self.receive_remote_vertex(v);
                            }
                            if count < 250 || max_seen >= st.max_round {
                                break;
                            }
                            // Re-include `max_seen` when hitting the batch cap so remaining
                            // authors of a partially fetched boundary round are never skipped!
                            cur_r = if max_seen > cur_r { max_seen } else { cur_r + 1 };
                        }
                        _ => break,
                    }
                }
            }
        }
        if need_snap {
            let _ = self.try_fast_forward_via_bft_snapshot(&peers).await;
        }
        let _ = self.drain_ready_waves();
        if head_lsns.is_empty() {
            return Ok(self.db.applied_lsn());
        }
        head_lsns.sort_unstable_by(|a, b| b.cmp(a));
        let max_f = self.core.lock().policy().max_faults;
        let target_lsn = head_lsns[max_f.min(head_lsns.len() - 1)];
        let reached = self
            .db
            .wait_for_lsn(target_lsn, Duration::from_secs(4))
            .await
            .unwrap_or_else(|_| self.db.applied_lsn());
        Ok(reached)
    }

    async fn forward_write_to_core_validators(
        self: &Arc<Self>,
        cmd: StateMachineCmd,
        guaranteed_inclusion_only: bool,
    ) -> Result<ForwardedWriteResult, ConsensusError> {
        let peers: Vec<PeerNode> = {
            let g = self.core.lock();
            g.members
                .values()
                .filter(|m| !g.quarantined_equivocators.contains_key(&m.node_id))
                .cloned()
                .collect()
        };
        if peers.is_empty() {
            return Err(ConsensusError::QuorumUnavailable(
                "No Core Validators available for Elastic Replica write forwarding".into(),
            ));
        }
        let start = (*blake3::hash(cmd.idempotency_key.as_bytes()).as_bytes())[0] as usize;
        let mut last_err = None;
        for offset in 0..peers.len() {
            let target = &peers[(start + offset) % peers.len()];
            match self
                .transport
                .forward_client_write(target, cmd.clone(), guaranteed_inclusion_only)
                .await
            {
                Ok(res) => {
                    if let ForwardedWriteResult::Executed { committed_lsn, .. } = &res {
                        if *committed_lsn > self.db.applied_lsn() {
                            let cur_r = {
                                let g = self.core.lock();
                                g.next_undecided_round
                                    .min(g.max_active_round)
                                    .saturating_sub(2)
                                    .max(1)
                            };
                            if let Ok(batch) = self
                                .transport
                                .fetch_vertices_from_round(target, cur_r, 128)
                                .await
                            {
                                for v in batch {
                                    let _ = self.receive_remote_vertex(v);
                                }
                            }
                            let _ = self.drain_ready_waves();
                            if *committed_lsn > self.db.applied_lsn() {
                                let _ = self.sync_replica_to_quorum_head().await;
                            }
                            let _ = self
                                .db
                                .wait_for_lsn(*committed_lsn, Duration::from_secs(2))
                                .await;
                        }
                    }
                    return Ok(res);
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ConsensusError::QuorumUnavailable("All Core Validators unreachable".into())
        }))
    }

    /// Submits a deterministic write in `AckMode::Executed` (`1.5 RTT` / 3 message delays).
    /// Core Validators propose directly into the DAG; non-voting Elastic Replicas forward over SPIFFE mTLS!
    pub async fn submit_write(
        self: &Arc<Self>,
        cmd: StateMachineCmd,
    ) -> Result<CmdOutcome, ConsensusError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(ConsensusError::NodeStopped);
        }
        if self.is_elastic_replica() {
            return match self.forward_write_to_core_validators(cmd, false).await? {
                ForwardedWriteResult::Executed { outcome, .. } => Ok(outcome),
                ForwardedWriteResult::Included { .. } => Err(ConsensusError::Serialization(
                    "Unexpected InclusionReceipt for Executed write".into(),
                )),
            };
        }
        let est_sz = estimate_cmd_wire_bytes(&cmd);
        if est_sz + 256 > self.cfg.max_vertex_bytes {
            return Err(ConsensusError::InvalidVertex {
                author: self.cfg.node_id,
                round: 0,
                reason: format!(
                    "Command payload ({est_sz} bytes) exceeds max_vertex_bytes {} (use BlobVault chunking for large payloads)",
                    self.cfg.max_vertex_bytes
                ),
            });
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.core.lock();
            g.mempool.push_back(PendingClientTx {
                cmd,
                inclusion_tx: None,
                executed_tx: Some(tx),
            });
        }
        self.round_notify.notify_one();

        match tokio::time::timeout(Duration::from_secs(8), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ConsensusError::NodeStopped),
            Err(_) => Err(ConsensusError::QuorumUnavailable(
                "Timed out waiting for Mysticeti-BFT wave execution quorum".into(),
            )),
        }
    }

    /// Submits a deterministic write in `AckMode::GuaranteedInclusion` (`1.0 RTT` / 2 message delays),
    /// returning as soon as `>= Q` peers cryptographically lock the vertex into round `r + 1`!
    pub async fn submit_write_guaranteed_inclusion(
        self: &Arc<Self>,
        cmd: StateMachineCmd,
    ) -> Result<InclusionReceipt, ConsensusError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(ConsensusError::NodeStopped);
        }
        if self.is_elastic_replica() {
            return match self.forward_write_to_core_validators(cmd, true).await? {
                ForwardedWriteResult::Included { receipt } => Ok(receipt),
                ForwardedWriteResult::Executed { .. } => Err(ConsensusError::Serialization(
                    "Unexpected Executed outcome for GuaranteedInclusion write".into(),
                )),
            };
        }
        let est_sz = estimate_cmd_wire_bytes(&cmd);
        if est_sz + 256 > self.cfg.max_vertex_bytes {
            return Err(ConsensusError::InvalidVertex {
                author: self.cfg.node_id,
                round: 0,
                reason: format!(
                    "Command payload ({est_sz} bytes) exceeds max_vertex_bytes {} (use BlobVault chunking for large payloads)",
                    self.cfg.max_vertex_bytes
                ),
            });
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.core.lock();
            g.mempool.push_back(PendingClientTx {
                cmd,
                inclusion_tx: Some(tx),
                executed_tx: None,
            });
        }
        self.round_notify.notify_one();

        match tokio::time::timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ConsensusError::NodeStopped),
            Err(_) => Err(ConsensusError::QuorumUnavailable(
                "Timed out waiting for Mysticeti-BFT 1.0-RTT GuaranteedInclusion quorum".into(),
            )),
        }
    }

    /// BFT-resilient linearizable read barrier: polls peer head LSNs and selects the `(f + 1)`-th
    /// highest reported wave LSN so neither `f` lying `u64::MAX` Byzantine peers nor `f` stale `0`
    /// peers can corrupt or stall linearizable reads!
    pub async fn ensure_linearizable_lsn(&self) -> Result<u64, ConsensusError> {
        let (peers, policy, local_committed) = {
            let g = self.core.lock();
            let peers: Vec<PeerNode> = g
                .members
                .values()
                .filter(|m| m.node_id != self.cfg.node_id)
                .cloned()
                .collect();
            (peers, g.policy(), g.committed_wave_lsn)
        };

        if policy.total_nodes <= 1 {
            return Ok(self.db.applied_lsn());
        }

        let mut reported = if self.is_elastic_replica() {
            Vec::new()
        } else {
            vec![local_committed]
        };
        let futs: Vec<_> = peers
            .iter()
            .map(|p| self.transport.read_head_lsn(p))
            .collect();
        for f in futs {
            if let Ok(st) = f.await {
                reported.push(st.committed_wave_lsn);
            }
        }

        if reported.len() < policy.quorum_size {
            return Err(ConsensusError::QuorumUnavailable(format!(
                "Linearizable read reached {}/{} nodes",
                reported.len(),
                policy.quorum_size
            )));
        }

        reported.sort_unstable_by(|a, b| b.cmp(a));
        let safe_idx = policy.max_faults.min(reported.len() - 1);
        let target_lsn = reported[safe_idx];
        let reached = self
            .db
            .wait_for_lsn(target_lsn, Duration::from_secs(3))
            .await?;
        Ok(reached)
    }

    /// Validates `Ed25519` signature, checks anti-equivocation slot `(round, author)`, links causal
    /// parents (or buffers & returns `missing_parents`), persists to `DagWalStore`, and commits ready waves!
    pub fn receive_remote_vertex(
        self: &Arc<Self>,
        vertex: DagVertex,
    ) -> Result<BroadcastAck, ConsensusError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(ConsensusError::NodeStopped);
        }
        if vertex.round == 0 {
            return Err(ConsensusError::InvalidVertex {
                author: vertex.author,
                round: 0,
                reason: "Round 0 is reserved for genesis".into(),
            });
        }

        let (expected_pubkey, policy, pruned_cutoff) = {
            let g = self.core.lock();
            let peer = g
                .members
                .get(&vertex.author)
                .ok_or(ConsensusError::UnknownAuthor(vertex.author))?;
            (peer.ed25519_pubkey, g.policy(), g.pruned_through_round)
        };

        if vertex.round <= pruned_cutoff {
            let g = self.core.lock();
            return Ok(BroadcastAck {
                accepted: true,
                missing_parents: Vec::new(),
                peer_max_round: g.max_active_round,
                peer_committed_lsn: g.committed_wave_lsn,
            });
        }

        // Fast O(1) BLAKE3-verified duplicate short-circuit: skips redundant Ed25519 curve math
        // when anti-entropy sync or parent backfill re-sends an already-verified honest vertex!
        {
            let g = self.core.lock();
            let is_quarantined_at_round = g
                .quarantined_equivocators
                .get(&vertex.author)
                .is_some_and(|&eq_r| vertex.round >= eq_r);
            if !is_quarantined_at_round
                && g.author_round_digest.get(&(vertex.round, vertex.author))
                    == Some(&vertex.digest)
            {
                let mut sorted_parents = vertex.parents.clone();
                sorted_parents.sort();
                sorted_parents.dedup();
                let actual_digest = compute_vertex_digest_with_governance(
                    vertex.round,
                    vertex.author,
                    vertex.hlc_ts,
                    &sorted_parents,
                    &vertex.txs,
                    &vertex.governance,
                );
                if actual_digest == vertex.digest {
                    let vid = vertex.id();
                    let missing: Vec<VertexId> = if g.buffered_orphans.contains_key(&vid) {
                        vertex
                            .parents
                            .iter()
                            .filter(|p| !g.parent_is_satisfied(p))
                            .copied()
                            .collect()
                    } else {
                        Vec::new()
                    };
                    return Ok(BroadcastAck {
                        accepted: true,
                        missing_parents: missing,
                        peer_max_round: g.max_active_round,
                        peer_committed_lsn: g.committed_wave_lsn,
                    });
                }
            }
        }

        // Halt-free DAG byte ceiling: reject oversized gossip vertices before Ed25519 curve work!
        let approx_bytes = vertex.encode_wire().len();
        if approx_bytes > self.cfg.max_vertex_bytes {
            return Err(ConsensusError::InvalidVertex {
                author: vertex.author,
                round: vertex.round,
                reason: format!(
                    "Vertex size {approx_bytes} exceeds max_vertex_bytes {} (use BlobVault chunking for large payloads)",
                    self.cfg.max_vertex_bytes
                ),
            });
        }

        // 1. Cryptographic Ed25519 signature + BLAKE3 causal digest check!
        if let Err(e) = vertex.verify_crypto(&expected_pubkey) {
            self.rejected_forged_signatures
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }

        // 1b. Verify any embedded self-verifying `EquivocationProof`s or `GovernanceAuthority` roster certificates before accepting vertex!
        if !vertex.governance.is_empty() {
            let g = self.core.lock();
            for gev in &vertex.governance {
                match gev {
                    GovernanceEvent::SlashEquivocator(proof) => {
                        let offender_peer = g.members.get(&proof.offender()).ok_or_else(|| {
                            ConsensusError::InvalidVertex {
                                author: vertex.author,
                                round: vertex.round,
                                reason: format!(
                                    "EquivocationProof references unknown node {}",
                                    proof.offender()
                                ),
                            }
                        })?;
                        proof.verify(&offender_peer.ed25519_pubkey).map_err(|_| {
                            self.rejected_forged_signatures
                                .fetch_add(1, Ordering::Relaxed);
                            ConsensusError::InvalidVertex {
                                author: vertex.author,
                                round: vertex.round,
                                reason: "Invalid cryptographic EquivocationProof attached to vertex"
                                    .into(),
                            }
                        })?;
                    }
                    GovernanceEvent::UpsertPeer { peer, admin_sig } => {
                        let live_pol = self.live_multisig_policy.read().clone();
                        GovernanceAuthority::verify_upsert_peer_auth(
                            self.cfg.governance_admin_pubkey.as_ref(),
                            live_pol.as_ref(),
                            peer,
                            admin_sig,
                        )
                        .map_err(|e| {
                            self.rejected_forged_signatures
                                .fetch_add(1, Ordering::Relaxed);
                            ConsensusError::InvalidVertex {
                                author: vertex.author,
                                round: vertex.round,
                                reason: format!(
                                    "Unauthorized UpsertPeer(node={}) rejected: {e}",
                                    peer.node_id
                                ),
                            }
                        })?;
                        self.check_prospective_upsert_diversity(&g.members, peer)?;
                    }
                    GovernanceEvent::RemovePeer { node_id, admin_sig } => {
                        let live_pol = self.live_multisig_policy.read().clone();
                        GovernanceAuthority::verify_remove_peer_auth(
                            self.cfg.governance_admin_pubkey.as_ref(),
                            live_pol.as_ref(),
                            *node_id,
                            admin_sig,
                        )
                        .map_err(|e| {
                            self.rejected_forged_signatures
                                .fetch_add(1, Ordering::Relaxed);
                            ConsensusError::InvalidVertex {
                                author: vertex.author,
                                round: vertex.round,
                                reason: format!(
                                    "Unauthorized RemovePeer(node={node_id}) rejected: {e}"
                                ),
                            }
                        })?;
                        self.check_prospective_remove_diversity(&g.members, *node_id)?;
                    }
                }
            }
        }

        // 2. Structural round-parent quorum check (`>= Q` distinct round `r - 1` parents for `r > 1`)
        if vertex.round == 1 && !vertex.parents.is_empty() {
            return Err(ConsensusError::InvalidVertex {
                author: vertex.author,
                round: 1,
                reason: "Round 1 vertices must have empty parent list".into(),
            });
        }
        if vertex.round > 1 {
            if vertex.parents.iter().any(|p| p.round >= vertex.round) {
                return Err(ConsensusError::InvalidVertex {
                    author: vertex.author,
                    round: vertex.round,
                    reason: "Parent round must be strictly less than vertex round".into(),
                });
            }
            let prev_authors: HashSet<u64> = vertex
                .parents
                .iter()
                .filter(|p| p.round == vertex.round - 1)
                .map(|p| p.author)
                .collect();
            if prev_authors.len() < policy.quorum_size {
                return Err(ConsensusError::InvalidVertex {
                    author: vertex.author,
                    round: vertex.round,
                    reason: format!(
                        "Needs >= {} distinct round-{} parents, got {}",
                        policy.quorum_size,
                        vertex.round - 1,
                        prev_authors.len()
                    ),
                });
            }
        }

        self.hlc.observe_remote(vertex.hlc_ts);

        // Pre-verify any pass-through client `Ed25519` signatures in this remote `DagVertex`
        // strictly OUTSIDE `core` and `apply_lock` so wave execution never stalls on crypto!
        for cmd in &vertex.txs {
            self.db.preverify_remote_signed_cmd(&cmd.payload);
        }

        // 3. Anti-Equivocation check, immediate EquivocationProof generation, & causal activation
        let (
            persist_needed,
            has_ready_waves,
            tail_push_opt,
            missing_parents,
            peer_max_round,
            peer_committed_lsn,
        ) = {
            let mut g = self.core.lock();

            // Apply any verified incoming `SlashEquivocator` proofs immediately to local quarantine
            // so even nodes that only saw 1 half of a fork quarantine the Byzantine attacker right away!
            for gev in &vertex.governance {
                if let GovernanceEvent::SlashEquivocator(proof) = gev {
                    let offender = proof.offender();
                    let eq_round = proof.round();
                    g.slashed_proof_emitted.insert(offender);
                    let is_new = !g.quarantined_equivocators.contains_key(&offender);
                    g.quarantined_equivocators
                        .entry(offender)
                        .and_modify(|r| *r = (*r).min(eq_round))
                        .or_insert(eq_round);
                    if is_new {
                        self.detected_equivocations.fetch_add(1, Ordering::Relaxed);
                    }
                    g.frontier_tips.retain(|tip| tip.author != offender);
                    for (_, round_map) in g.by_round.range_mut(eq_round..) {
                        round_map.remove(&offender);
                    }
                }
            }

            let vid = vertex.id();
            let needed_by_orphan = g
                .buffered_orphans
                .values()
                .any(|orph| orph.parents.contains(&vid));

            if let Some(&existing_digest) =
                g.author_round_digest.get(&(vertex.round, vertex.author))
            {
                if existing_digest != vertex.digest {
                    g.quarantined_equivocators
                        .entry(vertex.author)
                        .and_modify(|r| *r = (*r).min(vertex.round))
                        .or_insert(vertex.round);
                    g.frontier_tips.retain(|tip| tip.author != vertex.author);
                    for (_, round_map) in g.by_round.range_mut(vertex.round..) {
                        round_map.remove(&vertex.author);
                    }
                    self.detected_equivocations.fetch_add(1, Ordering::Relaxed);

                    if !g.slashed_proof_emitted.contains(&vertex.author) {
                        if let Some(first_v) = g
                            .first_seen_vertices
                            .get(&(vertex.round, vertex.author))
                            .cloned()
                        {
                            g.slashed_proof_emitted.insert(vertex.author);
                            g.pending_governance.push_back(
                                GovernanceEvent::SlashEquivocator(EquivocationProof {
                                    vertex_a: first_v,
                                    vertex_b: vertex.clone(),
                                }),
                            );
                        }
                    }

                    // Keep causal content available in `active_vertices` / `buffered_orphans`
                    // (without overwriting `by_round` vote slot!) in case an honest peer referenced
                    // this fork branch before seeing the EquivocationProof.
                    if vertex.parents.iter().all(|p| g.parent_is_satisfied(p)) {
                        g.activate_vertex_and_unblock_orphans(vertex.clone(), self.cfg.node_id);
                        g.resolve_ready_inclusions();
                        let waves = g.extract_newly_committed_waves();
                        g.pending_ready_waves.extend(waves);
                    } else {
                        g.buffered_orphans.insert(vid, vertex.clone());
                    }
                    let has_w = !g.pending_ready_waves.is_empty();
                    drop(g);
                    if has_w {
                        self.apply_notify.notify_one();
                    }
                    self.round_notify.notify_one();
                    return Err(ConsensusError::ByzantineEquivocation {
                        author: vertex.author,
                        round: vertex.round,
                    });
                }
                // Idempotent duplicate gossip (also ensure activated/buffered if previously missing)
                if !g.active_vertices.contains_key(&vid) && !g.buffered_orphans.contains_key(&vid) {
                    if vertex.parents.iter().all(|p| g.parent_is_satisfied(p)) {
                        g.activate_vertex_and_unblock_orphans(vertex.clone(), self.cfg.node_id);
                    } else {
                        g.buffered_orphans.insert(vid, vertex.clone());
                    }
                }
                let missing_dup: Vec<VertexId> = if g.buffered_orphans.contains_key(&vid) {
                    vertex
                        .parents
                        .iter()
                        .filter(|p| !g.parent_is_satisfied(p))
                        .copied()
                        .collect()
                } else {
                    Vec::new()
                };
                return Ok(BroadcastAck {
                    accepted: true,
                    missing_parents: missing_dup,
                    peer_max_round: g.max_active_round,
                    peer_committed_lsn: g.committed_wave_lsn,
                });
            }

            if let Some(&eq_round) = g.quarantined_equivocators.get(&vertex.author) {
                // Reject unsolicited post-equivocation vertices, while still allowing pre-equivocation
                // causal ancestors (`vertex.round < eq_round`) or explicit missing-parent backfills
                // (`needed_by_orphan`) required to unblock an honest peer's vertex!
                if vertex.round >= eq_round && !needed_by_orphan {
                    return Err(ConsensusError::ByzantineEquivocation {
                        author: vertex.author,
                        round: vertex.round,
                    });
                }
            }

            g.author_round_digest
                .insert((vertex.round, vertex.author), vertex.digest);
            g.first_seen_vertices
                .insert((vertex.round, vertex.author), vertex.clone());

            let missing: Vec<VertexId> = vertex
                .parents
                .iter()
                .filter(|p| !g.parent_is_satisfied(p))
                .copied()
                .collect();

            if missing.is_empty() {
                g.activate_vertex_and_unblock_orphans(vertex.clone(), self.cfg.node_id);
                g.resolve_ready_inclusions();
                let waves = g.extract_newly_committed_waves();
                let tail_push = self.prepare_tail_peer_cert_push(&g, &waves);
                g.pending_ready_waves.extend(waves);
                let has_w = !g.pending_ready_waves.is_empty();
                (
                    true,
                    has_w,
                    tail_push,
                    Vec::new(),
                    g.max_active_round,
                    g.committed_wave_lsn,
                )
            } else {
                g.buffered_orphans.insert(vertex.id(), vertex.clone());
                (
                    true,
                    !g.pending_ready_waves.is_empty(),
                    None,
                    missing,
                    g.max_active_round,
                    g.committed_wave_lsn,
                )
            }
        };

        if persist_needed {
            self.wal.append_vertex_buffered(&vertex)?;
        }

        self.round_notify.notify_one();
        if has_ready_waves {
            self.apply_notify.notify_one();
        }
        if let Some((lag_peers, cert_bundle)) = tail_push_opt {
            self.spawn_tail_peer_push(lag_peers, cert_bundle);
        }

        Ok(BroadcastAck {
            accepted: true,
            missing_parents,
            peer_max_round,
            peer_committed_lsn,
        })
    }

    /// Collects a topologically ordered (`older rounds -> newer rounds`) missing-parent cone up to
    /// `max_depth` levels deep so lagging peers catch up in 1 single `DWBB` batch RPC instead of 5–8 RTTs!
    pub fn collect_ancestor_cone(
        &self,
        root_missing: &[VertexId],
        max_depth: usize,
    ) -> Vec<DagVertex> {
        let g = self.core.lock();
        let mut collected: HashMap<VertexId, DagVertex> = HashMap::new();
        let mut frontier: Vec<VertexId> = root_missing.to_vec();

        for _ in 0..max_depth {
            if frontier.is_empty() {
                break;
            }
            let mut next_frontier = Vec::new();
            for id in frontier {
                if collected.contains_key(&id) || id.round <= g.pruned_through_round {
                    continue;
                }
                if let Some(v) = g
                    .active_vertices
                    .get(&id)
                    .or_else(|| g.buffered_orphans.get(&id))
                {
                    for &p in &v.parents {
                        if p.round > g.pruned_through_round && !collected.contains_key(&p) {
                            next_frontier.push(p);
                        }
                    }
                    collected.insert(id, v.clone());
                }
            }
            frontier = next_frontier;
        }

        let mut sorted: Vec<DagVertex> = collected.into_values().collect();
        sorted.sort_by_key(|v| (v.round, v.author));
        sorted
    }

    /// When a non-empty wave commits on the anchor author and `mempool` is idle, prepares a 1-packet
    /// topological bundle (`s`, `s + 1` votes, `s + 2` certs) for any `N - Q` tail peer absent from `by_round[s + 2]`
    /// so SSE `.changes()` subscribers on the 5th node fire immediately instead of trailing!
    fn prepare_tail_peer_cert_push(
        &self,
        g: &DagCoreState,
        waves: &[ReadyWave],
    ) -> Option<(Vec<PeerNode>, Vec<DagVertex>)> {
        if !g.mempool.is_empty() {
            return None;
        }
        let last_nonempty = waves
            .iter()
            .rev()
            .find(|w| w.vertices.iter().any(|v| !v.txs.is_empty()))?;
        if last_nonempty.anchor_vid.author != self.cfg.node_id {
            return None;
        }
        let cert_round = last_nonempty.anchor_round + 2;
        let cert_map = g.by_round.get(&cert_round)?;
        let lag_peers: Vec<PeerNode> = g
            .members
            .values()
            .filter(|m| {
                m.node_id != self.cfg.node_id
                    && !g.quarantined_equivocators.contains_key(&m.node_id)
                    && !cert_map.contains_key(&m.node_id)
            })
            .cloned()
            .collect();
        if lag_peers.is_empty() {
            return None;
        }

        let mut bundle_map: HashMap<VertexId, DagVertex> = HashMap::new();
        for v in &last_nonempty.vertices {
            bundle_map.insert(v.id(), v.clone());
        }
        if let Some(vote_map) = g.by_round.get(&(last_nonempty.anchor_round + 1)) {
            for vid in vote_map.values() {
                if let Some(v) = g.active_vertices.get(vid) {
                    bundle_map.insert(*vid, v.clone());
                }
            }
        }
        for vid in cert_map.values() {
            if let Some(v) = g.active_vertices.get(vid) {
                bundle_map.insert(*vid, v.clone());
            }
        }
        let mut bundle: Vec<DagVertex> = bundle_map.into_values().collect();
        bundle.sort_by_key(|v| (v.round, v.author));
        Some((lag_peers, bundle))
    }

    fn spawn_tail_peer_push(&self, lag_peers: Vec<PeerNode>, bundle: Vec<DagVertex>) {
        for peer in lag_peers {
            let transport = Arc::clone(&self.transport);
            let b_clone = bundle.clone();
            tokio::spawn(async move {
                let _ = transport.broadcast_vertices_batch(&peer, b_clone).await;
            });
        }
    }

    pub fn get_vertices_by_ids(&self, ids: &[VertexId]) -> Vec<DagVertex> {
        let g = self.core.lock();
        ids.iter()
            .filter_map(|id| {
                g.active_vertices
                    .get(id)
                    .or_else(|| g.buffered_orphans.get(id))
                    .cloned()
            })
            .collect()
    }

    pub fn get_vertices_from_round(&self, from_round: u64, max_count: usize) -> Vec<DagVertex> {
        let g = self.core.lock();
        let mut out = Vec::new();
        for (_, authors) in g.by_round.range(from_round..) {
            for vid in authors.values() {
                if let Some(v) = g.active_vertices.get(vid) {
                    out.push(v.clone());
                    if out.len() >= max_count {
                        return out;
                    }
                }
            }
        }
        out
    }

    fn check_prospective_upsert_diversity(
        &self,
        current: &BTreeMap<u64, PeerNode>,
        new_peer: &PeerNode,
    ) -> Result<(), ConsensusError> {
        if !self.cfg.enforce_multi_provider_isolation {
            return Ok(());
        }
        let mut next = current.clone();
        next.insert(new_peer.node_id, new_peer.clone());
        let list: Vec<PeerNode> = next.values().cloned().collect();
        validate_multi_provider_diversity(&list)
    }

    fn check_prospective_remove_diversity(
        &self,
        current: &BTreeMap<u64, PeerNode>,
        remove_node_id: u64,
    ) -> Result<(), ConsensusError> {
        if !self.cfg.enforce_multi_provider_isolation {
            return Ok(());
        }
        let mut next = current.clone();
        next.remove(&remove_node_id);
        let list: Vec<PeerNode> = next.values().cloned().collect();
        validate_multi_provider_diversity(&list)
    }

    /// Dynamic cluster join (`x -> x + 1`): verifies optional `GovernanceAuthority` signature,
    /// registers `new_peer`, exports an MVCC snapshot, and replicates `GovernanceEvent::UpsertPeer`!
    pub fn handle_join_request(&self, new_peer: PeerNode) -> Result<JoinClusterBundle, ConsensusError> {
        self.handle_join_request_signed(new_peer, Vec::new())
    }

    pub fn handle_join_request_signed(
        &self,
        new_peer: PeerNode,
        admin_sig: Vec<u8>,
    ) -> Result<JoinClusterBundle, ConsensusError> {
        let live_pol = self.live_multisig_policy.read().clone();
        if let Err(e) = GovernanceAuthority::verify_upsert_peer_auth(
            self.cfg.governance_admin_pubkey.as_ref(),
            live_pol.as_ref(),
            &new_peer,
            &admin_sig,
        ) {
            self.rejected_forged_signatures
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        {
            let g = self.core.lock();
            self.check_prospective_upsert_diversity(&g.members, &new_peer)?;
        }
        let snap_bytes = self.db.export_snapshot()?;
        let (members, committed_lsn, next_round, next_slot, pruned, quarantined, anchors) = {
            let mut g = self.core.lock();
            g.members.insert(new_peer.node_id, new_peer.clone());
            g.pending_governance
                .push_back(GovernanceEvent::UpsertPeer {
                    peer: new_peer,
                    admin_sig,
                });
            let list: Vec<PeerNode> = g.members.values().cloned().collect();
            let quar: Vec<u64> = g.quarantined_equivocators.keys().copied().collect();
            (
                list,
                g.committed_wave_lsn,
                g.next_undecided_round,
                g.next_undecided_slot,
                g.pruned_through_round,
                quar,
                g.committed_round_anchors.clone(),
            )
        };
        let _ = self.wal.save_meta(&DagPersistentMeta {
            next_undecided_round: next_round,
            next_undecided_slot: next_slot,
            committed_wave_lsn: committed_lsn,
            members: members.clone(),
            pruned_through_round: pruned,
            quarantined_nodes: quarantined,
            committed_round_anchors: anchors,
        });
        self.round_notify.notify_one();
        Ok(JoinClusterBundle {
            accepted: true,
            members,
            committed_wave_lsn: committed_lsn,
            snapshot_bytes: snap_bytes,
        })
    }

    /// Queues a `GovernanceAuthority`-signed validator addition/update (`GovernanceEvent::UpsertPeer`).
    pub fn propose_upsert_peer_signed(
        &self,
        peer: PeerNode,
        admin_sig: Vec<u8>,
    ) -> Result<(), ConsensusError> {
        let live_pol = self.live_multisig_policy.read().clone();
        GovernanceAuthority::verify_upsert_peer_auth(
            self.cfg.governance_admin_pubkey.as_ref(),
            live_pol.as_ref(),
            &peer,
            &admin_sig,
        )?;
        {
            let mut g = self.core.lock();
            self.check_prospective_upsert_diversity(&g.members, &peer)?;
            g.pending_governance
                .push_back(GovernanceEvent::UpsertPeer { peer, admin_sig });
        }
        self.round_notify.notify_one();
        Ok(())
    }

    /// Queues a consensus-replicated validator eviction / scale-in (`GovernanceEvent::RemovePeer`).
    pub fn propose_remove_peer(&self, node_id: u64) {
        let _ = self.propose_remove_peer_signed(node_id, Vec::new());
    }

    /// Queues a `GovernanceAuthority`-signed validator eviction (`GovernanceEvent::RemovePeer`).
    pub fn propose_remove_peer_signed(
        &self,
        node_id: u64,
        admin_sig: Vec<u8>,
    ) -> Result<(), ConsensusError> {
        let live_pol = self.live_multisig_policy.read().clone();
        GovernanceAuthority::verify_remove_peer_auth(
            self.cfg.governance_admin_pubkey.as_ref(),
            live_pol.as_ref(),
            node_id,
            &admin_sig,
        )?;
        {
            let mut g = self.core.lock();
            self.check_prospective_remove_diversity(&g.members, node_id)?;
            g.pending_governance.push_back(GovernanceEvent::RemovePeer {
                node_id,
                admin_sig,
            });
        }
        self.round_notify.notify_one();
        Ok(())
    }

    pub async fn join_via_seed(self: &Arc<Self>, seed_mesh_addr: &str) -> Result<(), ConsensusError> {
        self.join_via_seed_signed(seed_mesh_addr, Vec::new()).await
    }

    pub async fn join_via_seed_signed(
        self: &Arc<Self>,
        seed_mesh_addr: &str,
        admin_sig: Vec<u8>,
    ) -> Result<(), ConsensusError> {
        let self_peer = PeerNode {
            node_id: self.cfg.node_id,
            mesh_addr: self.cfg.advertise_mesh.clone(),
            http_addr: self.cfg.advertise_http.clone(),
            ed25519_pubkey: self.identity.public_key_bytes(),
            failure_domain: self.cfg.failure_domain.clone(),
        };
        let bundle = self
            .transport
            .join_cluster(seed_mesh_addr, self_peer, admin_sig)
            .await?;
        if self.cfg.enforce_multi_provider_isolation {
            validate_multi_provider_diversity(&bundle.members)?;
        }
        if !bundle.snapshot_bytes.is_empty() {
            self.db.import_snapshot(&bundle.snapshot_bytes)?;
        }
        {
            let mut g = self.core.lock();
            for m in &bundle.members {
                g.members.insert(m.node_id, m.clone());
            }
            g.committed_wave_lsn = g.committed_wave_lsn.max(bundle.committed_wave_lsn);
        }
        let vault = self.db.blob_vault().clone();
        tokio::spawn(async move {
            let _ = vault.repair_local_replica_chunks().await;
        });
        Ok(())
    }

    /// Exports an anchor-aligned `BLAKE3` chunked MVCC state snapshot descriptor for peer fast-forwarding,
    /// pinning the underlying `Arc<SnapshotView>` in a bounded 4-slot donor cache with zero writer locks!
    pub fn export_state_snapshot_descriptor(
        &self,
        preferred_lsn: Option<u64>,
    ) -> Result<Option<StateSnapshotDescriptor>, ConsensusError> {
        let (
            target_lsn,
            anchor_round,
            anchor_vid,
            next_r,
            next_s,
            committed_win,
            safe_pruned,
            members,
            quarantined,
        ) = {
            let g = self.core.lock();
            if g.committed_wave_lsn == 0 {
                return Ok(None);
            }
            let req_lsn = preferred_lsn.unwrap_or(g.committed_wave_lsn);
            if req_lsn == 0 || req_lsn > g.committed_wave_lsn {
                return Ok(None);
            }
            let (a_round, a_vid, nr, ns, cwin) =
                if let Some(cp) = g.wave_checkpoints.get(&req_lsn) {
                    (
                        cp.anchor_round,
                        Some(cp.anchor_vid),
                        cp.next_undecided_round,
                        cp.next_undecided_slot,
                        cp.committed_anchors.clone(),
                    )
                } else if req_lsn == g.committed_wave_lsn {
                    (
                        g.next_undecided_round.saturating_sub(1),
                        None,
                        g.next_undecided_round,
                        g.next_undecided_slot,
                        g.committed_round_anchors.clone(),
                    )
                } else {
                    return Ok(None);
                };
            (
                req_lsn,
                a_round,
                a_vid,
                nr,
                ns,
                cwin,
                g.pruned_through_round,
                g.members.values().cloned().collect(),
                g.quarantined_equivocators.keys().copied().collect(),
            )
        };

        let Some((manifest, snap_view)) = self.db.export_chunked_manifest(Some(target_lsn))? else {
            return Ok(None);
        };

        {
            let mut cache = self.exported_snapshots.lock();
            cache.insert(target_lsn, snap_view);
            while cache.len() > 4 {
                if let Some(oldest) = cache.keys().next().copied() {
                    cache.remove(&oldest);
                } else {
                    break;
                }
            }
        }

        Ok(Some(StateSnapshotDescriptor {
            responder_id: self.cfg.node_id,
            manifest,
            anchor_round,
            anchor_vid,
            safe_pruned_through_round: safe_pruned,
            members,
            quarantined_nodes: quarantined,
            next_undecided_round: next_r,
            next_undecided_slot: next_s,
            committed_anchors_window: committed_win,
        }))
    }

    /// Reads one `<= 2 MiB` (`256` x `8 KiB` pages) chunk from a pinned donor MVCC snapshot.
    pub fn read_exported_snapshot_chunk(
        &self,
        snapshot_lsn: u64,
        space_id: u32,
        chunk_idx: u32,
    ) -> Result<Option<Vec<u8>>, ConsensusError> {
        if (space_id >> heartwood_storage::VIRTUAL_SPACE_SLOT_SHIFT) > 0 {
            return self
                .db
                .read_hosted_app_snapshot_chunk(snapshot_lsn, space_id, chunk_idx)
                .map_err(ConsensusError::from);
        }
        let snap_opt = self
            .exported_snapshots
            .lock()
            .get(&snapshot_lsn)
            .cloned()
            .or_else(|| self.db.storage().snapshot_at_lsn(snapshot_lsn));
        let Some(snap) = snap_opt else {
            return Ok(None);
        };
        let bytes = snap
            .read_space_chunk(space_id, chunk_idx)
            .map_err(heartwood_storage::HeartwoodDbError::from)?;
        Ok(Some(bytes))
    }

    /// Automatic BFT `(f + 1)`-verified chunked MVCC state-snapshot fast-forward for nodes
    /// returning from multi-hour / multi-day crashes after intermediate DAG rounds were pruned!
    async fn try_fast_forward_via_bft_snapshot(
        self: &Arc<Self>,
        peers: &[PeerNode],
    ) -> Result<bool, ConsensusError> {
        if self
            .fast_forwarding
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }
        struct ResetFlag<'a>(&'a AtomicBool);
        impl Drop for ResetFlag<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = ResetFlag(&self.fast_forwarding);

        let (policy, local_committed_lsn) = {
            let g = self.core.lock();
            (g.policy(), g.committed_wave_lsn)
        };
        let required_attestations = if policy.bft_mode {
            (policy.max_faults + 1).min(peers.len().max(1))
        } else {
            1
        };
        if peers.len() < required_attestations {
            return Ok(false);
        }

        // Pass 1: Poll latest anchor-aligned snapshot descriptors from all active peers
        let mut initial_reports: Vec<(PeerNode, StateSnapshotDescriptor)> = Vec::new();
        for p in peers {
            if let Ok(Some(desc)) = self.transport.fetch_snapshot_descriptor(p, None).await {
                if desc.manifest.snapshot_lsn > local_committed_lsn
                    && desc.manifest.verify_root_digest()
                {
                    initial_reports.push((p.clone(), desc));
                }
            }
        }
        if initial_reports.len() < required_attestations {
            return Ok(false);
        }

        let mut agreed = select_bft_attested_snapshot(&initial_reports, required_attestations);

        // Pass 2: If live writes caused peers to sit on adjacent LSNs, pick the `(f + 1)`-th highest
        // reported LSN (immune to `f` lying Byzantine peers!) and request that exact retained CoW LSN!
        if agreed.is_none() {
            let mut lsns: Vec<u64> = initial_reports
                .iter()
                .map(|(_, d)| d.manifest.snapshot_lsn)
                .collect();
            lsns.sort_unstable_by(|a, b| b.cmp(a));
            let candidate_lsn = lsns[required_attestations - 1];
            if candidate_lsn > local_committed_lsn {
                let mut aligned_reports = Vec::new();
                for p in peers {
                    if let Ok(Some(desc)) = self
                        .transport
                        .fetch_snapshot_descriptor(p, Some(candidate_lsn))
                        .await
                    {
                        if desc.manifest.snapshot_lsn == candidate_lsn
                            && desc.manifest.verify_root_digest()
                        {
                            aligned_reports.push((p.clone(), desc));
                        }
                    }
                }
                agreed = select_bft_attested_snapshot(&aligned_reports, required_attestations);
            }
        }

        let Some((verified_desc, donors)) = agreed else {
            return Ok(false);
        };
        let target_lsn = verified_desc.manifest.snapshot_lsn;

        // Stream all `2 MiB` `.hwd` space chunks into disk staging, verifying `BLAKE3` + `8 KiB` Page CRC32
        // on every chunk and failing over across honest donors if any peer disconnects or corrupts data!
        let mut importer = self.db.begin_chunked_import(verified_desc.manifest.clone())?;
        let mut chunk_counter = 0usize;
        for sp in &verified_desc.manifest.spaces {
            let num_chunks = sp.chunk_digests.len() as u32;
            for chunk_idx in 0..num_chunks {
                let mut stored = false;
                for attempt in 0..donors.len() {
                    let donor = &donors[(chunk_counter + attempt) % donors.len()];
                    if let Ok(Some(raw_bytes)) = self
                        .transport
                        .fetch_snapshot_chunk(donor, target_lsn, sp.space_id, chunk_idx)
                        .await
                    {
                        if importer
                            .write_verified_chunk(sp.space_id, chunk_idx, &raw_bytes)
                            .is_ok()
                        {
                            stored = true;
                            break;
                        }
                    }
                }
                if !stored {
                    return Err(ConsensusError::QuorumUnavailable(format!(
                        "Failed to download verified snapshot chunk (lsn={target_lsn}, space={}, chunk={chunk_idx})",
                        sp.space_id
                    )));
                }
                chunk_counter += 1;
            }
        }

        // Pull the donor's retained active DAG window `(safe_pruned_through_round ..= head]`
        let mut window_vertices: HashMap<VertexId, DagVertex> = HashMap::new();
        for donor in &donors {
            let mut cursor_r = verified_desc.safe_pruned_through_round.saturating_add(1).max(1);
            let mut ok_donor = false;
            loop {
                match self
                    .transport
                    .fetch_vertices_from_round(donor, cursor_r, 512)
                    .await
                {
                    Ok(batch) => {
                        ok_donor = true;
                        let batch_len = batch.len();
                        let mut max_r = cursor_r;
                        for v in batch {
                            let expected_pk = verified_desc
                                .members
                                .iter()
                                .find(|m| m.node_id == v.author)
                                .map(|m| m.ed25519_pubkey);
                            if let Some(pk) = expected_pk {
                                if v.verify_crypto(&pk).is_ok() {
                                    if v.round > max_r {
                                        max_r = v.round;
                                    }
                                    window_vertices.insert(v.id(), v);
                                }
                            }
                        }
                        if batch_len < 512 {
                            break;
                        }
                        cursor_r = max_r.max(cursor_r + 1);
                    }
                    Err(_) => break,
                }
            }
            if ok_donor && !window_vertices.is_empty() {
                break;
            }
        }

        // Atomically install fast-forwarded DAG frontier + verified MVCC B+Tree snapshot under `apply_lock`!
        {
            let _apply_guard = self.apply_lock.lock();

            let (retained, meta) = {
                let mut g = self.core.lock();
                g.active_vertices.clear();
                g.by_round.clear();
                g.author_round_digest.clear();
                g.first_seen_vertices.clear();
                g.buffered_orphans.clear();
                g.frontier_tips.clear();
                g.committed_vertices.clear();
                g.committed_round_anchors.clear();
                g.anchor_decisions.clear();
                g.pending_ready_waves.clear();
                g.wave_checkpoints.clear();

                for m in &verified_desc.members {
                    g.members.insert(m.node_id, m.clone());
                }
                for &qid in &verified_desc.quarantined_nodes {
                    g.slashed_proof_emitted.insert(qid);
                    g.quarantined_equivocators.entry(qid).or_insert(1);
                }

                g.pruned_through_round = verified_desc.safe_pruned_through_round;
                g.committed_wave_lsn = target_lsn;
                g.last_wave_hlc = verified_desc.manifest.snapshot_hlc_ts;
                if verified_desc.next_undecided_round > 0 {
                    g.next_undecided_round = verified_desc.next_undecided_round;
                    g.next_undecided_slot = verified_desc.next_undecided_slot;
                } else {
                    g.next_undecided_round = verified_desc.anchor_round.saturating_add(1).max(1);
                    g.next_undecided_slot = 0;
                }
                g.last_emitted_round = g.last_emitted_round.max(verified_desc.anchor_round);
                g.max_active_round = g.max_active_round.max(verified_desc.anchor_round);

                let q = g.policy().quorum_size;
                let done_inc: Vec<VertexId> = g
                    .inclusion_waiters
                    .keys()
                    .copied()
                    .filter(|vid| vid.round <= verified_desc.anchor_round)
                    .collect();
                for vid in done_inc {
                    if let Some(waiters) = g.inclusion_waiters.remove(&vid) {
                        for tx in waiters {
                            let _ = tx.send(Ok(InclusionReceipt {
                                vertex_id: vid,
                                quorum_signers: q,
                            }));
                        }
                    }
                }
                let done_exec: Vec<(VertexId, usize)> = g
                    .executed_waiters
                    .keys()
                    .copied()
                    .filter(|(vid, _)| vid.round <= verified_desc.anchor_round)
                    .collect();
                for key in done_exec {
                    if let Some(tx) = g.executed_waiters.remove(&key) {
                        let _ = tx.send(Ok(CmdOutcome::SqlOk {
                            lsn: target_lsn,
                            rows_affected: 1,
                            returning: None,
                        }));
                    }
                }

                let mut sorted_win: Vec<DagVertex> = window_vertices.into_values().collect();
                sorted_win.sort_by_key(|v| (v.round, v.author));
                for v in sorted_win {
                    if v.round <= g.pruned_through_round {
                        continue;
                    }
                    g.author_round_digest
                        .entry((v.round, v.author))
                        .or_insert(v.digest);
                    g.first_seen_vertices
                        .entry((v.round, v.author))
                        .or_insert_with(|| v.clone());
                    if v.parents.iter().all(|p| g.parent_is_satisfied(p)) {
                        g.activate_vertex_and_unblock_orphans(v, self.cfg.node_id);
                    } else {
                        g.buffered_orphans.insert(v.id(), v);
                    }
                }

                // Mark exact causal cones of all committed anchors in `(safe_pruned_through_round ..= target_lsn]`
                // so same-round non-ancestor sibling slots not yet committed at `target_lsn` are still swept into `target_lsn + 1`!
                if !verified_desc.committed_anchors_window.is_empty() {
                    for &avid in &verified_desc.committed_anchors_window {
                        if avid.round > g.pruned_through_round {
                            g.committed_round_anchors.push(avid);
                        }
                        for cid in g.causal_ancestors_inclusive(avid) {
                            g.committed_vertices.insert(cid);
                            g.frontier_tips.remove(&cid);
                        }
                        g.anchor_decisions
                            .insert((avid.round, avid.author), AnchorDecision::Committed(avid));
                    }
                    for r in (g.pruned_through_round + 1)..g.next_undecided_round {
                        for a in g.slot_authors_for_round(r) {
                            g.anchor_decisions
                                .entry((r, a))
                                .or_insert(AnchorDecision::Skipped);
                        }
                    }
                    let nr = g.next_undecided_round;
                    let ns = g.next_undecided_slot;
                    if nr > g.pruned_through_round {
                        let cur_authors = g.slot_authors_for_round(nr);
                        for &a in cur_authors.iter().take(ns as usize) {
                            g.anchor_decisions
                                .entry((nr, a))
                                .or_insert(AnchorDecision::Skipped);
                        }
                    }
                    if let Some(avid) = verified_desc.anchor_vid {
                        let c_anchors = g.committed_round_anchors.clone();
                        g.wave_checkpoints.insert(
                            target_lsn,
                            WaveCheckpoint {
                                anchor_round: verified_desc.anchor_round,
                                anchor_vid: avid,
                                next_undecided_round: nr,
                                next_undecided_slot: ns,
                                committed_anchors: c_anchors,
                            },
                        );
                    }
                } else if let Some(avid) = verified_desc.anchor_vid {
                    if g.active_vertices.contains_key(&avid) {
                        for cid in g.causal_ancestors_inclusive(avid) {
                            g.committed_vertices.insert(cid);
                            g.frontier_tips.remove(&cid);
                        }
                    } else {
                        let le_ids: Vec<VertexId> = g
                            .active_vertices
                            .keys()
                            .copied()
                            .filter(|vid| vid.round <= verified_desc.anchor_round)
                            .collect();
                        for cid in le_ids {
                            g.committed_vertices.insert(cid);
                            g.frontier_tips.remove(&cid);
                        }
                    }
                    let nr = g.next_undecided_round;
                    let ns = g.next_undecided_slot;
                    g.wave_checkpoints.insert(
                        target_lsn,
                        WaveCheckpoint {
                            anchor_round: verified_desc.anchor_round,
                            anchor_vid: avid,
                            next_undecided_round: nr,
                            next_undecided_slot: ns,
                            committed_anchors: vec![avid],
                        },
                    );
                } else {
                    let le_ids: Vec<VertexId> = g
                        .active_vertices
                        .keys()
                        .copied()
                        .filter(|vid| vid.round <= verified_desc.anchor_round)
                        .collect();
                    for cid in le_ids {
                        g.committed_vertices.insert(cid);
                        g.frontier_tips.remove(&cid);
                    }
                }

                let post_waves = g.extract_newly_committed_waves();
                g.pending_ready_waves.extend(post_waves);

                let mut retained: Vec<DagVertex> = g
                    .active_vertices
                    .values()
                    .chain(g.buffered_orphans.values())
                    .cloned()
                    .collect();
                retained.sort_by_key(|v| (v.round, v.author));
                let meta = DagPersistentMeta {
                    next_undecided_round: g.next_undecided_round,
                    next_undecided_slot: g.next_undecided_slot,
                    committed_wave_lsn: g.committed_wave_lsn,
                    members: g.members.values().cloned().collect(),
                    pruned_through_round: g.pruned_through_round,
                    quarantined_nodes: g.quarantined_equivocators.keys().copied().collect(),
                    committed_round_anchors: g.committed_round_anchors.clone(),
                };
                (retained, meta)
            };

            self.wal.compact_vertices(&retained)?;
            self.wal.save_meta(&meta)?;
            self.snapshot_fast_forwards.fetch_add(1, Ordering::Release);
            self.db.finalize_chunked_import(importer)?;

            loop {
                let next_w = self.core.lock().pending_ready_waves.pop_front();
                let Some(w) = next_w else {
                    break;
                };
                let mut completions = Vec::new();
                self.execute_ready_wave_locked(w, self.cfg.sync_wal, &mut completions)?;
                for (tx, out) in completions {
                    let _ = tx.send(Ok(out));
                }
            }
        }

        self.round_notify.notify_one();

        let vault = self.db.blob_vault().clone();
        tokio::spawn(async move {
            let _ = vault.repair_local_replica_chunks().await;
        });

        Ok(true)
    }

    /// Test & Chaos helper: generates two conflicting, genuinely `Ed25519`-signed vertices by this node
    /// for the same `round` to verify live Byzantine equivocation detection and quarantine!
    pub fn craft_equivocating_pair_for_test(
        &self,
        round: u64,
        parents: Vec<VertexId>,
        cmd_a: StateMachineCmd,
        cmd_b: StateMachineCmd,
    ) -> (DagVertex, DagVertex) {
        let hlc_a = self.hlc.tick_local();
        let hlc_b = hlc_a + 1;
        let va = DagVertex::new_signed(&self.identity, round, hlc_a, parents.clone(), vec![cmd_a]);
        let vb = DagVertex::new_signed(&self.identity, round, hlc_b, parents, vec![cmd_b]);
        (va, vb)
    }

    fn spawn_wave_applier(self: &Arc<Self>) {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if node.stopped.load(Ordering::Acquire) {
                    break;
                }
                if let Err(e) = node.drain_ready_waves() {
                    tracing::warn!(node_id = node.cfg.node_id, "Wave apply error: {e}");
                }
                if node.stopped.load(Ordering::Acquire) {
                    break;
                }
                if !node.core.lock().pending_ready_waves.is_empty() {
                    tokio::task::yield_now().await;
                    continue;
                }
                node.apply_notify.notified().await;
            }
        });
    }

    fn spawn_dag_driver(self: &Arc<Self>) {
        let node = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if node.stopped.load(Ordering::Acquire) {
                    break;
                }
                let emitted = match node.try_emit_next_vertex() {
                    Ok(v_opt) => v_opt,
                    Err(e) => {
                        tracing::warn!(node_id = node.cfg.node_id, "DAG emit error: {e}");
                        None
                    }
                };

                if let Some((vertex, peers)) = emitted {
                    for peer in peers {
                        let transport = Arc::clone(&node.transport);
                        let node_ref = Arc::clone(&node);
                        let v_clone = vertex.clone();
                        tokio::spawn(async move {
                            if let Ok(ack) = transport.broadcast_vertex(&peer, v_clone).await {
                                if !ack.missing_parents.is_empty() {
                                    let cone =
                                        node_ref.collect_ancestor_cone(&ack.missing_parents, 3);
                                    if !cone.is_empty() {
                                        let _ = transport
                                            .broadcast_vertices_batch(&peer, cone)
                                            .await;
                                    }
                                }
                            }
                        });
                    }
                    // Yield briefly so coalesced micro-batches can accumulate while in-flight, then re-check immediately!
                    tokio::task::yield_now().await;
                    continue;
                }

                tokio::select! {
                    _ = node.round_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        });
    }

    fn spawn_anti_entropy_sync(self: &Arc<Self>) {
        let node = Arc::clone(self);
        let sync_period = if node.is_elastic_replica() {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(80)
        };
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_period);
            loop {
                ticker.tick().await;
                if node.stopped.load(Ordering::Acquire) {
                    break;
                }
                let (
                    peers,
                    local_max_round,
                    local_next_undecided,
                    local_committed_lsn,
                    incomplete_top_round,
                    missing_orphan_parents,
                ) = {
                    let g = node.core.lock();
                    let q = g.policy().quorum_size;
                    let top_count = g
                        .by_round
                        .get(&g.max_active_round)
                        .map_or(0, BTreeMap::len);
                    let list: Vec<PeerNode> = g
                        .members
                        .values()
                        .filter(|m| {
                            m.node_id != node.cfg.node_id
                                && !g.quarantined_equivocators.contains_key(&m.node_id)
                        })
                        .cloned()
                        .collect();
                    let mut missing_ids: Vec<VertexId> = g
                        .buffered_orphans
                        .values()
                        .flat_map(|orph| orph.parents.iter().copied())
                        .filter(|p| !g.parent_is_satisfied(p))
                        .collect();
                    missing_ids.sort();
                    missing_ids.dedup();
                    (
                        list,
                        g.max_active_round,
                        g.next_undecided_round,
                        g.committed_wave_lsn,
                        g.max_active_round > 0 && top_count < q,
                        missing_ids,
                    )
                };
                let mut need_bft_snapshot_fast_forward = false;
                for peer in &peers {
                    if !missing_orphan_parents.is_empty() {
                        if let Ok(ancestors) = node
                            .transport
                            .fetch_vertices(peer, missing_orphan_parents.clone())
                            .await
                        {
                            for av in ancestors {
                                let _ = node.receive_remote_vertex(av);
                            }
                        }
                    }
                    if let Ok(head) = node.transport.read_head_lsn(peer).await {
                        if (head.pruned_through_round >= local_next_undecided
                            && head.committed_wave_lsn > local_committed_lsn)
                            || (node.is_elastic_replica()
                                && local_committed_lsn == 0
                                && head.committed_wave_lsn > 0)
                        {
                            need_bft_snapshot_fast_forward = true;
                            break;
                        }
                        if head.max_round > local_max_round
                            || head.committed_wave_lsn > local_committed_lsn
                            || (head.max_round == local_max_round && incomplete_top_round)
                            || !node.core.lock().buffered_orphans.is_empty()
                        {
                            let mut start_r = local_next_undecided
                                .min(local_max_round)
                                .saturating_sub(3)
                                .max(1);
                            for _ in 0..8 {
                                match node
                                    .transport
                                    .fetch_vertices_from_round(peer, start_r, 250)
                                    .await
                                {
                                    Ok(fetched) if !fetched.is_empty() => {
                                        let count = fetched.len();
                                        let mut max_r = start_r;
                                        for v in fetched {
                                            if v.round > max_r {
                                                max_r = v.round;
                                            }
                                            let _ = node.receive_remote_vertex(v);
                                        }
                                        if count < 250 || max_r >= head.max_round {
                                            break;
                                        }
                                        start_r = if max_r > start_r { max_r } else { start_r + 1 };
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }
                if need_bft_snapshot_fast_forward {
                    let _ = node.try_fast_forward_via_bft_snapshot(&peers).await;
                }
            }
        });
    }

    fn try_emit_next_vertex(
        self: &Arc<Self>,
    ) -> Result<Option<(DagVertex, Vec<PeerNode>)>, ConsensusError> {
        let (vertex, peers, has_ready_waves, tail_push) = {
            let mut g = self.core.lock();
            if self.draining.load(Ordering::Acquire) && g.mempool.is_empty() {
                return Ok(None);
            }

            let policy = g.policy();
            let highest_q_round = g.highest_quorum_round(policy.quorum_size);
            let catching_up_active_round = g.max_active_round > g.last_emitted_round;
            let has_work = !g.mempool.is_empty()
                || !g.pending_governance.is_empty()
                || g.has_uncommitted_nonempty_vertices()
                || !g.inclusion_waiters.is_empty()
                || !g.executed_waiters.is_empty()
                || catching_up_active_round;
            if !has_work {
                return Ok(None);
            }

            let target_round = highest_q_round + 1;
            if target_round <= g.last_emitted_round {
                return Ok(None);
            }

            let mut parents: Vec<VertexId> = if target_round == 1 {
                Vec::new()
            } else if let Some(prev_map) = g.by_round.get(&(target_round - 1)) {
                let mut unquarantined: Vec<VertexId> = prev_map
                    .iter()
                    .filter(|(author, _)| !g.quarantined_equivocators.contains_key(author))
                    .map(|(_, vid)| *vid)
                    .collect();
                if unquarantined.len() < policy.quorum_size {
                    unquarantined = prev_map.values().copied().collect();
                }
                unquarantined
            } else {
                Vec::new()
            };
            if target_round > 1 && parents.len() < policy.quorum_size {
                return Ok(None);
            }
            // Include Mysticeti weak-link parent references to any uncommitted lower-round frontier tips!
            if target_round > 2 {
                for &tip in &g.frontier_tips {
                    if tip.round < target_round - 1
                        && !g.quarantined_equivocators.contains_key(&tip.author)
                        && !parents.contains(&tip)
                    {
                        parents.push(tip);
                    }
                }
            }

            // Coalesce up to `max_batch_txs` AND `max_vertex_bytes` pending transactions from `mempool`!
            let batch_cap = self.cfg.max_batch_txs.min(g.mempool.len());
            let mut txs = Vec::with_capacity(batch_cap);
            let mut pending_inc = Vec::new();
            let mut pending_exec = Vec::new();
            let mut approx_vertex_bytes = 256 + (parents.len() * 48);
            for _ in 0..batch_cap {
                let next_sz = g
                    .mempool
                    .front()
                    .map(|it| estimate_cmd_wire_bytes(&it.cmd))
                    .unwrap_or(0);
                if !txs.is_empty() && approx_vertex_bytes + next_sz > self.cfg.max_vertex_bytes {
                    break;
                }
                let item = g.mempool.pop_front().unwrap();
                let idx = txs.len();
                approx_vertex_bytes += next_sz;
                txs.push(item.cmd);
                if let Some(itx) = item.inclusion_tx {
                    pending_inc.push(itx);
                }
                if let Some(etx) = item.executed_tx {
                    pending_exec.push((idx, etx));
                }
            }
            let governance: Vec<GovernanceEvent> = g.pending_governance.drain(..).collect();

            let hlc_ts = self.hlc.tick_local();
            let vertex = DagVertex::new_signed_with_governance(
                &self.identity,
                target_round,
                hlc_ts,
                parents,
                txs,
                governance,
            );
            let vid = vertex.id();

            if !pending_inc.is_empty() {
                g.inclusion_waiters.insert(vid, pending_inc);
            }
            for (idx, etx) in pending_exec {
                g.executed_waiters.insert((vid, idx), etx);
            }

            g.author_round_digest
                .insert((vertex.round, vertex.author), vertex.digest);
            g.first_seen_vertices
                .insert((vertex.round, vertex.author), vertex.clone());
            g.activate_vertex_and_unblock_orphans(vertex.clone(), self.cfg.node_id);
            g.resolve_ready_inclusions();
            let waves = g.extract_newly_committed_waves();
            let tail_push = self.prepare_tail_peer_cert_push(&g, &waves);
            g.pending_ready_waves.extend(waves);
            let has_ready_waves = !g.pending_ready_waves.is_empty();

            let peers: Vec<PeerNode> = g
                .members
                .values()
                .filter(|m| {
                    m.node_id != self.cfg.node_id
                        && !g.quarantined_equivocators.contains_key(&m.node_id)
                })
                .cloned()
                .collect();

            (vertex, peers, has_ready_waves, tail_push)
        };

        self.wal.append_vertex(&vertex)?;
        if has_ready_waves {
            self.apply_notify.notify_one();
        }
        if let Some((lag_peers, bundle)) = tail_push {
            self.spawn_tail_peer_push(lag_peers, bundle);
        }

        Ok(Some((vertex, peers)))
    }

    fn drain_ready_waves(&self) -> Result<(), ConsensusError> {
        let _guard = self.apply_lock.lock();
        let mut deferred_completions: Vec<(
            oneshot::Sender<Result<CmdOutcome, ConsensusError>>,
            CmdOutcome,
        )> = Vec::new();

        loop {
            let (next_wave, more_tx_waves) = {
                let mut g = self.core.lock();
                let w = g.pending_ready_waves.pop_front();
                let more_tx = g
                    .pending_ready_waves
                    .iter()
                    .any(|uw| uw.vertices.iter().any(|v| !v.txs.is_empty()));
                (w, more_tx)
            };
            let Some(wave) = next_wave else {
                break;
            };
            // Group-commit `fdatasync`: when multiple transaction waves queue up back-to-back under
            // `sync_wal == true`, flush physical disk once on the final transaction wave of the burst
            // BEFORE waking any client waiters!
            let sync_this_wave = self.cfg.sync_wal && !more_tx_waves;
            self.execute_ready_wave_locked(wave, sync_this_wave, &mut deferred_completions)?;
            if !more_tx_waves {
                for (tx, outcome) in deferred_completions.drain(..) {
                    let _ = tx.send(Ok(outcome));
                }
            }
        }
        for (tx, outcome) in deferred_completions {
            let _ = tx.send(Ok(outcome));
        }
        Ok(())
    }

    fn execute_ready_wave_locked(
        &self,
        wave: ReadyWave,
        sync_this_wave: bool,
        deferred_completions: &mut Vec<(
            oneshot::Sender<Result<CmdOutcome, ConsensusError>>,
            CmdOutcome,
        )>,
    ) -> Result<(), ConsensusError> {

        let mut flat_cmds = Vec::new();
        let mut waiter_keys = Vec::new();
        let mut gov_events = Vec::new();
        for v in &wave.vertices {
            let vid = v.id();
            for (idx, cmd) in v.txs.iter().enumerate() {
                flat_cmds.push(cmd.clone());
                waiter_keys.push((vid, idx));
            }
            for gev in &v.governance {
                gov_events.push(gev.clone());
            }
        }

        let outcomes = if !flat_cmds.is_empty() {
            if sync_this_wave {
                // Single-WAL commit durability: ensure the entire `Q`-certified causal DAG cone
                // in `dag.wal` is physically flushed to non-volatile media BEFORE publishing the
                // MVCC `SnapshotView`, firing `.changes()` streams, or waking client `200 OK` waiters.
                self.wal.sync_flushed()?;
            }
            self.db
                .apply_committed_batch_with_sync(wave.wave_lsn, wave.wave_hlc, &flat_cmds, false)?
        } else {
            Vec::new()
        };

        let mut meta_to_save: Option<DagPersistentMeta> = None;
        let mut commit_cursor_to_append: Option<DagCommitCursor> = None;
        let mut compact_batch: Option<Vec<DagVertex>> = None;

        {
            let mut g = self.core.lock();
            let mut gov_changed = false;

            for gev in gov_events {
                match gev {
                    GovernanceEvent::SlashEquivocator(proof) => {
                        let offender = proof.offender();
                        let eq_round = proof.round();
                        let valid = g
                            .members
                            .get(&offender)
                            .is_some_and(|p| proof.verify(&p.ed25519_pubkey).is_ok());
                        if valid {
                            g.slashed_proof_emitted.insert(offender);
                            let is_new = !g.quarantined_equivocators.contains_key(&offender);
                            g.quarantined_equivocators
                                .entry(offender)
                                .and_modify(|r| *r = (*r).min(eq_round))
                                .or_insert(eq_round);
                            if is_new {
                                self.detected_equivocations.fetch_add(1, Ordering::Relaxed);
                            }
                            g.frontier_tips.retain(|tip| tip.author != offender);
                            for (_, round_map) in g.by_round.range_mut(eq_round..) {
                                round_map.remove(&offender);
                            }
                            gov_changed = true;
                        }
                    }
                    GovernanceEvent::UpsertPeer { peer, admin_sig } => {
                        let live_pol = self.live_multisig_policy.read().clone();
                        let authorized = GovernanceAuthority::verify_upsert_peer_auth(
                            self.cfg.governance_admin_pubkey.as_ref(),
                            live_pol.as_ref(),
                            &peer,
                            &admin_sig,
                        )
                        .is_ok()
                            && self
                                .check_prospective_upsert_diversity(&g.members, &peer)
                                .is_ok();
                        if authorized {
                            g.members.insert(peer.node_id, peer);
                            gov_changed = true;
                        }
                    }
                    GovernanceEvent::RemovePeer { node_id, admin_sig } => {
                        let live_pol = self.live_multisig_policy.read().clone();
                        let authorized = GovernanceAuthority::verify_remove_peer_auth(
                            self.cfg.governance_admin_pubkey.as_ref(),
                            live_pol.as_ref(),
                            node_id,
                            &admin_sig,
                        )
                        .is_ok()
                            && self
                                .check_prospective_remove_diversity(&g.members, node_id)
                                .is_ok();
                        if authorized && g.members.len() > 1 && g.members.remove(&node_id).is_some()
                        {
                            g.frontier_tips.retain(|tip| tip.author != node_id);
                            gov_changed = true;
                        }
                    }
                }
            }

            if !outcomes.is_empty() {
                let c_anchors = g.committed_round_anchors.clone();
                g.wave_checkpoints.insert(
                    wave.wave_lsn,
                    WaveCheckpoint {
                        anchor_round: wave.anchor_round,
                        anchor_vid: wave.anchor_vid,
                        next_undecided_round: wave.next_undecided_round,
                        next_undecided_slot: wave.next_undecided_slot,
                        committed_anchors: c_anchors,
                    },
                );
                while g.wave_checkpoints.len() > 64 {
                    if let Some(oldest_lsn) = g.wave_checkpoints.keys().next().copied() {
                        g.wave_checkpoints.remove(&oldest_lsn);
                    } else {
                        break;
                    }
                }
                for (key, outcome) in waiter_keys.into_iter().zip(outcomes.into_iter()) {
                    if let Some(tx) = g.executed_waiters.remove(&key) {
                        deferred_completions.push((tx, outcome));
                    }
                }
            }

            // Any inclusion waiter whose vertex already executed is trivially included as well!
            let q = g.policy().quorum_size;
            for v in &wave.vertices {
                let vid = v.id();
                if let Some(inc_waiters) = g.inclusion_waiters.remove(&vid) {
                    for tx in inc_waiters {
                        let _ = tx.send(Ok(InclusionReceipt {
                            vertex_id: vid,
                            quorum_signers: q,
                        }));
                    }
                }
            }

            // Check if DAG epoch/round garbage collection window threshold has been crossed!
            let window = self.cfg.retain_rounds_window.max(8);
            let step = (window / 2).max(4);
            let min_tip_round = g
                .frontier_tips
                .iter()
                .filter(|v| !g.quarantined_equivocators.contains_key(&v.author))
                .map(|v| v.round)
                .min()
                .unwrap_or(g.next_undecided_round);
            let safe_ceiling = g
                .next_undecided_round
                .saturating_sub(1)
                .min(min_tip_round.saturating_sub(1));

            let mut gc_ran = false;
            if safe_ceiling >= g.pruned_through_round + window + step {
                let new_cutoff = safe_ceiling - window;
                g.by_round.retain(|&r, _| r > new_cutoff);
                g.active_vertices.retain(|vid, _| vid.round > new_cutoff);
                g.first_seen_vertices
                    .retain(|&(r, _), _| r > new_cutoff);
                g.author_round_digest
                    .retain(|&(r, _), _| r > new_cutoff);
                g.buffered_orphans.retain(|vid, _| vid.round > new_cutoff);
                g.committed_vertices.retain(|vid| vid.round > new_cutoff);
                g.committed_round_anchors
                    .retain(|vid| vid.round > new_cutoff);
                g.anchor_decisions.retain(|&(r, _), _| r > new_cutoff);
                g.frontier_tips.retain(|vid| vid.round > new_cutoff);
                g.pruned_through_round = new_cutoff;

                let mut retained: Vec<DagVertex> = g
                    .active_vertices
                    .values()
                    .chain(g.buffered_orphans.values())
                    .cloned()
                    .collect();
                retained.sort_by_key(|v| (v.round, v.author));
                compact_batch = Some(retained);
                gc_ran = true;
            }

            if gov_changed || gc_ran {
                meta_to_save = Some(DagPersistentMeta {
                    next_undecided_round: g.next_undecided_round,
                    next_undecided_slot: g.next_undecided_slot,
                    committed_wave_lsn: g.committed_wave_lsn,
                    members: g.members.values().cloned().collect(),
                    pruned_through_round: g.pruned_through_round,
                    quarantined_nodes: g.quarantined_equivocators.keys().copied().collect(),
                    committed_round_anchors: g.committed_round_anchors.clone(),
                });
            } else if !flat_cmds.is_empty() {
                commit_cursor_to_append = Some(DagCommitCursor {
                    next_undecided_round: wave.next_undecided_round,
                    next_undecided_slot: wave.next_undecided_slot,
                    committed_wave_lsn: wave.wave_lsn,
                    anchor_vid: Some(wave.anchor_vid),
                });
            }
        }

        if let Some(retained) = compact_batch {
            if self.cfg.sync_wal {
                self.db
                    .storage()
                    .sync_wal()
                    .map_err(|e| ConsensusError::Storage(e.into()))?;
            }
            self.wal.compact_vertices(&retained)?;
        }
        if let Some(meta) = meta_to_save {
            let _ = self.wal.save_meta(&meta);
        } else if let Some(cur) = commit_cursor_to_append {
            let _ = self.wal.append_commit_cursor(&cur);
        }

        Ok(())
    }
}

impl QuorumPolicy {
    const fn bft_active_flag(&self) -> bool {
        self.bft_mode
    }
}

fn estimate_cmd_wire_bytes(cmd: &StateMachineCmd) -> usize {
    serde_json::to_vec(cmd).map(|v| v.len()).unwrap_or(usize::MAX)
}

fn select_bft_attested_snapshot(
    reports: &[(PeerNode, StateSnapshotDescriptor)],
    required_attestations: usize,
) -> Option<(StateSnapshotDescriptor, Vec<PeerNode>)> {
    let mut grouped: BTreeMap<
        (u64, [u8; 32]),
        (StateSnapshotDescriptor, BTreeMap<u64, PeerNode>),
    > = BTreeMap::new();

    for (peer, desc) in reports {
        let key = (desc.manifest.snapshot_lsn, desc.manifest.root_blake3);
        let entry = grouped
            .entry(key)
            .or_insert_with(|| (desc.clone(), BTreeMap::new()));
        if desc.safe_pruned_through_round < entry.0.safe_pruned_through_round {
            entry.0 = desc.clone();
        }
        entry.1.insert(peer.node_id, peer.clone());
    }

    grouped
        .into_iter()
        .rev()
        .find_map(|(_, (desc, peer_map))| {
            if peer_map.len() >= required_attestations {
                Some((desc, peer_map.into_values().collect()))
            } else {
                None
            }
        })
}
