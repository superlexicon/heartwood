use std::future::Future;
use std::pin::Pin;

use heartwood_storage::{CmdOutcome, SnapshotChunkManifest, StateMachineCmd};
use serde::{Deserialize, Serialize};

use crate::dag_wal::{ConsensusError, DagVertex, PeerNode, VertexId};
use crate::node::InclusionReceipt;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastAck {
    pub accepted: bool,
    pub missing_parents: Vec<VertexId>,
    pub peer_max_round: u64,
    pub peer_committed_lsn: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerHeadStatus {
    pub node_id: u64,
    pub max_round: u64,
    pub committed_wave_lsn: u64,
    pub applied_lsn: u64,
    #[serde(default)]
    pub pruned_through_round: u64,
}

/// Anchor-aligned, `BLAKE3`-merkleized MVCC snapshot descriptor used for BFT `(f + 1)`-verified
/// multi-day crash catch-up when intermediate DAG rounds have been garbage-collected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshotDescriptor {
    pub responder_id: u64,
    pub manifest: SnapshotChunkManifest,
    pub anchor_round: u64,
    pub anchor_vid: Option<VertexId>,
    pub safe_pruned_through_round: u64,
    pub members: Vec<PeerNode>,
    pub quarantined_nodes: Vec<u64>,
    #[serde(default)]
    pub next_undecided_round: u64,
    #[serde(default)]
    pub next_undecided_slot: u32,
    #[serde(default)]
    pub committed_anchors_window: Vec<VertexId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinClusterBundle {
    pub accepted: bool,
    pub members: Vec<PeerNode>,
    pub committed_wave_lsn: u64,
    pub snapshot_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ForwardedWriteResult {
    Executed {
        outcome: CmdOutcome,
        committed_lsn: u64,
    },
    Included {
        receipt: InclusionReceipt,
    },
}

/// Abstract all-peer DAG gossip & catch-up transport implemented by `heartwood-mesh` over mTLS gRPC
/// (and mockable in-memory for deterministic Byzantine fault-injection tests).
pub trait DagTransport: Send + Sync + 'static {
    fn broadcast_vertex<'a>(
        &'a self,
        peer: &'a PeerNode,
        vertex: DagVertex,
    ) -> BoxFuture<'a, Result<BroadcastAck, ConsensusError>>;

    /// Sends a topologically ordered bundle of causal DAG vertices (`older rounds -> newer rounds`)
    /// in a single round-trip (`DWBB` binary batch frame over gRPC).
    fn broadcast_vertices_batch<'a>(
        &'a self,
        peer: &'a PeerNode,
        vertices: Vec<DagVertex>,
    ) -> BoxFuture<'a, Result<BroadcastAck, ConsensusError>> {
        Box::pin(async move {
            let mut last_ack = BroadcastAck {
                accepted: true,
                missing_parents: Vec::new(),
                peer_max_round: 0,
                peer_committed_lsn: 0,
            };
            for v in vertices {
                last_ack = self.broadcast_vertex(peer, v).await?;
            }
            Ok(last_ack)
        })
    }

    fn fetch_vertices<'a>(
        &'a self,
        peer: &'a PeerNode,
        ids: Vec<VertexId>,
    ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>>;

    fn fetch_vertices_from_round<'a>(
        &'a self,
        peer: &'a PeerNode,
        from_round: u64,
        max_count: usize,
    ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>>;

    fn read_head_lsn<'a>(
        &'a self,
        peer: &'a PeerNode,
    ) -> BoxFuture<'a, Result<PeerHeadStatus, ConsensusError>>;

    fn join_cluster<'a>(
        &'a self,
        seed_mesh_addr: &'a str,
        self_peer: PeerNode,
        admin_sig: Vec<u8>,
    ) -> BoxFuture<'a, Result<JoinClusterBundle, ConsensusError>>;

    fn fetch_snapshot_descriptor<'a>(
        &'a self,
        peer: &'a PeerNode,
        preferred_lsn: Option<u64>,
    ) -> BoxFuture<'a, Result<Option<StateSnapshotDescriptor>, ConsensusError>>;

    fn fetch_snapshot_chunk<'a>(
        &'a self,
        peer: &'a PeerNode,
        snapshot_lsn: u64,
        space_id: u32,
        chunk_idx: u32,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, ConsensusError>>;

    fn forward_client_write<'a>(
        &'a self,
        _peer: &'a PeerNode,
        _cmd: StateMachineCmd,
        _guaranteed_inclusion_only: bool,
    ) -> BoxFuture<'a, Result<ForwardedWriteResult, ConsensusError>> {
        Box::pin(async {
            Err(ConsensusError::Transport(
                "ForwardClientWrite not implemented on this transport".into(),
            ))
        })
    }
}
