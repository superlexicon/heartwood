use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use dashmap::DashMap;
use heartwood_bft::{
    BoxFuture, BroadcastAck, ConsensusError, DagTransport, DagVertex, ForwardedWriteResult,
    InclusionReceipt, JoinClusterBundle, MysticetiNode, PeerHeadStatus, PeerNode,
    StateSnapshotDescriptor, VertexId,
};
use heartwood_blobs::{BoxChunkFuture, ChunkStoreError, LocalChunkStore, PeerChunkMesh};
use heartwood_storage::{CmdOutcome, StateMachineCmd};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Request, Response, Status};

use crate::pki::NodeMtlsIdentity;
use crate::proto::cluster_mesh_service_client::ClusterMeshServiceClient;
use crate::proto::cluster_mesh_service_server::{ClusterMeshService, ClusterMeshServiceServer};
use crate::proto::{
    BroadcastVertexRequest, BroadcastVertexResponse, ClusterStatusRequest, ClusterStatusResponse,
    FetchSnapshotChunkRequest, FetchSnapshotChunkResponse, FetchSnapshotDescriptorRequest,
    FetchSnapshotDescriptorResponse, FetchVerticesFromRoundRequest, FetchVerticesRequest,
    FetchVerticesResponse, ForwardClientWriteRequest, ForwardClientWriteResponse, GetChunkRequest,
    GetChunkResponse, HasChunkRequest, HasChunkResponse, JoinClusterRequest, JoinClusterResponse,
    PeerNodeMsg, PutChunkRequest, PutChunkResponse, ReadHeadLsnRequest, ReadHeadLsnResponse,
    VertexIdMsg,
};

/// Pooled mutual-TLS HTTP/2 gRPC Mesh Transport implementing both:
/// - `DagTransport` (`Mysticeti-BFT` all-peer signed causal DAG gossip, sync, & BFT head LSN reads)
/// - `PeerChunkMesh` (`2 MiB` `ChaCha20-Poly1305` + `BLAKE3` Quorum BLOB & 7-Year WORM Chunk Replication)
pub struct TonicMtlsMesh {
    node_id: u64,
    identity: NodeMtlsIdentity,
    chunk_store: LocalChunkStore,
    scoped_chunk_stores: Arc<DashMap<u16, LocalChunkStore>>,
    channels: DashMap<String, Channel>,
    forward_channels: DashMap<String, Channel>,
    bft_ref: OnceLock<Weak<MysticetiNode>>,
}

impl TonicMtlsMesh {
    pub fn new(
        node_id: u64,
        identity: NodeMtlsIdentity,
        chunk_store: LocalChunkStore,
    ) -> Arc<Self> {
        Arc::new(Self {
            node_id,
            identity,
            chunk_store,
            scoped_chunk_stores: Arc::new(DashMap::new()),
            channels: DashMap::new(),
            forward_channels: DashMap::new(),
            bft_ref: OnceLock::new(),
        })
    }

    pub fn register_scoped_chunk_store(&self, slot_id: u16, store: LocalChunkStore) {
        self.scoped_chunk_stores.insert(slot_id, store);
    }

    pub fn unregister_scoped_chunk_store(&self, slot_id: u16) {
        self.scoped_chunk_stores.remove(&slot_id);
    }

    pub fn bind_bft(&self, node: &Arc<MysticetiNode>) {
        let _ = self.bft_ref.set(Arc::downgrade(node));
    }

    pub fn chunk_store(&self) -> &LocalChunkStore {
        &self.chunk_store
    }

    async fn client_for_addr(
        &self,
        raw_addr: &str,
    ) -> Result<ClusterMeshServiceClient<Channel>, ConsensusError> {
        let uri = normalize_https_uri(raw_addr);
        if let Some(ch) = self.channels.get(&uri) {
            return Ok(ClusterMeshServiceClient::new(ch.value().clone())
                .max_decoding_message_size(64 * 1024 * 1024)
                .max_encoding_message_size(64 * 1024 * 1024));
        }

        let endpoint = Endpoint::from_shared(uri.clone())
            .map_err(|e| ConsensusError::Transport(e.to_string()))?
            .tls_config(self.identity.client_tls_config())
            .map_err(|e| ConsensusError::Transport(e.to_string()))?
            .connect_timeout(Duration::from_millis(350))
            .timeout(Duration::from_millis(2500))
            .tcp_nodelay(true);

        let channel = endpoint
            .connect()
            .await
            .map_err(|e| ConsensusError::Transport(format!("mTLS connect to {uri} failed: {e}")))?;
        self.channels.insert(uri, channel.clone());

        Ok(ClusterMeshServiceClient::new(channel)
            .max_decoding_message_size(64 * 1024 * 1024)
            .max_encoding_message_size(64 * 1024 * 1024))
    }

    async fn forward_client_for_addr(
        &self,
        raw_addr: &str,
    ) -> Result<ClusterMeshServiceClient<Channel>, ConsensusError> {
        let uri = normalize_https_uri(raw_addr);
        if let Some(ch) = self.forward_channels.get(&uri) {
            return Ok(ClusterMeshServiceClient::new(ch.value().clone())
                .max_decoding_message_size(64 * 1024 * 1024)
                .max_encoding_message_size(64 * 1024 * 1024));
        }

        // `MysticetiNode::submit_write` waits up to 8s for BFT wave execution quorum under load;
        // use a 10s RPC budget here so Elastic Replica write forwarding never aborts mid-commit.
        let endpoint = Endpoint::from_shared(uri.clone())
            .map_err(|e| ConsensusError::Transport(e.to_string()))?
            .tls_config(self.identity.client_tls_config())
            .map_err(|e| ConsensusError::Transport(e.to_string()))?
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(10))
            .tcp_nodelay(true);

        let channel = endpoint
            .connect()
            .await
            .map_err(|e| ConsensusError::Transport(format!("mTLS connect to {uri} failed: {e}")))?;
        self.forward_channels.insert(uri, channel.clone());

        Ok(ClusterMeshServiceClient::new(channel)
            .max_decoding_message_size(64 * 1024 * 1024)
            .max_encoding_message_size(64 * 1024 * 1024))
    }

    fn resolve_peer_addr(&self, target_node_id: u64) -> Option<String> {
        let bft = self.bft_ref.get()?.upgrade()?;
        bft.all_member_nodes()
            .into_iter()
            .find(|m| m.node_id == target_node_id)
            .map(|m| m.mesh_addr)
    }

    pub async fn spawn_server(
        self: &Arc<Self>,
        listen_addr: SocketAddr,
        bft: Arc<MysticetiNode>,
    ) -> anyhow::Result<(oneshot::Sender<()>, JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(listen_addr).await?;
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let svc = MeshRpcHandler {
            bft,
            chunk_store: self.chunk_store.clone(),
            scoped_chunk_stores: Arc::clone(&self.scoped_chunk_stores),
        };
        let tls_cfg = self.identity.server_tls_config();

        let task = tokio::spawn(async move {
            let server = Server::builder()
                .tls_config(tls_cfg)
                .expect("valid server mTLS config")
                .tcp_nodelay(true)
                .add_service(
                    ClusterMeshServiceServer::new(svc)
                        .max_decoding_message_size(64 * 1024 * 1024)
                        .max_encoding_message_size(64 * 1024 * 1024),
                );
            let _ = server
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok((shutdown_tx, task))
    }
}

impl DagTransport for TonicMtlsMesh {
    fn broadcast_vertex<'a>(
        &'a self,
        peer: &'a PeerNode,
        vertex: DagVertex,
    ) -> BoxFuture<'a, Result<BroadcastAck, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let vertex_json = vertex.encode_wire();
            let resp = client
                .broadcast_vertex(BroadcastVertexRequest { vertex_json })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            if !resp.accepted {
                return Err(ConsensusError::Transport(resp.error_msg));
            }
            let missing_parents = resp
                .missing_parents
                .into_iter()
                .filter_map(proto_to_vid)
                .collect();
            Ok(BroadcastAck {
                accepted: true,
                missing_parents,
                peer_max_round: resp.peer_max_round,
                peer_committed_lsn: resp.peer_committed_lsn,
            })
        })
    }

    fn broadcast_vertices_batch<'a>(
        &'a self,
        peer: &'a PeerNode,
        vertices: Vec<DagVertex>,
    ) -> BoxFuture<'a, Result<BroadcastAck, ConsensusError>> {
        Box::pin(async move {
            if vertices.is_empty() {
                return Ok(BroadcastAck {
                    accepted: true,
                    missing_parents: Vec::new(),
                    peer_max_round: 0,
                    peer_committed_lsn: 0,
                });
            }
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let vertex_json = DagVertex::encode_wire_batch(&vertices);
            let resp = client
                .broadcast_vertex(BroadcastVertexRequest { vertex_json })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            if !resp.accepted {
                return Err(ConsensusError::Transport(resp.error_msg));
            }
            let missing_parents = resp
                .missing_parents
                .into_iter()
                .filter_map(proto_to_vid)
                .collect();
            Ok(BroadcastAck {
                accepted: true,
                missing_parents,
                peer_max_round: resp.peer_max_round,
                peer_committed_lsn: resp.peer_committed_lsn,
            })
        })
    }

    fn fetch_vertices<'a>(
        &'a self,
        peer: &'a PeerNode,
        ids: Vec<VertexId>,
    ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let wire_ids = ids.into_iter().map(vid_to_proto).collect();
            let resp = client
                .fetch_vertices(FetchVerticesRequest { ids: wire_ids })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            let mut out = Vec::with_capacity(resp.vertices_json.len());
            for raw in resp.vertices_json {
                if let Ok(v) = DagVertex::decode_wire(&raw) {
                    out.push(v);
                }
            }
            Ok(out)
        })
    }

    fn fetch_vertices_from_round<'a>(
        &'a self,
        peer: &'a PeerNode,
        from_round: u64,
        max_count: usize,
    ) -> BoxFuture<'a, Result<Vec<DagVertex>, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let resp = client
                .fetch_vertices_from_round(FetchVerticesFromRoundRequest {
                    from_round,
                    max_count: max_count as u32,
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            let mut out = Vec::with_capacity(resp.vertices_json.len());
            for raw in resp.vertices_json {
                if let Ok(v) = DagVertex::decode_wire(&raw) {
                    out.push(v);
                }
            }
            Ok(out)
        })
    }

    fn read_head_lsn<'a>(
        &'a self,
        peer: &'a PeerNode,
    ) -> BoxFuture<'a, Result<PeerHeadStatus, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let resp = client
                .read_head_lsn(ReadHeadLsnRequest {
                    requester_id: self.node_id,
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            Ok(PeerHeadStatus {
                node_id: resp.node_id,
                max_round: resp.max_round,
                committed_wave_lsn: resp.committed_wave_lsn,
                applied_lsn: resp.applied_lsn,
                pruned_through_round: resp.pruned_through_round,
            })
        })
    }

    fn join_cluster<'a>(
        &'a self,
        seed_mesh_addr: &'a str,
        self_peer: PeerNode,
        admin_sig: Vec<u8>,
    ) -> BoxFuture<'a, Result<JoinClusterBundle, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(seed_mesh_addr).await?;
            let resp = client
                .join_cluster(JoinClusterRequest {
                    peer: Some(peer_to_proto(self_peer)),
                    admin_sig,
                })
                .await
                .map_err(|e| ConsensusError::Transport(e.to_string()))?
                .into_inner();

            let members = resp.members.into_iter().filter_map(proto_to_peer).collect();
            Ok(JoinClusterBundle {
                accepted: resp.accepted,
                members,
                committed_wave_lsn: resp.committed_wave_lsn,
                snapshot_bytes: resp.snapshot_bytes,
            })
        })
    }

    fn fetch_snapshot_descriptor<'a>(
        &'a self,
        peer: &'a PeerNode,
        preferred_lsn: Option<u64>,
    ) -> BoxFuture<'a, Result<Option<StateSnapshotDescriptor>, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let resp = client
                .fetch_snapshot_descriptor(FetchSnapshotDescriptorRequest {
                    has_preferred_lsn: preferred_lsn.is_some(),
                    preferred_lsn: preferred_lsn.unwrap_or(0),
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            if !resp.found || resp.descriptor_json.is_empty() {
                return Ok(None);
            }
            let desc: StateSnapshotDescriptor = serde_json::from_slice(&resp.descriptor_json)
                .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
            Ok(Some(desc))
        })
    }

    fn fetch_snapshot_chunk<'a>(
        &'a self,
        peer: &'a PeerNode,
        snapshot_lsn: u64,
        space_id: u32,
        chunk_idx: u32,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, ConsensusError>> {
        Box::pin(async move {
            let mut client = self.client_for_addr(&peer.mesh_addr).await?;
            let resp = client
                .fetch_snapshot_chunk(FetchSnapshotChunkRequest {
                    snapshot_lsn,
                    space_id,
                    chunk_idx,
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();

            if resp.found {
                Ok(Some(resp.chunk_bytes))
            } else {
                Ok(None)
            }
        })
    }

    fn forward_client_write<'a>(
        &'a self,
        peer: &'a PeerNode,
        cmd: StateMachineCmd,
        guaranteed_inclusion_only: bool,
    ) -> BoxFuture<'a, Result<ForwardedWriteResult, ConsensusError>> {
        Box::pin(async move {
            let cmd_bincode = bincode::serialize(&cmd)
                .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
            let mut client = self.forward_client_for_addr(&peer.mesh_addr).await?;
            let resp = client
                .forward_client_write(ForwardClientWriteRequest {
                    cmd_bincode,
                    guaranteed_inclusion_only,
                })
                .await
                .map_err(|e| {
                    self.forward_channels
                        .remove(&normalize_https_uri(&peer.mesh_addr));
                    ConsensusError::Transport(e.to_string())
                })?
                .into_inner();
            if !resp.ok {
                return Err(ConsensusError::Transport(resp.error_msg));
            }
            if guaranteed_inclusion_only {
                let receipt: InclusionReceipt = bincode::deserialize(&resp.inclusion_bincode)
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
                Ok(ForwardedWriteResult::Included { receipt })
            } else {
                let outcome: CmdOutcome = bincode::deserialize(&resp.outcome_bincode)
                    .map_err(|e| ConsensusError::Serialization(e.to_string()))?;
                Ok(ForwardedWriteResult::Executed {
                    outcome,
                    committed_lsn: resp.committed_lsn,
                })
            }
        })
    }
}

impl PeerChunkMesh for TonicMtlsMesh {
    fn self_node_id(&self) -> u64 {
        self.node_id
    }

    fn active_storage_nodes(&self) -> Vec<u64> {
        self.bft_ref
            .get()
            .and_then(|w| w.upgrade())
            .map(|b| {
                b.active_healthy_member_nodes()
                    .into_iter()
                    .map(|m| m.node_id)
                    .collect()
            })
            .unwrap_or_else(|| vec![self.node_id])
    }

    fn push_encrypted_chunk<'a>(
        &'a self,
        target_node_id: u64,
        blake3_hex: &'a str,
        encrypted_bytes: Vec<u8>,
    ) -> BoxChunkFuture<'a, Result<(), ChunkStoreError>> {
        Box::pin(async move {
            if target_node_id == self.node_id {
                let Some((store, bare_hex)) = resolve_scoped_chunk_target(
                    &self.chunk_store,
                    &self.scoped_chunk_stores,
                    blake3_hex,
                ) else {
                    return Err(ChunkStoreError::ChunkUnavailable(blake3_hex.to_string()));
                };
                return store
                    .store_verified_plaintext(bare_hex, &encrypted_bytes)
                    .or_else(|_| store.store_encrypted_verified(bare_hex, &encrypted_bytes));
            }
            let addr = self.resolve_peer_addr(target_node_id).ok_or_else(|| {
                ChunkStoreError::Mesh(format!("Unknown peer node {target_node_id}"))
            })?;
            let mut client = self
                .client_for_addr(&addr)
                .await
                .map_err(|e| ChunkStoreError::Mesh(e.to_string()))?;
            let resp = client
                .put_chunk(PutChunkRequest {
                    blake3_hex: blake3_hex.to_string(),
                    encrypted_data: encrypted_bytes,
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&addr));
                    ChunkStoreError::Mesh(e.to_string())
                })?
                .into_inner();
            if resp.stored {
                Ok(())
            } else {
                Err(ChunkStoreError::Mesh("Remote node rejected chunk".into()))
            }
        })
    }

    fn pull_encrypted_chunk<'a>(
        &'a self,
        source_node_id: u64,
        blake3_hex: &'a str,
    ) -> BoxChunkFuture<'a, Result<Option<Vec<u8>>, ChunkStoreError>> {
        Box::pin(async move {
            if source_node_id == self.node_id {
                let Some((store, bare_hex)) = resolve_scoped_chunk_target(
                    &self.chunk_store,
                    &self.scoped_chunk_stores,
                    blake3_hex,
                ) else {
                    return Ok(None);
                };
                return store.read_plaintext_verified(bare_hex);
            }
            let Some(addr) = self.resolve_peer_addr(source_node_id) else {
                return Ok(None);
            };
            let mut client = self
                .client_for_addr(&addr)
                .await
                .map_err(|e| ChunkStoreError::Mesh(e.to_string()))?;
            let resp = client
                .get_chunk(GetChunkRequest {
                    blake3_hex: blake3_hex.to_string(),
                })
                .await
                .map_err(|e| {
                    self.channels.remove(&normalize_https_uri(&addr));
                    ChunkStoreError::Mesh(e.to_string())
                })?
                .into_inner();
            if resp.found {
                Ok(Some(resp.encrypted_data))
            } else {
                Ok(None)
            }
        })
    }
}

struct MeshRpcHandler {
    bft: Arc<MysticetiNode>,
    chunk_store: LocalChunkStore,
    scoped_chunk_stores: Arc<DashMap<u16, LocalChunkStore>>,
}

fn resolve_scoped_chunk_target<'a>(
    default_store: &LocalChunkStore,
    scoped: &DashMap<u16, LocalChunkStore>,
    wire_key: &'a str,
) -> Option<(LocalChunkStore, &'a str)> {
    if let Some(rest) = wire_key.strip_prefix('v') {
        if let Some((slot_str, bare_hex)) = rest.split_once(':') {
            if !slot_str.is_empty() && slot_str.bytes().all(|b| b.is_ascii_digit()) {
                let slot_id: u16 = slot_str.parse().ok()?;
                return scoped
                    .get(&slot_id)
                    .map(|entry| (entry.value().clone(), bare_hex));
            }
        }
    }
    Some((default_store.clone(), wire_key))
}

#[tonic::async_trait]
impl ClusterMeshService for MeshRpcHandler {
    async fn broadcast_vertex(
        &self,
        request: Request<BroadcastVertexRequest>,
    ) -> Result<Response<BroadcastVertexResponse>, Status> {
        let r = request.into_inner();
        let vertices = DagVertex::decode_wire_batch(&r.vertex_json)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let mut last_ack = BroadcastAck {
            accepted: true,
            missing_parents: Vec::new(),
            peer_max_round: 0,
            peer_committed_lsn: 0,
        };
        let mut first_err: Option<ConsensusError> = None;

        for vertex in vertices {
            match self.bft.receive_remote_vertex(vertex) {
                Ok(ack) => {
                    last_ack.peer_max_round = ack.peer_max_round;
                    last_ack.peer_committed_lsn = ack.peer_committed_lsn;
                    for mp in ack.missing_parents {
                        if !last_ack.missing_parents.contains(&mp) {
                            last_ack.missing_parents.push(mp);
                        }
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }

        if !last_ack.missing_parents.is_empty() || first_err.is_none() {
            Ok(Response::new(BroadcastVertexResponse {
                accepted: true,
                missing_parents: last_ack
                    .missing_parents
                    .into_iter()
                    .map(vid_to_proto)
                    .collect(),
                peer_max_round: last_ack.peer_max_round,
                peer_committed_lsn: last_ack.peer_committed_lsn,
                error_msg: String::new(),
            }))
        } else {
            let e = first_err.unwrap();
            Ok(Response::new(BroadcastVertexResponse {
                accepted: false,
                missing_parents: Vec::new(),
                peer_max_round: 0,
                peer_committed_lsn: 0,
                error_msg: e.to_string(),
            }))
        }
    }

    async fn fetch_vertices(
        &self,
        request: Request<FetchVerticesRequest>,
    ) -> Result<Response<FetchVerticesResponse>, Status> {
        let ids: Vec<VertexId> = request
            .into_inner()
            .ids
            .into_iter()
            .filter_map(proto_to_vid)
            .collect();
        let vertices = self.bft.get_vertices_by_ids(&ids);
        let vertices_json = vertices.into_iter().map(|v| v.encode_wire()).collect();
        Ok(Response::new(FetchVerticesResponse { vertices_json }))
    }

    async fn fetch_vertices_from_round(
        &self,
        request: Request<FetchVerticesFromRoundRequest>,
    ) -> Result<Response<FetchVerticesResponse>, Status> {
        let r = request.into_inner();
        let vertices = self
            .bft
            .get_vertices_from_round(r.from_round, r.max_count.max(1) as usize);
        let vertices_json = vertices.into_iter().map(|v| v.encode_wire()).collect();
        Ok(Response::new(FetchVerticesResponse { vertices_json }))
    }

    async fn read_head_lsn(
        &self,
        _request: Request<ReadHeadLsnRequest>,
    ) -> Result<Response<ReadHeadLsnResponse>, Status> {
        let st = self.bft.status();
        Ok(Response::new(ReadHeadLsnResponse {
            node_id: st.node_id,
            max_round: st.current_dag_round,
            committed_wave_lsn: st.committed_wave_lsn,
            applied_lsn: st.applied_lsn,
            pruned_through_round: st.pruned_through_round,
        }))
    }

    async fn fetch_snapshot_descriptor(
        &self,
        request: Request<FetchSnapshotDescriptorRequest>,
    ) -> Result<Response<FetchSnapshotDescriptorResponse>, Status> {
        let r = request.into_inner();
        let pref = r.has_preferred_lsn.then_some(r.preferred_lsn);
        match self
            .bft
            .export_state_snapshot_descriptor(pref)
            .map_err(|e| Status::internal(e.to_string()))?
        {
            Some(desc) => {
                let descriptor_json = serde_json::to_vec(&desc)
                    .map_err(|e| Status::internal(e.to_string()))?;
                Ok(Response::new(FetchSnapshotDescriptorResponse {
                    found: true,
                    descriptor_json,
                }))
            }
            None => Ok(Response::new(FetchSnapshotDescriptorResponse {
                found: false,
                descriptor_json: Vec::new(),
            })),
        }
    }

    async fn fetch_snapshot_chunk(
        &self,
        request: Request<FetchSnapshotChunkRequest>,
    ) -> Result<Response<FetchSnapshotChunkResponse>, Status> {
        let r = request.into_inner();
        match self
            .bft
            .read_exported_snapshot_chunk(r.snapshot_lsn, r.space_id, r.chunk_idx)
            .map_err(|e| Status::internal(e.to_string()))?
        {
            Some(chunk_bytes) => Ok(Response::new(FetchSnapshotChunkResponse {
                found: true,
                chunk_bytes,
            })),
            None => Ok(Response::new(FetchSnapshotChunkResponse {
                found: false,
                chunk_bytes: Vec::new(),
            })),
        }
    }

    async fn join_cluster(
        &self,
        request: Request<JoinClusterRequest>,
    ) -> Result<Response<JoinClusterResponse>, Status> {
        let req = request.into_inner();
        let peer_msg = req
            .peer
            .ok_or_else(|| Status::invalid_argument("Missing peer identity"))?;
        let peer = proto_to_peer(peer_msg)
            .ok_or_else(|| Status::invalid_argument("Invalid 32-byte Ed25519 public key"))?;
        let bundle = self
            .bft
            .handle_join_request_signed(peer, req.admin_sig)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        Ok(Response::new(JoinClusterResponse {
            accepted: bundle.accepted,
            members: bundle.members.into_iter().map(peer_to_proto).collect(),
            committed_wave_lsn: bundle.committed_wave_lsn,
            snapshot_bytes: bundle.snapshot_bytes,
        }))
    }

    async fn cluster_status(
        &self,
        _request: Request<ClusterStatusRequest>,
    ) -> Result<Response<ClusterStatusResponse>, Status> {
        let st = self.bft.status();
        let status_json = serde_json::to_vec(&st).unwrap_or_default();
        Ok(Response::new(ClusterStatusResponse { status_json }))
    }

    async fn put_chunk(
        &self,
        request: Request<PutChunkRequest>,
    ) -> Result<Response<PutChunkResponse>, Status> {
        let r = request.into_inner();
        let Some((store, bare_hex)) = resolve_scoped_chunk_target(
            &self.chunk_store,
            &self.scoped_chunk_stores,
            &r.blake3_hex,
        ) else {
            return Err(Status::not_found(format!(
                "Target hosted vault chunk store not registered for '{}'",
                r.blake3_hex
            )));
        };
        // Each validator encrypts local chunks under its own isolated `disk_encryption_key` (or vault `sub_dek`).
        // Over SPIFFE mTLS 1.3, verify BLAKE3 integrity and seal locally with this node's DEK!
        let res = store
            .store_verified_plaintext(bare_hex, &r.encrypted_data)
            .or_else(|_| store.store_encrypted_verified(bare_hex, &r.encrypted_data));
        res.map_err(|e| Status::invalid_argument(format!("Chunk verification failed: {e}")))?;
        Ok(Response::new(PutChunkResponse {
            stored: true,
            verified_blake3_hex: r.blake3_hex,
        }))
    }

    async fn get_chunk(
        &self,
        request: Request<GetChunkRequest>,
    ) -> Result<Response<GetChunkResponse>, Status> {
        let r = request.into_inner();
        let Some((store, bare_hex)) = resolve_scoped_chunk_target(
            &self.chunk_store,
            &self.scoped_chunk_stores,
            &r.blake3_hex,
        ) else {
            return Ok(Response::new(GetChunkResponse {
                found: false,
                encrypted_data: Vec::new(),
            }));
        };
        match store
            .read_plaintext_verified(bare_hex)
            .map_err(|e| Status::internal(e.to_string()))?
        {
            Some(bytes) => Ok(Response::new(GetChunkResponse {
                found: true,
                encrypted_data: bytes,
            })),
            None => Ok(Response::new(GetChunkResponse {
                found: false,
                encrypted_data: Vec::new(),
            })),
        }
    }

    async fn has_chunk(
        &self,
        request: Request<HasChunkRequest>,
    ) -> Result<Response<HasChunkResponse>, Status> {
        let r = request.into_inner();
        let exists = resolve_scoped_chunk_target(
            &self.chunk_store,
            &self.scoped_chunk_stores,
            &r.blake3_hex,
        )
        .is_some_and(|(store, bare_hex)| store.has_chunk(bare_hex));
        Ok(Response::new(HasChunkResponse { exists }))
    }

    async fn forward_client_write(
        &self,
        request: Request<ForwardClientWriteRequest>,
    ) -> Result<Response<ForwardClientWriteResponse>, Status> {
        let r = request.into_inner();
        if self.bft.is_elastic_replica() {
            return Ok(Response::new(ForwardClientWriteResponse {
                ok: false,
                outcome_bincode: Vec::new(),
                inclusion_bincode: Vec::new(),
                committed_lsn: 0,
                error_msg: "Target node is a non-voting Elastic Replica, not a Core Validator"
                    .into(),
            }));
        }
        let cmd: StateMachineCmd = bincode::deserialize(&r.cmd_bincode)
            .map_err(|e| Status::invalid_argument(format!("Invalid forwarded cmd: {e}")))?;
        if r.guaranteed_inclusion_only {
            match self.bft.submit_write_guaranteed_inclusion(cmd).await {
                Ok(receipt) => {
                    let inclusion_bincode = bincode::serialize(&receipt)
                        .map_err(|e| Status::internal(e.to_string()))?;
                    Ok(Response::new(ForwardClientWriteResponse {
                        ok: true,
                        outcome_bincode: Vec::new(),
                        inclusion_bincode,
                        committed_lsn: self.bft.db().applied_lsn(),
                        error_msg: String::new(),
                    }))
                }
                Err(e) => Ok(Response::new(ForwardClientWriteResponse {
                    ok: false,
                    outcome_bincode: Vec::new(),
                    inclusion_bincode: Vec::new(),
                    committed_lsn: 0,
                    error_msg: e.to_string(),
                })),
            }
        } else {
            match self.bft.submit_write(cmd).await {
                Ok(outcome) => {
                    let committed_lsn = self.bft.db().applied_lsn();
                    let outcome_bincode = bincode::serialize(&outcome)
                        .map_err(|e| Status::internal(e.to_string()))?;
                    Ok(Response::new(ForwardClientWriteResponse {
                        ok: true,
                        outcome_bincode,
                        inclusion_bincode: Vec::new(),
                        committed_lsn,
                        error_msg: String::new(),
                    }))
                }
                Err(e) => Ok(Response::new(ForwardClientWriteResponse {
                    ok: false,
                    outcome_bincode: Vec::new(),
                    inclusion_bincode: Vec::new(),
                    committed_lsn: 0,
                    error_msg: e.to_string(),
                })),
            }
        }
    }
}

pub fn normalize_https_uri(raw: &str) -> String {
    if raw.starts_with("https://") {
        raw.to_string()
    } else if let Some(stripped) = raw.strip_prefix("http://") {
        format!("https://{stripped}")
    } else {
        format!("https://{raw}")
    }
}

fn vid_to_proto(v: VertexId) -> VertexIdMsg {
    VertexIdMsg {
        round: v.round,
        author: v.author,
        digest: v.digest.to_vec(),
    }
}

fn proto_to_vid(m: VertexIdMsg) -> Option<VertexId> {
    let digest: [u8; 32] = m.digest.try_into().ok()?;
    Some(VertexId {
        round: m.round,
        author: m.author,
        digest,
    })
}

fn peer_to_proto(p: PeerNode) -> PeerNodeMsg {
    PeerNodeMsg {
        node_id: p.node_id,
        mesh_addr: p.mesh_addr,
        http_addr: p.http_addr,
        ed25519_pubkey: p.ed25519_pubkey.to_vec(),
        failure_domain: p.failure_domain,
    }
}

fn proto_to_peer(m: PeerNodeMsg) -> Option<PeerNode> {
    let ed25519_pubkey: [u8; 32] = m.ed25519_pubkey.try_into().ok()?;
    Some(PeerNode {
        node_id: m.node_id,
        mesh_addr: m.mesh_addr,
        http_addr: m.http_addr,
        ed25519_pubkey,
        failure_domain: m.failure_domain,
    })
}
