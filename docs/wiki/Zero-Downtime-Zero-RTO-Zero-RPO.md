# Near-Zero Downtime, `0 ms` RTO & `0` RPO

<p align="center">
  <img src="https://raw.githubusercontent.com/superlexicon/heartwood/main/docs/assets/zero-rto-rpo-timeline.svg" alt="Disaster Timeline: Legacy Failover vs. Heartwood All-Peer Mysticeti-BFT" width="100%"/>
</p>

## Why Leader-Based Databases Always Stall Under Failure

Raft, Paxos, Patroni/PostgreSQL, and Galera clusters suffer from two structural availability ceilings:
1. **Leader Election & Timeout Stalls:** When a primary node hangs, experiences packet loss, or crashes, clients stall for `5–45 seconds` waiting for lease expiration, leader re-election, and connection-pool reconvergence.
2. **Crash-Only (`CFT`) Trust:** Traditional replication assumes every node is 100% honest. If an attacker compromises 1 node or corrupts memory, poisoned state replicates to all replicas immediately.

## How Heartwood Eliminates Downtime, Data Loss, and Offline Restores

### 1. Leaderless All-Peer `Mysticeti-BFT` (`RTO = 0 ms`)
In a 5-node Heartwood cluster ($Q = 4, f = 1$), **all 5 validators propose, sign (`Ed25519`), and commit causal DAG vertices concurrently on every round**.
- If Node 5 crashes mid-transaction, Nodes 1–4 already form a complete `4-of-5` quorum—commits continue at full speed with **`0 ms` leader-election stall**.
- The multi-endpoint `heartwood-client-core` SDK automatically pins and fails over requests across healthy validators transparently.

### 2. Quorum-Sealed Writes + 7-Year WORM (`RPO = 0`)
Every committed transaction wave is cryptographically anchored across 4 independent cloud providers before acknowledgment, while every tracked table (`with history`) records reversible before/after deltas (`prev_ver`, `prev_fields`) into normalized `<table>_history` B+Trees that automatically compact into **7-year WORM-locked encrypted quorum chunks**.

### 3. Live `M`-of-`N` Compensating Rewind (`RollbackCert`)
What if **your own application deployment** had a logic bug that credited or mutated rows incorrectly?
- In a traditional stack, you take the site **offline**, restore a backup from hours ago (wiping valid user transactions in between), and lose forensic continuity.
- In Heartwood, `M`-of-`N` (`>= 2`) Superadmins preview `/admin/v1/rollback/dry-run` and submit a multi-signed `RollbackCert` (`POST /admin/v1/rollback`). All 5 nodes deterministically apply **compensating reverse-deltas back to `target_lsn` online with zero downtime**, while **preserving 100% of the WORM audit trail**.

### 4. Zero-Ceremony Rolling Upgrades & Automatic Migrations
No Blue/Green duplicate clusters or external migration jobs:
- Restart Node 1 with the upgraded binary; Nodes 2–5 serve 100% of traffic (`0 ms` impact).
- Upon reconnecting to quorum, each node runs any outstanding migrations in deterministic order using consensus idempotency keys (`_schema_migrations`) so every migration executes **exactly once**.
