# Heartwood (`v0.3.0`)

**Heartwood** is a **100% pure-Rust `5+` node Byzantine-Fault-Tolerant (`BFT`) vertically integrated and horizontally distributed application framework** (from encrypted MVCC storage, 7-year WORM history, algebraic `LEDGER`, time-series, and durable-ACK SSE brokering up to `.hws` declarative API routing, PFS wire envelopes, preemptive L7 threat shielding, and a multi-platform Rust + Flutter client core) engineered for **Zero Downtime, Zero RTO (`0 ms` failover stall), Zero RPO, and Guaranteed Execution**.

> **The Heartwood Metaphor:**
> - **The Outer Living Ring** holds bounded, mutable entity state (`UUIDv7` PKs, `LEDGER(MIN 0)` balances, native `BLOB`s, `JSON` value objects) in wait-free Copy-on-Write (`CoW`) `8 KiB` Slotted-Page B+Trees (`~1.5 µs` point lookups) and pushes real-time `.changes()` feeds.
> - **The Inner Sealed Heartwood** automatically records every tracked mutation into an immutable normalized companion SQL table (`<table>_history`) backed by two-tier **7-year WORM (`ARCHIVE ... IMMUTABLE`)** encrypted quorum chunk retention.

---

## Core Architecture

1. **All-Peer `Mysticeti-BFT` Uncertified `Ed25519` Causal DAG (`crates/heartwood-bft`, `crates/heartwood-mesh`)**:
   - Every active node in a `5+` node cluster ($Q = \lceil(N + f + 1)/2\rceil = 4\text{ of }5, f = 1$) proposes, signs (`Ed25519` via `ring` + `BLAKE3` causal digests), and broadcasts vertices concurrently over SPIFFE mTLS—zero single-leader bottleneck and **`0 ms` election-timeout stall** when a node crashes or acts Byzantine.
   - Supports isolated `0600` per-node random `Ed25519` validator keyfiles (`ed25519.key`) so no two validators share private signing material, plus offline `GovernanceAuthority`-signed roster reconfiguration (`GovernanceEvent::UpsertPeer` / `RemovePeer`).
   - Detects and rejects forged `Ed25519` signatures, generates self-verifying `EquivocationProof`s to slash & quarantine double-signers cluster-wide from even a single honest witness, bounds long-running memory/disk footprint via sliding-window DAG round garbage collection + atomic `dag.wal` compaction, and automatically heals nodes returning from multi-day outages via BFT $(f + 1)$-verified `2 MiB` chunked MVCC state-snapshot fast-forwarding + `BlobVault` quorum chunk repair.
   - Dual client ack modes: `AckMode::GuaranteedInclusion` (`1.0 RTT` / 2 message delays) and `AckMode::Executed` (`1.5 RTT` / 3 message delays).
2. **Wait-Free CoW MVCC, `ChaCha20-Poly1305` Encryption at Rest & Algebraic `LEDGER` SQL (`crates/heartwood-wal`, `crates/heartwood-btree`, `crates/heartwood-sql`)**:
   - Readers pin immutable `Arc<SnapshotView>` trees with RAII `SnapshotPin` checkpoint leases—**zero locks**, zero torn reads, and safe `.hwd` cold-page eviction, paired with Page 0 freelist recycling of empty B+Tree leaves and overflow chains.
   - Optional per-node `ChaCha20-Poly1305` encryption at rest (`PageDiskCipher`) encrypts `8 KiB` `.hwd` B+Tree space pages (`8,220`-byte AEAD stride with `PageAddr` AAD), `redo.wal` commit frames, and `checkpoint.manifest` on disk while preserving identical canonical BFT `root_blake3` digests across independently keyed validators.
   - `LEDGER(MIN 0)` (`i128`) and `COUNTER` (`i64`) columns ban blind `SET col = val` overwrites at compile time, allowing only commutative `CREDIT(col, $amt)` and `DEBIT(col, $amt)` operations evaluated deterministically at wave commit with zero lock/OCC aborts, plus `RETURNING` clauses (`INSERT` / `UPDATE` / `DELETE ... RETURNING ...`) returning post-commit state in a single `1.5-RTT` round-trip.
   - Rule-based SQL optimizer + bounded `PreparedPlanCache` (`4,096` max entries) supports $O(\log N)$ PK/Unique point lookups, composite prefix scans, B+Tree range index pushdown (`>`, `>=`, `<`, `<=`, `BETWEEN`), `GROUP BY` / `HAVING` aggregations, and native JSON path operators (`->`, `->>`, `JSON_EXTRACT`, `JSON_TEXT`).
3. **Unified `WITH HISTORY`, 7-Year WORM Compliance & Point-in-Time Reverse-Delta Export (`crates/heartwood-storage`)**:
   - Replaces separate changefeed logs and manual audit tables with one unified `<table>_history` B+Tree serving **both** SQL audit queries **and** resumable `.changes(since_lsn, WHERE ...)` server-filtered streams (with `REDACTED` and `UNTRACKED` column controls), paired with deterministic wave-HLC TTL garbage collection of `SPACE_TX_IDEMPOTENCY` and `SPACE_NOSQL_EVENTS`.
   - `WITH HISTORY (HOT 90 DAYS MAX 250 GB, ARCHIVE 7 YEARS IMMUTABLE)` automatically rolls expired hot partitions into `ChaCha20-Poly1305` + `BLAKE3` WORM-locked quorum chunks, transparently queryable via `SELECT ... FROM <table>_history INCLUDE ARCHIVE` with 256-byte `BLAKE3` `entity_id` Bloom filter and HLC/LSN min/max zone-map pruning.
   - **Point-in-Time Historical Database Export (`AS OF LSN` / `AS OF HLC`)**: records compact reversible deltas (`prev_ver` + `prev_fields`) and pre-DDL `SPACE_CATALOG_HISTORY` snapshots so `export_database_as_of` / `hwood export-as-of` can reconstruct a complete, standalone, queryable Heartwood directory at any historical sequence number or timestamp by reversing post-cutoff changes across both hot B+Trees and cold 7-year WORM segments.
4. **Constant-Memory Native Hybrid Streaming `BLOB` Data Type (`crates/heartwood-blobs`)**:
   - `BLOB` is a first-class SQL column type: `<= 2 KiB` stored inline in the B+Tree tuple; `> 2 KiB` streamed out-of-band in `2 MiB` `ChaCha20-Poly1305` + `BLAKE3` Rendezvous-replicated quorum chunks with constant `~2–4 MiB` peak RAM ingress/egress, WORM reference protection, and HMAC-signed HTTP `Range` (`206 Partial Content`) streaming (`/blobs/{blob_id}`).
5. **Scoped Capability Side-App Topology & Observability (`crates/heartwood-gateway`, `crates/heartwood-sdk`, `crates/heartwood`)**:
   - Only the Core API runs as the stateful `5+` node BFT cluster; sibling workers ("Side Apps") connect as stateless clients using AST-verified capability tokens (`changes:users`, row-scoped `changes:wallets:user_id=<uuid>`, `sql:write:welcome_dispatches`, `blobs:write`), with built-in `/healthz`, `/readyz`, `/cluster/status`, and Prometheus `/metrics`.

---

## Documentation Suite

1. [**Security Whitepaper & Empirical Test Dossier (`docs/SECURITY_AND_VERIFICATION.md`)**](docs/SECURITY_AND_VERIFICATION.md) — Why fragmented cloud/API/DBMS stacks failed during the November–December 2026 breach wave, how Heartwood's vertically integrated & horizontally distributed `AllOrNothing` architecture eliminates each attack seam (even under `f = 1` host root compromise), and the complete catalog of all **54 automated Rust & Flutter tests** (including the **5-Node Live Red-Team Attack Gauntlet** in `crates/heartwood/tests/red_team_attack_gauntlet.rs`) plus the **8-phase 5-node `Mysticeti-BFT` chaos harness**.
2. [**`.hws` Schema & Client SDK Reference (`docs/HWS_SCHEMA_AND_CLIENT_SDK_REFERENCE.md`)**](docs/HWS_SCHEMA_AND_CLIENT_SDK_REFERENCE.md) — Declarative `.hws` grammar, types, `@e2ee(decrypt_by)` / `LEDGER` / `timeseries` attributes, PFS + `x-hw-pfs-session` `Ed25519` wire protocol, built-in endpoints, and the 6-platform `heartwood-client-core` C-ABI / WASM / Flutter SDK.
3. [**5-Provider Production Genesis & Deployment Runbook (`docs/PRODUCTION_GENESIS_AND_DEPLOYMENT_RUNBOOK.md`)**](docs/PRODUCTION_GENESIS_AND_DEPLOYMENT_RUNBOOK.md) — Multi-provider firewall posture, air-gapped `M`-of-`N` superadmin Genesis Ceremony (`hwood init`), RBAC `@e2ee` role key escrow, zero-downtime rolling migrations, L7 threat shield operations, and live `0`-RPO compensating rollbacks.

---

## Quick Start

### 1. Run All Workspace Unit & 5-Node mTLS BFT Integration Tests
```bash
export PATH="/opt/homebrew/bin:$PATH"
cargo test --workspace -- --test-threads=1
```

### 2. Run the 8-Phase 5-Node `Mysticeti-BFT` Chaos Verifier (`hwood`)
Verifies 5-node SPIFFE mTLS + `Ed25519` BFT consensus, 40-worker concurrent hot-wallet `CREDIT`/`DEBIT` mutations (`0` aborts, overdraft `422` guard), `2.4 MiB` native `BLOB` streaming + cross-node signed HTTP `Range` reads, live Byzantine equivocation quarantine + hard node crash (`0 ms` RTO, `50/50` Zero-RPO Side-App changefeeds), and 7-year WORM history archival + deletion lock:
```bash
cargo run --release -p hwood-cli -- verify --nodes 5
```

### 3. Launch an Interactive Local 5-Node BFT Cluster
```bash
cargo run --release -p hwood-cli -- up --nodes 5 --base-http-port 18080
```

### 4. Export a Point-in-Time Historical Database (`AS OF LSN` or `AS OF TIMESTAMP`) & Online Backups
```bash
cargo run --release -p hwood-cli -- export-as-of --data-dir ./heartwood-data/node-1 --lsn 42 --out ./export-lsn-42
cargo run --release -p hwood-cli -- backup create --data-dir ./heartwood-data/node-1 --out ./backup-snap
cargo run --release -p hwood-cli -- backup verify --backup-dir ./backup-snap
```

### 5. Run the 6-Platform Flutter UI + Rust Crypto Core Static Analysis & Live 5-Node FFI E2E Tests
```bash
cargo build -p heartwood-client-core -p reference-hws-showcase
cd apps/heartwood_flutter_app && flutter analyze && flutter test
```

### 6. Run the `--release` Benchmark Suite
```bash
cargo run --release -p bench-runner
```
