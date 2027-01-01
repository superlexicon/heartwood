# One Declarative `.hws` File & Verified Cluster Benchmarks

<p align="center">
  <img src="https://raw.githubusercontent.com/superlexicon/heartwood/main/docs/assets/performance-and-hws.svg" alt="One .hws File and Verified Head-to-Head Cluster Benchmarks" width="100%"/>
</p>

## 1. Replace 10,000+ Lines of Backend Boilerplate With One `.hws` Contract

In a conventional stack, adding a single feature (for example, a KYC-escrowed user account with a conflict-free wallet and live balance push notifications) requires touching **7 separate codebases/configs**: SQL migration DDL, ORM entity classes, DTO validation schemas, REST route handlers, RBAC middleware, RabbitMQ/WebSocket publishers, and client encryption wrappers.

In Heartwood, **one `.hws` file** defines and compiles the entire vertical slice:
- **`principal` & `role` blocks** provision Dual-Key `Ed25519` self-custodial accounts and fine-grained operational admin permissions (`kyc:read`, `kyc:approve`, `kyc:decrypt`).
- **`@e2ee` & `@e2ee(decrypt_by: [...])`** enforce zero-knowledge `64`-byte-padded `ChaCha20-Poly1305` envelopes at the SQL engine (rejecting accidental plaintext fail-closed!).
- **`LEDGER(min: 0)`** bans blind `SET balance = x` overwrites at compile time, allowing only commutative `CREDIT` and `DEBIT` operations that execute with **zero lock or OCC aborts** under massive contention.
- **`projection` & `stream ... ack: required`** hydrate normalized B+Tree rows into clean nested JSON documents and push PFS-encrypted HTTP/2 `SSE` events with durable `_stream_acks` delivery guarantees.

---

## 2. Speed Without Cutting ACID or Security Corners

All benchmarks in [`deploy/bench-runner`](https://github.com/superlexicon/heartwood/tree/main/deploy/bench-runner) run with **Heartwood's full security stack active** (SPIFFE mTLS 1.3 mesh, per-node `Ed25519` BFT vertex signatures, `ChaCha20-Poly1305` disk encryption, `FOREIGN KEY` + `UNIQUE` constraints, and `WITH HISTORY`), compared against unencrypted 3-node MariaDB 12.1 Galera and 3-node RethinkDB 2.4 clusters:

| Workload | Heartwood `v0.3.0` (Encrypted BFT) | 3-Node MariaDB 12.1 Galera | 3-Node RethinkDB 2.4 |
| :--- | :--- | :--- | :--- |
| **Hot-Wallet Contention** *(24 workers crediting 1 row)* | **`3,557 ops/s` (3N) / `2,295 ops/s` (5N BFT)** · **`0` aborts** | `629 ops/s` (3-master, **`2,869` deadlock aborts**) | `1,167 ops/s` *(non-transactional)* |
| **1.0-RTT Quorum Inclusion Latency ($p_{50}$)** | **`1.62 ms`** *(5-Node BFT `Q = 4`)* | `0.94 ms` *(crash-only, no push feed)* | `1.80 ms` *(3-Node Raft, no FK)* |
| **24-Worker All-Node Changefeed Burst** | **`2,289 events/s`** *(5-Node BFT + FK + Unique)* | `2,331 events/s` *(outbox polling)* | `2,331 events/s` *(no FK/Unique)* |
| **Distributed PK Point Lookup** | **`280,220 QPS` (`2.1 µs` in-RAM)** · **`14,819 QPS` (5N TCP)** | `6,370 QPS` (`152.7 µs` TCP) | `3,085 QPS` (`322.4 µs` TCP) |
| **Distributed 2-Table `INNER JOIN`** | **`256,123 QPS` (`3.5 µs` in-RAM)** · **`14,524 QPS` (5N TCP)** | `5,647 QPS` (`165.0 µs` TCP) | `1,786 QPS` (`546.5 µs` TCP) |
| **601-Row Wallet Audit `SUM`** | **`86,130 QPS` (`10.5 µs` in-RAM)** · **`13,648 QPS` (5N TCP)** | `2,879 QPS` (`338.4 µs` TCP) | `1,035 QPS` (`997.1 µs` TCP) |
