<p align="center">
  <img src="docs/assets/heartwood-hero-banner.svg" alt="Heartwood — One Binary. Five Independent Clouds. Zero Infrastructure Maze." width="100%"/>
</p>

<p align="center">
  <a href="docs/SECURITY_AND_VERIFICATION.md"><img src="https://img.shields.io/badge/Security-All--or--Nothing_BFT-10B981?style=flat-square" alt="All-or-Nothing BFT"/></a>
  <a href="crates/heartwood/tests/red_team_attack_gauntlet.rs"><img src="https://img.shields.io/badge/Red--Team_%26_Chaos_Tests-61%2F61_Passing-34D399?style=flat-square" alt="61/61 Tests Passing"/></a>
  <a href="docs/wiki/Zero-Downtime-Zero-RTO-Zero-RPO.md"><img src="https://img.shields.io/badge/Failover_RTO-0_ms-F59E0B?style=flat-square" alt="0 ms RTO"/></a>
  <a href="docs/wiki/Zero-Downtime-Zero-RTO-Zero-RPO.md"><img src="https://img.shields.io/badge/RPO-Zero_(7--Yr_WORM)-FBBF24?style=flat-square" alt="Zero RPO"/></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Engine-100%25_Pure_Rust-38BDF8?style=flat-square" alt="100% Pure Rust"/></a>
  <a href="apps/heartwood_flutter_app"><img src="https://img.shields.io/badge/Client_SDK-macOS_%7C_iOS_%7C_Android_%7C_Linux_%7C_Windows_%7C_Web-A78BFA?style=flat-square" alt="6-Platform Client SDK"/></a>
</p>

<p align="center">
  <a href="docs/wiki/Home.md"><b>Visual Product Wiki</b></a> ·
  <a href="docs/SECURITY_AND_VERIFICATION.md"><b>Security Whitepaper &amp; 58-Test Dossier</b></a> ·
  <a href="docs/HWS_SCHEMA_AND_CLIENT_SDK_REFERENCE.md"><b><code>.hws</code> Schema &amp; SDK Reference</b></a> ·
  <a href="docs/PRODUCTION_GENESIS_AND_DEPLOYMENT_RUNBOOK.md"><b>5-Cloud Bare-VM Runbook</b></a>
</p>

---

## Stop Building 16-Layer Cloud Rube Goldberg Machines

Modern software teams spend **80% of their engineering budget and operational sanity** wiring together 15–16 separate infrastructure layers—**CDNs, WAFs, reverse proxies, load balancers, Docker/Kubernetes clusters, VPNs, API microservices, Auth0/SMS MFA, Redis caches, SQL databases, NoSQL document stores, time-series clusters, RabbitMQ/Kafka message brokers, S3 object storage, nightly backup pipelines, and schema migration runners**.

Every seam between those layers introduces **duplicate permissions, static `.env` secrets, network latency, failover stalls, and the exact cyber-attack vectors behind today's largest breaches**.

**Heartwood (`v0.3.0`)** replaces the entire maze with **one 100% pure-Rust binary** deployed directly on `5+` bare Linux VMs across independent cloud providers (`AWS`, `GCP`, `Azure`, `Hetzner`, `OCI`), paired with a shared pure-Rust + Flutter client cryptography core (`heartwood-client-core`) across all 6 client platforms:

<p align="center">
  <img src="docs/assets/stack-collapse-infographic.svg" alt="The Great Infrastructure Collapse: 16 Fragile Cloud Layers Replaced by 1 Heartwood Binary" width="100%"/>
</p>

### What You Delete From Your Architecture on Day 1

| Legacy Infrastructure Layer You Delete | Why It Hurts You Today | How Heartwood Replaces It Inside **One Binary** |
| :--- | :--- | :--- |
| **1–4. CDN WAF, Reverse Proxy & Load Balancer** | Terminates TLS at the proxy (exposing cleartext PII); local rate limits miss node-hopping attacks; healthcheck lag drops traffic. | **End-to-End Application PFS (`X25519 + ChaCha20-Poly1305`) + Replicated L7 Threat Shield:** Encrypts payloads *through* untrusted anycast/DNS straight to validators with cross-node `BLAKE3` PoW `PenaltyBox` & 64-packet anti-replay. |
| **5–6. Kubernetes / Docker Meshes & VPN Bastions** | Massive YAML/CNI operational tax; private VPN perimeters allow instant lateral movement once one employee laptop is phished. | **5 Bare `systemd` VMs on 1 Unified Port (`443`):** Public client, `1`-of-Admin operational, and `M`-of-`N` Superadmin calls share one cryptographically signed HTTPS port—**zero VPNs, zero container orchestrators required**. |
| **7–8. Auth0 / Twilio SMS MFA & Node/Go/ORM APIs** | Bearer JWTs/cookies are stolen by infostealers; SMS OTP falls to SIM-swaps; imperative API code leaks SQLi, BOLA, and `.env` DB passwords. | **Self-Custodial Dual-Key `Ed25519` PKI + Compiled `.hws` API Server:** Hardware-wrapped device + offline paper recovery keys (zero bearer tokens, zero SMS); `.hws` compiles routes & SQL verified on **all 5 BFT nodes**. |
| **9–12. Redis Cache + SQL + NoSQL + Time-Series DBs** | Cache-invalidation split-brain; mutable balance race conditions; dual-write drift across relational, document, and telemetry stores. | **Unified CoW MVCC `8 KiB` B+Trees (`~1.5 µs`) + Algebraic `LEDGER(MIN 0)` + Projections + `timeseries`:** In-RAM wait-free snapshots, compile-time `CREDIT`/`DEBIT` safety, nested JSON document hydration, and native retention tables in one engine. |
| **13–14. Kafka / RabbitMQ + WebSockets + S3 Buckets** | Duplicate fan-out auth logic; dropped realtime events; public bucket leaks and unauthenticated upload disk-exhaustion DoS. | **Encrypted HTTP/2 `SSE` Broker (`_stream_acks`) + `<= 16 MiB` Quorum `BlobVault`:** Durable proof-of-delivery realtime streams isolated to `@principal.id`, plus `Ed25519`-authenticated, quota-guarded encrypted document/selfie chunks. |
| **15–16. Nightly DB Backups & CI Migration Runners** | Restoring backups takes hours/days (`RTO`) and loses recent data (`RPO`); rolling schema updates race with Blue/Green deploys. | **7-Year WORM (`WITH HISTORY`) + Live `M`-of-`N` `AS OF LSN` Rewind + Auto Rolling Migrations:** Every node auto-applies deterministic migrations on boot and rewinds bad deployments *online* with **zero data loss**. |

---

## Near-Zero Downtime, `0 ms` RTO & `0` RPO—Without Failover Scripts or Blue/Green Deploys

Traditional "high-availability" clusters rely on a single active primary or crash-only Raft/Galera (`CFT`) replication. When a primary crashes, hangs, or gets compromised, traffic stalls behind healthcheck timeouts and leader elections—and if ransomware or buggy application logic corrupts rows, your only recourse is taking the system **offline** to restore a stale backup.

In **Heartwood's all-peer `Mysticeti-BFT` causal DAG**, **every node is simultaneously an active proposer and validator** ($Q = 4\text{ of }5, f = 1$):

<p align="center">
  <img src="docs/assets/zero-rto-rpo-timeline.svg" alt="When Disaster Strikes: Legacy Failover and Backups vs. Heartwood Zero-RTO and Zero-RPO" width="100%"/>
</p>

- **`RTO = 0 ms` on Server Crash or Active Host Attack:** If Node 5 loses power—or is compromised and attempts to double-sign conflicting transactions—Nodes 1–4 commit the very next wave in **`0 ms` without an election pause**, while a single honest witness slashes the equivocator cluster-wide.
- **`RPO = 0` + Live Compensating Rollback (`RollbackCert`):** Every finalized write is sealed across a 4-node multi-cloud quorum with reversible `<table>_history` deltas and 7-year WORM retention. If buggy logic ships, an `M`-of-`N` (`2`-of-`3`) Superadmin multisig rewinds live state to `target_lsn` **online** without losing a single audit record.
- **Zero-Touch Rolling Upgrades & Multi-Day Self-Healing:** Restart nodes one-by-one with a new binary—each node catches up via `(f + 1)`-verified `2 MiB` MVCC snapshot & `BlobVault` chunks and executes any new migrations idempotently once.
- **Quorum-Certified Elastic Autoscaling (`5 -> 5 + K -> 5`) With Zero Cloud API Keys:** Realtime load telemetry persisted in `SPACE_NODE_TELEMETRY` drives a Byzantine-resistant `(f + 1)` trimmed-median hysteresis controller. When sustained load exceeds threshold, `4-of-5` Core Validators co-sign an `AutoscaleLeaseCert` to wake dormant zero-secret `hwood standby-agent` Linux VMs as non-voting **Elastic Edge-Replicas**—and `heartwood-client-core` auto-discovers them via piggybacked `x-hw-topology-epoch` headers (zero manual polling), steering traffic via **Power-of-Two-Choices (P2C)** server-load + RTT balancing before draining (`RPO = 0` via `_stream_acks`) and zero-wiping back to the **5-node Core Validator floor** when load subsides.
- **Built-In BFT-Replicated ACME v2 SSL Bot (`TLS-ALPN-01` + Route 53 Wildcards) With Zero-Downtime Hot-Swap:** Eliminates `certbot` cron jobs, Caddy, and Nginx. A single healthy Core Validator issues/renews public WebPKI certificates (port-`443` `TLS-ALPN-01` for explicit domains; BFT-delegated keyless EC2 `IMDSv2` AWS SigV4 Route 53 `DNS-01` on an isolated `Z_ACME_ONLY` `CNAME` zone for `*.yourdomain.com` wildcards), seals the TLS private key into per-node `Ed25519 -> X25519` keyboxes in `SPACE_TLS_CERTIFICATES`, and hot-swaps `ResolvesServerCert` in RAM across all `5 + K` nodes with **zero dropped `SSE` connections** and **`0 ms` HTTPS readiness** on newly awakened Elastic Replicas.
- **Multi-App & Shared-Vault Subdomain Virtual Hosting (`SNI` + `Host` + `x-hw-app-id` `:443`), Three-Tier Governance & Same-Origin `BLAKE3` Static Web/WASM Hosting:** Run physically isolated per-app encrypted vaults (`data/apps/<app_id>/` + per-vault `blob_chunks/`) **or** attach multiple zero-disruption subdomain APIs (`pay.apps.yourdomain.com`, `partner-pay.apps.yourdomain.com`) in RAM to one shared vault (`shared_vault_id: Some("<primary_app_id>")` enforcing `app_id`-isolated `.hws` endpoints, additive-only schema & `@e2ee`/`@redacted` compatibility, `0 ms` per-API hot `.hws` upgrades, and reference-safe retirement)—with smart multi-slot SNI SSL, RFC 9110 `421 Misdirected Request` domain-fronting immunity, zero-collapse multi-VM `:443` P2C routing, and same-origin `BLAKE3`-verified SPA/WASM frontend delivery.
- **Zero-Socket Side-App Machine Identity (`service_role` & `ServicePrincipal`) + Pure-Rust `HeartwoodServiceClient` SDK:** Connect BI/analytics readers (`mode: query_only`), DMZ webhook ingestors (`mode: mutate_only`), and settlement daemons (`mode: query_and_mutate`) over `:443` `X25519` PFS + `Ed25519` (`x-hw-service-id`)—with zero exposed TCP/JDBC database sockets, `AllOrNothing` `/sideapp/v1` symmetric-`HMAC` lockdown, recursive AST-sandboxed `SELECT` queries automatically offloaded via P2C onto Elastic Edge-Replicas, durable `_stream_acks` encrypted `SSE` changefeeds, and Structural isolation from human `/admin/v1/*` governance.

---

## Bulletproof All-or-Nothing Security—Even If a Server Is Root-Compromised (`f = 1`)

Most security stacks collapse the moment an attacker compromises one host VM, steals one admin SSO session, or dumps database RAM. Heartwood enforces **6 concentric cryptographic rings** (`SecurityProfile::AllOrNothing`) that fail closed at boot if any protection is disabled:

<p align="center">
  <img src="docs/assets/security-onion-defense.svg" alt="All-or-Nothing Security: 6 Concentric Rings of Host-Compromise Immunity" width="100%"/>
</p>

> **Don't Trust Claims—Run the Live 5-Node Red-Team Attack Gauntlet Yourself:**
> [`crates/heartwood/tests/red_team_attack_gauntlet.rs`](crates/heartwood/tests/red_team_attack_gauntlet.rs) boots a real 5-cloud (`AWS`, `GCP`, `Azure`, `Hetzner`, `OCI`) HTTPS cluster and fires **5 live adversarial simulations**:
> 1. **Full Root + RAM Extraction on Compromised Node 5 (`f = 1`)**: Proves stolen Node 5 disk keys and `platform_secret` fail to decrypt Node 1's `.hwd`/`.chk` files, `64`-byte `HWP1` `@e2ee` padding hides `1 B` vs. `56 B` plaintext lengths in validator RAM, Node-1-pinned PFS packets reject (`401`) on Node 5, all 3 `/auth/v1/e2ee/role-keys` MITM variants (including rogue `2`-of-`2` superadmin keys) fail offline pinning, and false-flag `ReportValidatorThreats` broadcasts cannot `HardDrop` honest users.
> 2. **OWASP API Top-10 Gauntlet**: Live SQLi (`' OR 1=1; DROP TABLE account; --`), mass-assignment privilege escalation (`"kyc_status": "APPROVED"`), and horizontal BOLA across wallets, SSE streams, and `/blobs/upload/{id}` chunk hijacking.
> 3. **3-Variant Cross-Session `x-hw-pfs-session` Signature Transplant Matrix**: All 3 replay permutations rejected (`401`).
> 4. **Zero-Downtime Online DEK Rotation + Cold Node Restart**: Live `M`-of-`N` re-encryption of `.hwd`, `redo.wal`, `dag.wal`, **and** `BlobVault` `.chk` files (`old_dek` immediately invalidated).
> 5. **Slowloris Stalled-TLS Flood + Malicious Actor `/blobs` Quota Exhaustion (`429`)**: Zero noisy-neighbor starvation for honest users or the Priority Admin Lane.

---

## Radical Developer Simplicity + Raw Rust Speed (Zero Corners Cut)

Instead of maintaining separate SQL DDL files, ORM models, REST controllers, OpenAPI specs, DTO validators, and WebSocket fan-out workers, you write **one declarative `.hws` schema**—and Heartwood delivers **higher throughput and lower latency than unencrypted crash-only database clusters**:

<p align="center">
  <img src="docs/assets/performance-and-hws.svg" alt="One .hws Schema File and Verified Multi-Node Cluster Benchmarks" width="100%"/>
</p>

---

## Quick Start: Verify Everything Locally in 60 Seconds

### 1. Run the 5-Node Live Red-Team Gauntlet, Elastic Autoscaling, ACME Wildcard/P2C LB, Multi-App Virtual Hosting, Side-App SDK Lockdown & Full 58-Test Rust Suite
```bash
cargo test -p heartwood --test red_team_attack_gauntlet -- --nocapture --test-threads=1
cargo test -p heartwood --test elastic_autoscale_and_standby_agent -- --nocapture --test-threads=1
cargo test -p heartwood --test acme_wildcard_tls_and_p2c_lb -- --nocapture --test-threads=1
cargo test -p heartwood --test multi_app_virtual_hosting_and_static_web -- --nocapture --test-threads=1
cargo test -p heartwood --test service_sdk_and_sideapp_lockdown -- --nocapture --test-threads=1
cargo test --workspace -- --test-threads=1
```

### 2. Run the 8-Phase 5-Node `Mysticeti-BFT` Byzantine & 7-Year WORM Chaos Harness
Simulates 40-worker hot-wallet `LEDGER` contention (`0` aborts), `2.4 MiB` cross-node signed `Range` streaming, live double-signed `Ed25519` Byzantine equivocation slashing + hard node kill (`0 ms` RTO, `50/50` Zero-RPO changefeeds) + online Node 6 join, 7-year WORM compaction, and `AS OF LSN` reverse-delta database reconstruction:
```bash
cargo run --release -p hwood-cli -- verify --nodes 5
```

### 3. Launch an Interactive Local 5-Node BFT Cluster (Zero Docker / Zero K8s)
```bash
cargo run --release -p hwood-cli -- up --nodes 5 --base-http-port 18080
```

### 4. Run the 6-Platform Flutter UI + Pure-Rust `dart:ffi` Client Core Suite
```bash
cargo build -p heartwood-client-core -p reference-hws-showcase
cd apps/heartwood_flutter_app && flutter analyze && flutter test
```

### 5. Reproduce the Head-to-Head `--release` Cluster Benchmarks
```bash
cargo run --release -p bench-runner
```

---

## Documentation & Visual Wiki

- **[Heartwood Visual Product Wiki (`docs/wiki/Home.md`)](docs/wiki/Home.md)** — Ready-to-browse (and turnkey `heartwood.wiki.git`-publishable) visual chapters covering [Why Heartwood Replaces 16 Layers](docs/wiki/Why-Heartwood-Replaces-16-Layers.md), [Zero Downtime / Zero RTO / Zero RPO](docs/wiki/Zero-Downtime-Zero-RTO-Zero-RPO.md), [Bulletproof All-or-Nothing Security](docs/wiki/Bulletproof-All-Or-Nothing-Security.md), and [One `.hws` File & Benchmarks](docs/wiki/One-HWS-File-And-Benchmarks.md).
- **[Security Whitepaper & 54-Test Empirical Verification Dossier (`docs/SECURITY_AND_VERIFICATION.md`)](docs/SECURITY_AND_VERIFICATION.md)**
- **[Declarative `.hws` Schema & 6-Platform Client SDK Reference (`docs/HWS_SCHEMA_AND_CLIENT_SDK_REFERENCE.md`)](docs/HWS_SCHEMA_AND_CLIENT_SDK_REFERENCE.md)**
- **[5-Provider Bare-VM Production Genesis & Deployment Runbook (`docs/PRODUCTION_GENESIS_AND_DEPLOYMENT_RUNBOOK.md`)](docs/PRODUCTION_GENESIS_AND_DEPLOYMENT_RUNBOOK.md)**
