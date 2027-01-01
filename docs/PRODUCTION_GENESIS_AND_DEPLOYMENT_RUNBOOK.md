# Heartwood 5-Provider Production Genesis & Deployment Runbook

**Version:** `v0.3.0` (`SecurityProfile::AllOrNothing`)  
**CLI & Governance Sources:** `deploy/hwood-cli/src/main.rs` • `crates/heartwood/src/genesis.rs` • `crates/heartwood/src/security.rs`

---

## 1. Production Topology & Strict Two-Port Firewall Posture

A minimum production Heartwood cluster deploys **`5` validators across `5` independent cloud/bare-metal providers** (`Q = 4, f = 1`), or **`7` validators across `7` providers** (`Q = 5, f = 2`). Under `SecurityProfile::AllOrNothing`, Heartwood refuses to boot if more than `f` validators share a `failure_domain`.

### Mandatory Host Firewall Rules (`nftables` / Cloud Security Groups)

| Port | Protocol | Exposure | Traffic Carried |
| :--- | :--- | :--- | :--- |
| `18080` (`--http-port`) | TCP (TLS 1.3 `h2` + `http/1.1`) | Public Internet **or** restricted to CDN IP ranges (`trusted_proxy_cidrs`) | Unified Single Port: PFS handshake, `.hws` API, encrypted SSE, authenticated `<= 16 MiB` `/blobs`, and signed `1`-of-Admin / `M`-of-`N` Superadmin routes (Priority Admin Lane). |
| `19080` (`--mesh-port`) | TCP (SPIFFE mTLS 1.3 gRPC) | **STRICTLY PRIVATE** (allowlist only the `N - 1` sibling validator static IPs / WireGuard mesh IPs) | `Mysticeti-BFT` `Ed25519` causal DAG gossip, `(f + 1)` snapshot fast-forward, and `BLAKE3`-verified `BlobVault` replica sync. |
| All other ports | TCP / UDP | **DROP** (SSH `22` via out-of-band bastion/tailnet only) | Zero Redis, Postgres, RabbitMQ, or S3 ports exist. |

> **Spoof-Proof `X-Forwarded-For`:** Never add `0.0.0.0/0` to `.trusted_proxy_cidrs(...)`. Leave `trusted_proxy_cidrs` **empty** when clients connect directly to validator HTTPS endpoints (direct peer socket IP is used), or restrict it strictly to your verified CloudFront / Cloudflare origin-egress CIDRs.

---

## 2. Air-Gapped `M`-of-`N` Superadmin Genesis Ceremony

In `AllOrNothing` mode, single-superadmin clusters are structurally illegal (`N >= 2` and `2 <= M <= N`). Recommended baseline: **`N = 3` superadmins with `M = 2` threshold** (or `N = 5, M = 3`).

### Step 2.1 — Each Superadmin Generates Their Offline Key & Signs Proof-of-Possession (PoP)

On **each** superadmin's air-gapped workstation (keys never leave each operator's hardware):

```bash
hwood superadmin-sign-pop \
  --key-file ./alice_superadmin.key \
  --platform heartwood-prod \
  --label superadmin-1
# Outputs: superadmin-1:<64-hex-ed25519-pubkey>:<128-hex-pop-sig>
```

### Step 2.2 — Seal `cluster_genesis.json` & Per-Node Isolated Key Material

```bash
hwood init \
  --platform heartwood-prod \
  --nodes 5 \
  --superadmins 3 \
  --rollback-threshold 2 \
  --require-pop \
  --superadmin-key "superadmin-1:<ALICE_PUB_HEX>:<ALICE_POP_SIG_HEX>" \
  --superadmin-key "superadmin-2:<BOB_PUB_HEX>:<BOB_POP_SIG_HEX>" \
  --superadmin-key "superadmin-3:<CAROL_PUB_HEX>:<CAROL_POP_SIG_HEX>" \
  --provider aws \
  --provider gcp \
  --provider azure \
  --provider hetzner \
  --provider oci \
  --http-port 18080 \
  --mesh-port 19080 \
  --cors-origin "https://app.yourdomain.com" \
  --rate-limit-rps 500 \
  --sync-wal \
  --require-signed-blob-urls \
  --schema-hws ./schema/app.hws \
  --out-dir ./genesis-bundle
```

### Step 2.3 — Least-Privilege Artifact Distribution Per Validator

**Never copy all node keys onto every server.** Distribute strictly isolated `0600` credentials to each validator `i` (`1..=5`):

| Generated File | Copy To | Sensitivity & Purpose |
| :--- | :--- | :--- |
| `cluster_genesis.json` & `cluster_roster.json` | All 5 validators + client build pipeline | **Public / Tamper-Evident (`genesis_blake3_hex`)**: Pins validator `Ed25519` roster and `M`-of-`N` superadmin `Ed25519` public keys. |
| `ca.pem` | All 5 validators + client bundle | **Public Root CA**: Anchors SPIFFE mTLS peer verification and HTTPS TLS 1.3 pinning. |
| `node_<i>.crt` & `node_<i>.key` | **Validator `i` ONLY** (`0600`) | SPIFFE X.509 certificate (`spiffe://heartwood-prod/node/<i>`) & TLS private key. |
| `node_<i>_ed25519.key` | **Validator `i` ONLY** (`0600`) | Validator `i`'s isolated `Mysticeti-BFT` DAG & PFS handshake signing key. |
| `node_<i>_disk.key` | **Validator `i` KMS/RAM tmpfs ONLY** (`0600`) | Validator `i`'s isolated 32-byte `ChaCha20-Poly1305` DEK for `.hwd`, `redo.wal`, `checkpoint.manifest`, `dag.wal`, and `BlobVault` `.chk` files. |

---

## 3. Post-Boot RBAC & `@e2ee(decrypt_by)` Role Key Escrow Ceremony

1. **Provision `superadmin` Role Key (`key_epoch = 1`):** Generate `superadmin_role_secret` offline, wrap to each superadmin's `X25519` pubkey (`seal_role_secret_for_admin`), co-sign `UpsertAdminRoleCert` (`>= M` approvals), and `POST /admin/v1/rbac/roles/upsert`.
2. **Provision Operational Roles (`kyc_admin`, `support_admin`):** Generate `kyc_role_secret` offline, wrap for `superadmin` role (`seal_subrole_secret_for_superadmin_role`), co-sign `UpsertAdminRoleCert`, and `POST /admin/v1/rbac/roles/upsert`. Clients automatically verify the stored `M`-of-`N` `role_cert` on `GET /auth/v1/e2ee/role-keys` before sealing user `ScopeDataKey`s.
3. **Onboard Velocity-Capped Operational Sub-Admins:** Sub-admin generates local `Ed25519` + `X25519` keys and signs `canonical_admin_account_pop_bytes`; superadmins set `max_decrypt_grants_per_min` (e.g., `15`), co-sign `UpsertAdminAccountCert`, and `POST /admin/v1/rbac/admins/upsert`.

---

## 4. Zero-Downtime Rolling Upgrades & Schema Migrations

1. **Expand Phase (Additive `.hws` / `.sql` Migration):** Restart 1 validator at a time, waiting for `GET /readyz` (`{"ready": true, "bft_active": true}`). Each node catches up to linearizable quorum LSN and applies new `_schema_migrations` entries once via deterministic BFT idempotency keys.
2. **Contract Phase (`DROP TABLE` / `DROP COLUMN`):** Requires `M`-of-`N` co-signed `DestructiveDdlCert` submitted to `POST /admin/v1/ddl/execute`.

---

## 5. Day-2 Operations, Active Incident Response & Zero-RPO Recovery

- **Signed Observability:** `GET /metrics` (`ops:metrics`) & `GET /cluster/status` (`ops:status`). Alert immediately if `heartwood_bft_quarantined_validators > 0` or `heartwood_storage_encrypted_at_rest != 1`.
- **Preemptive L7 Threat Shield:** `GET /admin/v1/security/threats`, `POST /admin/v1/security/threats/ban`, `POST /admin/v1/security/threats/unban`.
- **Emergency Containment:** `1`-of-Admin `POST /admin/v1/accounts/freeze` (`freeze: true`); `M`-of-`N` superadmin `freeze: false` or `POST /admin/v1/rbac/admins/revoke`.
- **Online DEK Rotation:** `M`-of-`N` `RotateNodeDekCert` submitted to `POST /admin/v1/storage/rotate-dek` on each target validator.
- **Live `0`-RPO Compensating Rollback:** `POST /admin/v1/rollback/dry-run` followed by `M`-of-`N` `RollbackCert` on `POST /admin/v1/rollback/execute` (restores live state to `target_lsn` while preserving WORM `<table>_history`).
- **Offline Forensic Point-in-Time Reconstruction & Merkle Backups:**
  ```bash
  hwood export-as-of --data-dir /var/lib/heartwood/node-1 --lsn 4200 --disk-key-hex <DEK> --out ./forensic-snap
  hwood backup create --data-dir /var/lib/heartwood/node-1 --disk-key-hex <DEK> --out ./backup
  hwood backup verify --backup-dir ./backup
  ```

---

## 6. Quorum-Certified Elastic Autoscaling (`5`-Node Core Floor + Dormant `hwood standby-agent`)

Heartwood scales out horizontally above its **immutable 5-node Core Validator floor** (`Nodes 1..=5`, $Q = 4, f = 1$) without placing a single cloud-provider control-plane API key (`AWS_SECRET_ACCESS_KEY`, GCP service accounts, Kubernetes tokens) on any validator:

1. **Persisted Realtime Load Telemetry (`SPACE_NODE_TELEMETRY`) & Byzantine-Safe `(f + 1)` Trimmed-Median Hysteresis:**
   - Every node records live `rps`, `active_sse_streams`, `pfs_handshakes_per_sec`, `inflight_requests`, and `load_pct` into `SPACE_NODE_TELEMETRY` (auto-pruned by TTL and a hard `2,048`-row cap).
   - Core Validators evaluate the `(f + 1)` **trimmed median** (dropping top `f` and bottom `f` outliers across `>= 2f + 1` Core Validators), so `1` compromised validator spoofing `100%` load cannot trigger a fake billing-DoS scale-up and spoofing `0%` load cannot block a real scale-up.
2. **Zero-Secret Dormant Standby Hosts (`hwood standby-agent`):**
   - Pre-provisioned standby Linux VMs run `hwood standby-agent` (`systemd` service, `< 5 MB` idle RAM, **zero customer data, zero Root CA private keys, zero disk DEKs at rest**):
     ```bash
     hwood standby-agent \
       --listen 0.0.0.0:19440 \
       --genesis /etc/heartwood/cluster_genesis.json \
       --ca-cert-pem /etc/heartwood/ca.pem \
       --node-cert-pem /etc/heartwood/node_101.crt \
       --node-key-pem /etc/heartwood/node_101.key \
       --ed25519-key-file /etc/heartwood/node_101_ed25519.key \
       --work-dir /var/lib/heartwood/standby-work
     ```
   - `hwood standby-agent` wakes a non-voting `NodeRole::ElasticReplica` (using an ephemeral `mlock` RAM-only 32-byte DEK) **only** upon verifying an `AutoscaleLeaseCert` signed by `>= Q` (`4` of `5`) distinct Core Validators with a strictly increasing `lease_epoch`.
   - Awakened Elastic Edge-Replicas stream `(f + 1)`-verified CoW MVCC snapshots and committed DAG waves, serve local `~1.5 µs` `.hws` reads, TLS 1.3 + `X25519` PFS handshakes, `BLAKE3` PoW DDoS filtering, encrypted `SSE` streams, and `/blobs` downloads directly, and forward pre-verified client-signed mutations over SPIFFE mTLS (`ForwardClientWrite`) into the 5-node BFT core.
3. **Graceful Drain to the 5-Node Floor & Zero-Overwrite Disk Wipe:**
   - When load drops below `scale_down_threshold_pct` past `scale_down_cooldown_ms`, a `4-of-5` `DrainAndWipeElasticReplica` lease drains active requests/SSE streams (clients reconnect seamlessly via `_stream_acks` with `RPO = 0, RTO = 0`), volatile-wipes the RAM DEK, overwrites every scratch file with zeros (`sync_all`), and unlinks the directory—while **never** scaling below the `5`-node Core Validator floor.
   - Inspect live telemetry & lease state via signed `GET /admin/v1/autoscale/status` (`ops:metrics`), and let `heartwood-client-core` (`"refresh_cluster_endpoints"` / `GET /auth/v1/cluster/endpoints`) verify `4-of-5` `AutoscaleLeaseCert`s offline to balance traffic across `5 + K` nodes.

