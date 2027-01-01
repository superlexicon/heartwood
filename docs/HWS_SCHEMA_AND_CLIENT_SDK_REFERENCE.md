# Heartwood `.hws` Schema & Client SDK Reference

**Version:** `v0.3.0`  
**Compiler & Runtime Sources:** `crates/heartwood-schema` • `crates/heartwood/src/hws_runtime.rs` • `crates/heartwood-client-core`  
**Complete Reference Schema:** `apps/reference-hws-showcase/schema/showcase.hws`

---

## 1. Overview: Single Source of Truth from Disk to Client

A Heartwood Schema (`.hws`) file eliminates the policy split-brain between SQL DDL, API request/response validation, RBAC rules, zero-knowledge `@e2ee` column encryption, and realtime SSE subscriptions. From a single `.hws` file, `HwsCompiledSchema::compile(...)` deterministically generates:

1. **Foreign-Key-Ordered Normalized SQL DDL** (including `<principal>_keys` Dual-Key custody tables, `_stream_acks` durable cursors, `<table>_history` WORM companion tables, and `TIME SERIES` retention tables).
2. **Typed HTTP Endpoints (`GET`, `POST`, `PUT`, `DELETE`)** with strict mass-assignment rejection and type/range/length/email validation before consensus ingress.
3. **BFT Pass-Through `Ed25519` Execution** where clients never send SQL—only canonical signed JSON arguments that every BFT validator independently verifies and binds into its own immutable compiled SQL plan.
4. **`O(1)` Per-Principal Realtime SSE Streams (`/realtime/v1/{stream}`)** with normalized-to-document `projection` hydration and optional durable Proof-of-Delivery ACKs.
5. **Language-Agnostic SDK Manifest (`GET /schema/contract.json`)** describing every route, field constraint, `@e2ee` column AAD format, and signing domain.

---

## 2. `.hws` Language Grammar & Top-Level Declarations

Every `.hws` file begins with a versioned schema header followed by declarations in any order:

```text
schema <identifier> v<integer>;
```

### 2.1 Admin Roles (`role`)

Declares named operational RBAC roles and fine-grained permission strings (matched exactly or by `<namespace>:*` wildcard; active `"superadmin"` accounts automatically inherit `"*"`):

```text
role kyc_admin {
    permissions: [
        "kyc:read",
        "kyc:approve",
        "kyc:decrypt",
        "blobs:write",
        "ops:metrics"
    ]
}
```

### 2.2 Self-Custodial Principals (`principal`)

Declares the user/account table and automatically generates a companion `<principal>_keys` table supporting multi-device `Ed25519` keys (`key_role` in `{"device", "recovery"}`) and per-key wrapped `UserDataKey` (`wrapped_udk`) envelopes:

```text
principal Account {
    id: UUID @pk @default(uuid_v7),
    email: TEXT @unique @validate(email),
    display_name: TEXT @validate(len: 2..=64),
    auth_key: PUBKEY,
    tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
    private_vault_note: TEXT @e2ee,
    kyc_status: TEXT @default("PENDING"),
    reviewed_by: TEXT?,
    created_at: TIMESTAMP @default(hlc_now)
} with history(hot: 90d, archive: 7y immutable);
```

### 2.3 Mutable Entities (`entity`) & Append-Only Time Series (`timeseries`)

```text
entity Wallet {
    id: UUID @pk @default(uuid_v7),
    account_id: UUID @owner(Account.id) @index,
    label: TEXT @validate(len: 1..=48),
    memo: TEXT @e2ee,
    balance: LEDGER(min: 0) @default(0)
} with history;

timeseries AccountActivity {
    ts: TIMESTAMP @default(hlc_now),
    account_id: UUID @index,
    kind: TEXT,
    amount_cents: BIGINT
} retention: 30d;
```

- **`with history` / `with history(hot: 90d, archive: 7y immutable)`**: Automatically records every `INSERT`, `UPDATE`, and `DELETE` (with reversible `prev_fields` deltas) into `<entity>_history` and compacts expired hot rows into 7-year WORM-locked encrypted quorum chunks.
- **`timeseries ... retention: <Nd|Nh>`**: Compiles to an append-only `CREATE TIME SERIES TABLE` indexed on its timestamp column (`TIME_BUCKET` SQL aggregation supported; background consensus waves deterministically prune expired points).

### 2.4 Types, Nullability & `@` Field Attributes

Append `?` to any type (except `@pk`) to make it nullable (e.g., `reviewed_by: TEXT?`).

| `.hws` Type | Compiled SQL Type | Semantics & Safety Invariants |
| :--- | :--- | :--- |
| `UUID` | `UUID` | 128-bit UUID (`@default(uuid_v7)` time-ordered PKs recommended). |
| `TEXT` | `TEXT` | UTF-8 string; required type for string-encoded `@e2ee` envelopes. |
| `PUBKEY` | `TEXT` | 64-char hex 32-byte `Ed25519` public key; required once on `principal`. |
| `BIGINT` | `BIGINT` | Signed 64-bit integer (`i64`). |
| `COUNTER` | `COUNTER` | Algebraic `i64` counter (`CREDIT`/`DEBIT` only; blind `SET` banned). |
| `LEDGER(min: A, max: B)` | `LEDGER(MIN A, MAX B)` | 128-bit (`i128`) conflict-free balance; blind `SET` banned at compile time; bounds enforced atomically at wave commit. |
| `DOUBLE` | `DOUBLE` | IEEE-754 `f64` (non-financial metrics/telemetry). |
| `BOOL` | `BOOL` | Boolean (`true` / `false`). |
| `TIMESTAMP` | `TIMESTAMP` | Deterministic consensus Hybrid Logical Clock (HLC) ms (`@default(hlc_now)`). |
| `BYTES` | `BYTES` | Inline binary buffer (supports binary `@e2ee` magic envelopes). |
| `BLOB` | `BLOB` | Hybrid content-addressed binary (`<= 2 KiB` inline; `> 2 KiB` up to `16 MiB` via `BlobVault` `BlobManifestRef`). |
| `JSON` | `JSON` | Structured JSON value (`->`, `->>`, `JSON_EXTRACT`, `JSON_TEXT` supported). |
| `list<Projection>` | *(Response only)* | Typed projection array hydrated on `query:` endpoints. |

| Attribute | Target | Behavior |
| :--- | :--- | :--- |
| `@pk` | Entity/Principal field | Primary key of the B+Tree table. |
| `@default(uuid_v7 \| hlc_now \| <lit>)` | Table or request field | Deterministically materialized across all BFT validators. |
| `@unique` / `@index` | Table field | Secondary unique or non-unique B+Tree index. |
| `@ref(Entity.id)` | Table field | Foreign-key constraint (`FOREIGN KEY REFERENCES ...`). |
| `@owner(Principal.id)` | Entity field | Marks row ownership + FK for `O(1)` per-principal SSE routing. |
| `@redacted` | Table field | Stored in live table, masked as `NULL` in `<table>_history`, and **banned** at compile time from appearing in any `projection`. |
| `@internal` | Table field | Server-only column; **banned** at compile time from appearing in any `projection`. |
| `@e2ee` | `TEXT` / `BYTES` field | **Strict User-Only Zero-Knowledge E2EE:** Validator validates `hw_e2ee_v1:<nonce12>:<ct>` envelope structure; **neither validators nor superadmins can ever decrypt**. |
| `@e2ee(decrypt_by: [role1, ...])` | `TEXT` / `BYTES` field | **Compartmentalized Role-Escrowed E2EE:** Validator enforces `hw_e2ee_role_v1:<scope>:<epoch>:<nonce12>:<ct>` and requires matching `scope_grants` on registration. Authorized `1`-of-Admin decryption requires a consensus-audited `RequestDecryptionGrant`. |
| `@validate(email)` | `TEXT` field/param | Enforces valid email format before BFT ingress. |
| `@validate(len: A..=B)` | `TEXT` field/param | Enforces character length bounds `[A, B]`. |
| `@validate(range: A..=B)` | `BIGINT` / `LEDGER` | Enforces numeric bounds `[A, B]`. |

### 2.5 Projections (`projection`) & Realtime SSE Streams (`stream`)

Projections hydrate normalized SQL rows and `@ref`/`@owner` relations into nested JSON documents without `N+1` client round-trips, and drive `O(1)` per-user SSE channels:

```text
projection WalletRealtimeDoc on Wallet {
    id,
    label,
    memo,
    balance,
    owner: Account {
        id,
        email,
        display_name,
        kyc_status
    }
}

stream my_wallets -> WalletRealtimeDoc
    auth: principal
    ack: required
    where: Wallet.account_id == @principal.id;
```

### 2.6 Endpoints (`endpoint`: `query`, `atomic`, `handler`)

```text
endpoint POST "/api/v1/wallets/debit" {
    auth: principal                      // or `public`, `admin(role: "kyc_admin")`, `admin(perm: "kyc:approve")`
    request {
        wallet_id: UUID,
        amount: BIGINT @validate(range: 1..=10_000_000)
    }
    response {
        commit_lsn: BIGINT,
        new_balance: LEDGER
    }
    atomic {
        assert exists(SELECT 1 FROM Wallet WHERE id == @req.wallet_id AND account_id == @principal.id)
            else 403 "Not wallet owner";
        INSERT INTO AccountActivity (ts, account_id, kind, amount_cents)
            VALUES (:hlc_now, @principal.id, 'WALLET_DEBIT', @req.amount);
        UPDATE Wallet
            SET balance = DEBIT(balance, @req.amount)
            WHERE id == @req.wallet_id
            RETURNING balance AS new_balance;
    }
}
```

---

## 3. Wire Protocol: PFS Envelopes, Session-Bound `Ed25519` & Built-In Routes

### 3.1 Wire Headers Reference

| Header | Layer | Purpose |
| :--- | :--- | :--- |
| `x-hw-envelope-ticket` | PFS Envelope | Hex `SealedPfsTicketV2` wrapping session CEK to validator volatile 15m RAM `X25519` key(s). |
| `x-hw-envelope-nonce` | PFS Envelope | 12-byte hex nonce (`[4B random \| 8B monotonic_seq_le64]`) for non-empty encrypted bodies/responses. |
| `x-hw-envelope-auth` | PFS Envelope | `<nonce12_hex>:<tag16_hex>` authenticating `(session_id, method, path)` on empty-body `GET`/`POST` calls. |
| `x-hw-enc-query` | PFS Envelope | `<nonce12_hex>:<ciphertext_hex>` encrypting URL query parameters so proxies never log query PII. |
| `x-hw-envelope-sse` | PFS Envelope | Set to `v1` on encrypted SSE streams (`data: {"enc_v1":"<nonce12>:<ct>"}`). |
| `x-hw-pfs-session` | Auth Binding | Binds `x-hw-signature` (`HW_HWS_PFS_REQ_V1\0` / `HW_HWS_PFS_ADMIN_REQ_V1\0`) strictly to `ticket.session_id`. |
| `x-hw-principal-id` / `x-hw-key-id` | Principal Auth | Calling principal UUID and device/recovery `key_id`. |
| `x-hw-admin-id` | Admin Auth | Calling operational/superadmin `admin_id` (`auth: admin(...)` and `/admin/v1/*` operational routes). |
| `x-hw-nonce` / `x-hw-timestamp-ms` | Replay & Skew | Unique request nonce (single-use on reads/uploads; BFT-idempotent on mutations) + Unix ms (`+-300s`). |
| `x-hw-signature` | Signature | 128-char hex 64-byte `Ed25519` signature over the canonical `BLAKE3` request digest. |
| `x-hw-min-lsn` | Consistency | Causal Read-Your-Own-Writes watermark; trailing replicas await `applied_lsn >= min_lsn`. |
| `x-hw-pow-challenge` / `x-hw-pow-solution` | L7 Shield | Stateless `BLAKE3` micro-puzzle (`428 Precondition Required`) when onboarding from a `PenaltyBox` IP. |

### 3.2 Canonical Session-Bound `BLAKE3` Signing Digest

Length-prefixed (`lp(b) = (b.len() as u32).to_le_bytes() || b`) canonical digest (`crates/heartwood-schema/src/signing.rs`):

- **PFS-Bound Principal Request (`x-hw-pfs-session` present):**
  `BLAKE3("HW_HWS_PFS_REQ_V1\0" || lp(pfs_session_id) || lp("{METHOD} {PATH}") || lp(principal_id) || lp(key_id) || lp(nonce) || timestamp_ms.to_le_bytes() || lp(sign_bytes))`
- **PFS-Bound Operational Admin Request (`x-hw-pfs-session` present):**
  `BLAKE3("HW_HWS_PFS_ADMIN_REQ_V1\0" || lp(pfs_session_id) || lp("{METHOD} {PATH}") || lp(lowercase(admin_id)) || lp(nonce) || timestamp_ms.to_le_bytes() || lp(sign_bytes))`

### 3.3 Built-In Runtime Endpoints

- `POST /auth/v1/pki/handshake` & `GET /auth/v1/pki/node-ticket-key`
- `GET /auth/v1/e2ee/role-keys` & `POST /auth/v1/e2ee/grants`
- `POST /auth/v1/register`, `GET /auth/v1/keys`, `POST /auth/v1/keys/add`, `POST /auth/v1/keys/revoke`
- `GET /realtime/v1/{stream}` & `POST /realtime/v1/{stream}/ack`
- `POST /blobs`, `POST /blobs/upload/init`, `PUT /blobs/upload/{id}/{idx}`, `POST /blobs/upload/{id}/complete`, `GET /blobs/{blob_id}`

---

## 4. Multi-Platform Client SDK (`heartwood-client-core` + Flutter)

`crates/heartwood-client-core` compiles as a single shared pure-Rust library (`cdylib` + `staticlib` for macOS, iOS, Android, Linux, Windows via `dart:ffi` inside background `Isolate.run`, and `wasm32` inside a dedicated Web Worker on Web).

### C-ABI Exports (`crates/heartwood-client-core/src/ffi.rs`)

```c
char* hw_core_generate_key32_hex(void);
char* hw_core_invoke_json(const char* request_json_utf8);
void hw_core_free_string(char* ptr);
```

### Supported JSON RPC Actions (`crates/heartwood-client-core/src/client.rs`)

- **Cluster & Auth Custody:** `connect_cluster`, `register_account`, `login_with_vault`, `recover_with_backup_key`, `logout_session`
- **Multi-Device Key Management:** `list_device_keys`, `prepare_device_pairing`, `approve_device_pairing`, `revoke_device_key`
- **Profile, Wallets & Encrypted SSE:** `get_my_profile`, `update_vault_note`, `create_wallet`, `credit_wallet`, `debit_wallet`, `list_wallets`, `start_wallet_sse`, `poll_wallet_sse`, `ack_wallet_sse`, `stop_wallet_sse`
- **Authenticated `<= 16 MiB` Chunked Blobs:** `upload_chunked_blob`
- **Operational `1`-of-Admin & `2`-of-`3` Superadmin Governance:** `admin_login`, `admin_kyc_queue`, `admin_kyc_approve`, `admin_decrypt_account_scope`, `admin_decryption_audit`, `admin_metrics`, `admin_emergency_freeze`, `superadmin_unfreeze_2of3`, `superadmin_rollback_dry_run`, `superadmin_rollback_execute_2of3`
