//! High-Level Pure-Rust Heartwood Client & Admin Core (`HeartwoodClientCore`).
//!
//! Implements all 8 reference patterns for Flutter (Desktop, Mobile, and Web):
//! 1. Multi-node PFS (`X25519` + `Ed25519` + `ChaCha20-Poly1305`) handshake & failover
//! 2. Self-custodial Dual-Key (`device` + `recovery`) registration with `@e2ee(decrypt_by)` & bare `@e2ee`
//! 3. Hardware-keystore-wrapped vault login & offline Paper-Recovery-Key restore
//! 4. Multi-device key pairing (`X25519`-wrapped `UDK`) & instant cross-node key revocation
//! 5. User-only `@e2ee` profile hydration & vault note updates
//! 6. Conflict-free `.hws` `LEDGER` wallet creation, `CREDIT`, `DEBIT`, and causal `x-hw-min-lsn` queries
//! 7. Live PFS-encrypted `SSE` change streams (`GET /realtime/v1/my_wallets`) + durable Proof-of-Delivery ACKs
//! 8. Chunked `<= 2 MiB` `/blobs` streaming, `1`-of-Admin KYC operations & audited `@e2ee` decryption,
//!    and `2`-of-`3` `superadmin` governance (`unfreeze` & point-in-time `RollbackToLsn`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use futures_util::StreamExt;
use crate::gov_types::{
    AccountFreezeCert, RollbackCert, RollbackMultisigPolicy, UpsertAdminRoleCert,
    verify_upsert_admin_role_cert,
};
use heartwood_schema::{
    HDR_PFS_SESSION_BIND, UDK_SEED_WRAP_PREFIX, UDK_X25519_WRAP_PREFIX, UserDataKey,
    canonical_admin_request_digest_with_pfs, canonical_dual_key_proof_bytes,
    canonical_request_digest, canonical_request_digest_with_pfs,
    decrypt_scoped_column_str_with_scope_key, derive_admin_x25519_keypair_from_seed,
    open_role_secret_as_admin, open_subrole_secret_with_superadmin_role,
    open_user_scope_grant_with_role_secret, pubkey_hex_from_seed, sign_digest_with_seed,
};
use parking_lot::Mutex;
use reqwest::Method;
use tokio::sync::oneshot;

use crate::pfs::{PfsClusterTransport, current_ms};

fn new_uuid_v7_str() -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        uuid::Uuid::now_v7().to_string()
    }
    #[cfg(target_arch = "wasm32")]
    {
        use ring::rand::{SecureRandom, SystemRandom};
        let ts_ms = current_ms();
        let mut b = [0u8; 16];
        let _ = SystemRandom::new().fill(&mut b[6..16]);
        let ts_be = ts_ms.to_be_bytes();
        b[0..6].copy_from_slice(&ts_be[2..8]);
        b[6] = (b[6] & 0x0F) | 0x70; // RFC 9562 version 7
        b[8] = (b[8] & 0x3F) | 0x80; // RFC 9562 variant 10xx
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}
use crate::vault::{
    ActiveSseSubscription, AdminVaultSession, DecryptedSseEventDto, SealedDeviceVaultPayload,
    UserVaultSession, ZeroizingSeed32, decode_recovery_backup_kit, encode_recovery_backup_kit,
    seal_device_vault, unseal_device_vault,
};

pub const MAX_CLIENT_BLOB_BYTES: usize = 16 * 1024 * 1024; // 16 MiB KYC document / selfie cap

#[derive(Default)]
pub struct HeartwoodClientCore {
    next_handle: AtomicU64,
    clusters: DashMap<u64, Arc<PfsClusterTransport>>,
    user_sessions: DashMap<u64, Arc<UserVaultSession>>,
    admin_sessions: DashMap<u64, Arc<AdminVaultSession>>,
}

impl HeartwoodClientCore {
    pub fn new() -> Self {
        heartwood_wal::harden_process_memory();
        Self {
            next_handle: AtomicU64::new(1),
            clusters: DashMap::new(),
            user_sessions: DashMap::new(),
            admin_sessions: DashMap::new(),
        }
    }

    fn alloc_handle(&self) -> u64 {
        self.next_handle.fetch_add(1, Ordering::Relaxed)
    }

    fn get_cluster(&self, cluster_handle: u64) -> Result<Arc<PfsClusterTransport>, String> {
        self.clusters
            .get(&cluster_handle)
            .map(|r| Arc::clone(r.value()))
            .ok_or_else(|| format!("Unknown cluster_handle {cluster_handle}"))
    }

    fn get_user(&self, session_handle: u64) -> Result<Arc<UserVaultSession>, String> {
        self.user_sessions
            .get(&session_handle)
            .map(|r| Arc::clone(r.value()))
            .ok_or_else(|| format!("Unknown or locked user session_handle {session_handle}"))
    }

    fn get_admin(&self, admin_handle: u64) -> Result<Arc<AdminVaultSession>, String> {
        self.admin_sessions
            .get(&admin_handle)
            .map(|r| Arc::clone(r.value()))
            .ok_or_else(|| format!("Unknown or locked admin_handle {admin_handle}"))
    }

    /// Unified JSON RPC dispatcher shared identically by Native C-ABI (`dart:ffi`) and Web (`wasm32`).
    pub async fn invoke_json(&self, req: serde_json::Value) -> serde_json::Value {
        let action = req
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match self.dispatch_action(&action, &req).await {
            Ok(data) => serde_json::json!({ "ok": true, "data": data }),
            Err(error) => serde_json::json!({ "ok": false, "error": error }),
        }
    }

    async fn dispatch_action(
        &self,
        action: &str,
        req: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        match action {
            // 1. Cluster PFS Connection
            "connect_cluster" => {
                let platform = req_str(req, "platform")?;
                let ca_pem = req.get("ca_pem").and_then(|v| v.as_str());
                let endpoints: Vec<String> = req
                    .get("endpoints")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "Missing 'endpoints' array".to_string())?
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                let mut roster = BTreeMap::new();
                if let Some(obj) = req.get("roster_pubkeys").and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        let nid: u64 = k
                            .parse()
                            .map_err(|_| format!("Invalid node_id '{k}' in roster_pubkeys"))?;
                        if let Some(pk) = v.as_str() {
                            roster.insert(nid, pk.to_string());
                        }
                    }
                }
                let pinned_sa_policy = parse_pinned_superadmin_policy(req)?;
                let vhost = req
                    .get("virtual_host_domain")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let target_app_id = req
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let mut dns_overrides = Vec::new();
                if let Some(dns_obj) = req.get("dns_overrides").and_then(|v| v.as_object()) {
                    for (host, ip_val) in dns_obj {
                        if let Some(ip_str) = ip_val.as_str() {
                            let ip: std::net::IpAddr = ip_str.parse().map_err(|_| {
                                format!("Invalid IP '{ip_str}' for dns_overrides['{host}']")
                            })?;
                            dns_overrides.push((host.clone(), ip));
                        }
                    }
                }
                let transport = PfsClusterTransport::connect_with_app_options(
                    platform.clone(),
                    ca_pem,
                    endpoints.clone(),
                    roster,
                    pinned_sa_policy,
                    vhost,
                    target_app_id,
                    &dns_overrides,
                )
                .await?;
                let sess = transport.current_session();
                let h = self.alloc_handle();
                self.clusters.insert(h, transport);
                Ok(serde_json::json!({
                    "cluster_handle": h,
                    "platform": platform,
                    "pfs_session_id": sess.session_id,
                    "handshake_node_id": sess.handshake_node_id,
                    "expires_at_ms": sess.expires_at_ms,
                    "endpoint_count": endpoints.len(),
                }))
            }

            // 1b. Offline 4-of-5 Quorum-Verified Elastic Endpoint Discovery
            "refresh_cluster_endpoints" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let resp = cluster
                    .request_json(Method::GET, "/auth/v1/cluster/endpoints", None, &[], None)
                    .await?;
                let active_endpoints = cluster.sync_verified_elastic_endpoints(&resp)?;
                let core_count = cluster.endpoints.len();
                let elastic_count = active_endpoints.len().saturating_sub(core_count);
                Ok(serde_json::json!({
                    "topology_epoch": cluster.known_topology_epoch(),
                    "core_endpoint_count": core_count,
                    "elastic_endpoint_count": elastic_count,
                    "active_endpoints": active_endpoints,
                    "endpoint_telemetry": cluster.endpoint_telemetry_snapshot(),
                    "draining_replica_ids": resp.get("draining_replica_ids").cloned().unwrap_or(serde_json::json!([])),
                }))
            }

            // 1c. Inspect Live Client-Side Power-of-Two-Choices Load Balancer Telemetry (Zero RPCs!)
            "cluster_lb_stats" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let active_endpoints = cluster.active_endpoints();
                let core_count = cluster.endpoints.len();
                Ok(serde_json::json!({
                    "topology_epoch": cluster.known_topology_epoch(),
                    "core_endpoint_count": core_count,
                    "elastic_endpoint_count": active_endpoints.len().saturating_sub(core_count),
                    "active_endpoints": active_endpoints,
                    "endpoint_telemetry": cluster.endpoint_telemetry_snapshot(),
                }))
            }

            // 2. Self-Custodial Dual-Key Registration + Role-Escrowed & Bare @e2ee
            "register_account" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let email = req_str(req, "email")?;
                let display_name = req_str(req, "display_name")?;
                let tax_id = req_str(req, "tax_id")?;
                let private_vault_note = req_str(req, "private_vault_note")?;
                let device_key_id = opt_str(req, "device_key_id").unwrap_or_else(|| "primary-device".into());
                let recovery_key_id = opt_str(req, "recovery_key_id").unwrap_or_else(|| "paper-recovery".into());
                let wrapping_key_hex = req_str(req, "hardware_wrapping_key_hex")?;

                // Fetch active role X25519 public keys (`kyc_admin`) over PFS & verify M-of-N superadmin cert!
                let rk_resp = cluster
                    .request_json(Method::GET, "/auth/v1/e2ee/role-keys", None, &[], None)
                    .await?;
                let (kyc_epoch, kyc_pub_bytes) = verify_pinned_role_key_entry(
                    cluster.pinned_superadmin_policy.as_ref(),
                    &rk_resp,
                    "kyc_admin",
                )?;

                // Generate Dual-Key pair (`device` + `recovery`) & 32-byte `UserDataKey` inside Rust CSPRNG
                let account_uuid = new_uuid_v7_str();
                let account_id = account_uuid.to_string();
                let dev_seed = ZeroizingSeed32::generate()?;
                let rec_seed = ZeroizingSeed32::generate()?;
                let dev_pub_hex = pubkey_hex_from_seed(&dev_seed.0);
                let rec_pub_hex = pubkey_hex_from_seed(&rec_seed.0);

                let udk_seed = ZeroizingSeed32::generate()?;
                let udk = UserDataKey::from_bytes(*udk_seed.0);
                let dev_wrapped_udk = udk
                    .wrap_for_seed(&account_id, &device_key_id, &dev_seed.0)
                    .map_err(|e| e.to_string())?;
                let rec_wrapped_udk = udk
                    .wrap_for_seed(&account_id, &recovery_key_id, &rec_seed.0)
                    .map_err(|e| e.to_string())?;

                // Encrypt `tax_id` with compartmentalized `kyc_admin` ScopeDataKey, and `private_vault_note` with bare UDK!
                let enc_tax_id = udk
                    .encrypt_scoped_column_str(
                        "kyc_admin",
                        kyc_epoch,
                        &account_id,
                        "account",
                        "tax_id",
                        &tax_id,
                    )
                    .map_err(|e| e.to_string())?;
                let enc_vault_note = udk
                    .encrypt_column_str(&account_id, "account", "private_vault_note", &private_vault_note)
                    .map_err(|e| e.to_string())?;
                let kyc_scope_grant = udk
                    .seal_scope_grant_for_role(&account_id, "kyc_admin", kyc_epoch, &kyc_pub_bytes)
                    .map_err(|e| e.to_string())?;

                // Sign Dual-Key Proof-of-Possession
                let ts = current_ms();
                let nonce = format!("reg-{}", new_uuid_v7_str());
                let proof = canonical_dual_key_proof_bytes(
                    &account_id,
                    &device_key_id,
                    &dev_pub_hex,
                    &recovery_key_id,
                    &rec_pub_hex,
                );
                let (_, dev_sig) = sign_digest_with_seed(
                    &dev_seed.0,
                    &canonical_request_digest(
                        "POST /auth/v1/register",
                        &account_id,
                        &device_key_id,
                        &nonce,
                        ts,
                        &proof,
                    ),
                );
                let (_, rec_sig) = sign_digest_with_seed(
                    &rec_seed.0,
                    &canonical_request_digest(
                        "POST /auth/v1/register",
                        &account_id,
                        &recovery_key_id,
                        &nonce,
                        ts,
                        &proof,
                    ),
                );

                let reg_payload = serde_json::json!({
                    "principal_id": account_id,
                    "device_key_id": device_key_id,
                    "device_pubkey": dev_pub_hex,
                    "device_label": "Primary Device",
                    "device_wrapped_udk": dev_wrapped_udk,
                    "device_sig": hex::encode(dev_sig),
                    "recovery_key_id": recovery_key_id,
                    "recovery_pubkey": rec_pub_hex,
                    "recovery_label": "Offline Recovery Backup",
                    "recovery_wrapped_udk": rec_wrapped_udk,
                    "recovery_sig": hex::encode(rec_sig),
                    "scope_grants": {
                        "kyc_admin": {
                            "key_epoch": kyc_epoch,
                            "wrapped_scope_key": kyc_scope_grant
                        }
                    },
                    "nonce": nonce,
                    "timestamp_ms": ts,
                    "principal_fields": {
                        "email": email,
                        "display_name": display_name,
                        "tax_id": enc_tax_id,
                        "private_vault_note": enc_vault_note
                    }
                });
                let reg_resp = cluster
                    .request_json(Method::POST, "/auth/v1/register", None, &[], Some(&reg_payload))
                    .await?;
                let commit_lsn = reg_resp["commit_lsn"].as_u64().unwrap_or(0);

                // Seal local device vault under OS Hardware Keystore wrapping key & format one-time recovery kit
                let vault_payload = SealedDeviceVaultPayload {
                    platform: cluster.platform.clone(),
                    account_id: account_id.clone(),
                    email: email.clone(),
                    display_name: display_name.clone(),
                    key_id: device_key_id.clone(),
                    key_role: "device".to_string(),
                    device_seed_hex: hex::encode(&dev_seed.0),
                };
                let sealed_vault_blob = seal_device_vault(&wrapping_key_hex, &vault_payload)?;
                let recovery_backup_kit =
                    encode_recovery_backup_kit(&account_id, &recovery_key_id, &rec_seed.0);

                let sh = self.alloc_handle();
                self.user_sessions.insert(
                    sh,
                    Arc::new(UserVaultSession {
                        cluster,
                        account_id: account_id.clone(),
                        email,
                        display_name,
                        key_id: device_key_id.clone(),
                        key_role: "device".to_string(),
                        pubkey_hex: dev_pub_hex.clone(),
                        device_seed: dev_seed,
                        udk,
                        udk_raw_for_wipe: udk_seed,
                        sse: Mutex::new(None),
                    }),
                );

                Ok(serde_json::json!({
                    "session_handle": sh,
                    "account_id": account_id,
                    "device_key_id": device_key_id,
                    "device_pubkey_hex": dev_pub_hex,
                    "recovery_key_id": recovery_key_id,
                    "recovery_pubkey_hex": rec_pub_hex,
                    "sealed_vault_blob": sealed_vault_blob,
                    "recovery_backup_kit": recovery_backup_kit,
                    "commit_lsn": commit_lsn,
                    "served_by_endpoint": reg_resp["_served_by_endpoint"],
                }))
            }

            // 3a. Daily Login / Unlock using OS Hardware Keystore-Wrapped Vault
            "login_with_vault" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let wrapping_key_hex = req_str(req, "hardware_wrapping_key_hex")?;
                let sealed_vault_blob = req_str(req, "sealed_vault_blob")?;
                let unsealed =
                    unseal_device_vault(&cluster.platform, &wrapping_key_hex, &sealed_vault_blob)?;
                let dev_seed = ZeroizingSeed32::from_hex(&unsealed.device_seed_hex)?;
                let pubkey_hex = pubkey_hex_from_seed(&dev_seed.0);

                // Cryptographically authenticate against cluster via PFS-session-bound signed `GET /auth/v1/keys`
                let signer = make_user_pfs_signer(
                    "GET /auth/v1/keys",
                    &unsealed.account_id,
                    &unsealed.key_id,
                    &dev_seed.0,
                    b"",
                );
                let keys_resp = cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/auth/v1/keys",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await?;
                let key_rows = keys_resp["keys"]
                    .as_array()
                    .ok_or_else(|| "Malformed /auth/v1/keys response".to_string())?;
                let my_row = key_rows
                    .iter()
                    .find(|r| r["key_id"].as_str() == Some(unsealed.key_id.as_str()))
                    .ok_or_else(|| format!("Key '{}' not found on account", unsealed.key_id))?;
                if my_row["revoked_at"].as_i64().unwrap_or(0) > 0 {
                    return Err(format!("Device key '{}' has been revoked", unsealed.key_id));
                }
                let wrapped_udk = my_row["wrapped_udk"]
                    .as_str()
                    .ok_or_else(|| "Missing wrapped_udk on key record".to_string())?;
                let udk = unwrap_udk_auto(
                    &unsealed.account_id,
                    &unsealed.key_id,
                    &dev_seed.0,
                    wrapped_udk,
                )?;
                let udk_raw = ZeroizingSeed32::from_array(*udk.as_bytes());

                let session = Arc::new(UserVaultSession {
                    cluster,
                    account_id: unsealed.account_id.clone(),
                    email: unsealed.email.clone(),
                    display_name: unsealed.display_name.clone(),
                    key_id: unsealed.key_id.clone(),
                    key_role: unsealed.key_role.clone(),
                    pubkey_hex: pubkey_hex.clone(),
                    device_seed: dev_seed,
                    udk,
                    udk_raw_for_wipe: udk_raw,
                    sse: Mutex::new(None),
                });
                let profile = fetch_decrypted_profile(&session).await?;
                let sh = self.alloc_handle();
                self.user_sessions.insert(sh, session);

                Ok(serde_json::json!({
                    "session_handle": sh,
                    "account_id": unsealed.account_id,
                    "key_id": unsealed.key_id,
                    "pubkey_hex": pubkey_hex,
                    "profile": profile,
                    "keys": key_rows,
                    "applied_lsn": keys_resp["applied_lsn"],
                }))
            }

            // 3b. Self-Custodial Account Recovery using Offline Paper Recovery Kit (Zero SMS/Email!)
            "recover_with_backup_key" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let recovery_kit = req_str(req, "recovery_backup_kit")?;
                let new_device_key_id =
                    opt_str(req, "new_device_key_id").unwrap_or_else(|| "recovered-device".into());
                let revoke_old_key_id = opt_str(req, "revoke_old_key_id");
                let wrapping_key_hex = req_str(req, "hardware_wrapping_key_hex")?;

                let (account_id, rec_key_id, rec_seed) = decode_recovery_backup_kit(&recovery_kit)?;
                let keys_signer = make_user_pfs_signer(
                    "GET /auth/v1/keys",
                    &account_id,
                    &rec_key_id,
                    &rec_seed.0,
                    b"",
                );
                let keys_resp = cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/auth/v1/keys",
                        None,
                        &[],
                        Some(&keys_signer),
                        None,
                    )
                    .await?;
                let rec_row = keys_resp["keys"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|r| r["key_id"].as_str() == Some(rec_key_id.as_str())))
                    .ok_or_else(|| "Recovery key record not found".to_string())?;
                let wrapped_udk = rec_row["wrapped_udk"]
                    .as_str()
                    .ok_or_else(|| "Recovery key missing wrapped_udk".to_string())?;
                let udk = unwrap_udk_auto(&account_id, &rec_key_id, &rec_seed.0, wrapped_udk)?;

                // Mint brand-new device keypair & wrap UDK for it
                let new_dev_seed = ZeroizingSeed32::generate()?;
                let new_dev_pub = pubkey_hex_from_seed(&new_dev_seed.0);
                let new_dev_wrapped_udk = udk
                    .wrap_for_seed(&account_id, &new_device_key_id, &new_dev_seed.0)
                    .map_err(|e| e.to_string())?;

                let add_nonce = format!("rec-add-{}", new_uuid_v7_str());
                let add_ts = current_ms();
                let (_, new_pop_sig) = sign_digest_with_seed(
                    &new_dev_seed.0,
                    &canonical_request_digest(
                        "POST /auth/v1/keys/add",
                        &account_id,
                        &new_device_key_id,
                        &add_nonce,
                        add_ts,
                        new_dev_pub.as_bytes(),
                    ),
                );
                let add_body = serde_json::json!({
                    "new_key_id": new_device_key_id,
                    "new_pubkey": new_dev_pub,
                    "key_role": "device",
                    "label": "Recovered Replacement Device",
                    "new_key_sig": hex::encode(new_pop_sig),
                    "wrapped_udk": new_dev_wrapped_udk,
                });
                let add_bytes = serde_json::to_vec(&add_body).map_err(|e| e.to_string())?;
                let add_signer = make_user_pfs_signer_fixed(
                    "POST /auth/v1/keys/add",
                    &account_id,
                    &rec_key_id,
                    &add_nonce,
                    add_ts,
                    &rec_seed.0,
                    &add_bytes,
                );
                cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/auth/v1/keys/add",
                        None,
                        &[],
                        Some(&add_signer),
                        Some(&add_body),
                    )
                    .await?;

                // Optionally revoke compromised/lost old device key in the same flow!
                if let Some(old_kid) = revoke_old_key_id.as_deref().filter(|s| !s.is_empty()) {
                    let rev_body = serde_json::json!({ "revoke_key_id": old_kid });
                    let rev_bytes = serde_json::to_vec(&rev_body).map_err(|e| e.to_string())?;
                    let rev_signer = make_user_pfs_signer(
                        "POST /auth/v1/keys/revoke",
                        &account_id,
                        &rec_key_id,
                        &rec_seed.0,
                        &rev_bytes,
                    );
                    cluster
                        .request_json_with_signer(
                            Method::POST,
                            "/auth/v1/keys/revoke",
                            None,
                            &[],
                            Some(&rev_signer),
                            Some(&rev_body),
                        )
                        .await?;
                }

                let udk_raw = ZeroizingSeed32::from_array(*udk.as_bytes());
                let temp_session = Arc::new(UserVaultSession {
                    cluster: Arc::clone(&cluster),
                    account_id: account_id.clone(),
                    email: String::new(),
                    display_name: String::new(),
                    key_id: new_device_key_id.clone(),
                    key_role: "device".to_string(),
                    pubkey_hex: new_dev_pub.clone(),
                    device_seed: new_dev_seed.clone(),
                    udk: udk.clone(),
                    udk_raw_for_wipe: udk_raw.clone(),
                    sse: Mutex::new(None),
                });
                let profile = fetch_decrypted_profile(&temp_session).await?;
                let email = profile["email"].as_str().unwrap_or("").to_string();
                let display_name = profile["display_name"].as_str().unwrap_or("").to_string();

                let sealed_vault_blob = seal_device_vault(
                    &wrapping_key_hex,
                    &SealedDeviceVaultPayload {
                        platform: cluster.platform.clone(),
                        account_id: account_id.clone(),
                        email: email.clone(),
                        display_name: display_name.clone(),
                        key_id: new_device_key_id.clone(),
                        key_role: "device".to_string(),
                        device_seed_hex: hex::encode(&new_dev_seed.0),
                    },
                )?;

                let sh = self.alloc_handle();
                self.user_sessions.insert(
                    sh,
                    Arc::new(UserVaultSession {
                        cluster,
                        account_id: account_id.clone(),
                        email,
                        display_name,
                        key_id: new_device_key_id.clone(),
                        key_role: "device".to_string(),
                        pubkey_hex: new_dev_pub.clone(),
                        device_seed: new_dev_seed,
                        udk,
                        udk_raw_for_wipe: udk_raw,
                        sse: Mutex::new(None),
                    }),
                );

                Ok(serde_json::json!({
                    "session_handle": sh,
                    "account_id": account_id,
                    "new_device_key_id": new_device_key_id,
                    "new_device_pubkey_hex": new_dev_pub,
                    "revoked_old_key_id": revoke_old_key_id,
                    "sealed_vault_blob": sealed_vault_blob,
                    "profile": profile,
                }))
            }

            // 3c. Lock / Logout & Zeroize Keys
            "logout_session" => {
                let sh = req_u64(req, "session_handle")?;
                let existed = self.user_sessions.remove(&sh).is_some()
                    || self.admin_sessions.remove(&sh).is_some();
                Ok(serde_json::json!({ "logged_out": existed }))
            }

            // 4. Multi-Device Key Pairing (`X25519`-sealed UDK) & Instant Key Revocation
            "list_device_keys" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let signer = make_user_pfs_signer(
                    "GET /auth/v1/keys",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    b"",
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/auth/v1/keys",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await
            }

            "prepare_device_pairing" => {
                let platform = req_str(req, "platform")?;
                let account_id = req_str(req, "account_id")?;
                let new_key_id = req_str(req, "new_key_id")?;
                let wrapping_key_hex = req_str(req, "hardware_wrapping_key_hex")?;

                let seed = ZeroizingSeed32::generate()?;
                let ed_pub_hex = pubkey_hex_from_seed(&seed.0);
                let (_, x_pub) = derive_admin_x25519_keypair_from_seed(&seed.0);
                let x_pub_hex = hex::encode(x_pub);
                let sealed_vault_blob = seal_device_vault(
                    &wrapping_key_hex,
                    &SealedDeviceVaultPayload {
                        platform,
                        account_id,
                        email: String::new(),
                        display_name: String::new(),
                        key_id: new_key_id.clone(),
                        key_role: "device".to_string(),
                        device_seed_hex: hex::encode(&seed.0),
                    },
                )?;
                Ok(serde_json::json!({
                    "new_key_id": new_key_id,
                    "new_ed25519_pubkey_hex": ed_pub_hex,
                    "new_x25519_pubkey_hex": x_pub_hex,
                    "pending_sealed_vault_blob": sealed_vault_blob,
                }))
            }

            "approve_device_pairing" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let new_key_id = req_str(req, "new_key_id")?;
                let new_ed_pub_hex = req_str(req, "new_ed25519_pubkey_hex")?;
                let new_x_pub_hex = req_str(req, "new_x25519_pubkey_hex")?;
                let label = opt_str(req, "label").unwrap_or_else(|| "Secondary Paired Device".into());

                let x_pub_bytes: [u8; 32] = hex::decode(new_x_pub_hex.trim())
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "new_x25519_pubkey_hex must be 32 bytes".to_string())?;
                let wrapped_udk = sess
                    .udk
                    .seal_for_device_x25519(&sess.account_id, &new_key_id, &x_pub_bytes)
                    .map_err(|e| e.to_string())?;

                let body = serde_json::json!({
                    "new_key_id": new_key_id,
                    "new_pubkey": new_ed_pub_hex,
                    "key_role": "device",
                    "label": label,
                    "wrapped_udk": wrapped_udk,
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    "POST /auth/v1/keys/add",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/auth/v1/keys/add",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            "revoke_device_key" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let revoke_key_id = req_str(req, "revoke_key_id")?;
                let body = serde_json::json!({ "revoke_key_id": revoke_key_id });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    "POST /auth/v1/keys/revoke",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/auth/v1/keys/revoke",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            // 5. User-Only @e2ee Profile & Vault Note Update
            "get_my_profile" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                fetch_decrypted_profile(&sess).await
            }

            "update_vault_note" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let new_note = req_str(req, "private_vault_note")?;
                let enc_note = sess
                    .udk
                    .encrypt_column_str(&sess.account_id, "account", "private_vault_note", &new_note)
                    .map_err(|e| e.to_string())?;
                let body = serde_json::json!({ "private_vault_note": enc_note });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    "PUT /api/v1/account/vault-note",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::PUT,
                        "/api/v1/account/vault-note",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            // 6. Conflict-Free LEDGER Wallets + Encrypted @e2ee Memo
            "create_wallet" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let wallet_id = opt_str(req, "wallet_id")
                    .unwrap_or_else(new_uuid_v7_str);
                let label = req_str(req, "label")?;
                let memo = req_str(req, "memo")?;
                let initial_balance = req
                    .get("initial_balance")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let enc_memo = sess
                    .udk
                    .encrypt_column_str(&sess.account_id, "wallet", "memo", &memo)
                    .map_err(|e| e.to_string())?;
                let body = serde_json::json!({
                    "wallet_id": wallet_id,
                    "label": label,
                    "memo": enc_memo,
                    "initial_balance": initial_balance,
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    "POST /api/v1/wallets/create",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                let mut resp = sess
                    .cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/api/v1/wallets/create",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await?;
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("wallet_id".into(), serde_json::Value::String(wallet_id));
                }
                Ok(resp)
            }

            "credit_wallet" | "debit_wallet" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let wallet_id = req_str(req, "wallet_id")?;
                let amount = req_i64(req, "amount")?;
                let path = if action == "credit_wallet" {
                    "/api/v1/wallets/credit"
                } else {
                    "/api/v1/wallets/debit"
                };
                let ep_id = format!("POST {path}");
                let body = serde_json::json!({
                    "wallet_id": wallet_id,
                    "amount": amount,
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    &ep_id,
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::POST,
                        path,
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            "list_wallets" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let signer = make_user_pfs_signer(
                    "GET /api/v1/wallets",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    b"",
                );
                let mut resp = sess
                    .cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/api/v1/wallets",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await?;
                if let Some(items) = resp.get_mut("items").and_then(|v| v.as_array_mut()) {
                    for doc in items {
                        decrypt_wallet_doc(&sess.udk, &sess.account_id, doc);
                    }
                }
                Ok(resp)
            }

            // 7. Encrypted PFS Realtime SSE Stream (`GET /realtime/v1/my_wallets`) + Durable Ack
            "start_wallet_sse" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let last_event_id = req.get("last_event_id").and_then(|v| v.as_u64());
                let path = "/realtime/v1/my_wallets";
                let signer = make_user_pfs_signer(
                    "GET /realtime/v1/my_wallets",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    b"",
                );
                let mut extra_hdrs = Vec::new();
                if let Some(since) = last_event_id {
                    extra_hdrs.push(("last-event-id".to_string(), since.to_string()));
                }
                let (resp, pfs_sess, served_by) = sess
                    .cluster
                    .open_encrypted_sse_with_signer(path, &extra_hdrs, Some(&signer))
                    .await?;
                let queue: Arc<Mutex<VecDeque<DecryptedSseEventDto>>> =
                    Arc::new(Mutex::new(VecDeque::with_capacity(128)));
                let queue_bg = Arc::clone(&queue);
                let udk_bg = UserDataKey::from_bytes(*sess.udk.as_bytes());
                let account_bg = sess.account_id.clone();
                let cluster_bg = Arc::clone(&sess.cluster);
                let served_bg = served_by.clone();
                let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

                let sse_fut = async move {
                    let mut byte_stream = resp.bytes_stream();
                    let mut buf = String::new();
                    loop {
                        tokio::select! {
                            _ = &mut stop_rx => break,
                            chunk_opt = byte_stream.next() => {
                                let Some(Ok(chunk)) = chunk_opt else { break; };
                                buf.push_str(&String::from_utf8_lossy(&chunk));
                                while let Some(idx) = buf.find("\n\n") {
                                    let block = buf[..idx].to_string();
                                    buf.drain(..idx + 2);
                                    if let Some(ev) = parse_and_decrypt_sse_block(
                                        &block,
                                        path,
                                        &pfs_sess,
                                        &udk_bg,
                                        &account_bg,
                                        &served_bg,
                                    ) {
                                        if ev.lsn > 0 {
                                            cluster_bg.observe_lsn(ev.lsn);
                                        }
                                        let mut g = queue_bg.lock();
                                        if g.len() >= 256 {
                                            g.pop_front();
                                        }
                                        g.push_back(ev);
                                    }
                                }
                            }
                        }
                    }
                };
                #[cfg(not(target_arch = "wasm32"))]
                tokio::spawn(sse_fut);
                #[cfg(target_arch = "wasm32")]
                wasm_bindgen_futures::spawn_local(sse_fut);

                *sess.sse.lock() = Some(ActiveSseSubscription {
                    stream_name: "my_wallets".to_string(),
                    events: queue,
                    stop_tx: Some(stop_tx),
                });
                Ok(serde_json::json!({
                    "stream": "my_wallets",
                    "connected_endpoint": served_by,
                }))
            }

            "poll_wallet_sse" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let mut drained = Vec::new();
                if let Some(ref sub) = *sess.sse.lock() {
                    let mut q = sub.events.lock();
                    while let Some(ev) = q.pop_front() {
                        drained.push(ev);
                    }
                }
                Ok(serde_json::json!({ "events": drained }))
            }

            "ack_wallet_sse" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let acked_lsn = req_u64(req, "acked_lsn")?;
                let acked_seq = req.get("acked_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                let event_hash = opt_str(req, "event_hash").unwrap_or_default();
                let body = serde_json::json!({
                    "acked_lsn": acked_lsn,
                    "acked_seq": acked_seq,
                    "event_hash": event_hash,
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer = make_user_pfs_signer(
                    "POST /realtime/v1/my_wallets/ack",
                    &sess.account_id,
                    &sess.key_id,
                    &sess.device_seed.0,
                    &body_bytes,
                );
                sess.cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/realtime/v1/my_wallets/ack",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            "stop_wallet_sse" => {
                let sess = self.get_user(req_u64(req, "session_handle")?)?;
                let stopped = sess.sse.lock().take().is_some();
                Ok(serde_json::json!({ "stopped": stopped }))
            }

            // 8. Halt-Free Authenticated Chunked Blob Upload (`<= 2 MiB`/chunk, `<= 16 MiB` total KYC/selfie cap)
            "upload_chunked_blob" => {
                let user_opt = req
                    .get("session_handle")
                    .and_then(|v| v.as_u64())
                    .map(|sh| self.get_user(sh))
                    .transpose()?;
                let admin_opt = if user_opt.is_none() {
                    req.get("admin_handle")
                        .and_then(|v| v.as_u64())
                        .map(|ah| self.get_admin(ah))
                        .transpose()?
                } else {
                    None
                };
                let cluster = if let Some(ref u) = user_opt {
                    Arc::clone(&u.cluster)
                } else if let Some(ref a) = admin_opt {
                    Arc::clone(&a.cluster)
                } else {
                    self.get_cluster(req_u64(req, "cluster_handle")?)?
                };
                let mime_type = opt_str(req, "mime_type")
                    .unwrap_or_else(|| "application/octet-stream".into());
                let data_hex = req_str(req, "data_hex")?;
                let raw_data = hex::decode(data_hex.trim()).map_err(|e| e.to_string())?;
                if raw_data.len() > MAX_CLIENT_BLOB_BYTES {
                    return Err(format!(
                        "Blob size {} bytes exceeds 16 MiB ({MAX_CLIENT_BLOB_BYTES} bytes) KYC document/selfie cap",
                        raw_data.len()
                    ));
                }
                let chunk_size = req
                    .get("chunk_size_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1024, 2 * 1024 * 1024))
                    .unwrap_or(512 * 1024);

                let chunks: Vec<&[u8]> = if raw_data.is_empty() {
                    Vec::new()
                } else {
                    raw_data.chunks(chunk_size).collect()
                };
                let init_payload = serde_json::json!({
                    "mime_type": mime_type,
                    "expected_chunks": chunks.len() as u32,
                    "total_size_bytes": raw_data.len() as u64,
                });
                let init_bytes = serde_json::to_vec(&init_payload).map_err(|e| e.to_string())?;
                let init_signer = make_blob_actor_signer(
                    user_opt.as_deref(),
                    admin_opt.as_ref(),
                    "POST /blobs/upload/init",
                    &init_bytes,
                );
                let init_resp = cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/blobs/upload/init",
                        None,
                        &[],
                        init_signer.as_deref(),
                        Some(&init_payload),
                    )
                    .await?;
                let upload_id = init_resp["upload_id"]
                    .as_str()
                    .ok_or_else(|| "Missing upload_id".to_string())?
                    .to_string();

                // Pin chunk uploads to the exact validator that initialized the in-memory upload session
                let target_ep = init_resp["_served_by_endpoint"]
                    .as_str()
                    .unwrap_or(&cluster.endpoints[0])
                    .to_string();
                for (idx, part) in chunks.iter().enumerate() {
                    let c_path = format!("/blobs/upload/{upload_id}/{idx}");
                    let c_ep_id = format!("PUT {c_path}");
                    let chunk_signer = make_blob_actor_signer(
                        user_opt.as_deref(),
                        admin_opt.as_ref(),
                        &c_ep_id,
                        part,
                    );
                    let (st, dec) = cluster
                        .request_bytes_pinned(
                            &target_ep,
                            Method::PUT,
                            &c_path,
                            None,
                            &[],
                            chunk_signer.as_deref(),
                            part,
                        )
                        .await?;
                    if !(200..300).contains(&st) {
                        return Err(format!(
                            "Chunk {idx} upload failed ({st}): {}",
                            String::from_utf8_lossy(&dec)
                        ));
                    }
                }

                let complete_path = format!("/blobs/upload/{upload_id}/complete");
                let complete_ep_id = format!("POST {complete_path}");
                let complete_signer = make_blob_actor_signer(
                    user_opt.as_deref(),
                    admin_opt.as_ref(),
                    &complete_ep_id,
                    b"",
                );
                let (st, dec) = cluster
                    .request_bytes_pinned(
                        &target_ep,
                        Method::POST,
                        &complete_path,
                        None,
                        &[],
                        complete_signer.as_deref(),
                        b"",
                    )
                    .await?;
                if !(200..300).contains(&st) {
                    return Err(format!(
                        "Complete chunked upload failed ({st}): {}",
                        String::from_utf8_lossy(&dec)
                    ));
                }
                let mut manifest: serde_json::Value =
                    serde_json::from_slice(&dec).map_err(|e| e.to_string())?;
                if let Some(obj) = manifest.as_object_mut() {
                    obj.insert("uploaded_chunks".into(), serde_json::json!(chunks.len()));
                }
                Ok(manifest)
            }

            // 9. Operational `1`-of-Admin & `2`-of-`3` Superadmin Governance Examples
            "admin_login" => {
                let cluster = self.get_cluster(req_u64(req, "cluster_handle")?)?;
                let admin_id = req_str(req, "admin_id")?;
                let admin_seed_hex = req_str(req, "admin_seed_hex")?;
                let adm = Arc::new(AdminVaultSession::from_seed_hex(
                    Arc::clone(&cluster),
                    admin_id.clone(),
                    &admin_seed_hex,
                )?);
                let signer = make_admin_pfs_signer("GET /admin/v1/rbac/roles", &adm, b"");
                let roles_resp = cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/admin/v1/rbac/roles",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await?;
                let ah = self.alloc_handle();
                self.admin_sessions.insert(ah, Arc::clone(&adm));
                Ok(serde_json::json!({
                    "admin_handle": ah,
                    "admin_id": adm.admin_id,
                    "ed25519_pubkey_hex": adm.ed25519_pubkey_hex,
                    "x25519_pubkey_hex": adm.x25519_pubkey_hex,
                    "cluster_roles": roles_resp["roles"],
                }))
            }

            "admin_kyc_queue" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let signer = make_admin_pfs_signer("GET /api/v1/admin/kyc/queue", &adm, b"");
                adm.cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/api/v1/admin/kyc/queue",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await
            }

            "admin_kyc_approve" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let account_id = req_str(req, "account_id")?;
                let body = serde_json::json!({ "account_id": account_id });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer =
                    make_admin_pfs_signer("POST /api/v1/admin/kyc/approve", &adm, &body_bytes);
                adm.cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/api/v1/admin/kyc/approve",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            "admin_decrypt_account_scope" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let target_account_id = req_str(req, "target_account_id")?;
                let scope = opt_str(req, "scope").unwrap_or_else(|| "kyc_admin".into());
                let reason = req_str(req, "reason")?;
                let tax_id_ciphertext = req_str(req, "tax_id_ciphertext")?;
                let private_note_ciphertext = opt_str(req, "private_vault_note_ciphertext");

                let body = serde_json::json!({
                    "target_principal_id": target_account_id,
                    "scope": scope,
                    "reason": reason,
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer =
                    make_admin_pfs_signer("POST /admin/v1/e2ee/decrypt-grant", &adm, &body_bytes);
                let grant = adm
                    .cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/admin/v1/e2ee/decrypt-grant",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await?;
                let key_epoch = grant["key_epoch"].as_u64().unwrap_or(1);
                let wrapped_scope_key = grant["wrapped_scope_key"]
                    .as_str()
                    .ok_or_else(|| "Missing wrapped_scope_key in grant".to_string())?;

                // Support BOTH 1-hop (`kyc_admin`) and 2-hop (`1`-of-`superadmin` inheritance)!
                let (role_sec, hop_mode) =
                    if let Some(direct_box) = grant["role_wrapped_for_admin"].as_str() {
                        let rs = open_role_secret_as_admin(
                            &scope,
                            key_epoch,
                            &adm.admin_id,
                            direct_box,
                            &adm.x25519_secret.0,
                        )
                        .map_err(|e| e.to_string())?;
                        (rs, "1-hop (direct operational role key)")
                    } else {
                        let sup_ep = grant["superadmin_epoch"].as_u64().unwrap_or(1);
                        let sup_for_adm = grant["superadmin_wrapped_for_admin"]
                            .as_str()
                            .ok_or_else(|| "Admin lacks wrapped role key for scope".to_string())?;
                        let sub_for_sup = grant["role_wrapped_for_superadmin"]
                            .as_str()
                            .ok_or_else(|| "Role lacks superadmin escrow wrap".to_string())?;
                        let sup_sec = open_role_secret_as_admin(
                            "superadmin",
                            sup_ep,
                            &adm.admin_id,
                            sup_for_adm,
                            &adm.x25519_secret.0,
                        )
                        .map_err(|e| e.to_string())?;
                        let rs = open_subrole_secret_with_superadmin_role(
                            &scope,
                            key_epoch,
                            sup_ep,
                            sub_for_sup,
                            &sup_sec,
                        )
                        .map_err(|e| e.to_string())?;
                        (rs, "2-hop (1-of-superadmin role inheritance)")
                    };

                let sdk = open_user_scope_grant_with_role_secret(
                    &target_account_id,
                    &scope,
                    key_epoch,
                    wrapped_scope_key,
                    &role_sec,
                )
                .map_err(|e| e.to_string())?;
                let decrypted_tax_id = decrypt_scoped_column_str_with_scope_key(
                    &sdk,
                    &target_account_id,
                    "account",
                    "tax_id",
                    &tax_id_ciphertext,
                )
                .map_err(|e| e.to_string())?;

                // Prove compartmentalization: attempting to decrypt user-only `private_vault_note` with `SDK` MUST fail!
                let private_note_compartmentalized = match private_note_ciphertext {
                    Some(ref ct) => UserDataKey::from_bytes(sdk)
                        .decrypt_column_str(&target_account_id, "account", "private_vault_note", ct)
                        .is_err(),
                    None => true,
                };

                Ok(serde_json::json!({
                    "audit_lsn": grant["audit_lsn"],
                    "decrypted_by_admin": adm.admin_id,
                    "hop_mode": hop_mode,
                    "decrypted_tax_id": decrypted_tax_id,
                    "private_vault_note_blocked": private_note_compartmentalized,
                }))
            }

            "admin_decryption_audit" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let signer = make_admin_pfs_signer("GET /admin/v1/e2ee/audit", &adm, b"");
                adm.cluster
                    .request_json_with_signer(
                        Method::GET,
                        "/admin/v1/e2ee/audit",
                        None,
                        &[],
                        Some(&signer),
                        None,
                    )
                    .await
            }

            "admin_metrics" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let signer = make_admin_pfs_signer("GET /metrics", &adm, b"");
                adm.cluster
                    .request_json_with_signer(Method::GET, "/metrics", None, &[], Some(&signer), None)
                    .await
            }

            "admin_emergency_freeze" => {
                let adm = self.get_admin(req_u64(req, "admin_handle")?)?;
                let account_id = req_str(req, "account_id")?;
                let reason = req_str(req, "reason")?;
                let nonce = format!("fz-{}", new_uuid_v7_str());
                let exp = current_ms() + 60_000;
                let cert = AccountFreezeCert {
                    principal_id: account_id,
                    freeze: true,
                    reason: reason.clone(),
                    nonce: nonce.clone(),
                    expires_at_ms: exp,
                    approvals: vec![adm.authority.sign_account_freeze_cert(
                        req_str(req, "account_id")?.as_str(),
                        true,
                        &reason,
                        &nonce,
                        exp,
                    )],
                };
                adm.cluster
                    .request_json(
                        Method::POST,
                        "/admin/v1/accounts/freeze",
                        None,
                        &[],
                        Some(&serde_json::json!({ "cert": cert })),
                    )
                    .await
            }

            "superadmin_unfreeze_2of3" => {
                let sa1 = self.get_admin(req_u64(req, "superadmin_handle_1")?)?;
                let sa2 = self.get_admin(req_u64(req, "superadmin_handle_2")?)?;
                let account_id = req_str(req, "account_id")?;
                let reason = req_str(req, "reason")?;
                let nonce = format!("ufz-{}", new_uuid_v7_str());
                let exp = current_ms() + 60_000;
                let cert = AccountFreezeCert {
                    principal_id: account_id.clone(),
                    freeze: false,
                    reason: reason.clone(),
                    nonce: nonce.clone(),
                    expires_at_ms: exp,
                    approvals: vec![
                        sa1.authority
                            .sign_account_freeze_cert(&account_id, false, &reason, &nonce, exp),
                        sa2.authority
                            .sign_account_freeze_cert(&account_id, false, &reason, &nonce, exp),
                    ],
                };
                sa1.cluster
                    .request_json(
                        Method::POST,
                        "/admin/v1/accounts/freeze",
                        None,
                        &[],
                        Some(&serde_json::json!({ "cert": cert })),
                    )
                    .await
            }

            "superadmin_rollback_dry_run" => {
                let sa1 = self.get_admin(req_u64(req, "superadmin_handle")?)?;
                let target_lsn = req_u64(req, "target_lsn")?;
                let body = serde_json::json!({
                    "target_lsn": target_lsn,
                    "skip_tables": [],
                });
                let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                let signer =
                    make_admin_pfs_signer("POST /admin/v1/rollback/dry-run", &sa1, &body_bytes);
                sa1.cluster
                    .request_json_with_signer(
                        Method::POST,
                        "/admin/v1/rollback/dry-run",
                        None,
                        &[],
                        Some(&signer),
                        Some(&body),
                    )
                    .await
            }

            "superadmin_rollback_execute_2of3" => {
                let sa1 = self.get_admin(req_u64(req, "superadmin_handle_1")?)?;
                let sa2 = self.get_admin(req_u64(req, "superadmin_handle_2")?)?;
                let target_lsn = req_u64(req, "target_lsn")?;
                let expected_head_lsn = req_u64(req, "expected_head_lsn")?;
                let reason = req_str(req, "reason")?;
                let nonce = format!("rb-{}", new_uuid_v7_str());
                let exp = current_ms() + 60_000;
                let cert = RollbackCert {
                    target_lsn,
                    expected_head_lsn,
                    reason: reason.clone(),
                    nonce: nonce.clone(),
                    expires_at_ms: exp,
                    approvals: vec![
                        sa1.authority.sign_rollback_cert(
                            target_lsn,
                            expected_head_lsn,
                            &reason,
                            &nonce,
                            exp,
                        ),
                        sa2.authority.sign_rollback_cert(
                            target_lsn,
                            expected_head_lsn,
                            &reason,
                            &nonce,
                            exp,
                        ),
                    ],
                };
                sa1.cluster
                    .request_json(
                        Method::POST,
                        "/admin/v1/rollback/execute",
                        None,
                        &[],
                        Some(&serde_json::json!({ "cert": cert, "skip_tables": [] })),
                    )
                    .await
            }

            other => Err(format!("Unknown HeartwoodClientCore action '{other}'")),
        }
    }
}

fn unwrap_udk_auto(
    account_id: &str,
    key_id: &str,
    seed: &[u8; 32],
    wrapped_udk: &str,
) -> Result<UserDataKey, String> {
    if wrapped_udk.starts_with(UDK_SEED_WRAP_PREFIX) {
        UserDataKey::unwrap_with_seed(wrapped_udk, account_id, key_id, seed)
            .map_err(|e| e.to_string())
    } else if wrapped_udk.starts_with(UDK_X25519_WRAP_PREFIX) {
        let (x_sec, _) = derive_admin_x25519_keypair_from_seed(seed);
        UserDataKey::open_for_device_x25519(wrapped_udk, account_id, key_id, &x_sec)
            .map_err(|e| e.to_string())
    } else {
        Err("Unsupported wrapped_udk envelope prefix".into())
    }
}

async fn fetch_decrypted_profile(sess: &UserVaultSession) -> Result<serde_json::Value, String> {
    let signer = make_user_pfs_signer(
        "GET /api/v1/account/me",
        &sess.account_id,
        &sess.key_id,
        &sess.device_seed.0,
        b"",
    );
    let resp = sess
        .cluster
        .request_json_with_signer(
            Method::GET,
            "/api/v1/account/me",
            None,
            &[],
            Some(&signer),
            None,
        )
        .await?;
    let mut doc = resp["items"]
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .ok_or_else(|| "Account profile row not found".to_string())?;
    if let Some(obj) = doc.as_object_mut() {
        if let Some(raw_tax) = obj.get("tax_id").and_then(|v| v.as_str()).map(str::to_string) {
            if let Ok(pt) = sess
                .udk
                .decrypt_column_str(&sess.account_id, "account", "tax_id", &raw_tax)
            {
                obj.insert("tax_id_ciphertext".into(), serde_json::json!(raw_tax));
                obj.insert("tax_id".into(), serde_json::json!(pt));
            }
        }
        if let Some(raw_note) = obj
            .get("private_vault_note")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        {
            if let Ok(pt) = sess.udk.decrypt_column_str(
                &sess.account_id,
                "account",
                "private_vault_note",
                &raw_note,
            ) {
                obj.insert(
                    "private_vault_note_ciphertext".into(),
                    serde_json::json!(raw_note),
                );
                obj.insert("private_vault_note".into(), serde_json::json!(pt));
            }
        }
    }
    Ok(doc)
}

fn decrypt_wallet_doc(udk: &UserDataKey, account_id: &str, doc: &mut serde_json::Value) {
    if let Some(obj) = doc.as_object_mut() {
        if let Some(raw_memo) = obj.get("memo").and_then(|v| v.as_str()).map(str::to_string) {
            if let Ok(pt) = udk.decrypt_column_str(account_id, "wallet", "memo", &raw_memo) {
                obj.insert("memo_ciphertext".into(), serde_json::json!(raw_memo));
                obj.insert("memo".into(), serde_json::json!(pt));
            }
        }
    }
}

fn parse_and_decrypt_sse_block(
    block: &str,
    path: &str,
    pfs: &crate::pfs::PfsSessionKeys,
    udk: &UserDataKey,
    account_id: &str,
    served_by: &str,
) -> Option<DecryptedSseEventDto> {
    let mut id_lsn = 0u64;
    let mut ev_type = "message".to_string();
    let mut data_lines = Vec::new();
    for line in block.lines() {
        let l = line.trim_end_matches('\r');
        if l.is_empty() || l.starts_with(':') {
            continue;
        }
        if let Some(v) = l.strip_prefix("id:") {
            id_lsn = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("event:") {
            ev_type = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("data:") {
            data_lines.push(v.trim().to_string());
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    let raw_data = data_lines.join("\n");
    let dec_str = pfs
        .decrypt_sse_data(path, &raw_data)
        .unwrap_or(raw_data);
    let mut payload: serde_json::Value =
        serde_json::from_str(&dec_str).unwrap_or_else(|_| serde_json::json!({ "raw": dec_str }));
    let lsn = payload
        .get("lsn")
        .and_then(|v| v.as_u64())
        .unwrap_or(id_lsn);
    let seq = payload.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let event_hash = payload
        .get("event_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(doc) = payload.get_mut("doc") {
        decrypt_wallet_doc(udk, account_id, doc);
    }
    Some(DecryptedSseEventDto {
        event_type: ev_type,
        lsn,
        seq,
        event_hash,
        served_by_endpoint: served_by.to_string(),
        payload,
    })
}

type PfsHeaderSigner = Box<dyn Fn(&str) -> Vec<(String, String)> + Send + Sync>;

fn make_user_pfs_signer(
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    seed: &[u8; 32],
    sign_bytes: &[u8],
) -> PfsHeaderSigner {
    let nonce = new_uuid_v7_str();
    let ts = current_ms();
    make_user_pfs_signer_fixed(
        endpoint_id,
        principal_id,
        key_id,
        &nonce,
        ts,
        seed,
        sign_bytes,
    )
}

fn make_user_pfs_signer_fixed(
    endpoint_id: &str,
    principal_id: &str,
    key_id: &str,
    nonce: &str,
    ts: u64,
    seed: &[u8; 32],
    sign_bytes: &[u8],
) -> PfsHeaderSigner {
    let ep = endpoint_id.to_string();
    let pid = principal_id.to_string();
    let kid = key_id.to_string();
    let nc = nonce.to_string();
    let sd = ZeroizingSeed32::from_array(*seed);
    let body = sign_bytes.to_vec();
    Box::new(move |pfs_session_id: &str| {
        let dig = canonical_request_digest_with_pfs(
            Some(pfs_session_id),
            &ep,
            &pid,
            &kid,
            &nc,
            ts,
            &body,
        );
        let (_, sig) = sign_digest_with_seed(&sd.0, &dig);
        vec![
            (HDR_PFS_SESSION_BIND.into(), pfs_session_id.to_string()),
            ("x-hw-principal-id".into(), pid.clone()),
            ("x-hw-key-id".into(), kid.clone()),
            ("x-hw-nonce".into(), nc.clone()),
            ("x-hw-timestamp-ms".into(), ts.to_string()),
            ("x-hw-signature".into(), hex::encode(sig)),
        ]
    })
}

fn make_admin_pfs_signer(
    endpoint_id: &str,
    adm: &Arc<AdminVaultSession>,
    sign_bytes: &[u8],
) -> PfsHeaderSigner {
    let nonce = new_uuid_v7_str();
    let ts = current_ms();
    let ep = endpoint_id.to_string();
    let adm_c = Arc::clone(adm);
    let body = sign_bytes.to_vec();
    Box::new(move |pfs_session_id: &str| {
        let dig = canonical_admin_request_digest_with_pfs(
            Some(pfs_session_id),
            &ep,
            &adm_c.admin_id,
            &nonce,
            ts,
            &body,
        );
        let sig = adm_c.authority.sign_bytes(&dig);
        vec![
            (HDR_PFS_SESSION_BIND.into(), pfs_session_id.to_string()),
            ("x-hw-admin-id".into(), adm_c.admin_id.clone()),
            ("x-hw-nonce".into(), nonce.clone()),
            ("x-hw-timestamp-ms".into(), ts.to_string()),
            ("x-hw-signature".into(), hex::encode(sig)),
        ]
    })
}

fn make_blob_actor_signer(
    user_opt: Option<&UserVaultSession>,
    admin_opt: Option<&Arc<AdminVaultSession>>,
    endpoint_id: &str,
    sign_bytes: &[u8],
) -> Option<PfsHeaderSigner> {
    if let Some(u) = user_opt {
        Some(make_user_pfs_signer(
            endpoint_id,
            &u.account_id,
            &u.key_id,
            &u.device_seed.0,
            sign_bytes,
        ))
    } else {
        admin_opt.map(|a| make_admin_pfs_signer(endpoint_id, a, sign_bytes))
    }
}

fn parse_pinned_superadmin_policy(
    req: &serde_json::Value,
) -> Result<Option<RollbackMultisigPolicy>, String> {
    let Some(arr) = req.get("superadmin_pubkeys").and_then(|v| v.as_array()) else {
        return Ok(None);
    };
    if arr.is_empty() {
        return Ok(None);
    }
    let mut operator_pubkeys = Vec::with_capacity(arr.len());
    for item in arr {
        let hex_s = item
            .as_str()
            .ok_or_else(|| "superadmin_pubkeys entries must be hex strings".to_string())?;
        let raw = hex::decode(hex_s.trim())
            .map_err(|e| format!("Invalid superadmin pubkey hex '{hex_s}': {e}"))?;
        let pk: [u8; 32] = raw
            .try_into()
            .map_err(|_| "Superadmin Ed25519 pubkey must be 32 bytes".to_string())?;
        if !operator_pubkeys.contains(&pk) {
            operator_pubkeys.push(pk);
        }
    }
    let threshold = req
        .get("superadmin_threshold")
        .and_then(|v| v.as_u64())
        .map(|t| t as usize)
        .unwrap_or(2);
    if threshold < 2 || operator_pubkeys.len() < threshold {
        return Err(format!(
            "Pinned superadmin policy requires superadmin_threshold >= 2 and >= {threshold} distinct pubkeys"
        ));
    }
    Ok(Some(RollbackMultisigPolicy {
        threshold,
        operator_pubkeys,
    }))
}

/// Cryptographically verifies the `M`-of-`N` (`M >= 2`) superadmin `UpsertAdminRoleCert` returned
/// by `GET /auth/v1/e2ee/role-keys` against `pinned_policy` (or response policy if unpinned,
/// always enforcing `>= 2` valid distinct superadmin `Ed25519` signatures) BEFORE sealing any user
/// `ScopeDataKey`—preventing a compromised validator (`f = 1`) from substituting a rogue `X25519` key!
pub fn verify_pinned_role_key_entry(
    pinned_policy: Option<&RollbackMultisigPolicy>,
    role_keys_response: &serde_json::Value,
    expected_role: &str,
) -> Result<(u64, [u8; 32]), String> {
    let role_obj = role_keys_response
        .get("roles")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find(|r| {
                r.get("role_name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(expected_role))
            })
        })
        .ok_or_else(|| {
            format!("Cluster has not provisioned '{expected_role}' role encryption key")
        })?;

    let epoch = role_obj
        .get("key_epoch")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("Missing key_epoch on role '{expected_role}'"))?;
    let pub_hex = role_obj
        .get("role_x25519_pubkey_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Missing role_x25519_pubkey_hex on role '{expected_role}'"))?;
    let cert_val = role_obj
        .get("role_cert")
        .filter(|v| !v.is_null())
        .ok_or_else(|| {
            format!(
                "MITM protection rejected role '{expected_role}': missing M-of-N superadmin role_cert proof"
            )
        })?;
    let cert: UpsertAdminRoleCert = serde_json::from_value(cert_val.clone())
        .map_err(|e| format!("Invalid UpsertAdminRoleCert on role '{expected_role}': {e}"))?;

    if !cert.role_name.trim().eq_ignore_ascii_case(expected_role) {
        return Err(format!(
            "MITM role_name mismatch in role_cert: expected '{expected_role}', got '{}'",
            cert.role_name
        ));
    }
    if cert.key_epoch != epoch {
        return Err(format!(
            "MITM key_epoch mismatch in role_cert: response={}, cert={}",
            epoch, cert.key_epoch
        ));
    }
    if !cert
        .role_x25519_pubkey_hex
        .trim()
        .eq_ignore_ascii_case(pub_hex.trim())
    {
        return Err(format!(
            "MITM detected on role '{expected_role}': role_x25519_pubkey_hex does not match M-of-N signed role_cert!"
        ));
    }

    let effective_policy = match pinned_policy {
        Some(p) => p.clone(),
        None => {
            let mut pks = Vec::new();
            if let Some(arr) = role_keys_response
                .get("superadmin_pubkeys")
                .and_then(|v| v.as_array())
            {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if let Ok(raw) = hex::decode(s.trim()) {
                            if let Ok(pk) = <[u8; 32]>::try_from(raw) {
                                if !pks.contains(&pk) {
                                    pks.push(pk);
                                }
                            }
                        }
                    }
                }
            }
            if pks.is_empty() {
                for (pk, _) in &cert.approvals {
                    if !pks.contains(pk) {
                        pks.push(*pk);
                    }
                }
            }
            let thresh = role_keys_response
                .get("superadmin_threshold")
                .and_then(|v| v.as_u64())
                .map(|t| (t as usize).max(2))
                .unwrap_or(2);
            RollbackMultisigPolicy {
                threshold: thresh,
                operator_pubkeys: pks,
            }
        }
    };

    let (_signers, verified_x25519) = verify_upsert_admin_role_cert(&effective_policy, &cert, 0)
        .map_err(|e| {
            format!(
                "MITM protection rejected role '{expected_role}' M-of-N certificate: {e}"
            )
        })?;

    Ok((epoch, verified_x25519))
}

fn req_str(v: &serde_json::Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("Missing required string parameter '{key}'"))
}

fn opt_str(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn req_u64(v: &serde_json::Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| format!("Missing required u64 parameter '{key}'"))
}

fn req_i64(v: &serde_json::Value, key: &str) -> Result<i64, String> {
    v.get(key)
        .and_then(|x| x.as_i64())
        .ok_or_else(|| format!("Missing required i64 parameter '{key}'"))
}
