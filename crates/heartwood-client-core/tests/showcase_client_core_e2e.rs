use std::time::Duration;

use heartwood_bft::RollbackMultisigPolicy;
use heartwood_client_core::{
    HeartwoodClientCore, ZeroizingSeed32, verify_pinned_role_key_entry,
};
use reference_hws_showcase::RunningShowcaseCluster;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_core_exercises_auth_vault_keys_sse_blobs_kyc_and_superadmin_patterns() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cluster = RunningShowcaseCluster::start(tmp.path(), None).await.unwrap();
    let core = HeartwoodClientCore::new();

    // 1. Connect to 5-node multi-provider AllOrNothing PFS cluster
    let roster_json: serde_json::Map<String, serde_json::Value> = cluster
        .bundle
        .roster_pubkeys
        .iter()
        .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.clone())))
        .collect();
    let conn = core
        .invoke_json(serde_json::json!({
            "action": "connect_cluster",
            "platform": cluster.bundle.platform,
            "ca_pem": cluster.bundle.ca_pem,
            "endpoints": cluster.bundle.endpoints,
            "roster_pubkeys": roster_json,
            "superadmin_threshold": cluster.bundle.superadmin_threshold,
            "superadmin_pubkeys": cluster.bundle.superadmin_pubkeys,
        }))
        .await;
    assert_eq!(conn["ok"], true, "connect_cluster failed: {conn}");
    let ch = conn["data"]["cluster_handle"].as_u64().unwrap();

    // 2. Dual-Key Registration + Hardware-Wrapped Sealed Vault + Scoped & Bare @e2ee
    let hw_key_phone = hex::encode(ZeroizingSeed32::generate().unwrap().0);
    let reg = core
        .invoke_json(serde_json::json!({
            "action": "register_account",
            "cluster_handle": ch,
            "email": "maya@heartwood.io",
            "display_name": "Maya Lin",
            "tax_id": "SG-NRIC-S9123456A",
            "private_vault_note": "My cold-storage seed phrase hint #42",
            "device_key_id": "iphone-16",
            "recovery_key_id": "titanium-card",
            "hardware_wrapping_key_hex": hw_key_phone,
        }))
        .await;
    assert_eq!(reg["ok"], true, "register_account failed: {reg}");
    let sh1 = reg["data"]["session_handle"].as_u64().unwrap();
    let account_id = reg["data"]["account_id"].as_str().unwrap().to_string();
    let sealed_vault_phone = reg["data"]["sealed_vault_blob"].as_str().unwrap().to_string();
    let recovery_kit = reg["data"]["recovery_backup_kit"].as_str().unwrap().to_string();
    assert!(!sealed_vault_phone.contains("SG-NRIC"));

    // 3. Logout (zeroizes keys) -> Re-login using Hardware-Wrapped Vault
    let lo = core
        .invoke_json(serde_json::json!({
            "action": "logout_session",
            "session_handle": sh1,
        }))
        .await;
    assert_eq!(lo["ok"], true);

    let login = core
        .invoke_json(serde_json::json!({
            "action": "login_with_vault",
            "cluster_handle": ch,
            "hardware_wrapping_key_hex": hw_key_phone,
            "sealed_vault_blob": sealed_vault_phone,
        }))
        .await;
    assert_eq!(login["ok"], true, "login_with_vault failed: {login}");
    let sh = login["data"]["session_handle"].as_u64().unwrap();
    assert_eq!(login["data"]["profile"]["tax_id"], "SG-NRIC-S9123456A");
    assert_eq!(
        login["data"]["profile"]["private_vault_note"],
        "My cold-storage seed phrase hint #42"
    );

    // 4. Open Encrypted PFS SSE Stream -> Create Wallet -> Credit -> Debit -> Poll SSE -> Durable Ack
    let sse_open = core
        .invoke_json(serde_json::json!({
            "action": "start_wallet_sse",
            "session_handle": sh,
        }))
        .await;
    assert_eq!(sse_open["ok"], true, "start_wallet_sse failed: {sse_open}");

    let w_create = core
        .invoke_json(serde_json::json!({
            "action": "create_wallet",
            "session_handle": sh,
            "label": "Operating Treasury",
            "memo": "Encrypted treasury memo",
            "initial_balance": 50_000,
        }))
        .await;
    assert_eq!(w_create["ok"], true, "create_wallet failed: {w_create}");
    let wallet_id = w_create["data"]["wallet_id"].as_str().unwrap().to_string();

    let w_cred = core
        .invoke_json(serde_json::json!({
            "action": "credit_wallet",
            "session_handle": sh,
            "wallet_id": wallet_id,
            "amount": 25_000,
        }))
        .await;
    assert_eq!(w_cred["ok"], true);
    assert_eq!(w_cred["data"]["new_balance"], 75_000);

    let w_deb = core
        .invoke_json(serde_json::json!({
            "action": "debit_wallet",
            "session_handle": sh,
            "wallet_id": wallet_id,
            "amount": 10_000,
        }))
        .await;
    assert_eq!(w_deb["ok"], true);
    assert_eq!(w_deb["data"]["new_balance"], 65_000);

    // Poll decrypted SSE events
    let mut change_events = Vec::new();
    for _ in 0..30 {
        let polled = core
            .invoke_json(serde_json::json!({
                "action": "poll_wallet_sse",
                "session_handle": sh,
            }))
            .await;
        for ev in polled["data"]["events"].as_array().unwrap() {
            if ev["event_type"] == "change" {
                change_events.push(ev.clone());
            }
        }
        if change_events.len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        change_events.len() >= 3,
        "Expected >= 3 decrypted SSE change events, got {}",
        change_events.len()
    );
    let last_ev = change_events.last().unwrap();
    assert_eq!(last_ev["payload"]["doc"]["balance"], 65_000);
    assert_eq!(last_ev["payload"]["doc"]["memo"], "Encrypted treasury memo");

    let ack = core
        .invoke_json(serde_json::json!({
            "action": "ack_wallet_sse",
            "session_handle": sh,
            "acked_lsn": last_ev["lsn"],
            "acked_seq": last_ev["seq"],
            "event_hash": last_ev["event_hash"],
        }))
        .await;
    assert_eq!(ack["ok"], true, "ack_wallet_sse failed: {ack}");

    // 5. Multi-Device Key Pairing (`X25519`-wrapped UDK) & Instant Revocation
    let hw_key_ipad = hex::encode(ZeroizingSeed32::generate().unwrap().0);
    let prep = core
        .invoke_json(serde_json::json!({
            "action": "prepare_device_pairing",
            "platform": cluster.bundle.platform,
            "account_id": account_id,
            "new_key_id": "ipad-pro",
            "hardware_wrapping_key_hex": hw_key_ipad,
        }))
        .await;
    assert_eq!(prep["ok"], true);
    let approve = core
        .invoke_json(serde_json::json!({
            "action": "approve_device_pairing",
            "session_handle": sh,
            "new_key_id": "ipad-pro",
            "new_ed25519_pubkey_hex": prep["data"]["new_ed25519_pubkey_hex"],
            "new_x25519_pubkey_hex": prep["data"]["new_x25519_pubkey_hex"],
            "label": "Maya iPad Pro",
        }))
        .await;
    assert_eq!(approve["ok"], true, "approve_device_pairing failed: {approve}");

    // Secondary iPad logs in using its own Hardware Keystore vault & unwraps UDK via X25519!
    let ipad_login = core
        .invoke_json(serde_json::json!({
            "action": "login_with_vault",
            "cluster_handle": ch,
            "hardware_wrapping_key_hex": hw_key_ipad,
            "sealed_vault_blob": prep["data"]["pending_sealed_vault_blob"],
        }))
        .await;
    assert_eq!(ipad_login["ok"], true, "ipad login failed: {ipad_login}");
    let ipad_sh = ipad_login["data"]["session_handle"].as_u64().unwrap();
    let ipad_wallets = core
        .invoke_json(serde_json::json!({
            "action": "list_wallets",
            "session_handle": ipad_sh,
        }))
        .await;
    assert_eq!(ipad_wallets["data"]["items"][0]["memo"], "Encrypted treasury memo");

    // Revoke iPad key from primary phone
    let rev = core
        .invoke_json(serde_json::json!({
            "action": "revoke_device_key",
            "session_handle": sh,
            "revoke_key_id": "ipad-pro",
        }))
        .await;
    assert_eq!(rev["ok"], true);

    // 6. Paper Recovery Kit Restore (simulating lost primary phone!)
    let hw_key_new_phone = hex::encode(ZeroizingSeed32::generate().unwrap().0);
    let recovered = core
        .invoke_json(serde_json::json!({
            "action": "recover_with_backup_key",
            "cluster_handle": ch,
            "recovery_backup_kit": recovery_kit,
            "new_device_key_id": "iphone-17-replacement",
            "revoke_old_key_id": "iphone-16",
            "hardware_wrapping_key_hex": hw_key_new_phone,
        }))
        .await;
    assert_eq!(recovered["ok"], true, "recover_with_backup_key failed: {recovered}");
    assert_eq!(recovered["data"]["profile"]["tax_id"], "SG-NRIC-S9123456A");
    let rec_sh = recovered["data"]["session_handle"].as_u64().unwrap();

    // 6b. Adversarial Tier-1 Check: unauthenticated `/blobs` upload MUST be rejected (`401`)!
    let unauth_blob = core
        .invoke_json(serde_json::json!({
            "action": "upload_chunked_blob",
            "cluster_handle": ch,
            "mime_type": "application/pdf",
            "data_hex": hex::encode([0x42u8; 4096]),
            "chunk_size_bytes": 4096,
        }))
        .await;
    assert_eq!(
        unauth_blob["ok"], false,
        "Unauthenticated /blobs upload must fail in AllOrNothing mode!"
    );
    assert!(
        unauth_blob["error"].as_str().unwrap_or("").contains("401"),
        "Expected 401 on unauthenticated /blobs upload, got: {unauth_blob}"
    );

    // 7. Halt-Free Authenticated Chunked Blob Upload (1.1 MiB across three 512 KiB chunks)
    let sample_blob: Vec<u8> = (0..(1_150_000usize)).map(|i| (i % 251) as u8).collect();
    let blob_up = core
        .invoke_json(serde_json::json!({
            "action": "upload_chunked_blob",
            "session_handle": rec_sh,
            "mime_type": "application/pdf",
            "data_hex": hex::encode(&sample_blob),
            "chunk_size_bytes": 512 * 1024,
        }))
        .await;
    assert_eq!(blob_up["ok"], true, "upload_chunked_blob failed: {blob_up}");
    assert_eq!(blob_up["data"]["uploaded_chunks"], 3);

    // 7b. Adversarial Tier-1 Check: Compromised-validator (`f = 1`) MITM tampering of
    //     `role_x25519_pubkey_hex` on `/auth/v1/e2ee/role-keys` MUST be rejected offline!
    let pinned_pks: Vec<[u8; 32]> = cluster
        .bundle
        .superadmin_pubkeys
        .iter()
        .map(|h| hex::decode(h).unwrap().try_into().unwrap())
        .collect();
    let pinned_pol = RollbackMultisigPolicy {
        threshold: cluster.bundle.superadmin_threshold,
        operator_pubkeys: pinned_pks,
    };
    let forged_role_resp = serde_json::json!({
        "roles": [{
            "role_name": "kyc_admin",
            "key_epoch": 1,
            "role_x25519_pubkey_hex": hex::encode([0xEEu8; 32]),
            "role_cert": null
        }]
    });
    assert!(
        verify_pinned_role_key_entry(Some(&pinned_pol), &forged_role_resp, "kyc_admin").is_err(),
        "Missing M-of-N role_cert must be rejected!"
    );

    // 8. `1`-of-Admin Operational (`kyc_bob`) Queue, 1-Hop Audited @e2ee Decryption, & KYC Approval
    let bob_login = core
        .invoke_json(serde_json::json!({
            "action": "admin_login",
            "cluster_handle": ch,
            "admin_id": cluster.bundle.demo_kyc_bob_admin_id,
            "admin_seed_hex": cluster.bundle.demo_kyc_bob_seed_hex,
        }))
        .await;
    assert_eq!(bob_login["ok"], true, "bob_login failed: {bob_login}");
    let bob_ah = bob_login["data"]["admin_handle"].as_u64().unwrap();

    let queue = core
        .invoke_json(serde_json::json!({
            "action": "admin_kyc_queue",
            "admin_handle": bob_ah,
        }))
        .await;
    assert_eq!(queue["ok"], true);
    let maya_row = &queue["data"]["items"][0];
    let raw_tax_ct = maya_row["tax_id"].as_str().unwrap();
    let raw_note_ct = maya_row["private_vault_note"].as_str().unwrap();
    assert!(raw_tax_ct.starts_with("hw_e2ee_role_v1:kyc_admin:"));

    let bob_dec = core
        .invoke_json(serde_json::json!({
            "action": "admin_decrypt_account_scope",
            "admin_handle": bob_ah,
            "target_account_id": account_id,
            "scope": "kyc_admin",
            "reason": "KYC onboarding verification #901",
            "tax_id_ciphertext": raw_tax_ct,
            "private_vault_note_ciphertext": raw_note_ct,
        }))
        .await;
    assert_eq!(bob_dec["ok"], true, "bob_dec failed: {bob_dec}");
    assert_eq!(bob_dec["data"]["decrypted_tax_id"], "SG-NRIC-S9123456A");
    assert_eq!(bob_dec["data"]["private_vault_note_blocked"], true);

    let bob_app = core
        .invoke_json(serde_json::json!({
            "action": "admin_kyc_approve",
            "admin_handle": bob_ah,
            "account_id": account_id,
        }))
        .await;
    assert_eq!(bob_app["ok"], true);

    // 9. `1`-of-Superadmin 2-Hop Decryption + WORM Audit Log + `1`-of-Admin Freeze + `2`-of-`3` Unfreeze & Rollback Dry-Run
    let sa1_login = core
        .invoke_json(serde_json::json!({
            "action": "admin_login",
            "cluster_handle": ch,
            "admin_id": "superadmin-1",
            "admin_seed_hex": cluster.bundle.demo_superadmin_1_seed_hex,
        }))
        .await;
    let sa2_login = core
        .invoke_json(serde_json::json!({
            "action": "admin_login",
            "cluster_handle": ch,
            "admin_id": "superadmin-2",
            "admin_seed_hex": cluster.bundle.demo_superadmin_2_seed_hex,
        }))
        .await;
    let sa1_ah = sa1_login["data"]["admin_handle"].as_u64().unwrap();
    let sa2_ah = sa2_login["data"]["admin_handle"].as_u64().unwrap();

    let sa1_dec = core
        .invoke_json(serde_json::json!({
            "action": "admin_decrypt_account_scope",
            "admin_handle": sa1_ah,
            "target_account_id": account_id,
            "scope": "kyc_admin",
            "reason": "Escalated compliance spot-check",
            "tax_id_ciphertext": raw_tax_ct,
            "private_vault_note_ciphertext": raw_note_ct,
        }))
        .await;
    assert_eq!(sa1_dec["ok"], true, "sa1_dec failed: {sa1_dec}");
    assert_eq!(sa1_dec["data"]["decrypted_tax_id"], "SG-NRIC-S9123456A");
    assert!(
        sa1_dec["data"]["hop_mode"]
            .as_str()
            .unwrap()
            .contains("2-hop")
    );

    let audit = core
        .invoke_json(serde_json::json!({
            "action": "admin_decryption_audit",
            "admin_handle": sa1_ah,
        }))
        .await;
    assert_eq!(audit["ok"], true);
    assert_eq!(audit["data"]["audit_entries"].as_array().unwrap().len(), 2);

    let fz = core
        .invoke_json(serde_json::json!({
            "action": "admin_emergency_freeze",
            "admin_handle": sa1_ah,
            "account_id": account_id,
            "reason": "Simulated anomaly check",
        }))
        .await;
    assert_eq!(fz["ok"], true, "freeze failed: {fz}");

    let ufz = core
        .invoke_json(serde_json::json!({
            "action": "superadmin_unfreeze_2of3",
            "superadmin_handle_1": sa1_ah,
            "superadmin_handle_2": sa2_ah,
            "account_id": account_id,
            "reason": "Cleared after review",
        }))
        .await;
    assert_eq!(ufz["ok"], true, "2-of-3 unfreeze failed: {ufz}");
    let ufz_lsn = ufz["data"]["commit_lsn"].as_u64().unwrap();

    let dry = core
        .invoke_json(serde_json::json!({
            "action": "superadmin_rollback_dry_run",
            "superadmin_handle": sa1_ah,
            "target_lsn": ufz_lsn.saturating_sub(1),
        }))
        .await;
    assert_eq!(dry["ok"], true, "rollback dry-run failed: {dry}");

    cluster.shutdown().await.unwrap();
}
