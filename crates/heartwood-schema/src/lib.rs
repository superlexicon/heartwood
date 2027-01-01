//! Heartwood Schema (`.hws`) — Unified Declarative Schema, API Contract,
//! Pass-Through `Ed25519` Request Signing, and Normalized-to-Document Projection Compiler.

pub mod ast;
pub mod compiler;
pub mod e2ee;
pub mod parser;
pub mod projection;
pub mod signing;
pub mod validator;

pub use ast::{
    HttpMethod, HwsAtomicStmt, HwsAuth, HwsCompiledSchema, HwsDefault, HwsEndpoint,
    HwsEndpointBody, HwsError, HwsField, HwsHistoryPolicy, HwsParamField, HwsProjection,
    HwsProjectionItem, HwsRole, HwsSchema, HwsServiceRole, HwsStream, HwsTable, HwsType,
    HwsValidation, ServiceAccessMode, to_snake_case,
};
pub use compiler::compile_schema_ast;
pub use e2ee::{
    CLUSTER_TLS_NODE_WRAP_PREFIX, DevicePairingReceiver, E2EE_BLOB_MIME, E2EE_BYTES_MAGIC,
    E2EE_ENVELOPE_PREFIX, E2EE_ROLE_ENVELOPE_PREFIX, ROLE_ADMIN_WRAP_PREFIX,
    ROLE_SUPER_WRAP_PREFIX, ROLE_SUPERADMIN, SCOPE_GRANT_X25519_PREFIX, UDK_SEED_WRAP_PREFIX,
    UDK_X25519_WRAP_PREFIX, UserDataKey, canonical_e2ee_scope_id, decode_x25519_pubkey_hex,
    decrypt_scoped_column_str_with_scope_key, decrypt_scoped_column_with_scope_key,
    derive_admin_x25519_keypair_from_seed, ed25519_pubkey_to_x25519, ed25519_seed_to_x25519_secret,
    generate_x25519_keypair, open_key32_with_static_x25519, open_role_secret_as_admin,
    open_subrole_secret_with_superadmin_role, open_user_scope_grant_with_role_secret,
    seal_key32_to_static_x25519, seal_role_secret_for_admin,
    seal_subrole_secret_for_superadmin_role, validate_e2ee_envelope_str,
    validate_scoped_e2ee_envelope_str, validate_wrapped_udk_str, validate_x25519_keybox_str,
    x25519_public_from_secret, x25519_scalarmult,
};
pub use parser::parse_hws;
pub use projection::hydrate_projection_by_pk;
pub use signing::{
    HDR_PFS_SESSION_BIND, HWS_ADMIN_REQ_SIGN_DOMAIN, HWS_MAX_TIMESTAMP_SKEW_MS,
    HWS_PFS_ADMIN_REQ_SIGN_DOMAIN, HWS_PFS_REQ_SIGN_DOMAIN, HWS_REQ_SIGN_DOMAIN, KEY_ROLE_DEVICE,
    KEY_ROLE_RECOVERY, SignedHwsCall, canonical_admin_request_digest,
    canonical_admin_request_digest_with_pfs, canonical_dual_key_proof_bytes,
    canonical_request_digest, canonical_request_digest_with_pfs, decode_ed25519_pubkey_hex,
    decode_ed25519_sig_hex, pubkey_hex_from_seed, sign_digest_with_seed, validate_key_role,
    verify_dual_key_proof, verify_ed25519_digest,
};
pub use validator::{
    bind_hws_sql_template, json_field_to_sql_param, validate_request_json,
    validate_value_type_and_rules,
};

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HWS: &str = r#"
        schema fintech_core v1;

        principal User {
            id: UUID @pk @default(uuid_v7),
            org_id: UUID @ref(Organization.id) @index,
            email: TEXT @unique @validate(email),
            auth_key: PUBKEY,
            pin_hash: TEXT @redacted,
            fraud_score: BIGINT @default(0) @internal
        } with history(hot: 90d, archive: 7y immutable);

        entity Organization {
            id: UUID @pk @default(uuid_v7),
            slug: TEXT @unique,
            name: TEXT,
            max_seats: BIGINT
        } with history;

        entity Wallet {
            id: UUID @pk @default(uuid_v7),
            user_id: UUID @owner(User.id) @index,
            currency: TEXT @validate(len: 3..=3),
            balance: LEDGER(min: 0) @default(0)
        } with history(hot: 90d, archive: 7y immutable);

        projection WalletDoc on Wallet {
            id,
            currency,
            balance,
            user: User {
                email,
                org: Organization { slug, name }
            }
        }

        stream my_wallets -> WalletDoc
            auth: principal
            where: Wallet.user_id == @principal.id;

        endpoint POST "/api/v1/wallets/transfer" {
            auth: principal
            request {
                from_wallet_id: UUID,
                to_wallet_id: UUID,
                amount: BIGINT @validate(range: 1..=1_000_000)
            }
            response {
                commit_lsn: BIGINT,
                remaining_balance: LEDGER
            }
            atomic {
                assert exists(SELECT 1 FROM Wallet WHERE id == @req.from_wallet_id AND user_id == @principal.id)
                    else 403 "Source wallet does not belong to authenticated principal";
                UPDATE Wallet SET balance = DEBIT(balance, @req.amount) WHERE id == @req.from_wallet_id
                    RETURNING balance AS remaining_balance;
                UPDATE Wallet SET balance = CREDIT(balance, @req.amount) WHERE id == @req.to_wallet_id;
            }
        }
    "#;

    #[test]
    fn compiles_hws_to_fk_ordered_ddl_contract_and_validates_strictly() {
        let compiled = HwsCompiledSchema::compile(SAMPLE_HWS).unwrap();
        assert_eq!(compiled.schema.name, "fintech_core");
        assert_eq!(compiled.schema.version, 1);

        // Organization must precede User, which must precede user_keys and Wallet!
        let pos_org = compiled.ddl_sql.find("CREATE TABLE IF NOT EXISTS organization").unwrap();
        let pos_user = compiled.ddl_sql.find("CREATE TABLE IF NOT EXISTS user (").unwrap();
        let pos_keys = compiled.ddl_sql.find("CREATE TABLE IF NOT EXISTS user_keys").unwrap();
        let pos_wallet = compiled.ddl_sql.find("CREATE TABLE IF NOT EXISTS wallet").unwrap();
        assert!(pos_org < pos_user && pos_user < pos_keys && pos_keys < pos_wallet);
        assert!(compiled.ddl_sql.contains("LEDGER(MIN 0)"));
        assert!(compiled.ddl_sql.contains("WITH HISTORY (HOT 90 DAYS, ARCHIVE 7 YEARS IMMUTABLE)"));
        assert!(compiled.ddl_sql.contains("pin_hash TEXT NOT NULL REDACTED"));

        // Ensure Heartwood's actual SQL parser accepts the ENTIRE generated DDL verbatim!
        let stmts = heartwood_sql::parse_sql(&compiled.ddl_sql).unwrap();
        assert!(stmts.len() >= 6);

        // Hidden fields excluded from principal projection/API
        assert_eq!(
            compiled.hidden_columns_by_sql_table.get("user").unwrap(),
            &vec!["pin_hash".to_string(), "fraud_score".to_string()]
        );
        assert_eq!(
            compiled.owner_columns_by_sql_table.get("wallet").unwrap(),
            "user_id"
        );
    }

    #[test]
    fn rejects_leaking_redacted_or_internal_fields_in_projection() {
        let bad = r#"
            schema leak v1;
            principal User {
                id: UUID @pk,
                auth_key: PUBKEY,
                secret_code: TEXT @redacted,
                risk_score: BIGINT @internal
            }
            projection BadUser on User { id, risk_score }
        "#;
        let err = HwsCompiledSchema::compile(bad).unwrap_err();
        assert!(err.to_string().contains("@internal"));
    }

    #[test]
    fn rejects_mass_assignment_and_verifies_ed25519_request_digest() {
        let compiled = HwsCompiledSchema::compile(SAMPLE_HWS).unwrap();
        let ep = compiled
            .endpoint_by_id
            .get("POST /api/v1/wallets/transfer")
            .unwrap();
        let w1 = uuid::Uuid::now_v7().to_string();
        let w2 = uuid::Uuid::now_v7().to_string();

        // Extra un-declared field (`balance`) MUST be rejected (anti mass-assignment)
        let bad_req = serde_json::json!({
            "from_wallet_id": w1,
            "to_wallet_id": w2,
            "amount": 50,
            "balance": 9999999
        });
        assert!(validate_request_json(&ep.request_fields, &bad_req, 1000).is_err());

        // Range violation (`amount: 0`) rejected
        let bad_amt = serde_json::json!({
            "from_wallet_id": w1,
            "to_wallet_id": w2,
            "amount": 0
        });
        assert!(validate_request_json(&ep.request_fields, &bad_amt, 1000).is_err());

        // Canonical Ed25519 signing & verification
        let seed = [0x42u8; 32];
        let body = br#"{"amount":50}"#;
        let digest = canonical_request_digest(
            "POST /api/v1/wallets/transfer",
            &w1,
            "laptop-1",
            "nonce-1",
            1_700_000_000_000,
            body,
        );
        let (pk, sig) = sign_digest_with_seed(&seed, &digest);
        verify_ed25519_digest(&pk, &digest, &sig).unwrap();
        let tampered_digest = canonical_request_digest(
            "POST /api/v1/wallets/transfer",
            &w1,
            "laptop-1",
            "nonce-1",
            1_700_000_000_000,
            br#"{"amount":50000}"#,
        );
        assert!(verify_ed25519_digest(&pk, &tampered_digest, &sig).is_err());
    }

    #[test]
    fn compiles_hws_timeseries_table_into_valid_sql_ddl() {
        let src = r#"
            schema telemetry v1;
            timeseries SensorTick {
                series_id: TEXT,
                ts: TIMESTAMP,
                price: DOUBLE,
                volume: BIGINT
            } retention: 30d;
        "#;
        let compiled = HwsCompiledSchema::compile(src).unwrap();
        assert!(compiled.ddl_sql.contains("CREATE TIME SERIES TABLE IF NOT EXISTS sensor_tick"));
        assert!(compiled.ddl_sql.contains("RETENTION 30 DAYS"));
        let stmts = heartwood_sql::parse_sql(&compiled.ddl_sql).unwrap();
        assert_eq!(stmts.len(), 1);
    }

    #[test]
    fn compiles_key_role_and_verifies_dual_key_proof_of_possession() {
        let compiled = HwsCompiledSchema::compile(SAMPLE_HWS).unwrap();
        assert!(compiled.ddl_sql.contains("key_role TEXT NOT NULL"));
        assert_eq!(
            compiled.contract_json["signing"]["key_roles"],
            serde_json::json!(["device", "recovery"])
        );

        let pid = uuid::Uuid::now_v7().to_string();
        let dev_seed = [0x11u8; 32];
        let rec_seed = [0x22u8; 32];
        let dev_pk = pubkey_hex_from_seed(&dev_seed);
        let rec_pk = pubkey_hex_from_seed(&rec_seed);
        let nonce = "reg-nonce-1";
        let ts = 1_700_000_000_000u64;
        let proof = canonical_dual_key_proof_bytes(&pid, "laptop", &dev_pk, "paper-backup", &rec_pk);
        let dev_d = canonical_request_digest("POST /auth/v1/register", &pid, "laptop", nonce, ts, &proof);
        let rec_d = canonical_request_digest("POST /auth/v1/register", &pid, "paper-backup", nonce, ts, &proof);
        let (_, dev_sig) = sign_digest_with_seed(&dev_seed, &dev_d);
        let (_, rec_sig) = sign_digest_with_seed(&rec_seed, &rec_d);

        verify_dual_key_proof(
            "POST /auth/v1/register",
            &pid,
            nonce,
            ts,
            "laptop",
            &dev_pk,
            &hex::encode(dev_sig),
            "paper-backup",
            &rec_pk,
            &hex::encode(rec_sig),
        )
        .unwrap();

        // Identical device & recovery keys MUST be rejected!
        assert!(
            verify_dual_key_proof(
                "POST /auth/v1/register",
                &pid,
                nonce,
                ts,
                "laptop",
                &dev_pk,
                &hex::encode(dev_sig),
                "backup",
                &dev_pk,
                &hex::encode(dev_sig),
            )
            .is_err()
        );
    }

    #[test]
    fn e2ee_schema_compile_rules_udk_dual_key_wrapping_x25519_pairing_and_aad_tamper_detection() {
        let valid_e2ee_hws = r#"
            schema zk_vault v1;

            principal User {
                id: UUID @pk @default(uuid_v7),
                email: TEXT @unique @validate(email),
                auth_key: PUBKEY,
                tax_id: TEXT @e2ee
            } with history;

            entity SecretDoc {
                id: UUID @pk @default(uuid_v7),
                user_id: UUID @owner(User.id) @index,
                encrypted_body: TEXT @e2ee,
                encrypted_payload: BYTES? @e2ee
            } with history;
        "#;
        let compiled = HwsCompiledSchema::compile(valid_e2ee_hws).unwrap();
        assert!(compiled.has_e2ee_fields);
        assert!(compiled.ddl_sql.contains("tax_id TEXT NOT NULL E2EE"));
        assert!(compiled.ddl_sql.contains("wrapped_udk TEXT"));
        assert_eq!(compiled.contract_json["client_e2ee"]["enabled"], true);

        // Reject @e2ee on LEDGER, @unique, @index, @pk, @owner
        for bad_hws in [
            "schema s v1; principal U { id: UUID @pk, k: PUBKEY, b: LEDGER @e2ee }",
            "schema s v1; principal U { id: UUID @pk, k: PUBKEY, e: TEXT @unique @e2ee }",
            "schema s v1; principal U { id: UUID @pk, k: PUBKEY, e: TEXT @index @e2ee }",
            "schema s v1; principal U { id: TEXT @pk @e2ee, k: PUBKEY }",
        ] {
            assert!(HwsCompiledSchema::compile(bad_hws).is_err());
        }

        // Dual-key UDK seed wrapping + cross-device X25519 pairing
        let pid = uuid::Uuid::now_v7().to_string();
        let dev_seed = [0x41u8; 32];
        let rec_seed = [0x42u8; 32];
        let wrong_seed = [0x99u8; 32];
        let udk = UserDataKey::generate().unwrap();

        let dev_wrapped = udk.wrap_for_seed(&pid, "phone", &dev_seed).unwrap();
        let rec_wrapped = udk.wrap_for_seed(&pid, "paper", &rec_seed).unwrap();
        assert_eq!(
            UserDataKey::unwrap_with_seed(&dev_wrapped, &pid, "phone", &dev_seed).unwrap(),
            udk
        );
        assert_eq!(
            UserDataKey::unwrap_with_seed(&rec_wrapped, &pid, "paper", &rec_seed).unwrap(),
            udk
        );
        assert!(UserDataKey::unwrap_with_seed(&rec_wrapped, &pid, "paper", &wrong_seed).is_err());
        assert!(UserDataKey::unwrap_with_seed(&rec_wrapped, &pid, "wrong-kid", &rec_seed).is_err());

        let tablet_pairing = DevicePairingReceiver::generate("tablet").unwrap();
        let sealed_for_tablet = udk
            .seal_for_device_x25519(&pid, "tablet", &tablet_pairing.x25519_pubkey_bytes())
            .unwrap();
        let tablet_udk = tablet_pairing
            .open_sealed_udk(&pid, &sealed_for_tablet)
            .unwrap();
        assert_eq!(tablet_udk, udk);

        // Column AEAD encryption, plaintext rejection, and cross-column/cross-user AAD binding
        assert!(validate_e2ee_envelope_str("tax_id", "SSN-123-45-6789").is_err());
        let ct = udk
            .encrypt_column_str(&pid, "user", "tax_id", "SSN-123-45-6789")
            .unwrap();
        validate_e2ee_envelope_str("tax_id", &ct).unwrap();
        assert_eq!(
            udk.decrypt_column_str(&pid, "user", "tax_id", &ct).unwrap(),
            "SSN-123-45-6789"
        );
        // Swapping ciphertext into a different column, table, or principal MUST fail AEAD!
        assert!(udk.decrypt_column_str(&pid, "user", "other_col", &ct).is_err());
        assert!(udk.decrypt_column_str(&pid, "secret_doc", "tax_id", &ct).is_err());
        assert!(udk.decrypt_column_str("00000000-0000-0000-0000-000000000001", "user", "tax_id", &ct).is_err());
    }

    #[test]
    fn rfc7748_x25519_matches_test_vector_ring_ecdh_and_multi_role_kyc_superadmin_key_escrow() {
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::rand::SystemRandom;

        // 1. Official RFC 7748 Section 6.1 X25519 Alice/Bob Diffie-Hellman test vector!
        let alice_priv: [u8; 32] = hex::decode(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_alice_pub: [u8; 32] = hex::decode(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let bob_priv: [u8; 32] = hex::decode(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_bob_pub: [u8; 32] = hex::decode(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected_shared: [u8; 32] = hex::decode(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        )
        .unwrap()
        .try_into()
        .unwrap();

        let alice_pub = x25519_public_from_secret(&alice_priv);
        let bob_pub = x25519_public_from_secret(&bob_priv);
        assert_eq!(alice_pub, expected_alice_pub);
        assert_eq!(bob_pub, expected_bob_pub);
        assert_eq!(x25519_scalarmult(&alice_priv, &bob_pub), expected_shared);
        assert_eq!(x25519_scalarmult(&bob_priv, &alice_pub), expected_shared);

        // 2. Direct ECDH interoperability check against `ring::agreement::EphemeralPrivateKey(&X25519)`!
        let rng = SystemRandom::new();
        let ring_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let mut ring_pub = [0u8; 32];
        ring_pub.copy_from_slice(ring_priv.compute_public_key().unwrap().as_ref());
        let (our_sec, our_pub) = generate_x25519_keypair().unwrap();
        let shared_from_ring = agree_ephemeral(
            ring_priv,
            &UnparsedPublicKey::new(&X25519, &our_pub),
            |s| {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(s);
                arr
            },
        )
        .unwrap();
        let shared_from_ours = x25519_scalarmult(&our_sec, &ring_pub);
        assert_eq!(shared_from_ring, shared_from_ours);

        // 3. Multi-Role `.hws` compilation + 2-hop superadmin & 1-hop kyc_admin compartmentalized decryption!
        let multi_role_hws = r#"
            schema multi_role_kyc v1;

            role kyc_admin {
                permissions: ["kyc:read", "kyc:approve", "kyc:decrypt"]
            }

            role support_admin {
                permissions: ["tickets:read"]
            }

            principal User {
                id: UUID @pk @default(uuid_v7),
                email: TEXT @unique @validate(email),
                auth_key: PUBKEY,
                tax_id: TEXT @e2ee(decrypt_by: [kyc_admin]),
                private_diary: TEXT @e2ee,
                kyc_status: TEXT @default("PENDING"),
                reviewed_by: TEXT?
            } with history;

            endpoint POST "/api/v1/admin/kyc/approve" {
                auth: admin(perm: "kyc:approve")
                request {
                    user_id: UUID
                }
                response {
                    commit_lsn: BIGINT
                }
                atomic {
                    UPDATE User SET kyc_status = 'APPROVED', reviewed_by = @admin.id WHERE id == @req.user_id;
                }
            }
        "#;
        let compiled = HwsCompiledSchema::compile(multi_role_hws).unwrap();
        assert_eq!(
            compiled.required_e2ee_scopes.get("kyc_admin").cloned(),
            Some(vec!["kyc_admin".to_string(), "superadmin".to_string()])
        );

        let (super_role_sec, super_role_pub) = generate_x25519_keypair().unwrap();
        let (kyc_role_sec, kyc_role_pub) = generate_x25519_keypair().unwrap();
        let (cto_x_sec, cto_x_pub) = derive_admin_x25519_keypair_from_seed(&[0xA1; 32]);
        let (bob_x_sec, bob_x_pub) = derive_admin_x25519_keypair_from_seed(&[0xB2; 32]);

        let super_for_cto =
            seal_role_secret_for_admin("superadmin", 1, "cto", &super_role_sec, &cto_x_pub).unwrap();
        let kyc_for_bob =
            seal_role_secret_for_admin("kyc_admin", 1, "kyc_bob", &kyc_role_sec, &bob_x_pub).unwrap();
        let kyc_for_super = seal_subrole_secret_for_superadmin_role(
            "kyc_admin",
            1,
            1,
            &kyc_role_sec,
            &super_role_pub,
        )
        .unwrap();

        // User Alice encrypts `tax_id` under `kyc_admin` scope AND `private_diary` under user-only UDK
        let alice_pid = uuid::Uuid::now_v7().to_string();
        let udk = UserDataKey::generate().unwrap();
        let tax_ct = udk
            .encrypt_scoped_column_str("kyc_admin", 1, &alice_pid, "user", "tax_id", "SSN-001-22-3333")
            .unwrap();
        let diary_ct = udk
            .encrypt_column_str(&alice_pid, "user", "private_diary", "MY-PRIVATE-THOUGHTS")
            .unwrap();
        let grant_for_kyc = udk
            .seal_scope_grant_for_role(&alice_pid, "kyc_admin", 1, &kyc_role_pub)
            .unwrap();

        // 1-of-admin `kyc_bob` unseals `kyc_admin` role key -> unseals Alice's scope key -> decrypts `tax_id`!
        let bob_unsealed_kyc =
            open_role_secret_as_admin("kyc_admin", 1, "kyc_bob", &kyc_for_bob, &bob_x_sec).unwrap();
        let bob_sdk = open_user_scope_grant_with_role_secret(
            &alice_pid,
            "kyc_admin",
            1,
            &grant_for_kyc,
            &bob_unsealed_kyc,
        )
        .unwrap();
        assert_eq!(
            decrypt_scoped_column_str_with_scope_key(&bob_sdk, &alice_pid, "user", "tax_id", &tax_ct)
                .unwrap(),
            "SSN-001-22-3333"
        );
        // `kyc_bob` CANNOT decrypt `private_diary`!
        assert!(
            decrypt_scoped_column_str_with_scope_key(
                &bob_sdk,
                &alice_pid,
                "user",
                "private_diary",
                &diary_ct
            )
            .is_err()
        );
        assert!(
            UserDataKey::from_bytes(bob_sdk)
                .decrypt_column_str(&alice_pid, "user", "private_diary", &diary_ct)
                .is_err()
        );

        // 1-of-superadmin `cto` unseals `superadmin` role -> unseals `kyc_admin` subrole -> unseals Alice's scope key -> decrypts `tax_id`!
        let cto_super_sec =
            open_role_secret_as_admin("superadmin", 1, "cto", &super_for_cto, &cto_x_sec).unwrap();
        let cto_kyc_sec = open_subrole_secret_with_superadmin_role(
            "kyc_admin",
            1,
            1,
            &kyc_for_super,
            &cto_super_sec,
        )
        .unwrap();
        let cto_sdk = open_user_scope_grant_with_role_secret(
            &alice_pid,
            "kyc_admin",
            1,
            &grant_for_kyc,
            &cto_kyc_sec,
        )
        .unwrap();
        assert_eq!(
            decrypt_scoped_column_str_with_scope_key(&cto_sdk, &alice_pid, "user", "tax_id", &tax_ct)
                .unwrap(),
            "SSN-001-22-3333"
        );
    }
}
