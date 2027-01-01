import 'dart:async';

import '../bridge/heartwood_bridge.dart';
import '../keystore/hardware_keystore_service.dart';

// -----------------------------------------------------------------------------
// Strongly-Typed DTOs for All 8 Heartwood Client & Admin Design Patterns
// -----------------------------------------------------------------------------

final class ClusterConnectionConfig {
  const ClusterConnectionConfig({
    required this.platform,
    required this.endpoints,
    this.caPem,
    this.rosterPubkeys = const <int, String>{},
    this.superadminThreshold,
    this.superadminPubkeys = const <String>[],
  });

  factory ClusterConnectionConfig.fromBundleJson(Map<String, dynamic> json) {
    final rawRoster =
        (json['roster_pubkeys'] as Map<String, dynamic>?) ?? const {};
    final rawSaPubkeys =
        (json['superadmin_pubkeys'] as List<dynamic>?) ?? const [];
    return ClusterConnectionConfig(
      platform: json['platform'] as String,
      caPem: json['ca_pem'] as String?,
      endpoints: (json['endpoints'] as List<dynamic>)
          .map((e) => e.toString())
          .toList(growable: false),
      rosterPubkeys: {
        for (final entry in rawRoster.entries)
          int.parse(entry.key): entry.value.toString(),
      },
      superadminThreshold: (json['superadmin_threshold'] as num?)?.toInt(),
      superadminPubkeys: rawSaPubkeys
          .map((e) => e.toString())
          .toList(growable: false),
    );
  }

  final String platform;
  final String? caPem;
  final List<String> endpoints;
  final Map<int, String> rosterPubkeys;
  final int? superadminThreshold;
  final List<String> superadminPubkeys;
}

final class ClusterSessionInfo {
  const ClusterSessionInfo({
    required this.clusterHandle,
    required this.platform,
    required this.pfsSessionId,
    required this.handshakeNodeId,
    required this.endpointCount,
  });

  final int clusterHandle;
  final String platform;
  final String pfsSessionId;
  final int handshakeNodeId;
  final int endpointCount;
}

final class AccountProfile {
  const AccountProfile({
    required this.id,
    required this.email,
    required this.displayName,
    required this.taxId,
    required this.taxIdCiphertext,
    required this.privateVaultNote,
    required this.privateVaultNoteCiphertext,
    required this.kycStatus,
    this.reviewedBy,
  });

  factory AccountProfile.fromJson(Map<String, dynamic> json) {
    return AccountProfile(
      id: json['id']?.toString() ?? '',
      email: json['email']?.toString() ?? '',
      displayName: json['display_name']?.toString() ?? '',
      taxId: json['tax_id']?.toString() ?? '',
      taxIdCiphertext:
          json['tax_id_ciphertext']?.toString() ?? json['tax_id']?.toString() ?? '',
      privateVaultNote: json['private_vault_note']?.toString() ?? '',
      privateVaultNoteCiphertext:
          json['private_vault_note_ciphertext']?.toString() ??
              json['private_vault_note']?.toString() ??
              '',
      kycStatus: json['kyc_status']?.toString() ?? 'PENDING',
      reviewedBy: json['reviewed_by']?.toString(),
    );
  }

  final String id;
  final String email;
  final String displayName;
  final String taxId;
  final String taxIdCiphertext;
  final String privateVaultNote;
  final String privateVaultNoteCiphertext;
  final String kycStatus;
  final String? reviewedBy;
}

final class RegistrationReceipt {
  const RegistrationReceipt({
    required this.sessionHandle,
    required this.accountId,
    required this.deviceKeyId,
    required this.devicePubkeyHex,
    required this.recoveryKeyId,
    required this.recoveryPubkeyHex,
    required this.recoveryBackupKit,
    required this.sealedVaultBlob,
    required this.commitLsn,
  });

  final int sessionHandle;
  final String accountId;
  final String deviceKeyId;
  final String devicePubkeyHex;
  final String recoveryKeyId;
  final String recoveryPubkeyHex;
  final String recoveryBackupKit;
  final String sealedVaultBlob;
  final int commitLsn;
}

final class DeviceKeyRecord {
  const DeviceKeyRecord({
    required this.keyId,
    required this.keyRole,
    required this.pubkeyHex,
    required this.label,
    required this.revokedAt,
  });

  factory DeviceKeyRecord.fromJson(Map<String, dynamic> json) {
    return DeviceKeyRecord(
      keyId: json['key_id']?.toString() ?? '',
      keyRole: json['key_role']?.toString() ?? 'device',
      pubkeyHex: json['pubkey']?.toString() ?? '',
      label: json['label']?.toString() ?? '',
      revokedAt: (json['revoked_at'] as num?)?.toInt() ?? 0,
    );
  }

  final String keyId;
  final String keyRole;
  final String pubkeyHex;
  final String label;
  final int revokedAt;

  bool get isActive => revokedAt == 0;
}

final class LoginSessionInfo {
  const LoginSessionInfo({
    required this.sessionHandle,
    required this.accountId,
    required this.keyId,
    required this.pubkeyHex,
    required this.profile,
    required this.keys,
  });

  final int sessionHandle;
  final String accountId;
  final String keyId;
  final String pubkeyHex;
  final AccountProfile profile;
  final List<DeviceKeyRecord> keys;
}

final class DevicePairingBundle {
  const DevicePairingBundle({
    required this.newKeyId,
    required this.newEd25519PubkeyHex,
    required this.newX25519PubkeyHex,
    required this.pendingSealedVaultBlob,
  });

  final String newKeyId;
  final String newEd25519PubkeyHex;
  final String newX25519PubkeyHex;
  final String pendingSealedVaultBlob;
}

final class WalletDoc {
  const WalletDoc({
    required this.id,
    required this.label,
    required this.memo,
    required this.memoCiphertext,
    required this.balanceCents,
  });

  factory WalletDoc.fromJson(Map<String, dynamic> json) {
    return WalletDoc(
      id: json['id']?.toString() ?? '',
      label: json['label']?.toString() ?? '',
      memo: json['memo']?.toString() ?? '',
      memoCiphertext:
          json['memo_ciphertext']?.toString() ?? json['memo']?.toString() ?? '',
      balanceCents: (json['balance'] as num?)?.toInt() ?? 0,
    );
  }

  final String id;
  final String label;
  final String memo;
  final String memoCiphertext;
  final int balanceCents;
}

final class DecryptedSseEvent {
  const DecryptedSseEvent({
    required this.eventType,
    required this.lsn,
    required this.seq,
    required this.eventHash,
    required this.servedByEndpoint,
    required this.payload,
  });

  factory DecryptedSseEvent.fromJson(Map<String, dynamic> json) {
    return DecryptedSseEvent(
      eventType: json['event_type']?.toString() ?? 'message',
      lsn: (json['lsn'] as num?)?.toInt() ?? 0,
      seq: (json['seq'] as num?)?.toInt() ?? 0,
      eventHash: json['event_hash']?.toString() ?? '',
      servedByEndpoint: json['served_by_endpoint']?.toString() ?? '',
      payload: (json['payload'] as Map<String, dynamic>?) ?? const {},
    );
  }

  final String eventType;
  final int lsn;
  final int seq;
  final String eventHash;
  final String servedByEndpoint;
  final Map<String, dynamic> payload;
}

final class BlobUploadManifest {
  const BlobUploadManifest({
    required this.blobId,
    required this.totalSize,
    required this.uploadedChunks,
    required this.mimeType,
  });

  factory BlobUploadManifest.fromJson(Map<String, dynamic> json) {
    return BlobUploadManifest(
      blobId: json['blob_id']?.toString() ?? '',
      totalSize: (json['total_size'] as num?)?.toInt() ?? 0,
      uploadedChunks: (json['uploaded_chunks'] as num?)?.toInt() ?? 0,
      mimeType: json['mime_type']?.toString() ?? 'application/octet-stream',
    );
  }

  final String blobId;
  final int totalSize;
  final int uploadedChunks;
  final String mimeType;
}

final class AdminSessionInfo {
  const AdminSessionInfo({
    required this.adminHandle,
    required this.adminId,
    required this.ed25519PubkeyHex,
    required this.x25519PubkeyHex,
  });

  final int adminHandle;
  final String adminId;
  final String ed25519PubkeyHex;
  final String x25519PubkeyHex;
}

final class AdminDecryptionReceipt {
  const AdminDecryptionReceipt({
    required this.auditLsn,
    required this.decryptedByAdmin,
    required this.hopMode,
    required this.decryptedTaxId,
    required this.privateVaultNoteBlocked,
  });

  final int auditLsn;
  final String decryptedByAdmin;
  final String hopMode;
  final String decryptedTaxId;
  final bool privateVaultNoteBlocked;
}

// -----------------------------------------------------------------------------
// Reference Repository Implementing All 8 Heartwood Client & Admin Patterns
// -----------------------------------------------------------------------------

final class HeartwoodRepository {
  HeartwoodRepository({
    required this.bridge,
    required this.keystore,
  });

  final HeartwoodCoreBridge bridge;
  final HardwareKeystoreVault keystore;

  /// Pattern 1: Connect to the 5-node Unified-Port HTTPS Cluster via `X25519 + Ed25519` PFS.
  Future<ClusterSessionInfo> connectCluster(ClusterConnectionConfig cfg) async {
    final resp = await bridge.invoke({
      'action': 'connect_cluster',
      'platform': cfg.platform,
      'ca_pem': cfg.caPem,
      'endpoints': cfg.endpoints,
      'roster_pubkeys': {
        for (final e in cfg.rosterPubkeys.entries) e.key.toString(): e.value,
      },
      if (cfg.superadminThreshold != null && cfg.superadminThreshold! > 0)
        'superadmin_threshold': cfg.superadminThreshold,
      if (cfg.superadminPubkeys.isNotEmpty)
        'superadmin_pubkeys': cfg.superadminPubkeys,
    });
    return ClusterSessionInfo(
      clusterHandle: (resp['cluster_handle'] as num).toInt(),
      platform: resp['platform'] as String,
      pfsSessionId: resp['pfs_session_id'] as String,
      handshakeNodeId: (resp['handshake_node_id'] as num).toInt(),
      endpointCount: (resp['endpoint_count'] as num).toInt(),
    );
  }

  /// Pattern 2: Self-Custodial Dual-Key Registration (`device` + `recovery`) + `@e2ee` & `@e2ee(decrypt_by)`.
  Future<RegistrationReceipt> registerDualKeyAccount({
    required int clusterHandle,
    required String email,
    required String displayName,
    required String taxId,
    required String privateVaultNote,
    String deviceKeyId = 'primary-device',
    String recoveryKeyId = 'paper-recovery',
  }) async {
    final hwWrappingKey =
        await keystore.getOrCreateHardwareWrappingKeyHex(bridge);
    final resp = await bridge.invoke({
      'action': 'register_account',
      'cluster_handle': clusterHandle,
      'email': email,
      'display_name': displayName,
      'tax_id': taxId,
      'private_vault_note': privateVaultNote,
      'device_key_id': deviceKeyId,
      'recovery_key_id': recoveryKeyId,
      'hardware_wrapping_key_hex': hwWrappingKey,
    });
    final sealedBlob = resp['sealed_vault_blob'] as String;
    await keystore.saveSealedVaultBlob(sealedBlob);
    return RegistrationReceipt(
      sessionHandle: (resp['session_handle'] as num).toInt(),
      accountId: resp['account_id'] as String,
      deviceKeyId: resp['device_key_id'] as String,
      devicePubkeyHex: resp['device_pubkey_hex'] as String,
      recoveryKeyId: resp['recovery_key_id'] as String,
      recoveryPubkeyHex: resp['recovery_pubkey_hex'] as String,
      recoveryBackupKit: resp['recovery_backup_kit'] as String,
      sealedVaultBlob: sealedBlob,
      commitLsn: (resp['commit_lsn'] as num).toInt(),
    );
  }

  /// Pattern 3a: Daily Hardware-Keystore Vault Unlock & Signed PKI Login (`GET /auth/v1/keys`).
  Future<LoginSessionInfo> loginWithStoredVault(int clusterHandle) async {
    final sealedBlob = await keystore.loadSealedVaultBlob();
    if (sealedBlob == null || sealedBlob.isEmpty) {
      throw StateError('No sealed device vault found in local keystore');
    }
    final hwWrappingKey =
        await keystore.getOrCreateHardwareWrappingKeyHex(bridge);
    final resp = await bridge.invoke({
      'action': 'login_with_vault',
      'cluster_handle': clusterHandle,
      'hardware_wrapping_key_hex': hwWrappingKey,
      'sealed_vault_blob': sealedBlob,
    });
    return LoginSessionInfo(
      sessionHandle: (resp['session_handle'] as num).toInt(),
      accountId: resp['account_id'] as String,
      keyId: resp['key_id'] as String,
      pubkeyHex: resp['pubkey_hex'] as String,
      profile: AccountProfile.fromJson(resp['profile'] as Map<String, dynamic>),
      keys: (resp['keys'] as List<dynamic>)
          .map((e) => DeviceKeyRecord.fromJson(e as Map<String, dynamic>))
          .toList(growable: false),
    );
  }

  /// Pattern 3b: Offline Paper Recovery Kit Account Restore (Zero SMS/Email!).
  Future<LoginSessionInfo> recoverAccountWithBackupKit({
    required int clusterHandle,
    required String recoveryBackupKit,
    required String newDeviceKeyId,
    String? revokeOldKeyId,
  }) async {
    final hwWrappingKey =
        await keystore.getOrCreateHardwareWrappingKeyHex(bridge);
    final resp = await bridge.invoke({
      'action': 'recover_with_backup_key',
      'cluster_handle': clusterHandle,
      'recovery_backup_kit': recoveryBackupKit,
      'new_device_key_id': newDeviceKeyId,
      'revoke_old_key_id': revokeOldKeyId,
      'hardware_wrapping_key_hex': hwWrappingKey,
    });
    await keystore.saveSealedVaultBlob(resp['sealed_vault_blob'] as String);
    final sh = (resp['session_handle'] as num).toInt();
    final keys = await listDeviceKeys(sh);
    return LoginSessionInfo(
      sessionHandle: sh,
      accountId: resp['account_id'] as String,
      keyId: resp['new_device_key_id'] as String,
      pubkeyHex: resp['new_device_pubkey_hex'] as String,
      profile: AccountProfile.fromJson(resp['profile'] as Map<String, dynamic>),
      keys: keys,
    );
  }

  Future<void> logoutSession(int sessionHandle) async {
    await bridge.invoke({
      'action': 'logout_session',
      'session_handle': sessionHandle,
    });
  }

  /// Pattern 4: Multi-Device Key Pairing (`X25519`-sealed `UDK`) & Instant Key Revocation.
  Future<List<DeviceKeyRecord>> listDeviceKeys(int sessionHandle) async {
    final resp = await bridge.invoke({
      'action': 'list_device_keys',
      'session_handle': sessionHandle,
    });
    return (resp['keys'] as List<dynamic>)
        .map((e) => DeviceKeyRecord.fromJson(e as Map<String, dynamic>))
        .toList(growable: false);
  }

  Future<DevicePairingBundle> prepareSecondaryDevicePairing({
    required String platform,
    required String accountId,
    required String newKeyId,
    required HardwareKeystoreVault secondaryKeystore,
  }) async {
    final hwKey =
        await secondaryKeystore.getOrCreateHardwareWrappingKeyHex(bridge);
    final resp = await bridge.invoke({
      'action': 'prepare_device_pairing',
      'platform': platform,
      'account_id': accountId,
      'new_key_id': newKeyId,
      'hardware_wrapping_key_hex': hwKey,
    });
    final blob = resp['pending_sealed_vault_blob'] as String;
    await secondaryKeystore.saveSealedVaultBlob(blob);
    return DevicePairingBundle(
      newKeyId: resp['new_key_id'] as String,
      newEd25519PubkeyHex: resp['new_ed25519_pubkey_hex'] as String,
      newX25519PubkeyHex: resp['new_x25519_pubkey_hex'] as String,
      pendingSealedVaultBlob: blob,
    );
  }

  Future<int> approveDevicePairing({
    required int sessionHandle,
    required DevicePairingBundle bundle,
    String label = 'Paired Secondary Device',
  }) async {
    final resp = await bridge.invoke({
      'action': 'approve_device_pairing',
      'session_handle': sessionHandle,
      'new_key_id': bundle.newKeyId,
      'new_ed25519_pubkey_hex': bundle.newEd25519PubkeyHex,
      'new_x25519_pubkey_hex': bundle.newX25519PubkeyHex,
      'label': label,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  Future<int> revokeDeviceKey({
    required int sessionHandle,
    required String revokeKeyId,
  }) async {
    final resp = await bridge.invoke({
      'action': 'revoke_device_key',
      'session_handle': sessionHandle,
      'revoke_key_id': revokeKeyId,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  /// Pattern 5: User-Only `@e2ee` Profile Hydration & Vault Note Mutation.
  Future<AccountProfile> getMyProfile(int sessionHandle) async {
    final resp = await bridge.invoke({
      'action': 'get_my_profile',
      'session_handle': sessionHandle,
    });
    return AccountProfile.fromJson(resp);
  }

  Future<int> updateVaultNote({
    required int sessionHandle,
    required String privateVaultNote,
  }) async {
    final resp = await bridge.invoke({
      'action': 'update_vault_note',
      'session_handle': sessionHandle,
      'private_vault_note': privateVaultNote,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  /// Pattern 6: Signed `.hws` `LEDGER` Wallets (`create`, `CREDIT`, `DEBIT`, causal query).
  Future<String> createWallet({
    required int sessionHandle,
    required String label,
    required String memo,
    required int initialBalanceCents,
  }) async {
    final resp = await bridge.invoke({
      'action': 'create_wallet',
      'session_handle': sessionHandle,
      'label': label,
      'memo': memo,
      'initial_balance': initialBalanceCents,
    });
    return resp['wallet_id'] as String;
  }

  Future<int> creditWallet({
    required int sessionHandle,
    required String walletId,
    required int amountCents,
  }) async {
    final resp = await bridge.invoke({
      'action': 'credit_wallet',
      'session_handle': sessionHandle,
      'wallet_id': walletId,
      'amount': amountCents,
    });
    return (resp['new_balance'] as num).toInt();
  }

  Future<int> debitWallet({
    required int sessionHandle,
    required String walletId,
    required int amountCents,
  }) async {
    final resp = await bridge.invoke({
      'action': 'debit_wallet',
      'session_handle': sessionHandle,
      'wallet_id': walletId,
      'amount': amountCents,
    });
    return (resp['new_balance'] as num).toInt();
  }

  Future<List<WalletDoc>> listWallets(int sessionHandle) async {
    final resp = await bridge.invoke({
      'action': 'list_wallets',
      'session_handle': sessionHandle,
    });
    return ((resp['items'] as List<dynamic>?) ?? const [])
        .map((e) => WalletDoc.fromJson(e as Map<String, dynamic>))
        .toList(growable: false);
  }

  /// Pattern 7: Live Encrypted PFS `SSE` Stream (`GET /realtime/v1/my_wallets`) + Durable Ack.
  Stream<DecryptedSseEvent> subscribeWalletSse({
    required int sessionHandle,
    int? lastEventId,
    Duration pollInterval = const Duration(milliseconds: 120),
  }) {
    late final StreamController<DecryptedSseEvent> controller;
    Timer? timer;

    controller = StreamController<DecryptedSseEvent>(
      onListen: () async {
        try {
          await bridge.invoke({
            'action': 'start_wallet_sse',
            'session_handle': sessionHandle,
            'last_event_id': ?lastEventId,
          });
          timer = Timer.periodic(pollInterval, (_) async {
            if (controller.isClosed) return;
            try {
              final polled = await bridge.invoke({
                'action': 'poll_wallet_sse',
                'session_handle': sessionHandle,
              });
              final list = (polled['events'] as List<dynamic>?) ?? const [];
              for (final raw in list) {
                if (!controller.isClosed) {
                  controller.add(
                    DecryptedSseEvent.fromJson(raw as Map<String, dynamic>),
                  );
                }
              }
            } catch (_) {
              // Session closed/logged out
            }
          });
        } catch (e, st) {
          if (!controller.isClosed) {
            controller.addError(e, st);
          }
        }
      },
      onCancel: () async {
        timer?.cancel();
        try {
          await bridge.invoke({
            'action': 'stop_wallet_sse',
            'session_handle': sessionHandle,
          });
        } catch (_) {}
      },
    );
    return controller.stream;
  }

  Future<void> ackWalletSseEvent({
    required int sessionHandle,
    required DecryptedSseEvent event,
  }) async {
    await bridge.invoke({
      'action': 'ack_wallet_sse',
      'session_handle': sessionHandle,
      'acked_lsn': event.lsn,
      'acked_seq': event.seq,
      'event_hash': event.eventHash,
    });
  }

  /// Pattern 8a: Halt-Free Chunked Encrypted Blob Upload (`<= 2 MiB` chunks).
  Future<BlobUploadManifest> uploadChunkedBlob({
    required int clusterHandle,
    required int sessionHandle,
    required List<int> bytes,
    String mimeType = 'application/octet-stream',
    int chunkSizeBytes = 512 * 1024,
  }) async {
    final hexBuf = StringBuffer();
    for (final b in bytes) {
      hexBuf.write((b & 0xff).toRadixString(16).padLeft(2, '0'));
    }
    final resp = await bridge.invoke({
      'action': 'upload_chunked_blob',
      'cluster_handle': clusterHandle,
      'session_handle': sessionHandle,
      'mime_type': mimeType,
      'data_hex': hexBuf.toString(),
      'chunk_size_bytes': chunkSizeBytes,
    });
    return BlobUploadManifest.fromJson(resp);
  }

  /// Pattern 8b: `1`-of-Admin Operational (`kyc_admin`) & `2`-of-`3` `superadmin` Governance Calls.
  Future<AdminSessionInfo> adminLogin({
    required int clusterHandle,
    required String adminId,
    required String adminSeedHex,
  }) async {
    final resp = await bridge.invoke({
      'action': 'admin_login',
      'cluster_handle': clusterHandle,
      'admin_id': adminId,
      'admin_seed_hex': adminSeedHex,
    });
    return AdminSessionInfo(
      adminHandle: (resp['admin_handle'] as num).toInt(),
      adminId: resp['admin_id'] as String,
      ed25519PubkeyHex: resp['ed25519_pubkey_hex'] as String,
      x25519PubkeyHex: resp['x25519_pubkey_hex'] as String,
    );
  }

  Future<List<AccountProfile>> adminFetchKycQueue(int adminHandle) async {
    final resp = await bridge.invoke({
      'action': 'admin_kyc_queue',
      'admin_handle': adminHandle,
    });
    return ((resp['items'] as List<dynamic>?) ?? const [])
        .map((e) => AccountProfile.fromJson(e as Map<String, dynamic>))
        .toList(growable: false);
  }

  Future<AdminDecryptionReceipt> adminDecryptAccountScope({
    required int adminHandle,
    required AccountProfile targetAccount,
    required String reason,
    String scope = 'kyc_admin',
  }) async {
    final resp = await bridge.invoke({
      'action': 'admin_decrypt_account_scope',
      'admin_handle': adminHandle,
      'target_account_id': targetAccount.id,
      'scope': scope,
      'reason': reason,
      'tax_id_ciphertext': targetAccount.taxIdCiphertext,
      'private_vault_note_ciphertext': targetAccount.privateVaultNoteCiphertext,
    });
    return AdminDecryptionReceipt(
      auditLsn: (resp['audit_lsn'] as num).toInt(),
      decryptedByAdmin: resp['decrypted_by_admin'] as String,
      hopMode: resp['hop_mode'] as String,
      decryptedTaxId: resp['decrypted_tax_id'] as String,
      privateVaultNoteBlocked: resp['private_vault_note_blocked'] == true,
    );
  }

  Future<int> adminApproveKyc({
    required int adminHandle,
    required String accountId,
  }) async {
    final resp = await bridge.invoke({
      'action': 'admin_kyc_approve',
      'admin_handle': adminHandle,
      'account_id': accountId,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  Future<List<Map<String, dynamic>>> adminFetchDecryptionAudit(
    int adminHandle,
  ) async {
    final resp = await bridge.invoke({
      'action': 'admin_decryption_audit',
      'admin_handle': adminHandle,
    });
    return ((resp['audit_entries'] as List<dynamic>?) ?? const [])
        .cast<Map<String, dynamic>>();
  }

  Future<int> adminEmergencyFreezeAccount({
    required int adminHandle,
    required String accountId,
    required String reason,
  }) async {
    final resp = await bridge.invoke({
      'action': 'admin_emergency_freeze',
      'admin_handle': adminHandle,
      'account_id': accountId,
      'reason': reason,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  Future<int> superadminUnfreezeAccount2Of3({
    required int superadminHandle1,
    required int superadminHandle2,
    required String accountId,
    required String reason,
  }) async {
    final resp = await bridge.invoke({
      'action': 'superadmin_unfreeze_2of3',
      'superadmin_handle_1': superadminHandle1,
      'superadmin_handle_2': superadminHandle2,
      'account_id': accountId,
      'reason': reason,
    });
    return (resp['commit_lsn'] as num).toInt();
  }

  Future<Map<String, dynamic>> superadminRollbackDryRun({
    required int superadminHandle,
    required int targetLsn,
  }) =>
      bridge.invoke({
        'action': 'superadmin_rollback_dry_run',
        'superadmin_handle': superadminHandle,
        'target_lsn': targetLsn,
      });
}
