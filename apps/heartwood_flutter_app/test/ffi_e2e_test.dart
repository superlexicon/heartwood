import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:heartwood_flutter_app/core/bridge/heartwood_bridge.dart';
import 'package:heartwood_flutter_app/core/client/heartwood_repository.dart';
import 'package:heartwood_flutter_app/core/keystore/hardware_keystore_service.dart';

void main() {
  test(
      'Live Dart-FFI -> Rust Core -> 5-Node AllOrNothing BFT Cluster end-to-end verification',
      () async {
    final workspaceRoot = Directory.current.parent.parent.path;
    final dylibPath =
        '$workspaceRoot/target/debug/libheartwood_client_core.dylib';
    final serverBin = '$workspaceRoot/target/debug/reference-hws-showcase';
    expect(File(dylibPath).existsSync(), isTrue);
    expect(File(serverBin).existsSync(), isTrue);

    final tmpDir = await Directory.systemTemp.createTemp('hw_flutter_e2e_');
    final bundlePath = '${tmpDir.path}/showcase_connection.json';
    final stderrBuf = StringBuffer();

    final proc = await Process.start(
      serverBin,
      [bundlePath],
      environment: {'HW_SHOWCASE_PORT': '0'},
    );
    proc.stderr.transform(utf8.decoder).listen(stderrBuf.write);

    try {
      for (var i = 0; i < 150; i++) {
        if (File(bundlePath).existsSync() &&
            File(bundlePath).lengthSync() > 64) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(
        File(bundlePath).existsSync(),
        isTrue,
        reason: 'Cluster failed to write bundle. Stderr:\n$stderrBuf',
      );
      final bundleJson = jsonDecode(await File(bundlePath).readAsString())
          as Map<String, dynamic>;

      final repo = HeartwoodRepository(
        bridge: HeartwoodCoreBridge(libraryPathOverride: dylibPath),
        keystore: InMemoryKeystoreVault(),
      );

      // 1. PFS Handshake across 5 HTTPS nodes
      final cluster = await repo.connectCluster(
        ClusterConnectionConfig.fromBundleJson(bundleJson),
      );
      expect(cluster.endpointCount, equals(5));

      // 2. Dual-Key Registration + @e2ee(decrypt_by: [kyc_admin]) + bare @e2ee
      final reg = await repo.registerDualKeyAccount(
        clusterHandle: cluster.clusterHandle,
        email: 'flutter-e2e@heartwood.io',
        displayName: 'Flutter FFI Tester',
        taxId: 'US-SSN-999-88-7777',
        privateVaultNote: 'Strictly user-only secret note',
        deviceKeyId: 'macos-desktop',
      );
      expect(reg.recoveryBackupKit, startsWith('hw_recovery_kit_v1:'));
      await repo.logoutSession(reg.sessionHandle);

      // 3. Hardware-Vault Unlock Login & Automatic UDK Decryption
      final session = await repo.loginWithStoredVault(cluster.clusterHandle);
      expect(session.profile.taxId, equals('US-SSN-999-88-7777'));
      expect(
        session.profile.privateVaultNote,
        equals('Strictly user-only secret note'),
      );
      expect(
        session.profile.taxIdCiphertext,
        startsWith('hw_e2ee_role_v1:kyc_admin:'),
      );

      // 4. Live Encrypted PFS SSE Stream + LEDGER Wallet Create/Credit/Debit + Durable ACK
      final sseChanges = <DecryptedSseEvent>[];
      final sseReady = Completer<void>();
      final sub = repo
          .subscribeWalletSse(
            sessionHandle: session.sessionHandle,
            pollInterval: const Duration(milliseconds: 60),
          )
          .listen((ev) {
        if (ev.eventType == 'ready' && !sseReady.isCompleted) {
          sseReady.complete();
        } else if (ev.eventType == 'change') {
          sseChanges.add(ev);
        }
      });
      await sseReady.future.timeout(const Duration(seconds: 5));

      final walletId = await repo.createWallet(
        sessionHandle: session.sessionHandle,
        label: 'Flutter Treasury',
        memo: 'Secret wallet memo',
        initialBalanceCents: 40000,
      );
      expect(
        await repo.creditWallet(
          sessionHandle: session.sessionHandle,
          walletId: walletId,
          amountCents: 15000,
        ),
        equals(55000),
      );
      expect(
        await repo.debitWallet(
          sessionHandle: session.sessionHandle,
          walletId: walletId,
          amountCents: 5000,
        ),
        equals(50000),
      );

      for (var i = 0; i < 40 && sseChanges.length < 3; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 60));
      }
      expect(sseChanges.length, greaterThanOrEqualTo(3));
      expect(
        sseChanges.last.payload['doc']['memo'],
        equals('Secret wallet memo'),
      );
      await repo.ackWalletSseEvent(
        sessionHandle: session.sessionHandle,
        event: sseChanges.last,
      );
      await sub.cancel();

      // 5. Multi-Device X25519 Key Pairing & Revocation
      final tabletKeystore = InMemoryKeystoreVault();
      final pairBundle = await repo.prepareSecondaryDevicePairing(
        platform: cluster.platform,
        accountId: session.accountId,
        newKeyId: 'android-tablet',
        secondaryKeystore: tabletKeystore,
      );
      await repo.approveDevicePairing(
        sessionHandle: session.sessionHandle,
        bundle: pairBundle,
      );
      await repo.revokeDeviceKey(
        sessionHandle: session.sessionHandle,
        revokeKeyId: 'android-tablet',
      );

      // 6. Chunked Encrypted Blob Upload (900 KiB across two 512 KiB chunks)
      final blobManifest = await repo.uploadChunkedBlob(
        clusterHandle: cluster.clusterHandle,
        sessionHandle: session.sessionHandle,
        bytes: List<int>.generate(900000, (i) => i & 0xff),
        mimeType: 'application/pdf',
        chunkSizeBytes: 512 * 1024,
      );
      expect(blobManifest.uploadedChunks, equals(2));

      // 7. 1-of-Admin (kyc_bob) Operational Queue, Audited 1-Hop Decryption, & KYC Approval
      final kycBob = await repo.adminLogin(
        clusterHandle: cluster.clusterHandle,
        adminId: bundleJson['demo_kyc_bob_admin_id'] as String,
        adminSeedHex: bundleJson['demo_kyc_bob_seed_hex'] as String,
      );
      final queue = await repo.adminFetchKycQueue(kycBob.adminHandle);
      expect(queue, isNotEmpty);
      final decReceipt = await repo.adminDecryptAccountScope(
        adminHandle: kycBob.adminHandle,
        targetAccount: queue.first,
        reason: 'Flutter integration test KYC check',
      );
      expect(decReceipt.decryptedTaxId, equals('US-SSN-999-88-7777'));
      expect(decReceipt.privateVaultNoteBlocked, isTrue);
      await repo.adminApproveKyc(
        adminHandle: kycBob.adminHandle,
        accountId: session.accountId,
      );

      // 8. 1-of-Superadmin 2-Hop Decryption + WORM Audit + 2-of-3 Co-Signed Unfreeze
      final sa1 = await repo.adminLogin(
        clusterHandle: cluster.clusterHandle,
        adminId: 'superadmin-1',
        adminSeedHex: bundleJson['demo_superadmin_1_seed_hex'] as String,
      );
      final sa2 = await repo.adminLogin(
        clusterHandle: cluster.clusterHandle,
        adminId: 'superadmin-2',
        adminSeedHex: bundleJson['demo_superadmin_2_seed_hex'] as String,
      );
      final saDec = await repo.adminDecryptAccountScope(
        adminHandle: sa1.adminHandle,
        targetAccount: queue.first,
        reason: 'Superadmin 2-hop compliance audit',
      );
      expect(saDec.decryptedTaxId, equals('US-SSN-999-88-7777'));
      expect(saDec.hopMode, contains('2-hop'));
      final auditEntries =
          await repo.adminFetchDecryptionAudit(sa1.adminHandle);
      expect(auditEntries.length, equals(2));

      await repo.adminEmergencyFreezeAccount(
        adminHandle: sa1.adminHandle,
        accountId: session.accountId,
        reason: 'Freeze drill',
      );
      await repo.superadminUnfreezeAccount2Of3(
        superadminHandle1: sa1.adminHandle,
        superadminHandle2: sa2.adminHandle,
        accountId: session.accountId,
        reason: '2-of-3 co-signed unfreeze drill',
      );

      await repo.logoutSession(session.sessionHandle);
    } finally {
      proc.kill(ProcessSignal.sigterm);
      await proc.exitCode.timeout(
        const Duration(seconds: 5),
        onTimeout: () {
          proc.kill(ProcessSignal.sigkill);
          return -1;
        },
      );
      if (tmpDir.existsSync()) {
        await tmpDir.delete(recursive: true);
      }
    }
  });
}
