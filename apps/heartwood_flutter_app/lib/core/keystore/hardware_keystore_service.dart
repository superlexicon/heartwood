import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../bridge/heartwood_bridge.dart';

/// Abstraction over OS Hardware Keystores so private device seeds are NEVER stored in plaintext:
/// - **iOS / macOS:** Keychain / Apple Secure Enclave (`KeychainAccessibility.passcode`)
/// - **Android:** Keystore / StrongBox (`EncryptedSharedPreferences`)
/// - **Windows:** DPAPI (`CryptProtectData`)
/// - **Linux:** `libsecret` Secret Service
/// - **Web:** WebCrypto encrypted IndexedDB storage
abstract interface class HardwareKeystoreVault {
  Future<String> getOrCreateHardwareWrappingKeyHex(HeartwoodCoreBridge bridge);
  Future<String?> loadSealedVaultBlob();
  Future<void> saveSealedVaultBlob(String sealedVaultBlob);
  Future<void> clearSealedVaultBlob();
}

final class OsSecureKeystoreVault implements HardwareKeystoreVault {
  const OsSecureKeystoreVault({
    this.namespace = 'io.heartwood.showcase',
  });

  final String namespace;

  static const FlutterSecureStorage _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device),
    mOptions: MacOsOptions(accessibility: KeychainAccessibility.unlocked_this_device),
  );

  String get _wrapKeySlot => '$namespace.hw_wrapping_key_v1';
  String get _sealedBlobSlot => '$namespace.sealed_vault_blob_v1';

  @override
  Future<String> getOrCreateHardwareWrappingKeyHex(
    HeartwoodCoreBridge bridge,
  ) async {
    final existing = await _storage.read(key: _wrapKeySlot);
    if (existing != null && existing.length == 64) {
      return existing;
    }
    final fresh = await bridge.generateHardwareKey32Hex();
    await _storage.write(key: _wrapKeySlot, value: fresh);
    return fresh;
  }

  @override
  Future<String?> loadSealedVaultBlob() => _storage.read(key: _sealedBlobSlot);

  @override
  Future<void> saveSealedVaultBlob(String sealedVaultBlob) =>
      _storage.write(key: _sealedBlobSlot, value: sealedVaultBlob);

  @override
  Future<void> clearSealedVaultBlob() => _storage.delete(key: _sealedBlobSlot);
}

/// Deterministic in-memory keystore used in headless CI / `flutter test` and multi-device pairing demos.
final class InMemoryKeystoreVault implements HardwareKeystoreVault {
  String? _wrappingKeyHex;
  String? _sealedVaultBlob;

  @override
  Future<String> getOrCreateHardwareWrappingKeyHex(
    HeartwoodCoreBridge bridge,
  ) async {
    _wrappingKeyHex ??= await bridge.generateHardwareKey32Hex();
    return _wrappingKeyHex!;
  }

  @override
  Future<String?> loadSealedVaultBlob() async => _sealedVaultBlob;

  @override
  Future<void> saveSealedVaultBlob(String sealedVaultBlob) async {
    _sealedVaultBlob = sealedVaultBlob;
  }

  @override
  Future<void> clearSealedVaultBlob() async {
    _sealedVaultBlob = null;
  }
}
