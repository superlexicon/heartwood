import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io' show Directory, File, Platform;
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import 'bridge_interface.dart';

typedef _HwInvokeNative = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8> reqJson);
typedef _HwInvokeDart = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8> reqJson);

typedef _HwGenKeyNative = ffi.Pointer<Utf8> Function();
typedef _HwGenKeyDart = ffi.Pointer<Utf8> Function();

typedef _HwFreeNative = ffi.Void Function(ffi.Pointer<Utf8> ptr);
typedef _HwFreeDart = void Function(ffi.Pointer<Utf8> ptr);

HeartwoodPlatformBridge createPlatformBridge({String? libraryPathOverride}) =>
    NativeFfiHeartwoodBridge(libraryPathOverride: libraryPathOverride);

/// Native C-ABI bridge (`dart:ffi`) for macOS, iOS, Android, Linux, and Windows.
///
/// Every call executes inside a background Dart [Isolate.run] so 120 Hz Flutter UI animations
/// never block on `X25519`/`Ed25519`/`ChaCha20-Poly1305` or network I/O, and private keys
/// stay strictly inside the Rust `heartwood-client-core` heap (`ZeroizingSeed32`).
final class NativeFfiHeartwoodBridge implements HeartwoodPlatformBridge {
  NativeFfiHeartwoodBridge({this.libraryPathOverride});

  final String? libraryPathOverride;

  String? _resolvedPathCache;

  String _resolveLibrarySpec() {
    if (_resolvedPathCache != null) {
      return _resolvedPathCache!;
    }
    final overridePath =
        libraryPathOverride ?? Platform.environment['HW_CORE_LIB_PATH'];
    if (overridePath != null && overridePath.trim().isNotEmpty) {
      _resolvedPathCache = overridePath.trim();
      return _resolvedPathCache!;
    }
    if (Platform.isIOS) {
      // Statically linked `libheartwood_client_core.a` inside Runner executable
      _resolvedPathCache = '@process';
      return _resolvedPathCache!;
    }

    final fileName = switch (Platform.operatingSystem) {
      'macos' => 'libheartwood_client_core.dylib',
      'windows' => 'heartwood_client_core.dll',
      _ => 'libheartwood_client_core.so',
    };

    // Check workspace build directories for zero-config developer experience (`flutter run` / `flutter test`)
    final cwd = Directory.current.path;
    final candidates = <String>[
      '$cwd/../../target/release/$fileName',
      '$cwd/../../target/debug/$fileName',
      '$cwd/target/release/$fileName',
      '$cwd/target/debug/$fileName',
    ];
    for (final candidate in candidates) {
      if (File(candidate).existsSync()) {
        _resolvedPathCache = File(candidate).resolveSymbolicLinksSync();
        return _resolvedPathCache!;
      }
    }

    _resolvedPathCache = fileName;
    return _resolvedPathCache!;
  }

  @override
  Future<Map<String, dynamic>> invoke(Map<String, dynamic> request) async {
    final libSpec = _resolveLibrarySpec();
    final reqJson = jsonEncode(request);
    final rawResp = await Isolate.run(() => _invokeFfiSync(libSpec, reqJson));
    final decoded = jsonDecode(rawResp) as Map<String, dynamic>;
    if (decoded['ok'] != true) {
      throw HeartwoodRpcException(
        decoded['error']?.toString() ?? 'Unknown Rust core error',
      );
    }
    final data = decoded['data'];
    if (data is Map<String, dynamic>) {
      return data;
    }
    return <String, dynamic>{'value': data};
  }

  @override
  Future<String> generateHardwareKey32Hex() async {
    final libSpec = _resolveLibrarySpec();
    final rawResp = await Isolate.run(() => _genKey32Sync(libSpec));
    final decoded = jsonDecode(rawResp) as Map<String, dynamic>;
    if (decoded['ok'] != true) {
      throw HeartwoodRpcException(
        decoded['error']?.toString() ?? 'CSPRNG key generation failed',
      );
    }
    return decoded['key_hex'] as String;
  }
}

ffi.DynamicLibrary _openLib(String spec) {
  if (spec == '@process') {
    return ffi.DynamicLibrary.process();
  }
  return ffi.DynamicLibrary.open(spec);
}

String _invokeFfiSync(String libSpec, String reqJson) {
  final dylib = _openLib(libSpec);
  final invokeFn = dylib
      .lookupFunction<_HwInvokeNative, _HwInvokeDart>('hw_core_invoke_json');
  final freeFn =
      dylib.lookupFunction<_HwFreeNative, _HwFreeDart>('hw_core_free_string');

  final reqPtr = reqJson.toNativeUtf8();
  ffi.Pointer<Utf8> respPtr = ffi.nullptr;
  try {
    respPtr = invokeFn(reqPtr);
    if (respPtr == ffi.nullptr) {
      return '{"ok":false,"error":"Rust core returned nullptr"}';
    }
    return respPtr.toDartString();
  } finally {
    calloc.free(reqPtr);
    if (respPtr != ffi.nullptr) {
      freeFn(respPtr);
    }
  }
}

String _genKey32Sync(String libSpec) {
  final dylib = _openLib(libSpec);
  final genFn = dylib
      .lookupFunction<_HwGenKeyNative, _HwGenKeyDart>('hw_core_generate_key32_hex');
  final freeFn =
      dylib.lookupFunction<_HwFreeNative, _HwFreeDart>('hw_core_free_string');

  ffi.Pointer<Utf8> respPtr = ffi.nullptr;
  try {
    respPtr = genFn();
    if (respPtr == ffi.nullptr) {
      return '{"ok":false,"error":"Rust CSPRNG returned nullptr"}';
    }
    return respPtr.toDartString();
  } finally {
    if (respPtr != ffi.nullptr) {
      freeFn(respPtr);
    }
  }
}

final class HeartwoodRpcException implements Exception {
  const HeartwoodRpcException(this.message);
  final String message;

  @override
  String toString() => 'HeartwoodRpcException: $message';
}
