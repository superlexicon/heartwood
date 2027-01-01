import 'bridge_interface.dart';
import 'bridge_stub.dart'
    if (dart.library.ffi) 'bridge_native.dart'
    if (dart.library.js_interop) 'bridge_web.dart';

export 'bridge_interface.dart' show HeartwoodPlatformBridge;

/// Platform-adaptive handle to the shared pure-Rust `heartwood-client-core` library:
/// - **macOS / iOS / Android / Linux / Windows:** Native SIMD C-ABI via `dart:ffi` inside `Isolate.run`.
/// - **Web (`flutter build web --wasm`):** Dedicated WASM SIMD128 Web Worker via `dart:js_interop`.
final class HeartwoodCoreBridge {
  HeartwoodCoreBridge({String? libraryPathOverride})
      : _delegate = createPlatformBridge(
          libraryPathOverride: libraryPathOverride,
        );

  final HeartwoodPlatformBridge _delegate;

  Future<Map<String, dynamic>> invoke(Map<String, dynamic> request) =>
      _delegate.invoke(request);

  Future<String> generateHardwareKey32Hex() =>
      _delegate.generateHardwareKey32Hex();
}
