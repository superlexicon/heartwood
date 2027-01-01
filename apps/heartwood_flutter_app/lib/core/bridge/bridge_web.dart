import 'dart:convert';
import 'dart:js_interop';

import 'bridge_interface.dart';

@JS('heartwoodWorkerInvoke')
external JSPromise<JSString> _jsWorkerInvoke(JSString reqJson);

@JS('heartwoodWorkerGenerateKey32Hex')
external JSPromise<JSString> _jsWorkerGenKey32();

HeartwoodPlatformBridge createPlatformBridge({String? libraryPathOverride}) =>
    const WebWasmWorkerHeartwoodBridge();

/// Web bridge (`dart:js_interop`) communicating with a dedicated off-main-thread Web Worker
/// running `heartwood-client-core` compiled to `wasm32-unknown-unknown` (`+simd128`), backed by
/// non-extractable WebCrypto IndexedDB wrapping keys (zero `localStorage` key exposure).
final class WebWasmWorkerHeartwoodBridge implements HeartwoodPlatformBridge {
  const WebWasmWorkerHeartwoodBridge();

  @override
  Future<Map<String, dynamic>> invoke(Map<String, dynamic> request) async {
    final jsResp = await _jsWorkerInvoke(jsonEncode(request).toJS).toDart;
    final decoded = jsonDecode(jsResp.toDart) as Map<String, dynamic>;
    if (decoded['ok'] != true) {
      throw Exception(decoded['error']?.toString() ?? 'WASM worker error');
    }
    final data = decoded['data'];
    if (data is Map<String, dynamic>) {
      return data;
    }
    return <String, dynamic>{'value': data};
  }

  @override
  Future<String> generateHardwareKey32Hex() async {
    final jsHex = await _jsWorkerGenKey32().toDart;
    return jsHex.toDart;
  }
}
