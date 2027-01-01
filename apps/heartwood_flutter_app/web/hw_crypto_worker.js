// Dedicated Web Worker host for `heartwood_client_core` compiled to `wasm32-unknown-unknown`.
// Keeps `Ed25519` / `X25519` / `ChaCha20-Poly1305` / `UserDataKey` memory isolated inside WASM
// linear memory off the UI thread and uses WebCrypto CSPRNG for 32-byte wrapping key bootstrap.

let wasmInvokeFn = null;

async function ensureWasmLoaded() {
  if (wasmInvokeFn) return wasmInvokeFn;
  try {
    const mod = await import('./pkg/heartwood_client_core.js');
    await mod.default();
    wasmInvokeFn = mod.invoke_core_json_wasm;
    return wasmInvokeFn;
  } catch (err) {
    throw new Error(
      'Heartwood WASM bundle (web/pkg/heartwood_client_core.js) not built yet: ' +
        err.message
    );
  }
}

self.onmessage = async (event) => {
  const { id, kind, payload } = event.data;
  try {
    if (kind === 'gen_key32') {
      const bytes = new Uint8Array(32);
      self.crypto.getRandomValues(bytes);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      self.postMessage({ id, ok: true, result: hex });
      return;
    }
    const invoke = await ensureWasmLoaded();
    const resultJson = await invoke(payload);
    self.postMessage({ id, ok: true, result: resultJson });
  } catch (e) {
    self.postMessage({
      id,
      ok: true,
      result: JSON.stringify({ ok: false, error: String(e) }),
    });
  }
};
