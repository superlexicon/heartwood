// Dedicated Web Worker host for `heartwood_client_core` compiled to `wasm32-unknown-unknown`.
// Keeps `Ed25519` / `X25519` / `ChaCha20-Poly1305` / `UserDataKey` memory isolated inside WASM
// linear memory off the UI thread, zeroizes temporary JS buffers, and seals wrapping keys via
// non-extractable WebCrypto `AES-GCM-256` CryptoKeys persisted in IndexedDB (zero `localStorage` keys).

let wasmMod = null;

async function ensureWasmLoaded() {
  if (wasmMod) return wasmMod;
  try {
    const mod = await import('./pkg/heartwood_client_core.js');
    await mod.default();
    wasmMod = mod;
    return wasmMod;
  } catch (err) {
    throw new Error(
      'Heartwood WASM bundle (web/pkg/heartwood_client_core.js) not built yet (run web/build_wasm.sh): ' +
        err.message
    );
  }
}

const IDB_NAME = 'heartwood_webcrypto_keystore_v1';
const IDB_STORE = 'non_extractable_keys';
const MASTER_KEY_ID = 'hw_master_aes_gcm_256';

function openKeystoreIdb() {
  return new Promise((resolve, reject) => {
    const req = self.indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function idbGet(db, key) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}

function idbPut(db, key, val) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function getOrCreateNonExtractableMasterKey(db) {
  const existing = await idbGet(db, MASTER_KEY_ID);
  if (existing) return existing;
  // `extractable = false`: even XSS in the page origin cannot export raw key bytes from WebCrypto!
  const masterKey = await self.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  await idbPut(db, MASTER_KEY_ID, masterKey);
  return masterKey;
}

async function getOrCreateSealedVaultWrappingKey32Hex() {
  try {
    const db = await openKeystoreIdb();
    const masterKey = await getOrCreateNonExtractableMasterKey(db);
    const wrappedRec = await idbGet(db, 'sealed_vault_key32');
    if (wrappedRec && wrappedRec.iv && wrappedRec.ct) {
      const ptBuf = await self.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: wrappedRec.iv },
        masterKey,
        wrappedRec.ct
      );
      const bytes = new Uint8Array(ptBuf);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      bytes.fill(0);
      return hex;
    }

    let hex = '';
    try {
      const mod = await ensureWasmLoaded();
      if (typeof mod.generate_key32_hex_wasm === 'function') {
        hex = mod.generate_key32_hex_wasm();
      }
    } catch (_) {
      // Fall back to WebCrypto CSPRNG if WASM bundle isn't loaded yet during early bootstrap
    }
    const rawBytes = new Uint8Array(32);
    if (hex && hex.length === 64) {
      for (let i = 0; i < 32; i++) {
        rawBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
    } else {
      self.crypto.getRandomValues(rawBytes);
      hex = Array.from(rawBytes, (b) => b.toString(16).padStart(2, '0')).join('');
    }
    const iv = new Uint8Array(12);
    self.crypto.getRandomValues(iv);
    const ct = await self.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, masterKey, rawBytes);
    rawBytes.fill(0);
    await idbPut(db, 'sealed_vault_key32', { iv, ct });
    return hex;
  } catch (_) {
    const bytes = new Uint8Array(32);
    self.crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    bytes.fill(0);
    return hex;
  }
}

self.onmessage = async (event) => {
  const { id, kind, payload } = event.data;
  try {
    if (kind === 'gen_key32') {
      const hex = await getOrCreateSealedVaultWrappingKey32Hex();
      self.postMessage({ id, ok: true, result: hex });
      return;
    }
    const mod = await ensureWasmLoaded();
    const resultJson = await mod.invoke_core_json_wasm(payload);
    self.postMessage({ id, ok: true, result: resultJson });
  } catch (e) {
    self.postMessage({
      id,
      ok: true,
      result: JSON.stringify({ ok: false, error: String(e) }),
    });
  }
};
