// Strict-CSP external host script (no inline JS required) bridging Dart `js_interop`
// to the dedicated off-main-thread Rust WASM Web Worker (`hw_crypto_worker.js`).
(() => {
  let worker = null;
  let nextId = 1;
  const pending = new Map();

  function getWorker() {
    if (!worker) {
      worker = new Worker('hw_crypto_worker.js', { type: 'module' });
      worker.onmessage = (ev) => {
        const { id, result } = ev.data;
        const entry = pending.get(id);
        if (entry) {
          pending.delete(id);
          entry.resolve(result);
        }
      };
      worker.onerror = (err) => {
        for (const [, entry] of pending) {
          entry.reject(err);
        }
        pending.clear();
      };
    }
    return worker;
  }

  window.heartwoodWorkerInvoke = (reqJson) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      getWorker().postMessage({ id, kind: 'invoke', payload: reqJson });
    });

  window.heartwoodWorkerGenerateKey32Hex = () =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      getWorker().postMessage({ id, kind: 'gen_key32' });
    });
})();
