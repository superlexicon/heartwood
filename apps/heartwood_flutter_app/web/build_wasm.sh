#!/usr/bin/env bash
set -euo pipefail

# Builds `heartwood-client-core` for `wasm32-unknown-unknown` (+simd128) and emits the ES-module
# Web Worker bundle into `apps/heartwood_flutter_app/web/pkg/` for `hw_crypto_worker.js`
# and `hwood app publish-static --dir ./build/web`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/pkg"

echo "[1/3] Compiling heartwood-client-core (wasm32-unknown-unknown, +simd128, release)..."
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+simd128" \
  cargo build \
  --manifest-path "${REPO_ROOT}/crates/heartwood-client-core/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release

WASM_BIN="${REPO_ROOT}/target/wasm32-unknown-unknown/release/heartwood_client_core.wasm"

echo "[2/3] Generating ES-module Web Worker bindings in ${OUT_DIR}..."
mkdir -p "${OUT_DIR}"
wasm-bindgen \
  --target web \
  --out-dir "${OUT_DIR}" \
  --out-name heartwood_client_core \
  "${WASM_BIN}"

if command -v wasm-opt >/dev/null 2>&1; then
  echo "[3/3] Running wasm-opt -Oz..."
  wasm-opt -Oz -o "${OUT_DIR}/heartwood_client_core_bg.wasm" "${OUT_DIR}/heartwood_client_core_bg.wasm"
else
  echo "[3/3] Skipping wasm-opt (not installed); WASM bundle ready at ${OUT_DIR}/heartwood_client_core.js"
fi
