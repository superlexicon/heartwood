//! Cross-Platform C-ABI (`dart:ffi` for macOS, iOS, Android, Linux, Windows) & WASM Entrypoints.
//!
//! Designed to be invoked from a background Dart `Isolate.run(...)` on Native or a Web Worker on Web
//! so 120 Hz Flutter UI animations never block on cryptography or network I/O, and private keys
//! never leave Rust memory.

#[cfg(not(target_arch = "wasm32"))]
use std::ffi::{CStr, CString};
#[cfg(not(target_arch = "wasm32"))]
use std::os::raw::c_char;
use std::sync::OnceLock;

use crate::client::HeartwoodClientCore;
use crate::vault::ZeroizingSeed32;

fn global_core() -> &'static HeartwoodClientCore {
    static CORE: OnceLock<HeartwoodClientCore> = OnceLock::new();
    CORE.get_or_init(HeartwoodClientCore::new)
}

#[cfg(not(target_arch = "wasm32"))]
fn global_tokio_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("hw-client-core")
            .build()
            .expect("Failed to initialize HeartwoodClientCore Tokio runtime")
    })
}

/// Async string dispatcher (usable directly in Rust tests and `wasm-bindgen` Web Worker glue).
pub async fn invoke_core_json_async(req_json: &str) -> String {
    let parsed: serde_json::Value = match serde_json::from_str(req_json) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("Invalid request JSON: {e}")
            })
            .to_string();
        }
    };
    global_core().invoke_json(parsed).await.to_string()
}

/// Dedicated off-main-thread Web Worker `wasm-bindgen` async RPC entrypoint
/// (`apps/heartwood_flutter_app/web/hw_crypto_worker.js`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn invoke_core_json_wasm(req_json: String) -> String {
    invoke_core_json_async(&req_json).await
}

/// Dedicated off-main-thread Web Worker CSPRNG 32-byte key generator (`wasm32-unknown-unknown`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn generate_key32_hex_wasm() -> String {
    match ZeroizingSeed32::generate() {
        Ok(s) => hex::encode(s.0.as_bytes()),
        Err(_) => String::new(),
    }
}

/// Synchronous blocking dispatcher designed for Flutter `Isolate.run(() => bridge.invoke(...))`.
#[cfg(not(target_arch = "wasm32"))]
pub fn invoke_core_json_blocking(req_json: &str) -> String {
    let parsed: serde_json::Value = match serde_json::from_str(req_json) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("Invalid request JSON: {e}")
            })
            .to_string();
        }
    };
    global_tokio_runtime()
        .block_on(global_core().invoke_json(parsed))
        .to_string()
}

/// Generates a fresh CSPRNG 32-byte hex key inside Rust (used by OS Keystore bootstrap on first launch).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub extern "C" fn hw_core_generate_key32_hex() -> *mut c_char {
    let resp = match ZeroizingSeed32::generate() {
        Ok(s) => serde_json::json!({ "ok": true, "key_hex": hex::encode(s.0) }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    CString::new(resp)
        .unwrap_or_else(|_| CString::new("{\"ok\":false}").unwrap())
        .into_raw()
}

/// Main C-ABI RPC entrypoint loaded via `dart:ffi` on macOS, iOS, Android, Linux, and Windows.
/// Caller MUST free the returned pointer with `hw_core_free_string`.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hw_core_invoke_json(req_json_ptr: *const c_char) -> *mut c_char {
    if req_json_ptr.is_null() {
        return CString::new("{\"ok\":false,\"error\":\"null request pointer\"}")
            .unwrap()
            .into_raw();
    }
    let req_str = unsafe { CStr::from_ptr(req_json_ptr) }.to_string_lossy();
    let out = invoke_core_json_blocking(&req_str);
    CString::new(out)
        .unwrap_or_else(|_| {
            CString::new("{\"ok\":false,\"error\":\"CString NUL error\"}").unwrap()
        })
        .into_raw()
}

/// Frees a heap-allocated `c_char*` returned by `hw_core_invoke_json` or `hw_core_generate_key32_hex`.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hw_core_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}
