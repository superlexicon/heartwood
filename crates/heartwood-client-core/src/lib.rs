//! Shared Pure-Rust Client Cryptography, Key Custody, & PFS Transport Core for Flutter
//! (macOS, iOS, Android, Linux, Windows via `dart:ffi`, and Web via WebAssembly Worker).

pub mod client;
pub mod ffi;
pub mod pfs;
pub mod vault;

pub use client::{HeartwoodClientCore, verify_pinned_role_key_entry};
pub use ffi::{
    hw_core_free_string, hw_core_generate_key32_hex, hw_core_invoke_json, invoke_core_json_async,
    invoke_core_json_blocking,
};
pub use pfs::{EndpointLoadTelemetry, PfsClusterTransport};
pub use vault::{
    CLIENT_VAULT_PREFIX, DecryptedSseEventDto, RECOVERY_KIT_PREFIX, SealedDeviceVaultPayload,
    ZeroizingSeed32, seal_device_vault, unseal_device_vault, wipe_bytes,
};
