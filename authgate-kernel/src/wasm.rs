/// WebAssembly bindings for the Freedom Kernel.
///
/// Build targets:
///   wasm32-unknown-unknown  (browser / Node.js via wasm-bindgen):
///     wasm-pack build --target web   -- --features wasm
///
///   wasm32-wasi (WASI-capable runtimes like Wasmtime, Wasmer):
///     cargo build --target wasm32-wasi --features wasm --no-default-features
///
/// D-20: verification runs the v2 TCB `CallGate` through `gate_wire`, the same entry point
/// as the C ABI and the PyO3 module. The legacy claims engine is not exported.
/// D-25: there is no unsigned export. Every verdict is signed; the timestamp is the
/// caller's `now`, so no host clock is needed.
///
/// JavaScript usage:
///   ```js
///   import init, { gate_execute_json_wasm, kernel_pubkey_wasm } from './authgate_kernel.js';
///   await init();
///   const r = JSON.parse(gate_execute_json_wasm(JSON.stringify({ root_key, now, action })));
///   // r: { permitted, reason, binding_hash, signature, signing_key, key_id, timestamp, nonce }
///   ```
#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

/// Verify a v2 canonical action through `CallGate`. Input/output: see `gate_wire`.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn gate_execute_json_wasm(input_json: &str) -> Result<String, JsValue> {
    crate::gate_wire::execute_json(input_json).map_err(|e| JsValue::from_str(&e))
}

/// Return this kernel instance's ed25519 verifying key (hex, 64 chars).
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn kernel_pubkey_wasm() -> String {
    crate::crypto::pubkey_hex()
}
