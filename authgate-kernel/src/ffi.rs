//! C ABI — call Freedom Kernel from any language via JSON.
//!
//! Go, C, Zig, Java (JNA), Node (ffi-napi) — all use the same .so.
//! No Python runtime required.
//!
//! D-20: `freedom_kernel_verify` runs the v2 TCB `CallGate` (via `gate_wire`), not the
//! legacy claims engine. D-25: exported symbol names equal `include/freedom_kernel.h`
//! and the Go binding (`freedom_kernel_verify`, `freedom_kernel_pubkey`).
use std::os::raw::c_char;

use crate::crypto;

/// Hard input size ceiling — prevents memory exhaustion via crafted payloads.
const MAX_INPUT_BYTES: usize = 1 << 20; // 1 MB

/// Verify a v2 canonical action through `CallGate` (JSON in → JSON out, signed).
/// Input/output format: see `gate_wire` and `include/freedom_kernel.h`.
///
/// `input_buf`  — pointer to UTF-8 JSON bytes (NOT required to be NUL-terminated)
/// `input_len`  — byte length of `input_buf` (must be ≤ FREEDOM_KERNEL_MAX_INPUT)
/// `output_buf` — caller-allocated buffer that receives the result JSON
/// `output_len` — size of `output_buf` in bytes (recommend ≥ FREEDOM_KERNEL_MAX_OUTPUT)
///
/// Returns bytes written on success (> 0), or a negative error code:
///   -1  parse / runtime error  (out_buf contains {"error":"..."})
///   -2  invalid input          (null pointer, oversized, invalid UTF-8)
///
/// # Safety
/// `input_buf` and `output_buf` must be valid for their respective lengths
/// for the duration of this call. They must not overlap.
#[no_mangle]
pub unsafe extern "C" fn freedom_kernel_verify(
    input_buf: *const c_char,
    input_len: usize,
    output_buf: *mut c_char,
    output_len: usize,
) -> i32 {
    // 1. Null pointer guards — must come first before any dereference.
    if input_buf.is_null() || output_buf.is_null() {
        // Can't write error if output_buf is null; just return.
        if !output_buf.is_null() {
            write_buf(output_buf, output_len, r#"{"error":"null pointer"}"#);
        }
        return -2;
    }

    // 2. Size limit — prevents memory exhaustion.
    if input_len > MAX_INPUT_BYTES {
        write_buf(output_buf, output_len, r#"{"error":"input too large"}"#);
        return -2;
    }

    // 3. Bounded UTF-8 decode using caller-supplied length (not NUL search).
    let bytes = unsafe { std::slice::from_raw_parts(input_buf as *const u8, input_len) };
    let input = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            write_buf(output_buf, output_len, r#"{"error":"invalid utf-8 in input"}"#);
            return -2;
        }
    };

    // 4. Verify — with catch_unwind as last-resort net (primary defense: zero-panic engine).
    //    Note: when compiled with panic = "abort" (release profile), catch_unwind is a no-op.
    let outcome = std::panic::catch_unwind(|| crate::gate_wire::execute_json(input));

    match outcome {
        Ok(Ok(json)) => {
            // A truncated verdict is not a verdict: refuse instead of writing partial JSON.
            if json.len() >= output_len {
                write_buf(output_buf, output_len, r#"{"error":"output buffer too small"}"#);
                return -1;
            }
            write_buf(output_buf, output_len, &json);
            i32::try_from(json.len()).unwrap_or(-1)
        }
        Ok(Err(e)) => {
            write_buf(output_buf, output_len, &serde_json::json!({ "error": e }).to_string());
            -1
        }
        Err(_) => {
            write_buf(output_buf, output_len, r#"{"error":"kernel panic — report as security bug"}"#);
            -1
        }
    }
}

/// Write the kernel's ed25519 verifying key (hex, 64 chars + NUL) into `out_buf`.
///
/// # Safety
/// `out_buf` must be valid and at least `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn freedom_kernel_pubkey(out_buf: *mut c_char, out_len: usize) -> i32 {
    if out_buf.is_null() {
        return -2;
    }
    write_buf(out_buf, out_len, &crypto::pubkey_hex());
    0
}

// ─── internal ────────────────────────────────────────────────────────────────

fn write_buf(buf: *mut c_char, len: usize, s: &str) {
    if len == 0 { return; }
    let bytes = s.as_bytes();
    let n = bytes.len().min(len - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
}
