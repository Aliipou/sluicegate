/**
 * freedom_kernel.h — C interface to the Freedom Kernel
 *
 * Language-agnostic AGI permission gate.
 * Load the compiled .so/.dll and call these two functions from any language:
 * C, Go, Zig, Java (JNA), Node.js (ffi-napi), Rust (cdylib), etc.
 *
 * All decisions are signed with ed25519 (canonical bytes, not JSON) so callers
 * can verify kernel attestation without trusting the calling process.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum accepted input size (1 MiB). Inputs larger than this return -2. */
#define FREEDOM_KERNEL_MAX_INPUT  (1u << 20)

/** Recommended minimum output buffer size (64 KiB). */
#define FREEDOM_KERNEL_MAX_OUTPUT (1u << 16)

/**
 * Verify a v2 canonical action through the TCB CallGate (D-20).
 *
 * All byte fields are hex strings. Unknown fields are rejected. `now` is the
 * caller's clock (Unix seconds); the kernel has no clock of its own.
 *
 * Input JSON format:
 *   {
 *     "root_key": "<32-byte ed25519 public key, hex>",
 *     "now": 1716123456,
 *     "action": {
 *       "actor_id": "<32>", "resource_hash": "<32>", "required_rights": 1,
 *       "capability_proofs": [
 *         { "proof_hash": "<32>", "subject_id": "<32>", "resource_hash": "<32>",
 *           "rights": 1, "expiry": 1716999999, "epoch": 1,
 *           "parent_hash": null,          (null = root-issued; else hex of parent proof)
 *           "signature": "<64>", "issuer_pubkey": "<32>" }
 *       ],
 *       "revocation_proofs": [ { "target_proof_hash": "<32>", "revoked_at": 0, "signature": "<64>" } ],
 *       "nonce": "<16>", "timestamp": 1716123456, "min_epoch": 1,
 *       "requires_consent": false, "consent_proofs": [],
 *       "binding_hash": "<32>"
 *     }
 *   }
 *
 * Output JSON (always signed; there is no unsigned variant):
 *   {
 *     "permitted": true,
 *     "reason": null,                     (deny reason string when permitted is false)
 *     "binding_hash": "<hex>",
 *     "signature":   "<hex ed25519 signature over canonical bytes>",
 *     "signing_key": "<hex ed25519 verifying key>",
 *     "key_id":      "<versioned key identifier>",
 *     "timestamp":   1716123456,          (= now)
 *     "nonce":       "<hex 16-byte random nonce>"
 *   }
 *
 * @param input_buf   Pointer to UTF-8 JSON bytes (NOT required to be NUL-terminated)
 * @param input_len   Byte length of input_buf (must be <= FREEDOM_KERNEL_MAX_INPUT)
 * @param output_buf  Caller-allocated buffer for the result JSON
 * @param output_len  Size of output_buf in bytes (recommend >= FREEDOM_KERNEL_MAX_OUTPUT)
 *
 * @return  > 0  bytes written to output_buf on success
 *           -1  parse / runtime error, or output_buf too small for the verdict
 *               (output_buf contains {"error":"..."})
 *           -2  invalid input: null pointer, input_len > MAX, or invalid UTF-8
 */
int32_t freedom_kernel_verify(
    const char *input_buf,
    size_t      input_len,
    char       *output_buf,
    size_t      output_len
);

/**
 * Get the kernel instance's ed25519 verifying key (hex-encoded, 64 chars + NUL).
 *
 * Use this to verify result signatures out-of-band.
 *
 * @param out_buf  Caller-allocated buffer (must be >= 65 bytes)
 * @param out_len  Size of out_buf in bytes
 * @return 0 on success, -2 on null pointer
 */
int32_t freedom_kernel_pubkey(char *out_buf, size_t out_len);

#ifdef __cplusplus
}
#endif
