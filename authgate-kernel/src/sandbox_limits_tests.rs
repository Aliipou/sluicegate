//! Resource-limit and host-call tests for the WASM sandbox (CEE finding C5).
//!
//! Written against the public API with the default limits, so that they also run
//! (and fail) on the executor before the limits existed:
//! - an infinite loop must trap on fuel (guarded by a wall-clock timeout so the
//!   unfixed executor fails instead of hanging),
//! - memory beyond the cap must fail, at instantiation and on `memory.grow`,
//! - output beyond the byte cap must fail closed,
//! - an unmediated host call must not report success.

use super::*;
use crate::tcb::types::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::sync::mpsc;
use std::time::Duration;

const ACTOR: [u8; 32] = [0xAA; 32];
const RESOURCE: [u8; 32] = [0xBB; 32];
const NOW: u64 = 10_000;

fn make_action(root_sk: &SigningKey, rights: Rights) -> CanonicalAction {
    let mut p = CapabilityProof {
        version: PROTOCOL_VERSION,
        sig_alg: SIG_ALG_ED25519,
        proof_hash: [0; 32],
        subject_id: ACTOR,
        resource_hash: RESOURCE,
        rights,
        expiry: 99_999,
        epoch: 1,
        issuer: IssuerRef::Root,
        signature: [0; 64],
        issuer_pubkey: root_sk.verifying_key().to_bytes(),
    };
    p.signature = root_sk.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    let mut a = CanonicalAction {
        version: PROTOCOL_VERSION,
        actor_id: ACTOR,
        resource_hash: RESOURCE,
        required_rights: rights,
        capability_proofs: vec![p],
        nonce: [0xEE; 16],
        timestamp: NOW,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

/// Run `wat` with `rights` on a fresh executor with default limits, on a worker
/// thread. Panics if it has not returned within 60 s (an unbounded executor).
fn run(rights: Rights, wat: &'static str) -> SandboxResult {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let root_sk = SigningKey::generate(&mut OsRng);
        let executor = SandboxedExecutor::new(root_sk.verifying_key(), crate::tcb::call_gate::TrustedState::new(1));
        let action = make_action(&root_sk, rights);
        let wasm = wat::parse_str(wat).expect("valid WAT");
        let _ = tx.send(executor.execute(&action, &wasm, vec![], NOW));
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("sandbox did not return within 60 s: execution is not bounded")
}

fn assert_runtime_error_mentions(result: &SandboxResult, needle: &str) {
    let msg = result
        .error_message()
        .unwrap_or_else(|| panic!("expected RuntimeError, got {result:?}"));
    assert!(
        msg.to_lowercase().contains(needle),
        "error should mention {needle:?}: {msg}"
    );
}

#[test]
fn infinite_loop_traps_on_fuel() {
    let r = run(
        RIGHT_READ,
        r#"(module (func (export "run") (loop $l (br $l))))"#,
    );
    assert_runtime_error_mentions(&r, "fuel");
}

#[test]
fn initial_memory_above_cap_fails_to_instantiate() {
    // 2048 pages = 128 MiB, above the default cap.
    let r = run(
        RIGHT_READ,
        r#"(module (memory 2048) (func (export "run")))"#,
    );
    assert!(r.is_runtime_error(), "expected RuntimeError, got {r:?}");
}

#[test]
fn memory_growth_beyond_cap_fails() {
    // Grow by 4096 pages = 256 MiB, above the default cap.
    let r = run(
        RIGHT_READ,
        r#"(module (memory 1)
             (func (export "run") (drop (memory.grow (i32.const 4096)))))"#,
    );
    assert!(r.is_runtime_error(), "expected RuntimeError, got {r:?}");
}

#[test]
fn output_overflow_fails_closed() {
    // Writes 1 MiB + 1 bytes, one more than the default output cap.
    let r = run(
        RIGHT_WRITE,
        r#"(module
             (import "authgate" "write_byte" (func $wb (param i32)))
             (func (export "run") (local $i i32)
               (loop $l
                 (call $wb (i32.const 65))
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $l (i32.lt_u (local.get $i) (i32.const 1048577))))))"#,
    );
    assert_runtime_error_mentions(&r, "output");
}

/// The tool writes 1 iff the host call returned a negative (error) code.
fn assert_host_call_denied(rights: Rights, wat: &'static str) {
    let r = run(rights | RIGHT_WRITE, wat);
    match &r {
        SandboxResult::Executed { output } => assert_eq!(
            output.as_slice(),
            &[1u8],
            "unmediated host call must return an error code, not a success value"
        ),
        SandboxResult::RuntimeError(_) => {} // a trap is also fail-closed
        SandboxResult::CapabilityDenied(why) => panic!("unexpected deny: {why}"),
    }
}

#[test]
fn http_status_stub_does_not_report_success() {
    assert_host_call_denied(
        RIGHT_NETWORK,
        r#"(module
             (import "authgate" "http_status" (func $hs (result i32)))
             (import "authgate" "write_byte" (func $wb (param i32)))
             (func (export "run") (call $wb (i32.lt_s (call $hs) (i32.const 0)))))"#,
    );
}

#[test]
fn invoke_model_stub_does_not_report_success() {
    assert_host_call_denied(
        RIGHT_MODEL_INVOKE,
        r#"(module
             (import "authgate" "invoke_model" (func $im (param i32) (result i32)))
             (import "authgate" "write_byte" (func $wb (param i32)))
             (func (export "run")
               (call $wb (i32.lt_s (call $im (i32.const 100)) (i32.const 0)))))"#,
    );
}

#[test]
fn spawn_agent_stub_does_not_report_success() {
    assert_host_call_denied(
        RIGHT_SPAWN,
        r#"(module
             (import "authgate" "spawn_agent" (func $sa (param i32) (result i32)))
             (import "authgate" "write_byte" (func $wb (param i32)))
             (func (export "run")
               (call $wb (i32.lt_s (call $sa (i32.const 7)) (i32.const 0)))))"#,
    );
}

/// Added with the fix (the API did not exist before): the limits are configurable and a
/// small fuel budget stops a bounded loop that the default budget lets finish.
#[test]
fn limits_are_configurable() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let wat = r#"(module (func (export "run") (local $i i32)
        (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $l (i32.lt_u (local.get $i) (i32.const 100000))))))"#;
    let wasm = wat::parse_str(wat).expect("valid WAT");
    let action = make_action(&root_sk, RIGHT_READ);
    let small = SandboxLimits { fuel: 1_000, ..SandboxLimits::default() };
    let tight = SandboxedExecutor::with_limits(root_sk.verifying_key(), crate::tcb::call_gate::TrustedState::new(1), small);
    assert_eq!(tight.limits(), small);
    let r = tight.execute(&action, &wasm, vec![], NOW);
    assert_runtime_error_mentions(&r, "fuel");
    let roomy = SandboxedExecutor::new(root_sk.verifying_key(), crate::tcb::call_gate::TrustedState::new(1));
    assert!(roomy.execute(&action, &wasm, vec![], NOW).is_executed());
}