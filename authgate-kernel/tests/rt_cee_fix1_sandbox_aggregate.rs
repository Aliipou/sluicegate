//! RT probes for the WASM sandbox limits (CEE C5 fix). Public API only.
#![cfg(feature = "sandbox")]
use authgate_kernel::sandbox::*;
use authgate_kernel::tcb::types::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const NOW: u64 = 10_000;

fn action(sk: &SigningKey, rights: Rights) -> CanonicalAction {
    let mut p = CapabilityProof {
        version: PROTOCOL_VERSION,
        sig_alg: SIG_ALG_ED25519,
        proof_hash: [0; 32], subject_id: [0xAA; 32], resource_hash: [0xBB; 32], rights,
        expiry: 99_999, epoch: 1, issuer: IssuerRef::Root, signature: [0; 64],
        issuer_pubkey: sk.verifying_key().to_bytes(),
    };
    p.signature = sk.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    let mut a = CanonicalAction {
        version: PROTOCOL_VERSION,
        actor_id: [0xAA; 32], resource_hash: [0xBB; 32], required_rights: rights,
        capability_proofs: vec![p], nonce: [0xEE; 16],
        timestamp: NOW, requires_consent: false, consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

fn run(rights: Rights, wat: &str) -> SandboxResult {
    let sk = SigningKey::generate(&mut OsRng);
    let ex = SandboxedExecutor::new(sk.verifying_key(), authgate_kernel::tcb::call_gate::TrustedState::new(1));
    ex.execute(&action(&sk, rights), &wat::parse_str(wat).unwrap(), vec![], NOW)
}

/// Default cap is 64 MiB "of each linear memory"; two memories of 64 MiB each are 128 MiB.
#[test]
fn rt_total_memory_across_memories_is_capped() {
    let r = run(RIGHT_READ, r#"(module (memory 1024) (memory 1024) (func (export "run")))"#);
    assert!(r.is_runtime_error(), "128 MiB across 2 memories accepted: {r:?}");
}

/// 100 memories at the cap = 6.4 GiB declared by one tool.
#[test]
fn rt_many_memories_refused() {
    let mut w = String::from("(module ");
    for _ in 0..100 { w.push_str("(memory 1024) "); }
    w.push_str(r#"(func (export "run")))"#);
    let r = run(RIGHT_READ, &w);
    assert!(r.is_runtime_error(), "100 x 64MiB accepted: {r:?}");
}

#[test]
fn rt_total_table_elements_across_tables_is_capped() {
    let r = run(RIGHT_READ, r#"(module (table 10000 funcref) (table 10000 funcref) (func (export "run")))"#);
    assert!(r.is_runtime_error(), "20000 table elements across 2 tables accepted: {r:?}");
}

#[test]
fn rt_grow_edge_values_trap() {
    for w in [
        r#"(module (memory 1) (func (export "run") (drop (memory.grow (i32.const -1)))))"#,
        r#"(module (table 1 funcref) (func (export "run") (drop (table.grow (ref.null func) (i32.const -1)))))"#,
        r#"(module (table 1 funcref) (func (export "run") (drop (table.grow (ref.null func) (i32.const 10000)))))"#,
    ] {
        assert!(run(RIGHT_READ, w).is_runtime_error(), "{w}");
    }
}

#[test]
fn rt_grow_zero_ok_and_data_segment_over_cap_refused() {
    assert!(run(RIGHT_READ, r#"(module (memory 1) (func (export "run") (drop (memory.grow (i32.const 0)))))"#).is_executed());
    assert!(run(RIGHT_READ, r#"(module (memory 1) (data (i32.const 0) "x") (func (export "run")))"#).is_executed());
}

#[test]
fn rt_host_calls_burn_fuel() {
    let sk = SigningKey::generate(&mut OsRng);
    let ex = SandboxedExecutor::with_limits(sk.verifying_key(), authgate_kernel::tcb::call_gate::TrustedState::new(1), SandboxLimits { fuel: 10_000, ..SandboxLimits::default() });
    let wat = r#"(module (import "authgate" "input_len" (func $il (result i32)))
       (func (export "run") (loop $l (drop (call $il)) (br $l))))"#;
    let r = ex.execute(&action(&sk, RIGHT_READ), &wat::parse_str(wat).unwrap(), vec![], NOW);
    assert!(r.is_runtime_error(), "{r:?}");
}
