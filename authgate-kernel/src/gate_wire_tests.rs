//! D-20: the JSON gate the bindings call gives exactly `CallGate`'s verdict, and signs it.

use super::*;
use crate::tcb::types::RIGHT_READ;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_000;
const ACTOR: [u8; 32] = [1u8; 32];
const RESOURCE: [u8; 32] = [2u8; 32];

fn root_cap(root: &SigningKey) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id: ACTOR,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expiry: u64::MAX,
        epoch: 1,
        issuer: IssuerRef::Root,
        signature: [0u8; 64],
        issuer_pubkey: root.verifying_key().to_bytes(),
    };
    p.signature = root.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn sealed(caps: Vec<CapabilityProof>) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: ACTOR,
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
        capability_proofs: caps,
        revocation_proofs: vec![],
        nonce: [9u8; 16],
        timestamp: NOW,
        min_epoch: 1,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

fn proof_json(p: &CapabilityProof) -> Value {
    let parent = match &p.issuer {
        IssuerRef::Root => Value::Null,
        IssuerRef::Delegated { parent_hash } => json!(hex::encode(parent_hash)),
    };
    json!({
        "proof_hash": hex::encode(p.proof_hash), "subject_id": hex::encode(p.subject_id),
        "resource_hash": hex::encode(p.resource_hash), "rights": p.rights, "expiry": p.expiry,
        "epoch": p.epoch, "parent_hash": parent, "signature": hex::encode(p.signature),
        "issuer_pubkey": hex::encode(p.issuer_pubkey),
    })
}

fn request(root: &VerifyingKey, a: &CanonicalAction, now: u64) -> String {
    json!({
        "root_key": hex::encode(root.to_bytes()),
        "now": now,
        "action": {
            "actor_id": hex::encode(a.actor_id), "resource_hash": hex::encode(a.resource_hash),
            "required_rights": a.required_rights,
            "capability_proofs": a.capability_proofs.iter().map(proof_json).collect::<Vec<_>>(),
            "revocation_proofs": [], "nonce": hex::encode(a.nonce), "timestamp": a.timestamp,
            "min_epoch": a.min_epoch, "requires_consent": a.requires_consent, "consent_proofs": [],
            "binding_hash": hex::encode(a.binding_hash),
        }
    })
    .to_string()
}

fn run(input: &str) -> Value {
    serde_json::from_str(&execute_json(input).unwrap()).unwrap()
}

#[test]
fn permit_matches_callgate_and_is_signed() {
    let root = SigningKey::generate(&mut OsRng);
    let a = sealed(vec![root_cap(&root)]);
    assert_eq!(CallGate::new(root.verifying_key()).execute(&a, NOW), Decision::Permit);
    let r = run(&request(&root.verifying_key(), &a, NOW));
    assert_eq!(r["permitted"], json!(true));
    assert_eq!(r["reason"], Value::Null);
    assert_eq!(r["timestamp"], json!(NOW));
    assert_eq!(r["binding_hash"], json!(hex::encode(a.binding_hash)));
    let ok = crate::crypto::verify_signature(
        r["binding_hash"].as_str().unwrap(),
        true,
        &[],
        NOW,
        r["nonce"].as_str().unwrap(),
        r["signature"].as_str().unwrap(),
    );
    assert_eq!(ok, Ok(true));
}

#[test]
fn tampered_binding_is_denied_like_callgate() {
    let root = SigningKey::generate(&mut OsRng);
    let mut a = sealed(vec![root_cap(&root)]);
    a.required_rights |= 2;
    let expected = CallGate::new(root.verifying_key()).execute(&a, NOW);
    assert_eq!(expected, Decision::Deny { reason: "canonical binding hash mismatch" });
    let r = run(&request(&root.verifying_key(), &a, NOW));
    assert_eq!(r["permitted"], json!(false));
    assert_eq!(r["reason"], json!("canonical binding hash mismatch"));
}

#[test]
fn wrong_root_key_is_denied() {
    let root = SigningKey::generate(&mut OsRng);
    let other = SigningKey::generate(&mut OsRng);
    let a = sealed(vec![root_cap(&root)]);
    let r = run(&request(&other.verifying_key(), &a, NOW));
    assert_eq!(r["permitted"], json!(false));
}

#[test]
fn expired_capability_uses_caller_clock() {
    let root = SigningKey::generate(&mut OsRng);
    let mut cap = root_cap(&root);
    cap.expiry = NOW;
    cap.signature = root.sign(&cap.signing_message()).to_bytes();
    cap.proof_hash = [0u8; 32];
    cap.proof_hash = Sha256::digest(cap.to_canonical_bytes()).into();
    let a = sealed(vec![cap]);
    assert_eq!(run(&request(&root.verifying_key(), &a, NOW))["permitted"], json!(true));
    assert_eq!(run(&request(&root.verifying_key(), &a, NOW + 1))["permitted"], json!(false));
}

#[test]
fn malformed_input_is_an_error_not_a_verdict() {
    let root = SigningKey::generate(&mut OsRng);
    let a = sealed(vec![root_cap(&root)]);
    let good: Value = serde_json::from_str(&request(&root.verifying_key(), &a, NOW)).unwrap();

    let mut bad_hex = good.clone();
    bad_hex["action"]["actor_id"] = json!("zz");
    assert!(execute_json(&bad_hex.to_string()).is_err());

    let mut short = good.clone();
    short["action"]["nonce"] = json!("00");
    assert!(execute_json(&short.to_string()).is_err());

    let mut unknown = good.clone();
    unknown["action"]["min_epoch_override"] = json!(0);
    assert!(execute_json(&unknown.to_string()).is_err());

    let mut no_clock = good;
    no_clock.as_object_mut().unwrap().remove("now");
    assert!(execute_json(&no_clock.to_string()).is_err());
}

#[test]
fn c_abi_runs_the_gate() {
    let root = SigningKey::generate(&mut OsRng);
    let a = sealed(vec![root_cap(&root)]);
    let input = request(&root.verifying_key(), &a, NOW);
    let mut out = vec![0u8; 1 << 16];
    let rc = unsafe {
        crate::ffi::freedom_kernel_verify(
            input.as_ptr().cast(),
            input.len(),
            out.as_mut_ptr().cast(),
            out.len(),
        )
    };
    assert!(rc > 0, "rc = {rc}");
    let text = std::str::from_utf8(&out[..rc as usize]).unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["permitted"], json!(true));

    // A buffer too small for the verdict is an error, never a truncated verdict.
    let mut tiny = vec![0u8; 16];
    let rc = unsafe {
        crate::ffi::freedom_kernel_verify(input.as_ptr().cast(), input.len(), tiny.as_mut_ptr().cast(), tiny.len())
    };
    assert_eq!(rc, -1);
}
