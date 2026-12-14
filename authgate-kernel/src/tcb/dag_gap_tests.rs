//! Adversarial tests for `dag::validate_chain` on the current code.
//!
//! Tests named `gap_*` pin INSECURE current behavior: they pass because the gap
//! is open. When a gap is fixed, its test fails and must be flipped together
//! with the docs that list the gap. See decision-os `spec/KNOWN_GAPS.md`
//! SG-2, SG-5, SG-6, SG-7. `validate_chain` is not changed here.
//!
//! This file lives outside `dag.rs` so the TCB v2 LOC ceiling in ci.yml counts
//! only kernel code.

use super::dag::validate_chain;
use super::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE, RIGHT_READ};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const RESOURCE: [u8; 32] = [0x02; 32];
const MIN_EPOCH: u64 = 1;

fn subject_id_of(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

/// Same issuance as the `dag.rs` test helpers: sign, then stamp
/// `proof_hash = SHA-256(canonical bytes with proof_hash still zero)`.
fn issue(
    signer: &SigningKey,
    issuer: IssuerRef,
    subject_id: [u8; 32],
    rights: u64,
    expiry: u64,
) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id,
        resource_hash: RESOURCE,
        rights,
        expiry,
        epoch: 1,
        issuer,
        signature: [0u8; 64],
        issuer_pubkey: signer.verifying_key().to_bytes(),
    };
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

/// Recompute the hash the issuer stamped. Test-only: the kernel has no such
/// function, which is gap SG-2.
fn recomputed_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut canonical = p.to_canonical_bytes();
    canonical[..32].fill(0);
    Sha256::digest(&canonical).into()
}

fn delegated(
    delegator: &SigningKey,
    parent: &CapabilityProof,
    subject_id: [u8; 32],
    rights: u64,
    expiry: u64,
) -> CapabilityProof {
    let issuer = IssuerRef::Delegated { parent_hash: parent.proof_hash };
    issue(delegator, issuer, subject_id, rights, expiry)
}

/// A chain of `n` nodes: root grant, `n - 2` intermediate delegations, leaf.
/// Every node carries READ | DELEGATE so only the depth bound can reject it.
fn build_chain(root_sk: &SigningKey, n: usize) -> Vec<CapabilityProof> {
    assert!(n >= 2);
    let rights = RIGHT_READ | RIGHT_DELEGATE;
    let keys: Vec<SigningKey> = (0..n - 1).map(|_| SigningKey::generate(&mut OsRng)).collect();
    let mut proofs = vec![issue(root_sk, IssuerRef::Root, subject_id_of(&keys[0]), rights, u64::MAX)];
    for i in 1..n {
        let subject = if i < n - 1 { subject_id_of(&keys[i]) } else { [0x42; 32] };
        let next = delegated(&keys[i - 1], &proofs[i - 1], subject, rights, u64::MAX);
        proofs.push(next);
    }
    proofs
}

#[test]
fn helper_hash_matches_issuance() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let p = issue(&root_sk, IssuerRef::Root, [1; 32], RIGHT_READ, u64::MAX);
    assert_eq!(recomputed_hash(&p), p.proof_hash);
}

#[test]
fn gap_tampered_proof_hash_still_accepted() {
    // SG-2: the parent link is the stored `proof_hash`. It is not in the signed
    // message and `validate_chain` never recomputes it.
    let root_sk = SigningKey::generate(&mut OsRng);
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let rights = RIGHT_READ | RIGHT_DELEGATE;
    let mut parent = issue(&root_sk, IssuerRef::Root, subject_id_of(&delegator_sk), rights, u64::MAX);
    parent.proof_hash = [0xAB; 32];
    assert_ne!(parent.proof_hash, recomputed_hash(&parent));
    let child = delegated(&delegator_sk, &parent, [0x01; 32], RIGHT_READ, u64::MAX);
    let result = validate_chain(&child, &[parent, child.clone()], &root_sk.verifying_key(), MIN_EPOCH);
    assert!(result.is_ok(), "observed: tampered proof_hash still links: {result:?}");
}

#[test]
fn gap_intermediate_expired_while_leaf_fresh() {
    // SG-5: `validate_chain` takes no `now` and never reads `expiry`.
    let root_sk = SigningKey::generate(&mut OsRng);
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let rights = RIGHT_READ | RIGHT_DELEGATE;
    let parent = issue(&root_sk, IssuerRef::Root, subject_id_of(&delegator_sk), rights, 10);
    let child = delegated(&delegator_sk, &parent, [0x01; 32], RIGHT_READ, u64::MAX);
    assert!(parent.expiry < child.expiry);
    let result = validate_chain(&child, &[parent, child.clone()], &root_sk.verifying_key(), MIN_EPOCH);
    assert!(result.is_ok(), "observed: expired intermediate accepted: {result:?}");
}

#[test]
fn gap_parent_lacks_right_delegate() {
    // SG-6: attenuation only checks child bits are a subset of parent bits.
    let root_sk = SigningKey::generate(&mut OsRng);
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let parent = issue(&root_sk, IssuerRef::Root, subject_id_of(&delegator_sk), RIGHT_READ, u64::MAX);
    assert_eq!(parent.rights & RIGHT_DELEGATE, 0);
    let child = delegated(&delegator_sk, &parent, [0x01; 32], RIGHT_READ, u64::MAX);
    let result = validate_chain(&child, &[parent, child.clone()], &root_sk.verifying_key(), MIN_EPOCH);
    assert!(result.is_ok(), "observed: parent without DELEGATE accepted: {result:?}");
}

#[test]
fn depth_16_accepted() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let proofs = build_chain(&root_sk, 16);
    let leaf = proofs.last().expect("leaf");
    assert_eq!(validate_chain(leaf, &proofs, &root_sk.verifying_key(), MIN_EPOCH), Ok(()));
}

#[test]
fn gap_depth_17_exceeds_stated_bound() {
    // SG-7: `if depth > MAX_CHAIN_DEPTH` (16) runs before the increment, so a
    // 17-node chain (16 hops) is accepted. The error first fires at 18 nodes.
    // Lean `Chain.walk_hops` states the same bound (at most 16 hops, 17 nodes),
    // so code and model agree. KNOWN_GAPS SG-7 reads 16 as a node count; which
    // reading is intended is open, so this pins the current one.
    let root_sk = SigningKey::generate(&mut OsRng);
    let proofs = build_chain(&root_sk, 17);
    let leaf = proofs.last().expect("leaf");
    let result = validate_chain(leaf, &proofs, &root_sk.verifying_key(), MIN_EPOCH);
    assert!(result.is_ok(), "observed: 17 nodes accepted (bound is 16): {result:?}");
}

#[test]
fn depth_18_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let proofs = build_chain(&root_sk, 18);
    let leaf = proofs.last().expect("leaf");
    let result = validate_chain(leaf, &proofs, &root_sk.verifying_key(), MIN_EPOCH);
    assert_eq!(result, Err("delegation chain depth limit exceeded"));
}
