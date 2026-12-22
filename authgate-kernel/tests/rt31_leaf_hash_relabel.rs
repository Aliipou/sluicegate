//! RT31-1: the PR content-binds PARENT proofs but the LEAF's stored `proof_hash` is still trusted.
//! Revocation matches `cap.proof_hash == rev.target_proof_hash` on the stored field, which is not part
//! of `signing_message()`. Overwriting it on a revoked leaf evades the revocation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, IssuerRef, RevocationProof, RIGHT_READ,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const RESOURCE: [u8; 32] = [0x02; 32];
const NOW: u64 = 1_000_000;

fn action(actor: [u8; 32], caps: Vec<CapabilityProof>, revs: Vec<RevocationProof>) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: actor,
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
        capability_proofs: caps,
        revocation_proofs: revs,
        nonce: [7u8; 16],
        timestamp: NOW,
        min_epoch: 1,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

#[test]
fn revoked_leaf_with_overwritten_proof_hash_must_stay_revoked() {
    let root = SigningKey::generate(&mut OsRng);
    let actor = [0x55u8; 32];
    let mut leaf = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id: actor,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expiry: u64::MAX,
        epoch: 1,
        issuer: IssuerRef::Root,
        signature: [0u8; 64],
        issuer_pubkey: root.verifying_key().to_bytes(),
    };
    leaf.signature = root.sign(&leaf.signing_message()).to_bytes();
    leaf.proof_hash = Sha256::digest(leaf.to_canonical_bytes()).into();

    let mut rev = RevocationProof { target_proof_hash: leaf.proof_hash, revoked_at: NOW - 1, signature: [0u8; 64] };
    rev.signature = root.sign(&rev.signing_message()).to_bytes();
    let gate = CallGate::new(root.verifying_key());

    // control: honest revoked leaf is denied
    assert!(!gate.execute(&action(actor, vec![leaf.clone()], vec![rev.clone()]), NOW).is_permit());

    // attack: same leaf, stored proof_hash overwritten (signature does not cover it)
    let mut relabelled = leaf.clone();
    relabelled.proof_hash = [0xEEu8; 32];
    let d = gate.execute(&action(actor, vec![relabelled], vec![rev]), NOW);
    assert!(!d.is_permit(), "revoked leaf permitted after relabelling its proof_hash: {d:?}");
}
