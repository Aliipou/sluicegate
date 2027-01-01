use super::*;
use crate::tcb::types::*;
use crate::tcb::call_gate::TrustedState;

/// v2 (D2): the host's trusted state for this module's tests (min epoch 1, no revocations).
fn trusted() -> TrustedState {
    TrustedState::new(1)
}
use ed25519_dalek::{SigningKey, Signer};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

fn build_root_proof(
    root_sk: &SigningKey,
    subject: Bytes32,
    resource: Bytes32,
    rights: Rights,
    expiry: u64,
    epoch: u64,
) -> CapabilityProof {
    let issuer_pubkey = root_sk.verifying_key().to_bytes();
    let mut p = CapabilityProof {
        version: crate::tcb::types::PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0u8; 32],
        subject_id: subject,
        resource_hash: resource,
        rights,
        expiry,
        epoch,
        issuer: IssuerRef::Root,
        signature: [0u8; 64],
        issuer_pubkey,
    };
    p.signature = root_sk.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn build_action(
    actor_id: Bytes32,
    resource_hash: Bytes32,
    required_rights: Rights,
    caps: Vec<CapabilityProof>,
) -> CanonicalAction {
    let mut a = CanonicalAction {
        version: crate::tcb::types::PROTOCOL_VERSION,
        actor_id,
        resource_hash,
        required_rights,
        capability_proofs: caps,
        nonce: [0u8; 16],
        timestamp: 1000,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

#[test]
fn happy_path_permit() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let action = build_action(actor, resource, RIGHT_READ, vec![cap]);
    assert_eq!(verify(&action, &root_vk, &trusted(), 1000), Decision::Permit);
}

#[test]
fn wrong_actor_denied() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let alice = [1u8; 32];
    let bob = [9u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, alice, resource, RIGHT_READ, u64::MAX, 1);
    let action = build_action(bob, resource, RIGHT_READ, vec![cap]);
    assert!(matches!(verify(&action, &root_vk, &trusted(), 1000), Decision::Deny { .. }));
}

#[test]
fn expired_capability_denied() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, 500, 1);
    let action = build_action(actor, resource, RIGHT_READ, vec![cap]);
    assert!(matches!(verify(&action, &root_vk, &trusted(), 1000), Decision::Deny { reason: "capability has expired" }));
}

#[test]
fn stale_epoch_denied() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let action = build_action(actor, resource, RIGHT_READ, vec![cap]);
    assert!(matches!(
        verify(&action, &root_vk, &TrustedState::new(5), 1000),
        Decision::Deny { reason: "capability epoch predates minimum required epoch" }
    ));
}

#[test]
fn tampered_ir_denied() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let mut action = build_action(actor, resource, RIGHT_READ, vec![cap]);
    action.required_rights = RIGHT_WRITE;
    assert!(matches!(
        verify(&action, &root_vk, &trusted(), 1000),
        Decision::Deny { reason: "canonical binding hash mismatch" }
    ));
}

/// RT31-1 (Layer 3 alone): a root-signed revocation matches the proof's DERIVED identity, so a
/// copy whose stored `proof_hash` was overwritten is still revoked. Independent of the leaf check
/// in `validate_chain`, which is the other half of the fix.
#[test]
fn revocation_matches_content_hash_not_stored_proof_hash() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let cap = build_root_proof(&root_sk, [1u8; 32], [2u8; 32], RIGHT_READ, u64::MAX, 1);
    let mut rev = RevocationProof { version: crate::tcb::types::PROTOCOL_VERSION, sig_alg: crate::tcb::types::SIG_ALG_ED25519, target_proof_hash: cap.proof_hash, revoked_at: 999, signature: [0u8; 64] };
    rev.signature = root_sk.sign(&rev.signing_message()).to_bytes();
    let mut relabelled = cap.clone();
    relabelled.proof_hash = [0xEE; 32];
    let vk = root_sk.verifying_key();
    assert!(any_cap_revoked(&[cap], std::slice::from_ref(&rev), &vk));
    assert!(any_cap_revoked(&[relabelled.clone()], std::slice::from_ref(&rev), &vk));
    // A revocation naming only the forged label revokes nothing: the label is not an identity.
    let mut by_label = RevocationProof { version: crate::tcb::types::PROTOCOL_VERSION, sig_alg: crate::tcb::types::SIG_ALG_ED25519, target_proof_hash: [0xEE; 32], revoked_at: 999, signature: [0u8; 64] };
    by_label.signature = root_sk.sign(&by_label.signing_message()).to_bytes();
    assert!(!any_cap_revoked(&[relabelled], &[by_label], &vk));
}

#[test]
fn forged_revocation_ignored() {
    let mut revs: Vec<RevocationProof> = Vec::new();
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let mut action = build_action(actor, resource, RIGHT_READ, vec![cap.clone()]);
    let fake_rev = RevocationProof {
        version: crate::tcb::types::PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        target_proof_hash: cap.proof_hash,
        revoked_at: 999,
        signature: [0u8; 64],
    };
    revs.push(fake_rev);
    action.binding_hash = action.compute_hash();
    assert_eq!(verify(&action, &root_vk, &TrustedState::with_revocations_unchecked(1, revs.clone()), 1000), Decision::Permit);
}

// ── L-2 fix: nonce variation tests ───────────────────────────────────────

fn build_action_with_nonce(
    actor_id: Bytes32,
    resource_hash: Bytes32,
    required_rights: Rights,
    caps: Vec<CapabilityProof>,
    nonce: [u8; 16],
) -> CanonicalAction {
    let mut a = CanonicalAction {
        version: crate::tcb::types::PROTOCOL_VERSION,
        actor_id,
        resource_hash,
        required_rights,
        capability_proofs: caps,
        nonce,
        timestamp: 1000,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

#[test]
fn permit_with_all_ones_nonce() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let action = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap], [0xFF; 16]);
    assert_eq!(verify(&action, &root_vk, &trusted(), 1000), Decision::Permit);
}

#[test]
fn permit_with_alternating_nonce() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let nonce: [u8; 16] = [0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55,
                            0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA];
    let action = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap], nonce);
    assert_eq!(verify(&action, &root_vk, &trusted(), 1000), Decision::Permit);
}

#[test]
fn different_nonces_produce_different_binding_hashes() {
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let root_sk = SigningKey::generate(&mut OsRng);
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);

    let a1 = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap.clone()], [0x01; 16]);
    let a2 = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap.clone()], [0x02; 16]);
    let a3 = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap], [0xFF; 16]);

    // All three actions differ ONLY in nonce — binding hashes must all differ.
    assert_ne!(a1.binding_hash, a2.binding_hash);
    assert_ne!(a2.binding_hash, a3.binding_hash);
    assert_ne!(a1.binding_hash, a3.binding_hash);
}

#[test]
fn nonce_tamper_after_seal_detected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);
    let mut action = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap], [0x42; 16]);
    // Mutate nonce after sealing — binding_hash no longer matches
    action.nonce = [0x99; 16];
    assert!(matches!(
        verify(&action, &root_vk, &trusted(), 1000),
        Decision::Deny { reason: "canonical binding hash mismatch" }
    ));
}

#[test]
fn replay_with_different_nonce_creates_distinct_action() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let actor = [1u8; 32];
    let resource = [2u8; 32];
    let cap = build_root_proof(&root_sk, actor, resource, RIGHT_READ, u64::MAX, 1);

    // Two "replays" by an attacker must have different binding_hash even
    // though everything else is identical — preventing exact replay.
    let a1 = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap.clone()], [0x11; 16]);
    let a2 = build_action_with_nonce(actor, resource, RIGHT_READ, vec![cap], [0x22; 16]);
    assert_ne!(a1.binding_hash, a2.binding_hash);
    // Both still permit (independent valid actions, not replays of same nonce).
    assert_eq!(verify(&a1, &root_vk, &trusted(), 1000), Decision::Permit);
    assert_eq!(verify(&a2, &root_vk, &trusted(), 1000), Decision::Permit);
}
