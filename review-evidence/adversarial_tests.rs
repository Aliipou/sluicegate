use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::types::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

fn sid(sk: &SigningKey) -> [u8; 32] { Sha256::digest(sk.verifying_key().to_bytes()).into() }

#[allow(clippy::too_many_arguments)]
fn mk(sk: &SigningKey, subject: [u8; 32], resource: [u8; 32], rights: Rights, expiry: u64, epoch: u64, issuer: IssuerRef) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32], subject_id: subject, resource_hash: resource, rights, expiry, epoch,
        issuer, signature: [0u8; 64], issuer_pubkey: sk.verifying_key().to_bytes(),
    };
    p.signature = sk.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn action(actor: [u8; 32], res: [u8; 32], rights: Rights, caps: Vec<CapabilityProof>, revs: Vec<RevocationProof>, min_epoch: u64) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: actor, resource_hash: res, required_rights: rights, capability_proofs: caps,
        revocation_proofs: revs, nonce: [7u8; 16], timestamp: 1000, min_epoch,
        requires_consent: false, consent_proofs: vec![], binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

fn revoke(root: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: 900, signature: [0u8; 64] };
    r.signature = root.sign(&r.signing_message()).to_bytes();
    r
}

const NOW: u64 = 1000;

#[test]
fn t0_control_valid_permit_and_revocation_denies() {
    let root = SigningKey::generate(&mut OsRng);
    let actor = SigningKey::generate(&mut OsRng);
    let res = [2u8; 32];
    let cap = mk(&root, sid(&actor), res, RIGHT_READ, u64::MAX, 1, IssuerRef::Root);
    let gate = CallGate::new(root.verifying_key());
    assert_eq!(gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![cap.clone()], vec![], 1), NOW), Decision::Permit);
    let rev = revoke(&root, cap.proof_hash);
    assert!(matches!(gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![cap], vec![rev], 1), NOW), Decision::Deny { .. }));
}

/// ADV-1: the revocation exists and is root-signed, but the (untrusted) caller leaves it out.
#[test]
fn adv1_revoked_capability_still_permits_when_caller_omits_the_revocation() {
    let root = SigningKey::generate(&mut OsRng);
    let actor = SigningKey::generate(&mut OsRng);
    let res = [2u8; 32];
    let cap = mk(&root, sid(&actor), res, RIGHT_READ, u64::MAX, 1, IssuerRef::Root);
    let _revocation_that_exists_in_the_world = revoke(&root, cap.proof_hash);
    let gate = CallGate::new(root.verifying_key());
    let d = gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![cap], vec![], 1), NOW);
    println!("ADV-1 decision: {d:?}");
    assert_eq!(d, Decision::Permit, "attack worked: revoked cap permitted");
}

/// ADV-2: the revocation is bundled, but the unsigned proof_hash field of the cap is relabelled.
#[test]
fn adv2_revocation_dodged_by_relabelling_the_unsigned_proof_hash() {
    let root = SigningKey::generate(&mut OsRng);
    let actor = SigningKey::generate(&mut OsRng);
    let res = [2u8; 32];
    let mut cap = mk(&root, sid(&actor), res, RIGHT_READ, u64::MAX, 1, IssuerRef::Root);
    let rev = revoke(&root, cap.proof_hash);
    cap.proof_hash = [0xAB; 32]; // not covered by the signature, not recomputed by the verifier
    let gate = CallGate::new(root.verifying_key());
    let d = gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![cap], vec![rev], 1), NOW);
    println!("ADV-2 decision: {d:?}");
    assert_eq!(d, Decision::Permit, "attack worked: bundled valid revocation ignored");
}

/// ADV-3: an expired intermediate delegator still authorises a live leaf.
#[test]
fn adv3_expired_intermediate_still_permits() {
    let root = SigningKey::generate(&mut OsRng);
    let mid = SigningKey::generate(&mut OsRng);
    let actor = SigningKey::generate(&mut OsRng);
    let res = [2u8; 32];
    let parent = mk(&root, sid(&mid), res, RIGHT_READ | RIGHT_DELEGATE, 100 /* long expired */, 1, IssuerRef::Root);
    let leaf = mk(&mid, sid(&actor), res, RIGHT_READ, u64::MAX, 1, IssuerRef::Delegated { parent_hash: parent.proof_hash });
    let gate = CallGate::new(root.verifying_key());
    let d = gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![leaf, parent], vec![], 1), NOW);
    println!("ADV-3 decision: {d:?}");
    assert_eq!(d, Decision::Permit, "attack worked: expired parent ignored");
}

/// ADV-4: a delegator whose grant lacks RIGHT_DELEGATE still delegates.
#[test]
fn adv4_delegation_without_the_delegate_right_still_permits() {
    let root = SigningKey::generate(&mut OsRng);
    let mid = SigningKey::generate(&mut OsRng);
    let actor = SigningKey::generate(&mut OsRng);
    let res = [2u8; 32];
    let parent = mk(&root, sid(&mid), res, RIGHT_READ /* no DELEGATE */, u64::MAX, 1, IssuerRef::Root);
    let leaf = mk(&mid, sid(&actor), res, RIGHT_READ, u64::MAX, 1, IssuerRef::Delegated { parent_hash: parent.proof_hash });
    let gate = CallGate::new(root.verifying_key());
    let d = gate.execute(&action(sid(&actor), res, RIGHT_READ, vec![leaf, parent], vec![], 1), NOW);
    println!("ADV-4 decision: {d:?}");
    assert_eq!(d, Decision::Permit, "attack worked: delegation without DELEGATE right");
}
