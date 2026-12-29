//! Unit tests for `tcb::dag`, kept out of `dag.rs` so the TCB LOC ceiling counts trusted code only.

use super::*;
use crate::tcb::types::{IssuerRef, RIGHT_DELEGATE, RIGHT_READ, RIGHT_WRITE};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

fn subject_id_of(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn make_root_proof(
    root_sk: &SigningKey,
    subject_id: [u8; 32],
    resource_hash: [u8; 32],
    rights: u64,
    expiry: u64,
    epoch: u64,
) -> CapabilityProof {
    let issuer_pubkey = root_sk.verifying_key().to_bytes();
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id,
        resource_hash,
        rights,
        expiry,
        epoch,
        issuer: IssuerRef::Root,
        signature: [0u8; 64],
        issuer_pubkey,
    };
    let msg = p.signing_message();
    p.signature = root_sk.sign(&msg).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn make_delegated_proof(
    delegator_sk: &SigningKey,
    parent: &CapabilityProof,
    subject_id: [u8; 32],
    resource_hash: [u8; 32],
    rights: u64,
    expiry: u64,
    epoch: u64,
) -> CapabilityProof {
    let issuer_pubkey = delegator_sk.verifying_key().to_bytes();
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id,
        resource_hash,
        rights,
        expiry,
        epoch,
        issuer: IssuerRef::Delegated {
            parent_hash: parent.proof_hash,
        },
        signature: [0u8; 64],
        issuer_pubkey,
    };
    let msg = p.signing_message();
    p.signature = delegator_sk.sign(&msg).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

const RESOURCE: [u8; 32] = [0x02; 32];
const MIN_EPOCH: u64 = 1;
const NOW: u64 = 1000;

#[test]
fn valid_root_proof_passes() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let proof = make_root_proof(&root_sk, [1u8; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
    assert!(validate_chain(
        &proof,
        std::slice::from_ref(&proof),
        &root_vk,
        MIN_EPOCH,
        NOW
    )
    .is_ok());
}

#[test]
fn wrong_root_key_fails() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let other_sk = SigningKey::generate(&mut OsRng);
    let other_vk = other_sk.verifying_key();
    let proof = make_root_proof(&root_sk, [1u8; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
    assert!(validate_chain(
        &proof,
        std::slice::from_ref(&proof),
        &other_vk,
        MIN_EPOCH,
        NOW
    )
    .is_err());
}

#[test]
fn attenuation_violation_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let child_sk = SigningKey::generate(&mut OsRng);
    // Parent grants READ to child_sk's identity.
    let parent = make_root_proof(
        &root_sk,
        subject_id_of(&child_sk),
        RESOURCE,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    // Child claims READ|WRITE — attenuation violation.
    let child = make_delegated_proof(
        &child_sk,
        &parent,
        [3u8; 32],
        RESOURCE,
        RIGHT_READ | RIGHT_WRITE,
        u64::MAX,
        1,
    );
    let result = validate_chain(
        &child,
        &[parent.clone(), child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("attenuation"));
}

// AT-5.1: attacker with a different key cannot forge delegation from [0xAA;32]
#[test]
fn at5_delegation_impersonation_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let attacker_sk = SigningKey::generate(&mut OsRng);
    // Parent issued to [0xAA;32] — NOT to attacker_sk's identity.
    let parent = make_root_proof(&root_sk, [0xAA; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
    // Attacker signs a child claiming delegation from that parent, using their own key.
    let fake_child = make_delegated_proof(
        &attacker_sk,
        &parent,
        [0x01; 32],
        RESOURCE,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    let result = validate_chain(
        &fake_child,
        &[parent.clone(), fake_child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("issuer pubkey"));
}

// AT-3.1: intermediate node with stale epoch fails even if leaf epoch is fresh
#[test]
fn at3_1_intermediate_stale_epoch_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let next_sk = SigningKey::generate(&mut OsRng);
    // Parent issued at epoch 0 (stale).
    let parent = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ | RIGHT_DELEGATE,
        u64::MAX,
        0,
    );
    // Child at fresh epoch — but its parent node is stale.
    let child = make_delegated_proof(
        &delegator_sk,
        &parent,
        subject_id_of(&next_sk),
        RESOURCE,
        RIGHT_READ,
        u64::MAX,
        5,
    );
    let result = validate_chain(&child, &[parent.clone(), child.clone()], &root_vk, 5, NOW);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("epoch"));
}

// Resource propagation: delegator cannot redirect root-granted R1 authority to R2
#[test]
fn resource_mismatch_in_delegation_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    const R1: [u8; 32] = [0x11; 32];
    const R2: [u8; 32] = [0x22; 32]; // different resource
                                     // Root grants delegator access to R1.
    let parent = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        R1,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    // Delegator issues child for R2 claiming parentage from R1 cap — invalid.
    let child = make_delegated_proof(
        &delegator_sk,
        &parent,
        [0x01; 32],
        R2,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    let result = validate_chain(
        &child,
        &[parent.clone(), child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("resource mismatch"));
}

// Valid two-level chain with proper identity binding
#[test]
fn valid_two_level_chain() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let actor = [0x01; 32];
    // Parent granted to delegator_sk's identity.
    let parent = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ | RIGHT_DELEGATE,
        u64::MAX,
        1,
    );
    // delegator_sk issues to actor.
    let child = make_delegated_proof(
        &delegator_sk,
        &parent,
        actor,
        RESOURCE,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    let result = validate_chain(
        &child,
        &[parent.clone(), child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW,
    );
    assert!(result.is_ok());
}

/// Relabelling attack: the child's signature commits to `parent_hash` = H(p1). An attacker who
/// supplies a DIFFERENT validly root-signed proof p2 (same delegator, more rights) with its stored
/// `proof_hash` overwritten to p1's hash must NOT be accepted as the parent.
#[test]
fn relabelled_proof_cannot_stand_in_for_the_committed_parent() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let actor = [0x01; 32];
    let p1 = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ | RIGHT_DELEGATE,
        u64::MAX,
        1,
    );
    let mut p2 = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ | RIGHT_WRITE,
        u64::MAX,
        1,
    );
    let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
    // sanity: honest bundle is accepted
    assert!(validate_chain(
        &child,
        &[p1.clone(), child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW
    )
    .is_ok());
    // relabelled p2 under p1's id: content hash no longer matches its stored id
    p2.proof_hash = p1.proof_hash;
    assert_eq!(
        validate_chain(
            &child,
            &[p2.clone(), child.clone()],
            &root_vk,
            MIN_EPOCH,
            NOW
        ),
        Err("parent proof not found in bundle")
    );
}

/// A forged duplicate carrying the parent's id must not SHADOW the genuine parent that follows it.
#[test]
fn forged_duplicate_id_does_not_shadow_the_genuine_parent() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let actor = [0x01; 32];
    let p1 = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ | RIGHT_DELEGATE,
        u64::MAX,
        1,
    );
    // Weaker than the child (rights 0): if it were selected first it would make the chain FAIL
    // (attenuation), i.e. a DoS by shadowing. It must be skipped in favour of the real p1.
    let mut forged = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        0,
        u64::MAX,
        1,
    );
    let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
    forged.proof_hash = p1.proof_hash;
    assert!(validate_chain(
        &child,
        &[forged, p1, child.clone()],
        &root_vk,
        MIN_EPOCH,
        NOW
    )
    .is_ok());
}

/// A proof whose own content was tampered after hashing (stored id kept) is not a valid parent.
#[test]
fn tampered_parent_content_is_not_found() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let root_vk = root_sk.verifying_key();
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let actor = [0x01; 32];
    let p1 = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        RIGHT_READ,
        u64::MAX,
        1,
    );
    let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
    let mut tampered = p1.clone();
    tampered.rights = RIGHT_READ | RIGHT_WRITE; // stored proof_hash left unchanged
    assert_eq!(
        validate_chain(&child, &[tampered, child.clone()], &root_vk, MIN_EPOCH, NOW),
        Err("parent proof not found in bundle")
    );
}

// ---- intermediate expiry and RIGHT_DELEGATE (previously unchecked) ----

fn chain(
    parent_rights: u64,
    parent_expiry: u64,
    child_expiry: u64,
) -> (
    CapabilityProof,
    CapabilityProof,
    ed25519_dalek::VerifyingKey,
) {
    let root_sk = SigningKey::generate(&mut OsRng);
    let delegator_sk = SigningKey::generate(&mut OsRng);
    let parent = make_root_proof(
        &root_sk,
        subject_id_of(&delegator_sk),
        RESOURCE,
        parent_rights,
        parent_expiry,
        1,
    );
    let child = make_delegated_proof(
        &delegator_sk,
        &parent,
        [9u8; 32],
        RESOURCE,
        RIGHT_READ,
        child_expiry,
        1,
    );
    (parent, child, root_sk.verifying_key())
}

#[test]
fn expired_parent_rejected_even_when_child_is_unexpired() {
    let (parent, child, vk) = chain(RIGHT_READ | RIGHT_DELEGATE, NOW - 1, u64::MAX);
    let r = validate_chain(&child, &[parent, child.clone()], &vk, MIN_EPOCH, NOW);
    assert_eq!(r, Err("delegation chain node has expired"));
}

#[test]
fn expired_root_issued_leaf_rejected() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let proof = make_root_proof(&root_sk, [1u8; 32], RESOURCE, RIGHT_READ, NOW - 1, 1);
    let r = validate_chain(
        &proof,
        std::slice::from_ref(&proof),
        &root_sk.verifying_key(),
        MIN_EPOCH,
        NOW,
    );
    assert_eq!(r, Err("delegation chain node has expired"));
}

#[test]
fn expiry_boundary_equal_to_now_is_still_valid() {
    let (parent, child, vk) = chain(RIGHT_READ | RIGHT_DELEGATE, NOW, NOW);
    assert!(validate_chain(
        &child,
        &[parent.clone(), child.clone()],
        &vk,
        MIN_EPOCH,
        NOW
    )
    .is_ok());
    // one second later both are expired
    assert_eq!(
        validate_chain(&child, &[parent, child.clone()], &vk, MIN_EPOCH, NOW + 1),
        Err("delegation chain node has expired")
    );
}

#[test]
fn parent_without_delegate_right_cannot_delegate() {
    let (parent, child, vk) = chain(RIGHT_READ, u64::MAX, u64::MAX);
    let r = validate_chain(&child, &[parent, child.clone()], &vk, MIN_EPOCH, NOW);
    assert_eq!(r, Err("delegation chain parent lacks the delegate right"));
}

#[test]
fn leaf_does_not_need_the_delegate_right_itself() {
    // The right is required of every PARENT, not of the leaf that finally acts.
    let (parent, child, vk) = chain(RIGHT_READ | RIGHT_DELEGATE, u64::MAX, u64::MAX);
    assert_eq!(child.rights & RIGHT_DELEGATE, 0);
    assert!(validate_chain(&child, &[parent, child.clone()], &vk, MIN_EPOCH, NOW).is_ok());
}

// ── SG-8 (D-23): strict Ed25519 at every chain signature ─────────────────────
// Under cofactorless `verify`, the identity point is a public key for which the
// signature (R = identity, S = 0) validates on ANY message. `verify_strict`
// rejects small-order keys and R. These tests fail on the non-strict code.

/// Encoding of the identity point (order 1): a small-order public key.
fn small_order_key_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
}

/// (R = identity, S = 0): valid for every message under the identity key with `verify`.
fn small_order_sig() -> [u8; 64] {
    let mut s = [0u8; 64];
    s[0] = 1;
    s
}

#[test]
fn sg8_root_grant_under_small_order_root_key_is_rejected() {
    let any_sk = SigningKey::generate(&mut OsRng);
    let mut p = make_root_proof(&any_sk, [1u8; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
    p.issuer_pubkey = small_order_key_bytes();
    p.signature = small_order_sig();
    p.proof_hash = content_hash(&p);
    let weak_root = VerifyingKey::from_bytes(&small_order_key_bytes()).unwrap();
    assert_eq!(
        validate_chain(&p, std::slice::from_ref(&p), &weak_root, MIN_EPOCH, NOW),
        Err("root signature verification failed")
    );
}

#[test]
fn sg8_forged_delegation_from_small_order_subject_key_is_rejected() {
    // The root (honestly) granted READ|DELEGATE to the subject whose key is the
    // identity point. Anyone can "sign" for that key under non-strict verify, so
    // anyone could mint delegations from it.
    let root_sk = SigningKey::generate(&mut OsRng);
    let weak_subject: [u8; 32] = Sha256::digest(small_order_key_bytes()).into();
    let parent = make_root_proof(&root_sk, weak_subject, RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 1);
    let attacker = SigningKey::generate(&mut OsRng);
    let mut leaf = make_delegated_proof(&attacker, &parent, subject_id_of(&attacker), RESOURCE, RIGHT_READ, u64::MAX, 1);
    leaf.issuer_pubkey = small_order_key_bytes();
    leaf.signature = small_order_sig();
    leaf.proof_hash = content_hash(&leaf);
    assert_eq!(
        validate_chain(&leaf, &[parent, leaf.clone()], &root_sk.verifying_key(), MIN_EPOCH, NOW),
        Err("intermediate signature verification failed")
    );
}

#[test]
fn sg8_honest_chain_still_validates_under_strict_verify() {
    let root_sk = SigningKey::generate(&mut OsRng);
    let mid = SigningKey::generate(&mut OsRng);
    let leaf_sk = SigningKey::generate(&mut OsRng);
    let parent = make_root_proof(&root_sk, subject_id_of(&mid), RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 1);
    let leaf = make_delegated_proof(&mid, &parent, subject_id_of(&leaf_sk), RESOURCE, RIGHT_READ, u64::MAX, 1);
    assert_eq!(
        validate_chain(&leaf, &[parent, leaf.clone()], &root_sk.verifying_key(), MIN_EPOCH, NOW),
        Ok(())
    );
}
