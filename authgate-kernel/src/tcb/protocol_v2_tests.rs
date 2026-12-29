//! Protocol v2 (owner decision D2, 2026-12-25; docs/PROTOCOL_V2.md). Each test names the property and the planted
//! mutant (scripts/protocol_v2_mutants.py) it must kill.
//!   (a) MB-F1: min epoch and revocations come only from the host's TrustedState     -> mutant `adapter_min_epoch`
//!   (b) issuer is covered by the capability hash (SER-1 / MB-F3)                      -> mutant `omit_issuer`
//!   (c) every signed message / hash preimage starts with version ‖ domain tag (MB-F6) -> mutant `drop_domain_tag`
//!   version: v1 tokens, actions, consents and revocations are refused with DENY_VERSION.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use crate::tcb::call_gate::{CallGate, TrustedState};
use crate::tcb::consent::ConsentRecord;
use crate::tcb::dag::{content_hash, ChainError};
use crate::tcb::types::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const ACTOR: Bytes32 = [0x01; 32];
const RESOURCE: Bytes32 = [0x02; 32];
const NOW: u64 = 1_000;
const EXPIRY: u64 = 9_999;

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn cap(root: &SigningKey, epoch: u64) -> CapabilityProof {
    let mut p = CapabilityProof {
        version: PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0; 32],
        subject_id: ACTOR,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expiry: EXPIRY,
        epoch,
        issuer: IssuerRef::Root,
        signature: [0; 64],
        issuer_pubkey: root.verifying_key().to_bytes(),
    };
    p.signature = root.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn action(caps: Vec<CapabilityProof>) -> CanonicalAction {
    let mut a = CanonicalAction {
        version: PROTOCOL_VERSION,
        actor_id: ACTOR,
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
        capability_proofs: caps,
        nonce: [9; 16],
        timestamp: NOW,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

fn revocation(root: &SigningKey, target: Bytes32, version: u8) -> RevocationProof {
    let mut r = RevocationProof { version, sig_alg: crate::tcb::types::SIG_ALG_ED25519, target_proof_hash: target, revoked_at: NOW - 1, signature: [0; 64] };
    r.signature = root.sign(&r.signing_message()).to_bytes();
    r
}

/// The v1 (pre-D2) capability signing message: no version, no tag.
fn v1_signing_message(p: &CapabilityProof) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&p.subject_id);
    msg.extend_from_slice(&p.resource_hash);
    msg.extend_from_slice(&p.rights.to_be_bytes());
    msg.extend_from_slice(&p.expiry.to_be_bytes());
    msg.extend_from_slice(&p.epoch.to_be_bytes());
    msg.push(0x00); // IssuerRef::Root
    msg.extend_from_slice(&p.issuer_pubkey);
    msg
}

// ── (a) MB-F1 ────────────────────────────────────────────────────────────────

#[test]
fn mb_f1_adapter_cannot_lower_the_epoch() {
    // The action has no min_epoch field: an adapter that builds and seals actions cannot choose it.
    // A cap from epoch 3 is denied by a host at epoch 5, whatever the action contains.
    let root = key(1);
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    let d = gate.execute(&action(vec![cap(&root, 3)]), NOW);
    assert_eq!(d, Decision::Deny { reason: "capability epoch predates minimum required epoch" });
    // and the same cap is fine for a host at epoch 3 (the deny is the epoch, nothing else)
    let gate3 = CallGate::new(root.verifying_key(), TrustedState::new(3));
    assert_eq!(gate3.execute(&action(vec![cap(&root, 3)]), NOW), Decision::Permit);
}

#[test]
fn mb_f1_intermediate_node_epoch_also_from_host() {
    // AT-3.1 under v2: a delegator node from an old epoch is refused by the host epoch, not an adapter value.
    let root = key(1);
    let del = key(2);
    let mut parent = CapabilityProof {
        version: PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0; 32],
        subject_id: Sha256::digest(del.verifying_key().to_bytes()).into(),
        resource_hash: RESOURCE,
        rights: RIGHT_READ | RIGHT_DELEGATE,
        expiry: EXPIRY,
        epoch: 3,
        issuer: IssuerRef::Root,
        signature: [0; 64],
        issuer_pubkey: root.verifying_key().to_bytes(),
    };
    parent.signature = root.sign(&parent.signing_message()).to_bytes();
    parent.proof_hash = Sha256::digest(parent.to_canonical_bytes()).into();
    let mut child = CapabilityProof {
        version: PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0; 32],
        subject_id: ACTOR,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expiry: EXPIRY,
        epoch: 5,
        issuer: IssuerRef::Delegated { parent_hash: parent.proof_hash },
        signature: [0; 64],
        issuer_pubkey: del.verifying_key().to_bytes(),
    };
    child.signature = del.sign(&child.signing_message()).to_bytes();
    child.proof_hash = Sha256::digest(child.to_canonical_bytes()).into();
    let a = action(vec![parent, child]);
    assert_eq!(CallGate::new(root.verifying_key(), TrustedState::new(3)).execute(&a, NOW), Decision::Permit);
    assert_eq!(
        CallGate::new(root.verifying_key(), TrustedState::new(5)).execute(&a, NOW),
        Decision::Deny { reason: ChainError::EpochTooOld.as_str() }
    );
}

#[test]
fn mb_f1_adapter_cannot_drop_a_revocation() {
    // v1: the revocation had to be in the adapter-built action, so leaving it out evaded it. v2: the host holds it.
    let root = key(1);
    let c = cap(&root, 5);
    let mut gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&action(vec![c.clone()]), NOW), Decision::Permit);
    gate.revoke(revocation(&root, content_hash(&c), PROTOCOL_VERSION)).unwrap();
    assert_eq!(gate.execute(&action(vec![c]), NOW), Decision::Deny { reason: "capability has been explicitly revoked" });
}

#[test]
fn trusted_state_is_monotone_and_only_takes_root_signed_v2_revocations() {
    let root = key(1);
    let other = key(7);
    let mut ts = TrustedState::new(4);
    ts.raise_min_epoch(2);
    assert_eq!(ts.min_epoch(), 4);
    ts.raise_min_epoch(6);
    assert_eq!(ts.min_epoch(), 6);
    assert_eq!(
        ts.add_revocation(revocation(&other, [1; 32], PROTOCOL_VERSION), &root.verifying_key()),
        Err("revocation is not signed by the root key")
    );
    assert_eq!(ts.add_revocation(revocation(&root, [1; 32], 1), &root.verifying_key()), Err(DENY_VERSION));
    assert!(ts.revocations().is_empty());
    ts.add_revocation(revocation(&root, [1; 32], PROTOCOL_VERSION), &root.verifying_key()).unwrap();
    assert_eq!(ts.revocations().len(), 1);
}

#[test]
fn engine_ignores_a_wrong_version_revocation_even_if_installed() {
    // defence in depth: a v1 revocation smuggled into the state (bypassing add_revocation) does not count.
    use crate::tcb::engine::verify;
    let root = key(1);
    let c = cap(&root, 5);
    let ts = TrustedState::with_revocations_unchecked(5, vec![revocation(&root, content_hash(&c), 1)]);
    assert_eq!(verify(&action(vec![c]), &root.verifying_key(), &ts, NOW), Decision::Permit);
}

// ── (b) issuer in the capability hash ────────────────────────────────────────

#[test]
fn issuer_is_covered_by_the_capability_hash() {
    let root = key(1);
    let a = cap(&root, 5);
    let mut b = a.clone();
    b.issuer = IssuerRef::Delegated { parent_hash: [0x33; 32] };
    assert_ne!(a.to_canonical_bytes(), b.to_canonical_bytes());
    assert_ne!(content_hash(&a), content_hash(&b));
    let mut c = b.clone();
    c.issuer = IssuerRef::Delegated { parent_hash: [0x34; 32] };
    assert_ne!(content_hash(&b), content_hash(&c), "the parent pointer itself is hashed");
}

#[test]
fn relabelled_issuer_breaks_the_stored_identity() {
    // A proof whose issuer is rewritten keeps its stored proof_hash, which no longer matches its content: the
    // RT31-1 leaf check refuses it before any signature is looked at.
    let root = key(1);
    let mut c = cap(&root, 5);
    c.issuer = IssuerRef::Delegated { parent_hash: [0x33; 32] };
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&action(vec![c]), NOW), Decision::Deny { reason: ChainError::LeafHashMismatch.as_str() });
}

// ── (c) domain separation ────────────────────────────────────────────────────

const TAGS: [&[u8; 16]; 8] =
    [TAG_CAP_SIGN, TAG_CAP_HASH, TAG_REV_SIGN, TAG_REV_HASH, TAG_CNS_SIGN, TAG_CNS_HASH, TAG_CNS_ID, TAG_ACTION];

#[test]
fn domain_tags_are_pairwise_distinct() {
    for (i, a) in TAGS.iter().enumerate() {
        for (j, b) in TAGS.iter().enumerate() {
            if i != j {
                assert_ne!(a, b);
            }
        }
    }
}

fn starts_with_tag(bytes: &[u8], tag: &[u8; 16]) -> bool {
    bytes.len() > 17 && bytes[0] == PROTOCOL_VERSION && &bytes[1..17] == tag
}

#[test]
fn every_signed_message_and_preimage_starts_with_version_and_its_tag() {
    let root = key(1);
    let c = cap(&root, 5);
    assert!(starts_with_tag(&c.signing_message(), TAG_CAP_SIGN));
    assert!(starts_with_tag(&c.to_canonical_bytes(), TAG_CAP_HASH));
    let r = revocation(&root, [1; 32], PROTOCOL_VERSION);
    assert!(starts_with_tag(&r.signing_message(), TAG_REV_SIGN));
    assert!(starts_with_tag(&r.to_canonical_bytes(), TAG_REV_HASH));
    let cn = consent(&root, PROTOCOL_VERSION);
    assert!(starts_with_tag(&cn.signing_message(), TAG_CNS_SIGN));
    assert!(starts_with_tag(&cn.to_canonical_bytes(), TAG_CNS_HASH));
}

#[test]
fn signed_message_format_known_answer() {
    // Pins the exact v2 bytes: version 2, the 16-byte tag, the signature algorithm id, then the v1 field layout. Any format change (dropping a
    // tag, reordering, omitting a field) changes this vector.
    let root = key(1);
    let c = cap(&root, 5);
    let mut expect = vec![PROTOCOL_VERSION];
    expect.extend_from_slice(b"SG2/cap.signing.");
    expect.push(SIG_ALG_ED25519); // D-27: the signature algorithm id is signed, right after the tag
    expect.extend_from_slice(&v1_signing_message(&c));
    assert_eq!(c.signing_message(), expect);
}

#[test]
fn action_binding_hash_is_domain_separated() {
    // The binding hash commits to version ‖ TAG_ACTION: the same fields hashed without the preamble differ.
    let root = key(1);
    let a = action(vec![cap(&root, 5)]);
    let mut h = Sha256::new();
    h.update(a.actor_id);
    h.update(a.resource_hash);
    h.update(a.required_rights.to_be_bytes());
    h.update(a.nonce);
    h.update(a.timestamp.to_be_bytes());
    h.update((a.capability_proofs.len() as u32).to_be_bytes());
    for c in &a.capability_proofs {
        h.update(c.to_canonical_bytes());
    }
    h.update([a.requires_consent as u8]);
    h.update(0u32.to_be_bytes());
    let untagged: Bytes32 = h.finalize().into();
    assert_ne!(a.binding_hash, untagged);
    let mut h2 = Sha256::new();
    h2.update(preamble(PROTOCOL_VERSION, TAG_ACTION));
    h2.update(a.actor_id);
    h2.update(a.resource_hash);
    h2.update(a.required_rights.to_be_bytes());
    h2.update(a.nonce);
    h2.update(a.timestamp.to_be_bytes());
    h2.update((a.capability_proofs.len() as u32).to_be_bytes());
    for c in &a.capability_proofs {
        h2.update(c.to_canonical_bytes());
    }
    h2.update([a.requires_consent as u8]);
    h2.update(0u32.to_be_bytes());
    let tagged: Bytes32 = h2.finalize().into();
    assert_eq!(a.binding_hash, tagged);
}

// ── version: old tokens and signatures are refused ───────────────────────────

#[test]
fn v1_token_is_rejected_with_a_version_error() {
    // A v1 capability (version 1, signed over the v1 bytes) is refused with DENY_VERSION before any other check.
    let root = key(1);
    let mut old = cap(&root, 5);
    old.version = 1;
    old.signature = root.sign(&v1_signing_message(&old)).to_bytes();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&action(vec![old]), NOW), Decision::Deny { reason: DENY_VERSION });
}

#[test]
fn v1_signature_relabelled_as_v2_does_not_verify() {
    // Claiming version 2 on a token signed under v1 does not help: the v2 signed bytes differ.
    let root = key(1);
    let mut old = cap(&root, 5);
    old.signature = root.sign(&v1_signing_message(&old)).to_bytes();
    old.proof_hash = [0; 32];
    old.proof_hash = Sha256::digest(old.to_canonical_bytes()).into();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(
        gate.execute(&action(vec![old]), NOW),
        Decision::Deny { reason: ChainError::RootSignatureInvalid.as_str() }
    );
}

#[test]
fn v1_action_is_rejected_with_a_version_error() {
    let root = key(1);
    let mut a = action(vec![cap(&root, 5)]);
    a.version = 1;
    a.binding_hash = a.compute_hash();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&a, NOW), Decision::Deny { reason: DENY_VERSION });
}

fn consent(grantor: &SigningKey, version: u8) -> ConsentRecord {
    let pk = grantor.verifying_key().to_bytes();
    let mut c = ConsentRecord {
        version,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        grantor: Sha256::digest(pk).into(),
        grantee: ACTOR,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expires_at: 0,
        revocable: true,
        nonce: [3; 16],
        consent_id: [0; 32],
        signature: [0; 64],
        grantor_pubkey: pk,
    };
    c.consent_id = c.compute_consent_id();
    c.signature = grantor.sign(&c.signing_message()).to_bytes();
    c
}

/// D-29: a consent counts only if its grantor holds a root-chained proof carrying RIGHT_CONSENT_GRANT over the resource.
fn grantor_auth(root: &SigningKey, grantor: &SigningKey) -> CapabilityProof {
    let mut p = cap(root, 5);
    p.subject_id = Sha256::digest(grantor.verifying_key().to_bytes()).into();
    p.rights = RIGHT_READ | RIGHT_CONSENT_GRANT;
    p.signature = root.sign(&p.signing_message()).to_bytes();
    p.proof_hash = [0; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

#[test]
fn v1_consent_is_rejected_with_a_version_error() {
    let root = key(1);
    let grantor = key(4);
    let mut a = action(vec![cap(&root, 5), grantor_auth(&root, &grantor)]);
    a.requires_consent = true;
    a.consent_proofs = vec![consent(&grantor, 1)];
    a.binding_hash = a.compute_hash();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&a, NOW), Decision::Deny { reason: DENY_VERSION });
    // control: the same consent at v2 permits
    a.consent_proofs = vec![consent(&grantor, PROTOCOL_VERSION)];
    a.binding_hash = a.compute_hash();
    assert_eq!(gate.execute(&a, NOW), Decision::Permit);
}

// ── D-27: signature algorithm id (Ed25519 now; hybrid ML-DSA-65 + Ed25519 reserved for v3) ─────────────────────────

#[test]
fn reserved_hybrid_algorithm_is_refused_in_v2() {
    // A capability that declares the reserved v3 hybrid algorithm (re-signed, so only the algorithm is "wrong") is
    // refused with DENY_VERSION before any other check.
    let root = key(1);
    let mut c = cap(&root, 5);
    c.sig_alg = SIG_ALG_HYBRID_MLDSA65_ED25519;
    c.signature = root.sign(&c.signing_message()).to_bytes();
    c.proof_hash = [0; 32];
    c.proof_hash = Sha256::digest(c.to_canonical_bytes()).into();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&action(vec![c]), NOW), Decision::Deny { reason: DENY_VERSION });
}

#[test]
fn algorithm_id_is_covered_by_the_signature_and_the_hash() {
    let root = key(1);
    let c = cap(&root, 5);
    let mut other = c.clone();
    other.sig_alg = SIG_ALG_HYBRID_MLDSA65_ED25519;
    assert_ne!(c.signing_message(), other.signing_message());
    assert_ne!(c.to_canonical_bytes(), other.to_canonical_bytes());
    assert_ne!(SIG_ALG_ED25519, SIG_ALG_HYBRID_MLDSA65_ED25519);
}

#[test]
fn revocation_with_another_algorithm_is_not_installed_nor_honoured() {
    let root = key(1);
    let c = cap(&root, 5);
    let mut r = revocation(&root, content_hash(&c), PROTOCOL_VERSION);
    r.sig_alg = SIG_ALG_HYBRID_MLDSA65_ED25519;
    r.signature = root.sign(&r.signing_message()).to_bytes();
    let mut ts = TrustedState::new(5);
    assert_eq!(ts.add_revocation(r.clone(), &root.verifying_key()), Err(DENY_VERSION));
    let ts = TrustedState::with_revocations_unchecked(5, vec![r]);
    assert_eq!(crate::tcb::engine::verify(&action(vec![c]), &root.verifying_key(), &ts, NOW), Decision::Permit);
}

#[test]
fn consent_with_another_algorithm_is_refused() {
    let root = key(1);
    let grantor = key(3);
    let mut cn = consent(&grantor, PROTOCOL_VERSION);
    cn.sig_alg = SIG_ALG_HYBRID_MLDSA65_ED25519;
    let mut a = action(vec![cap(&root, 5)]);
    a.requires_consent = true;
    a.consent_proofs = vec![cn];
    a.binding_hash = a.compute_hash();
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    assert_eq!(gate.execute(&a, NOW), Decision::Deny { reason: DENY_VERSION });
}

// ── D-03: valid iff now < expiry (exclusive) ─────────────────────────────────────────────────────────────────────

#[test]
fn d03_capability_is_expired_at_its_expiry() {
    let root = key(1);
    let gate = CallGate::new(root.verifying_key(), TrustedState::new(5));
    let a = action(vec![cap(&root, 5)]);
    assert_eq!(gate.execute(&a, EXPIRY - 1), Decision::Permit);
    assert_eq!(gate.execute(&a, EXPIRY), Decision::Deny { reason: "capability has expired" });
}
