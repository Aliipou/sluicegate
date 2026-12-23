//! Serialization injectivity check (Verus task, refine/verus-serialization).
//!
//! FINDING: the first two tests FAIL on purpose. `CapabilityProof::to_canonical_bytes` omits the `issuer`
//! field, so the canonical encoding is NOT injective. Two proofs that differ only in `issuer`
//! (Root vs Delegated{parent_hash}) encode to the same 196 bytes. Consequences:
//!
//! - `CanonicalAction::compute_hash` (the binding hash) does not cover any capability's issuer, so an action
//!   whose cap issuer is changed after sealing still passes `verify_binding`;
//! - `dag::content_hash` (a proof's identity, also built from `to_canonical_bytes`) does not cover it either.
//!
//! The signature limits the impact: `signing_message` DOES include the issuer, so the altered proof fails its
//! signature check (third test, which passes). The binding-hash claim "any field modification changes the
//! hash" is still false for this field.
//!
//! The last test (passes) quantifies domain separation of the signed messages.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof, RIGHT_READ,
};
use ed25519_dalek::{Signer, SigningKey};

fn proof(issuer: IssuerRef) -> CapabilityProof {
    CapabilityProof {
        proof_hash: [7; 32],
        subject_id: [1; 32],
        resource_hash: [2; 32],
        rights: RIGHT_READ,
        expiry: u64::MAX,
        epoch: 1,
        issuer,
        signature: [9; 64],
        issuer_pubkey: [3; 32],
    }
}

fn action(cap: CapabilityProof) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: [1; 32],
        resource_hash: [2; 32],
        required_rights: RIGHT_READ,
        capability_proofs: vec![cap],
        revocation_proofs: vec![],
        nonce: [0; 16],
        timestamp: 1000,
        min_epoch: 1,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

/// Injectivity of the capability encoding: distinct proofs must encode differently. FAILS: issuer is not encoded.
#[test]
fn capability_canonical_bytes_are_injective() {
    let root = proof(IssuerRef::Root);
    let delegated = proof(IssuerRef::Delegated {
        parent_hash: [0xAB; 32],
    });
    assert_ne!(
        root.to_canonical_bytes(),
        delegated.to_canonical_bytes(),
        "COLLISION: proofs differing only in `issuer` have identical canonical bytes"
    );
}

/// Injectivity of the binding hash input: changing a capability's issuer after sealing must break the binding.
/// FAILS: the tampered action still passes verify_binding.
#[test]
fn binding_hash_covers_capability_issuer() {
    let sealed = action(proof(IssuerRef::Root));
    let mut tampered = sealed.clone();
    tampered.capability_proofs[0].issuer = IssuerRef::Delegated {
        parent_hash: [0xAB; 32],
    };
    assert!(
        !tampered.verify_binding(),
        "COLLISION: issuer changed after sealing, binding hash unchanged ({:02x?})",
        &tampered.compute_hash()[..4]
    );
}

/// Impact bound (passes): the tampered proof is still refused, because `signing_message` encodes the issuer.
#[test]
fn issuer_tamper_is_still_refused_by_the_signature() {
    let root_sk = SigningKey::from_bytes(&[11; 32]);
    let actor = [1u8; 32];
    let mut cap = proof(IssuerRef::Root);
    cap.subject_id = actor;
    cap.issuer_pubkey = root_sk.verifying_key().to_bytes();
    cap.signature = root_sk.sign(&cap.signing_message()).to_bytes();
    cap.proof_hash = [0; 32];
    cap.proof_hash = sha256(&cap.to_canonical_bytes());
    let sealed = action(cap);
    let gate = CallGate::new(root_sk.verifying_key());
    assert_eq!(
        gate.execute(&sealed, 1000),
        Decision::Permit,
        "baseline must permit"
    );
    let mut tampered = sealed.clone();
    tampered.capability_proofs[0].issuer = IssuerRef::Delegated {
        parent_hash: [0xAB; 32],
    };
    assert!(
        tampered.verify_binding(),
        "binding does not see the change (the finding)"
    );
    assert!(
        matches!(gate.execute(&tampered, 1000), Decision::Deny { .. }),
        "the signature must refuse it"
    );
}

/// Domain separation of the signed messages (passes). No message carries a domain or type tag, but every signed
/// message type has a FIXED length and the lengths are pairwise distinct, so an Ed25519 signature over one type's
/// message can never verify as another type's message (Ed25519 signs the exact byte string):
///   revocation 40, capability/root 121, capability/delegated 153, consent 193.
#[test]
fn signed_message_lengths_are_pairwise_distinct() {
    let rev = RevocationProof {
        target_proof_hash: [1; 32],
        revoked_at: 5,
        signature: [0; 64],
    };
    let cap_root = proof(IssuerRef::Root);
    let cap_del = proof(IssuerRef::Delegated {
        parent_hash: [4; 32],
    });
    let consent = ConsentRecord {
        grantor: [1; 32],
        grantee: [2; 32],
        resource_hash: [3; 32],
        rights: 1,
        expires_at: 0,
        revocable: true,
        nonce: [5; 16],
        consent_id: [6; 32],
        signature: [0; 64],
        grantor_pubkey: [7; 32],
    };
    let lens = [
        rev.signing_message().len(),
        cap_root.signing_message().len(),
        cap_del.signing_message().len(),
        consent.signing_message().len(),
    ];
    assert_eq!(lens, [40, 121, 153, 193]);
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).into()
}
