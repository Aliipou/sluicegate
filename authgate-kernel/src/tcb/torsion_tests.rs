//! Mixed-order signer keys. With the secret `a` of `A = aB`, the holder can also produce
//! `verify_strict`-valid signatures for `A + T` (T of order 8): sign with k computed over
//! `A + T` and retry until 8 | k (1 in 8 tries). Both byte strings are then "signers" backed by
//! one secret, and `subject_id = SHA-256(pubkey)` gives one secret two identities. The TCB must
//! refuse every key that is not a canonical, torsion-free (prime-order subgroup), non-small-order
//! point, at every place it parses one: the root key, delegated issuer keys, consent grantor keys.
//! Cross-repo vectors: decision-os review/rv53, crates/dos-cell/tests/rv53_keys.rs.

use ed25519_dalek::hazmat::{raw_sign, ExpandedSecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::tcb::call_gate::CallGate;
use crate::tcb::consent::{verify_consent, ConsentRecord};
use crate::tcb::dag::validate_chain;
use crate::tcb::types::{
    is_signer_key, verify_signed, CanonicalAction, CapabilityProof, Decision, IssuerRef, RIGHT_DELEGATE, RIGHT_READ,
};

/// rv53: public key of the secret [1; 32].
const RV53_A: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
/// rv53: the same key plus a point of order 8.
const RV53_A2: &str = "9ea3f11f5bd34f0cd7147fd0a436c088f624c6100c1df6a53c0a29e05d60cea0";

const RESOURCE: [u8; 32] = [2u8; 32];
const NOW: u64 = 1_000;

fn key32(h: &str) -> [u8; 32] {
    hex::decode(h).unwrap().try_into().unwrap()
}

fn secret() -> SigningKey {
    SigningKey::from_bytes(&[1u8; 32])
}

/// `A + T` for the rv53 secret, as a VerifyingKey (it parses: from_bytes does not check torsion).
fn mixed_key() -> VerifyingKey {
    VerifyingKey::from_bytes(&key32(RV53_A2)).unwrap()
}

/// A `verify_strict`-valid signature under `as_key`, made with `sk`'s secret scalar.
fn sign_as(sk: &SigningKey, as_key: &VerifyingKey, msg: &[u8]) -> Signature {
    let mut h = [0u8; 64];
    h.copy_from_slice(&Sha512::digest(sk.to_bytes()));
    for i in 0u8..=255 {
        let mut esk = ExpandedSecretKey::from_bytes(&h);
        esk.hash_prefix[0] ^= i;
        let sig = raw_sign::<Sha512>(&esk, msg, as_key);
        if as_key.verify_strict(msg, &sig).is_ok() {
            return sig;
        }
    }
    panic!("no signature found in 256 tries");
}

fn id(vk: &VerifyingKey) -> [u8; 32] {
    Sha256::digest(vk.to_bytes()).into()
}

fn seal(mut p: CapabilityProof) -> CapabilityProof {
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn proof(subject: [u8; 32], rights: u64, issuer: IssuerRef, issuer_pubkey: [u8; 32]) -> CapabilityProof {
    CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id: subject,
        resource_hash: RESOURCE,
        rights,
        expiry: u64::MAX,
        epoch: 1,
        issuer,
        signature: [0u8; 64],
        issuer_pubkey,
    }
}

#[test]
fn rv53_vectors_are_the_same_secret_and_a_mixed_order_key() {
    assert_eq!(secret().verifying_key().to_bytes(), key32(RV53_A));
    let a2 = mixed_key();
    assert!(!a2.is_weak(), "A + T is not small-order: is_weak alone does not catch it");
    assert!(!a2.to_edwards().is_torsion_free());
    assert!((a2.to_edwards() - secret().verifying_key().to_edwards()).is_small_order(), "A2 - A is a torsion point");
    assert!(secret().verifying_key().to_edwards().is_torsion_free());
}

/// The hazard itself: one secret, two strict-valid signer keys. (Documents why the check exists.)
#[test]
fn one_secret_signs_strictly_for_a_and_a_plus_t() {
    let sk = secret();
    let msg = b"one secret, two keys";
    assert!(sk.verifying_key().verify_strict(msg, &sk.sign(msg)).is_ok());
    let a2 = mixed_key();
    assert!(a2.verify_strict(msg, &sign_as(&sk, &a2, msg)).is_ok());
}

#[test]
fn delegated_issuer_with_mixed_order_key_is_refused() {
    let root = SigningKey::from_bytes(&[9u8; 32]);
    let a2 = mixed_key();
    let parent = {
        let mut p = proof(id(&a2), RIGHT_READ | RIGHT_DELEGATE, IssuerRef::Root, root.verifying_key().to_bytes());
        p.signature = root.sign(&p.signing_message()).to_bytes();
        seal(p)
    };
    let mut leaf = proof([7u8; 32], RIGHT_READ, IssuerRef::Delegated { parent_hash: parent.proof_hash }, a2.to_bytes());
    leaf.signature = sign_as(&secret(), &a2, &leaf.signing_message()).to_bytes();
    let leaf = seal(leaf);
    assert_eq!(
        validate_chain(&leaf, &[parent, leaf.clone()], &root.verifying_key(), 1, NOW),
        Err("intermediate signature verification failed")
    );
}

#[test]
fn mixed_order_root_key_is_refused() {
    let a2 = mixed_key();
    let mut p = proof([7u8; 32], RIGHT_READ, IssuerRef::Root, a2.to_bytes());
    p.signature = sign_as(&secret(), &a2, &p.signing_message()).to_bytes();
    let p = seal(p);
    assert_eq!(
        validate_chain(&p, std::slice::from_ref(&p), &a2, 1, NOW),
        Err("root signature verification failed")
    );
}

/// End to end: a gate configured with the mixed-order root key never permits.
#[test]
fn call_gate_with_mixed_order_root_key_denies() {
    let a2 = mixed_key();
    let mut p = proof([7u8; 32], RIGHT_READ, IssuerRef::Root, a2.to_bytes());
    p.signature = sign_as(&secret(), &a2, &p.signing_message()).to_bytes();
    let mut action = CanonicalAction {
        actor_id: [7u8; 32],
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
        capability_proofs: vec![seal(p)],
        revocation_proofs: vec![],
        nonce: [5u8; 16],
        timestamp: NOW,
        min_epoch: 1,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    action.binding_hash = action.compute_hash();
    assert_eq!(
        CallGate::new(a2).execute(&action, NOW),
        Decision::Deny { reason: "root signature verification failed" }
    );
}

#[test]
fn consent_from_mixed_order_grantor_key_is_refused() {
    let a2 = mixed_key();
    let mut c = ConsentRecord {
        grantor: id(&a2),
        grantee: [1u8; 32],
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expires_at: 0,
        revocable: true,
        nonce: [3u8; 16],
        consent_id: [0u8; 32],
        signature: [0u8; 64],
        grantor_pubkey: a2.to_bytes(),
    };
    c.consent_id = c.compute_consent_id();
    c.signature = sign_as(&secret(), &a2, &c.signing_message()).to_bytes();
    assert_eq!(verify_consent(&c, [1u8; 32], RESOURCE, RIGHT_READ, NOW), Err("consent signature invalid"));
}

#[test]
fn honest_prime_order_keys_still_work() {
    let root = SigningKey::from_bytes(&[9u8; 32]);
    let mut p = proof([7u8; 32], RIGHT_READ, IssuerRef::Root, root.verifying_key().to_bytes());
    p.signature = root.sign(&p.signing_message()).to_bytes();
    let p = seal(p);
    assert_eq!(validate_chain(&p, std::slice::from_ref(&p), &root.verifying_key(), 1, NOW), Ok(()));
}

/// Only y < 19 has a second, non-canonical encoding (y + p < 2^255); with the sign bit that is 38
/// byte strings. None of them names a key `is_signer_key` accepts, so for accepted keys the bytes
/// determine the point and the secret: comparing signers (subject_id) by key bytes is sound.
#[test]
fn non_canonical_encodings_never_name_a_signer_key() {
    let mut parsed = 0;
    for y in 0u8..19 {
        for sign in [0u8, 0x80] {
            // p = 2^255 - 19 is ed ff .. ff 7f little-endian; y + p only changes the low byte.
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = 0x7f | sign;
            if let Ok(k) = VerifyingKey::from_bytes(&b) {
                parsed += 1;
                assert!(!is_signer_key(&k), "non-canonical encoding {} accepted", hex::encode(b));
            }
        }
    }
    assert!(parsed > 0, "no non-canonical encoding parsed: the test checks nothing");
}

#[test]
fn verify_signed_refuses_the_mixed_key_even_with_a_strict_valid_signature() {
    let (sk, a2) = (secret(), mixed_key());
    let msg = b"rv53";
    let sig = sign_as(&sk, &a2, msg);
    assert!(a2.verify_strict(msg, &sig).is_ok());
    assert!(!verify_signed(&a2, msg, &sig.to_bytes()));
    assert!(verify_signed(&sk.verifying_key(), msg, &sk.sign(msg).to_bytes()));
}

/// Every TCB signature check goes through `types::verify_signed`: no direct `verify_strict` or
/// non-strict `verify` is left in the trusted code (in-file test modules excluded).
#[test]
fn every_tcb_signature_check_goes_through_verify_signed() {
    for (name, src) in [
        ("dag.rs", include_str!("dag.rs")),
        ("consent.rs", include_str!("consent.rs")),
        ("engine.rs", include_str!("engine.rs")),
        ("call_gate.rs", include_str!("call_gate.rs")),
        ("sequence.rs", include_str!("sequence.rs")),
    ] {
        let trusted = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(!trusted.contains("verify_strict("), "{name} calls verify_strict directly");
        assert!(!trusted.contains(".verify("), "{name} calls a non-strict verify");
    }
}
