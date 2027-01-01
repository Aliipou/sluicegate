//! Mutation-kill tests for src/tcb/types.rs and src/tcb/consent.rs (cargo-mutants gate).
//!
//! The expected byte layouts below are written from the documented field order
//! (doc comments on each function), not copied from the implementation: every
//! expected message is rebuilt here field by field and compared byte for byte.
//!
//! Protocol v2 (docs/PROTOCOL_V2.md): every message starts with `version ‖ 16-byte tag`, and for signed objects
//! `‖ sig_alg` (D-27). The tags are written out here as literals, not taken from the constants.
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::*;
use sha2::{Digest, Sha256};

const V: u8 = 2;
const ALG: u8 = 1;

fn pre(tag: &[u8; 16], alg: Option<u8>) -> Vec<u8> {
    let mut b = vec![V];
    b.extend_from_slice(tag);
    if let Some(a) = alg {
        b.push(a);
    }
    b
}

#[test]
fn v2_constants_are_the_documented_values() {
    assert_eq!(PROTOCOL_VERSION, V);
    assert_eq!(SIG_ALG_ED25519, ALG);
    assert_eq!(SIG_ALG_HYBRID_MLDSA65_ED25519, 2);
    assert_eq!(RIGHT_CONSENT_GRANT, 1 << 8);
}

#[test]
fn rights_bits_are_distinct_single_bits_in_documented_order() {
    let all = [
        RIGHT_READ,
        RIGHT_WRITE,
        RIGHT_DELEGATE,
        RIGHT_EXECUTE,
        RIGHT_SPAWN,
        RIGHT_NETWORK,
        RIGHT_MODEL_INVOKE,
        RIGHT_POLICY_MODIFY,
    ];
    for (i, r) in all.iter().enumerate() {
        assert_eq!(*r, 1u64 << i, "right #{i}");
    }
    assert_eq!(all.iter().fold(0u64, |a, r| a | r), 0xFF);
}

fn cap(issuer: IssuerRef) -> CapabilityProof {
    CapabilityProof {
        version: V,
        sig_alg: ALG,
        proof_hash: [0xA1; 32],
        subject_id: [0xA2; 32],
        resource_hash: [0xA3; 32],
        rights: 0x0102_0304_0506_0708,
        expiry: 0x1112_1314_1516_1718,
        epoch: 0x2122_2324_2526_2728,
        issuer,
        signature: [0xA4; 64],
        issuer_pubkey: [0xA5; 32],
    }
}

#[test]
fn capability_signing_message_layout() {
    let c = cap(IssuerRef::Root);
    let mut want = pre(b"SG2/cap.signing.", Some(ALG));
    want.extend_from_slice(&[0xA2; 32]);
    want.extend_from_slice(&[0xA3; 32]);
    want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    want.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    want.extend_from_slice(&[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    want.push(0x00);
    want.extend_from_slice(&[0xA5; 32]);
    assert_eq!(c.signing_message(), want);

    let d = cap(IssuerRef::Delegated {
        parent_hash: [0xB0; 32],
    });
    let msg = d.signing_message();
    // 18 = version + tag + sig_alg
    assert_eq!(msg.len(), 18 + 32 + 32 + 24 + 1 + 32 + 32);
    assert_eq!(msg.get(..106), c.signing_message().get(..106));
    assert_eq!(msg.get(106), Some(&0x01));
    assert_eq!(msg.get(107..139), Some(&[0xB0u8; 32][..]));
    assert_eq!(msg.get(139..), Some(&[0xA5u8; 32][..]));
}

#[test]
fn capability_canonical_bytes_layout() {
    let c = cap(IssuerRef::Root);
    let mut want = pre(b"SG2/cap.content.", Some(ALG));
    want.extend_from_slice(&[0xA1; 32]);
    want.extend_from_slice(&[0xA2; 32]);
    want.extend_from_slice(&[0xA3; 32]);
    want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    want.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    want.extend_from_slice(&[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    want.push(0x00); // v2: the issuer is covered (SER-1)
    want.extend_from_slice(&[0xA4; 64]);
    want.extend_from_slice(&[0xA5; 32]);
    assert_eq!(c.to_canonical_bytes(), want);
}

fn rev() -> RevocationProof {
    RevocationProof {
        version: V,
        sig_alg: ALG,
        target_proof_hash: [0xC1; 32],
        revoked_at: 0x3132_3334_3536_3738,
        signature: [0xC2; 64],
    }
}

#[test]
fn revocation_signing_message_and_canonical_bytes_layout() {
    let r = rev();
    let mut fields = Vec::new();
    fields.extend_from_slice(&[0xC1; 32]);
    fields.extend_from_slice(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38]);
    let mut msg = pre(b"SG2/rev.signing.", Some(ALG));
    msg.extend_from_slice(&fields);
    assert_eq!(r.signing_message(), msg);
    let mut can = pre(b"SG2/rev.content.", Some(ALG));
    can.extend_from_slice(&fields);
    can.extend_from_slice(&[0xC2; 64]);
    assert_eq!(r.to_canonical_bytes(), can);
}

fn consent() -> ConsentRecord {
    ConsentRecord {
        version: V,
        sig_alg: ALG,
        grantor: [0xD1; 32],
        grantee: [0xD2; 32],
        resource_hash: [0xD3; 32],
        rights: 0x4142_4344_4546_4748,
        expires_at: 0x5152_5354_5556_5758,
        revocable: true,
        nonce: [0xD4; 16],
        consent_id: [0xD5; 32],
        signature: [0xD6; 64],
        grantor_pubkey: [0xD7; 32],
    }
}

#[test]
fn consent_signing_message_and_canonical_bytes_layout() {
    let c = consent();
    let mut head = Vec::new();
    head.extend_from_slice(&[0xD1; 32]);
    head.extend_from_slice(&[0xD2; 32]);
    head.extend_from_slice(&[0xD3; 32]);
    head.extend_from_slice(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]);
    head.extend_from_slice(&[0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58]);
    head.push(1);
    head.extend_from_slice(&[0xD4; 16]);
    head.extend_from_slice(&[0xD5; 32]);

    let mut msg = pre(b"SG2/cns.signing.", Some(ALG));
    msg.extend_from_slice(&head);
    msg.extend_from_slice(&[0xD7; 32]);
    assert_eq!(c.signing_message(), msg);

    let mut can = pre(b"SG2/cns.content.", Some(ALG));
    can.extend_from_slice(&head);
    can.extend_from_slice(&[0xD6; 64]);
    can.extend_from_slice(&[0xD7; 32]);
    assert_eq!(c.to_canonical_bytes(), can);
}

#[test]
fn consent_id_is_sha256_of_documented_fields() {
    let c = consent();
    let mut h = Sha256::new();
    h.update(pre(b"SG2/cns.idhash..", Some(ALG)));
    h.update([0xD1; 32]);
    h.update([0xD2; 32]);
    h.update([0xD3; 32]);
    h.update([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]);
    h.update([0xD4; 16]);
    let want: Bytes32 = h.finalize().into();
    assert_eq!(c.compute_consent_id(), want);
    assert_ne!(want, [0u8; 32]);
}

fn action() -> CanonicalAction {
    let mut a = CanonicalAction {
        version: V,
        actor_id: [0xE1; 32],
        resource_hash: [0xE2; 32],
        required_rights: RIGHT_READ | RIGHT_WRITE,
        capability_proofs: vec![cap(IssuerRef::Root)],
        nonce: [0xE3; 16],
        timestamp: 7,
        requires_consent: true,
        consent_proofs: vec![consent()],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    a
}

#[test]
fn action_hash_is_sha256_of_documented_fields_and_binding_checks_it() {
    let a = action();
    let mut h = Sha256::new();
    h.update(pre(b"SG2/act.binding.", None)); // the action is not signed: no sig_alg
    h.update([0xE1; 32]);
    h.update([0xE2; 32]);
    h.update(3u64.to_be_bytes());
    h.update([0xE3; 16]);
    h.update(7u64.to_be_bytes());
    // v2 (MB-F1): no min_epoch and no revocation list in the action
    h.update(1u32.to_be_bytes());
    h.update(cap(IssuerRef::Root).to_canonical_bytes());
    h.update([1u8]);
    h.update(1u32.to_be_bytes());
    h.update(consent().to_canonical_bytes());
    let want: Bytes32 = h.finalize().into();
    assert_eq!(a.compute_hash(), want);
    assert_ne!(want, [0u8; 32]);

    assert!(a.verify_binding());
    let mut t = a.clone();
    t.binding_hash[31] ^= 1;
    assert!(!t.verify_binding());
    let mut t = a;
    t.requires_consent = false;
    assert!(!t.verify_binding());
}

#[test]
fn decision_is_permit_only_for_permit() {
    assert!(Decision::Permit.is_permit());
    assert!(!Decision::Deny { reason: "x" }.is_permit());
}
