//! SG-CRIT-001 / SG-CRIT-002 regression tests: delegation-chain parent binding, per-node expiry
//! and the delegate right.
//!
//! Each test is a concrete exploit driven through the PUBLIC entry point (`CallGate::execute`), which
//! reaches `tcb::dag::validate_chain`. Before the fix every one of them was PERMITTED; each must now be
//! denied. They go through the gate (not `validate_chain` directly) so the same file compiles against
//! the vulnerable and the fixed kernel, and so they exercise the real decision path.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use authgate_kernel::tcb::call_gate::{CallGate, TrustedState};
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof, RIGHT_DELEGATE,
    RIGHT_READ, RIGHT_WRITE,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};


/// Protocol v2 (D2): revocations and the min epoch live in the host's `TrustedState`, not in the action. This test
/// file was written against v1 (`action(.., revs)`); `Req` carries the revocations and `Gate::execute` installs them
/// into a fresh host-side `CallGate` (min epoch EPOCH) before verifying, so every assertion below is unchanged.
struct Req {
    action: CanonicalAction,
    revs: Vec<RevocationProof>,
}
struct Gate(ed25519_dalek::VerifyingKey);
impl Gate {
    fn execute(&self, req: &Req, now: u64) -> authgate_kernel::tcb::types::Decision {
        let mut g = CallGate::new(self.0, TrustedState::new(EPOCH));
        for r in &req.revs {
            let _ = g.revoke(r.clone()); // a forged revocation is refused here, as the v1 kernel ignored it
        }
        g.execute(&req.action, now)
    }
}

const RESOURCE: [u8; 32] = [0x02; 32];
const EPOCH: u64 = 1;
const NOW: u64 = 1_000_000;
const FAR: u64 = u64::MAX;

fn key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

fn sid(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn seal_proof(mut p: CapabilityProof, signer: &SigningKey) -> CapabilityProof {
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn root_cap(root: &SigningKey, subject: [u8; 32], rights: u64, expiry: u64) -> CapabilityProof {
    seal_proof(
        CapabilityProof {
            version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
            sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
            proof_hash: [0u8; 32],
            subject_id: subject,
            resource_hash: RESOURCE,
            rights,
            expiry,
            epoch: EPOCH,
            issuer: IssuerRef::Root,
            signature: [0u8; 64],
            issuer_pubkey: root.verifying_key().to_bytes(),
        },
        root,
    )
}

fn delegated_cap(
    delegator: &SigningKey,
    parent_hash: [u8; 32],
    subject: [u8; 32],
    rights: u64,
    expiry: u64,
) -> CapabilityProof {
    seal_proof(
        CapabilityProof {
            version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
            sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
            proof_hash: [0u8; 32],
            subject_id: subject,
            resource_hash: RESOURCE,
            rights,
            expiry,
            epoch: EPOCH,
            issuer: IssuerRef::Delegated { parent_hash },
            signature: [0u8; 64],
            issuer_pubkey: delegator.verifying_key().to_bytes(),
        },
        delegator,
    )
}

fn revocation(root: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
        target_proof_hash: target,
        revoked_at: NOW - 10,
        signature: [0u8; 64],
    };
    r.signature = root.sign(&r.signing_message()).to_bytes();
    r
}

fn action(
    actor: [u8; 32],
    required: u64,
    caps: Vec<CapabilityProof>,
    revs: Vec<RevocationProof>,
) -> Req {
    let mut a = CanonicalAction {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        actor_id: actor,
        resource_hash: RESOURCE,
        required_rights: required,
        capability_proofs: caps,
        nonce: [7u8; 16],
        timestamp: NOW,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    Req { action: a, revs }
}

/// (a) Relabelled parent. The delegator D holds two root grants:
///   p1 = READ|DELEGATE (live), p2 = READ|WRITE|DELEGATE (REVOKED by the root, revocation in the bundle).
/// D signs a WRITE child whose signature commits to parent_hash = H(p1). The bundle carries p2 with
/// its stored `proof_hash` overwritten to H(p1). Revocation matching is by stored hash, so p2's
/// revocation no longer matches, and the chain walk accepts p2 as "the parent" because it looks
/// the parent up by the stored (attacker-chosen) hash only. Result on the vulnerable kernel: WRITE
/// permitted from a revoked grant, through a child its signer bound to a READ-only parent.
#[test]
fn a_relabelled_parent_is_not_accepted() {
    let root = key();
    let d = key();
    let actor = key();
    let p1 = root_cap(&root, sid(&d), RIGHT_READ | RIGHT_DELEGATE, FAR);
    let p2 = root_cap(
        &root,
        sid(&d),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
        FAR,
    );
    let rev_p2 = revocation(&root, p2.proof_hash);
    let child = delegated_cap(&d, p1.proof_hash, sid(&actor), RIGHT_WRITE, FAR);
    let gate = Gate(root.verifying_key());

    // Control: honest use of p2 is denied (revoked); honest use of p1 for WRITE is denied (attenuation).
    let honest_p2_child = delegated_cap(&d, p2.proof_hash, sid(&actor), RIGHT_WRITE, FAR);
    assert!(!gate
        .execute(
            &action(
                sid(&actor),
                RIGHT_WRITE,
                vec![p2.clone(), honest_p2_child],
                vec![rev_p2.clone()]
            ),
            NOW
        )
        .is_permit());
    assert!(!gate
        .execute(
            &action(
                sid(&actor),
                RIGHT_WRITE,
                vec![p1.clone(), child.clone()],
                vec![rev_p2.clone()]
            ),
            NOW
        )
        .is_permit());

    // Exploit: p2 relabelled with p1's id.
    let mut relabelled = p2.clone();
    relabelled.proof_hash = p1.proof_hash;
    let d_ = gate.execute(
        &action(
            sid(&actor),
            RIGHT_WRITE,
            vec![relabelled, child],
            vec![rev_p2],
        ),
        NOW,
    );
    assert!(
        !d_.is_permit(),
        "relabelled (revoked) parent was accepted: {d_:?}"
    );
}

/// (b) Shadowed parent: two bundle entries claim the same hash H(p1). The genuine p1 (READ|DELEGATE)
/// is present, but a relabelled p2 (READ|WRITE|DELEGATE) is placed FIRST. The vulnerable kernel takes
/// the first match, so a WRITE child committed to p1 is checked against p2 and permitted.
#[test]
fn b_shadowing_entry_with_the_same_claimed_hash_is_not_used() {
    let root = key();
    let d = key();
    let actor = key();
    let p1 = root_cap(&root, sid(&d), RIGHT_READ | RIGHT_DELEGATE, FAR);
    let p2 = root_cap(
        &root,
        sid(&d),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
        FAR,
    );
    let child = delegated_cap(&d, p1.proof_hash, sid(&actor), RIGHT_WRITE, FAR);
    let mut shadow = p2;
    shadow.proof_hash = p1.proof_hash;
    let gate = Gate(root.verifying_key());
    let d_ = gate.execute(
        &action(sid(&actor), RIGHT_WRITE, vec![shadow, p1, child], vec![]),
        NOW,
    );
    assert!(
        !d_.is_permit(),
        "shadowing entry stood in for the genuine parent: {d_:?}"
    );
}

/// (c) R1: an EXPIRED intermediate node. The root grant to D expired before `now`; D's child to the
/// actor is unexpired. The vulnerable kernel checks expiry on the leaf only, so it permits.
#[test]
fn c_expired_intermediate_node_is_rejected() {
    let root = key();
    let d = key();
    let actor = key();
    let p = root_cap(&root, sid(&d), RIGHT_READ | RIGHT_DELEGATE, NOW - 1);
    let child = delegated_cap(&d, p.proof_hash, sid(&actor), RIGHT_READ, FAR);
    let gate = Gate(root.verifying_key());
    let d_ = gate.execute(
        &action(sid(&actor), RIGHT_READ, vec![p, child], vec![]),
        NOW,
    );
    assert!(
        !d_.is_permit(),
        "expired parent still authorised its child: {d_:?}"
    );
}

/// (d) R2: a parent WITHOUT `RIGHT_DELEGATE`. Root grants D only READ; D delegates READ to the actor.
/// The vulnerable kernel never checks the delegate right, so it permits.
#[test]
fn d_parent_without_delegate_right_cannot_delegate() {
    let root = key();
    let d = key();
    let actor = key();
    let p = root_cap(&root, sid(&d), RIGHT_READ, FAR);
    let child = delegated_cap(&d, p.proof_hash, sid(&actor), RIGHT_READ, FAR);
    let gate = Gate(root.verifying_key());
    let d_ = gate.execute(
        &action(sid(&actor), RIGHT_READ, vec![p, child], vec![]),
        NOW,
    );
    assert!(
        !d_.is_permit(),
        "parent lacking RIGHT_DELEGATE delegated: {d_:?}"
    );
}

/// Positive control: an honest two-level chain (parent holds DELEGATE, all unexpired) is permitted,
/// one tick before the expiry boundary (D-03: valid iff now < expiry).
#[test]
fn control_honest_chain_is_permitted() {
    let root = key();
    let d = key();
    let actor = key();
    let p = root_cap(&root, sid(&d), RIGHT_READ | RIGHT_DELEGATE, NOW + 1);
    let child = delegated_cap(&d, p.proof_hash, sid(&actor), RIGHT_READ, NOW + 1);
    let gate = Gate(root.verifying_key());
    assert_eq!(
        gate.execute(
            &action(sid(&actor), RIGHT_READ, vec![p, child], vec![]),
            NOW
        ),
        Decision::Permit
    );
}
