//! RT31-1: the PR content-binds PARENT proofs but the LEAF's stored `proof_hash` is still trusted.
//! Revocation matches `cap.proof_hash == rev.target_proof_hash` on the stored field, which is not part
//! of `signing_message()`. Overwriting it on a revoked leaf evades the revocation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use authgate_kernel::tcb::call_gate::{CallGate, TrustedState};
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, IssuerRef, RevocationProof, RIGHT_READ,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};


/// Protocol v2 (D2): revocations and the min epoch live in the host's `TrustedState`, not in the action. This test
/// file was written against v1 (`action(.., revs)`); `Req` carries the revocations and `Gate::execute` installs them
/// into a fresh host-side `CallGate` (min epoch 1) before verifying, so every assertion below is unchanged.
struct Req {
    action: CanonicalAction,
    revs: Vec<RevocationProof>,
}
struct Gate(ed25519_dalek::VerifyingKey);
impl Gate {
    fn execute(&self, req: &Req, now: u64) -> authgate_kernel::tcb::types::Decision {
        let mut g = CallGate::new(self.0, TrustedState::new(1));
        for r in &req.revs {
            let _ = g.revoke(r.clone()); // a forged revocation is refused here, as the v1 kernel ignored it
        }
        g.execute(&req.action, now)
    }
}

const RESOURCE: [u8; 32] = [0x02; 32];
const NOW: u64 = 1_000_000;

fn action(actor: [u8; 32], caps: Vec<CapabilityProof>, revs: Vec<RevocationProof>) -> Req {
    let mut a = CanonicalAction {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        actor_id: actor,
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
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

#[test]
fn revoked_leaf_with_overwritten_proof_hash_must_stay_revoked() {
    let root = SigningKey::generate(&mut OsRng);
    let actor = [0x55u8; 32];
    let mut leaf = CapabilityProof {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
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

    let mut rev = RevocationProof { version: authgate_kernel::tcb::types::PROTOCOL_VERSION, sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519, target_proof_hash: leaf.proof_hash, revoked_at: NOW - 1, signature: [0u8; 64] };
    rev.signature = root.sign(&rev.signing_message()).to_bytes();
    let gate = Gate(root.verifying_key());

    // control: honest revoked leaf is denied
    assert!(!gate.execute(&action(actor, vec![leaf.clone()], vec![rev.clone()]), NOW).is_permit());

    // attack: same leaf, stored proof_hash overwritten (signature does not cover it)
    let mut relabelled = leaf.clone();
    relabelled.proof_hash = [0xEEu8; 32];
    let d = gate.execute(&action(actor, vec![relabelled], vec![rev]), NOW);
    assert!(!d.is_permit(), "revoked leaf permitted after relabelling its proof_hash: {d:?}");
}
