#![forbid(unsafe_code)]
//! v2 stateless verify function — the TCB core.
//!
//! Design decisions (settled):
//!   - Option B: root key passed as parameter. No global singleton. Caller controls trust anchor.
//!   - Protocol v2 (D2, MB-F1): `min_epoch` and revocations come from the host's `TrustedState`, never the action.
//!   - Epoch-based primary revocation: advancing the trusted `min_epoch` invalidates
//!     all proofs from prior epochs without distributing explicit revocation lists.
//!     This closes the "stale-but-valid resurrection" gap that cryptographic revocation
//!     proof checking alone cannot close in distributed/cached deployments.
//!   - Revocation proofs: secondary, emergency mechanism for targeted single-proof revocation.
//!     Only root-signed revocations are accepted (Bug 1 fix).
//!   - Canonical gate checked first: any IR tampering between adapter and kernel
//!     is caught before any proof is parsed (Bug 6 fix).
//!   - Actor-filtered Layer 2: only caps with subject_id == actor_id are validated as grants.
//!     Intermediate delegation nodes (subject_id == delegator) serve chain traversal only.

use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use crate::tcb::consent::verify_consent;
use crate::tcb::call_gate::TrustedState;
use crate::tcb::consent::ConsentRecord;
use crate::tcb::types::{CanonicalAction, CapabilityProof, Decision, RevocationProof, DENY_VERSION, PROTOCOL_VERSION, RIGHT_CONSENT_GRANT, SIG_ALG_ED25519};
use crate::tcb::dag::{content_hash, validate_chain};

/// Verify an action. Stateless — no global state, no side effects.
///
/// # Arguments
/// - `action`    — canonical, tamper-evident action request from the (untrusted) adapter layer.
/// - `root_key`  — the trust anchor. Caller is responsible for establishing this securely.
/// - `trusted`   — the host's min epoch and revocations (v2: never taken from the action).
/// - `now`       — current Unix seconds. Caller is responsible for clock integrity.
pub(crate) fn verify(
    action: &CanonicalAction,
    root_key: &VerifyingKey,
    trusted: &TrustedState,
    now: u64,
) -> Decision {
    // ── Layer 0: protocol version (v2) and signature algorithm (D-27: Ed25519 only in v2). A v1 action, proof or
    // consent, or one declaring another algorithm (e.g. the reserved v3 hybrid), is refused with a clear reason. ──
    if action.version != PROTOCOL_VERSION
        || action.capability_proofs.iter().any(|c| c.version != PROTOCOL_VERSION || c.sig_alg != SIG_ALG_ED25519)
        || action.consent_proofs.iter().any(|c| c.version != PROTOCOL_VERSION || c.sig_alg != SIG_ALG_ED25519)
    {
        return Decision::Deny { reason: DENY_VERSION };
    }
    let min_epoch = trusted.min_epoch();
    // ── Layer 1: Canonical gate ──────────────────────────────────────────────
    // Reject tampered IR before touching any proof. Constant-time comparison
    // inside verify_binding() prevents oracle attacks on the hash check.
    if !action.verify_binding() {
        return Decision::Deny { reason: "canonical binding hash mismatch" };
    }

    if action.capability_proofs.is_empty() {
        return Decision::Deny { reason: "no capability proofs provided" };
    }

    // ── Layer 2: Capability proof validation ─────────────────────────────────
    // Only caps directly issued to the requesting actor are treated as grants.
    // Other caps in the bundle are chain links used by validate_chain for
    // traversal; they may have different subject_ids (the intermediate delegators).
    // This fixes the bug where verifying a 2-level chain would deny because the
    // parent's subject_id != actor_id.
    let mut found_actor_cap = false;

    for cap in action.capability_proofs.iter().filter(|c| c.subject_id == action.actor_id) {
        found_actor_cap = true;

        // Bug 4 fix: the proof must cover the resource being accessed.
        if cap.resource_hash != action.resource_hash {
            return Decision::Deny { reason: "capability resource mismatch" };
        }

        // Time-based expiry.
        if cap.expiry <= now {
            return Decision::Deny { reason: "capability has expired" };
        }

        // Epoch-based revocation (primary mechanism).
        // Closing the "stale-but-valid resurrection" gap:
        // Even a cryptographically valid, non-expired proof is rejected if it
        // was issued in an epoch prior to what the caller requires.
        if cap.epoch < min_epoch {
            return Decision::Deny { reason: "capability epoch predates minimum required epoch" };
        }

        // Bug 2 + Bug 5 fix: full chain with signatures + attenuation enforcement.
        // validate_chain receives all_proofs so intermediate delegation nodes can be found.
        if let Err(reason) = validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now) {
            return Decision::Deny { reason: reason.as_str() };
        }

        // Rights sufficiency check.
        if (cap.rights & action.required_rights) != action.required_rights {
            return Decision::Deny { reason: "capability does not grant required rights" };
        }
    }

    // If no cap was found for this actor, the request has no authority.
    if !found_actor_cap {
        return Decision::Deny { reason: "capability not issued to this actor" };
    }

    // ── Layer 3: Revocation proof processing (secondary, emergency mechanism) ─
    // Bug 1 fix: only root-signed revocations are accepted.
    // An invalid signature is silently ignored — attackers cannot forge a
    // revocation of a valid capability, nor can they deny service by injecting
    // garbage revocation proofs (those are simply skipped).
    if any_cap_revoked(&action.capability_proofs, trusted.revocations(), root_key) {
        return Decision::Deny { reason: "capability has been explicitly revoked" };
    }

    // ── Layer 4: Consent gate ─────────────────────────────────────────────────
    // `requires_consent` is adapter-set (untrusted, like required_rights) but
    // tamper-evident via the binding hash checked in Layer 1. When set, at
    // least one bundled consent must be cryptographically valid for this
    // actor/resource/rights at this time AND not revoked. A root-signed
    // revocation targeting a consent's `consent_id` revokes it — but only if
    // the grantor marked the consent revocable.
    if action.requires_consent {
        let has_valid_consent = action.consent_proofs.iter().any(|c| {
            if verify_consent(c, action.actor_id, action.resource_hash, action.required_rights, now).is_err() {
                return false;
            }
            // Trust anchor: a self-signed consent proves only that SOME key signed. The grantor must be a principal
            // the root authorised to grant consent over this resource, and must not be the actor itself.
            if !consent_grantor_authorised(c, action, root_key, min_epoch, now) {
                return false;
            }
            let revoked = c.revocable
                && trusted.revocations().iter().any(|rev| {
                    rev.target_proof_hash == c.consent_id && verify_revocation_sig(rev, root_key)
                });
            !revoked
        });
        if !has_valid_consent {
            return Decision::Deny { reason: "consent required but absent, invalid, or revoked" };
        }
    }

    Decision::Permit
}

/// The consent's grantor must (a) differ from the actor and (b) be the subject of a proof in the bundle that chains to the
/// root key (valid, unexpired, epoch-current), covers the SAME resource, carries `RIGHT_CONSENT_GRANT`, and holds every right
/// the consent grants (a grantor cannot consent to more than it holds).
fn consent_grantor_authorised(
    c: &ConsentRecord,
    action: &CanonicalAction,
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> bool {
    if c.grantor == action.actor_id {
        return false;
    }
    action.capability_proofs.iter().any(|g| {
        g.subject_id == c.grantor
            && g.resource_hash == c.resource_hash
            && (g.rights & RIGHT_CONSENT_GRANT) != 0
            && (g.rights & c.rights) == c.rights
            && validate_chain(g, &action.capability_proofs, root_key, min_epoch, now).is_ok()
    })
}

/// RT31-1: revocations match the proof's identity DERIVED from its content, never the stored,
/// unsigned `proof_hash` (overwriting that field used to evade a revocation).
fn any_cap_revoked(caps: &[CapabilityProof], revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {
    revs.iter()
        .filter(|r| verify_revocation_sig(r, root_key))
        .any(|r| caps.iter().any(|c| content_hash(c) == r.target_proof_hash))
}

pub(crate) fn verify_revocation_sig(rev: &RevocationProof, root_key: &VerifyingKey) -> bool {
    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {
        return false;
    }
    let sig = Signature::from_bytes(&rev.signature);
    root_key.verify(&rev.signing_message(), &sig).is_ok()
}

#[cfg(test)]
mod tests {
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
}
