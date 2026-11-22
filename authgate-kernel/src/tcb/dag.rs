#![forbid(unsafe_code)]
//! Delegation chain validation — the DAG traversal at the heart of v2 security.
//!
//! `validate_chain` walks from a leaf capability proof back to the root, verifying:
//!   1. Every node's ed25519 signature is cryptographically valid.
//!   2. Every node's epoch >= min_epoch (AT-3.1 fix: intermediate delegation nodes
//!      issued in a compromised epoch cannot serve as valid chain links).
//!   3. Every intermediate node's issuer_pubkey binds to the parent's subject_id
//!      via SHA-256 (AT-5.1 fix: closes delegation impersonation gap).
//!   4. Child rights ⊆ parent rights (attenuation invariant).
//!
//! The root is identified by `IssuerRef::Root` — its signature is verified
//! against the root key passed into verify(). No other node is implicitly trusted.
//!
//! Identity model: subject_id = SHA-256(pubkey). This is the invariant that
//! AT-5.1 relies on. All capability issuers must have their pubkey enrolled
//! as SHA-256(pubkey) = subject_id in the granting proof.

// Under `cfg(kani)` ONLY, the crypto primitives are replaced by deterministic stubs
// (src/tcb/kani_crypto.rs) so that Kani can model-check THIS function's control flow on the real
// source. Normal and test builds are unchanged.
#[cfg(not(kani))]
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
#[cfg(not(kani))]
use sha2::{Digest, Sha256};
#[cfg(kani)]
use crate::tcb::kani_crypto::{Signature, VerifyingKey, Verifier, Digest, Sha256};
use crate::tcb::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE};

/// Does `p.proof_hash` equal the hash of `p`'s content? Every producer computes it as
/// SHA-256(canonical bytes) with `proof_hash` zeroed at that moment, so we recompute exactly that.
#[cfg(not(kani))]
fn content_hash_matches(p: &CapabilityProof) -> bool {
    let mut zeroed = p.clone();
    zeroed.proof_hash = [0u8; 32];
    let h: [u8; 32] = Sha256::digest(zeroed.to_canonical_bytes()).into();
    h == p.proof_hash
}
// cfg(kani) only: treated as always true (an over-approximation: the real check only rejects more).
#[cfg(kani)]
fn content_hash_matches(_p: &CapabilityProof) -> bool {
    true
}

/// The bytes a node's signature covers. A plain forwarding call in every non-Kani build; Kani
/// replaces it with an empty message (the stubbed verifier ignores message contents).
#[cfg(not(kani))]
#[inline(always)]
fn signing_message_for(p: &CapabilityProof) -> Vec<u8> {
    p.signing_message()
}
#[cfg(kani)]
fn signing_message_for(_p: &CapabilityProof) -> Vec<u8> {
    Vec::new()
}

#[cfg(not(kani))]
pub(crate) const MAX_CHAIN_DEPTH: usize = 16;
// Kani builds ONLY: a smaller bound keeps the symbolic state space within memory. The production bound
// (16) is exercised by tests/model_conformance.rs (exact boundary) and the Rocq proofs (any depth).
#[cfg(kani)]
pub(crate) const MAX_CHAIN_DEPTH: usize = 2;

/// Validate a capability proof chain from `leaf` to a root-signed grant.
///
/// `all_proofs` is the full bundle from `CanonicalAction` — intermediate nodes
/// must be present here. Proofs absent from the bundle cannot be trusted.
///
/// `min_epoch` is the caller's minimum required epoch. Every node in the chain
/// must have `epoch >= min_epoch` (AT-3.1 fix).
///
/// `now` is the current Unix time. Every node in the chain must be unexpired
/// (`expiry >= now`): `engine::verify` only checked the LEAF, so an expired
/// parent or root grant used to keep authorising its children. Every parent must
/// also hold `RIGHT_DELEGATE`: a delegator without it could still delegate.
///
/// Returns `Ok(())` if the chain is valid; `Err(reason)` otherwise.
pub fn validate_chain(
    leaf: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), &'static str> {
    let mut current = leaf;
    let mut depth = 0usize;

    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err("delegation chain depth limit exceeded");
        }
        depth += 1;

        // AT-3.1 fix: epoch check on every chain node, not just the leaf.
        // A delegator whose key was compromised in epoch N cannot serve as a
        // valid chain link even if the leaf was reissued in a later epoch.
        if current.epoch < min_epoch {
            return Err("delegation chain node epoch predates minimum required epoch");
        }

        // Every node must be unexpired (same boundary as engine::verify: valid iff expiry >= now).
        if current.expiry < now {
            return Err("delegation chain node has expired");
        }

        let msg = signing_message_for(current);
        let sig = Signature::from_bytes(&current.signature);

        match &current.issuer {
            IssuerRef::Root => {
                root_key
                    .verify(&msg, &sig)
                    .map_err(|_| "root signature verification failed")?;
                return Ok(());
            }

            IssuerRef::Delegated { parent_hash } => {
                let issuer_key = VerifyingKey::from_bytes(&current.issuer_pubkey)
                    .map_err(|_| "malformed issuer pubkey in proof")?;
                issuer_key
                    .verify(&msg, &sig)
                    .map_err(|_| "intermediate signature verification failed")?;

                // The parent is the first bundle proof whose STORED id matches AND whose content really
                // hashes to that id. `proof_hash` is an attacker-supplied field; without recomputing it a
                // validly signed but different proof could be relabelled to stand in for the parent the
                // child's signature committed to (the signature covers `parent_hash`, not its content).
                let parent = all_proofs
                    .iter()
                    .find(|p| p.proof_hash == *parent_hash && content_hash_matches(p))
                    .ok_or("parent proof not found in bundle")?;

                // Resource propagation: a delegator may only grant caps for the
                // same resource they were themselves granted. Without this check,
                // a compromised delegator with a root-signed cap for R1 could issue
                // a child cap for R2, redirecting root authority to an unauthorized resource.
                if current.resource_hash != parent.resource_hash {
                    return Err("delegation chain resource mismatch");
                }

                // AT-5.1 fix: the principal this node claims as issuer must be
                // the same principal the parent capability was issued to.
                // Identity model: subject_id = SHA-256(pubkey).
                // Without this, an attacker who knows the parent proof can sign a
                // child with their own key and set parent_hash to the real parent —
                // the chain would traverse correctly despite no key from the parent's
                // subject ever being used.
                let claimed_issuer_id: [u8; 32] = Sha256::digest(current.issuer_pubkey).into();
                if claimed_issuer_id != parent.subject_id {
                    return Err("issuer pubkey does not correspond to parent subject identity");
                }

                // Attenuation: a delegator cannot grant rights they don't possess.
                if (current.rights & !parent.rights) != 0 {
                    return Err("attenuation violation: child rights exceed parent");
                }

                // A parent may only delegate if it holds the delegate right itself.
                if (parent.rights & RIGHT_DELEGATE) == 0 {
                    return Err("delegation chain parent lacks the delegate right");
                }

                current = parent;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcb::types::{IssuerRef, RIGHT_DELEGATE, RIGHT_READ, RIGHT_WRITE};
    use ed25519_dalek::{SigningKey, Signer};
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
            issuer: IssuerRef::Delegated { parent_hash: parent.proof_hash },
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
        assert!(validate_chain(&proof, std::slice::from_ref(&proof), &root_vk, MIN_EPOCH, NOW).is_ok());
    }

    #[test]
    fn wrong_root_key_fails() {
        let root_sk = SigningKey::generate(&mut OsRng);
        let other_sk = SigningKey::generate(&mut OsRng);
        let other_vk = other_sk.verifying_key();
        let proof = make_root_proof(&root_sk, [1u8; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
        assert!(validate_chain(&proof, std::slice::from_ref(&proof), &other_vk, MIN_EPOCH, NOW).is_err());
    }

    #[test]
    fn attenuation_violation_rejected() {
        let root_sk = SigningKey::generate(&mut OsRng);
        let root_vk = root_sk.verifying_key();
        let child_sk = SigningKey::generate(&mut OsRng);
        // Parent grants READ to child_sk's identity.
        let parent = make_root_proof(&root_sk, subject_id_of(&child_sk), RESOURCE, RIGHT_READ, u64::MAX, 1);
        // Child claims READ|WRITE — attenuation violation.
        let child = make_delegated_proof(&child_sk, &parent, [3u8; 32], RESOURCE, RIGHT_READ | RIGHT_WRITE, u64::MAX, 1);
        let result = validate_chain(&child, &[parent.clone(), child.clone()], &root_vk, MIN_EPOCH, NOW);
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
        let fake_child = make_delegated_proof(&attacker_sk, &parent, [0x01; 32], RESOURCE, RIGHT_READ, u64::MAX, 1);
        let result = validate_chain(&fake_child, &[parent.clone(), fake_child.clone()], &root_vk, MIN_EPOCH, NOW);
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
        let parent = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 0);
        // Child at fresh epoch — but its parent node is stale.
        let child = make_delegated_proof(&delegator_sk, &parent, subject_id_of(&next_sk), RESOURCE, RIGHT_READ, u64::MAX, 5);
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
        let parent = make_root_proof(&root_sk, subject_id_of(&delegator_sk), R1, RIGHT_READ, u64::MAX, 1);
        // Delegator issues child for R2 claiming parentage from R1 cap — invalid.
        let child = make_delegated_proof(&delegator_sk, &parent, [0x01; 32], R2, RIGHT_READ, u64::MAX, 1);
        let result = validate_chain(&child, &[parent.clone(), child.clone()], &root_vk, MIN_EPOCH, NOW);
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
        let parent = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 1);
        // delegator_sk issues to actor.
        let child = make_delegated_proof(&delegator_sk, &parent, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
        let result = validate_chain(&child, &[parent.clone(), child.clone()], &root_vk, MIN_EPOCH, NOW);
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
        let p1 = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 1);
        let mut p2 = make_root_proof(
            &root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ | RIGHT_WRITE, u64::MAX, 1,
        );
        let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
        // sanity: honest bundle is accepted
        assert!(validate_chain(&child, &[p1.clone(), child.clone()], &root_vk, MIN_EPOCH, NOW).is_ok());
        // relabelled p2 under p1's id: content hash no longer matches its stored id
        p2.proof_hash = p1.proof_hash;
        assert_eq!(
            validate_chain(&child, &[p2.clone(), child.clone()], &root_vk, MIN_EPOCH, NOW),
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
        let p1 = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ | RIGHT_DELEGATE, u64::MAX, 1);
        // Weaker than the child (rights 0): if it were selected first it would make the chain FAIL
        // (attenuation), i.e. a DoS by shadowing. It must be skipped in favour of the real p1.
        let mut forged = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, 0, u64::MAX, 1);
        let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
        forged.proof_hash = p1.proof_hash;
        assert!(validate_chain(&child, &[forged, p1, child.clone()], &root_vk, MIN_EPOCH, NOW).is_ok());
    }

    /// A proof whose own content was tampered after hashing (stored id kept) is not a valid parent.
    #[test]
    fn tampered_parent_content_is_not_found() {
        let root_sk = SigningKey::generate(&mut OsRng);
        let root_vk = root_sk.verifying_key();
        let delegator_sk = SigningKey::generate(&mut OsRng);
        let actor = [0x01; 32];
        let p1 = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, RIGHT_READ, u64::MAX, 1);
        let child = make_delegated_proof(&delegator_sk, &p1, actor, RESOURCE, RIGHT_READ, u64::MAX, 1);
        let mut tampered = p1.clone();
        tampered.rights = RIGHT_READ | RIGHT_WRITE; // stored proof_hash left unchanged
        assert_eq!(
            validate_chain(&child, &[tampered, child.clone()], &root_vk, MIN_EPOCH, NOW),
            Err("parent proof not found in bundle")
        );
    }

    // ---- intermediate expiry and RIGHT_DELEGATE (previously unchecked) ----

    fn chain(parent_rights: u64, parent_expiry: u64, child_expiry: u64) -> (CapabilityProof, CapabilityProof, ed25519_dalek::VerifyingKey) {
        let root_sk = SigningKey::generate(&mut OsRng);
        let delegator_sk = SigningKey::generate(&mut OsRng);
        let parent = make_root_proof(&root_sk, subject_id_of(&delegator_sk), RESOURCE, parent_rights, parent_expiry, 1);
        let child = make_delegated_proof(&delegator_sk, &parent, [9u8; 32], RESOURCE, RIGHT_READ, child_expiry, 1);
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
        let r = validate_chain(&proof, std::slice::from_ref(&proof), &root_sk.verifying_key(), MIN_EPOCH, NOW);
        assert_eq!(r, Err("delegation chain node has expired"));
    }

    #[test]
    fn expiry_boundary_equal_to_now_is_still_valid() {
        let (parent, child, vk) = chain(RIGHT_READ | RIGHT_DELEGATE, NOW, NOW);
        assert!(validate_chain(&child, &[parent.clone(), child.clone()], &vk, MIN_EPOCH, NOW).is_ok());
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
}
