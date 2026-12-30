#![forbid(unsafe_code)]
//! Delegation chain validation — the DAG traversal at the heart of v2 security.
//!
//! `validate_chain` walks from a leaf capability proof back to the root, verifying:
//!   1. Every node's ed25519 signature is valid: strict, under a prime-order key (`verify_signed`).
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

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use crate::tcb::types::{verify_signed, CapabilityProof, IssuerRef, RIGHT_DELEGATE};

/// A proof's identity, DERIVED from its content: SHA-256(canonical bytes) with `proof_hash` zeroed,
/// exactly as every producer computes it. The stored `proof_hash` is not signed, so it is never
/// trusted as an identity (parent lookup, revocation lookup) without comparing it to this.
pub(crate) fn content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut zeroed = p.clone();
    zeroed.proof_hash = [0u8; 32];
    Sha256::digest(zeroed.to_canonical_bytes()).into()
}

fn content_hash_matches(p: &CapabilityProof) -> bool {
    content_hash(p) == p.proof_hash
}

/// At most 16 delegations below the root grant: a chain of at most 17 nodes (root + 16).
const MAX_CHAIN_DEPTH: usize = 16;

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
/// Every node's stored `proof_hash` must equal its content hash: the leaf's too (RT31-1), because
/// `engine::verify` matches revocations on proof identity and the signature does not cover that field.
///
/// Depth: at most `MAX_CHAIN_DEPTH` = 16 delegations, i.e. at most 17 nodes including the root grant.
/// A 17-node chain is accepted; an 18-node chain is refused.
///
/// Returns `Ok(())` if the chain is valid; `Err(reason)` otherwise.
pub fn validate_chain(
    leaf: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), &'static str> {
    // RT31-1: a relabelled leaf would carry an identity its signature never committed to.
    if !content_hash_matches(leaf) {
        return Err("leaf proof_hash does not match its content");
    }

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

        let msg = current.signing_message();

        match &current.issuer {
            IssuerRef::Root => {
                if !verify_signed(root_key, &msg, &current.signature) {
                    return Err("root signature verification failed");
                }
                return Ok(());
            }

            IssuerRef::Delegated { parent_hash } => {
                let issuer_key = VerifyingKey::from_bytes(&current.issuer_pubkey)
                    .map_err(|_| "malformed issuer pubkey in proof")?;
                if !verify_signed(&issuer_key, &msg, &current.signature) {
                    return Err("intermediate signature verification failed");
                }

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
#[path = "dag_tests.rs"]
mod tests;
