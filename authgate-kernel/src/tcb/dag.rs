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

use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use sha2::{Digest, Sha256};
use crate::tcb::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE};

// ── Verus (status/VERUS_DIRECT.md) ──────────────────────────────────────────────────────────────────────────
// Only the contracts (`#[cfg_attr(verus_keep_ghost, verus_spec(..))]`) and `proof!{..}` hints are in this file; every
// spec fn and lemma is in the ghost-only module dag_spec.rs. `verus_keep_ghost` is set only by the Verus driver: cargo
// builds drop the attributes and the module, and `proof!{..}` expands to nothing (macro below). No dependency is added.
#[cfg(verus_keep_ghost)]
#[path = "dag_spec.rs"]
pub mod spec;
#[cfg(verus_keep_ghost)]
use self::spec::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($ghost:tt)*) => {};
}

/// A proof's identity, DERIVED from its content: SHA-256(canonical bytes) with `proof_hash` zeroed,
/// exactly as every producer computes it. The stored `proof_hash` is not signed, so it is never
/// trusted as an identity (parent lookup, revocation lookup) without comparing it to this.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(h => ensures h == spec_content_hash(*p)))]
pub(crate) fn content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut zeroed = p.clone();
    zeroed.proof_hash = [0u8; 32];
    Sha256::digest(zeroed.to_canonical_bytes()).into()
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_content_hash_ok(*p)))]
fn content_hash_matches(p: &CapabilityProof) -> bool {
    content_hash(p) == p.proof_hash
}

// ---- Crypto boundary: the ONLY functions here that touch Ed25519 / SHA-256 / the signed encoding. One-to-one with the
// fields of the Lean model's `Oracle` (formal/lean4/FreedomKernel/ChainBundle.lean): root_signature_ok = rootSigOk,
// delegated_signature_check = delegSigOk, content_hash_matches = contentOk, issuer_key_id = pkHash. The Aeneas extraction
// keeps them opaque, so the refinement theorem holds for EVERY behaviour of them (status/REFINEMENT_AENEAS.md).

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_root_sig_ok(*root_key, *p)))]
fn root_signature_ok(root_key: &VerifyingKey, p: &CapabilityProof) -> bool {
    root_key.verify(&p.signing_message(), &Signature::from_bytes(&p.signature)).is_ok()
}

/// The issuer key parses AND verifies `p`'s signature (two distinct deny reasons).
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r is Ok <==> spec_deleg_sig_ok(*p)))]
fn delegated_signature_check(p: &CapabilityProof) -> Result<(), &'static str> {
    let issuer_key = VerifyingKey::from_bytes(&p.issuer_pubkey).map_err(|_| "malformed issuer pubkey in proof")?;
    issuer_key
        .verify(&p.signing_message(), &Signature::from_bytes(&p.signature))
        .map_err(|_| "intermediate signature verification failed")
}

/// Identity model (AT-5.1): subject_id = SHA-256(pubkey).
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_issuer_key_id(*p)))]
fn issuer_key_id(p: &CapabilityProof) -> [u8; 32] {
    Sha256::digest(p.issuer_pubkey).into()
}

// ---- Chain logic, in the Aeneas-translatable subset: no closures, no `?`, no iterator adaptors, loop state by value.

/// The FIRST bundle proof whose STORED id equals `parent_hash` AND whose content really hashes to it. `proof_hash` is
/// attacker-supplied; without the recompute a validly signed but different proof could be relabelled to stand in for
/// the parent the child's signature committed to. An index loop: Aeneas cannot translate `Iterator::find`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is None ==> forall|j: int| 0 <= j < all_proofs@.len() ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        r is Some ==> is_first_candidate(all_proofs@, *parent_hash, r->0 as int),
))]
// Indexing cannot panic: every index is < all_proofs.len(). Proved by `validate_chain_complete`
// (formal/aeneas-real/Refinement.lean: the extracted function always returns `ok`, never panics) and by the
// Verus bounds checks (status/VERUS_DIRECT.md).
#[allow(clippy::indexing_slicing)]
fn find_parent(all_proofs: &[CapabilityProof], parent_hash: &[u8; 32]) -> Option<usize> {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= all_proofs@.len(),
            forall|j: int| 0 <= j < i ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        decreases all_proofs@.len() - i,
    ))]
    while i < all_proofs.len() {
        let p = &all_proofs[i];
        if p.proof_hash == *parent_hash && content_hash_matches(p) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// At most 16 delegations below the root grant: a chain of at most 17 nodes (root + 16).
#[cfg_attr(verus_keep_ghost, verus_verify)]
const MAX_CHAIN_DEPTH: usize = 16;

/// One chain node's verdict: accepted here (root reached), or continue at the parent `all_proofs[i]`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum Step {
    Accept,
    Parent(usize),
}

/// Every per-node check of the walk, in the original order.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Ok(Step::Accept) <==> node_accepts(*current, *root_key, min_epoch, now),
        r matches Ok(Step::Parent(i)) ==> i < all_proofs@.len()
            && node_steps_to(*current, all_proofs@, min_epoch, now, all_proofs@[i as int]),
        r is Err ==> !node_accepts(*current, *root_key, min_epoch, now)
            && !node_has_step(*current, all_proofs@, min_epoch, now),
))]
// Indexing cannot panic: every index is < all_proofs.len(). Proved by `validate_chain_complete`
// (formal/aeneas-real/Refinement.lean: the extracted function always returns `ok`, never panics) and by the
// Verus bounds checks (status/VERUS_DIRECT.md).
#[allow(clippy::indexing_slicing)]
fn check_node(
    current: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<Step, &'static str> {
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

    match &current.issuer {
        IssuerRef::Root => {
            if root_signature_ok(root_key, current) {
                Ok(Step::Accept)
            } else {
                Err("root signature verification failed")
            }
        }

        IssuerRef::Delegated { parent_hash } => {
            match delegated_signature_check(current) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            let pi = match find_parent(all_proofs, parent_hash) {
                Some(i) => i,
                None => return Err("parent proof not found in bundle"),
            };
            proof! {
                lemma_first_parent_is(all_proofs@, *parent_hash, pi as int);
            }
            let parent = &all_proofs[pi];

            // Resource propagation: a delegator may only grant caps for the
            // same resource they were themselves granted. Without this check,
            // a compromised delegator with a root-signed cap for R1 could issue
            // a child cap for R2, redirecting root authority to an unauthorized resource.
            if current.resource_hash != parent.resource_hash {
                return Err("delegation chain resource mismatch");
            }

            // AT-5.1 fix: the principal this node claims as issuer must be
            // the same principal the parent capability was issued to.
            // Without this, an attacker who knows the parent proof can sign a
            // child with their own key and set parent_hash to the real parent.
            if issuer_key_id(current) != parent.subject_id {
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

            Ok(Step::Parent(pi))
        }
    }
}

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
///
/// Verified (Verus): `Ok` exactly when `chain_valid` holds (status/VERUS_DIRECT.md).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok <==> chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now),
))]
// Indexing cannot panic: every index is < all_proofs.len(). Proved by `validate_chain_complete`
// (formal/aeneas-real/Refinement.lean: the extracted function always returns `ok`, never panics) and by the
// Verus bounds checks (status/VERUS_DIRECT.md).
#[allow(clippy::indexing_slicing)]
pub fn validate_chain(
    leaf: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), &'static str> {
    proof! {
        assert(MAX_CHAIN_DEPTH as int == spec_max_chain_depth());
        lemma_walk_ok_iff_chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now);
    }
    // RT31-1: a relabelled leaf would carry an identity its signature never committed to.
    if !content_hash_matches(leaf) {
        return Err("leaf proof_hash does not match its content");
    }

    // depth 0: the leaf (the depth guard cannot fire here)
    let mut next = match check_node(leaf, all_proofs, root_key, min_epoch, now) {
        Ok(Step::Accept) => return Ok(()),
        Ok(Step::Parent(i)) => i,
        Err(e) => return Err(e),
    };
    let mut depth = 1usize;

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            1 <= depth <= MAX_CHAIN_DEPTH + 1,
            next < all_proofs@.len(),
            chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now)
                == walk_ok(all_proofs@[next as int], all_proofs@, *root_key, min_epoch, now, depth as nat),
        decreases MAX_CHAIN_DEPTH + 1 - depth,
    ))]
    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err("delegation chain depth limit exceeded");
        }
        depth += 1;

        match check_node(&all_proofs[next], all_proofs, root_key, min_epoch, now) {
            Ok(Step::Accept) => return Ok(()),
            Ok(Step::Parent(i)) => next = i,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
#[path = "dag_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dag_equiv_tests.rs"]
mod equiv_tests;
