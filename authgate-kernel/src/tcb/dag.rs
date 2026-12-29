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
fn delegated_signature_check(p: &CapabilityProof) -> Result<(), ChainError> {
    let issuer_key = VerifyingKey::from_bytes(&p.issuer_pubkey).map_err(|_| ChainError::MalformedIssuerKey)?;
    issuer_key
        .verify(&p.signing_message(), &Signature::from_bytes(&p.signature))
        .map_err(|_| ChainError::IntermediateSignatureInvalid)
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
// `&Vec` (D3): RefinedRust rejects slices. Element access only through `proof_at`.
#[allow(clippy::ptr_arg)]
fn find_parent(all_proofs: &Vec<CapabilityProof>, parent_hash: &[u8; 32]) -> Option<usize> {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= all_proofs@.len(),
            forall|j: int| 0 <= j < i ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        decreases all_proofs@.len() - i,
    ))]
    while i < all_proofs.len() {
        let p = proof_at(all_proofs, i);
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

/// Why `validate_chain` refused (owner decision D3, 2026-12-25: a typed error instead of `&'static str`, so
/// RefinedRust can translate the signature). One variant per check, in walk order. The human-readable text of each
/// (identical to the former strings) is `ChainError::as_str`, in tcb/chain_error.rs (diagnostics, not TCB logic).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    LeafHashMismatch,
    EpochTooOld,
    Expired,
    RootSignatureInvalid,
    MalformedIssuerKey,
    IntermediateSignatureInvalid,
    ParentNotFound,
    ResourceMismatch,
    IssuerBindingMismatch,
    AttenuationViolation,
    ParentLacksDelegate,
    /// D-28: a child may not outlive its parent (`child.expiry <= parent.expiry`).
    ExpiryWidening,
    /// D-28: a child may not be from an older epoch than its parent (`child.epoch >= parent.epoch`).
    EpochRegression,
    DepthLimitExceeded,
}

/// The ONE place the bundle is indexed. D3: a `&Vec` + index interface instead of a slice (RefinedRust's frontend
/// rejects slices; its stdlib gives `Vec::len` but no `Vec` indexing spec, so the RefinedRust harness states this
/// function's contract `all[i]` as a std-library assumption, while Verus and Aeneas verify its body).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires i < all_proofs@.len(),
    ensures *r == all_proofs@[i as int],
))]
#[allow(clippy::indexing_slicing, clippy::ptr_arg)] // caller proves i < len (Verus requires; Aeneas: never fails)
fn proof_at(all_proofs: &Vec<CapabilityProof>, i: usize) -> &CapabilityProof {
    &all_proofs[i]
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
// `&Vec` (D3): RefinedRust rejects slices. Element access only through `proof_at`.
#[allow(clippy::ptr_arg)]
fn check_node(
    current: &CapabilityProof,
    all_proofs: &Vec<CapabilityProof>,
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<Step, ChainError> {
    // AT-3.1 fix: epoch check on every chain node, not just the leaf.
    // A delegator whose key was compromised in epoch N cannot serve as a
    // valid chain link even if the leaf was reissued in a later epoch.
    if current.epoch < min_epoch {
        return Err(ChainError::EpochTooOld);
    }

    // Every node must be unexpired (D-03, same boundary as engine::verify: valid iff now < expiry).
    if current.expiry <= now {
        return Err(ChainError::Expired);
    }

    match &current.issuer {
        IssuerRef::Root => {
            if root_signature_ok(root_key, current) {
                Ok(Step::Accept)
            } else {
                Err(ChainError::RootSignatureInvalid)
            }
        }

        IssuerRef::Delegated { parent_hash } => {
            match delegated_signature_check(current) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            let pi = match find_parent(all_proofs, parent_hash) {
                Some(i) => i,
                None => return Err(ChainError::ParentNotFound),
            };
            proof! {
                lemma_first_parent_is(all_proofs@, *parent_hash, pi as int);
            }
            let parent = proof_at(all_proofs, pi);

            // Resource propagation: a delegator may only grant caps for the
            // same resource they were themselves granted. Without this check,
            // a compromised delegator with a root-signed cap for R1 could issue
            // a child cap for R2, redirecting root authority to an unauthorized resource.
            if current.resource_hash != parent.resource_hash {
                return Err(ChainError::ResourceMismatch);
            }

            // AT-5.1 fix: the principal this node claims as issuer must be
            // the same principal the parent capability was issued to.
            // Without this, an attacker who knows the parent proof can sign a
            // child with their own key and set parent_hash to the real parent.
            if issuer_key_id(current) != parent.subject_id {
                return Err(ChainError::IssuerBindingMismatch);
            }

            // Attenuation: a delegator cannot grant rights they don't possess.
            if (current.rights & !parent.rights) != 0 {
                return Err(ChainError::AttenuationViolation);
            }

            // A parent may only delegate if it holds the delegate right itself.
            if (parent.rights & RIGHT_DELEGATE) == 0 {
                return Err(ChainError::ParentLacksDelegate);
            }

            // D-28 (stricter shared chain semantics): a child narrows expiry and epoch as well as rights, so a
            // delegation can never extend the lifetime of its parent nor reach back to an older epoch.
            if current.expiry > parent.expiry {
                return Err(ChainError::ExpiryWidening);
            }
            if current.epoch < parent.epoch {
                return Err(ChainError::EpochRegression);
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
/// Returns `Ok(())` if the chain is valid; `Err(ChainError::..)` naming the first failed check otherwise.
///
/// Verified (Verus): `Ok` exactly when `chain_valid` holds (status/VERUS_DIRECT.md).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok <==> chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now),
))]
// `&Vec` (D3): RefinedRust rejects slices. Element access only through `proof_at`.
#[allow(clippy::ptr_arg)]
pub fn validate_chain(
    leaf: &CapabilityProof,
    all_proofs: &Vec<CapabilityProof>,
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), ChainError> {
    proof! {
        assert(MAX_CHAIN_DEPTH as int == spec_max_chain_depth());
        lemma_walk_ok_iff_chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now);
    }
    // RT31-1: a relabelled leaf would carry an identity its signature never committed to.
    if !content_hash_matches(leaf) {
        return Err(ChainError::LeafHashMismatch);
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
            return Err(ChainError::DepthLimitExceeded);
        }
        depth += 1;

        match check_node(proof_at(all_proofs, next), all_proofs, root_key, min_epoch, now) {
            Ok(Step::Accept) => return Ok(()),
            Ok(Step::Parent(i)) => next = i,
            Err(e) => return Err(e),
        }
    }
}

#[path = "chain_error.rs"]
mod chain_error;

#[cfg(test)]
#[path = "dag_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dag_equiv_tests.rs"]
mod equiv_tests;
