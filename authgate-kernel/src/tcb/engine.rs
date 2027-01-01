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
use crate::tcb::consent::ConsentRecord;
use crate::tcb::call_gate::TrustedState;
use crate::tcb::types::{CanonicalAction, CapabilityProof, Decision, RevocationProof, DENY_VERSION, PROTOCOL_VERSION, RIGHT_CONSENT_GRANT, SIG_ALG_ED25519};
use crate::tcb::dag::{content_hash, validate_chain};

// ── Verus (status/VERUS_ENGINE.md) ─────────────────────────────────────────────────────────────────────────────
// Only contracts (`#[cfg_attr(verus_keep_ghost, verus_spec(..))]`) are here; every spec fn and lemma is in the
// ghost-only module engine_spec.rs. `verus_keep_ghost` is set only by the Verus driver: cargo builds drop the
// attributes and the module. No dependency is added.
#[cfg(verus_keep_ghost)]
#[path = "engine_spec.rs"]
pub mod spec;
#[cfg(verus_keep_ghost)]
use self::spec::*;
#[cfg(verus_keep_ghost)]
use crate::tcb::dag::spec::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
// `proof!{..}` hints are Verus-only: a no-op outside the Verus driver (same as dag.rs).
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($ghost:tt)*) => {};
}

/// Verify an action. Stateless — no global state, no side effects.
///
/// # Arguments
/// - `action`    — canonical, tamper-evident action request from the (untrusted) adapter layer.
/// - `root_key`  — the trust anchor. Caller is responsible for establishing this securely.
/// - `trusted`   — the host's min epoch and revocations (v2: never taken from the action).
/// - `now`       — current Unix seconds. Caller is responsible for clock integrity.
///
/// Unpacks the host's `TrustedState` (two getters, no logic) and calls `verify_with`, which is the verified function.
#[cfg_attr(verus_keep_ghost, verus_verify(external))]
pub(crate) fn verify(
    action: &CanonicalAction,
    root_key: &VerifyingKey,
    trusted: &TrustedState,
    now: u64,
) -> Decision {
    verify_with(action, root_key, trusted.min_epoch(), trusted.revocations(), now)
}

/// The decision for `action` under the host's `min_epoch` and revocation list `revs`.
///
/// Verified (Verus): `Permit` exactly when `verify_permits` holds; each deny reason is the one `deny_reasons_ok`
/// names; never panics (status/VERUS_ENGINE.md).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Permit <==> verify_permits(*action, *root_key, min_epoch, revs@, now),
        deny_reasons_ok(*action, *root_key, min_epoch, revs@, now, r),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
pub(crate) fn verify_with(
    action: &CanonicalAction,
    root_key: &VerifyingKey,
    min_epoch: u64,
    revs: &[RevocationProof],
    now: u64,
) -> Decision {
    // ── Layer 0: protocol version (v2) and signature algorithm (D-27: Ed25519 only in v2). A v1 action, proof or
    // consent, or one declaring another algorithm (e.g. the reserved v3 hybrid), is refused with a clear reason. ──
    if action.version != PROTOCOL_VERSION || !all_caps_v2(&action.capability_proofs) || !all_consents_v2(&action.consent_proofs) {
        return Decision::Deny { reason: DENY_VERSION };
    }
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
    // parent's subject_id != actor_id. (An index loop: Verus cannot reason about `filter`.)
    let mut found_actor_cap = false;
    let mut i = 0usize;

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= action.capability_proofs@.len(),
            spec_binding_ok(*action),
            versions_ok(*action),
            found_actor_cap == exists|j: int| 0 <= j < i && is_actor_cap(#[trigger] action.capability_proofs@[j], *action),
            forall|j: int| 0 <= j < i && is_actor_cap(#[trigger] action.capability_proofs@[j], *action)
                ==> actor_cap_ok(action.capability_proofs@[j], *action, *root_key, min_epoch, now),
        decreases action.capability_proofs@.len() - i,
    ))]
    while i < action.capability_proofs.len() {
        let cap = &action.capability_proofs[i];
        if cap.subject_id == action.actor_id {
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
        i += 1;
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
    if any_cap_revoked(&action.capability_proofs, revs, root_key) {
        return Decision::Deny { reason: "capability has been explicitly revoked" };
    }

    // ── Layer 4: Consent gate ─────────────────────────────────────────────────
    // `requires_consent` is adapter-set (untrusted, like required_rights) but
    // tamper-evident via the binding hash checked in Layer 1. When set, at
    // least one bundled consent must be cryptographically valid for this
    // actor/resource/rights at this time AND not revoked. A root-signed
    // revocation targeting a consent's `consent_id` revokes it — but only if
    // the grantor marked the consent revocable.
    if action.requires_consent && !has_valid_consent(action, root_key, min_epoch, revs, now) {
        return Decision::Deny { reason: "consent required but absent, invalid, or revoked" };
    }

    Decision::Permit
}

/// RT31-1: revocations match the proof's identity DERIVED from its content, never the stored,
/// unsigned `proof_hash` (overwriting that field used to evade a revocation).
/// A root-signed revocation (in bundle order) whose target is the content hash of some cap.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == any_revoked(caps@, revs@, *root_key),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn any_cap_revoked(caps: &[CapabilityProof], revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {
    let mut k = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= revs@.len(),
            forall|m: int| 0 <= m < k ==> !revokes_a_cap(caps@, #[trigger] revs@[m], *root_key),
        decreases revs@.len() - k,
    ))]
    while k < revs.len() {
        if verify_revocation_sig(&revs[k], root_key) && targets_a_cap(caps, &revs[k]) {
            return true;
        }
        k += 1;
    }
    false
}

/// Some cap's content hash is the revocation's target.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == exists|j: int| 0 <= j < caps@.len() && #[trigger] spec_content_hash(caps@[j]) =~= rev.target_proof_hash,
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn targets_a_cap(caps: &[CapabilityProof], rev: &RevocationProof) -> bool {
    let mut j = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            j <= caps@.len(),
            forall|m: int| 0 <= m < j ==> !(#[trigger] spec_content_hash(caps@[m]) =~= rev.target_proof_hash),
        decreases caps@.len() - j,
    ))]
    while j < caps.len() {
        if content_hash(&caps[j]) == rev.target_proof_hash {
            return true;
        }
        j += 1;
    }
    false
}

/// At least one bundled consent is valid for this actor/resource/rights at `now` and not revoked.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == exists|k: int| 0 <= k < action.consent_proofs@.len()
            && consent_valid(#[trigger] action.consent_proofs@[k], *action, *root_key, min_epoch, revs@, now),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn has_valid_consent(action: &CanonicalAction, root_key: &VerifyingKey, min_epoch: u64, revs: &[RevocationProof], now: u64) -> bool {
    let mut k = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= action.consent_proofs@.len(),
            forall|m: int| 0 <= m < k ==> !consent_valid(#[trigger] action.consent_proofs@[m], *action, *root_key, min_epoch, revs@, now),
        decreases action.consent_proofs@.len() - k,
    ))]
    while k < action.consent_proofs.len() {
        let c = &action.consent_proofs[k];
        // D-29 trust anchor: a self-signed consent proves only that SOME key signed. The grantor must be a principal the
        // root authorised to grant consent over this resource, and must not be the actor itself.
        if verify_consent(c, action.actor_id, action.resource_hash, action.required_rights, now).is_ok()
            && consent_grantor_authorised(c, action, root_key, min_epoch, now)
            && !consent_revoked(c, revs, root_key)
        {
            return true;
        }
        k += 1;
    }
    false
}

/// D-29 (port of 1a9b9ee): the consent's grantor must (a) differ from the actor and (b) be the subject of a proof in
/// the bundle that chains to the root key (valid, unexpired, in the host's epoch), covers the SAME resource, carries
/// `RIGHT_CONSENT_GRANT`, and holds every right the consent grants (a grantor cannot consent to more than it holds).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == grantor_authorised(*c, action.actor_id, action.capability_proofs@, *root_key, min_epoch, now),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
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
    let mut j = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            !(c.grantor =~= action.actor_id),
            j <= action.capability_proofs@.len(),
            forall|m: int| 0 <= m < j ==> !grantor_cap_ok(#[trigger] action.capability_proofs@[m], *c,
                action.capability_proofs@, *root_key, min_epoch, now),
        decreases action.capability_proofs@.len() - j,
    ))]
    while j < action.capability_proofs.len() {
        let g = &action.capability_proofs[j];
        if g.subject_id == c.grantor
            && g.resource_hash == c.resource_hash
            && (g.rights & RIGHT_CONSENT_GRANT) != 0
            && (g.rights & c.rights) == c.rights
            && validate_chain(g, &action.capability_proofs, root_key, min_epoch, now).is_ok()
        {
            return true;
        }
        j += 1;
    }
    false
}

/// A revocable consent is revoked by a root-signed revocation naming its `consent_id`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == consent_is_revoked(*c, revs@, *root_key),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn consent_revoked(c: &ConsentRecord, revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {
    if !c.revocable {
        return false;
    }
    let mut k = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            c.revocable,
            k <= revs@.len(),
            forall|m: int| 0 <= m < k ==> !revokes_consent(*c, #[trigger] revs@[m], *root_key),
        decreases revs@.len() - k,
    ))]
    while k < revs.len() {
        if revs[k].target_proof_hash == c.consent_id && verify_revocation_sig(&revs[k], root_key) {
            return true;
        }
        k += 1;
    }
    false
}

/// A v2 Ed25519 revocation whose signature the root key verifies (others are ignored).
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_rev_ok(*rev, *root_key)))]
pub(crate) fn verify_revocation_sig(rev: &RevocationProof, root_key: &VerifyingKey) -> bool {
    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {
        return false;
    }
    revocation_signature_ok(rev, root_key)
}

/// Crypto boundary (Oracle): the root key verifies the revocation's signature over `signing_message()`.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_rev_sig_ok(*rev, *root_key)))]
fn revocation_signature_ok(rev: &RevocationProof, root_key: &VerifyingKey) -> bool {
    let sig = Signature::from_bytes(&rev.signature);
    root_key.verify(&rev.signing_message(), &sig).is_ok()
}

/// Every capability proof in the bundle is protocol v2 with the Ed25519 algorithm id.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == forall|j: int| 0 <= j < caps@.len() ==> #[trigger] format_ok_cap(caps@[j]),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn all_caps_v2(caps: &[CapabilityProof]) -> bool {
    let mut j = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            j <= caps@.len(),
            forall|m: int| 0 <= m < j ==> #[trigger] format_ok_cap(caps@[m]),
        decreases caps@.len() - j,
    ))]
    while j < caps.len() {
        if caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {
            proof! {
                assert(!format_ok_cap(caps@[j as int])); // the witness for the negated forall
            }
            return false;
        }
        j += 1;
    }
    true
}

/// Every consent in the bundle is protocol v2 with the Ed25519 algorithm id.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == forall|j: int| 0 <= j < cs@.len() ==> #[trigger] format_ok_consent(cs@[j]),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn all_consents_v2(cs: &[ConsentRecord]) -> bool {
    let mut j = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            j <= cs@.len(),
            forall|m: int| 0 <= m < j ==> #[trigger] format_ok_consent(cs@[m]),
        decreases cs@.len() - j,
    ))]
    while j < cs.len() {
        if cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {
            proof! {
                assert(!format_ok_consent(cs@[j as int])); // the witness for the negated forall
            }
            return false;
        }
        j += 1;
    }
    true
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "engine_equiv_tests.rs"]
mod equiv_tests;
