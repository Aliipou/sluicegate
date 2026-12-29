//! Verus specification and proofs of `tcb::engine::verify` (status/VERUS_ENGINE.md). GHOST ONLY: this module is
//! declared `#[cfg(verus_keep_ghost)]` in engine.rs and the whole file is `#![cfg(verus_keep_ghost)]`, a cfg only the
//! Verus driver sets, so no cargo build ever compiles it. It is not TCB code (the TCB LOC gate skips ghost-only
//! files; scripts/tcb_exec_loc.py).
#![cfg(verus_keep_ghost)]

use crate::tcb::consent::ConsentRecord;
use crate::tcb::dag::spec::*;
use crate::tcb::types::{CanonicalAction, CapabilityProof, Decision, RevocationProof, DENY_VERSION, PROTOCOL_VERSION, RIGHT_CONSENT_GRANT, SIG_ALG_ED25519};
use ed25519_dalek::VerifyingKey;
use vstd::prelude::*;

verus! {

// ── Types used by the verified code: TRANSPARENT (fields checked against types.rs / consent.rs). ───────────────
#[verifier::external_type_specification]
pub struct ExCanonicalAction(CanonicalAction);

#[verifier::external_type_specification]
pub struct ExRevocationProof(RevocationProof);

#[verifier::external_type_specification]
pub struct ExConsentRecord(ConsentRecord);

#[verifier::external_type_specification]
pub struct ExDecision(Decision);

// ── Oracle (crypto): UNINTERPRETED, only "a function of its inputs" is assumed. ──
/// `CanonicalAction::verify_binding`: SHA-256 of the canonical fields equals `binding_hash` (constant-time compare).
pub uninterp spec fn spec_binding_ok(a: CanonicalAction) -> bool;
/// `revocation_signature_ok`: the root key verifies the revocation's Ed25519 signature over `signing_message()`.
pub uninterp spec fn spec_rev_sig_ok(r: RevocationProof, root_key: VerifyingKey) -> bool;
/// `consent::grantor_key_id`: SHA-256(c.grantor_pubkey).
pub uninterp spec fn spec_grantor_key_id(c: ConsentRecord) -> [u8; 32];
/// `ConsentRecord::compute_consent_id`: SHA-256(grantor || grantee || resource_hash || rights(be) || nonce).
pub uninterp spec fn spec_consent_id(c: ConsentRecord) -> [u8; 32];
/// `consent::consent_signature_ok`: grantor_pubkey parses and verifies the signature over `signing_message()`.
pub uninterp spec fn spec_consent_sig_ok(c: ConsentRecord) -> bool;

// ── The rules ───────────────────────────────────────────────────────────────────────────────────────────────
// Protocol v2 (owner decision D2): `me` (minimum epoch) and `revs` (revocations) are the HOST's TrustedState, passed
// as parameters of `verify_with`; the action carries neither.

/// A capability / consent in the v2 format: version 2 and the Ed25519 signature algorithm id (D-27).
pub open spec fn format_ok_cap(c: CapabilityProof) -> bool {
    c.version == PROTOCOL_VERSION && c.sig_alg == SIG_ALG_ED25519
}

pub open spec fn format_ok_consent(c: ConsentRecord) -> bool {
    c.version == PROTOCOL_VERSION && c.sig_alg == SIG_ALG_ED25519
}

/// Layer 0: the action is v2, and every bundled capability and consent is in the v2 format.
pub open spec fn versions_ok(a: CanonicalAction) -> bool {
    &&& a.version == PROTOCOL_VERSION
    &&& forall|j: int| 0 <= j < a.capability_proofs@.len() ==> #[trigger] format_ok_cap(a.capability_proofs@[j])
    &&& forall|j: int| 0 <= j < a.consent_proofs@.len() ==> #[trigger] format_ok_consent(a.consent_proofs@[j])
}

/// A capability issued to the requesting actor (a GRANT; the other bundle proofs are only chain links).
pub open spec fn is_actor_cap(c: CapabilityProof, a: CanonicalAction) -> bool {
    c.subject_id =~= a.actor_id
}

/// Every check Layer 2 makes on one actor capability.
pub open spec fn actor_cap_ok(c: CapabilityProof, a: CanonicalAction, root_key: VerifyingKey, me: u64, now: u64) -> bool {
    &&& c.resource_hash =~= a.resource_hash
    &&& c.expiry > now
    &&& c.epoch >= me
    &&& chain_valid(c, a.capability_proofs@, root_key, me, now)
    &&& c.rights & a.required_rights == a.required_rights
}

/// `verify_revocation_sig`: a v2 Ed25519 revocation whose signature the root key verifies (others are ignored).
pub open spec fn spec_rev_ok(r: RevocationProof, root_key: VerifyingKey) -> bool {
    r.version == PROTOCOL_VERSION && r.sig_alg == SIG_ALG_ED25519 && spec_rev_sig_ok(r, root_key)
}

/// A root-signed v2 revocation whose target is the CONTENT hash of some bundled capability (RT31-1).
pub open spec fn revokes_a_cap(caps: Seq<CapabilityProof>, r: RevocationProof, root_key: VerifyingKey) -> bool {
    &&& spec_rev_ok(r, root_key)
    &&& exists|j: int| 0 <= j < caps.len() && #[trigger] spec_content_hash(caps[j]) =~= r.target_proof_hash
}

pub open spec fn any_revoked(caps: Seq<CapabilityProof>, revs: Seq<RevocationProof>, root_key: VerifyingKey) -> bool {
    exists|k: int| 0 <= k < revs.len() && revokes_a_cap(caps, #[trigger] revs[k], root_key)
}

pub open spec fn revokes_consent(c: ConsentRecord, r: RevocationProof, root_key: VerifyingKey) -> bool {
    r.target_proof_hash =~= c.consent_id && spec_rev_ok(r, root_key)
}

/// Only a revocable consent can be revoked, by a root-signed v2 revocation naming its consent_id.
pub open spec fn consent_is_revoked(c: ConsentRecord, revs: Seq<RevocationProof>, root_key: VerifyingKey) -> bool {
    c.revocable && exists|k: int| 0 <= k < revs.len() && revokes_consent(c, #[trigger] revs[k], root_key)
}

/// `consent::verify_consent(c, actor, resource, rights, now)` returns Ok: grantor identity binds to the embedded key,
/// granted to this actor, covers this resource and every required right (bit subset), unexpired (`expires_at == 0`
/// means never), consent_id consistent with the fields, signature valid.
pub open spec fn consent_record_ok(c: ConsentRecord, actor: [u8; 32], resource: [u8; 32], rights: u64, now: u64) -> bool {
    &&& c.grantor =~= spec_grantor_key_id(c)
    &&& c.grantee =~= actor
    &&& c.resource_hash =~= resource
    &&& c.rights & rights == rights
    &&& (c.expires_at == 0 || c.expires_at > now)
    &&& c.consent_id =~= spec_consent_id(c)
    &&& spec_consent_sig_ok(c)
}

/// D-29 (consent trust anchor): `g` is a bundled capability that makes the consent's grantor an authorised grantor:
/// issued to the grantor, over the consent's resource, carrying `RIGHT_CONSENT_GRANT`, holding every right the consent
/// grants, with a valid delegation chain to the root under the HOST's min epoch at `now`.
pub open spec fn grantor_cap_ok(g: CapabilityProof, c: ConsentRecord, caps: Seq<CapabilityProof>, root_key: VerifyingKey, me: u64, now: u64) -> bool {
    &&& g.subject_id =~= c.grantor
    &&& g.resource_hash =~= c.resource_hash
    &&& g.rights & RIGHT_CONSENT_GRANT != 0
    &&& g.rights & c.rights == c.rights
    &&& chain_valid(g, caps, root_key, me, now)
}

/// D-29: the grantor is not the actor, and some bundled capability authorises it (`grantor_cap_ok`).
pub open spec fn grantor_authorised(c: ConsentRecord, actor: [u8; 32], caps: Seq<CapabilityProof>, root_key: VerifyingKey, me: u64, now: u64) -> bool {
    &&& !(c.grantor =~= actor)
    &&& exists|j: int| 0 <= j < caps.len() && grantor_cap_ok(#[trigger] caps[j], c, caps, root_key, me, now)
}

pub open spec fn consent_valid(c: ConsentRecord, a: CanonicalAction, root_key: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64) -> bool {
    &&& consent_record_ok(c, a.actor_id, a.resource_hash, a.required_rights, now)
    &&& grantor_authorised(c, a.actor_id, a.capability_proofs@, root_key, me, now)
    &&& !consent_is_revoked(c, revs, root_key)
}

/// Layers 0 to 2 pass (everything before the revocation check).
pub open spec fn layer2_passes(a: CanonicalAction, root_key: VerifyingKey, me: u64, now: u64) -> bool {
    let caps = a.capability_proofs@;
    &&& versions_ok(a)
    &&& spec_binding_ok(a)
    &&& caps.len() > 0
    &&& exists|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a)
    &&& forall|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a) ==> actor_cap_ok(caps[i], a, root_key, me, now)
}

/// THE POSTCONDITION. `verify_with` returns Permit iff:
///  * Layer 0: the action and every bundled capability and consent are protocol v2;
///  * Layer 1: the binding hash matches (oracle);
///  * Layer 2: the bundle is non-empty, at least one capability is issued to the actor, and EVERY capability issued
///    to the actor covers the resource, is unexpired at `now` (now < expiry, D-03), has epoch >= the HOST's min epoch, has
///    a valid delegation chain (`chain_valid`, the dag.rs theorem) and grants all required rights (bit subset);
///  * Layer 3: no root-signed v2 revocation in the HOST's list targets the content hash of any bundled capability;
///  * Layer 4: if consent is required, some bundled consent passes the consent check, its grantor is root-authorised
///    and not the actor (D-29, `grantor_authorised`), and it is not revoked.
pub open spec fn verify_permits(a: CanonicalAction, root_key: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64) -> bool {
    &&& layer2_passes(a, root_key, me, now)
    &&& !any_revoked(a.capability_proofs@, revs, root_key)
    &&& a.requires_consent ==> exists|k: int|
        0 <= k < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[k], a, root_key, me, revs, now)
}

// ── Deny reasons (engine's own checks; the reason of a failing chain comes from validate_chain, unspecified) ────
/// Layer 2 reaches the actor capability `caps[i]`: versions and binding passed, the bundle is non-empty, and every
/// EARLIER actor capability passed all its checks.
pub open spec fn layer2_reaches(a: CanonicalAction, root_key: VerifyingKey, me: u64, now: u64, i: int) -> bool {
    let caps = a.capability_proofs@;
    &&& versions_ok(a)
    &&& spec_binding_ok(a)
    &&& caps.len() > 0
    &&& 0 <= i < caps.len()
    &&& is_actor_cap(caps[i], a)
    &&& forall|j: int| 0 <= j < i && is_actor_cap(#[trigger] caps[j], a) ==> actor_cap_ok(caps[j], a, root_key, me, now)
}

/// The deny reason `verify_with` must give when Layer 2 reaches `caps[i]` and one of the engine's own checks fails
/// there (checked in this order: resource, expiry, epoch, chain, rights).
pub open spec fn layer2_reason_ok(c: CapabilityProof, a: CanonicalAction, root_key: VerifyingKey, me: u64, now: u64, r: Decision) -> bool {
    &&& !(c.resource_hash =~= a.resource_hash) ==> r == (Decision::Deny { reason: "capability resource mismatch" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry <= now)
        ==> r == (Decision::Deny { reason: "capability has expired" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry > now && c.epoch < me)
        ==> r == (Decision::Deny { reason: "capability epoch predates minimum required epoch" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry > now && c.epoch >= me
        && chain_valid(c, a.capability_proofs@, root_key, me, now)
        && c.rights & a.required_rights != a.required_rights)
        ==> r == (Decision::Deny { reason: "capability does not grant required rights" })
}

/// Every deny reason `verify_with` produces itself (all but the reason forwarded from a failing `validate_chain`).
pub open spec fn deny_reasons_ok(a: CanonicalAction, root_key: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64, r: Decision) -> bool {
    let caps = a.capability_proofs@;
    &&& !versions_ok(a) ==> r == (Decision::Deny { reason: DENY_VERSION })
    &&& (versions_ok(a) && !spec_binding_ok(a)) ==> r == (Decision::Deny { reason: "canonical binding hash mismatch" })
    &&& (versions_ok(a) && spec_binding_ok(a) && caps.len() == 0) ==> r == (Decision::Deny { reason: "no capability proofs provided" })
    &&& forall|i: int| #[trigger] layer2_reaches(a, root_key, me, now, i) ==> layer2_reason_ok(caps[i], a, root_key, me, now, r)
    &&& (versions_ok(a) && spec_binding_ok(a) && caps.len() > 0 && !exists|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a))
        ==> r == (Decision::Deny { reason: "capability not issued to this actor" })
    &&& (layer2_passes(a, root_key, me, now) && any_revoked(caps, revs, root_key))
        ==> r == (Decision::Deny { reason: "capability has been explicitly revoked" })
    &&& (layer2_passes(a, root_key, me, now) && !any_revoked(caps, revs, root_key) && a.requires_consent
        && !exists|k: int| 0 <= k < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[k], a, root_key, me, revs, now))
        ==> r == (Decision::Deny { reason: "consent required but absent, invalid, or revoked" })
}

// ── Determinism (owner limit L2) ────────────────────────────────────────────────────────────────────────────
/// The verdict is a pure function of (action, root_key, min epoch, revocations, now): any two results of
/// `verify_with` on equal inputs agree. Holds because the postcondition pins the verdict to `verify_permits`, a spec
/// function (pure by construction), and `verify_with` reads nothing else: no globals, no `&mut`, no interior
/// mutability (its parameters are shared references to plain data; the oracle functions are uninterpreted).
pub proof fn lemma_verify_deterministic(
    a1: CanonicalAction, k1: VerifyingKey, m1: u64, r1: Seq<RevocationProof>, n1: u64, d1: Decision,
    a2: CanonicalAction, k2: VerifyingKey, m2: u64, r2: Seq<RevocationProof>, n2: u64, d2: Decision,
)
    requires
        a1 == a2,
        k1 == k2,
        m1 == m2,
        r1 == r2,
        n1 == n2,
        d1 is Permit <==> verify_permits(a1, k1, m1, r1, n1),
        d2 is Permit <==> verify_permits(a2, k2, m2, r2, n2),
    ensures
        d1 is Permit <==> d2 is Permit,
{
}

/// Fields that `verify_with` never reads directly (nonce, timestamp, binding_hash) change the verdict ONLY through
/// the binding oracle. Two actions that agree on every other field and both pass the binding check get the same
/// verdict.
pub proof fn lemma_verdict_ignores_nonce_and_timestamp(
    a1: CanonicalAction, a2: CanonicalAction, k: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64,
)
    requires
        a1.version == a2.version,
        a1.actor_id == a2.actor_id,
        a1.resource_hash == a2.resource_hash,
        a1.required_rights == a2.required_rights,
        a1.capability_proofs@ == a2.capability_proofs@,
        a1.requires_consent == a2.requires_consent,
        a1.consent_proofs@ == a2.consent_proofs@,
        spec_binding_ok(a1),
        spec_binding_ok(a2),
    ensures
        verify_permits(a1, k, me, revs, now) == verify_permits(a2, k, me, revs, now),
{
    assert(forall|c: ConsentRecord| #[trigger] consent_valid(c, a1, k, me, revs, now) == consent_valid(c, a2, k, me, revs, now));
    assert(forall|c: CapabilityProof| #[trigger] actor_cap_ok(c, a1, k, me, now) == actor_cap_ok(c, a2, k, me, now));
}

/// MB-F1 (protocol v2): the adapter cannot change the epoch floor or the revocation list. The verdict does not
/// depend on any action field other than those listed (none of which is an epoch or a revocation): two actions with
/// equal version, actor, resource, rights, capability and consent bundles and consent flag, both binding-valid, get
/// the same verdict under the same host state, whatever else the adapter wrote.
pub proof fn lemma_host_state_only(
    a1: CanonicalAction, a2: CanonicalAction, k: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64,
)
    requires
        a1.version == a2.version,
        a1.actor_id == a2.actor_id,
        a1.resource_hash == a2.resource_hash,
        a1.required_rights == a2.required_rights,
        a1.capability_proofs@ == a2.capability_proofs@,
        a1.requires_consent == a2.requires_consent,
        a1.consent_proofs@ == a2.consent_proofs@,
        spec_binding_ok(a1) == spec_binding_ok(a2),
    ensures
        verify_permits(a1, k, me, revs, now) == verify_permits(a2, k, me, revs, now),
{
    assert(forall|c: ConsentRecord| #[trigger] consent_valid(c, a1, k, me, revs, now) == consent_valid(c, a2, k, me, revs, now));
    assert(forall|c: CapabilityProof| #[trigger] actor_cap_ok(c, a1, k, me, now) == actor_cap_ok(c, a2, k, me, now));
}

/// Version gate: an action that is not v2 throughout is never permitted.
pub proof fn lemma_v1_never_permits(a: CanonicalAction, k: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64)
    requires
        !versions_ok(a),
    ensures
        !verify_permits(a, k, me, revs, now),
{
}

// ── Security properties of the verdict (spec-level theorems about `verify_permits`) ─────────────────────────
/// Authority soundness: a Permit implies a capability issued to the actor, for this resource, with every required
/// right, unexpired, in the host's epoch, with a valid delegation chain to a root-signed grant (`chain_valid`).
pub proof fn lemma_permit_has_authority(a: CanonicalAction, k: VerifyingKey, me: u64, revs: Seq<RevocationProof>, now: u64)
    requires
        verify_permits(a, k, me, revs, now),
    ensures
        exists|i: int| 0 <= i < a.capability_proofs@.len() && #[trigger] is_actor_cap(a.capability_proofs@[i], a)
            && actor_cap_ok(a.capability_proofs@[i], a, k, me, now),
{
}

/// The delegation-chain rule is monotone: a chain valid at a later time / higher minimum epoch is valid at an
/// earlier time / lower minimum epoch.
pub proof fn lemma_chain_valid_monotone(
    leaf: CapabilityProof, all: Seq<CapabilityProof>, k: VerifyingKey, m1: u64, n1: u64, m2: u64, n2: u64,
)
    requires
        m1 <= m2,
        n1 <= n2,
        chain_valid(leaf, all, k, m2, n2),
    ensures
        chain_valid(leaf, all, k, m1, n1),
{
    let path = choose|path: Seq<CapabilityProof>|
        #[trigger] path_ok(path, all, k, m2, n2, spec_max_chain_depth() + 1) && path[0] == leaf
            && forall|i: int| 0 <= i < path.len() ==> rights_subset(leaf.rights, #[trigger] path[i].rights);
    assert(forall|i: int| 0 <= i < path.len() ==> node_fresh(#[trigger] path[i], m1, n1)) by {
        assert forall|i: int| 0 <= i < path.len() implies node_fresh(#[trigger] path[i], m1, n1) by {
            assert(node_fresh(path[i], m2, n2));
        }
    }
    assert(path_ok(path, all, k, m1, n1, spec_max_chain_depth() + 1));
}

/// Expiry is permanent: if `verify_with` would deny at time t1, it denies at every later time t2 >= t1 (nothing that
/// is expired can become valid again; consents with `expires_at == 0` never expire). D-03: valid iff now < expiry.
pub proof fn lemma_deny_persists_over_time(a: CanonicalAction, k: VerifyingKey, me: u64, revs: Seq<RevocationProof>, t1: u64, t2: u64)
    requires
        t1 <= t2,
        verify_permits(a, k, me, revs, t2),
    ensures
        verify_permits(a, k, me, revs, t1),
{
    let caps = a.capability_proofs@;
    assert forall|i: int| 0 <= i < caps.len() && #[trigger] is_actor_cap(caps[i], a) implies actor_cap_ok(caps[i], a, k, me, t1) by {
        assert(actor_cap_ok(caps[i], a, k, me, t2));
        lemma_chain_valid_monotone(caps[i], caps, k, me, t1, me, t2);
    }
    if a.requires_consent {
        let j = choose|j: int| 0 <= j < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[j], a, k, me, revs, t2);
        let c = a.consent_proofs@[j];
        let g = choose|g: int| 0 <= g < caps.len() && grantor_cap_ok(#[trigger] caps[g], c, caps, k, me, t2);
        lemma_chain_valid_monotone(caps[g], caps, k, me, t1, me, t2);
        assert(grantor_cap_ok(caps[g], c, caps, k, me, t1));
        assert(consent_valid(c, a, k, me, revs, t1));
    }
}

/// Adding a revocation to the host's list never turns a Deny into a Permit: revocations only take authority away.
pub proof fn lemma_revocation_only_removes(
    a: CanonicalAction, revs1: Seq<RevocationProof>, r: RevocationProof, k: VerifyingKey, me: u64, now: u64,
)
    requires
        verify_permits(a, k, me, revs1.push(r), now),
    ensures
        verify_permits(a, k, me, revs1, now),
{
    let caps = a.capability_proofs@;
    let revs2 = revs1.push(r);
    assert forall|m: int| 0 <= m < revs1.len() implies !revokes_a_cap(caps, #[trigger] revs1[m], k) by {
        assert(revs2[m] == revs1[m]);
    }
    if a.requires_consent {
        let j = choose|j: int| 0 <= j < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[j], a, k, me, revs2, now);
        let c = a.consent_proofs@[j];
        assert forall|m: int| 0 <= m < revs1.len() implies !revokes_consent(c, #[trigger] revs1[m], k) || !c.revocable by {
            assert(revs2[m] == revs1[m]);
        }
        assert(consent_valid(c, a, k, me, revs1, now));
    }
}

/// Raising the host's minimum epoch never turns a Deny into a Permit (`TrustedState::raise_min_epoch` is monotone,
/// so the host can only take authority away this way).
pub proof fn lemma_min_epoch_only_removes(a: CanonicalAction, k: VerifyingKey, m1: u64, m2: u64, revs: Seq<RevocationProof>, now: u64)
    requires
        m1 <= m2,
        verify_permits(a, k, m2, revs, now),
    ensures
        verify_permits(a, k, m1, revs, now),
{
    let caps = a.capability_proofs@;
    assert forall|i: int| 0 <= i < caps.len() && #[trigger] is_actor_cap(caps[i], a) implies actor_cap_ok(caps[i], a, k, m1, now) by {
        assert(actor_cap_ok(caps[i], a, k, m2, now));
        lemma_chain_valid_monotone(caps[i], caps, k, m1, now, m2, now);
    }
    if a.requires_consent {
        // D-29: the grantor's authority chain is checked under the host's min epoch too, and stays valid when lowered.
        let j = choose|j: int| 0 <= j < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[j], a, k, m2, revs, now);
        let c = a.consent_proofs@[j];
        let g = choose|g: int| 0 <= g < caps.len() && grantor_cap_ok(#[trigger] caps[g], c, caps, k, m2, now);
        lemma_chain_valid_monotone(caps[g], caps, k, m1, now, m2, now);
        assert(grantor_cap_ok(caps[g], c, caps, k, m1, now));
        assert(consent_valid(c, a, k, m1, revs, now));
    }
}

/// Non-vacuity: a v2, binding-valid action whose only capability is a valid root-issued grant to the actor for the
/// resource, with the required rights, no host revocations and no consent requirement, is PERMITTED one tick before
/// its expiry; AT its expiry it is DENIED (D-03, exclusive); and the same action with a v1 version byte is DENIED.
pub proof fn lemma_verify_non_vacuous(a: CanonicalAction, k: VerifyingKey, leaf: CapabilityProof)
    requires
        a.version == PROTOCOL_VERSION,
        spec_binding_ok(a),
        a.capability_proofs@ == seq![leaf],
        a.consent_proofs@.len() == 0,
        !a.requires_consent,
        leaf.version == PROTOCOL_VERSION,
        leaf.sig_alg == SIG_ALG_ED25519,
        leaf.subject_id == a.actor_id,
        leaf.resource_hash == a.resource_hash,
        leaf.rights == a.required_rights,
        leaf.issuer is Root,
        leaf.epoch == 1,
        leaf.expiry == 1000,
        spec_root_sig_ok(k, leaf),
        spec_content_hash_ok(leaf),
    ensures
        verify_permits(a, k, 1, Seq::<RevocationProof>::empty(), 999),
        !verify_permits(a, k, 1, Seq::<RevocationProof>::empty(), 1000),
        !verify_permits(CanonicalAction { version: 1u8, ..a }, k, 1, Seq::<RevocationProof>::empty(), 999),
{
    crate::tcb::dag::spec::lemma_non_vacuous(leaf, a.capability_proofs@, k);
    assert(a.required_rights & a.required_rights == a.required_rights) by (bit_vector);
    assert(is_actor_cap(a.capability_proofs@[0], a));
    assert(format_ok_cap(a.capability_proofs@[0]));
    assert(versions_ok(a));
}

} // verus!
