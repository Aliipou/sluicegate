# Verus on `engine::verify` and `consent::verify_consent` (authgate-kernel/src/tcb/engine.rs, consent.rs)

Branch `refine/verus-engine-verify` (local), on top of `refine/verus-dag-main` @ `41f91de`. Extends the direct Verus
proof of `dag::validate_chain` (status/VERUS_DIRECT.md) to the TCB entry point, and closes owner limit L2
("determinism of verify is checked by Kani, not Lean") with a machine-checked lemma.

## Status (2026-12-23)

| What | Result | Where it ran |
|---|---|---|
| Verus on the crate (dag + engine + consent) | **38 verified, 0 errors** | locally, Verus 0.2026.12.20.7c69201, rustc 1.100.1, Z3 4.16.0 |
| Mutants (dag 11, engine 20, consent 10) | **41/41 killed** by a failed proof obligation (11 dag, 20 engine, 10 consent; run against the 33-obligation spec, before the 5 security lemmas were added, which touch no exec code) | locally (`verif-inputs/verus-direct/mutants.py`); CI matrix has 39 of them |
| Ghost erasure: crate with all ghost spans removed vs real crate | **same MIR** (8 files stripped, 50190 MIR lines) | locally, `scripts/tcb_ghost_mir_check.sh` (CI step) |
| Behaviour of the refactor vs main's `verify` | `engine_equiv_tests.rs`: full `Decision` (reason strings included) equal on 3000 random actions; 291 permits, every deny reason reached | locally |
| Tests / clippy | `cargo test --lib --no-default-features`: **318 passed, 0 failed**; `cargo clippy --lib --tests` with `-D warnings` + the zero-panic lints: clean | locally, stable 1.96.0-gnu |
| TCB exec LOC gate | **1281 / 1500** (engine 204, dag 238, call_gate 414, sequence 209, types 216) | `scripts/tcb_exec_loc.py` |
| Real-crate Verus (Linux, real ed25519-dalek/sha2) | not run for this commit; `.github/workflows/verus-dag.yml` triggers on this branch and verifies the whole crate (`scripts/verus_dag.sh`) | CI |

## What changed in the product code
- engine.rs: `verify` keeps every check, in the same order with the same deny strings; the `iter().filter` loop and
  the `any` closures become index loops (Verus cannot reason about closures in `filter`/`any`), with helpers
  `targets_a_cap`, `has_valid_consent`, `consent_revoked`. The inline unit tests moved verbatim to
  `engine_tests.rs` (as dag.rs did on main). Each indexing function carries a scoped
  `#[allow(clippy::indexing_slicing)]`; Verus proves every index in bounds.
- consent.rs: `verify_consent` keeps its checks, order and strings; its crypto moves behind two boundary functions,
  `grantor_key_id` (SHA-256 of the key) and `consent_signature_ok` (key parse + Ed25519 verify, both failures give
  the same "consent signature invalid" as before).
- types.rs / consent.rs: `verify_binding` and `compute_consent_id` get `cfg_attr(verus_keep_ghost, ..)` Oracle
  contracts (no code change).
- All specs, oracles and lemmas: the ghost-only `tcb/engine_spec.rs` (`#![cfg(verus_keep_ghost)]`).

## The specification (verbatim)

Contracts (engine.rs):
```rust
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Permit <==> verify_permits(*action, *root_key, now),
        deny_reasons_ok(*action, *root_key, now, r),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
pub(crate) fn verify(

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= action.capability_proofs@.len(),
            spec_binding_ok(*action),
            found_actor_cap == exists|j: int| 0 <= j < i && is_actor_cap(#[trigger] action.capability_proofs@[j], *action),
            forall|j: int| 0 <= j < i && is_actor_cap(#[trigger] action.capability_proofs@[j], *action)
                ==> actor_cap_ok(action.capability_proofs@[j], *action, *root_key, now),
        decreases action.capability_proofs@.len() - i,
    ))]
    while i < action.capability_proofs.len() {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == any_revoked(caps@, revs@, *root_key),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn any_cap_revoked(caps: &[CapabilityProof], revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= revs@.len(),
            forall|m: int| 0 <= m < k ==> !revokes_a_cap(caps@, #[trigger] revs@[m], *root_key),
        decreases revs@.len() - k,
    ))]
    while k < revs.len() {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == exists|j: int| 0 <= j < caps@.len() && #[trigger] spec_content_hash(caps@[j]) =~= rev.target_proof_hash,
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn targets_a_cap(caps: &[CapabilityProof], rev: &RevocationProof) -> bool {

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            j <= caps@.len(),
            forall|m: int| 0 <= m < j ==> !(#[trigger] spec_content_hash(caps@[m]) =~= rev.target_proof_hash),
        decreases caps@.len() - j,
    ))]
    while j < caps.len() {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == exists|k: int| 0 <= k < action.consent_proofs@.len()
            && consent_valid(#[trigger] action.consent_proofs@[k], *action, *root_key, now),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn has_valid_consent(action: &CanonicalAction, root_key: &VerifyingKey, now: u64) -> bool {

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= action.consent_proofs@.len(),
            forall|m: int| 0 <= m < k ==> !consent_valid(#[trigger] action.consent_proofs@[m], *action, *root_key, now),
        decreases action.consent_proofs@.len() - k,
    ))]
    while k < action.consent_proofs.len() {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == consent_is_revoked(*c, revs@, *root_key),
))]
// Indexing cannot panic: every index is < len (Verus bounds checks, status/VERUS_ENGINE.md).
#[allow(clippy::indexing_slicing)]
fn consent_revoked(c: &ConsentRecord, revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            c.revocable,
            k <= revs@.len(),
            forall|m: int| 0 <= m < k ==> !revokes_consent(*c, #[trigger] revs@[m], *root_key),
        decreases revs@.len() - k,
    ))]
    while k < revs.len() {

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_rev_sig_ok(*rev, *root_key)))]
fn verify_revocation_sig(rev: &RevocationProof, root_key: &VerifyingKey) -> bool {
```
Contracts (consent.rs):
```rust
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == crate::tcb::engine::spec::spec_consent_id(*self)))]
    pub fn compute_consent_id(&self) -> Bytes32 {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok <==> crate::tcb::engine::spec::consent_record_ok(*c, actor_id, resource_hash, required_rights, now),
))]
pub(crate) fn verify_consent(

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == crate::tcb::engine::spec::spec_grantor_key_id(*c)))]
fn grantor_key_id(c: &ConsentRecord) -> Bytes32 {

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == crate::tcb::engine::spec::spec_consent_sig_ok(*c)))]
fn consent_signature_ok(c: &ConsentRecord) -> bool {
```
engine_spec.rs:
```rust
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
/// `verify_revocation_sig`: the root key verifies the revocation's Ed25519 signature.
pub uninterp spec fn spec_rev_sig_ok(r: RevocationProof, root_key: VerifyingKey) -> bool;
/// `consent::grantor_key_id`: SHA-256(c.grantor_pubkey).
pub uninterp spec fn spec_grantor_key_id(c: ConsentRecord) -> [u8; 32];
/// `ConsentRecord::compute_consent_id`: SHA-256(grantor || grantee || resource_hash || rights(be) || nonce).
pub uninterp spec fn spec_consent_id(c: ConsentRecord) -> [u8; 32];
/// `consent::consent_signature_ok`: grantor_pubkey parses and verifies the signature over `signing_message()`.
pub uninterp spec fn spec_consent_sig_ok(c: ConsentRecord) -> bool;

// ── The rules ───────────────────────────────────────────────────────────────────────────────────────────────
/// A capability issued to the requesting actor (a GRANT; the other bundle proofs are only chain links).
pub open spec fn is_actor_cap(c: CapabilityProof, a: CanonicalAction) -> bool {
    c.subject_id =~= a.actor_id
}

/// Every check Layer 2 makes on one actor capability.
pub open spec fn actor_cap_ok(c: CapabilityProof, a: CanonicalAction, root_key: VerifyingKey, now: u64) -> bool {
    &&& c.resource_hash =~= a.resource_hash
    &&& c.expiry >= now
    &&& c.epoch >= a.min_epoch
    &&& chain_valid(c, a.capability_proofs@, root_key, a.min_epoch, now)
    &&& c.rights & a.required_rights == a.required_rights
}

/// A root-signed revocation whose target is the CONTENT hash of some bundled capability (RT31-1).
pub open spec fn revokes_a_cap(caps: Seq<CapabilityProof>, r: RevocationProof, root_key: VerifyingKey) -> bool {
    &&& spec_rev_sig_ok(r, root_key)
    &&& exists|j: int| 0 <= j < caps.len() && #[trigger] spec_content_hash(caps[j]) =~= r.target_proof_hash
}

pub open spec fn any_revoked(caps: Seq<CapabilityProof>, revs: Seq<RevocationProof>, root_key: VerifyingKey) -> bool {
    exists|k: int| 0 <= k < revs.len() && revokes_a_cap(caps, #[trigger] revs[k], root_key)
}

pub open spec fn revokes_consent(c: ConsentRecord, r: RevocationProof, root_key: VerifyingKey) -> bool {
    r.target_proof_hash =~= c.consent_id && spec_rev_sig_ok(r, root_key)
}

/// Only a revocable consent can be revoked, by a root-signed revocation naming its consent_id.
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
    &&& (c.expires_at == 0 || c.expires_at >= now)
    &&& c.consent_id =~= spec_consent_id(c)
    &&& spec_consent_sig_ok(c)
}

pub open spec fn consent_valid(c: ConsentRecord, a: CanonicalAction, root_key: VerifyingKey, now: u64) -> bool {
    &&& consent_record_ok(c, a.actor_id, a.resource_hash, a.required_rights, now)
    &&& !consent_is_revoked(c, a.revocation_proofs@, root_key)
}

/// THE POSTCONDITION. `verify` returns Permit iff:
///  * Layer 1: the binding hash matches (oracle);
///  * Layer 2: the bundle is non-empty, at least one capability is issued to the actor, and EVERY capability issued
///    to the actor covers the resource, is unexpired at `now` (expiry >= now), has epoch >= min_epoch, has a valid
///    delegation chain (`chain_valid`, the dag.rs theorem) and grants all required rights (bit subset);
///  * Layer 3: no root-signed revocation targets the content hash of any bundled capability;
///  * Layer 4: if consent is required, some bundled consent passes the consent check and is not revoked.
pub open spec fn verify_permits(a: CanonicalAction, root_key: VerifyingKey, now: u64) -> bool {
    let caps = a.capability_proofs@;
    &&& spec_binding_ok(a)
    &&& caps.len() > 0
    &&& exists|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a)
    &&& forall|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a) ==> actor_cap_ok(caps[i], a, root_key, now)
    &&& !any_revoked(caps, a.revocation_proofs@, root_key)
    &&& a.requires_consent ==> exists|k: int|
        0 <= k < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[k], a, root_key, now)
}

// ── Deny reasons (engine's own checks; the reason of a failing chain comes from validate_chain, unspecified) ────
/// Layer 2 reaches the actor capability `caps[i]`: the binding passed, the bundle is non-empty, and every EARLIER actor
/// capability passed all its checks.
pub open spec fn layer2_reaches(a: CanonicalAction, root_key: VerifyingKey, now: u64, i: int) -> bool {
    let caps = a.capability_proofs@;
    &&& spec_binding_ok(a)
    &&& caps.len() > 0
    &&& 0 <= i < caps.len()
    &&& is_actor_cap(caps[i], a)
    &&& forall|j: int| 0 <= j < i && is_actor_cap(#[trigger] caps[j], a) ==> actor_cap_ok(caps[j], a, root_key, now)
}

/// The deny reason `verify` must give when Layer 2 reaches `caps[i]` and one of the engine's own checks fails there
/// (checked in this order: resource, expiry, epoch, chain, rights).
pub open spec fn layer2_reason_ok(c: CapabilityProof, a: CanonicalAction, root_key: VerifyingKey, now: u64, r: Decision) -> bool {
    &&& !(c.resource_hash =~= a.resource_hash) ==> r == (Decision::Deny { reason: "capability resource mismatch" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry < now)
        ==> r == (Decision::Deny { reason: "capability has expired" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry >= now && c.epoch < a.min_epoch)
        ==> r == (Decision::Deny { reason: "capability epoch predates minimum required epoch" })
    &&& (c.resource_hash =~= a.resource_hash && c.expiry >= now && c.epoch >= a.min_epoch
        && chain_valid(c, a.capability_proofs@, root_key, a.min_epoch, now)
        && c.rights & a.required_rights != a.required_rights)
        ==> r == (Decision::Deny { reason: "capability does not grant required rights" })
}

/// Layers 1 and 2 pass (everything before the revocation check).
pub open spec fn layer2_passes(a: CanonicalAction, root_key: VerifyingKey, now: u64) -> bool {
    let caps = a.capability_proofs@;
    &&& spec_binding_ok(a)
    &&& caps.len() > 0
    &&& exists|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a)
    &&& forall|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a) ==> actor_cap_ok(caps[i], a, root_key, now)
}

/// Every deny reason `verify` produces itself (all but the reason forwarded from a failing `validate_chain`).
pub open spec fn deny_reasons_ok(a: CanonicalAction, root_key: VerifyingKey, now: u64, r: Decision) -> bool {
    let caps = a.capability_proofs@;
    &&& !spec_binding_ok(a) ==> r == (Decision::Deny { reason: "canonical binding hash mismatch" })
    &&& (spec_binding_ok(a) && caps.len() == 0) ==> r == (Decision::Deny { reason: "no capability proofs provided" })
    &&& forall|i: int| #[trigger] layer2_reaches(a, root_key, now, i) ==> layer2_reason_ok(caps[i], a, root_key, now, r)
    &&& (spec_binding_ok(a) && caps.len() > 0 && !exists|i: int| 0 <= i < caps.len() && is_actor_cap(#[trigger] caps[i], a))
        ==> r == (Decision::Deny { reason: "capability not issued to this actor" })
    &&& (layer2_passes(a, root_key, now) && any_revoked(caps, a.revocation_proofs@, root_key))
        ==> r == (Decision::Deny { reason: "capability has been explicitly revoked" })
    &&& (layer2_passes(a, root_key, now) && !any_revoked(caps, a.revocation_proofs@, root_key) && a.requires_consent
        && !exists|k: int| 0 <= k < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[k], a, root_key, now))
        ==> r == (Decision::Deny { reason: "consent required but absent, invalid, or revoked" })
}

// ── Determinism (owner limit L2) ────────────────────────────────────────────────────────────────────────────
/// The verdict is a pure function of (action, root_key, now): any two results of `verify` on equal inputs agree.
/// Holds because `verify`'s postcondition pins the verdict to `verify_permits`, a spec function (pure by
/// construction), and `verify` reads nothing else: no globals, no `&mut`, no interior mutability (its parameters are
/// shared references to plain data; the oracle functions are uninterpreted spec functions of their arguments).
pub proof fn lemma_verify_deterministic(
    a1: CanonicalAction, k1: VerifyingKey, n1: u64, d1: Decision,
    a2: CanonicalAction, k2: VerifyingKey, n2: u64, d2: Decision,
)
    requires
        a1 == a2,
        k1 == k2,
        n1 == n2,
        d1 is Permit <==> verify_permits(a1, k1, n1),
        d2 is Permit <==> verify_permits(a2, k2, n2),
    ensures
        d1 is Permit <==> d2 is Permit,
{
}

/// Beyond equal inputs: fields that `verify` never reads directly (nonce, timestamp, binding_hash) change the verdict
/// ONLY through the binding oracle. Two actions that agree on every other field and both pass the binding check get
/// the same verdict.
pub proof fn lemma_verdict_ignores_nonce_and_timestamp(a1: CanonicalAction, a2: CanonicalAction, k: VerifyingKey, now: u64)
    requires
        a1.actor_id == a2.actor_id,
        a1.resource_hash == a2.resource_hash,
        a1.required_rights == a2.required_rights,
        a1.capability_proofs@ == a2.capability_proofs@,
        a1.revocation_proofs@ == a2.revocation_proofs@,
        a1.min_epoch == a2.min_epoch,
        a1.requires_consent == a2.requires_consent,
        a1.consent_proofs@ == a2.consent_proofs@,
        spec_binding_ok(a1),
        spec_binding_ok(a2),
    ensures
        verify_permits(a1, k, now) == verify_permits(a2, k, now),
{
    assert(forall|c: ConsentRecord| #[trigger] consent_valid(c, a1, k, now) == consent_valid(c, a2, k, now));
    assert(forall|c: CapabilityProof| #[trigger] actor_cap_ok(c, a1, k, now) == actor_cap_ok(c, a2, k, now));
}

// ── Security properties of the verdict (spec-level theorems about `verify_permits`) ─────────────────────────
/// Authority soundness: a Permit implies a capability issued to the actor, for this resource, with every required
/// right, unexpired, in epoch, with a valid delegation chain to a root-signed grant (`chain_valid`).
pub proof fn lemma_permit_has_authority(a: CanonicalAction, k: VerifyingKey, now: u64)
    requires
        verify_permits(a, k, now),
    ensures
        exists|i: int| 0 <= i < a.capability_proofs@.len() && #[trigger] is_actor_cap(a.capability_proofs@[i], a)
            && actor_cap_ok(a.capability_proofs@[i], a, k, now),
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

/// Expiry is permanent: if `verify` would deny at time t1, it denies at every later time t2 >= t1 (nothing that is
/// expired can become valid again; consents with `expires_at == 0` never expire).
pub proof fn lemma_deny_persists_over_time(a: CanonicalAction, k: VerifyingKey, t1: u64, t2: u64)
    requires
        t1 <= t2,
        verify_permits(a, k, t2),
    ensures
        verify_permits(a, k, t1),
{
    let caps = a.capability_proofs@;
    assert forall|i: int| 0 <= i < caps.len() && #[trigger] is_actor_cap(caps[i], a) implies actor_cap_ok(caps[i], a, k, t1) by {
        assert(actor_cap_ok(caps[i], a, k, t2));
        lemma_chain_valid_monotone(caps[i], caps, k, a.min_epoch, t1, a.min_epoch, t2);
    }
    if a.requires_consent {
        let j = choose|j: int| 0 <= j < a.consent_proofs@.len() && consent_valid(#[trigger] a.consent_proofs@[j], a, k, t2);
        assert(consent_valid(a.consent_proofs@[j], a, k, t1));
    }
}

/// Adding a revocation never turns a Deny into a Permit (the action is otherwise the same and its binding is checked
/// by the oracle for both): revocations can only take authority away.
pub proof fn lemma_revocation_only_removes(a1: CanonicalAction, a2: CanonicalAction, r: RevocationProof, k: VerifyingKey, now: u64)
    requires
        a2.actor_id == a1.actor_id,
        a2.resource_hash == a1.resource_hash,
        a2.required_rights == a1.required_rights,
        a2.capability_proofs@ == a1.capability_proofs@,
        a2.revocation_proofs@ == a1.revocation_proofs@.push(r),
        a2.min_epoch == a1.min_epoch,
        a2.requires_consent == a1.requires_consent,
        a2.consent_proofs@ == a1.consent_proofs@,
        spec_binding_ok(a1),
        verify_permits(a2, k, now),
    ensures
        verify_permits(a1, k, now),
{
    let caps = a1.capability_proofs@;
    let revs1 = a1.revocation_proofs@;
    let revs2 = a2.revocation_proofs@;
    assert forall|m: int| 0 <= m < revs1.len() implies !revokes_a_cap(caps, #[trigger] revs1[m], k) by {
        assert(revs2[m] == revs1[m]);
    }
    assert forall|i: int| 0 <= i < caps.len() && #[trigger] is_actor_cap(caps[i], a1) implies actor_cap_ok(caps[i], a1, k, now) by {
        assert(is_actor_cap(caps[i], a2));
        assert(actor_cap_ok(caps[i], a2, k, now));
    }
    let i0 = choose|i: int| 0 <= i < a2.capability_proofs@.len() && is_actor_cap(#[trigger] a2.capability_proofs@[i], a2);
    assert(is_actor_cap(caps[i0], a1));
    if a1.requires_consent {
        let j = choose|j: int| 0 <= j < a2.consent_proofs@.len() && consent_valid(#[trigger] a2.consent_proofs@[j], a2, k, now);
        let c = a1.consent_proofs@[j];
        assert(c == a2.consent_proofs@[j]);
        assert forall|m: int| 0 <= m < revs1.len() implies !revokes_consent(c, #[trigger] revs1[m], k) || !c.revocable by {
            assert(revs2[m] == revs1[m]);
        }
        assert(consent_valid(c, a1, k, now));
    }
}

/// Raising the minimum epoch never turns a Deny into a Permit (epoch revocation cannot be undone by the caller
/// asking for MORE freshness).
pub proof fn lemma_min_epoch_only_removes(a1: CanonicalAction, a2: CanonicalAction, k: VerifyingKey, now: u64)
    requires
        a2.actor_id == a1.actor_id,
        a2.resource_hash == a1.resource_hash,
        a2.required_rights == a1.required_rights,
        a2.capability_proofs@ == a1.capability_proofs@,
        a2.revocation_proofs@ == a1.revocation_proofs@,
        a1.min_epoch <= a2.min_epoch,
        a2.requires_consent == a1.requires_consent,
        a2.consent_proofs@ == a1.consent_proofs@,
        spec_binding_ok(a1),
        verify_permits(a2, k, now),
    ensures
        verify_permits(a1, k, now),
{
    let caps = a1.capability_proofs@;
    assert forall|i: int| 0 <= i < caps.len() && #[trigger] is_actor_cap(caps[i], a1) implies actor_cap_ok(caps[i], a1, k, now) by {
        assert(is_actor_cap(caps[i], a2));
        assert(actor_cap_ok(caps[i], a2, k, now));
        lemma_chain_valid_monotone(caps[i], caps, k, a1.min_epoch, now, a2.min_epoch, now);
    }
    let i0 = choose|i: int| 0 <= i < a2.capability_proofs@.len() && is_actor_cap(#[trigger] a2.capability_proofs@[i], a2);
    assert(is_actor_cap(caps[i0], a1));
    if a1.requires_consent {
        let j = choose|j: int| 0 <= j < a2.consent_proofs@.len() && consent_valid(#[trigger] a2.consent_proofs@[j], a2, k, now);
        assert(consent_valid(a1.consent_proofs@[j], a1, k, now));
    }
}

/// Non-vacuity: a binding-valid action whose only capability is a valid root-issued grant to the actor for the
/// resource, with the required rights, no revocations and no consent requirement, is PERMITTED; at `now + 1` past
/// its expiry it is DENIED.
pub proof fn lemma_verify_non_vacuous(a: CanonicalAction, k: VerifyingKey, leaf: CapabilityProof)
    requires
        spec_binding_ok(a),
        a.capability_proofs@ == seq![leaf],
        a.revocation_proofs@.len() == 0,
        !a.requires_consent,
        leaf.subject_id == a.actor_id,
        leaf.resource_hash == a.resource_hash,
        leaf.rights == a.required_rights,
        leaf.issuer is Root,
        leaf.epoch == 1,
        leaf.expiry == 1000,
        a.min_epoch == 1,
        spec_root_sig_ok(k, leaf),
        spec_content_hash_ok(leaf),
    ensures
        verify_permits(a, k, 1000),
        !verify_permits(a, k, 1001),
{
    crate::tcb::dag::spec::lemma_non_vacuous(leaf, a.capability_proofs@, k);
    assert(a.required_rights & a.required_rights == a.required_rights) by (bit_vector);
    assert(is_actor_cap(a.capability_proofs@[0], a));
}

} // verus!
```

## Results in words
- **Functional:** `verify` returns Permit iff `verify_permits`: binding ok, a non-empty bundle with at least one
  capability issued to the actor, EVERY actor capability covering the resource, unexpired (`expiry >= now`),
  `epoch >= min_epoch`, `chain_valid` (the dag.rs theorem: linkage, depth, attenuation, delegate right, per-node
  expiry/epoch, signatures, content hashes) and granting all required rights; no root-signed revocation targets the
  content hash of any bundled capability; and, if consent is required, some consent passes `consent_record_ok`
  (grantor = H(key), grantee = actor, resource, rights superset, `expires_at == 0 || expires_at >= now`, consent_id
  consistent, signature) and is not revoked (only revocable consents, only by root-signed revocations naming it).
- **No panics:** `verify`, every helper, `verify_consent`, `validate_chain` have no `requires`; Verus checks every
  index, arithmetic op and loop termination (`decreases`). The `external_body` Oracle bodies are trusted not to panic
  (they call ed25519-dalek/sha2 and the serializers).
- **Determinism (L2):** `lemma_verify_deterministic`: two results of `verify` on equal (action, root_key, now) have the
  same verdict. `lemma_verdict_ignores_nonce_and_timestamp`: nonce, timestamp and binding_hash affect the verdict
  only through the binding Oracle. Why this is the whole story: the postcondition pins the verdict to a spec function
  of the inputs; verified code cannot read globals (Verus rejects statics/`&mut` aliasing outside its ownership
  model), and the Oracles are spec functions of their arguments.
- **Deny reasons:** `deny_reasons_ok`: every deny reason `verify` produces itself is specified (binding, empty bundle,
  resource / expiry / epoch / rights of the FIRST failing actor capability in bundle order, no actor capability,
  revoked, consent). Only the reason forwarded from a failing `validate_chain` is left unspecified. Two mutants that
  removed the engine's own leaf expiry / epoch checks change only the reason (`validate_chain` re-checks every node),
  and they are killed by this clause.
- **Security theorems (spec level, about `verify_permits`):** `lemma_permit_has_authority` (a Permit implies an actor
  capability for this resource with every required right and a valid chain to a root-signed grant);
  `lemma_chain_valid_monotone`; `lemma_deny_persists_over_time` (a Deny at t1 is a Deny at every t2 >= t1: nothing
  expired comes back); `lemma_revocation_only_removes` (adding a revocation never turns Deny into Permit);
  `lemma_min_epoch_only_removes` (raising min_epoch never turns Deny into Permit).
- **Non-vacuity:** `lemma_verify_non_vacuous`: a valid root grant to the actor is permitted at now = 1000 and denied at
  1001.

## Trusted base (Oracles; all `external_body`, contracts are uninterpreted spec functions)
dag.rs: `content_hash`, `root_signature_ok`, `delegated_signature_check`, `issuer_key_id`. engine.rs:
`verify_revocation_sig`. types.rs: `CanonicalAction::verify_binding`. consent.rs: `grantor_key_id`,
`consent_signature_ok`, `ConsentRecord::compute_consent_id`. Opaque type: `VerifyingKey`. Plus Verus/Z3/vstd (Vec
`len`/`is_empty`/index, `Result::is_ok`, array `==`). No `assume`, `admit` or `assume_specification`.

## NOT covered
- The deny reason forwarded from a failing `validate_chain` (all other reasons are specified); `engine_equiv_tests.rs`
  checks the full `Decision` against main's code. Determinism is proved for the verdict and for every reason
  `verify` produces itself.
- RustBelt / RefinedRust (Iris): not attempted here. The code is safe Rust (`#![forbid(unsafe_code)]`), so Verus's
  ownership reasoning relies on the soundness of safe Rust plus the std/vstd specs it uses; RustBelt is the
  semantic-soundness argument for that layer. The repo's Iris track (`iris/i4-refinedrust`, 707d5e6) is a blocked
  scaffold.
- Serialization and hashing inside the Oracles (`compute_hash`, `signing_message`, `to_canonical_bytes`), Ed25519 and
  SHA-256 themselves, `subtle::ct_eq`.
- call_gate.rs, sequence.rs, the FFI/Python layers; the callers' clock and root-key provenance.

## Mutants (Verus must FAIL each; a compile error is not a kill)
```
KILLED   no-expiry                      exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-delegate-right              exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   weaken-subset                  exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-attenuation                 exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-epoch                       exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-resource                    exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-binding                     exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   depth-off-by-one               exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-content-hash                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no_leaf_check                  exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   expiry-boundary                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-wrong-reason                 exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-binding                   exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-actor-filter              exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-resource                  exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-expiry                    exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-expiry-boundary              exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-epoch                     exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-chain                     exit=1 'verification results:: 32 verified, 1 errors' first: error: invariant not satisfied at end of loop body
KILLED   e-chain-epoch-0                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-rights                    exit=1 'verification results:: 32 verified, 1 errors' first: error: invariant not satisfied at end of loop body
KILLED   e-weaken-rights                exit=1 'verification results:: 32 verified, 1 errors' first: error: invariant not satisfied at end of loop body
KILLED   e-no-actor-cap                 exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-revocation                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-revocation-unsigned          exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-revocation-stored-hash       exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-no-consent                   exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-consent-unchecked            exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-consent-revocation-ignored   exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   e-consent-nonrevocable-revoked exit=1 'verification results:: 32 verified, 1 errors' first: error: invariant not satisfied before loop
KILLED   e-consent-revocation-unsigned  exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-grantor                   exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-grantee                   exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-resource                  exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-rights                    exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-weaken-rights                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-expiry                    exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-zero-expiry-expires          exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-expiry-boundary              exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-consent-id                exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
KILLED   c-no-signature                 exit=1 'verification results:: 32 verified, 1 errors' first: error: postcondition not satisfied
```

## D-29 consent trust anchor (2026-12-29; merge of feat/protocol-v2 4634f11 / 7e93b99)
- **Exec.** `consent_grantor_authorised` is an index loop over the bundle. Its contract is
  `r == grantor_authorised(c, actor, caps, root_key, min_epoch, now)`:
  - the grantor is not the actor;
  - some cap is issued to the grantor, over the consent's resource;
  - that cap carries `RIGHT_CONSENT_GRANT` and holds every right the consent grants;
  - that cap is `chain_valid` under the HOST min epoch.
- **Spec.** `consent_valid` now takes `me` and requires `grantor_authorised`.
  - `lemma_deny_persists_over_time` and `lemma_min_epoch_only_removes` carry the grantor's chain through
    `lemma_chain_valid_monotone`. Raising the host epoch can now also invalidate a consent.
- **Mutants:**
  - `e-consent-no-anchor`;
  - `e-consent-self-grant`;
  - `e-consent-no-grant-right`;
  - `e-consent-more-than-held`;
  - `e-consent-no-chain`.
- **Aeneas** (formal/aeneas-engine): the anchor is an opaque oracle (`consent_grantor_authorised_pure`), the same as
  `validate_chain`.
