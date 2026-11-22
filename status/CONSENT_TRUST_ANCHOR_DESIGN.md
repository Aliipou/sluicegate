# Consent trust anchor - IMPLEMENTED (option B) on 2026-11-22; defaults chosen, please confirm

> **Status: implemented** in commit `1a9b9ee` (`engine.rs` `consent_grantor_authorised`, new `RIGHT_CONSENT_GRANT = 1 << 8`), with unit tests,
> red-team regression guard, independent-oracle conformance (6/6 engine.rs mutants killed), Lean (`Engine.grantorAuthorised`, `permit_sound`,
> `Consent.consentOk_bridge`) and 8 new differential cases. The three open questions below were NOT answered by the owner; I took the recommended
> defaults so the gap is closed. **Please confirm or overrule:** (1) "affected party" = a root-authorised holder with `RIGHT_CONSENT_GRANT` over the
> resource; (2) dedicated right bit; (3) a delegator of the actor MAY consent for it (only `grantor != actor` is enforced). Behaviour change: self-signed
> consents are now denied; adapters must bundle the grantor's authority proof.

# (original proposal follows)
# Consent has no trust anchor - design proposal

## The problem (verified in the code, `authgate-kernel/src/tcb/consent.rs`)
`verify_consent` accepts a `ConsentRecord` when: `grantor == SHA-256(grantor_pubkey)` (the key is carried IN the record),
grantee = actor, resource and rights match, not expired, `consent_id` matches, and the signature verifies under that embedded key.
Nothing ties the grantor to the root key or to any authority over the resource. Consequences:
1. Anyone can generate a keypair, sign a consent for themselves, and satisfy `requires_consent` (the layer proves "some key signed", not "the affected party agreed").
2. `grantor == grantee` is allowed, so the actor can self-grant (differential fixture `consent_self_granted_by_actor` -> Permit).
Capabilities, by contrast, chain to the caller-supplied `root_key`. The module docs describe consent as "the affected party agrees"; the code does not enforce who that party is.

## Options
| | Idea | Closes (1) | Closes (2) | Wire change | Cost |
|---|---|---|---|---|---|
| A | Require `grantor != actor` | no (actor mints a 2nd key) | yes | none | trivial; weak |
| B (recommended) | Grantor must hold a root-chained capability proof over the SAME resource that carries a new right `RIGHT_CONSENT_GRANT`, and `grantor != actor` | yes | yes | none to `ConsentRecord`; adapters must put the grantor's authority proof in `capability_proofs`; one new right bit | reuses the existing single trust anchor and `validate_chain` |
| C | Pass an explicit set of consent-authority keys into `CallGate::new` / `verify` (like `root_key`) | yes | needs A too | API change | second trust anchor to manage |

## Recommended design (B)
Layer 4 (consent gate, `engine.rs`) accepts a consent `c` only if, in addition to today's `verify_consent` checks and the revocation check:
1. `c.grantor != action.actor_id`;
2. there is a proof `g` in `action.capability_proofs` with `g.subject_id == c.grantor`, `g.resource_hash == c.resource_hash`,
   `g.rights & RIGHT_CONSENT_GRANT != 0`, `g.rights ⊇ c.rights` (a grantor cannot consent to more than it holds), `g.expiry >= now`, and
   `validate_chain(g, bundle, root_key, min_epoch, now)` is `Ok` (so the grantor's authority chains to the root, is unexpired and un-revoked-by-epoch);
3. (unchanged) the grantor's key signed the record.
Revocation semantics are unchanged (root-signed revocation of `consent_id`, only if `revocable`). A revoked authority proof (`proof_hash` targeted by a root-signed revocation) also invalidates the consent (Layer 3 already denies when any bundled cap is revoked).

`RIGHT_CONSENT_GRANT` = `1 << 8` (next free bit after `RIGHT_POLICY_MODIFY = 1 << 7`; confirm against the full list in `types.rs`).

## What changes if you approve B
- `engine.rs` Layer 4 + `consent.rs` (new helper); existing consent tests/fixtures that use self-signed grantors need an authority proof (about 20 tests in `consent.rs`, `consent_redteam.rs`, `tests.rs`, `engine_conformance.rs`).
- Lean: `Consent.lean` / `Engine.lean` (`Consent.valid` gains the authority clause; `permit_sound` states it; bridge theorem updated); `engine_conformance.rs` oracle + mutants (drop-grantor!=actor, drop-authority, drop-resource-match, drop-rights-superset).
- Differential: regenerate fixtures; `consent_self_granted_by_actor` flips Permit -> Deny.
- Compatibility: BREAKING for any existing consent producer (none exists in this repo outside tests); adapters must supply the grantor's authority proof.

## Open questions for you
1. Is "root-authorised holder of the resource with an explicit consent-grant right" the intended meaning of the *affected party*? (Alternative: the resource OWNER recorded elsewhere, which this kernel does not model.)
2. New right bit vs reusing `RIGHT_DELEGATE` / `RIGHT_POLICY_MODIFY`? (A dedicated bit is clearer; reusing broadens existing rights.)
3. Should a delegator of the actor be allowed to consent for the actor, or must the grantor be outside the actor's own chain? (Collusion surface; the proposal above allows it.)

## Related, not part of this change
`verify` (not `verify_strict`) and `VerifyingKey::from_bytes` accept small-order grantor keys, giving a signature valid for any message; moot once grantors are root-anchored, relevant until then. `consent_id` does not cover `expires_at` / `revocable`.
