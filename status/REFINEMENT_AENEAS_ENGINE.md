# Aeneas refinement of `tcb::engine::verify` (second, independent of the Verus proof). Status 2026-12-23: NOT YET RUN

**Proof target.** These files from 1f28afd, byte for byte (blob sha256):

| File | sha256 |
|---|---|
| engine.rs | 924aed00… |
| consent.rs | 9b35aa71… |
| types.rs | 30be7640… |

The workflow prints the full hashes.

## Extraction
The command is `charon cargo --preset=aeneas --start-from authgate_kernel::tcb::engine::verify` followed by
`aeneas -backend lean -split-files`.

Translated (and proved, once CI is green):
- `verify` and its Layer-2 loop
- `any_cap_revoked`, `targets_a_cap`, `has_valid_consent` and `consent_revoked`, with their loops
- `consent::verify_consent`

Opaque, so the theorem holds for every behaviour of them (`f args := ok (f_pure args)`, `f_pure` unconstrained):
- `CanonicalAction::verify_binding`
- `dag::validate_chain`, which is refined separately on refine/aeneas-validate-chain-main
- `dag::content_hash`
- `engine::verify_revocation_sig`
- `consent::grantor_key_id`
- `ConsentRecord::compute_consent_id`
- `consent::consent_signature_ok`

## Theorems (formal/aeneas-engine/Refinement.lean)
- `verify_spec` (total correctness): `verify a rk now ⦃ d => isPermit d = permits a rk now ⦄`.
- `verify_refines`: `verify a rk now = ok d → isPermit d = permits a rk now`.
- `verify_no_panic`: `∃ d, verify a rk now = ok d ∧ …`.
- `verify_deterministic`.
- `verify_verdict_function`.
- Witnesses: `witness_deny_binding`, `witness_permit`.

**Spec `permits`.** It is the conjunction, in code order, of:
- the binding check
- a non-empty bundle
- every actor cap passing resource, expiry, epoch, `validate_chain` and rights
- some cap issued to the actor
- no root-signed revocation of a cap's content hash
- consent, when it is required: valid and not revoked

**Not covered.**
- Deny-reason strings: the spec is about Permit/Deny. The Verus proof covers reasons with `deny_reasons_ok`, so
  the Verus mutant `e-wrong-reason` is not mirrored here.
- The crypto oracles listed above.
- Charon, Aeneas and Lean, which are in the TCB.
- The gap between the translation and rustc's output.

**Permit non-vacuity.** It is conditional: `witness_permit` gives Permit whenever `permits` holds. Because the
oracles are uninterpreted, Lean cannot exhibit inputs where they all accept.

## Mutants (formal/aeneas-engine/mutate.sh)
There are 25. They mirror every Verus engine and consent mutant that changes the verdict. They are gated on a base
proof that builds cleanly in the same run. A mutant counts as killed only if its build fails inside
`Mut_<v>/Refinement.lean`.

## CI
`.github/workflows/refine-aeneas-engine.yml` runs with `bash -eo pipefail`, and every step runs. Round 1 is
exploratory: Refinement.lean was written before the generated code had been seen, so the first run's Probe output
(the generated loop shapes and Vec library names) drives the fixes.
