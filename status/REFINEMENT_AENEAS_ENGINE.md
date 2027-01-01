# Aeneas refinement of `tcb::engine::verify_with` on protocol v2 (second, independent of the Verus proof). Status 2026-12-29: NOT YET GREEN (round 1 in CI)

**Proof target.** `engine.rs`, `consent.rs`, `types.rs`, `dag.rs` and `chain_error.rs` of the checked-out tree (branch
`proof/engine-verify-v2`, based on protocol v2 #39). The workflow prints their sha256. This is a port of 3d93258,
whose target (1f28afd's files) matched neither main nor v2. `engine::verify` only unpacks the host's
`TrustedState` into `(min_epoch, revs)` and calls `verify_with`, which is the extracted function.

**v2 changes to the spec.** `permits a rk me revs now`:
- Layer 0: `versionsOk` (action, caps and consents are all v2).
- The epoch floor `me` and the revocation list `revs` are the host's parameters.
- `revOk` = version 2 ∧ the signature oracle (`revocation_signature_ok`).
- New loop specs: `all_caps_v2_spec`, `all_consents_v2_spec`, `verify_revocation_sig_spec`.
- New witness: `witness_deny_v1`.
- 4 more mutants: `e_no_action_version`, `e_no_cap_version`, `e_no_consent_version`, `e_v1_revocation_honoured`.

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
- `engine::revocation_signature_ok` (the version check in `verify_revocation_sig` is translated and proved)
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
There are 29. They mirror every Verus engine and consent mutant that changes the verdict. They are gated on a base
proof that builds cleanly in the same run. A mutant counts as killed only if its build fails inside
`Mut_<v>/Refinement.lean`.

## CI
`.github/workflows/refine-aeneas-engine.yml` runs with `bash -eo pipefail`, and every step runs. Round 1 is
exploratory: Refinement.lean was written before the generated code had been seen, so the first run's Probe output
(the generated loop shapes and Vec library names) drives the fixes.
