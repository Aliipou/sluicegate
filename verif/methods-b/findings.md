# METHODS-B findings (SG-P02/SG-A05 Tamarin, SG-P03 crypto binding, SG-A06/ADV-P01 invariant fuzzing)

Base: sluicegate `origin/main` 80b28ed (includes PR #31 parent binding and RT31-1 leaf content-hash check).
Scope: `authgate-kernel/src/tcb/{dag,engine,types,call_gate}.rs`. No existing test, spec or kernel file was changed.

## Existing evidence inspected first (not duplicated)

| Evidence | What it covers | Relation to this work |
|---|---|---|
| PR #21 `origin/t10-tamarin` `formal/tamarin/delegation_audit.spthy` | Key reuse between delegation and audit signatures, arity-4 tuples, no chains, epochs, hashing or rights | Different question. This model covers the chain itself and re-uses PR #21's conclusion only as assumption A4 (no domain tags). |
| `authgate-kernel/fuzz/` (4 targets) | Panic-freedom of the OLD `freedom_kernel` wire/C-ABI API | **Dead code** (MB-F5): imports crate `freedom_kernel`, which no longer exists (renamed in 142c4e2); no workflow builds them. Left untouched (out of scope); new targets live in `verif/methods-b/fuzz`. |
| `dag_tests.rs`, `hardening_tests.rs` (6 proptests), `tests/dag_parent_binding.rs`, `tests/rt31_*.rs` | Hand-written single-mechanism exploits and per-check properties | Re-used as the SEED CORPUS (20 seeds, each mapped to its source test in `chain_oracle.rs::seeds`, each asserting the source test's verdict). The new properties are whole-chain invariant/differential oracles, not per-check repeats. |
| `formal/THREAT_MODEL.md` | Actor table, AT-1..AT-6 | Two "closed" rows are not closed against the actors it lists: MB-F1 (AT-1.5, AT-3.x) and MB-F2 (AT-3.5). |

## Findings

**MB-F1 (HIGH, design; LIMITING assumption).** Epoch revocation and explicit revocation are not enforced against the "malicious adapter" actor that THREAT_MODEL.md §3 lists with the goal "reuse expired/revoked caps". `min_epoch` and `revocation_proofs` are fields of `CanonicalAction`, which the untrusted adapter builds and seals with an UNKEYED SHA-256 (`compute_hash`), so whoever builds the action picks `min_epoch` and leaves out revocations, then re-seals. AT-1.5 ("Lower min_epoch after sealing: closed by binding_hash") only holds against a tamperer who cannot recompute SHA-256. Evidence: test `mb_f1_action_author_chooses_min_epoch` (the same proofs are denied with `min_epoch = EPOCH+1` and permitted with `EPOCH`), and Tamarin variant `BROKEN_ADVERSARY_MIN_EPOCH`, which must falsify `revocation_after_epoch_bump`. Fix (public API change, so it is escalated and not made here): `CallGate` should take `min_epoch` and the revocation set from the trusted host (a constructor field or an `execute` argument), not from the action.

**MB-F2 (MEDIUM, documentation).** AT-3.5 "Replay across sessions: closed (nonce in binding_hash)": the kernel is stateless and permits the same sealed action every time (the existing test `hardening_tests::same_valid_action_permits_twice` asserts exactly that). Single use needs a nonce cache in the host. This model therefore reads "replay across contexts" as re-use of a signature in another message type or for another resource, which it proves (`no_cross_context_*`, `capability_signature_context`, `no_resource_substitution`), and lists exact replay as assumption B4.

**MB-F3 (LOW, binding).** The content identity (`content_hash` = SHA-256 of `to_canonical_bytes` with `proof_hash` zeroed) does not cover the `issuer` field (`Root` vs `Delegated{parent_hash}`). `parent_hash` is bound to the node's identity only through the signature, so the PR #31 / RT31-1 identity arguments need signatures to bind messages strongly (assumption A2). Modelled exactly so in Tamarin.

**MB-F4 (LOW, defence in depth).** `dag.rs` uses ed25519-dalek's non-strict `verify`. For a small-order public key the signature (R = identity, S = 0) verifies for EVERY message (test `weak_key_signature_verifies_for_every_message_under_non_strict_verify`; `verify_strict` refuses it). With MB-F3, a node signed under such a key can have its subject, rights or parent pointer rewritten by anyone. This gives no amplification: the INVARIANT oracle holds for such chains (seed `weak_holder_key` is accepted and still satisfies every chain invariant), because such a key is just a published key and the parent's rights still bound the child. It does break A2, so the identity lemmas hold only for honestly generated keys. Fix: `verify_strict`, or reject `is_weak()` issuer keys (branch `t3-verify-strict` exists, not on main).

**MB-F5 (MEDIUM, tooling).** The 4 existing cargo-fuzz targets cannot compile (crate `freedom_kernel` and its old `engine::verify(registry, action)` API are gone) and no workflow runs them, so until this branch there was no working fuzzing of the kernel.

**MB-F6 (INFO, confirms PR #21).** No signed message carries a domain tag. Capability, revocation and consent messages are distinguished only by fixed field widths and distinct lengths (121/153, 40, 193 bytes), while the same principal key signs capabilities and consents and the root key signs grants and revocations. That is sound today (assumption A4, lemmas `no_cross_context_*`), but any future variable-length field breaks it.

No soundness bug was found in `validate_chain` / `verify` itself: every oracle holds on all inputs tried (see "Tested" below).

## Proved / tested / assumed / unknown

- **PROVED (symbolic, pending the CI run; NOT run locally, since Tamarin cannot be installed on this machine):** the 18 lemmas of `formal/tamarin/methods-b/delegation_chain.spthy` (6 executability + 2 inductive walk invariants + 10 security lemmas), plus 5 broken variants that must each be falsified. Until `methods-b.yml` is green these are UNVERIFIED model claims. The model was written without local syntax checking, so the first CI run may fail on syntax or termination, not on security.
- **TESTED (local, exit codes in evidence/):** 8 tests in `authgate-kernel/tests/methods_b_chain_props.rs`: 20 seeds, an exhaustive 1302-case single-byte mutation sweep, 4 proptest oracle properties, plus the MB-F1 and MB-F4 characterisations. The oracles kill the dag.rs mutants listed in `evidence/mutants-local.txt`.
- **ASSUMED:** `formal/tamarin/methods-b/security_assumptions.md` (A1-A6 crypto, B1-B5 environment, C1-C7 abstractions). B1, B2, B4 and A2 are LIMITING (they do not hold for the shipped API or library call).
- **UNKNOWN:** (1) Tamarin results, pending CI. (2) Fuzzing has not run at all (libFuzzer needs Linux and nightly; CI only). (3) Any link between the Tamarin model and the Rust code beyond the manual field mapping (no refinement proof: bar items 2, 3 and 9 are not met). (4) Consent and sequence paths are not modelled as properties.

## Masterpiece bar (10 points), for this deliverable

1 SPEC: not met. Tamarin lemmas, not a Lean spec. 2 REFINEMENT: not met. 3 SECOND METHOD: partly. The symbolic model plus the property/fuzz oracles on the real code are two methods, but neither is a proof about the shipped code. 4 NO HOLES: not applicable (no Lean), and every Tamarin assumption is listed. 5 BITES: met for the oracles (11 dag.rs mutants, `mutants.sh`, in CI). For the model, 5 broken variants must be falsified in CI. 6 NON-VACUOUS: 6 exists-trace lemmas, plus accept and deny seeds. 7 GATED: `methods-b.yml` runs on every PR to main, with no path filter and no continue-on-error. 8 REPRODUCIBLE: pinned and sha256-checked tools, one command per method (reproduction.md). 9 COMPOSED: not met. 10 INDEPENDENTLY REVIEWED: not met (pending).
