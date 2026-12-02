# Verification status: what is checked, where, and what is not

Last updated 2026-12-02. This page is the one place that separates the following:

1. what is checked **on `main`** and re-run by CI;
2. what exists on `main` but is **not run**;
3. what was run on **unmerged branches**, where the code differs from `main`;
4. known **open gaps in the `main` code**.

If another document claims more than this page does, this page is right and the other document is stale. Please report it.

Each row says what the check covers and, just as important, what it does not. "Model" means a hand-written copy of the logic, not the Rust source.

---

## 1. On `main`, run by CI

| Check | Workflow | What it covers | What it does not cover |
|---|---|---|---|
| Rust library tests (306 with `--no-default-features` on `main`, 2026-12-02) | `tcb-tests.yml`, `ci.yml` | Unit, hardening, red-team and proptest cases for `authgate-kernel` | Testing, not proof |
| TLC, `MC_AuthGateV3` | `formal.yml` | Safety invariants of the TLA+ state machine with `Len(audit_log) <= 1`, about 4.2k distinct states | Bounded. No refinement from TLA+ to Rust |
| Lean 4 `FreedomKernel` + `Authgate`, plus the axiom guard | `formal.yml` | Abstract models (`TCB`, `Chain`, `MultiAgent`, `Temporal`, `Composition`, `Scope`, `Authgate/Proofs`). The guard rejects `sorry`, undeclared axioms, and vacuous, restated or tautological theorems | Models, not the Rust source. Crypto is not modelled. Not modelled at all: `engine.rs::can_act` (v1 resource checks; `TCB.lean` says so), intermediate-node expiry, and the delegate right |

## 2. On `main`, NOT run by anything

**Kani.** No workflow on `main` has ever run Kani (`git log -S kani -- .github` is empty). The harness files are these:

| File | Status |
|---|---|
| `authgate-kernel/src/kani_proofs.rs` (`#[cfg(kani)]`, 20 `prop_*` harnesses) | Targets the **v1** engine `authgate-kernel/src/engine.rs`, not the v2 TCB in `src/tcb/`. When Kani was run on the verification branch (2026-11-21), this file **did not compile**: it uses a stale `kani::assert!` API, and the wire structs have gained fields since it was written. Results recorded as "proved" in older documents cannot be reproduced from `main`. |
| `formal/kani/prop_chain.rs`, `prop_confinement.rs`, `prop_revocation.rs` | Not part of any crate, so they are never compiled. `prop_chain.rs` also stubs out the chain check: it does **not** call `validate_chain`, and re-checks bit arithmetic on local variables instead. It is vacuous as evidence about `dag.rs`. |
| `authgate-kernel/src/tcb/sequence.rs` (`prop_seq_*`) | An orphan file: `tcb/mod.rs` does not declare it, so it is never compiled. The compiled `SequenceContext` is `src/sequence.rs`, which has no Kani harnesses. |

So, on `main`: **no Kani result covers the v2 TCB (`src/tcb/`) or the v1 engine.**

Other unrun items: `--features embedded` does not build (`src/sequence.rs` uses `alloc` without `extern crate alloc`). The TLAPS scripts in `formal/proofs/` are not run by CI.

## 3. Results on unmerged branches

None of this is on `main`. Each result is about the code on its own branch.

### 3a. Open pull requests in this repository

| PR | Check | Result reported on the PR |
|---|---|---|
| #18 | `verify_strict` for Ed25519 in the TCB | Tests plus a mutation check |
| #19 | TLC with `audit_log` bound 3 | 3.57M distinct states, no error |
| #20 | Verus pilot (copy of the `dag.rs` walk) | 9 verified, 0 errors. Model omits signature and binding |
| #21 | Tamarin pilot (delegation vs audit signing key reuse) | Three variants with the expected verdicts |
| #22, #23, #24 | Fiat backend; Lean Ed25519 axiom (model level); TLA+ trace validation (no refinement proof) | See each PR |
| #26 | `engine.rs::can_act` respects claim scope | 8 new tests, 7/7 mutants killed |

### 3b. Private verification branch (`ci/verification`, not in this repository)

These runs used a tightened `dag.rs`: it rejects expired chain nodes, requires `RIGHT_DELEGATE` on every parent, and recomputes the parent's content hash. It also has a consent trust anchor in `tcb/engine.rs`. **None of these code changes is on `main`** (section 4). The results describe that branch.

| Approach | Target | Result | Scope / not established |
|---|---|---|---|
| Rocq + Iris/HeapLang | HeapLang model of the chain walk (list and bundle-lookup versions, key-aware) | Machine-checked. `Print Assumptions` shows only the signature oracle (`sig_ok*`). The oracle is shown satisfiable. Rocq-level mutants: 10/10, 13/13, 12/12 rejected | Model, not source. Predates the expiry, delegate-right and consent rules. Ed25519 is trusted |
| Lean 4 `Chain`, `Engine`, `Consent`, `Sequence`, `CallGate` | Models of `validate_chain`, `tcb::engine::verify` layers 1-4, `verify_consent`, `CallGate::execute` | Builds. Only `propext`, `Classical.choice` and `Quot.sound`. 0 `sorry` | Models. Crypto is Bool fields |
| Verus | Rust copy of the walk | 9 verified; 4/4 mutants fail | Copy, not source. Predates the tightening. Signature and binding omitted |
| Kani on the **real** `dag.rs` (`dag_kani.rs`, crypto stubbed under `cfg(kani)`) | the production function | `full_leaf0` and `full_leaf1` VERIFIED: 388 checks, 0 failures, covers satisfied. 6/6 mutants each killed by their own assertion. Needed a 16 GB runner | **Bounded**: 2-proof bundles, depth 2 under `cfg(kani)`, each 32-byte value is one repeated symbolic byte. Stubbed crypto. Harnesses with a symbolic leaf index FAIL 3 assertions for an unexplained reason (suspected encoding artefact) and are not evidence |
| Kani on a model (4 symbolic nodes) | Rust model | 3 harnesses verified; attenuation mutant killed | Model, bounded |
| Differential conformance (`model_conformance.rs`) | real `validate_chain`, real Ed25519 + SHA-256 | Agrees with an independent model on about 180k (bundle, leaf) pairs, including which check fires first. 8/8 `dag.rs` mutants detected | Testing, not proof |
| Engine conformance (`engine_conformance.rs`) | real `CallGate::execute` vs a transcription of `Engine.lean` | About 32k comparisons agree on decision and deny reason. 15/15 + 6/6 engine mutants killed | Testing. Fixed clock, chains of at most 2 levels |
| Differential vs Python `decision_os_min` and the Go port | 366 Rust fixtures | Non-divergent cases agree. Recorded divergences reproduce | Python has no Ed25519, epoch or consent equivalent |
| Flux | hand-copied walk skeleton | 4 functions checked; mutant rejected | Bounds and overflow only. Attenuation not expressible. Not `dag.rs` |
| Creusot | same skeleton | `find` proved. `validate`: 9/14 goals, **5 unproved** | Attenuation NOT proved (64-bit bit-ops undecided) |
| Prusti | same skeleton | **Nothing proved** (errors, one 1200 s timeout) | No claim |
| Aeneas + Charon | same skeleton | Extraction OK; Lean elaborates the generated file | **No theorem stated or proved.** Feasibility only |
| RefinedRust | stub | Toolchain builds; the stub produced no Rocq output | **Nothing checked.** No claim |

## 4. Open gaps in the `main` code

These are confirmed by reading `main`'s source. Each fix exists only on a branch.

| Gap | Where on `main` | Fix |
|---|---|---|
| Claim scope ignored: a claim on `("scratch", "/tmp/bot/")` covers `("scratch", "/etc/shadow")` | `authgate-kernel/src/engine.rs::can_act` (v1) | PR #26 |
| Expiry of **intermediate** chain nodes is not checked (only the leaf's is) | `tcb/dag.rs::validate_chain` | private branch |
| A parent's `RIGHT_DELEGATE` is not required to delegate | `tcb/dag.rs::validate_chain` | private branch |
| The parent is found by its **stored** `proof_hash`, which is never recomputed. A relabelled, tampered or shadowing proof can stand in for the real parent | `tcb/dag.rs::validate_chain` | private branch |
| Consent has no trust anchor: any key, including the actor's own, can sign a consent that satisfies `requires_consent` | `tcb/consent.rs`, `tcb/engine.rs` | private branch (design choices awaiting owner confirmation) |

Until these merge, do not describe the `main` TCB as having the properties in section 3b.
