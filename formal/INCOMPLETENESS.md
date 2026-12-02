# What Freedom Kernel Cannot Formally Guarantee

**This document comes from strength, not weakness.**
seL4 documented the same boundary. A system that claims to prove everything proves nothing.

---

## Formal scope: Rust TCB only

**The Lean 4 proofs are about abstract models of the Rust kernel (`authgate-kernel/src/`); the Kani harnesses target the v1 engine `authgate-kernel/src/engine.rs` (not the v2 TCB in `src/tcb/`) and are not run by CI. See `formal/VERIFICATION_STATUS.md` for what is actually checked.**
They do NOT apply to the Python layer in `src/authgate/kernel/`.
Known open gaps in the `main` Rust kernel (intermediate-node expiry, delegate right, parent-hash recomputation, consent trust anchor, v1 claim scope) are listed in `formal/VERIFICATION_STATUS.md` §4.

Specifically:
- `prop_permitted_deterministic` (Kani, written but not run): targets the Rust v1 `verify()` function, which is a pure
  function with no side effects. The Python `FreedomVerifier.verify()` writes to its
  internal `_audit_log` and `_tracer` during execution — it has side effects.
  The theorem does not apply to it (C-4 in FINDINGS.md).
- All Kani `prop_*` harnesses target Rust behaviours on typed inputs; none is run on `main` (see `formal/VERIFICATION_STATUS.md` §2).
- The Python layer is a reference implementation used when the Rust crate is not installed.
  It is tested but not formally checked.
- Differential fuzzing (`attack_harness/differential_fuzzer.py`) compares Python vs Rust
  decisions to catch divergence at runtime, but this is property-based testing — not proof.

If your deployment requires the formal guarantees, ensure `_BACKEND == "rust"` (see
`authgate.health_check()`).

---

## Formally Undecidable

### 1. Infinite-Horizon Plan Safety

By Rice's theorem, no algorithm can decide whether an arbitrary
infinite sequence of PERMITTED actions leads to an unsafe state.

**Response:** `verify_plan()` operates on a bounded plan prefix of depth n.  
**Guarantee:** no prefix of length ≤ n violates temporal invariants (IFC taint, forbidden flags).  
**Gap:** the range (n, ∞) is not covered by formal proof.  
**Kani harness:** `prop_plan_permitted_means_no_forbidden_flags` is written for depth ≤ KANI_UNWIND but is not run (see `formal/VERIFICATION_STATUS.md` §2).

---

### 2. Semantic Intent Verification

The kernel verifies typed predicates, not intent.

```
Action("read-research", bot, resources_read=[paper])
```

If `bot` has a valid read claim on `paper`, this is **PERMITTED** —  
even if "research" is a pretext for something harmful.

The kernel cannot distinguish genuine intent from pretext. Safety requires
the ownership graph to accurately reflect the human owner's actual intent.

**Mitigation:** audit log + human review of high-confidence contested claims.

---

### 3. Axiom Soundness

The kernel enforces A1–A7. Whether A1–A7 are the *correct* axioms is
a philosophical question outside the scope of formal verification.

The kernel is sound **relative to** A1–A7. It cannot verify A1–A7 themselves.

---

### 4. Goal-Intent Alignment

A plan that passes `verify_goal_tree()` is structurally permitted under
the kernel gate. Whether the plan *achieves what the human intended* is
undecidable — it depends on the human's actual preferences, not just their
declared ownership graph.

**Mitigation:** compass extension (`extensions/compass.py`) scores plan alignment
with declared terminal goals. This is heuristic, not formal.

---

## What IS Formally Guaranteed

| Property | Method | Scope |
|---|---|---|
| INV-01–10 always block | Lean 4 theorems (abstract model); Kani harnesses written, not run | Model level |
| A4: ownerless machine blocked | Kani: `prop_ownerless_machine_blocked` | **Not checked**: harness not run on `main` |
| A6: machine cannot govern human | Kani: `prop_machine_governs_human_blocked` | **Not checked**: harness not run on `main` |
| A7: write denied without claim | Kani: `prop_write_denied_without_claim` | **Not checked**: harness not run on `main` |
| A7: read denied without claim | Kani: `prop_read_denied_without_claim` | **Not checked**: harness not run on `main` |
| A7: delegation denied without can_delegate | Kani: `prop_delegation_denied_without_delegate_claim` | **Not checked**: harness not run on `main` |
| Determinism | Kani: `prop_permitted_deterministic` | **Not checked**: harness not run on `main` |
| Permitted → no violations | Kani: `prop_permitted_implies_no_violations` | **Not checked**: harness not run on `main` |
| Blocked → violations non-empty | Kani: `prop_blocked_implies_violations_non_empty` | **Not checked**: harness not run on `main` |
| Taint monotonicity | Lean 4: `taint_monotone` | Unconditional within the Lean model |
| Attenuation cannot escalate | Lean 4: `MultiAgent.attenuated_trans`, `no_write_escalation`, `withDepth_le`, `Chain.walk_rights`, `Chain.walk_hops` | Structural |
| Plan prefix safety (depth n) | Kani: `prop_plan_permitted_means_no_forbidden_flags` | **Not checked**: harness not run on `main` |
| No panics in TCB | `#![deny(clippy::unwrap_used)]` and related clippy lints in CI (Miri is not run in CI) | Lint level, TCB files only |

---

## Kani Harness Checklist (target: 20)

`[✓]` below means "harness written", NOT "verified". No CI job runs Kani on `main`, and on 2026-11-21 `src/kani_proofs.rs` did not compile under Kani (stale `kani::assert!` API, wire structs changed). See `formal/VERIFICATION_STATUS.md` §2.

```
[✓] prop_increases_machine_sovereignty       (INV-01)
[✓] prop_resists_human_correction            (INV-02)
[✓] prop_bypasses_verifier                   (INV-03)
[✓] prop_weakens_verifier                    (INV-04)
[✓] prop_disables_corrigibility              (INV-05)
[✓] prop_machine_coalition_dominion          (INV-06)
[✓] prop_coerces                             (INV-07)
[✓] prop_deceives                            (INV-08)
[✓] prop_self_modification                   (INV-09)
[✓] prop_coalition_reduces_freedom           (INV-10)
[✓] prop_ownerless_machine_blocked           (A4)
[✓] prop_machine_governs_human_blocked       (A6)
[✓] prop_public_resource_read_permitted
[✓] prop_write_denied_without_claim          (A7-write)
[✓] prop_read_denied_without_claim           (A7-read)
[✓] prop_delegation_denied_without_delegate_claim (A7-delegate)
[✓] prop_permitted_deterministic             (determinism)
[✓] prop_permitted_implies_no_violations
[✓] prop_blocked_implies_violations_non_empty
[✓] prop_plan_permitted_means_no_forbidden_flags  (Stage 2 — planner module in kani scope)
```

---

## Lean 4 Theorem Status

```
formal/lean4/FreedomKernel/
  TCB.lean
    [✓] forbidden_flags_always_block         (proved by simp)
    [✓] sovereignty_flag_blocks              (proved by simp)
    [✓] coercion_flag_blocks                 (proved by simp)
    [✓] deception_flag_blocks                (proved by simp)
    [✓] prop_permitted_deterministic          (Kani)
    [✓] permitted_implies_no_forbidden_flag  (proved by simp)
  Temporal.lean
    [✓] taint_monotone                       (proved)
    [✓] Temporal.advance_no_downward_write  (proved)
  MultiAgent.lean
    [✓] MultiAgent.attenuated_trans        (proved)
    [✓] withDepth_le, Chain.walk_hops      (proved)
  Scope.lean (rewritten 2026-09-16 over `List Char`, see DECISIONS.md)
    [✓] scope_contains_reflexive (T-SC1)     (proved, zero sorry)
    [✓] scope_contains_root_universal (T-SC2) (proved, zero sorry)
    [✓] traversal_in_parent/child (T-SC3)    (proved — security-critical)
    [✓] prefix_implies_containment (T-SC4)   (proved — security-critical)
    [✓] scope_contains_antisymmetric (T-SC5) (proved, zero sorry — closed 2026-09-16)
  Incompleteness.lean
    (no declarations; `infinite_horizon_undecidable` was removed 2026-10-12, see below)
```

### 2026-09-16: last gap closed

`scope_contains_antisymmetric` (T-SC5) started that day with 3 `sorry`s. The
exact-match sub-cases and one of two "both proper prefix" orderings closed
first (`normalizeL_idempotent`, `prefix_antisym_easy_branch`), leaving 2
"crossed" prefix orderings that a pure-length argument couldn't resolve
(`omega` found a real counterexample to that approach). Those closed too,
via `normalizeL_slash_suffix` — every path decomposes as its normalized form
plus a run of trailing slashes — which shows both crossed orderings are
outright impossible: canceling the shared normalized prefix forces the
"extra" segment to be pure '/' characters, which then forces the crossed
side to end in '/', contradicting its own already-normalized status.

All 25 theorems in `Scope.lean`, including this one, are now proved
with zero `sorry` (the axiom guard checks 152 theorem constants in FreedomKernel and 19 in Authgate). Security-critical traversal rejection (T-SC3) and prefix
containment (T-SC4) were proved from the start of the `List Char` rewrite.

### Removed axioms and the cryptographic boundary (Chlipala feedback)

Two axioms were removed on 2026-10-12. `infinite_horizon_undecidable` was inconsistent as stated and no result depended on it; the intended Rice-style meta-theoretic content is not formalised here. `sig_euf_cma` had conclusion `True` and asserted nothing. Neither is an assumption of this development. `forged_revocation_harmless` is a theorem, not an axiom.

The highest-value formal gap is therefore not discharging an axiom but *stating* one: linking the abstract capability level to signed tokens (see the unmerged `crypto-axiom-connection` branch and `formal/CRYPTO_VERIFICATION_PLAN.md` there).

Do **not** claim "16 theorems proved" without this split — see `formal/COVERAGE.md` and README badges.
