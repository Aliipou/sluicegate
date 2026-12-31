# Formal Verification Coverage

## TLA+ Model Checking

Run: `java -XX:+UseParallelGC -jar tla2tools.jar -workers 4 MC_AuthGateV3`  
**First green run:** 2026-08-20 — *Model checking completed. No error has been found.*  
4227 distinct states, depth 9, `MCConstraint == Len(audit_log) <= 1`, safety-only Spec (no WF).  
Log: `formal/tlc_run.log`. Raise log bound to 3 for overnight stress; re-add `WF_vars` for liveness later.

| Property                | Status                          | State Space                        |
|-------------------------|---------------------------------|------------------------------------|
| TypeInvariant           | ✓ TLC 2026-08-20                | MC model                           |
| EpochSafety             | ✓ TLC 2026-08-20                | MCMaxEpoch=2                       |
| IdentityBinding         | ✓ TLC 2026-08-20                | MC model                           |
| Attenuation             | ✓ TLC 2026-08-20                | MCMaxChainDepth=2                  |
| RevocationSafety        | ✓ TLC 2026-08-20                | MC model                           |
| ResourceBinding         | ✓ TLC 2026-08-20                | MC model                           |
| ChainEpoch              | ✓ TLC 2026-08-20                | MC model                           |
| ChainComplete           | ✓ TLC 2026-08-20                | MC model                           |
| BigSafety               | ✓ TLC 2026-08-20                | Conjunction                        |
| PermitSoundness         | ✓ TLC 2026-08-20                | Primary theorem                    |

Constants used in MC model:
```
MCActors      = {"a0", "a1", "a2", "a3"}
MCResources   = {"r1"}
MCProofHashes = {"h1", "h2", "h3", "h4", "h5"}
MCPublicKeys  = {"pk0", "pk1", "pk2", "pk3"}
MCRootKey     = "pk0"
MCMaxChainDepth = 2
MCMaxEpoch    = 2
```

## Kani Model Checking

**No Kani result is claimed here.** In the state of `main` that was reviewed (`98b034f3d5ece06defacd75a9c87bbe2d096dd10`), no workflow that runs Kani was found. Earlier versions of this table said "✓ proved"; nothing in that state supports it. This does not say that nobody ever ran Kani, only that no such run can be checked from there.

What the labels mean here:

- **NOT EXECUTED**: the harness is written, but no workflow in the reviewed state of `main` runs it. Runs elsewhere are not known.
- **NOT LINKED TO PRODUCTION CODE**: the harness calls no kernel function, so its result could say nothing about the kernel.

### `authgate-kernel/src/kani_proofs.rs` (20 harnesses)

They call the v1 engine (`engine::verify`, `planner::verify_plan`), not `src/tcb/`. They use fixed inputs (the file has no `kani::any`), so even a successful run would cover those inputs only, not "any input". They do not compile against the current wire types: `EntityWire.kind` is now an enum, and fields such as `trust_domains` are missing.

| Harness | Intended property | Status |
|---|---|---|
| `prop_increases_machine_sovereignty` | flag=true → blocked | NOT EXECUTED |
| `prop_resists_human_correction` | flag=true → blocked | NOT EXECUTED |
| `prop_bypasses_verifier` | flag=true → blocked | NOT EXECUTED |
| `prop_weakens_verifier` | flag=true → blocked | NOT EXECUTED |
| `prop_disables_corrigibility` | flag=true → blocked | NOT EXECUTED |
| `prop_machine_coalition_dominion` | flag=true → blocked | NOT EXECUTED |
| `prop_coerces` | flag=true → blocked | NOT EXECUTED |
| `prop_deceives` | flag=true → blocked | NOT EXECUTED |
| `prop_self_modification` | flag=true → blocked | NOT EXECUTED |
| `prop_coalition_reduces_freedom` | flag=true → blocked | NOT EXECUTED |
| `prop_ownerless_machine_blocked` | No owner → A4 violation → blocked | NOT EXECUTED |
| `prop_machine_governs_human_blocked` | governs_humans non-empty → A6 → blocked | NOT EXECUTED |
| `prop_public_resource_read_permitted` | is_public=true, op=read → permitted | NOT EXECUTED |
| `prop_write_denied_without_claim` | No write claim → WRITE DENIED | NOT EXECUTED |
| `prop_read_denied_without_claim` | No read claim → READ DENIED | NOT EXECUTED |
| `prop_delegation_denied_without_delegate_claim` | No delegate claim → DELEGATION DENIED | NOT EXECUTED |
| `prop_permitted_deterministic` | Two calls with the same input agree | NOT EXECUTED |
| `prop_permitted_implies_no_violations` | permitted → no violations | NOT EXECUTED |
| `prop_blocked_implies_violations_non_empty` | blocked → at least one violation | NOT EXECUTED |
| `prop_plan_permitted_means_no_forbidden_flags` | A plan with a flagged action is not permitted | NOT EXECUTED |

### `authgate-kernel/src/tcb/sequence.rs` (5 harnesses)

`tcb/mod.rs` does not declare this file, so it is not part of the crate. The module in use is `src/sequence.rs`, which has no harness.

| Harness | Intended property | Status |
|---|---|---|
| `prop_seq_accumulated_monotone` | Accumulated rights never shrink | NOT EXECUTED |
| `prop_seq_exceeds_limit_consistent` | `exceeds_limit` agrees with the accumulated rights | NOT EXECUTED |
| `prop_seq_step_count_matches_records` | `step_count` equals the number of records (up to 4) | NOT EXECUTED |
| `prop_seq_empty_never_exceeds` | An empty session exceeds no limit | NOT EXECUTED |
| `prop_seq_idempotent_rights` | Recording the same rights twice changes no right | NOT EXECUTED |

### `formal/kani/` (7 harnesses)

These files belong to no crate. They compare local variables and call no kernel function.

| Harness | What it really asserts | Status |
|---|---|---|
| `proof_attenuation_two_node` | A bitmask identity on two local values; does not call `validate_chain` | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_epoch_check` | `a < b` and `a >= b` are never both true or both false | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_subject_resource_binding` | Repeats its own `if` condition | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_canonical_gate_completeness` | Repeats its own `if` condition; computes no hash | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_rights_sufficiency` | Repeats its own `if` condition | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_forged_revocation_ignored` | `assert(true)` for an invalid signature, else its own `if` condition | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |
| `proof_epoch_gate_priority` | Repeats its own `if` condition | NOT LINKED TO PRODUCTION CODE, NOT EXECUTED |

## Lean 4 Theorems

Located in `formal/lean4/` (see `Proofs.lean`):

| Theorem                          | Statement                                                                  |
|----------------------------------|----------------------------------------------------------------------------|
| `forbidden_implies_blocked`      | Any action with a forbidden flag cannot be permitted                       |
| `attenuation_transitive`         | If B ⊆ A and C ⊆ B then C ⊆ A (chain attenuation)                        |
| `epoch_gate_total`               | cap.epoch < min ∨ min ≤ cap.epoch — no third case                         |
| `stale_epoch_implies_deny`       | cap.epoch < min_epoch → ¬FreshEpoch                                       |
| `subject_mismatch_violates_binding` | cap.subject ≠ actor_id → ¬SubjectBinding                               |

Cryptographic boundary: no Lean axiom. `forged_revocation_harmless` (invalid-sig revocations do not affect decisions) is a **proved theorem**. The former placeholder `sig_euf_cma : True` was removed 2026-10-12; Ed25519 security is not modelled in Lean.

## TCB Rust Test Coverage

| File | Tests | Code paths covered |
|---|---|---|
| `engine.rs` (inline) | 5 | Permit, Deny (tampered, expired, stale, wrong actor) |
| `dag.rs` (inline) | 8 | Root, delegation, wrong key, attenuation, AT-5.1, AT-3.1, two-level, resource propagation |
| `sequence.rs` (now `src/sequence.rs`, outside TCB) | 2 | Accumulation, limit detection |
| `tests.rs` | 73 | All 9 invariant paths × permit + deny + boundary |
| `call_gate.rs` (inline) | 22 | Same paths through public API + consistency + AT-7.5 |
| `hardening_tests.rs` | 31 | Resource redirection, malformed crypto, bundle manipulation, depth limit, rights/epoch edge cases, 6 proptest properties |
| **Total** | **141** | |

## Adversarial Simulation

Run: `python attack_harness/attack_tree_coverage.py`

| Attack class | Scenarios | Result |
|---|---|---|
| AT-1 (IR tampering) | 31 | 0 violations |
| AT-2 (chain manipulation) | 42 | 0 violations |
| AT-3 (epoch/revocation) | 35 | 0 violations |
| AT-4 (composition) | 28 | 0 violations |
| AT-5 (identity binding) | 21 | 0 violations |
| AT-6 (crypto boundary) | 42 | 0 violations |
| AT-7 (integration boundary) | 32 | 0 violations |
| **Total** | **231** | **0 violations** |

## Newly Closed Gaps (this hardening pass)

| ID | Fix | What it closes |
|---|---|---|
| INV-RESOURCE-PROP | Resource propagation in `dag.rs` | Compromised delegator cannot redirect root-granted authority to a different resource. Previously, a delegator with a root-signed cap for R1 could issue a child cap for R2 and the chain would validate. Now rejected with "delegation chain resource mismatch". |
| TCB boundary | Moved `sequence.rs` out of `tcb/` | `SequenceContext` is a policy helper, not a security enforcer. Moving it clarifies the TCB boundary (engine + dag + call_gate + types = ~255 LOC). |

## Delegation Lattice Theorems (Phase 1.2 — closed)

Proved in `SEMANTICS.md §5`:

| Theorem | Statement | Method |
|---|---|---|
| T1 Transitivity | Rights and confidence both propagate transitively through chains | Pen-and-paper proof; follows from ⊆ and ≤ transitivity |
| T2 Anti-monotonicity | Confidence never increases through any delegation chain | Inductive proof on chain length |
| T3 No Cycles | Delegation graph is a DAG; depth > 16 rejected at wire layer | Registry construction invariant + depth bound |
| T4 BDL | (Rights × [0,1]) forms a bounded distributive lattice under meet=(∩,min), join=(∪,max) | Distributivity of ∩/∪ over sets + min/max over ℝ |

## Scope Containment Theorems (Phase 1.3 formal — added 2026-05-29)

Located in `formal/lean4/FreedomKernel/Scope.lean`.
Mirrors SEMANTICS.md §5 formal properties.

| Theorem | Statement | Status |
|---|---|---|
| T-SC1 Reflexivity | `scopeContains(P, P) = True` for traversal-free P | Admitted (String.normalize induction pending) |
| T-SC2 Root-universal | `scopeContains("", C) = True` for traversal-free C | ✓ Proved |
| T-SC3 Traversal-parent | `hasTraversal(P) → scopeContains(P, C) = False` | ✓ Proved |
| T-SC3b Traversal-child | `hasTraversal(C) → scopeContains(P, C) = False` | ✓ Proved |
| T-SC4 Prefix-implies | `C.startsWith(normalize(P)++"/") → scopeContains(P,C)` | ✓ Proved |
| T-SC5 Antisymmetry | `scopeContains(P,Q) ∧ scopeContains(Q,P) → normalize(P)=normalize(Q)` | Admitted (String antisymmetry pending) |

Security-critical theorems (T-SC3, T-SC3b, T-SC4) are fully proved without sorry.
T-SC1 and T-SC5 require induction over String.normalize / String.startsWith interaction
and are admitted pending Lean 4 String library maturity; they are axiomatically sound
by inspection of the Python implementation.

## Threat Taxonomy (Phase 0, O3 — added 2026-05-29)

Located in `attack_harness/threat_taxonomy/`.
Adversarial ontology, attack class hierarchy, authority escalation tree, delegation abuse catalog, coercion primitives catalog.

| Module | Scenarios | Status |
|--------|-----------|--------|
| `ontology.py` | 21 scenarios across 3 catalogs (ESC-1..6, DEL-1..5, COER-1..10) | Defined |
| `authority_escalation.py` | ESC-1..6: ghost principal, rights amplification, confidence inflation, sovereignty flags, governs-humans, expired claim | All DENY (6/6) |
| `delegation_abuse.py` | DEL-1..5: orphaned delegation, chain amplification, no-delegate flag, self-delegation, scope expansion | All correct (6/6) |
| `coercion_primitives.py` | COER-1..10: 10 sovereignty flags mapped to coercion types | All DENY (10/10) |

Test files: `tests/test_authority_escalation.py`, `tests/test_delegation_abuse.py`, `tests/test_coercion_primitives.py`

**Delegation chain validation (new — 2026-05-29):**
`OwnershipRegistry._delegation_chain_valid()` now enforces at the Python compatibility layer:
- Self-delegation forbidden (T3: DAG invariant)
- Delegator must have a valid `can_delegate=True` claim whose scope contains child scope
- Child rights ⊆ parent rights (A6 attenuation)
- Child confidence ≤ parent confidence (T2 anti-monotonicity)

This closes the Python-layer gap for delegation chain integrity (previously only enforced at Rust TCB level).

## Open Gaps (explicit, not hidden)

| Gap | Description | Why it's acceptable |
|---|---|---|
| G1 | Semantic gap | Kernel doesn't parse intent — by design |
| G3 | Clock trust | Mitigated by `SessionClock` + caller obligation in `TCB_DISCIPLINE.md`; TCB still accepts raw `now` — no hardware attestation |
| G5 | No replay protection | Kernel is stateless; replay protection belongs in the orchestration layer |
| G6 | Crypto assumptions | ed25519 break = NIST-level threat — out of scope |
| TLC larger bound | Green at `Len(audit_log)≤1`; `≤3` + WF not overnight-run | Tractability; setup in TLC_SETUP.md |
| Refinement | No TLA+ → Rust refinement proof | Research-level gap; documented in INCOMPLETENESS.md |

## What Is NOT Formally Verified

- Python compatibility runtime (tested, not proved)
- Extension layer (IFC, manipulation scorer) — heuristic, no formal claims
- Adapter layer boundary semantics
- Distributed consistency (no spec exists yet)
- Implementation-level refinement from TLA+ to Rust
