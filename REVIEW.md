# Critical review of Sluicegate and the Theory of Liberty

Reviewed commit: `c731f31` (`main`), working tree clean, branch not switched. Date: 2026-11-29.
Evidence files are in `review-evidence/` (untracked, additive). No source file was changed.

How to read this: every finding has evidence (file:line, a command and its output, or a quote)
and a confidence mark: **Confirmed** (I ran it or read the exact lines), **Likely**
(consistent evidence, not reproduced), **Speculative**. Numbers are my own counts.

## 1. Summary

1. The v2 Rust TCB (`authgate-kernel/src/tcb/`, about 370 compiled code lines) is small, clean and well tested: 306 lib tests pass, and 7 of 7 single-check mutants are killed.
2. It is not what an integrator gets. The PyO3 module, the Docker HTTP API and the Python adapters all run the older v1 registry and flag verifier, with name-based identity (F-01).
3. Four attacks the author did not write succeed against the real `CallGate` (an omitted revocation, a relabelled `proof_hash`, an expired intermediate delegator, delegation without the DELEGATE right), so "zero open engineering gaps" is contradicted (F-02 to F-05).
4. The formal artifacts are real but about models, not this code: Lean builds from source with no `sorry`, and TLC reproduces 4,227 states, but 0 of the 23 Kani harnesses run against the v2 TCB and Kani is in no CI workflow (F-09).
5. The Theory of Liberty explains a naming layer and two rules (human root of authority, no emergency exceptions), not the engineering, which stands unchanged without it; the repo is already candid about this in `PHILOSOPHY/AXIOM_MAP.md`.

## 2. Phase 0: ground truth

### 2.1 Who integrates this (written before reading code)

A team shipping an agent platform whose agents call tools and MCP servers wants one checkpoint
in front of every call. It must refuse unless the agent holds a valid, narrowed, unexpired,
unrevoked grant for exactly that action, fail closed when anything is broken, and leave an audit
trail that says why. "Correct" for them means: no path from agent to effect that bypasses the
checkpoint, no delegation that exceeds its parent, a small stable integration surface, and honest
limits. Passing tests and proofs count only if they cover that surface.

### 2.2 Map (measured)

| Component | Language | Lines | Notes |
|---|---|---:|---|
| `authgate-kernel/` | Rust | 10,686 (40 files) | crate, `cdylib` + `rlib`; features `python` (default), `wasm`, `embedded`, `sandbox` |
| of which `tcb/` non-test code | Rust | 369 compiled + 39 in an uncompiled file | `engine` 69, `dag` 55, `types` 137, `consent` 88, `call_gate` 15, `mod` 5; `sequence.rs` 39 is not in `mod.rs` |
| of which `tcb/` tests | Rust | 3,478 | `tests.rs` 1,190, `hardening_tests` 541, `consent_redteam` 333, inline |
| v1 Rust (registry, entities, verifier, engine) | Rust | 1,421 | `registry` 500, `entities` 354, `verifier` 326, `engine` 241 |
| `authgate-kernel-cli`, `-go` | Rust, Go | 277, 165 | |
| `src/authgate/` | Python | 12,749 (74 files) | adapters, API, extensions, distributed, kernel mirror |
| `tests/` | Python | 16,784 (77 files) | 1,266 `def test_`, 13 `parametrize` |
| `attack_harness/`, `redteam/`, `examples/`, `benchmarks/` | Python, Rust | 4,850 / 552 / 2,687 / 553 | |
| `formal/` | Lean 4 / TLA+ / Rust | 1,697 (14 files) / 1,275 (4 files) / 232 | two TLA+ files are byte-identical |
| Root documents | Markdown | 47 files, 415,064 bytes | plus `docs/`, `PHILOSOPHY/`, `spec/`, `REVIEW_PACKET/` |

Entry points: Rust `tcb::call_gate::CallGate::execute` (the only public path to `engine::verify`,
which is `pub(crate)`); PyO3 module `authgate_kernel` (`lib.rs:95`); C ABI `ffi.rs`; HTTP API
`src/authgate/api/app.py`; wire schemas in `spec/`.

### 2.3 What I built and ran

| Check | Command | Result |
|---|---|---|
| Rust tests | `cargo test --lib --no-default-features` (1.96.0 GNU) | **306 passed, 0 failed** (319 `#[test]` attributes in `src/`; the rest are feature-gated) |
| Lean, `FreedomKernel` | `lake build`, then `lake env lean <module>` for all 8 modules, Lean 4.14.0 | **exit 0, no output** (built from source, not only cached) |
| Axiom guard | `lake env lean --run check_axioms.lean "" Chain Composition Scope TCB Temporal MultiAgent Incompleteness` | **136 theorems, 0 declared axioms, 0 violations** |
| TLC | `java -cp tla2tools.jar tlc2.TLC -config MC_AuthGateV3.cfg MC_AuthGateV3.tla` | **No error; 77,257 states generated, 4,227 distinct, depth 9, 3 s** |
| Mutation | 7 one-line mutants in a scratch copy | **7 of 7 killed** (`review-evidence/mutation_results.txt`) |
| Adversarial | 4 new tests, scratch crate against the real `CallGate` | **4 of 4 attacks succeed** (`review-evidence/adversarial_*`) |

**Unverified in this environment (do not read these as passing):** Python tests (the interpreter
launcher is broken, so 1,266 + 75 tests are unrun); Kani (not installed); the `Authgate` Lean
package (it requires a Mathlib clone, which I aborted); WASM sandbox, seccomp, Go binding,
benchmarks, the live demo. All claims that depend on these are marked unverified.

### 2.4 My counts

| Item | Count | Where |
|---|---:|---|
| Rust `#[test]` in `src/` | 319 (306 run) | `authgate-kernel/src` |
| proptest blocks | 1 | |
| Python `def test_` | 1,266 in `tests/`, 75 in `attack_harness/` and `redteam/` | unrun |
| Kani `#[kani::proof]` | 23 = 11 (`kani_proofs.rs`) + 5 (`tcb/sequence.rs`) + 7 (`formal/kani/*.rs`) | see F-09 |
| Lean theorem or lemma declarations | 83 by line grep (136 per the guard, which counts auxiliary names) | 14 files |
| Lean `sorry` / `admit` / `axiom` / `native_decide` | **0 / 0 / 0 / 0** as declarations (3 `sorry` and 2 `native_decide` hits are comments and the guard script) | `formal/lean4` |
| Lean `opaque` | 2 (`IsValidSig`, `RootKey`) | `Authgate/Core.lean:31`, `Invariants.lean:55` |
| TLA+ invariants in the cfg | 10 | `MC_AuthGateV3.cfg` |

### 2.5 I1 to I9: where each is enforced (`tcb/engine.rs`, `tcb/dag.rs`)

| # | Enforced at | Holds on every path into `verify()`? |
|---|---|---|
| I1 CanonicalBinding | `engine.rs:36` | Yes, first check |
| I2 IdentityBinding | `engine.rs:52` (filter `subject_id == actor_id`) | Yes |
| I3 ExpiryGate | `engine.rs:61` | **Leaf only**; intermediates never checked (F-04) |
| I4 EpochSafety | `engine.rs:69` | Yes, but `min_epoch` is read from the action (F-02) |
| I5 ResourceBinding | `engine.rs:56`, `dag.rs` resource propagation | Yes |
| I6 Attenuation | `dag.rs` `validate_chain` (rights subset) | Yes; DELEGATE right not required (F-05) |
| I7 ChainEpoch | `dag.rs` `validate_chain` | Yes |
| I8 ChainComplete | `dag.rs` parent lookup by stored `proof_hash` | Trusts an unsigned field (F-03) |
| I9 RevocationSafety | `engine.rs:95-104` | **Only if the caller supplies the revocation** (F-02) |

## 3. Real strengths

- **The TCB is small and disciplined.** 369 compiled code lines; `#![forbid(unsafe_code)]` in `engine.rs`, `dag.rs`, `consent.rs` and `call_gate.rs` (`types.rs` declares none but contains no `unsafe`); zero `unwrap`, `expect`, `panic!` in non-test `tcb/`, `wire.rs`, `verifier.rs`, `crypto.rs` (my grep). `engine::verify` is `pub(crate)`, so bypassing `CallGate` is a compile error (`call_gate.rs` header).
- **The tests guard the checks.** All 7 mutants were killed, with 2 to 11 failing tests each. (My first run reported all survived; that was a counting bug on Windows line endings, fixed and re-run.)
- **The Lean work is honest and checkable.** It builds from source with no `sorry`. An earlier vacuous axiom (`sig_euf_cma ... : True`) was removed and the removal is documented (`Authgate/Proofs.lean:56-57`), and `check_axioms.lean` exists specifically to catch that class of cheat.
- **The documents state their own limits.** `ASSUMPTIONS.md:16` (Ed25519 assumed), `:64` (Kani is bounded, Parno distinction), `:65` and `:67` (Verus and Iris not started), `NON_GOALS.md`, `PHILOSOPHY/AXIOM_MAP.md` ("proves 'if you label an action coercive, it is blocked'. It does not decide 'is this action coercive?'").
- **TLC is reproducible.** I got exactly the 4,227 distinct states the docs quote.

## 4. Findings

| ID | Severity | Area | Finding | Evidence | Confidence |
|---|---|---|---|---|---|
| F-01 | **Critical** | Integration | The cryptographic v2 `CallGate`, which carries the security claims, is not reachable from the Python module, the Docker API or the adapters. They use the v1 registry verifier with name-based identity. | `lib.rs:95-108` exports only `FreedomVerifier`, `OwnershipRegistry`, `Entity`, `Action`, `verify_json` (no `CallGate`); `tcb/mod.rs:1-3` declares registry and verifier untrusted; `src/authgate/api/app.py:33` imports `ExtendedFreedomVerifier`; `CallGate` is referenced outside `tcb/` only in `sandbox.rs` (optional feature); `FINDINGS.md:19` C-1 "identity is a string" | Confirmed |
| F-02 | High | I9, I4 | Revocations and `min_epoch` come from the untrusted action. A root-signed revocation that the caller leaves out has no effect, so a revoked capability still permits. | `engine.rs:95-104` reads `action.revocation_proofs`; `:69` reads `action.min_epoch`. Test ADV-1: `Permit` | Confirmed (ran) |
| F-03 | High | I8, I9 | `proof_hash` is not covered by the signature (`types.rs` `signing_message`) and is never recomputed. Relabelling it dodges a bundled, valid revocation, and a different root-signed grant for the same subject can stand in for a named parent. | `types.rs` `signing_message` omits `proof_hash`; `dag.rs` `find(|p| p.proof_hash == *parent_hash)`; `engine.rs:100`. Test ADV-2: `Permit` | Confirmed (ran) |
| F-04 | High | I3 | Only the leaf's expiry is checked; an expired intermediate delegator still authorises a live leaf. | `engine.rs:61` leaf only; no expiry in `dag.rs`. Test ADV-3: `Permit` | Confirmed (ran) |
| F-05 | Medium | I6 | `RIGHT_DELEGATE` exists but is never required, so a delegator whose own grant lacks it can delegate. | `types.rs:19` defined, no use in `dag.rs`. Test ADV-4: `Permit` | Confirmed (ran) |
| F-06 | Medium | Crypto | All TCB signature checks use the non-strict `verify`, which accepts malleable encodings and small-order keys. | `engine.rs:134`, `dag.rs:62` and `:71`, `consent.rs:154`; `verify_strict` appears once in the crate, at `crypto.rs:125`, where the result is discarded (`let _ = ...`) inside a `#[allow(dead_code)]` function that instead compares against a re-signature made with the process key (v1 result signing, outside the TCB) | Confirmed |
| F-07 | Medium | Replay | `nonce` and `timestamp` are never read by `verify()`; they are only hashed into the binding. The doc comment says the nonce "prevents replay of a prior Permit result". There is no spent-set. | `types.rs:149-152`, `:177`; no use in `engine.rs:28-130` | Confirmed |
| F-08 | Medium | Consent | Consent is checked only if the adapter sets `requires_consent`, so a lying adapter skips it. | `engine.rs:106-113` ("adapter-set (untrusted ...)") | Confirmed |
| F-09 | High | Formal | The formal artifacts do not touch the v2 TCB code. Kani: 11 harnesses call v1 `engine::verify(&registry, ...)`; 5 live in `tcb/sequence.rs`, which `tcb/mod.rs` does not compile; 7 are in `formal/kani/` with no `Cargo.toml`; no workflow mentions Kani. Lean models are hand copies (`Chain.lean` over `BitVec 64` nodes); `TCB.lean` models the v1 engine that `tcb/mod.rs` declares untrusted; `Composition.lean` models `compose.py` from decision-os-min, which is not in this repo. | `kani_proofs.rs:92-171`; `tcb/mod.rs`; `ls formal/kani`; 0 workflow lines match `kani`; `Composition.lean:1-8` | Confirmed (Kani results themselves unverified: not installed) |
| F-10 | Medium | TLA+ | The model diverges from the code: revocation is a global accumulator (`revoked_set_var`) and `min_epoch = global_epoch` ("caller must use the current epoch"), so it cannot see F-02 or F-03. It is tiny (4 actors, 1 resource, 5 hashes, depth 2, epoch up to 2) and `MCConstraint == Len(audit_log) <= 1`, while the cfg comment says 3. | `AuthGateV3.tla:141`, `:267`; `MC_AuthGateV3.tla:46-52`, `:279`; cfg comment | Confirmed |
| F-11 | Medium | Theory to code | A4 and A5 (coercion, deception) are caller-set boolean flags; the Lean theorems prove "flag set implies blocked" (`by simp`), which holds by definition of the check. Nothing derives the flag from the action. | `TCB.lean` `forbidden_flags_always_block`; `AXIOM_MAP.md` itself says so | Confirmed |
| F-12 | Medium | Integration | The Python layer silently falls back to the Python mirror when the Rust extension is missing (`_BACKEND = "python"`); the only signal is `health_check()` returning `degraded`. | `src/authgate/kernel/__init__.py:19-52`, `__init__.py:70-98` | Confirmed |
| F-13 | Low | Docs | Numbers disagree and none matches my count: `STATUS.md:159` says 1,155 tests; I count 306 Rust passing, 1,341 Python test functions (unrun). `STATUS.md:94` says "zero open engineering gaps". | see Section 5 | Confirmed |
| F-14 | Low | Docs | Axiom labels A4 to A7 mean different things in `Theory_to_Engineering_Plan` (A4 coerces, A5 deceives, A6 sovereignty, A7 compass) and in `PHILOSOPHY/AXIOM_MAP.md` (A4 machine has an owner, A5/A7 delegation, A6 no machine governs a human). | the two documents | Confirmed |
| F-15 | Low | Docs | `AXIOM_MAP.md` is stale in the cautious direction: it calls `machine_cannot_govern_human` a `True := trivial` stub, but `TCB.lean` now states a real implication. | `AXIOM_MAP.md` vs `TCB.lean` | Confirmed |
| F-16 | Low | Branches | `nazariye-azadi` is not engineering-identical to `main`: 178 files differ, +4,043 / -13,657. | `git diff --stat origin/main origin/nazariye-azadi` | Confirmed |
| F-17 | Low | Hygiene | `AuthGateV3.tla` and `authgate_v3.tla` are byte-identical (same SHA-256); `research/` is empty; `ffi.rs` has 4 `unsafe` outside the TCB. | file hashes; directory listing; grep | Confirmed |
| F-18 | Low | Crypto | `crypto.rs::verify_signature` looks like a verifier but ignores `verify_strict` and returns equality with a signature re-made by the process key, so it only recognises this process's own signatures. It is dead code, which limits the harm. | `crypto.rs:96-127` | Confirmed |

### 4.1 Self-authored evaluation: three cases the author did not write (plus one)

All four are in `review-evidence/adversarial_tests.rs` and pass as "attack worked" at `c731f31`. The
control test (a valid capability permits; a bundled revocation denies) passes, so the test setup is
sound.

1. **ADV-1** root-signed revocation exists, caller omits it: `Permit`.
2. **ADV-2** revocation bundled, but the unsigned `proof_hash` of the capability is relabelled: `Permit`.
3. **ADV-3** expired intermediate delegator, live leaf: `Permit`.
4. **ADV-4** parent grant lacks `RIGHT_DELEGATE`, child still verifies: `Permit`.

### 4.2 Other Phase 3 questions

- **Veto-only composition.** There is no evaluator slot in the v2 TCB at all; the veto lattice lives in decision-os-min (`compose.py`) and `Composition.lean` models that. Whether an evaluator error can turn DENY into PERMIT cannot be answered from this repo. The Lean theorem `non_amplification` (`Composition.lean`) is a real statement about the model; the Python defences (sanitize, canonical strings, timeouts) are tested, not proved, as its own header says.
- **Lean connected to Rust?** No. There is no extraction, refinement or differential test on `main`. The owner's lab repo has a differential test against the real `validate_chain` (about 180k cases) and Verus/Aeneas experiments, but none is in this repository.
- **Crypto.** Ed25519 and SHA-256 are library calls (`ed25519-dalek`, `sha2`). Unforgeability is assumed, not modelled (`ASSUMPTIONS.md:16`). Non-strict verification is unchecked (F-06).
- **Panics on untrusted input.** None found in non-test `tcb/` and `wire.rs`. Not fuzzed here.
- **Mutation testing.** Done (Section 2.3). Tests do guard behaviour. Test duplication and parametrize inflation (13 uses) were not assessed because the Python suite could not run.

## 5. Claims versus evidence

| Claim (source) | Real status | Evidence |
|---|---|---|
| "The Rust path that enforces decisions is a few hundred lines with `#![forbid(unsafe_code)]`" (`README.md`) | **Tested / true** for `tcb/`; the crate as a whole is not `forbid` (`ffi.rs` has 4 `unsafe`) | 369 compiled lines; `engine.rs:1` etc. |
| "The nine invariants the gate enforces on every call" (`README.md`) | **Stronger than the evidence.** I3 is leaf-only; I9 depends on the caller | F-02, F-03, F-04, ADV-1..3 |
| "Rust (this is the part that carries the security claims)" next to Docker quick start (`README.md`) | **Contradicted by wiring**: the Docker API and PyO3 use v1 | F-01 |
| "zero open engineering gaps" (`STATUS.md:94`) | **Contradicted** | F-02 to F-08 |
| Attenuation proved in Lean (`SECURITY.md:28`) | **Proven about a model**; builds here; not connected to the Rust | Lean run; F-09 |
| "TLC VERIFIED ... 4227 distinct states, no error" (`ASSUMPTIONS.md:62`) | **Bounded-checked, reproduced**; model diverges (F-10); cfg comment says `Len <= 3`, constraint says `<= 1` | my TLC run |
| Kani harnesses on the Rust TCB (`ASSUMPTIONS.md:64`) | **Asserted only here**: none targets v2; Kani not in CI; not installed here | F-09 |
| "1155 tests passing" (`STATUS.md:159`) | **Unverified / inconsistent** | 306 Rust run; Python unrun |
| "Random nonce: prevents replay of a prior Permit result" (`types.rs:149`) | **Contradicted** | F-07 |
| `machine_cannot_govern_human` is a stub (`AXIOM_MAP.md`) | **Understated** | F-15 |
| "Lean 4: no `sorry`" (`STATUS.md:105`) | **Proven** (0 declarations; guard passes) | Section 2.3 |
| Verus and Iris "NOT STARTED" (`ASSUMPTIONS.md:65,67`) | **Stale** (lab repo has Verus and Iris models); conservative | lab repo |

**Expert points already reflected in the repo:** Parno (bounded versus unbounded, `ASSUMPTIONS.md:64`);
Jung and Heljanko (posed as review questions in `REVIEW_PACKET.md:30-31`, not answered); Verus and Iris (listed as not started).
**Not reflected:** Schneider. There is no statement that a deny-only enforcer can only enforce safety
properties, and no "authority-bounding plus policies reduced to predicates" scope sentence (0 grep
hits for Schneider or the term). `NON_GOALS.md` is close but does not say this. The target theorem
(robust safety, contextual refinement) has 0 hits, which is correct because it is a goal; it should
be stated as one.

## 6. Theory of Liberty critique

Sources read: the book's formal clauses (about pp. 1133 to 1147 of the extracted text of
`Theory of Liberty-Religion-Iran.pdf`), `Theory_to_Engineering_Plan.md`, `SPEC-v2-invariants.md`, and the repo's
`PHILOSOPHY/` files. On a later pass I read **all 1,163 pages** of the book in sequence (page-by-page notes in
`review-evidence/book_reading_notes.md`). I did not judge Islamic theology or economic policy on their merits; I assessed the
logic, checkable facts, internal consistency and the machine-governance parts.
The full argument-by-argument critique, with page citations, is in `THEORY_REVIEW.md` (updated after the full read: new
Sections 4.10 to 4.17, 5.2 points 8 to 12, 7a); this section is the summary.

**Steelman.** The theory's best version is a design rule for delegated machine agency: a machine
holds only rights delegated by an identifiable human owner, no machine may gain sovereignty over
a person, necessity may narrow choices but never suspend rights ("no emergency exceptions"), and
semantic judgments (coercion, deception) may restrict but never grant. That is a coherent and
useful discipline for agent authority.

**Clarity and consistency.** The clauses (`owns`, `delegated`, `explicit_consent`, `forbidden(...)`,
`moves_toward_final_order`) are stated in Prolog style with undefined primitives (`coerces`,
`deceives`, `increases_machine_sovereignty`). Consistency is shown only at the level of the
decidable subset (F-11). A7 (the compass) is an optimisation target with no defined metric in the
book; the repo implements an advisory score only. Labels are inconsistent across documents (F-14).

**Hidden premises and is-to-ought.** The ought is carried by A1 (a human principal is the root of
all authority, in the book grounded theologically as "owned by God"). The repo makes this honest: the
engineering treats the root key as a parameter, and `GOD_HUMAN_BOUNDARY.md` says no formal system can
prove it. The jump from "owns" to "may not be overridden even in an emergency" is asserted, not argued.

**Which liberty.** Mostly negative liberty by property (Lockean and Nozickian), with a
non-domination clause (machines may not dominate persons) closer to Pettit, and a teleological
overlay (A7, movement toward universal non-violation of property rights) that is not negative at all.
Berlin's distinction is not engaged. Raz's point that autonomy needs adequate options is not
addressed.

**Original versus restatement.** *Corrected after a second, longer reading (see `THEORY_REVIEW.md`).*
Distinctive in the book: the explicit rejection of emergency suspension applied to machine agents
(p.1135), the owner-rooted scope rule `MachineScope(m) ⊆ PropertyScope(owner)` with explicit delegation
(p.1131), and presenting the programme as an executable specification. The "legitimacy may only veto,
authority alone grants" split, which an earlier draft of this review credited to the theory, is **not in
the book**: there `permissible(A)` is just `not(forbidden(A))` plus conditions (pp.1145 to 1146). It comes
from the engineering (`SPEC-v2-invariants`, FDK `PRINCIPLE.md`). Restatement: capability attenuation
(Dennis and Van Horn, Miller's object capabilities, Macaroons, Biscuit), least privilege (Saltzer and
Schroeder), epoch-style revocation (common in token systems), and property-as-liberty (Locke, Rothbard).

**Trace to code (this repo, v2 TCB).**

| Axiom (plan numbering) | Status | Evidence |
|---|---|---|
| A1 owns, human root | **Partly** | root key is a parameter (`engine.rs:28-31`); ownership registry exists only in v1/Python |
| A2 delegated machine rights | **Implemented, with gaps** | `dag.rs`; Lean `Chain.walk_rights`; F-03 to F-05 |
| A3 explicit consent | **Partly** | `tcb/consent.rs` (88 lines), but only if the adapter sets `requires_consent` (F-08) |
| A4 no coercion, A5 no deception | **Decorative at the TCB level** | caller-set booleans; Python heuristics outside the TCB (F-11) |
| A6 no machine sovereignty | **Partly** | boolean flag plus v1 ownership checks; no v2 TCB check |
| A7 compass | **Decorative / advisory** | `compass/` annotates, never denies; `tcb/mod.rs` says NOT in TCB |

**Does the theory explain the design?** For the v2 TCB, no: signed capability chains, attenuation,
epochs and a binding hash would be the same engineering without it. What the theory adds is a
vocabulary and two rules. Say so plainly in the README.

**Strongest objection a philosopher would raise.** A property-rights foundation presupposes a just
initial distribution; it cannot say what to do when the owner is the wrongdoer or when "no emergency
exceptions" forbids the only action that prevents catastrophe to others. In deployment the
human root can instruct the machine to harm third parties and the system would faithfully obey.

**Strongest reply the theory can make.** The system is not a complete ethics; it bounds machine
authority to what some accountable human delegated, which is what an operator needs, and it
routes the hard semantic cases to human escalation. That reply is sound for the authority layer and
is exactly why the theory should be presented as the normative top layer, not as security evidence.

## 7. Over-engineering, ordered by value of removal

Verification artifacts and security checks are not on this list unless removing them keeps every
invariant and user need intact.

| # | What (file) | Cost | Protects | Proposed change | Risk |
|---|---|---|---|---|---|
| 1 | **Two kernels under one name**: v1 registry, entities, verifier, engine (1,421 Rust lines) plus the Python mirror, versus the v2 TCB | cognitive load, and it caused F-01 | name-based ownership checks for the Python API | choose one supported kernel; route the API and PyO3 to v2 or label v1 "unverified identity" | Medium: API changes |
| 2 | **47 root Markdown files, 415 KB**, against a 369-line core (`MASTER_PLAN`, `INFRASTRUCTURE_PLAN`, `DEPLOYMENT_READINESS`, `INDUSTRY_READINESS`, `DEATH_SCENARIOS`, `TEAM`, `FIRST_ADOPTER`, `REAL_AGENT_TEST`, ...) | readers cannot find the three documents that matter; counts drift (F-13) | nothing in the invariants | keep `README`, `SECURITY`, `ASSUMPTIONS`, `TCB`, `THREAT_MODEL`, `NON_GOALS`, `SEMANTICS`; archive the rest | Low |
| 3 | **Dead or unwired verification files**: `tcb/sequence.rs` (181, uncompiled), `kani_proofs.rs` (250, targets v1), `formal/kani/` (232, no crate), duplicate `authgate_v3.tla`, empty `research/` | 660+ lines that look like evidence and are not | nothing today | delete duplicates; wire the Kani files into the v2 crate and CI or stop citing them | Low |
| 4 | **Non-TCB Rust heuristics**: `semantic_gate` 345 + 202, `goal_tree` 239, `planner` 307, `multi_agent` 310, `compass/` 551, `authority_graph` 314 (about 2,270) | maintenance, attack surface in a crate named "kernel" | none of I1 to I9 | move to a `research` branch | Low |
| 5 | **Python extension sprawl** (10.7k lines): `distributed/` (354 + 229), `policy_dsl` 330, `consent_semantics` 237, `inalienable` 239, `multi_agent_coordinator` 253, adapters for five frameworks | most of the code that integrators touch is unverified | adapters and API are the product surface | keep API and the adapters that have a user; archive the rest | Medium |
| 6 | **One-implementation bindings**: Go (165), CLI (277), `wasm.rs` (53), `ffi.rs` (108, 4 `unsafe`), `site/` (869) | each needs its own CI and docs | none unless used | keep only those with a named user | Low |
| 7 | **Home-made proof format** (binary signing message, custom schemas) where Macaroons, Biscuit or AuthZEN exist | about 140 lines of types; interoperability cost | the invariants as written | keep for now; publish test vectors; adopt Biscuit only if integrators ask | Low |
| 8 | Test inflation | not assessed: Python suite not run; 13 `parametrize` uses | n/a | run the suite and check duplicates before claiming a count | n/a |

## 8. The full Rust rewrite

Evaluated against what I found, using the current state of `Aliipou/decision-os` (measured on
2026-11-29: 14 crates, 16,648 code lines, 629 passing tests, 64 Lean theorems).

**Right in direction.** Most of F-02 to F-07 and F-09 are not patchable in the current structure
and are closed by the rewrite's design: a trusted revocation source, kernel-computed capability ids,
expiry on every link, DELEGATE on every parent, `verify_strict`, one canonical wire format, per-input
verdict lattice, and Lean models that follow the Rust checks in order with Kani on the pure functions.
One language for the trusted path removes the v1/v2 split that caused F-01.

**But it repeats the sprawl.** The rewrite's trusted core is 1,514 code lines against a stated budget
of 1,500, and 11 of its 14 crates are product layers (installer, dashboard, model gateway, policy)
reproducing Python behaviour byte for byte. Those crates are the same kind of non-TCB code as items
4 to 6 above, at a larger size.

**Smallest version that gets the benefit.** Keep the Rust core as three crates plus stores and audit:
`dos-core` (canonical form, signature, verdict), `dos-authority` (capabilities, attenuation),
`dos-pep` (verify, bind, expire, spend once, audit), plus `dos-store` and `dos-audit`. About 3,500
code lines. Add one MCP gateway. Keep Python only as the oracle. Pause `dos-install`, `dos-ui`,
`dos-llm` and the byte-exact Python quirks until a user asks for them. Do not claim the Lean models
verify the code until a refinement step exists (differential test first, then Aeneas to Lean).

**Verdict:** proceed, with the scope cut. The rewrite is the correct fix for the findings; its risk
is the same as the original's: more code around the core than in it.

## 9. Prioritised actions

**This week**
1. Decide which kernel is supported. Until the Python API and PyO3 route to v2, say in the README that they use name-based identity (F-01, F-12).
2. Fix or explicitly disclaim F-02 to F-05, F-06, F-07: trusted revocation source and epoch, recompute `proof_hash`, check expiry on every link, require DELEGATE, use `verify_strict`, enforce nonce or document it as unused. The rewrite already implements these; port the decisions, not the code.
3. Correct the claims in Section 5 (including downward): "every call" and "zero open gaps", the Docker line, test counts, the `nonce` comment, the stale `AXIOM_MAP` row.
4. Add the Schneider scope sentence and state the target theorem as a goal.

**This month**
5. Wire Kani into CI against the v2 TCB or remove the citations; delete dead files (item 3).
6. Add a differential test between the Lean `walk` model and `validate_chain` (the lab repo has one), then pilot Aeneas to Lean on the pure helpers.
7. Cut the Markdown set and the non-TCB modules (items 2 and 4).
8. Decide the rewrite scope per Section 8.

**Stop doing**
- Adding new heuristic modules and new status documents.
- Quoting counts (tests, theorems, harnesses) without a command that reproduces them.
- Presenting theological and philosophical framing in the same place as security claims.

## 10. Proposed Phase 5 (not started; waiting for your approval)

Branch `review/simplify`, one finding per commit with its ID. Candidate commits, smallest first:
F-17 (duplicate TLA+ file), F-15 and F-13 (documents), F-14 (axiom labels), item 2 (archive documents),
item 3 (dead files). No code that guards an invariant would be touched. F-02 to F-07 change behaviour
and need your explicit decision per item. The full test and proof suite will run before and after
each commit.
