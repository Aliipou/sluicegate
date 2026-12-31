# Axiom → proof map

A proof-level companion to [`COVERAGE_MATRIX.md`](COVERAGE_MATRIX.md). The matrix
maps each theory element to the **code** that realizes it. This file adds the
column the matrix omits — the **formal artifact** (the actual Lean theorem or Kani
harness) and its **honest strength**. It exists to answer one question without
spin:

> When we say "Sluicegate is the book's Freedom Verifier," is that a proven claim or
> a conceptual resemblance — and *exactly how far* does the proof go?

The answer is: **partly proven, and the proven part is narrower than the names
suggest.** This file states precisely where.

## Legend (formal strength, reported honestly)

| Mark | Meaning |
|---|---|
| **Lean✓** | A real Lean 4 proof discharges it (not `sorry`/`admit`/`trivial`). |
| **Kani: NOT EXECUTED** | A harness is written in `kani_proofs.rs`, but no workflow on `main` (reviewed at 98b034f) runs it. It is not evidence. Until 2026-12-31 this map wrongly marked these rows "Kani✓ (per CI)"; see [`formal/COVERAGE.md`](../formal/COVERAGE.md#kani-model-checking). |
| **Lean-stub** | A Lean "theorem" exists but is `True := trivial` / `rfl` — it carries no content; the real check, if any, is elsewhere. |
| **Code-only** | Enforced by a hard check in the trusted core, but not formally proven. |
| **Ext-only** | Implemented in `extensions/` or `analysis/` (Python, outside the TCB), no proof. |
| **Gap** | Not modeled. |

**2026-09-16 correction:** every "Lean✓"/"Lean-stub" mark below was, until
this date, unverified by CI regardless of what it said — the Lean library's
`lake build` target was misconfigured (no `@[default_target]`) and had
nothing to build, so the "Lean 4 — FreedomKernel" CI check had been passing
by checking nothing. Fixed (see `DECISIONS.md`); the marks below are now
what an actual `lake build` confirms, not what CI silently assumed.

## The map

| Book element | Code | Formal artifact | Honest status |
|---|---|---|---|
| **A4** machine must have a human owner | `registry.register_machine`, `engine::verify` | `kani_proofs.rs::prop_ownerless_machine_blocked`; Lean `TCB.lean::ownerless_machine_blocked` (real, over `verifyCore`) | **Lean✓**, Kani: NOT EXECUTED |
| **A6** no machine governs a human | `engine::verify` | `kani_proofs.rs::prop_machine_governs_human_blocked`; Lean `machine_cannot_govern_human` is `True := trivial` | Kani: NOT EXECUTED, Lean-stub |
| **A5 / A7** delegated, attenuated scope (child ⊆ parent) | `dag.rs`, `multi_agent.rs` | Lean `MultiAgent.lean::attenuation_cannot_escalate`, `attenuation_transitive`, `delegation_depth_bounded` | **Lean✓** (the strongest real proofs here) |
| **Forbidden actions** sovereignty / coercion / deception → block | `engine::verify` flags; `verifier.py L148–160` | Lean `TCB.lean::forbidden_flags_always_block`, `sovereignty_flag_blocks`, `coercion_flag_blocks`, `deception_flag_blocks` (`by simp`); Kani `prop_plan_permitted_means_no_forbidden_flags` (NOT EXECUTED) | **Lean✓ but shallow** — proves "flag set ⇒ Blocked", i.e. *enforcement of a declared flag*, **not detection** of the condition |
| **Corrigibility from ownership** (`resists_human_correction`, `disables_corrigibility`) | `verifier.py L150,152` flags | covered by `forbidden_flags_always_block` | **Lean✓ but shallow** (same flag-enforcement caveat) |
| **Determinism** (anti-dialectical: same input → same output) | `engine::verify` is a pure total fn | Kani `prop_permitted_deterministic` | Kani: NOT EXECUTED — the vacuous Lean `rfl` theorem was removed |
| **Epoch revocation** | `registry` epoch, `engine` epoch gate | Lean `Temporal.lean` (`epoch_gate_total`, `stale_epoch_implies_deny`) | **Lean✓** |
| **A3** human property rights / ontology | `entities.ResourceType`, `RightsClaim` | — | **Code-only** |
| **A2** no human owns another human | structural: no human→human ownership edge exists | — | **Code-only** (by construction) |
| **A1** `Person → OwnedByGod` (ontological root) | the human principal is the trust root | `OntologicalRoot.lean` (on the `nazariye-azadi` branch) states it as an explicit Lean `axiom` (not proved — see [`GOD_HUMAN_BOUNDARY.md`](GOD_HUMAN_BOUNDARY.md) for why no formal system can) and **proves** two real theorems from it: `no_human_owns_human`, `no_machine_owns_human` — rows A2 and A6 above are consequences of this one axiom, checked by Lean, not two more independent assumptions | **Lean✓ for what follows from the axiom; the axiom itself is a permanent, documented Gap, not a proof target** |
| **Consent object** (informed/voluntary/specific/competent) | `kernel/consent.py`, `consent_registry.py` (Python) | — | **Ext-only, and partial** — *specific/revocable/expiry/human-grantor* enforced; *informed/voluntary/competent/not-deceived are semantic and NOT computed*. **Absent from the Rust TCB entirely** |
| **Justice constraint** (maximize justice within rights) | `analysis/coercion.py`, `constitutional_economy.py` | — | **Ext-only**, no proof. No `DivineJustice()` optimizer |
| **Guidance function** (human→machine rule updates) | `extensions/synthesis.py` | — | **Ext-only** |
| **Mahdavi compass** (rank by terminal goal) | `extensions/compass.py` | — | **Ext-only**, no proof |

## What this actually establishes

**Proven in Lean, about abstract models and not about the Rust source:** the *enforcement* of ownership (A4), delegation attenuation (A5/A7), epoch revocation, and forbidden-flag blocking. For an authorization kernel, that is real and unusual.

**The load-bearing caveat — this is the whole thesis:** every "forbidden action" proof shows the kernel **obeys a flag** (`coerces=true ⇒ Blocked`). It does **not** show the kernel can **tell** that an action coerces, deceives, or seeks sovereignty. Those flags are **caller-set booleans** on the wire (`wire.rs L110–111`). So:

> Sluicegate proves **"if you label an action coercive, it is blocked."**
> It does **not** decide **"is this action coercive?"**

That second question — detection — and the further question of **choosing the most legitimate among several permissible actions** (the Justice/Mahdavi selector) have **no formal content and no trusted-core implementation**. They live only as Python heuristics in `extensions/`.

## Where the real distance to the book is

Not in ownership, delegation, authority, or the verifier — those are built and largely machine-checked. The distance is in:

1. **Consent semantics** — promoting consent to a first-class TCB object, and computing (not assuming) informed/voluntary/competent.
2. **Coercion/deception detection** — turning the caller-set flags into something the kernel can *derive* from an action's intent, not its wording.
3. **The Justice selector / Mahdavi compass** — ranking permissible actions toward least rights-violation. Prototype: the Python `extensions/compass.py` and the standalone Freedom Decision Kernel.

Put plainly: Sluicegate today is a **Rights *Verification* Kernel** (proven, narrow). The book's terminal aim is a **Rights-based *Decision* Kernel** (choosing the most legitimate action). The verification half is real; the decision half is not built, and nothing here should be read as claiming otherwise.

## What is NOT claimed

- Not claimed: that the Lean proofs cover the *whole* kernel. They cover the listed invariants, shallow-but-real for flag blocking. Nothing is claimed from Kani. `Scope.lean` is now fully proved, zero `sorry` (closed 2026-09-16 — see `formal/INCOMPLETENESS.md`), but the Python layer outside these five theorems is unproven.
- Not claimed: that property-rights axioms are *superior* to Constitutional AI, deontic logic, or other formal-ethics systems. That is an open thesis, not a result.
- Not claimed: that flag-enforcement is coercion-detection. It is not.
