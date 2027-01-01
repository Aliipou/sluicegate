# Sluicegate

**A small, deterministic gate that decides whether an action is covered by a valid, signed capability.**

Sluicegate is the authority kernel of a security infrastructure for AI agents. Give it an action and a set of signed proofs. It returns `Permit` or `Deny`. Same inputs, same answer. No LLM calls, no scores, no network. Delegation can only narrow rights, never widen them, and one epoch bump revokes a whole cohort.

**How it fits the stack:** Freedom Theory → [FDK](https://github.com/Aliipou/freedom-decision-kernel) (legitimacy) → **Sluicegate (authority kernel)** → [Decision OS](https://github.com/Aliipou/decision-os) (signed decisions, PEP, gateway) → audit. The [Theory of Freedom](https://github.com/Aliipou/freedom-theory) is by **Mohammad Ali Jannat Khah Doust** (CC BY 4.0). The software is engineered by Ali Pourrahim.

[![CI](https://github.com/Aliipou/sluicegate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Aliipou/sluicegate/actions)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[Live demo](https://authgate-hub.vercel.app) runs the compiled kernel in your browser.

## The problem

An agent, planner or service can ask to read a file, call an API or move money faster than a human can review. Most systems treat "it asked" as permission. Prompt tricks, framework bugs or a compromised sub-agent can then invent authority.

Sluicegate puts one check in front of the action:

```text
decision-maker  ->  Sluicegate (verify proof)  ->  tool / IO
                          |
                          +-- Deny: logged, action does not run
```

The check is one question: *does this actor hold a valid, signed, non-revoked capability for this resource and these rights?* If not, nothing runs.

## What it gives you

| Feature | In practice |
|---|---|
| Signed capability chains | Ed25519 proofs. Identity is bound as `subject_id = SHA-256(pubkey)`. |
| Attenuation | A delegated capability can only carry a subset of its parent's rights, never more. |
| Epoch revocation | Raise `min_epoch` to invalidate a whole cohort in one step. No denylist to maintain. |
| Deterministic decisions | Same action, same trust root, same time gives the same result. |
| Tamper-evident audit | Every decision goes into a SHA-256 hash-chained log. |
| Small trusted core | The Rust path that enforces decisions is a few hundred lines with `#![forbid(unsafe_code)]`. |
| JSON wire contract | Integrate through schemas, not a framework. |

Wire schemas: [`spec/canonical_action.schema.json`](spec/canonical_action.schema.json) (what you submit), [`spec/gate_result.schema.json`](spec/gate_result.schema.json) (what you get back), [`spec/audit_entry.schema.json`](spec/audit_entry.schema.json) (what is logged).

## How a decision is made

```text
Human principal (trust root)
   signs capability chains, sets min_epoch
        |
        v
CanonicalAction: actor, resource, rights, proofs, nonce, binding_hash
        |
        v
CallGate checks, in order:
   binding -> identity -> expiry -> epoch -> resource -> attenuation -> revocation
        |
        v
Permit | Deny { reason }   ->   hash-chained audit log
```

The nine invariants the gate enforces on every call:

| # | Name | Meaning |
|---|---|---|
| I1 | CanonicalBinding | `binding_hash` equals the SHA-256 of the other fields |
| I2 | IdentityBinding | the capability's subject matches the actor |
| I3 | ExpiryGate | the capability has not expired |
| I4 | EpochSafety | the leaf epoch is at least `min_epoch` |
| I5 | ResourceBinding | the capability's resource matches the action's |
| I6 | Attenuation | child rights are a subset of parent rights at every hop |
| I7 | ChainEpoch | intermediate nodes also meet the epoch |
| I8 | ChainComplete | every delegated capability in a Permit has a valid parent in the bundle |
| I9 | RevocationSafety | only root-signed revocations change a decision |

## Quick start

**Docker verifier API** (details in [INFRA.md](INFRA.md)):

```bash
cp .env.example .env   # set AUTHGATE_ADMIN_TOKEN
docker compose up --build -d
curl -s localhost:8000/readyz
```

**Rust** (this is the part that carries the security claims):

```rust
use authgate_kernel::tcb::{call_gate::{CallGate, TrustedState}, types::{CanonicalAction, Decision}};

// Protocol v2: the epoch floor and the revocation list come from the host, not the action.
let gate = CallGate::new(root_verifying_key, TrustedState::new(current_min_epoch));
let mut action = build_canonical_action(/* ... */);
action.binding_hash = action.compute_hash();

match gate.execute(&action, unix_now()) {
    Decision::Permit => execute_action(),
    Decision::Deny { reason } => reject(reason),
}
```

**Python** is a compatibility runtime and can be bypassed. Do not use it as the security boundary.

```python
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier

registry = OwnershipRegistry()
alice = Entity("alice", AgentType.HUMAN)
bot = Entity("analyst-bot", AgentType.MACHINE)
data = Resource("sales-data", ResourceType.DATASET, scope="/data/sales/")

registry.register_machine(bot, alice)
registry.add_claim(RightsClaim(bot, data, can_read=True))

verifier = FreedomVerifier(registry.freeze())
print(verifier.verify(Action("read-sales", actor=bot, resources_read=[data])).summary())
```

**CLI:** `pip install -e . && authgate-cli verify --registry registry.json --action action.json --audit log.jsonl`

**Sandboxing:** `cargo build --features sandbox` adds a WASM executor limited to the permitted rights. On Linux, `SeccompExecutor` applies a matching syscall allowlist.

## What is verified

**A proof is valid only for the exact implementation and assumptions it covers.**

What runs on `main` today, with runs you can open (`gh run view <id> -R Aliipou/sluicegate`):

| Check | Scope | Evidence |
|---|---|---|
| Rust library tests | Kernel behaviour, including the TCB in `authgate-kernel/src/tcb/` | CI [49628603623](https://github.com/Aliipou/sluicegate/actions/runs/49628603623), TCB suite [49628603667](https://github.com/Aliipou/sluicegate/actions/runs/49628603667) @ `811abdd8`: success |
| Sandbox enforcement | WASM executor limited to the permitted rights | [49628603650](https://github.com/Aliipou/sluicegate/actions/runs/49628603650) @ `811abdd8`: success |
| Lean 4 + axiom guard | Abstract models of the gate (below) | Formal verification [43660186609](https://github.com/Aliipou/sluicegate/actions/runs/43660186609) @ `c731f31e`: success |
| TLA+ / TLC | Abstract state machine, bounded (`Len(audit_log) <= 1`) | same run. The CI pass condition is weak: it accepts any "distinct states" line (tracked as OR-2 in decision-os `spec/KNOWN_GAPS.md`). |
| Kani | Harnesses exist in `formal/kani/` and `src/kani_proofs.rs` | **Not run by any workflow on `main`.** `formal/kani/prop_chain.rs` does not call `validate_chain`, so it says nothing about `dag.rs`. Correction of older wording: PR [#27](https://github.com/Aliipou/sluicegate/pull/27). |

**Lean 4.** The axiom guard (`formal/lean4/run_axiom_guard.sh`) checks every theorem constant:

| Package | Theorems checked | Declared axioms | Violations |
|---|---|---|---|
| `FreedomKernel` | 152 | 0 | 0 |
| `Authgate` | 19 | 0 | 0 |

The guard counts theorem constants, including Lean-generated helper lemmas, so these are not counts of hand-written theorems. It fails the build on `sorry`, extra axioms, and three kinds of empty proof: a conclusion true for any input (VACUOUS-THM), a proof that returns its own hypothesis (RESTATED), and `x = x` (TAUTOLOGY).

What the Lean models cover:

- `Composition.lean`: a veto-only verdict lattice (`allow < limit < contain < defer < deny`). Combining verdicts can never be more permissive than the most restrictive input.
- `Chain.lean`: the delegation-chain check from `dag.rs`, over 64-bit rights with a depth limit of 16.
- `MultiAgent.lean`: attenuation is transitive and never escalates read, write or delegate rights.
- `Temporal.lean`: information-flow control over a plan. Data read at one step is never written to a lower-labelled resource later. Unknown labels fail closed.
- `TCB.lean`: the forbidden-flag and human-ownership rules of the verifier core.

### Results beyond `main`

These are real results. They are not on `main` yet, and each one says what it covers.

- **Verus** (PR [#20](https://github.com/Aliipou/sluicegate/pull/20), `status/T9.md`): "9 verified, 0 errors" (Verus 0.2026.11.02, local WSL run). Each recorded mutant of the walk fails verification ("8 verified, 1 errors"). Scope: a hand copy of the chain walk, with the check set from before the 2026-11-22 rules (per-node expiry and the parent's delegate right). Not run in CI.
- **TLC at bound 3** (PR [#19](https://github.com/Aliipou/sluicegate/pull/19)): 3,572,640 distinct states, depth 11, "No error has been found" (local log).
- **TLA+ trace validation** (PR [#24](https://github.com/Aliipou/sluicegate/pull/24)): 238 of 238 traces of the Rust gate accepted by the model. This is validation, not a refinement proof.
- **Signature model** (PR [#23](https://github.com/Aliipou/sluicegate/pull/23)): an explicit `ed25519_euf_cma` axiom, and "a signed chain implies an abstract chain" at model level.
- **Private verification lab** (on a copy of this kernel): Rocq/Iris models of the chain walk, machine-checked with `sig_ok` as the only assumption; Lean models of the engine and consent layers; Kani on the real `dag.rs` (bounded, stubbed crypto); and a differential test of the real `validate_chain` against the model (about 180k cases agree). Results are recorded in the lab's status notes; they are not reproducible from this repository yet.
- **Stack composition (in review).** The Decision OS end-to-end theorem `no_unauthorized_effect` takes its authority obligation from the Lean chain model `ChainBundle.chainOk_sound`, which has the current rules. The discharge was checked locally with Lean 4.14.

### Per-layer status

The three columns are independent. MODEL_PROVED: a Lean (or Rocq) model meets the property. IMPLEMENTATION_REFINED: the Rust code is proved to refine that model. END_TO_END_COMPOSED: the property is plugged into the proved stack theorem.

| Layer | MODEL_PROVED | IMPLEMENTATION_REFINED | END_TO_END_COMPOSED | Evidence |
|---|---|---|---|---|
| Delegation chain (`dag.rs::validate_chain`) | yes: `Chain.lean` on `main` (old rules); bundle model with current rules in the lab | Verus directly on the shipped `dag.rs` with the real crypto crates: **14 verified, 0 errors**, 7/7 mutants killed (CI, branch `refine/verus-dag-direct`). Aeneas refinement in progress. | yes (PR #31, merged) | run 43660186609; PR #20; lab notes |
| Verdict composition | yes: `Composition.lean` | no | covered by the Decision OS PEP model | run 43660186609 |
| Multi-agent attenuation | yes: `MultiAgent.lean` | no | no | run 43660186609 |
| Information flow over a plan | yes: `Temporal.lean` | no | no | run 43660186609 |
| Signatures (Ed25519) | axiom only (PR #23, unmerged) | no | named hypothesis (EUF-CMA) | PR #23 |
| Gate state machine | bounded TLC (CI at bound 1; bound 3 on PR #19) | no (trace validation only, PR #24) | no | run 43660186609; PRs #19, #24 |

### The parent-binding fix: found by the lab, fixed on `main`

The verification lab's differential test found a real issue in `dag.rs`. On `main`, `validate_chain` finds a parent by its stored `proof_hash` (`dag.rs` line 76) and never recomputes it. A bundle can therefore carry a relabelled proof, a tampered proof that keeps its old id, or a duplicate placed first to shadow the genuine parent. The lab fixed it: a parent must also match its recomputed content hash (`content_hash_matches`). Three new unit tests fail without the fix and pass with it. The lab also requires every node to be unexpired and every parent to hold the delegate right (rules R1/R2 of 2026-11-22).

**Fixed on `main` by PR [#31](https://github.com/Aliipou/sluicegate/pull/31)**, after a red-team round that found one more case (a relabelled leaf could dodge revocation; now the leaf's hash is recomputed too) and an independent verifier approval. The exploit tests fail on the old code and pass on the fix, and all CI checks passed. This is the verification process doing its job: a model-based test on the real function found a gap that unit tests had missed.

### Limits

- The Lean and Rocq results are about models. No refinement proof links them to the Rust code yet.
- There is no refinement proof from TLA+ to Rust.
- The Kani harnesses on `main` are not run in CI (see above).

Details and the full gap list: [formal/README.md](formal/README.md), [formal/INCOMPLETENESS.md](formal/INCOMPLETENESS.md).

## Known limitations and trusted base

The claims rest on the following. Naming them is what makes the claims checkable.

- **Cryptography:** Ed25519 unforgeability (EUF-CMA) and SHA-256 collision resistance.
- **Trust root:** the root key is assumed honest and safely held.
- **OS kernel:** process isolation, and on Linux the seccomp filter. The gate cannot stop an action that bypasses it; that needs the OS-level boundary in Decision OS, which is in progress.
- **Compiler and runtime:** rustc/LLVM, and wasmtime for the sandbox (RUSTSEC-2026-0620 is time-boxed in `deny.toml`, not fixed).
- **Proof tools:** the Lean kernel, TLC, and for the lab results Rocq, Verus/Z3 and Kani/CBMC.
- **Clock:** supplied by the caller.
## What it does not do

| Not this | Why |
|---|---|
| Stop an action that bypasses the gate | That needs process isolation, which is a separate and partial layer. |
| Understand intent or truth | The gate is structural. It does not read prompts. |
| Align model behaviour | Out of scope. |
| Defend against side channels | See [THREAT_MODEL.md](THREAT_MODEL.md). |
| Handle a malicious trust root | The root key is assumed honest. |
| Make Python a security boundary | Only the Rust core carries the claims. |
| Provide distributed consensus | Non-goal, see [NON_GOALS.md](NON_GOALS.md). |

The clock is supplied by the caller. Use the monotonic `SessionClock` so backward time jumps are rejected within a session.

Read [ASSUMPTIONS.md](ASSUMPTIONS.md) before relying on any claim here.

## How it compares

Sluicegate is not a replacement for general policy engines.

- Use **OPA** or **Cedar** for service or cloud policy.
- Use **OpenFGA / Zanzibar** for relationship graphs at scale.
- Use **a sandbox** (gVisor, Firecracker) to isolate processes.

Use Sluicegate for a narrow job: a cryptographic authority check between an agent and its tools, with delegation, attenuation and cohort revocation built in. Comparison and kill-tests: [COMPARATIVE_EVALUATION.md](COMPARATIVE_EVALUATION.md), [WHY_NOT_OPA.md](WHY_NOT_OPA.md).

## Run the tests

```bash
# Rust kernel
cd authgate-kernel && cargo test

# Lean: two packages, then the guard (must exit 0)
(cd formal/lean4 && lake exe cache get && lake build)   # Authgate (uses mathlib)
(cd formal/lean4/FreedomKernel && lake build)           # FreedomKernel
formal/lean4/run_axiom_guard.sh all

# Python
pip install -e ".[dev]" && pytest

# Attack harness
python attack_harness/wire_attacks.py
```

Run the guard only through `run_axiom_guard.sh`. Calling `lake env lean check_axioms.lean` directly prints nothing and exits 0 without checking anything.

## Repository layout

```text
authgate-kernel/    Rust kernel. Trusted core in src/tcb/.
formal/             TLA+, Kani, Lean 4, coverage and gap notes
src/authgate/       Python compatibility runtime and adapters (not trusted)
spec/               JSON Schema wire contract
attack_harness/     Wire, differential and mutation probes
examples/           Integrations, including a Kubernetes sidecar
```

Operations guides: [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md), [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md), [MIGRATION.md](MIGRATION.md), [DEPLOYMENT.md](DEPLOYMENT.md).

Background and positioning: [POSITIONING.md](POSITIONING.md), [`PHILOSOPHY/`](PHILOSOPHY/). The constitution this repo implements the authority half of is in [Aliipou/freedom-theory](https://github.com/Aliipou/freedom-theory).

## Contributing

Before changing anything under `authgate-kernel/src/tcb/`, ask: can this live outside the trusted core? If yes, keep it out. Changes to the core need an invariant justification, proof or model-check evidence where it applies, and regression tests. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE), with [NOTICE](NOTICE). Versions published before 2026-10-10 (as *authgate-kernel*) were released under PolyForm Noncommercial 1.0.0 and stay under it. Contributions are accepted under the [Developer Certificate of Origin](CONTRIBUTING.md#developer-certificate-of-origin-dco).

**Name.** Sluicegate was *AuthGate* / *authgate-kernel* until 2026-10-10. The `authgate` package, the `authgate-kernel` crate and wire-format tags keep the old name for now so signed artifacts do not break. They will be renamed in a separate versioned release.
