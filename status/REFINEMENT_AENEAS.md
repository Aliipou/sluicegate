# F3 / gap E2E-86: Aeneas refinement of the real `validate_chain`. Status 2026-12-22

**Bottom line: NOT DONE.** The refinement theorem over the Aeneas extraction of the real dag.rs has not been stated
against generated code, proved, or run. It needs CI (Mathlib + a Charon/Aeneas build), and CI is on hold:
`Aliipou/sg-rust-verif-lab` is PUBLIC (`gh repo view` -> `"visibility":"PUBLIC"`), and the lead asked for no push
until the owner agrees. This branch (`refine/aeneas-validate-chain`, off `rrlab/ci/verification` @ cac26bc) is
committed locally only.

What IS done and machine-checked (locally, Lean v4.14.0, no Mathlib) is the model half: a Rust-shaped model
`chainOk`, and a proof that it agrees with the existing `Chain.walk` model.

## Update 2026-12-22: CI billing-blocked
The repo was made PRIVATE and the branch was pushed (c43ef37). Run https://github.com/Aliipou/sg-rust-verif-lab/actions/runs/50925223458
failed after 7 s and the job never started: "The job was not started because recent account payments have failed or your
spending limit needs to be increased." No extraction or proof was run. Fixing billing is the owner's call.

## Update 2026-12-22, round 1 (lead ran CI on a private second-account repo; run 50926359034)
Tools built. Charon on the real dag.rs: exit 0. Aeneas: nonzero exit. The generated `tcb.dag.validate_chain` body was
`sorry`, so there was nothing to prove against. Root cause, from aeneas.log:
`[Error] Unimplemented: found an occurrence of a lifetime constraint relating a higher-ranked lifetime to a free
lifetime`, in the signature of `core::slice::iter::Iter::find` (used at dag.rs 128-130). Its closure bound
`FnMut(&&T)` is higher-ranked. The `validate_chain` body then failed with "Internal error ... Interp.ml line 684".
Everything else translated, including `content_hash_matches`, `to_canonical_bytes`, `signing_message` and `clone`.

Round 2 changes (committed locally, for the lead to push):
- **dag.rs (REAL CODE CHANGE, needs owner sign-off before it goes upstream to sluicegate):**
  `all_proofs.iter().find(|p| p.proof_hash == *parent_hash && content_hash_matches(p))` is replaced by
  `find_parent(all_proofs, parent_hash)`, an index loop with the same first-match semantics. The workflow runs the
  15 dag unit tests on it (including relabel, tamper and shadow). If this is NOT accepted upstream, the theorem covers
  the refactored dag.rs, not the one in sluicegate main. An info-only variant, `upstream_find_mono`, tries Charon
  `--monomorphize` on the unmodified dag.rs to see whether the refactor can be avoided.
- **Charon `--opaque`** on `content_hash_matches` and `signing_message_for`. Their results become part of the oracle,
  which already models them as `contentOk` and the signed bytes. That keeps the sha2/typenum plumbing out of the
  proof; that code is serialization plus SHA-256, covered by tests, not by this theorem.
- **Externals:** `formal/aeneas-real/gen_externals.py` rewrites Aeneas's templates, turning 89 function and 11 type
  `axiom`s into `opaque` constants. `opaque` adds no axiom (checked locally on Lean 4.36: `does not depend on any
  axioms`) and tells Lean nothing about the function. So the theorem holds for every behaviour of Ed25519 / SHA-256:
  the crypto oracle is an unconstrained parameter, not an assumption.
- **Same model source on both Lean versions:** `Chain.lean` was made version-robust. `Chain.lean` and
  `ChainBundle.lean` now compile unchanged on Lean 4.14 (FreedomKernel, `lake build` exit 0) and on 4.36 (the
  Aeneas lib's version; local `lean` exit 0). CI copies them verbatim into the Aeneas project as lib `FKModel`.
- **Workflow:** one variant cannot abort the others. It records `sorry` counts per variant and builds each variant as
  its own lake lib. A non-gating `Probe.lean` prints the generated `validate_chain` / `find_parent` and `#check`s the
  Aeneas names the proof needs.

Refinement.lean is still NOT written: it has to follow the generated body, which round 2 produces.

## Update 2026-12-22, round 2 result and round 3 changes
Round-2 run private CI run 50931073309 (845411e): dag tests, tool
build, extraction of all variants, Mathlib-cached Aeneas lib and wiring all passed. Two things FAILED:
1. `validate_chain`'s body was still `sorry`. aeneas.log reported "Internal error ... dag.rs 104:4-180:1 (the loop) ...
   Interp.ml line 684"; line 684 is only Aeneas's catch-all.
2. The generated Funs.lean did not typecheck: "Application type mismatch" in the sha2/typenum trait plumbing
   (`DigestUpdate` / `IsLess ... BlockSize`). That code was reachable through the inline
   `Sha256::digest(..).into()` and the `Verifier` trait call.

Round 3 rewrites dag.rs into the Aeneas-translatable subset (owner-approved direction), with behaviour-equivalence
tests.

Rust constructs avoided, and why:

| construct | problem | replacement |
|---|---|---|
| `iter().find(closure)` | higher-ranked closure bound (round 1) | `find_parent`: index loop returning `Option<usize>` |
| `?`, `map_err(closure)`, `ok_or` inside the loop | suspect for the round-2 internal error | explicit `match` |
| loop variable `current` reassigned between borrows of `leaf` and `all_proofs` (two regions) | suspect for the internal error (loop join of shared borrows) | loop state is plain values `(next: usize, depth)`; per-node checks in `check_node(..) -> Result<Step, &str>` |
| inline `Sha256::digest(..).into()`, `Verifier::verify` | drags sha2/typenum generics into the translation (round-2 type error) | four crypto-boundary fns, one per model `Oracle` field: `root_signature_ok`, `delegated_signature_check`, `content_hash_matches`, `issuer_key_id`; all `--opaque` |
| `RIGHT_DELEGATE = 1 << 2` | becomes a `Result`-valued shift global | literal `0b100`, plus test `right_delegate_literal_is_bit_two` |

Behaviour equivalence, run locally (`cargo +1.96.0-x86_64-pc-windows-gnu test --no-default-features --lib tcb::dag`):
`test result: ok. 17 passed; 0 failed`, exit 0. The new test `aeneas_subset_rewrite_is_behaviour_equivalent_to_the_original`
compares the new `validate_chain` with the pre-refactor function, copied verbatim from cac26bc as
`validate_chain_reference`. It uses 2000 generated scenarios with real Ed25519/SHA-256. The results matched exactly,
error string included, on every case. Coverage: 621 accepted chains and all 11 rejection reasons, including
`depth limit exceeded` (70) and `malformed issuer pubkey` (the malformed key is found at runtime).

Crypto boundary in Lean: `gen_externals.py` emits each of the four as `f args := ok (f_pure args)`, with `f_pure` an
unconstrained `opaque`. This encodes exactly one trusted assumption: these Rust functions return (no panic) and are
deterministic. What they return is unconstrained, so the theorem needs no hypothesis.

Model change: `ChainBundle.Proof`/`Oracle` gained a payload type `R` (`raw : R`), so the oracle can read the concrete
proof's signature and key bytes. It builds on Lean 4.14 (`lake build` exit 0) and on 4.36 (exit 0).

`formal/aeneas-real/Refinement.lean` is written but NOT yet checked (needs CI):
- `validate_chain_spec`: total correctness (`WP.spec`) of the extracted `validate_chain`; its verdict = `chainOk`.
- `validate_chain_refines`: `validate_chain .. = ok v → verdict v = chainOk (oracle rk) (all.map abs) m now (abs leaf)`.
- `validate_chain_complete`: `∃ v, validate_chain .. = ok v ∧ verdict v = chainOk ..` (the converse; never fails or diverges).
- Loops: Aeneas `loop.spec_decr_nat` (termination measures `len - i` and `17 - depth`); invariant for the walk:
  `check d (abs all[next]) = target`.
- Non-vacuity on the extracted function: `witness_deny_epoch` (no crypto), `witness_permit_root` (root leaf whose
  signature the oracle accepts), `both_verdicts_reachable`.

## 1. Model diff (current rules)
`Chain.walk` (formal/lean4/FreedomKernel/Chain.lean) already has the Nov 22 rules (commit c3db4f0): per-node expiry
and RIGHT_DELEGATE of every parent. It is unchanged here. Note that the consent trust anchor is NOT part of
`validate_chain`: it lives in the consent / engine code, so it is out of scope for this function.

New file: `formal/lean4/FreedomKernel/ChainBundle.lean` (and `ChainBundle` added to `roots` in the lakefile).
- `chainOk O bundle m now leaf : Bool` has the Rust input shape. Each parent is
  `bundle.find? (proofHash = h && contentOk)`, the same as dag.rs `iter().find(..)`. Checks run in the dag.rs order.
  Termination is by the measure `MAX_CHAIN_DEPTH + 1 - d` (the Rust depth guard), not fuel.
- The crypto oracle is a parameter `O : Oracle H` (rootSigOk, delegSigOk = key parses and verifies, contentOk =
  `content_hash_matches`, pkHash = SHA-256 of pubkey). It is a hypothesis, not an axiom: every theorem quantifies over it.

Theorems (verbatim statements):
```lean
theorem chainOk_eq_walk (O : Oracle H) (enc : H → Nat) (henc : ∀ a b, enc a = enc b → a = b)
    (bundle : List (Proof H)) (m now : Nat) (leaf : Proof H) :
    chainOk O bundle m now leaf = (walk m now 0 (resolve O enc bundle (MAX_CHAIN_DEPTH + 1) leaf)).isSome
theorem chainOk_sound ... (hok : chainOk O bundle m now leaf = true) :
    ∃ (r : Node) (h : Nat), r.isRoot = true ∧ NoExcess leaf.rights r.rights ∧ enc leaf.resource = r.resource ∧
      m ≤ leaf.epoch ∧ m ≤ r.epoch ∧ h ≤ MAX_CHAIN_DEPTH ∧ now ≤ leaf.expiry ∧ now ≤ r.expiry ∧
      (0 < h → (r.rights &&& DELEGATE) ≠ 0)
```
Non-vacuity: `okOracle` satisfies the oracle hypothesis. Witnesses: `witness_permit` (= true), and
`witness_deny_expired`, `witness_deny_no_delegate`, `witness_deny_attenuation`, `witness_deny_bad_sig` (= false).
Each deny witness separates the real model from the matching mutant: drop expiry, drop delegate, bad signature.
`witness_permit` also kills `flip_atten`, because 5 &&& ~~~1 ≠ 0.

Evidence (local):
```
lake build ChainBundle                      -> Build completed successfully.  exit 0
#print axioms chainOk_eq_walk               -> [propext, Quot.sound]
#print axioms chainOk_sound                 -> [propext, Classical.choice, Quot.sound]
#print axioms witness_permit / _no_delegate -> [propext, Quot.sound]
grep -nE "\bsorry\b|^axiom" ChainBundle.lean -> no match (exit 1)
```

## 2. Target theorem (NOT yet proved; needs the extraction)
In `formal/aeneas-real/Refinement.lean` (not written yet: the generated names and shapes must be seen first):
```lean
theorem validate_chain_refines (leaf all root m now v) :
  authgate_kernel.tcb.dag.validate_chain leaf all root m now = ok v →
    (v matches .Ok ()) = Model.chainOk (oracleOf root) (abs all) m.val now.val (abs leaf)
theorem validate_chain_complete :  -- converse
  Model.chainOk (oracleOf root) (abs all) m.val now.val (abs leaf) = b →
    ∃ v, validate_chain leaf all root m now = ok v ∧ (v matches .Ok ()) = b
```
Plan:
- Loops: Aeneas emits `loop (body)` over `ControlFlow`, which can diverge (`div`). The proof shows non-divergence by
  induction on the same measure `17 - depth` that `check` uses.
- Crypto and other externals (ed25519 `from_bytes` / `verify`, `Sha256::digest`, and possibly
  `Iterator::find` / `clone` / serialization) go in `formal/aeneas-real/FunsExternal.lean`. They are defined there as
  `ok (pure_opaque args)` instead of Aeneas's `axiom` template, so `#print axioms` stays clean. The oracle `O` is
  built from those same opaque functions. Assumption: the real crypto calls are total and deterministic.
- `abs` maps `[u8;32]` to `H` (lists of bytes) and `u64` to Nat / BitVec 64.

## 3. Mutants (prepared, NOT run)
`verif-inputs/aeneas-real/mutate.sh {no_expiry|no_delegate|flip_atten|no_epoch}` rewrites dag.rs in place and fails
if the pattern is missing. A local dry run applied each mutant as a 1-line diff. The workflow re-extracts each one
and requires the proof to fail (`killed 4/4`).

## 4. Where it runs: `.github/workflows/refine-aeneas.yml` (NOT run)
- Pins Aeneas 6aaefc2b (main, 2026-12-20); Charon comes from Aeneas's `charon-pin`.
- Command: `charon cargo --preset=aeneas --start-from authgate_kernel::tcb::dag::validate_chain -- --no-default-features`
  then `aeneas -backend lean -split-files`.
- Caches the tool build and the Aeneas Lean `.lake`.
- Stage 2 runs only once `Refinement.lean` exists. Its module wiring (`lake env lean` on files that import each
  other) is a draft and will probably need a `lean_lib` entry; expect to fix it on the first run.
- Actions history: lab-repo `ci/verification` runs on Nov 21-22 failed in 2-3 s with "recent account payments have
  failed". The Dec 2 `ci/refinedrust-real` run did execute (toolchain job, 3h09m). Check the job steps on the first run.

## 5. Not covered, even once finished
- Charon + Aeneas + the hand-written FunsExternal model are in the TCB.
- The extraction gap: the theorem is about the Lean translation, not rustc's binary.
- The crypto oracle: Ed25519 / SHA-256 correctness, and `content_hash_matches` if it is kept opaque.
- `signing_message` / `to_canonical_bytes`, if made opaque.
- The consent anchor and `engine::verify` (outside `validate_chain`).

## CI RESULT (2026-12-22): PROVED

Run private CI run 51053299635 at b0d86bf.
- Extraction of the shipped `tcb/dag.rs` typechecks; `lake build AuthgateKernel.Refinement`: 0 errors.
- `validate_chain_spec`, `validate_chain_refines` (soundness), `validate_chain_complete`
  (completeness), witnesses `witness_deny_epoch`, `witness_permit_root`,
  `both_verdicts_reachable`: each depends only on [propext, Classical.choice, Quot.sound].
- Mutants (gated on the clean base proof in the same run), each killed inside its own
  Refinement.lean: flip_atten, no_delegate, no_epoch, no_expiry (4/4).
- Assumptions: Ed25519 verify and SHA-256 are opaque functions (crypto boundary).

## TR-1 (2026-12-23): port onto sluicegate main, including RT31-1. NOT YET RUN IN CI

The CI result above is for the LAB dag.rs (cac26bc lineage). Sluicegate main (80b28ed, after PR #31/#33) differs: it has
the RT31-1 leaf content-hash check, `content_hash` (used by Layer 3), no Kani cfg, and its tests in `dag_tests.rs`.
Branch `refine/aeneas-validate-chain-main` starts from origin/main 80b28ed and re-applies the refactor to MAIN's dag.rs.
The proof target is this branch's `authgate-kernel/src/tcb/dag.rs`. The goal is for exactly that file to be the one
merged to main.

Changes:
- **dag.rs:**
  - main's file with the same Aeneas-subset refactor as before: `find_parent` index loop, `Step`/`check_node`,
    value-state loop, and a crypto boundary of `root_signature_ok`, `delegated_signature_check` and `issuer_key_id`.
  - main's `content_hash` / `content_hash_matches` are kept unchanged.
  - The RT31-1 leaf check is kept, first, with the same error string.
  - `types.rs`: `RIGHT_DELEGATE = 0b100` (same value as `1 << 2`).
  - TCB LOC ceiling (ci.yml, 1500): see the commit report.
- **Behaviour equivalence:** `src/tcb/dag_equiv_tests.rs` (new, cfg(test)). It contains `validate_chain_reference`,
  which is main's 80b28ed `validate_chain` copied verbatim apart from the name. It runs 2000 random scenarios with real
  Ed25519/SHA-256 and checks `assert_eq!(new, old)` on each. It also requires that both verdicts and all 12 deny reasons
  occur, including "leaf proof_hash does not match its content".
  - Local result (`cargo +1.96.0-x86_64-pc-windows-gnu test --release --no-default-features --lib --offline tcb::dag`):
    17 passed, 0 failed, 0 divergences; 586 accepted.
  - Main's 15 existing dag tests in `dag_tests.rs` are unchanged and pass.
- **Model:** `ChainBundle.chainOk O bundle m now leaf := O.contentOk leaf && check O bundle m now 0 leaf`.
  - `chainOk_eq_walk` and `chainOk_sound` now carry the leaf conjunct.
  - New witness `witness_deny_leaf_relabel`.
  - `Chain.lean` brings main's list model up to the code: per-node expiry and `DELEGATE` (main's copy predated c3db4f0).
  - FreedomKernel `lake build` (Lean 4.14, local): exit 0.
- **Refinement.lean:**
  - `validate_chain_spec` first case-splits on `content_hash_matches_pure leaf`. On false: Deny, and the model's
    conjunct is false. On true: the walk proof as before.
  - New theorem `witness_deny_leaf_relabel`. `witness_permit_root` takes `content_hash_matches_pure leaf = true`.
- **Mutant `no_leaf_check`** (`if false && !content_hash_matches(leaf) {`) is added to `mutate.sh` and to `MUTANTS`.
  All 5 mutants apply locally as 1-line diffs.

### Coverage: which functions the theorem is about
- **Translated by Aeneas and proved, no sorry:**
  - `validate_chain`
  - `check_node`
  - `find_parent` (with its loop)
  - the `[u8; 32]` `==`/`!=`, `u64` `&`/`!`, slice indexing and `usize` `+` that they use
- **Opaque (an unconstrained parameter, so the theorem holds for every behaviour of them):**
  - `content_hash_matches`, which also covers `content_hash` and `to_canonical_bytes`
  - `root_signature_ok`
  - `delegated_signature_check`, which also covers `signing_message` and `VerifyingKey::from_bytes`/`verify`
  - `issuer_key_id` (SHA-256)
- **Not covered at all:**
  - the callers: `engine::verify` (revocation lookup on `content_hash`, Layer 3), `call_gate`, `sequence`
  - the crypto primitives themselves
  - Charon, Aeneas and Lean, which are in the TCB
  - the gap between the Lean translation and rustc's binary
- **README limit:** "The link from those models to the signed-token Rust code is not formalised" is closed for
  `validate_chain` ONLY. The rest stays open.

### One file for both proofs, and two merge blockers (2026-12-23)
- `dag.rs`, `types.rs` and `lib.rs` are now byte for byte the Verus branch's (refine/verus-dag-main @ 5918f27).
  `dag.rs` sha256 `f991a82c05c5f3e6a4b0ce7754c01cd02ffdb2bb4a25019810adf77a2a0e9c7f`; `types.rs` sha256
  `5a321118e2bf471e0f66098c06639ba23786f31246cc6b36aaea2f80a7e1ae7e`. It is this file plus Verus items gated on
  `cfg(verus_keep_ghost)`. Neither cargo nor Charon sets that cfg.
- **Extraction unchanged:** this has NOT been confirmed locally (no Charon here). The Typecheck step now lists every
  translated `def` and fails if any `spec_`, `verus`, `vstd` or `lemma_` name appears in Funs.lean/Types.lean. The
  next CI run is the evidence.
- **Local, on the adopted files:**
  - Tests (`cargo +1.96.0-x86_64-pc-windows-gnu test --release --no-default-features --offline --lib --test
    rt31_leaf_hash_relabel --test rt31_identity_binding`): 317 + 6 + 1 passed, 0 failed.
  - Equivalence test: 0 divergences in 2000 scenarios; 586 accepted; all 12 deny reasons occur. The generator now
    rehashes perturbed proofs, so the signature and key checks are actually reached.
- **BLOCKER 1, sluicegate ci.yml "Clippy — zero-panic policy":** `-D clippy::indexing_slicing` fails at 3 sites
  (find_parent `all_proofs[i]`, check_node `all_proofs[pi]`, validate_chain `all_proofs[next]`). This is true of both
  the Verus file and the earlier one. Proposed fix: a scoped `#[allow(clippy::indexing_slicing)]` on those 3 functions,
  justified by `validate_chain_complete` (the extracted function always returns `ok`, so it never panics). With it,
  lib clippy passes locally (exit 0). It is not applied here, because the file must stay identical to the Verus one.
- **BLOCKER 2, ci.yml "TCB v2 full-path LOC ceiling" (1500):** with the Verus `dag.rs` (664 lines) the TCB total is
  1902. Without the Verus items it was 1449. The owner must decide: raise the ceiling, or move the Verus spec block
  out of dag.rs (e.g. a cfg(verus_keep_ghost) sibling module).

### Adopted the Verus branch's 41f91de layout (2026-12-23)
- The files now match the Verus branch at 41f91de:
  - dag.rs `0690daa7be436602…`
  - dag_spec.rs `e9c266f9e4ca09b0…` (ghost-only; cfg(verus_keep_ghost))
  - types.rs `5a321118…`
  - lib.rs `96e8f04e…`
  - plus `scripts/tcb_exec_loc*.py`, `scripts/tcb_ghost_mir_check.sh` and `ci.yml`
- Both earlier blockers are resolved:
  - dag.rs now has scoped `#[allow(clippy::indexing_slicing)]` on the 3 functions, citing `validate_chain_complete`.
    Local lib clippy with the zero-panic flags: exit 0.
  - The exec-only TCB count is 1473/1500, and the counter self-test passes locally.
- Local lib tests: 317 passed, 0 failed.
- All 5 mutant patterns occur exactly once in the new dag.rs.
- refine-aeneas.yml now also triggers on `refine/aeneas-validate-chain-main`.

## Update 2026-12-26: D3 API (owner decision 3, 2026-12-25) - Refinement.lean adapted, NOT RE-RUN
dag.rs now takes `&Vec<CapabilityProof>` and returns `Result<_, ChainError>`; element access is only through
`proof_at` (`&all_proofs[i]`). Refinement.lean changes: `Slice CP` -> `alloc.vec.Vec CP` (`Bundle`), `Str` ->
`tcb.dag.ChainError` (`CErr`), `Slice.len`/`Slice.len_val` -> `alloc.vec.Vec.len`/`len_val`, and a new lemma
`proof_at_spec` (via `alloc.vec.Vec.index_slice_index` + `alloc.vec.Vec.index_usize_spec`, names checked against
the Aeneas source at the pinned rev 6aaefc2). gen_externals.py: the `Inhabited` instance for the pure delegated-signature
result is now over `ChainError`. The statements of the theorems are unchanged apart from these types. The proof was
written without a local Aeneas/Mathlib build: **it has not been checked** (refine-aeneas.yml must run; push is blocked).
The 5 mutant patterns of mutate.sh are unchanged and still occur exactly once in dag.rs.
