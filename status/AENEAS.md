# Aeneas + Charon on the chain-walk skeleton - run 2026-11-21

**Tool:** Aeneas (AeneasVerif/aeneas main) + Charon at the commit in `charon-pin`, built in WSL (OCaml 5.3.0 switch `aeneas`, rustc nightly-2026-09-17). Needed one extra step beyond `make`: `opam install ./charon --deps-only` (missing `ppx_deriving_hash`).
**Target:** `verif/aeneas` crate from sg-rust-verif-lab (hand-written, dependency-free copy of the walk: `find`, `validate`). NOT authgate-kernel dag.rs.

## Update 2026-11-22: Lean typecheck of the translation PASSES (GitHub Actions, job `aeneas-lean`)
On a 16 GB runner (after freeing disk) the job builds Charon + Aeneas, extracts the skeleton, builds the Aeneas Lean library with Mathlib (3577 build jobs, `Build completed successfully`) and runs `lake env lean ChainAeneas.lean` on the generated file: **exit 0, no output**, i.e. the generated `find`/`validate` definitions elaborate against the Aeneas library. The local 3.5 GB VM could not do this step (Mathlib).
STILL NO THEOREM: nothing is stated or proved about the generated code. The next real step is a refinement theorem against `FreedomKernel.Chain.walk` (unfold `validate_loop`).

## Result (local run): EXTRACTION ONLY (no proof)
- `charon cargo --preset=aeneas` -> `chain_aeneas.llbc`: OK.
- `aeneas -backend lean` -> `ChainAeneas.lean` (13 KB): OK in 1.4 s. `find` and `validate` both translated, their loops as `find_loop` / `validate_loop` (+ `.body`), pure functional `Result` monad. A copy of the generated file is in `status/aeneas/ChainAeneas.lean`.

## What this establishes
The skeleton lies inside the Rust subset Aeneas supports (slices, enums, loops, u64 bit ops), so a functional-correctness proof against `Chain.lean`'s `walk` is feasible in principle.

## What it does NOT establish
- NO theorem was stated or proved over the generated code. The only Lean spec on the branch is `theorem validate_refines_walk : True := by sorry` (a placeholder). (Local run only: the Aeneas Lean library needs Lean + Mathlib, which the 3.5 GB VM could not build. The GitHub Actions run above did build it and Lean elaborates the generated file, but it still checks no property of it.)
- Not dag.rs: the real function uses ed25519/sha2 types, `Vec`, `&'static str` errors; Aeneas has not been run on it.
- Do not cite Aeneas as verification evidence. Extraction success is a feasibility signal only.

## Next step (not done)
Install the Aeneas Lean backend (`backends/lean`) with its pinned Lean + Mathlib, state `validate_refines_walk` against `FreedomKernel.Chain.walk`, and prove it by unfolding `validate_loop`.
