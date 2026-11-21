# Flux (liquid types) on the chain-walk skeleton - run 2026-11-21

**Tool:** Flux built from flux-rs/flux main (HEAD at clone time) with rustc nightly-2026-11-12, Z3 + liquid-fixpoint, in WSL.
**Target:** `verif/flux/src/lib.rs` from sg-rust-verif-lab branch `verif/flux` (a hand-written Rust copy of the walk: `find`, `validate`). NOT authgate-kernel/src/tcb/dag.rs.
**Command:** `cargo flux` (path deps on flux-rs and flux-core; `extern crate flux_core;` is REQUIRED so that `[T]::len` has its refined spec).

## Result
- First run, without `flux-core` linked: REJECTED, `possible out-of-bounds access` at `all[i]` (Flux did not know `all.len() == n`).
- After linking `flux-core`: **`4 functions processed: 4 checked; 0 trusted; 0 ignored`, exit 0.**
- Mutant (`while i <= all.len()`): rejected with the same OOB error, so the pass is not vacuous. File restored.

## What this establishes
- `find` returns an index `i < n` (n = slice length) and every `all[i]` / `all[pi]` access in `find` and `validate` is in bounds.
- Whatever Flux additionally checks by default on these functions (integer overflow on `depth += 1`, `i += 1`) passed.

## What it does NOT establish
- The attenuation property (`child & !parent == 0`), epoch, resource and binding checks: NOT expressed in Flux (64-bit bitvector subset reasoning is weak in liquid types). Those are covered by the Rocq/Lean/Verus proofs, not by this.
- Termination is not proved by Flux here (the `MAX_CHAIN_DEPTH` bound is checked by Lean/Rocq).
- It is a copy of the control flow, not `dag.rs` itself. Real `dag.rs` uses stubs-free ed25519/sha2 types that Flux cannot process.
- Only memory safety / bounds facts of the skeleton. Do not cite as "dag.rs verified by Flux".
