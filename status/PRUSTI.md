# Prusti on the chain-walk skeleton - run 2026-11-21

**Tool:** Prusti built from prusti/prusti-dev main (commit "Split the pure encoder into a module (#1686)", nightly-2026-08-15), debug build in WSL, Viper/Silicon + Z3 fetched by `./x.py setup`. Required `git submodule update --init pcg`.
**Target:** hand-written Rust skeleton from sg-rust-verif-lab `verif/prusti` (NOT authgate-kernel dag.rs). Run through `./x.py verify-test`.

## Results (all NEGATIVE - nothing was proved)
| Variant | Property | Outcome |
|---|---|---|
| draft spec as written (`verif/prusti/src/lib.rs`) | `find`: result index `< all.len()`; `validate`: `subset(leaf.rights, result)` with `body_invariant!` | **2 verification errors**: `find` postcondition might not hold; loop invariant `subset(leaf.rights, cur.rights)` not established on first iteration (64-bit `a & !b == 0` is not decided by the encoding) |
| A: `find` with local `n = all.len()` | index in bounds | **verification error** (postcondition might not hold) - cause not diagnosed; plausibly slice `len()` is not related to the slice contents in this version |
| C: rights loop with `#[trusted]` subset_refl / subset_trans lemmas, `forall` over hops | attenuation along hops | **TIMEOUT after 1200 s, no verdict** |

## What this establishes
Nothing positive. Prusti on this skeleton: no property verified. The attenuation property (bitwise subset over u64) is not tractable for Prusti/Silicon here; the bounds fact for `find` also failed in both formulations tried.
Do NOT cite Prusti as evidence for anything. The attenuation proof stands on Rocq/Lean/Verus (see APPROACHES.md).

## Not tried (could still work)
Encode rights as a ghost/abstract predicate instead of u64 bit ops; use `#[pure]` slice-length extern specs; per-hop (non-loop) lemma style. Not done.
