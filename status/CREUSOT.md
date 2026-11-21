# Creusot on the chain-walk skeleton - run 2026-11-21

**Tool:** Creusot 0.16.0-dev built from creusot-rs/creusot main (nightly-2026-10-26) via `./INSTALL` in WSL; why3 + why3find (pinned), provers Alt-Ergo 2.6.4, CVC5 1.4.1, CVC4 1.8 (+ Z3 5.3.2 installed but REMOVED from the prover list: why3find could not calibrate it).
Local deviations from a stock install: `why3-ide` dropped from creusot-deps.opam (GUI, needs GTK; not needed); prover time budget raised to 10 s, depth 10.
**Target:** the `verif/creusot` draft from sg-rust-verif-lab, ported to the current API (`creusot_std`, `prelude::*`, `#[logic(open)]`, derive paths, `@` views); contracts/logic unchanged. Hand-written skeleton, NOT authgate-kernel dag.rs.

## Result: PARTIAL
- `find` (result index is in range and `all@[i@].id == id`): **proved** (no failing goal reported).
- derived `Clone` impls: proved.
- `validate` (`Ok(r) => subset(leaf.rights, r) && ...`): **`vc_validate` 9/14 goals proved, 5 NOT proved**, unchanged at 10x the time budget. So the full attenuation contract is NOT verified.

## Why (isolated experiment)
Standalone lemmas over `subset(a,b) := a & !b == 0u64`:
- `subset_refl(a)`: subset(a, a)  -> **NOT proved**
- `subset_trans(a,b,c)`: subset(a,b) && subset(b,c) ==> subset(a,c) -> **NOT proved**
With Alt-Ergo/CVC5/CVC4 under Creusot's encoding, 64-bit bitwise reasoning is not decided. The failing validate goals are the loop-invariant ones that rest on these two facts (I did not extract the exact 5 goal names; that needs the why3 IDE, not installed).

## What this establishes / does not
- Establishes: Creusot proves the index-lookup half (find) of the skeleton.
- Does NOT establish attenuation. That property is proved elsewhere (Rocq/Iris `no_excess_*`, Lean `Chain.noExcess_refl/_trans`, Verus T9). The same two bit facts are exactly the lemmas Lean proves (`noExcess_refl`, `noExcess_trans`).
- Possible fix not tried: express rights as an abstract predicate / Int-bitset and discharge the bit facts with a bit-vector-aware lemma or `#[trusted]` (the latter would be an assumption, to be labelled).
