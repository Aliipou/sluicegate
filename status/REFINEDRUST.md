# RefinedRust on the chain-walk skeleton - run 2026-11-22 (GitHub Actions, job `refinedrust-smoke`)

**Result: TOOLCHAIN BUILDS; NO PROOF WAS PRODUCED OR CHECKED.**
- The job built the RefinedRust Rocq type system (opam switch, Iris, `make builddep`, `make typesystem`) and the Rust frontend, and installed `cargo-refinedrust` / `refinedrust-rustc`. This could never be done on the 3.5 GB dev VM (earlier session: blocked before start).
- `cargo refinedrust` on `verif-inputs/refinedrust` (the stub from sg-rust-verif-lab `verif/refinedrust`: one trivial annotated function `id_rights` + an unannotated `attenuates`) printed only `Checking ... Finished`. The directory listing afterwards shows only `Cargo.lock Cargo.toml README.md src target/{debug,verify}`: **no generated Rocq files, no `proofs/` output**. So the stub was not translated to Rocq and nothing was checked by Rocq.
- Likely reasons (NOT confirmed): no `RefinedRust.toml` configuration; the `#[rr::...]` attributes in the stub were written from memory of the syntax and were not exercised.

## What this does NOT establish
Nothing about `validate_chain`. The real spec (loop invariants for the chain walk, bit-vector subset lemmas, the slice/lookup model) has not been written; that is the actual work and is substantial. Do not cite RefinedRust as verification evidence.

## Next steps (not done)
1. Add `RefinedRust.toml` (output dir, `shims`), get `id_rights` to generate and check a Rocq proof (smoke test).
2. Annotate `find` and the walk loop; prove in Rocq (Iris/Lithium automation will need manual invariants for the loop and the u64 bit lemmas, which `Chain.lean` / Rocq `no_excess_*` already prove in other systems).
Each CI iteration rebuilds the toolchain (~1 h) unless opam/cargo caches are added.
