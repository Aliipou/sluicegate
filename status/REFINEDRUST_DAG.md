# RefinedRust (Iris / RustBelt line) on `tcb::dag::validate_chain`: status

Branch `refine/refinedrust-dag` (off `41f91de`; dag.rs sha256 `0690daa7...` LF, unchanged). Everything runs in CI
(`.github/workflows/refinedrust.yml`); nothing was built locally. **Nothing is proved yet.** This file says what
is in place, what is expected to block, and what each CI round should show.

## Pinned toolchain
RefinedRust `2862b1d8044919d22330a9c8d5778fef85a47936` (gitlab.mpi-sws.org/lgaeher/refinedrust-dev, main,
2026-11-16). It pins: Rust `nightly-2026-11-15` (rr_frontend/rust-toolchain.toml), rocq-core 9.2.0, rocq-stdlib 9.1.0,
rocq-equations 1.3.2+9.2, stdpp by commit `14c0bc58...`, Iris via the iris-dev opam repo (theories/refinedrust.opam).
Install path = the README's "install on your system" scripts; the opam switch and frontend are cached on the commit.

## What is in place
- `formal/refinedrust/theories/Chain.v`: the functional spec as Rocq definitions, `validate_chain_spec` = leaf
  content check AND `walk 17` (Lean's walk with the bundle lookup explicit: first candidate whose stored id AND
  content hash match; per node epoch/expiry; root signature; delegated signature, resource, AT-5.1 pk-hash binding,
  attenuation as bit subset, parent holds RIGHT_DELEGATE). Crypto = the 4 Oracle functions as SECTION VARIABLES
  (no Axiom). Non-vacuity `Example`s (accept one tick before expiry; reject at expiry (D-03) and after; reject a relabelled leaf) by `reflexivity`.
- `formal/refinedrust/annotate.py`: builds the harness sources from the SHIPPED dag.rs/types.rs by inserting
  `#[rr::..]` lines only and proves the round trip (delete inserted lines = shipped file, byte for byte). dag.rs is
  never edited. Stage A annotations: the 4 Oracle functions `#[rr::only_spec]` (assumed), `content_hash_matches`,
  `find_parent`, `check_node`, `validate_chain` `#[rr::verify]` (type safety, no UB, no panic), loop variables named.
- `formal/refinedrust/crate`: harness crate; crypto crates are stand-ins via `extern crate self as ..`.
- `formal/refinedrust/probes`: one tiny crate per dag.rs construct, so one CI run lists exactly what the frontend
  accepts.
- `check-proofs.sh`: no Admitted/admit/Axiom/Parameter, no trust_me, assumptions = exactly the 4 Oracle functions.
- Mutants (no_expiry, no_delegate, flip_atten, no_epoch, no_leaf_check) run only after a clean base.

## Expected blockers (from reading the frontend source at the pinned commit; to be confirmed by the probes)
1. `&'static str`: `rr_frontend/translation/src/types/translator.rs` rejects `TyKind::Str` ("RefinedRust does not
   support str"). dag.rs returns `Result<_, &'static str>` from `delegated_signature_check`, `check_node`,
   `validate_chain` and builds `Err("..")` literals.
2. Slices: the same file rejects `TyKind::Slice` ("RefinedRust does not support slices"). `find_parent`,
   `check_node`, `validate_chain` take `all_proofs: &[CapabilityProof]`.
3. `[u8; 32] == [u8; 32]`: the RefinedRust stdlib (stdlib/cmp) has `PartialEq` specs for integer/bool types only, not
   arrays (could be added as a harness-side spec without touching dag.rs).
Blockers 1 and 2 are in `validate_chain`'s own signature, so the frontend cannot translate it as shipped. Fixing them
needs either RefinedRust support for str/slices or a product change (an error enum instead of `&'static str`, and
`&Vec<CapabilityProof>` or an index-based API instead of `&[_]`); that change to dag.rs is the owner's call and was
NOT made.

## Not done yet (by design of round 0)
- Stage B, the functional spec on `validate_chain` (`Ok <-> validate_chain_spec ...`, mapping RefinedRust's default
  struct refinements to `Chain.CP`), is written only as Rocq definitions; attaching it needs a translating frontend.
  Until then the five mutants cannot be killed (stage A only proves safety, which the mutants keep).
- RustBelt itself: RefinedRust's soundness theorem is the RustBelt-style semantic model (Iris, lambda-Rust lineage);
  a stage-A proof would give memory safety and panic freedom of the shipped code in that model.

## Update 2026-12-26: D3 API applied (owner decision 3, 2026-12-25); nothing run
Blockers 1 and 2 above are removed from `validate_chain`'s code: no `&'static str` (errors are the fieldless enum
`ChainError`; its text lives in `chain_error.rs`, all `#[rr::skip]`) and no slice (`&Vec<CapabilityProof>`, `len()`).
Reading the pinned stdlib (stdlib/vec/src/lib.rs @ 2862b1d8) shows `Vec::len` has a spec but the `Index` impls for
`Vec`/slices are commented out, so `v[i]` has no spec. dag.rs therefore indexes the bundle in exactly one function,
`proof_at`, which the harness marks `#[rr::only_spec]`: a std-library assumption (`all[i]` for `i < len`), verified by
Verus (contract) and covered by Aeneas (`proof_at_spec`). check-proofs.sh now requires exactly the 4 Oracle functions +
`proof_at` as only_spec (and its two pre-existing false failures are fixed: a comment in Chain.v and a doc comment in
crate/src/lib.rs matched the grep). New probes: `vec_ref_len`, `vec_index`, `enum_error_result`.

Still true: stage A proves type safety / no UB / no panic only; the functional spec (`Ok <-> validate_chain_spec`) is
NOT attached, so the 5 mutants cannot be killed yet. The workflow now also runs on `proof/validate-chain-api-v2` and on
PRs touching dag.rs. **No RefinedRust run exists for this code: push to GitHub is blocked (403).**
