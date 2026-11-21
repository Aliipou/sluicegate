# Verification approaches for the delegation-chain walk (authgate-kernel/src/tcb/dag.rs `validate_chain`) - run 2026-11-21
Every line below says what was ACTUALLY run and what it does and does not establish. "Model" = a hand-written copy of the control flow.

| # | Approach | Target | Result | Strength / scope |
|---|---|---|---|---|
| 1 | **Rocq + Iris/HeapLang** (formal/iris) | HeapLang model, list + bundle-lookup + keys | **Machine-checked**, 17 `Print Assumptions` blocks, only `sig_ok`/`sig_ok_pred`/`sig_ok_spec` | Unbounded depth/length; hash `H` arbitrary (hypothesis); 13/13 + 12/12 + 10/10 mutants killed. Model, not source. |
| 2 | **Lean 4** (formal/lean4/FreedomKernel/Chain.lean) | Pure model, sig/binding as Bool fields | **Builds (exit 0)**; `walk_sound`, `walk_hops`, `walk_rights` depend only on propext/Classical.choice/Quot.sound; 0 sorry/axiom | Unbounded; no oracle assumption (crypto abstracted to Bool fields). Model, not source. |
| 3 | **Verus** (formal/verus, T9) | Rust copy of the walk (rights, epoch, resource, lookup) | **9 verified, 0 errors** (Verus 0.2026.11.02); 4/4 mutants fail verification | Unbounded chain length; proves on a hand copy of the Rust loop; sig/binding omitted (model accepts a superset). |
| 4 | **Kani** on the model (verif/kani in sg-rust-verif-lab) | Rust model, 4 symbolic nodes, depth 16 | **3 harnesses verified** + non-vacuity covers + attenuation mutant killed | Bounded (4 nodes). Model, not source. |
| 5 | **Differential / conformance test** (authgate-kernel/tests/model_conformance.rs) | the REAL `validate_chain`, real Ed25519 + SHA-256 | **Agrees on ~180k (bundle, leaf) pairs** incl. which check fires first; exact depth boundary; **8/8 mutants of the real dag.rs detected** | Testing, not proof; but it is the only check that runs the production function with real crypto. |
| 6 | **Kani on the REAL dag.rs** (authgate-kernel/src/tcb/dag_kani.rs, crypto stubbed under cfg(kani)) | the real function | **NO RESULT: blocked by memory.** Compiles and starts; CBMC exhausts the 3.4 GB VM even at depth 2 / 2-proof bundle (watchdog tripped at 59 MB free) | Harness + stubs are committed and ready for a larger machine. Do not cite as verified. |
| 7 | Creusot / Prusti / Flux / Aeneas / RefinedRust | - | **NOT RUN.** Not installed; spec drafts only in sg-rust-verif-lab verif/{creusot,prusti,flux,aeneas,refinedrust}. Installing them needs why3/solvers/pinned nightlies and Aeneas/RefinedRust builds that this 2-CPU / 3.4 GB VM could not complete earlier. | No claim. |

## Cross-checks that connect the approaches
- Same check order everywhere: depth, epoch, signature (key = root key for roots, issuer key otherwise), root-return, parent lookup by stored id, resource, binding `H(issuer_key) = subject(parent)`, attenuation `child & !parent == 0`. The conformance test asserts this order on the real code (a swap of two checks is detected).
- `no_excess_subset` (Rocq) and `NoExcess` (Lean) are the same predicate; `no_excess_u64` ties the unbounded form to u64.

## Findings along the way
- `formal/kani/prop_chain.rs` (pre-existing) does NOT run `validate_chain`: its own comment says "we stub the chain validation" and it re-checks bit arithmetic on locals. It gives no assurance about dag.rs. Treat it as vacuous w.r.t. the code.
- `authgate-kernel/src/kani_proofs.rs` (pre-existing) no longer compiles (stale `kani::assert!` API; wire structs have since gained fields `trust_domain`, `delegation_depth`, ...). It is now gated behind the off-by-default feature `kani-engine-proofs` so that Kani can build the TCB harness. Repair is a separate job.
- `validate_chain` finds a parent by the STORED `proof_hash` field and never recomputes it, and no caller in this crate recomputes it either (grep of src/). An attacker-supplied bundle can therefore contain duplicate ids / cycles (the models cover this; only the depth bound stops cycles) and can relabel a validly signed proof with another proof's id. The child's signature commits to `parent_hash` but not to the parent's CONTENT. Whether this is exploitable depends on callers outside this development. NOT changed (it is a protocol-level decision); recommend recomputing `SHA256(canonical bytes with proof_hash = 0)` for any proof used as a parent.
- `expiry` is not checked by `validate_chain` and not modelled.

## Production-code changes made (all behaviour-preserving; 306/306 lib tests + conformance pass)
- dag.rs / engine.rs / call_gate.rs / consent.rs: crypto imports are `cfg(not(kani))` / `cfg(kani)` pairs; `signing_message_for()` forwarding helper; `MAX_CHAIN_DEPTH` is `pub(crate)` (16 normally, 2 under cfg(kani)).
- lib.rs / Cargo.toml: legacy engine Kani harnesses gated behind feature `kani-engine-proofs` (default off).
- New cfg(kani)-only files: src/tcb/kani_crypto.rs, src/tcb/dag_kani.rs. New test: tests/model_conformance.rs.
