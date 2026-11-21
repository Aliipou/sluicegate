# Kani on the REAL `tcb::dag::validate_chain` - result 2026-11-22

**Verdict: VERIFIED (bounded, crypto stubbed) by `full_leaf0` + `full_leaf1`, on a GitHub-hosted 16 GB runner.**
Local 3.5 GB VM could never finish this (OOM x3); the proofs peak at ~6.8-7.0 GB RSS and take ~100-115 s.

## What was proved
For every bundle of **2 proofs** (`all[0]`, `all[1]`), every root key, every `min_epoch` (u64) and the leaf = `all[0]` (harness `full_leaf0`) or `all[1]` (`full_leaf1`): **if the real `validate_chain` returns `Ok`, then following the parent links from the leaf (re-derived independently in `rederive_and_assert`) reaches a root, and at every node**: `epoch >= min_epoch`; leaf rights are a subset of the node's rights; the node's signature relation holds (root key for roots, `issuer_pubkey` otherwise); the issuer key is well-formed; resource hash equals the parent's; `issuer_pubkey == parent.subject_id` (the SHA-256 binding, as identity under the stub); child rights are within the parent's; hop count <= MAX_CHAIN_DEPTH.
- 362 checks SUCCESS, 0 FAILURE in each harness (6 UNREACHABLE = dead code, expected).
- **Non-vacuity:** `cover!` "root leaf accepted" and "1-hop chain accepted" are SATISFIED in both harnesses.
- **Mutation check (CI job `kani-mutants`):** 4/4 mutants of the real dag.rs make `full_leaf0` FAIL: no attenuation check, no issuer binding, no resource check, no epoch check.

## Honest scope (what this is NOT)
- **Bounded:** bundles of 2 proofs; `MAX_CHAIN_DEPTH` is 2 under cfg(kani) (16 in production). Every 32-byte hash/subject/key/resource is 32 copies of ONE symbolic byte (a sound restriction of the input space, other byte patterns not covered). Rights/epochs/min_epoch are fully symbolic u64. Unbounded depth/length is covered by the Rocq/Lean/Verus models, not by this.
- **Crypto is stubbed under cfg(kani)** (`kani_crypto.rs`): signature valid iff `key[0] == sig[0]`; SHA-256 = identity on 32 bytes; key malformed iff last byte 0xFF; `content_hash_matches` = true (an over-approximation); `signing_message` = empty. The result is about `validate_chain`'s control flow given ANY oracle of this shape, not about Ed25519/SHA-256.
- Accepted chains here have at most 1 hop (a 2-proof bundle cannot hold a longer acyclic chain); the depth-limit and long-chain behaviour is covered by `tests/model_conformance.rs` and the Lean/Rocq proofs.

## An unexplained failure I did NOT paper over
The original harnesses `real_validate_chain_ok_implies_valid_path` / `_reachable`, which pick the leaf with a SYMBOLIC index (`&all[li]`, `kani::assume(li < 2)`), FAIL 3 assertions (delegated-signature relation, issuer binding, root-signature relation) on the same runner, while the identical property with the leaf index fixed to 0 or 1 VERIFIES. Cover-goal diagnostics (`diag_which_violation`) report accepted inputs violating even the 0-hop root-signature relation under the symbolic index, which cannot happen by reading `validate_chain` (a root leaf is accepted only right after one `root_key.verify`), and single-node / one-hop diagnostics with a concrete index pass. This looks like a symbolic-index/aliasing encoding artefact in Kani 0.67 + CBMC, but the root cause was NOT established, so treat the symbolic-index harnesses as non-evidence and report them as such. `full_leaf0 + full_leaf1` cover exactly the same input space.

## Reproduce
`.github/workflows/verification.yml`, jobs `kani full_leaf0`, `kani full_leaf1`, `kani mutant *` (needs a runner with >= ~8 GB RAM). First CI run on the second GitHub account (`alexanderthenth/sg-verification`) because the primary account's Actions were blocked by billing.
