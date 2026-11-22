# Differential tests: Rust TCB vs Python control plane vs Go port

This is differential TESTING, not proof. Fixtures are produced by the real Rust
code and replayed against the other layers. Agreement on N fixtures says nothing
about inputs outside those N. No production code in any repo was modified.

Fixtures were generated from kernel commit `f272ade6` (git HEAD of this worktree,
via a scratch `git archive` copy, so uncommitted edits cannot leak into the oracle;
see `regen.sh`). SHA-256: `tcb_fixtures.json` = `adaa4072...e0c3`, `v1_fixtures.json` = `7b279d99...4e5`.
Generation is byte-for-byte deterministic (fixed seeds `key(n) = [n;32]`, deterministic ed25519).

## Layout

| Path | What |
|---|---|
| `rust-gen/` | Standalone cargo crate (own `[workspace]`, depends on `authgate-kernel` with `default-features=false`). `gen <dir>` builds honest bundles + mutations, runs each through `CallGate::execute` (the only public TCB entry), writes JSON. `gen verify-v1` is a stdin->stdout live oracle for the legacy v1 engine. |
| `fixtures/tcb_fixtures.json` | 358 v2 TCB cases (action, root pubkey, `now`, Rust decision + reason). u64 as decimal strings, bytes as hex. |
| `fixtures/v1_fixtures.json` | 9 v1 ownership-registry cases for the Go test. |
| `test_python_vs_rust.py` | 12 pytest tests against `decision_os_min` (`DOS_PKG_ROOT` overrides its location; default `../dos-T11`). |
| `go/` | Separate Go module (`replace` -> `authgate-kernel-go`), 4 tests. |
| `regen.sh`, `run_tests.sh` | regenerate fixtures from git HEAD / run Python + Go tests. |

## How to run

```
# regenerate (optional; Rust, -j 1, CARGO_TARGET_DIR=D:/sg-target)
PRISTINE_DIR=D:/dt-pristine ./regen.sh
# Python
python -m pytest test_python_vs_rust.py -q -p no:cacheprovider --rootdir=. -c /dev/null
# Go (needs a Go toolchain; none was installed here, go1.22.5 was unpacked to D:/go-toolchain-dl)
cd go && DT_GEN_BIN=D:/dt-pristine/gen-pristine.exe CGO_ENABLED=0 GOFLAGS=-mod=mod go test -v ./...
```
Python 12 passed, Go 4 passed (with `DT_GEN_BIN`; without it the live-oracle Go test skips).
"Pass" means: every non-divergent case agrees AND every divergence listed below is still
exactly as recorded (pinned). A fixed or newly appearing divergence turns the test red.

## TCB fixture composition (358 cases; 123 Permit / 235 Deny)

honest 4, chain depth 5 (15..20 delegations; limit is 16), binding-hash tamper 14 (unsealed),
structure 1, subject 2, resource 1, rights 7, expiry 7, epoch 6+1, signature 8, attenuation/delegation 8,
expiry-attenuation 3, multi-cap 6, revocation 8, consent 20, replay 1, and an exhaustive
rights-lattice sweep of 256 (4 bits R/W/D/X, parent x child, required = child; 81 Permit).
Most mutations are re-sealed (binding hash recomputed) so they reach the inner check
instead of being stopped by the canonical gate.

## What IS compared

* Rust vs Python (`decision_os_min.attenuation.AuthorityGraph`, `spentstore`): attenuation
  (rights subset, exhaustive 256), expiry boundary, expiry ceiling across delegation,
  revocation of a delegator, replay. Rights bits are mapped to tool names r/w/d/x.
* Rust v1 engine vs Go: result decoding; what a Go client actually sends (decode + re-encode
  through the Go structs) judged by the live Rust `engine::verify`; FFI symbol/include contract;
  a scope check that Go contains no TCB logic.

## What is NOT compared (no equivalent exists)

* Python has no ed25519 capability chains, no resource hash, no epoch / `min_epoch`, no consent,
  no canonical binding hash, no chain-depth limit, no root-key parameter (`test_no_python_equivalent_...`
  asserts this by source scan so a future addition forces new cases). Python's macaroon HMAC is
  not compared to Rust signatures. Python decision signing (kernel.py, sealed.py tickets) was not
  differentially tested against anything.
* The Go port does NOT implement or call the v2 TCB: it is Go structs + a CGO call into the
  legacy v1 ownership-registry C ABI. None of the 358 v2 fixtures can run in Go.
* Go CGO path was not executed end to end (it does not build, see G1); the Go "request" test
  uses the Rust engine via the `gen` binary, not the C ABI.
* Not covered: Kani/Lean proofs, `sequence.rs`, `multi_agent`, fuzzing, concurrency of spent-stores,
  `OPA`/`Cedar` PDP adapters, time zones/clock skew.

## Divergences and findings (all pinned in tests)

Rust-side behaviours (not Python/Go divergences, but surprising; observed from real Rust output):

* R1. **FIXED** (`validate_chain` now takes `now` and rejects any expired chain node: "delegation chain node has expired"; fixtures regenerated). Was: intermediate expiry is not checked and child expiry may exceed parent's (`dag.rs:~118`
  `validate_chain` checks only epoch/sig/resource/rights per node; `engine.rs:~57` checks expiry on
  the leaf only). Fixtures `expiry_parent_expired_leaf_valid`, `expiry_child_outlives_parent_now_3000`
  -> Permit (also at now=3000 when the parent expired at 2000).
* R2. **FIXED** (a parent without RIGHT_DELEGATE is rejected: "delegation chain parent lacks the delegate right"; 28 sweep cases + `deleg_parent_lacks_delegate_right` flipped Permit -> Deny). Was: `RIGHT_DELEGATE` is not enforced: a delegator whose proof lacks DELEGATE can delegate
  (`deleg_parent_lacks_delegate_right` -> Permit; `dag.rs` attenuation check is a plain subset).
* R3. ALL capabilities addressed to the actor must individually validate and each must cover
  `required_rights` (`engine.rs` loop over `subject_id == actor_id`). An actor holding a good
  cap plus an expired one is denied; holding R and W caps separately is denied for required R.
  Safe direction, but possibly unintended (`multi_actor_caps_*`).
* R4. A valid root-signed revocation of ANY bundled cap denies the request, even one outside the
  actor's chain (`revoke_unrelated_bundle_cap`). Future-dated `revoked_at` also revokes.
* R5. **FIXED** together with the consent trust anchor: the grantor must differ from the actor AND hold root-chained authority (RIGHT_CONSENT_GRANT) over the resource; 8 new consent cases; `consent_self_granted_by_actor` flipped Permit -> Deny. Was: consent has no grantor/grantee separation check: actor can self-grant (`consent_self_granted_by_actor` -> Permit).
  The TCB docs acknowledge `requires_consent` is adapter-set; this is the grantor-identity gap.
* R6. TCB is stateless: identical sealed action replays -> Permit twice (`replay_identical_action_twice`).
  Replay protection lives only in callers (Python spent-store).

Python (`decision_os_min`) vs Rust:

* D1. Expiry boundary off-by-one: Rust valid iff `expiry >= now`; Python expired iff `now >= expiry`
  (`attenuation.py:190,297,327`, `execute.py:206`, `sealed.py:217`). At `expiry == now` Rust Permit, Python
  deny. Fail-closed direction. Cases: `expiry_exp_equal_now`, `now_1000_expiry_1000`.
* D2. **FIXED** (decision-os-min branch `fix/revoke-cascade`; the test is now a regression guard). Was: revocation did not cascade: `AuthorityGraph.revoke` (`attenuation.py:136-139`) edits only root grants;
  macaroons already minted by the revoked delegator keep working (`holds(B)` stays True after
  `revoke(A)`). Rust denies when the parent proof is revoked (`revoke_parent_root_signed`). This is
  the security-relevant one (fail-open). Also there is no API to revoke a single macaroon.
* D3. Over-asking: Rust denies a child exceeding its parent; Python silently mints the intersection
  (`attenuation.py` `delegate`). No amplification (checked exhaustively, `test_python_never_amplifies_beyond_parent`),
  but no error either. Empty child: Rust Permit (required=0) vs Python `AttenuationError` (16 of 256 sweep cases).
* D4-note. Python is stricter than Rust on expiry ceilings (clamps child to parent, refuses to mint
  from an expired parent) - these were Python-better; Rust now enforces intermediate expiry too (R1 fixed).
* D6. Python has no delegate-right concept: any holder of a tool can delegate it (`AuthorityGraph.delegate`). Rust now requires RIGHT_DELEGATE of every parent (R2 fixed), so for a parent lacking it Python mints a delegation that Rust denies (19 of the 256 sweep cases). Design difference (macaroon-style attenuation); not changed.
* D5. Replay: only Python has a spent-set; see R6. No disagreement in the layering sense, but the
  Rust TCB alone does not stop replay.

Go port vs Rust:

* G1. **FIXED** (header, cgo wrapper and include path now match the exported `authgate_kernel_*` symbols; CI job `go-port` links and runs it). Was: FFI link break: `verify.go:40` calls `C.freedom_kernel_verify`; `authgate-kernel/include/freedom_kernel.h:76`
  declares it; `authgate-kernel/src/ffi.rs:28` exports `authgate_kernel_verify`. The `#cgo CFLAGS`
  include path `-I../../freedom-kernel/include` (`verify.go:13`) does not exist.
  `CGO_ENABLED=1 go build ./...` fails: `fatal error: freedom_kernel.h: No such file or directory`.
  Net: the Go port cannot be built as shipped.
* G2. **FIXED** (`types.go` now has the trust-domain fields; a re-encoded request is decided like the original; regression guard in `TestV1GoRequestEncodingVsRust`). Was: fail-open field loss: Go structs (`types.go`) lack `trust_domain` (resource, claim, action),
  `delegation_depth`, and registry `trust_domains`. A request re-encoded by Go drops them, and the
  Rust engine then permits what it denies: `cross_domain_read_denied` deny -> PERMIT.
  Unmarshal+Marshal of any request through Go silently strips the trust-domain boundary.
* G3. **FIXED** (`ClaimWire.UnmarshalJSON` applies the serde defaults). Was: zero-value defaults differ: Rust serde defaults `can_read=true`, `confidence=1.0` when omitted;
  Go decodes omitted fields as `false`/`0` and re-emits them explicitly, so a Rust-permitted request
  becomes denied (`claim_defaults_omitted`, fail-closed).
* G5. **FIXED**, found by the new end-to-end test: a nil Go slice marshalled as `"machine_owners": null`, which Rust's `Vec` field rejects (every request without machine owners failed with -1). `omitempty` fixes it.
* G4. Scope: Go has no TCB logic at all (no signature, epoch, chain, or consent checking).

## Caveats

* Pinned divergences encode current behaviour at the commit above. Another agent was editing
  `authgate-kernel/src/tcb/engine.rs` (uncommitted, `c.revocable` -> `true`) while this was built;
  fixtures were therefore generated from a clean `git archive` of HEAD. Against that mutant, the
  fixture `consent_revoked_nonrevocable` (expects Permit) is the case that would flag it, but a Rust-side
  replay harness for that is not included here.
* The Python mapping (bits -> tool names, `AuthorityGraph` as "delegator minting authority") is an
  analogy chosen by the test author; the two systems verify different artifacts (minted+signed
  chain at verify time vs HMAC macaroon at mint/hold time).
* Line numbers for Rust were read at commit `f272ade6`; the `~` ones are approximate.
