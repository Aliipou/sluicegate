# Verus directly on the shipped `validate_chain` (authgate-kernel/src/tcb/dag.rs), sluicegate main

Branch `refine/verus-dag-main` (local commit; based on sluicegate `origin/main` @ `80b28ed`). It replaces
`refine/verus-dag-direct` (based on `ci/verification` @ `cac26bc`), which is kept unchanged: re-pointing it would
need a force-push.

## One dag.rs for both proofs (Verus + Aeneas)

dag.rs here is the Aeneas agent's Aeneas-subset rewrite of main's `validate_chain` (worktree
`refine/aeneas-validate-chain-main`, its dag.rs sha256 `664b3ecf...617b`, uncommitted when taken on 2026-12-22)
**plus insertions only**: `git diff --no-index <aeneas dag.rs> dag.rs` = `449 insertions(+)`, 0 deletions. Every
inserted line is a `#[cfg_attr(verus_keep_ghost, ..)]`, a `#[cfg(verus_keep_ghost)]` item (the `verus!` spec block,
the `vstd` import), a `proof!{..}` call, the no-op `macro_rules! proof` for non-Verus builds, or a comment. Aeneas
(Charon) never sets `verus_keep_ghost`, so it sees exactly its own file's code. types.rs takes the Aeneas literal
`RIGHT_DELEGATE = 0b100` and adds `#[cfg_attr(verus_keep_ghost, verus_verify)]` (+ a cfg-gated `vstd` import);
`dag_equiv_tests.rs` is the Aeneas agent's file, copied unchanged (dag.rs mounts it under `cfg(test)`).
If the Aeneas agent adopts this dag.rs/types.rs verbatim, both proofs are about one identical file.

### Layout and the TCB LOC gate (owner decision 2026-12-22)
- dag.rs keeps only the contracts (`#[cfg_attr(verus_keep_ghost, verus_spec(..))]` requires/ensures/invariants) and
  three `proof!{..}` hints; every spec fn, proof fn and lemma is in `tcb/dag_spec.rs`, declared
  `#[cfg(verus_keep_ghost)] #[path = "dag_spec.rs"] pub mod spec;` and itself `#![cfg(verus_keep_ghost)]`.
- The ci.yml "TCB v2 full-path LOC ceiling" now counts executable lines only (`scripts/tcb_exec_loc.py`): ghost
  spans (`cfg(verus_keep_ghost)` items, `cfg_attr(verus_keep_ghost, ..)`, no-op `proof!`, ghost-only files) are
  skipped; a `cfg(verus_keep_ghost)` on a non-item is an error. Counted: engine 397, dag 238 (+dag_spec 0), call_gate
  414, sequence 209, types 215 = **1473 / 1500**.
- Soundness of the exclusion: CI step "TCB ghost exclusion is sound" builds the crate with all ghost spans removed
  and requires the same MIR as the real crate (`scripts/tcb_ghost_mir_check.sh`; locally IDENTICAL, 50100 MIR lines).
  `scripts/tcb_exec_loc_selftest.py` (CI step) shows exec code cannot be hidden: `cfg(not(..))`/`cfg(any(..))`,
  markers in comments/strings, braces in literals, exec code on a ghost item's line, a non-no-op `proof!`, and
  ghost cfgs on statements/match arms; plus a negative control (hiding an exec fn changes the MIR).
- Clippy: `find_parent`, `check_node`, `validate_chain` carry a scoped `#[allow(clippy::indexing_slicing)]` citing
  `validate_chain_complete` (Aeneas/Lean: the extracted function always returns `ok`, never panics) and the Verus
  bounds checks.

Main's semantics vs the previous (cac26bc) target: no kani cfgs; `content_hash` is a shared `pub(crate)` function
(engine.rs revocation uses it); `MAX_CHAIN_DEPTH = 16` private; and the **leaf check (RT31-1)**: `validate_chain`
first refuses a leaf whose stored `proof_hash` is not its content hash. The rewrite moves the per-node checks into
`check_node -> Result<Step, _>` and the parent lookup into an index loop `find_parent`, same order, same errors.

## Status (2026-12-22)

| What | Result | Where it ran |
|---|---|---|
| Verus on dag.rs + types.rs (main semantics, leaf check) | **18 verified, 0 errors** | locally, Verus 0.2026.12.20.7c69201, rustc 1.100.1, Z3 4.16.0 |
| 11 mutants of the executable code, incl. `no_leaf_check` | **11/11 killed** (`17 verified, 1 errors`, postcondition not satisfied) | locally (`verif-inputs/verus-direct/mutants.py`) |
| Erasure: normal-build MIR, annotated vs the Aeneas file without annotations | **identical** (whole crate, positions masked, 50100 lines) | locally, stable 1.96.0-gnu |
| `cargo test --lib --no-default-features` on this tree | after the dag_spec.rs split, with the Aeneas agent's updated equiv tests (cca8a71): **317 passed, 0 failed**. Earlier (5918f27) 316 passed, 1 failed: the Aeneas agent's WIP `equiv_tests::aeneas_subset_rewrite_is_behaviour_equivalent_to_the_original`; its `assert_eq!(new, old)` held for all 2000 random scenarios, the failing line is the generator-coverage check (`malformed issuer pubkey` never produced). All 15 `tcb::dag::tests` pass | locally |
| Real-crate Verus run (real ed25519-dalek/sha2) | NOT RUN for this commit. Job: `.github/workflows/verus-dag.yml` (triggers on this branch), `scripts/verus_dag.sh`. The previous target passed there (run 51032075752, 14 verified) | CI on the private repo, when pushed |

Local runs check the crate root `verif-inputs/verus-direct/lib.rs`, which mounts the product files
`authgate-kernel/src/tcb/{types,dag}.rs` by `#[path]` (the shipped bytes), with a stand-in
`consent::ConsentRecord` and API-shaped stand-in rlibs for `ed25519_dalek`, `sha2`, `subtle`
(`verif-inputs/verus-direct/fake/`). The stand-ins only serve name resolution: every function that calls crypto is
`external_body` with an uninterpreted contract, so no crypto body is part of the proof.

## Mechanism
Attribute-style Verus, every annotation gated on `cfg(verus_keep_ghost)` (set ONLY by the Verus driver). In cargo
builds rustc drops `cfg_attr(verus_keep_ghost, ..)` during cfg-stripping, the `verus!` block is cfg'd out and
`proof!{..}` expands to nothing. No new dependency (no `vstd` in Cargo.toml/Cargo.lock). lib.rs gains
`#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]` (attributes on loops/statements).

## The specification (verbatim from dag.rs and dag_spec.rs)

Top-level contract (no `requires`: it holds for every input):
```rust
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok <==> chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now),
))]
pub fn validate_chain(
```
Per-function contracts of the verified code:
```rust
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is None ==> forall|j: int| 0 <= j < all_proofs@.len() ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        r is Some ==> is_first_candidate(all_proofs@, *parent_hash, r->0 as int),
))]
fn find_parent(all_proofs: &[CapabilityProof], parent_hash: &[u8; 32]) -> Option<usize> {

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Ok(Step::Accept) <==> node_accepts(*current, *root_key, min_epoch, now),
        r matches Ok(Step::Parent(i)) ==> i < all_proofs@.len()
            && node_steps_to(*current, all_proofs@, min_epoch, now, all_proofs@[i as int]),
        r is Err ==> !node_accepts(*current, *root_key, min_epoch, now)
            && !node_has_step(*current, all_proofs@, min_epoch, now),
))]
fn check_node(
```
Loop specs (termination is proved too; `depth += 1` cannot overflow):
```rust
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= all_proofs@.len(),
            forall|j: int| 0 <= j < i ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        decreases all_proofs@.len() - i,
    ))]
    while i < all_proofs.len() {

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            1 <= depth <= MAX_CHAIN_DEPTH + 1,
            next < all_proofs@.len(),
            chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now)
                == walk_ok(all_proofs@[next as int], all_proofs@, *root_key, min_epoch, now, depth as nat),
        decreases MAX_CHAIN_DEPTH + 1 - depth,
    ))]
    loop {
```
Crypto boundary contracts (`external_body`; the four functions are the Lean `Oracle` fields, and
`content_hash_matches` is verified on top of `content_hash`):
```rust
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(h => ensures h == spec_content_hash(*p)))]
pub(crate) fn content_hash(p: &CapabilityProof) -> [u8; 32] {

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_root_sig_ok(*root_key, *p)))]
fn root_signature_ok(root_key: &VerifyingKey, p: &CapabilityProof) -> bool {

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r is Ok <==> spec_deleg_sig_ok(*p)))]
fn delegated_signature_check(p: &CapabilityProof) -> Result<(), &'static str> {

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_issuer_key_id(*p)))]
fn issuer_key_id(p: &CapabilityProof) -> [u8; 32] {

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_content_hash_ok(*p)))]
fn content_hash_matches(p: &CapabilityProof) -> bool {
```
Spec block in tcb/dag_spec.rs (types, uninterpreted crypto, rules):
```rust
// ── Types used by the verified code: the product types are TRANSPARENT (fields checked against types.rs);
//    the ed25519 key is opaque. ─────────────────────────────────────────────────────────────────────────────────
#[verifier::external_type_specification]
pub struct ExCapabilityProof(CapabilityProof);

#[verifier::external_type_specification]
pub struct ExIssuerRef(IssuerRef);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExVerifyingKey(VerifyingKey);

// ── Crypto boundary: UNINTERPRETED (only "a function of its inputs" is assumed). One per Oracle field. ─────────
/// SHA-256 of `p`'s canonical bytes with `proof_hash` zeroed (`content_hash`).
pub uninterp spec fn spec_content_hash(p: CapabilityProof) -> [u8; 32];
/// Oracle.rootSigOk (`root_signature_ok`).
pub uninterp spec fn spec_root_sig_ok(root_key: VerifyingKey, p: CapabilityProof) -> bool;
/// Oracle.delegSigOk (`delegated_signature_check` returns Ok).
pub uninterp spec fn spec_deleg_sig_ok(p: CapabilityProof) -> bool;
/// Oracle.pkHash: SHA-256(p.issuer_pubkey) (`issuer_key_id`).
pub uninterp spec fn spec_issuer_key_id(p: CapabilityProof) -> [u8; 32];

/// MAX_CHAIN_DEPTH (16). `validate_chain` asserts the exec constant equals this.
pub open spec fn spec_max_chain_depth() -> int {
    16
}

// ── The rules ───────────────────────────────────────────────────────────────────────────────────────────────
// (`=~=` on [u8; 32] is byte-wise equality, i.e. `==`, which is how `==` executes on arrays.)

/// Oracle.contentOk: the stored id is the content hash.
pub open spec fn spec_content_hash_ok(p: CapabilityProof) -> bool {
    spec_content_hash(p) =~= p.proof_hash
}

/// No node is expired at `now` and none predates `min_epoch`.
pub open spec fn node_fresh(p: CapabilityProof, min_epoch: u64, now: u64) -> bool {
    p.epoch >= min_epoch && p.expiry >= now
}

/// Attenuation as a bit subset: no bit of `c` outside `p`.
pub open spec fn rights_subset(c: u64, p: u64) -> bool {
    c & !p == 0u64
}

pub open spec fn holds_delegate(r: u64) -> bool {
    r & RIGHT_DELEGATE != 0u64
}

/// A bundle proof that may stand for the parent with id `h`: stored id matches AND content hashes to it.
pub open spec fn is_candidate(q: CapabilityProof, h: [u8; 32]) -> bool {
    q.proof_hash =~= h && spec_content_hash_ok(q)
}

pub open spec fn is_first_candidate(all: Seq<CapabilityProof>, h: [u8; 32], i: int) -> bool {
    &&& 0 <= i < all.len()
    &&& is_candidate(all[i], h)
    &&& forall|j: int| 0 <= j < i ==> !is_candidate(#[trigger] all[j], h)
}

/// The parent of a node with parent id `h`: the FIRST candidate in the bundle.
pub open spec fn first_parent(all: Seq<CapabilityProof>, h: [u8; 32]) -> Option<CapabilityProof> {
    if exists|i: int| is_first_candidate(all, h, i) {
        Some(all[choose|i: int| is_first_candidate(all, h, i)])
    } else {
        None
    }
}

pub open spec fn parent_hash_of(i: IssuerRef) -> [u8; 32] {
    match i {
        IssuerRef::Delegated { parent_hash } => parent_hash,
        IssuerRef::Root => arbitrary(),
    }
}

/// Per-hop conditions child `c` -> parent `p`: same resource, AT-5.1 binding, attenuation, delegate right.
pub open spec fn hop_ok(c: CapabilityProof, p: CapabilityProof) -> bool {
    &&& p.resource_hash =~= c.resource_hash
    &&& spec_issuer_key_id(c) =~= p.subject_id
    &&& rights_subset(c.rights, p.rights)
    &&& holds_delegate(p.rights)
}

/// One delegation hop child `c` -> parent `p` (everything except freshness).
pub open spec fn link_ok(c: CapabilityProof, p: CapabilityProof, all: Seq<CapabilityProof>) -> bool {
    &&& c.issuer is Delegated
    &&& spec_deleg_sig_ok(c)
    &&& first_parent(all, parent_hash_of(c.issuer)) == Some(p)
    &&& hop_ok(c, p)
}

/// `check_node` returns Accept exactly here.
pub open spec fn node_accepts(cur: CapabilityProof, root_key: VerifyingKey, min_epoch: u64, now: u64) -> bool {
    node_fresh(cur, min_epoch, now) && cur.issuer is Root && spec_root_sig_ok(root_key, cur)
}

/// `check_node` returns Parent(i) with all[i] == `par`.
pub open spec fn node_steps_to(
    cur: CapabilityProof,
    all: Seq<CapabilityProof>,
    min_epoch: u64,
    now: u64,
    par: CapabilityProof,
) -> bool {
    node_fresh(cur, min_epoch, now) && link_ok(cur, par, all)
}

pub open spec fn node_has_step(cur: CapabilityProof, all: Seq<CapabilityProof>, min_epoch: u64, now: u64) -> bool {
    &&& first_parent(all, parent_hash_of(cur.issuer)) is Some
    &&& node_steps_to(cur, all, min_epoch, now, first_parent(all, parent_hash_of(cur.issuer))->0)
}

/// `path` (leaf first) is a valid chain of at most `bound` nodes ending in a root grant.
pub open spec fn path_ok(
    path: Seq<CapabilityProof>,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
    bound: int,
) -> bool {
    &&& 1 <= path.len() <= bound
    &&& forall|i: int| 0 <= i < path.len() ==> node_fresh(#[trigger] path[i], min_epoch, now)
    &&& forall|i: int| 0 <= i < path.len() - 1 ==> link_ok(#[trigger] path[i], path[i + 1], all)
    &&& path.last().issuer is Root
    &&& spec_root_sig_ok(root_key, path.last())
}

/// THE POSTCONDITION. `validate_chain` returns Ok iff:
///  * the leaf's stored proof_hash equals its content hash (RT31-1), and there is a chain leaf = path[0] -> ... ->
///    path[n-1] with
///  * linkage: each path[i+1] is the FIRST bundle proof whose stored id is path[i]'s parent_hash and whose content
///    hashes to that id; path[n-1] is issued by Root; n <= MAX_CHAIN_DEPTH + 1 (16 delegations);
///  * attenuation: leaf.rights ⊆ path[i].rights for EVERY node (bit subset), and child ⊆ parent on every hop;
///  * every parent (path[i], i >= 1) holds RIGHT_DELEGATE;
///  * every node: expiry >= now and epoch >= min_epoch;
///  * same resource on every hop; issuer_key_id(child) == parent.subject_id (AT-5.1);
///  * every delegated node passes delegSigOk; the root grant passes rootSigOk under `root_key`.
pub open spec fn chain_valid(
    leaf: CapabilityProof,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> bool {
    &&& spec_content_hash_ok(leaf)
    &&& exists|path: Seq<CapabilityProof>|
        #[trigger] path_ok(path, all, root_key, min_epoch, now, spec_max_chain_depth() + 1)
            && path[0] == leaf
            && forall|i: int| 0 <= i < path.len() ==> rights_subset(leaf.rights, #[trigger] path[i].rights)
}

/// Lean's `walk` (Chain.lean) with the parent lookup explicit: the walk from `cur` at depth `d` reaches a root.
pub open spec fn walk_ok(
    cur: CapabilityProof,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
    d: nat,
) -> bool
    decreases spec_max_chain_depth() + 1 - d,
{
    if d > spec_max_chain_depth() {
        false
    } else if node_accepts(cur, root_key, min_epoch, now) {
        true
    } else if node_has_step(cur, all, min_epoch, now) {
        walk_ok(first_parent(all, parent_hash_of(cur.issuer))->0, all, root_key, min_epoch, now, d + 1)
    } else {
        false
    }
}
```

Proved lemmas: `lemma_subset_trans`, `lemma_subset_refl` (`by (bit_vector)`), `lemma_first_parent_is`
(`find_parent`'s index is `first_parent`), `lemma_path_attenuated`, `lemma_walk_ok_iff_path` (both directions,
induction on depth), `lemma_walk_ok_iff_chain_valid`, `lemma_non_vacuous`.

### Rule-by-rule
| TCB rule | In `chain_valid` |
|---|---|
| leaf identity (RT31-1) | `spec_content_hash_ok(leaf)` (mutant `no_leaf_check` is killed) |
| parent linkage | `link_ok`: `first_parent(all, parent_hash) == Some(path[i+1])` = first bundle proof with stored id == parent_hash AND content hash == stored id; last node `issuer is Root` |
| depth bound | `path.len() <= spec_max_chain_depth() + 1` (17 nodes = 16 hops); `MAX_CHAIN_DEPTH as int == 16` asserted in the body |
| attenuation (bit subset) | `rights_subset(child, parent)` per hop AND `rights_subset(leaf.rights, path[i].rights)` for every node; `c & !p == 0` |
| every parent holds RIGHT_DELEGATE | `holds_delegate(p.rights)` per hop (`RIGHT_DELEGATE` read from types.rs) |
| no node expired at `now` / epoch | `node_fresh`: `expiry >= now && epoch >= min_epoch` for every node |
| signatures | delegated: `spec_deleg_sig_ok(c)`; root: `spec_root_sig_ok(root_key, last)` |
| hashes | parent content hash (`is_candidate`), AT-5.1 `spec_issuer_key_id(c) == p.subject_id` |
| resource propagation | `p.resource_hash == c.resource_hash` per hop |

### Differences from the Lean model (formal/lean4/FreedomKernel/Chain.lean, ChainBundle.lean)
- The crypto boundary is the same four functions as the Lean `Oracle` (rootSigOk, delegSigOk, contentOk via
  `content_hash`, pkHash), all uninterpreted here: the theorem holds for every behaviour of them.
- `walk_ok` is Lean's `walk` with the bundle lookup explicit (first candidate, content hash re-checked) and the
  depth guard `d > 16`; `chain_valid` states every rule for EVERY node of the path and the result is an iff
  (Lean's `walk_sound` gives one direction and leaf/root facts).
- Same boundaries: `expiry < now` fails, `epoch < min_epoch` fails, 17 nodes accepted, 18 refused.

## Assumptions and trusted base
- Verus 0.2026.12.20.7c69201 (rust_verify, its rustc 1.100.1), Z3 4.16.0, vstd 0.0.0-2026-12-20-0236 (its specs of
  slice indexing/len, `[u8; 32] ==` and `axiom_array_ext_equal`).
- `external_body` (bodies trusted, contracts uninterpreted): exactly the 4 crypto-boundary functions
  `content_hash`, `root_signature_ok`, `delegated_signature_check`, `issuer_key_id`. Their contracts only say
  "the result is a function of the inputs" (`== spec_..(*p)`); `delegated_signature_check` also: Ok iff
  `spec_deleg_sig_ok`.
- 4 `uninterp spec fn`s (above); `CapabilityProof`/`IssuerRef` transparent external types (field layout checked
  against types.rs); `VerifyingKey` opaque (`external_type_specification` + `external_body`).
- Audit (`grep -nE "external_body|uninterp|assume_specification|admit\(|assume\(" dag.rs dag_spec.rs types.rs`): 4
  `verus_verify(external_body)` (the crypto functions), 1 `#[verifier::external_body]` (the opaque `VerifyingKey`
  type), 4 `uninterp`. No `assume_specification`, no `admit`, no `assume(`, no `assume(false)`.

## NOT covered
- engine.rs (leaf vs action, revocation lookup via `content_hash`, binding hash), consent.rs, call_gate.rs, FFI and
  Python layers.
- types.rs serialization (`signing_message`, `to_canonical_bytes`) and Ed25519/SHA-256 themselves (abstracted).
- Error strings: the spec says only Ok vs Err (`dag_equiv_tests.rs` checks the strings against main's original).
- The real-crate Verus run for THIS commit (CI not yet run; see Status).

## Evidence

### 1. Verus run
```
$ verus --version   ->  Version: 0.2026.12.20.7c69201, Profile: release
$ VERUS=.../verus.exe RUSTC=.../1.100.1-x86_64-pc-windows-msvc/bin/rustc.exe bash verif-inputs/verus-direct/run.sh
verification results:: 18 verified, 0 errors
```
CI: `.github/workflows/verus-dag.yml` (`verus-dag-direct` on the real crates via `scripts/verus_dag.sh`, then the
mutant matrix). No CI URL for this commit yet.

### 2. Erasure
`git diff --stat 80b28ed` on the product sources:
```
 authgate-kernel/src/lib.rs                 |   2 +
 authgate-kernel/src/tcb/dag.rs             | 633 ++++++++++++++++++++++++++---
 authgate-kernel/src/tcb/dag_equiv_tests.rs | 239 +++++++++++   (Aeneas agent's file, cfg(test))
 authgate-kernel/src/tcb/types.rs           |   6 +-
```
dag.rs vs main is the Aeneas-subset refactor (63 deletions) plus the annotations. Separated:
- vs the Aeneas file: 449 insertions, 0 deletions (above);
- `verif-inputs/verus-direct/mir_erasure.sh <Aeneas tree without annotations> <this tree>`, whole-crate normal-build
  MIR, positions masked:
```
6da839ab51f71b77ee6d0d4341ff36c9acea8f031faed1b38955aa0e44381339  base.norm
6da839ab51f71b77ee6d0d4341ff36c9acea8f031faed1b38955aa0e44381339  after.norm
NORMALIZED MIR IDENTICAL (50100 lines)
```
- behaviour of the refactor vs main: `dag_equiv_tests.rs` (2000 random scenarios, `assert_eq!` held for all; see
  Status for its open coverage assertion) and the 15 unchanged `tcb::dag::tests` (pass).

### 3. Mutants (Verus must FAIL each; `python verif-inputs/verus-direct/mutants.py`)
```
KILLED   no-expiry          exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-delegate-right  exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   weaken-subset      exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-attenuation     exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-epoch           exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-resource        exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-binding         exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   depth-off-by-one   exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no-content-hash    exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   no_leaf_check      exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
KILLED   expiry-boundary    exit=1 'verification results:: 17 verified, 1 errors' first: error: postcondition not satisfied
```
`no_leaf_check`: `if !content_hash_matches(leaf) {` -> `if false && !content_hash_matches(leaf) {`. The CI matrix runs 9
of them (all but no-attenuation and expiry-boundary).

### 4. Non-vacuity
`lemma_non_vacuous` (verified): a root-issued leaf (epoch 1, expiry 1000) whose root signature and content hash
pass is `chain_valid` at now = 1000, is NOT at now = 1001, and the same leaf with a relabelled `proof_hash` (content
hash no longer matches) is NOT valid. Both sides of the iff are reachable, modulo the crypto oracle.

## Update 2026-12-26: D3 API (owner decision 3, 2026-12-25)
`validate_chain(leaf, all_proofs: &Vec<CapabilityProof>, root_key, min_epoch, now) -> Result<(), ChainError>`
(was `&[CapabilityProof]` and `&'static str`). The bundle is indexed in exactly one place, `proof_at` (contract:
`requires i < all_proofs@.len()`, `ensures *r == all_proofs@[i]`). `ChainError::as_str` (tcb/chain_error.rs, Verus
`external`) gives the old strings, so `engine::verify`'s `Deny { reason }` is unchanged. The spec (`chain_valid`) is
unchanged: the contract is still `r is Ok <==> chain_valid(..)`.

| What | Result | Where |
|---|---|---|
| Verus, harness `verif-inputs/verus-direct/lib.rs` | **22 verified, 0 errors** | locally, Verus 0.2026.12.20.7c69201, rustc 1.100.1 (msvc), Windows |
| `mutants.py` (11 old + `proof-at-first`) | **12/12 killed** (`21 verified, 1 errors`, postcondition not satisfied) | locally |
| `cargo test --lib --no-default-features` | **318 passed, 0 failed** (adds `chain_error_text`) | locally, 1.96.0-gnu |
| Real-crate run (`verus-dag.yml`, 10 CI mutants incl. `proof-at-first`) | NOT RUN: push to GitHub is blocked (403) | CI |

## D-03 / D-27 update (2026-12-29, protocol v2)
- **D-03: expiry is exclusive.** `node_fresh` is now `expiry > now && epoch >= min_epoch`, and `dag.rs` denies when
  `current.expiry <= now`.
  - `lemma_non_vacuous` now gives a permit at 999 and a deny at 1000 for a leaf with `expiry == 1000`.
  - Mutants: `no-expiry` names the new text. `expiry-boundary` now plants the old inclusive check (`<= now` becomes
    `< now`).
- **D-27: sig_alg.** The algorithm id is checked in Layer 0 of `engine.rs`, not in `validate_chain`, so this proof's
  statement is unchanged.
