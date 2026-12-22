#![forbid(unsafe_code)]
//! Delegation chain validation — the DAG traversal at the heart of v2 security.
//!
//! `validate_chain` walks from a leaf capability proof back to the root, verifying:
//!   1. Every node's ed25519 signature is cryptographically valid.
//!   2. Every node's epoch >= min_epoch (AT-3.1 fix: intermediate delegation nodes
//!      issued in a compromised epoch cannot serve as valid chain links).
//!   3. Every intermediate node's issuer_pubkey binds to the parent's subject_id
//!      via SHA-256 (AT-5.1 fix: closes delegation impersonation gap).
//!   4. Child rights ⊆ parent rights (attenuation invariant).
//!
//! The root is identified by `IssuerRef::Root` — its signature is verified
//! against the root key passed into verify(). No other node is implicitly trusted.
//!
//! Identity model: subject_id = SHA-256(pubkey). This is the invariant that
//! AT-5.1 relies on. All capability issuers must have their pubkey enrolled
//! as SHA-256(pubkey) = subject_id in the granting proof.

use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use sha2::{Digest, Sha256};
use crate::tcb::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE};

// ── Verus (status/VERUS_DIRECT.md) ─────────────────────────────────────────────────────────────────────────────────
// Every Verus annotation in this file is gated on `verus_keep_ghost`, a cfg only the Verus driver sets: in every cargo
// build each `#[cfg_attr(verus_keep_ghost, ..)]` is dropped by rustc before type checking, the `verus!` spec block is
// cfg'd out and `proof!{..}` expands to nothing (macro below). No dependency is added.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($ghost:tt)*) => {};
}

/// A proof's identity, DERIVED from its content: SHA-256(canonical bytes) with `proof_hash` zeroed,
/// exactly as every producer computes it. The stored `proof_hash` is not signed, so it is never
/// trusted as an identity (parent lookup, revocation lookup) without comparing it to this.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(h => ensures h == spec_content_hash(*p)))]
pub(crate) fn content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut zeroed = p.clone();
    zeroed.proof_hash = [0u8; 32];
    Sha256::digest(zeroed.to_canonical_bytes()).into()
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_content_hash_ok(*p)))]
fn content_hash_matches(p: &CapabilityProof) -> bool {
    content_hash(p) == p.proof_hash
}

// ---- Crypto boundary: the ONLY functions here that touch Ed25519 / SHA-256 / the signed encoding. One-to-one with the
// fields of the Lean model's `Oracle` (formal/lean4/FreedomKernel/ChainBundle.lean): root_signature_ok = rootSigOk,
// delegated_signature_check = delegSigOk, content_hash_matches = contentOk, issuer_key_id = pkHash. The Aeneas extraction
// keeps them opaque, so the refinement theorem holds for EVERY behaviour of them (status/REFINEMENT_AENEAS.md).

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_root_sig_ok(*root_key, *p)))]
fn root_signature_ok(root_key: &VerifyingKey, p: &CapabilityProof) -> bool {
    root_key.verify(&p.signing_message(), &Signature::from_bytes(&p.signature)).is_ok()
}

/// The issuer key parses AND verifies `p`'s signature (two distinct deny reasons).
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r is Ok <==> spec_deleg_sig_ok(*p)))]
fn delegated_signature_check(p: &CapabilityProof) -> Result<(), &'static str> {
    let issuer_key = VerifyingKey::from_bytes(&p.issuer_pubkey).map_err(|_| "malformed issuer pubkey in proof")?;
    issuer_key
        .verify(&p.signing_message(), &Signature::from_bytes(&p.signature))
        .map_err(|_| "intermediate signature verification failed")
}

/// Identity model (AT-5.1): subject_id = SHA-256(pubkey).
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_issuer_key_id(*p)))]
fn issuer_key_id(p: &CapabilityProof) -> [u8; 32] {
    Sha256::digest(p.issuer_pubkey).into()
}

// ---- Chain logic, in the Aeneas-translatable subset: no closures, no `?`, no iterator adaptors, loop state by value.

/// The FIRST bundle proof whose STORED id equals `parent_hash` AND whose content really hashes to it. `proof_hash` is
/// attacker-supplied; without the recompute a validly signed but different proof could be relabelled to stand in for
/// the parent the child's signature committed to. An index loop: Aeneas cannot translate `Iterator::find`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is None ==> forall|j: int| 0 <= j < all_proofs@.len() ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        r is Some ==> is_first_candidate(all_proofs@, *parent_hash, r->0 as int),
))]
fn find_parent(all_proofs: &[CapabilityProof], parent_hash: &[u8; 32]) -> Option<usize> {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= all_proofs@.len(),
            forall|j: int| 0 <= j < i ==> !is_candidate(#[trigger] all_proofs@[j], *parent_hash),
        decreases all_proofs@.len() - i,
    ))]
    while i < all_proofs.len() {
        let p = &all_proofs[i];
        if p.proof_hash == *parent_hash && content_hash_matches(p) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// At most 16 delegations below the root grant: a chain of at most 17 nodes (root + 16).
#[cfg_attr(verus_keep_ghost, verus_verify)]
const MAX_CHAIN_DEPTH: usize = 16;

/// One chain node's verdict: accepted here (root reached), or continue at the parent `all_proofs[i]`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
enum Step {
    Accept,
    Parent(usize),
}

/// Every per-node check of the walk, in the original order.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Ok(Step::Accept) <==> node_accepts(*current, *root_key, min_epoch, now),
        r matches Ok(Step::Parent(i)) ==> i < all_proofs@.len()
            && node_steps_to(*current, all_proofs@, min_epoch, now, all_proofs@[i as int]),
        r is Err ==> !node_accepts(*current, *root_key, min_epoch, now)
            && !node_has_step(*current, all_proofs@, min_epoch, now),
))]
fn check_node(
    current: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<Step, &'static str> {
    // AT-3.1 fix: epoch check on every chain node, not just the leaf.
    // A delegator whose key was compromised in epoch N cannot serve as a
    // valid chain link even if the leaf was reissued in a later epoch.
    if current.epoch < min_epoch {
        return Err("delegation chain node epoch predates minimum required epoch");
    }

    // Every node must be unexpired (same boundary as engine::verify: valid iff expiry >= now).
    if current.expiry < now {
        return Err("delegation chain node has expired");
    }

    match &current.issuer {
        IssuerRef::Root => {
            if root_signature_ok(root_key, current) {
                Ok(Step::Accept)
            } else {
                Err("root signature verification failed")
            }
        }

        IssuerRef::Delegated { parent_hash } => {
            match delegated_signature_check(current) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            let pi = match find_parent(all_proofs, parent_hash) {
                Some(i) => i,
                None => return Err("parent proof not found in bundle"),
            };
            proof! {
                lemma_first_parent_is(all_proofs@, *parent_hash, pi as int);
            }
            let parent = &all_proofs[pi];

            // Resource propagation: a delegator may only grant caps for the
            // same resource they were themselves granted. Without this check,
            // a compromised delegator with a root-signed cap for R1 could issue
            // a child cap for R2, redirecting root authority to an unauthorized resource.
            if current.resource_hash != parent.resource_hash {
                return Err("delegation chain resource mismatch");
            }

            // AT-5.1 fix: the principal this node claims as issuer must be
            // the same principal the parent capability was issued to.
            // Without this, an attacker who knows the parent proof can sign a
            // child with their own key and set parent_hash to the real parent.
            if issuer_key_id(current) != parent.subject_id {
                return Err("issuer pubkey does not correspond to parent subject identity");
            }

            // Attenuation: a delegator cannot grant rights they don't possess.
            if (current.rights & !parent.rights) != 0 {
                return Err("attenuation violation: child rights exceed parent");
            }

            // A parent may only delegate if it holds the delegate right itself.
            if (parent.rights & RIGHT_DELEGATE) == 0 {
                return Err("delegation chain parent lacks the delegate right");
            }

            Ok(Step::Parent(pi))
        }
    }
}

/// Validate a capability proof chain from `leaf` to a root-signed grant.
///
/// `all_proofs` is the full bundle from `CanonicalAction` — intermediate nodes
/// must be present here. Proofs absent from the bundle cannot be trusted.
///
/// `min_epoch` is the caller's minimum required epoch. Every node in the chain
/// must have `epoch >= min_epoch` (AT-3.1 fix).
///
/// `now` is the current Unix time. Every node in the chain must be unexpired
/// (`expiry >= now`): `engine::verify` only checked the LEAF, so an expired
/// parent or root grant used to keep authorising its children. Every parent must
/// also hold `RIGHT_DELEGATE`: a delegator without it could still delegate.
///
/// Every node's stored `proof_hash` must equal its content hash: the leaf's too (RT31-1), because
/// `engine::verify` matches revocations on proof identity and the signature does not cover that field.
///
/// Depth: at most `MAX_CHAIN_DEPTH` = 16 delegations, i.e. at most 17 nodes including the root grant.
/// A 17-node chain is accepted; an 18-node chain is refused.
///
/// Returns `Ok(())` if the chain is valid; `Err(reason)` otherwise.
///
/// Verified (Verus): `Ok` exactly when `chain_valid` holds (status/VERUS_DIRECT.md).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok <==> chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now),
))]
pub fn validate_chain(
    leaf: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), &'static str> {
    proof! {
        assert(MAX_CHAIN_DEPTH as int == spec_max_chain_depth());
        lemma_walk_ok_iff_chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now);
    }
    // RT31-1: a relabelled leaf would carry an identity its signature never committed to.
    if !content_hash_matches(leaf) {
        return Err("leaf proof_hash does not match its content");
    }

    // depth 0: the leaf (the depth guard cannot fire here)
    let mut next = match check_node(leaf, all_proofs, root_key, min_epoch, now) {
        Ok(Step::Accept) => return Ok(()),
        Ok(Step::Parent(i)) => i,
        Err(e) => return Err(e),
    };
    let mut depth = 1usize;

    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            1 <= depth <= MAX_CHAIN_DEPTH + 1,
            next < all_proofs@.len(),
            chain_valid(*leaf, all_proofs@, *root_key, min_epoch, now)
                == walk_ok(all_proofs@[next as int], all_proofs@, *root_key, min_epoch, now, depth as nat),
        decreases MAX_CHAIN_DEPTH + 1 - depth,
    ))]
    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err("delegation chain depth limit exceeded");
        }
        depth += 1;

        match check_node(&all_proofs[next], all_proofs, root_key, min_epoch, now) {
            Ok(Step::Accept) => return Ok(()),
            Ok(Step::Parent(i)) => next = i,
            Err(e) => return Err(e),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Verus specification of `validate_chain` (compiled ONLY by the Verus driver; see the header). Mirrors
// formal/lean4/FreedomKernel/Chain.lean: `walk_ok` is Lean's `walk` with the parent lookup made explicit,
// `chain_valid` is the declarative rule set, `lemma_walk_ok_iff_chain_valid` is `walk_sound` plus its converse.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════
#[cfg(verus_keep_ghost)]
verus! {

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

// ── Proofs ──────────────────────────────────────────────────────────────────────────────────────────────────
/// Attenuation composes (bit-vector reasoning).
pub proof fn lemma_subset_trans(a: u64, b: u64, c: u64)
    requires
        rights_subset(a, b),
        rights_subset(b, c),
    ensures
        rights_subset(a, c),
{
    assert(a & !c == 0u64) by (bit_vector)
        requires
            a & !b == 0u64,
            b & !c == 0u64,
    ;
}

pub proof fn lemma_subset_refl(a: u64)
    ensures
        rights_subset(a, a),
{
    assert(a & !a == 0u64) by (bit_vector);
}

/// `find_parent`'s index IS `first_parent`.
pub proof fn lemma_first_parent_is(all: Seq<CapabilityProof>, h: [u8; 32], k: int)
    requires
        is_first_candidate(all, h, k),
    ensures
        first_parent(all, h) == Some(all[k]),
{
    let c = choose|i: int| is_first_candidate(all, h, i);
    if c < k {
        assert(!is_candidate(all[c], h));
    } else if c > k {
        assert(!is_candidate(all[k], h));
    }
}

/// Leaf rights ⊆ every node's rights along a valid path.
pub proof fn lemma_path_attenuated(
    path: Seq<CapabilityProof>,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
    bound: int,
    k: int,
)
    requires
        path_ok(path, all, root_key, min_epoch, now, bound),
        0 <= k < path.len(),
    ensures
        rights_subset(path[0].rights, path[k].rights),
    decreases k,
{
    if k == 0 {
        lemma_subset_refl(path[0].rights);
    } else {
        lemma_path_attenuated(path, all, root_key, min_epoch, now, bound, k - 1);
        assert(link_ok(path[k - 1], path[k], all));
        lemma_subset_trans(path[0].rights, path[k - 1].rights, path[k].rights);
    }
}

/// `walk_ok` from depth `d` <==> a valid path of at most MAX_CHAIN_DEPTH + 1 - d nodes starts at `cur`.
pub proof fn lemma_walk_ok_iff_path(
    cur: CapabilityProof,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
    d: nat,
)
    requires
        d <= spec_max_chain_depth() + 1,
    ensures
        walk_ok(cur, all, root_key, min_epoch, now, d) <==> exists|path: Seq<CapabilityProof>|
            #[trigger] path_ok(path, all, root_key, min_epoch, now, spec_max_chain_depth() + 1 - d)
                && path[0] == cur,
    decreases spec_max_chain_depth() + 1 - d,
{
    let bound: int = spec_max_chain_depth() + 1 - d;
    if d > spec_max_chain_depth() {
        assert(bound == 0);
    } else {
        // (==>) build the path
        if walk_ok(cur, all, root_key, min_epoch, now, d) {
            if node_accepts(cur, root_key, min_epoch, now) {
                let path = seq![cur];
                assert(path_ok(path, all, root_key, min_epoch, now, bound));
            } else {
                let par = first_parent(all, parent_hash_of(cur.issuer))->0;
                lemma_walk_ok_iff_path(par, all, root_key, min_epoch, now, d + 1);
                let tail = choose|tail: Seq<CapabilityProof>|
                    #[trigger] path_ok(tail, all, root_key, min_epoch, now, bound - 1) && tail[0] == par;
                let path = seq![cur] + tail;
                assert(path[0] == cur);
                assert forall|i: int| 0 <= i < path.len() implies node_fresh(#[trigger] path[i], min_epoch, now) by {
                    if i > 0 {
                        assert(path[i] == tail[i - 1]);
                    }
                }
                assert forall|i: int| 0 <= i < path.len() - 1 implies link_ok(#[trigger] path[i], path[i + 1], all) by {
                    if i == 0 {
                        assert(path[1] == par);
                    } else {
                        assert(path[i] == tail[i - 1]);
                        assert(path[i + 1] == tail[i]);
                    }
                }
                assert(path.last() == tail.last());
                assert(path_ok(path, all, root_key, min_epoch, now, bound));
            }
        }
        // (<==) walk the given path
        if exists|path: Seq<CapabilityProof>|
            #[trigger] path_ok(path, all, root_key, min_epoch, now, bound) && path[0] == cur {
            let path = choose|path: Seq<CapabilityProof>|
                #[trigger] path_ok(path, all, root_key, min_epoch, now, bound) && path[0] == cur;
            assert(node_fresh(path[0], min_epoch, now));
            if path.len() == 1 {
                assert(path.last() == cur);
                assert(node_accepts(cur, root_key, min_epoch, now));
            } else {
                assert(link_ok(path[0], path[1], all));
                assert(node_has_step(cur, all, min_epoch, now));
                let tail = path.drop_first();
                assert forall|i: int| 0 <= i < tail.len() implies node_fresh(#[trigger] tail[i], min_epoch, now) by {
                    assert(tail[i] == path[i + 1]);
                }
                assert forall|i: int| 0 <= i < tail.len() - 1 implies link_ok(#[trigger] tail[i], tail[i + 1], all) by {
                    assert(tail[i] == path[i + 1]);
                    assert(tail[i + 1] == path[i + 2]);
                }
                assert(tail.last() == path.last());
                assert(path_ok(tail, all, root_key, min_epoch, now, bound - 1));
                lemma_walk_ok_iff_path(path[1], all, root_key, min_epoch, now, d + 1);
                assert(walk_ok(path[1], all, root_key, min_epoch, now, d + 1));
            }
            assert(walk_ok(cur, all, root_key, min_epoch, now, d));
        }
    }
}

/// The bridge used by `validate_chain`: leaf content check + walk from the leaf <==> the declarative rules.
pub proof fn lemma_walk_ok_iff_chain_valid(
    leaf: CapabilityProof,
    all: Seq<CapabilityProof>,
    root_key: VerifyingKey,
    min_epoch: u64,
    now: u64,
)
    ensures
        chain_valid(leaf, all, root_key, min_epoch, now) == (spec_content_hash_ok(leaf) && walk_ok(
            leaf,
            all,
            root_key,
            min_epoch,
            now,
            0,
        )),
{
    lemma_walk_ok_iff_path(leaf, all, root_key, min_epoch, now, 0);
    let bound: int = spec_max_chain_depth() + 1;
    if chain_valid(leaf, all, root_key, min_epoch, now) {
        let path = choose|path: Seq<CapabilityProof>|
            #[trigger] path_ok(path, all, root_key, min_epoch, now, spec_max_chain_depth() + 1)
                && path[0] == leaf
                && forall|i: int| 0 <= i < path.len() ==> rights_subset(leaf.rights, #[trigger] path[i].rights);
        assert(path_ok(path, all, root_key, min_epoch, now, spec_max_chain_depth() + 1 - 0));
    }
    if walk_ok(leaf, all, root_key, min_epoch, now, 0) {
        let path = choose|path: Seq<CapabilityProof>|
            #[trigger] path_ok(path, all, root_key, min_epoch, now, bound) && path[0] == leaf;
        assert forall|i: int| 0 <= i < path.len() implies rights_subset(leaf.rights, #[trigger] path[i].rights) by {
            lemma_path_attenuated(path, all, root_key, min_epoch, now, bound, i);
        }
    }
}

/// Non-vacuity: the specification is satisfiable. A one-node root-issued chain whose crypto checks pass IS valid
/// (so `validate_chain` returns Ok on it); the same chain one second past its expiry, or with a relabelled
/// proof_hash, is not.
pub proof fn lemma_non_vacuous(leaf: CapabilityProof, all: Seq<CapabilityProof>, root_key: VerifyingKey)
    requires
        leaf.issuer is Root,
        leaf.epoch == 1,
        leaf.expiry == 1000,
        spec_root_sig_ok(root_key, leaf),
        spec_content_hash_ok(leaf),
    ensures
        chain_valid(leaf, all, root_key, 1, 1000),
        !chain_valid(leaf, all, root_key, 1, 1001),
        forall|bad: CapabilityProof|
            bad.proof_hash != leaf.proof_hash && bad == (CapabilityProof { proof_hash: bad.proof_hash, ..leaf })
                && !spec_content_hash_ok(bad) ==> !#[trigger] chain_valid(bad, all, root_key, 1, 1000),
{
    reveal_with_fuel(walk_ok, 2);
    lemma_walk_ok_iff_chain_valid(leaf, all, root_key, 1, 1000);
    lemma_walk_ok_iff_chain_valid(leaf, all, root_key, 1, 1001);
}

} // verus!

#[cfg(test)]
#[path = "dag_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dag_equiv_tests.rs"]
mod equiv_tests;
