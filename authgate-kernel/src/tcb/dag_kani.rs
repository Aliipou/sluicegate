//! Kani harnesses over the REAL `tcb::dag::validate_chain` (crypto stubbed, see kani_crypto.rs).
//! Bounded: bundles of 2 proofs (leaf + one other; self-cycles possible) whose hashes/subjects/keys/resources are 32 copies of one symbolic
//! byte (a sound restriction of the input space: other byte patterns are not covered); rights,
//! epochs, expiries, `min_epoch` and `now` are fully symbolic u64. MAX_CHAIN_DEPTH is 2 in Kani builds (see dag.rs).
//! Run (needs a runner with >= ~8 GB RAM): cargo kani --no-default-features --harness full_leaf0 --solver cadical --default-unwind 34
//!
//! The leaf index is a CONCRETE parameter (`full_leaf0` / `full_leaf1` together cover exactly the input space of a symbolic index):
//! harnesses that picked the leaf with a symbolic `&all[li]` failed three assertions on this Kani/CBMC version for a reason that
//! was not established (a single-node and a one-hop check with a concrete index passed), so they were removed. See
//! status/KANI_REAL_DAG.md.
#![allow(unused)]
use crate::tcb::dag::{validate_chain, MAX_CHAIN_DEPTH};
use crate::tcb::kani_crypto::{key_wellformed, sig_valid, Signature, VerifyingKey};
use crate::tcb::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE};

fn b32(v: u8) -> [u8; 32] {
    [v; 32]
}

fn any_proof() -> CapabilityProof {
    let (ph, sub, res, ik, sg, par): (u8, u8, u8, u8, u8, u8) =
        (kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any());
    let is_root: bool = kani::any();
    CapabilityProof {
        proof_hash: b32(ph),
        subject_id: b32(sub),
        resource_hash: b32(res),
        rights: kani::any(),
        expiry: kani::any(),
        epoch: kani::any(),
        issuer: if is_root { IssuerRef::Root } else { IssuerRef::Delegated { parent_hash: b32(par) } },
        signature: [sg; 64],
        issuer_pubkey: b32(ik),
    }
}

/// Independently re-derive the delegation path from `leaf` (using only the node data and the stub
/// relations, not validate_chain) and assert every property validate_chain must have enforced.
/// Returns the number of hops.
fn rederive_and_assert(
    leaf: &CapabilityProof,
    all: &[CapabilityProof; 2],
    root: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> usize {
    let mut cur = leaf;
    let mut hops = 0usize;
    loop {
        assert!(cur.epoch >= min_epoch);
        assert!(cur.expiry >= now); // every node on the path is unexpired
        assert!(leaf.rights & !cur.rights == 0);
        match &cur.issuer {
            IssuerRef::Root => {
                assert!(sig_valid(root, &Signature(cur.signature)));
                return hops;
            }
            IssuerRef::Delegated { parent_hash } => {
                assert!(key_wellformed(&cur.issuer_pubkey));
                assert!(sig_valid(&VerifyingKey(cur.issuer_pubkey), &Signature(cur.signature)));
                let p = all.iter().find(|p| p.proof_hash == *parent_hash).unwrap();
                assert!(cur.resource_hash == p.resource_hash);
                assert!(cur.issuer_pubkey == p.subject_id);
                assert!(cur.rights & !p.rights == 0);
                assert!(p.rights & RIGHT_DELEGATE != 0); // a parent may only delegate if it holds the delegate right
                hops += 1;
                assert!(hops <= MAX_CHAIN_DEPTH);
                cur = p;
            }
        }
    }
}

/// SOUNDNESS on the real source, with a CONCRETE leaf index: whenever validate_chain returns Ok, following the parent
/// links finds a root, every node passed epoch / expiry / signature / resource / binding / attenuation / delegate-right,
/// and the leaf's rights are a subset of every node's on the path.
/// NON-VACUITY: accepted chains of 0 and 1 hops must be reachable (each cover must be SATISFIED).
fn full_with_leaf(li: usize) {
    let all = [any_proof(), any_proof()];
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let min_epoch: u64 = kani::any();
    let now: u64 = kani::any();
    let leaf = &all[li];
    if validate_chain(leaf, &all, &root, min_epoch, now).is_ok() {
        let h = rederive_and_assert(leaf, &all, &root, min_epoch, now);
        kani::cover!(h == 0, "root leaf accepted");
        kani::cover!(h == 1, "1-hop chain accepted");
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn full_leaf0() {
    full_with_leaf(0);
}

#[kani::proof]
#[kani::unwind(34)]
fn full_leaf1() {
    full_with_leaf(1);
}
