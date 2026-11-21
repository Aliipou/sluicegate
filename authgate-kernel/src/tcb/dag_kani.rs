//! Kani harnesses over the REAL `tcb::dag::validate_chain` (crypto stubbed, see kani_crypto.rs).
//! Bounded: bundles of 2 proofs (leaf + one other; self-cycles possible) whose hashes/subjects/keys/resources are 32 copies of one symbolic
//! byte (a sound restriction of the input space: other byte patterns are not covered); rights,
//! epochs and min_epoch are fully symbolic u64. MAX_CHAIN_DEPTH is 2 in Kani builds (see dag.rs).
//! Run (WSL): cargo kani --no-default-features --harness <name>
#![allow(unused)]
use crate::tcb::dag::{validate_chain, MAX_CHAIN_DEPTH};
use crate::tcb::kani_crypto::{key_wellformed, sig_valid, Signature, VerifyingKey};
use crate::tcb::types::{CapabilityProof, IssuerRef};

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
) -> usize {
    let mut cur = leaf;
    let mut hops = 0usize;
    loop {
        assert!(cur.epoch >= min_epoch);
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
                hops += 1;
                assert!(hops <= MAX_CHAIN_DEPTH);
                cur = p;
            }
        }
    }
}

/// SOUNDNESS on the real source: whenever validate_chain returns Ok, following the parent links finds
/// a root, every hop passed epoch / signature / resource / binding / attenuation, and the leaf's
/// rights are a subset of every node's on the path.
#[kani::proof]
#[kani::unwind(34)]
fn real_validate_chain_ok_implies_valid_path() {
    let all = [any_proof(), any_proof()];
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let min_epoch: u64 = kani::any();
    let li: usize = kani::any();
    kani::assume(li < 2);
    let leaf = &all[li];
    if validate_chain(leaf, &all, &root, min_epoch).is_ok() {
        rederive_and_assert(leaf, &all, &root, min_epoch);
    }
}

/// NON-VACUITY: accepted chains of 0 and 1 hops are reachable (each cover must be SATISFIED).
#[kani::proof]
#[kani::unwind(34)]
fn real_validate_chain_ok_reachable() {
    let all = [any_proof(), any_proof()];
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let min_epoch: u64 = kani::any();
    let li: usize = kani::any();
    kani::assume(li < 2);
    let leaf = &all[li];
    if validate_chain(leaf, &all, &root, min_epoch).is_ok() {
        let h = rederive_and_assert(leaf, &all, &root, min_epoch);
        kani::cover!(h == 0, "root leaf accepted");
        kani::cover!(h == 1, "1-hop accepted");
    }
}

// ---- Diagnostic harnesses (isolate which stub-dependent assertion of the full harness fails) ----

/// One root node: if validate_chain accepts, the root-signature relation must hold for that node.
#[kani::proof]
#[kani::unwind(34)]
fn diag_root_leaf_sig() {
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let mut p = any_proof();
    p.issuer = IssuerRef::Root;
    let all = [p];
    let min_epoch: u64 = kani::any();
    if validate_chain(&all[0], &all, &root, min_epoch).is_ok() {
        assert!(sig_valid(&root, &Signature(all[0].signature)));
    }
}

/// Leaf delegated to a root parent (bundle of 2): on accept, the leaf's own signature relation and the
/// issuer binding to SOME bundle proof it names must hold.
#[kani::proof]
#[kani::unwind(34)]
fn diag_one_hop_sig_and_binding() {
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let par: u8 = kani::any();
    let mut leaf = any_proof();
    leaf.issuer = IssuerRef::Delegated { parent_hash: b32(par) };
    let mut parent = any_proof();
    parent.issuer = IssuerRef::Root;
    let all = [leaf, parent];
    let min_epoch: u64 = kani::any();
    if validate_chain(&all[0], &all, &root, min_epoch).is_ok() {
        assert!(sig_valid(&VerifyingKey(all[0].issuer_pubkey), &Signature(all[0].signature)));
        let named = all.iter().any(|p| p.proof_hash == b32(par) && all[0].issuer_pubkey == p.subject_id);
        assert!(named);
    }
}

/// Same input space as the full harness, but instead of asserting, ask Kani which situations are reachable
/// when validate_chain returned Ok. Each cover is a separate question; SATISFIED = such an accepted input exists.
#[kani::proof]
#[kani::unwind(34)]
fn diag_which_violation() {
    let all = [any_proof(), any_proof()];
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let min_epoch: u64 = kani::any();
    let li: usize = kani::any();
    kani::assume(li < 2);
    let leaf = &all[li];
    if validate_chain(leaf, &all, &root, min_epoch).is_ok() {
        let mut cur = leaf;
        let mut hops = 0usize;
        loop {
            match &cur.issuer {
                IssuerRef::Root => {
                    kani::cover!(hops == 0 && !sig_valid(&root, &Signature(cur.signature)), "ROOT-sig bad at 0 hops");
                    kani::cover!(hops == 1 && !sig_valid(&root, &Signature(cur.signature)), "ROOT-sig bad at 1 hop");
                    kani::cover!(hops == 0, "accepted root leaf (sanity)");
                    break;
                }
                IssuerRef::Delegated { parent_hash } => {
                    kani::cover!(hops == 0 && !sig_valid(&VerifyingKey(cur.issuer_pubkey), &Signature(cur.signature)), "DELEG-sig bad at hop 0");
                    kani::cover!(hops == 1 && !sig_valid(&VerifyingKey(cur.issuer_pubkey), &Signature(cur.signature)), "DELEG-sig bad at hop 1");
                    match all.iter().find(|p| p.proof_hash == *parent_hash) {
                        Some(p) => {
                            kani::cover!(hops == 0 && cur.issuer_pubkey != p.subject_id, "BINDING bad at hop 0");
                            kani::cover!(hops == 1 && cur.issuer_pubkey != p.subject_id, "BINDING bad at hop 1");
                            kani::cover!(hops == 1, "accepted chain reaches hop 1 as Delegated (3+ nodes visited)");
                            hops += 1;
                            if hops > 3 { break; }
                            cur = p;
                        }
                        None => break,
                    }
                }
            }
        }
    }
}

/// The full soundness property with a CONCRETE leaf index (tests the hypothesis that the failures of the
/// symbolic-index harness are an aliasing artefact of `&all[li]` with symbolic `li`). leaf0 + leaf1 together
/// cover exactly the input space of real_validate_chain_ok_implies_valid_path.
fn full_with_leaf(li: usize) {
    let all = [any_proof(), any_proof()];
    let rk: u8 = kani::any();
    let root = VerifyingKey(b32(rk));
    let min_epoch: u64 = kani::any();
    let leaf = &all[li];
    if validate_chain(leaf, &all, &root, min_epoch).is_ok() {
        let h = rederive_and_assert(leaf, &all, &root, min_epoch);
        // NON-VACUITY: accepted chains of 0 and 1 hops must be reachable in every harness built on this.
        kani::cover!(h == 0, "root leaf accepted");
        kani::cover!(h == 1, "1-hop chain accepted");
    }
}
#[kani::proof]
#[kani::unwind(34)]
fn full_leaf0() { full_with_leaf(0); }
#[kani::proof]
#[kani::unwind(34)]
fn full_leaf1() { full_with_leaf(1); }
