//! Conformance of the REAL `tcb::dag::validate_chain` (real Ed25519 + SHA-256) against an independent
//! re-implementation of the control flow proved sound in formal/iris (spec_bundle.v `walk_h`).
//!
//! WHAT THIS IS: differential testing. It is evidence that the Iris model and the Rust code agree on
//! accept/reject AND on which check fires first, over a large seeded random space of adversarial
//! bundles (relabelled / tampered / duplicated parents, missing parents, wrong signer, bad signature,
//! malformed key, wrong subject, stale epoch, resource mismatch, rights escalation, shuffled order).
//! It is NOT a proof of correspondence.
//!
//! The model's oracles are computed by code that does NOT go through validate_chain:
//!   sig_ok     := real Ed25519 verification under the key dag.rs must use (root_key for roots,
//!                 issuer_pubkey otherwise);
//!   binds      := SHA-256(issuer_pubkey) == parent.subject_id;
//!   id_ok      := the parent's STORED proof_hash equals the hash of its content (recomputed here).
//! Run: cargo test --release --no-default-features --test model_conformance

use authgate_kernel::tcb::dag::validate_chain;
use authgate_kernel::tcb::types::{CapabilityProof, IssuerRef};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Kind {
    Ok,
    Depth,
    Epoch,
    Sig,
    Parent,
    Resource,
    Binding,
    Attenuation,
    Expired,
    NoDelegate,
}

fn kind_of(r: Result<(), &'static str>) -> Kind {
    match r {
        Ok(()) => Kind::Ok,
        Err("delegation chain depth limit exceeded") => Kind::Depth,
        Err("delegation chain node epoch predates minimum required epoch") => Kind::Epoch,
        Err("root signature verification failed")
        | Err("intermediate signature verification failed")
        | Err("malformed issuer pubkey in proof") => Kind::Sig,
        Err("parent proof not found in bundle") => Kind::Parent,
        Err("delegation chain resource mismatch") => Kind::Resource,
        Err("issuer pubkey does not correspond to parent subject identity") => Kind::Binding,
        Err("attenuation violation: child rights exceed parent") => Kind::Attenuation,
        Err("delegation chain node has expired") => Kind::Expired,
        Err("delegation chain parent lacks the delegate right") => Kind::NoDelegate,
        Err(other) => panic!("unmapped validate_chain error: {other}"),
    }
}

/// Independent oracle: does `p`'s signature verify under the key dag.rs must use for it?
fn sig_ok(p: &CapabilityProof, root: &VerifyingKey) -> bool {
    let key = match p.issuer {
        IssuerRef::Root => Some(*root),
        IssuerRef::Delegated { .. } => VerifyingKey::from_bytes(&p.issuer_pubkey).ok(),
    };
    match key {
        Some(k) => k.verify(&p.signing_message(), &Signature::from_bytes(&p.signature)).is_ok(),
        None => false,
    }
}

/// The hash a well-formed proof carries: SHA-256 of its canonical bytes with `proof_hash` zeroed.
fn content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut z = p.clone();
    z.proof_hash = [0u8; 32];
    Sha256::digest(z.to_canonical_bytes()).into()
}

/// The model (mirror of spec_bundle.v `walk_h` with the id-validity condition, fuel = 17 - depth),
/// written independently with an explicit fuel counter and index-based lookup.
fn model(leaf: &CapabilityProof, all: &[CapabilityProof], root: &VerifyingKey, min_epoch: u64, now: u64) -> Kind {
    let mut cur = leaf;
    let mut fuel = 17usize; // MAX_DEPTH + 1
    loop {
        if fuel == 0 {
            return Kind::Depth;
        }
        fuel -= 1;
        if cur.epoch < min_epoch {
            return Kind::Epoch;
        }
        if cur.expiry < now {
            return Kind::Expired; // every node must be unexpired (valid iff expiry >= now)
        }
        if !sig_ok(cur, root) {
            return Kind::Sig;
        }
        match &cur.issuer {
            IssuerRef::Root => return Kind::Ok,
            IssuerRef::Delegated { parent_hash } => {
                let p = match all.iter().position(|x| x.proof_hash == *parent_hash && content_hash(x) == x.proof_hash) {
                    Some(i) => &all[i],
                    None => return Kind::Parent,
                };
                if cur.resource_hash != p.resource_hash {
                    return Kind::Resource;
                }
                let bound: [u8; 32] = Sha256::digest(cur.issuer_pubkey).into();
                if bound != p.subject_id {
                    return Kind::Binding;
                }
                if cur.rights & !p.rights != 0 {
                    return Kind::Attenuation;
                }
                if p.rights & RIGHT_DELEGATE == 0 {
                    return Kind::NoDelegate; // a parent must hold the delegate right
                }
                cur = p;
            }
        }
    }
}

const NOW: u64 = 1000;
const RIGHT_DELEGATE: u64 = 1 << 2; // mirror of tcb::types::RIGHT_DELEGATE (asserted in a test below)

fn garbage(rng: &mut Rng) -> [u8; 32] {
    let mut b = [0u8; 32];
    for x in b.iter_mut() {
        *x = rng.below(256) as u8;
    }
    b
}

/// Honest content hashes everywhere, then adversarial post-processing: relabelled ids, forged
/// duplicates carrying a genuine id, shuffled order. Parents are built before children, so real
/// cycles cannot exist (they would need a SHA-256 fixed point); depth is covered by the boundary test.
fn gen_scenario(rng: &mut Rng, keys: &[SigningKey]) -> (Vec<CapabilityProof>, u64) {
    let n = 1 + rng.below(5) as usize;
    let rights_pool: [u64; 8] = [0, 1, 3, 5, 7, 8, 15, u64::MAX];
    let subj_key: Vec<usize> = (0..n).map(|_| rng.below(keys.len() as u64) as usize).collect();
    let mut nodes: Vec<CapabilityProof> = Vec::new();
    for i in 0..n {
        let subject_id: [u8; 32] = if rng.chance(7, 8) {
            Sha256::digest(keys[subj_key[i]].verifying_key().to_bytes()).into()
        } else {
            garbage(rng)
        };
        let is_root = i == 0 || rng.chance(1, 4);
        let (issuer, signer_idx, claimed_pk): (IssuerRef, usize, [u8; 32]);
        if is_root {
            let s = if rng.chance(7, 8) { 0 } else { 1 + rng.below(keys.len() as u64 - 1) as usize };
            issuer = IssuerRef::Root;
            signer_idx = s;
            claimed_pk = keys[s].verifying_key().to_bytes();
        } else {
            let pj = rng.below(i as u64) as usize; // an EARLIER node: its hash is already final
            let parent_hash = if rng.chance(7, 8) { nodes[pj].proof_hash } else { garbage(rng) };
            let s = if rng.chance(3, 4) { subj_key[pj] } else { rng.below(keys.len() as u64) as usize };
            issuer = IssuerRef::Delegated { parent_hash };
            signer_idx = s;
            claimed_pk = if rng.chance(15, 16) { keys[s].verifying_key().to_bytes() } else { garbage(rng) };
        }
        let mut p = CapabilityProof {
            proof_hash: [0u8; 32],
            subject_id,
            resource_hash: [0x50 + if rng.chance(15, 16) { 0 } else { 1 }; 32],
            rights: rights_pool[rng.below(rights_pool.len() as u64) as usize],
            expiry: match rng.below(16) { 0 => NOW - 1, 1 => NOW, _ => u64::MAX },
            epoch: rng.below(4),
            issuer,
            signature: [0u8; 64],
            issuer_pubkey: claimed_pk,
        };
        let mut sig = keys[signer_idx].sign(&p.signing_message()).to_bytes();
        if rng.chance(1, 16) {
            let k = rng.below(64) as usize;
            sig[k] ^= 0x01;
        }
        p.signature = sig;
        p.proof_hash = content_hash(&p); // honest id
        nodes.push(p);
    }
    // --- adversarial post-processing of the STORED ids / bundle shape ---
    let honest: Vec<CapabilityProof> = nodes.clone();
    for p in nodes.iter_mut() {
        if rng.chance(1, 10) {
            // relabel: carry another proof's id (content hash no longer matches the stored id)
            p.proof_hash = honest[rng.below(honest.len() as u64) as usize].proof_hash;
        }
    }
    if rng.chance(1, 4) {
        // forged duplicate: same stored id as a genuine node, different content (inserted earlier)
        let mut f = honest[rng.below(honest.len() as u64) as usize].clone();
        f.rights ^= 1u64 << rng.below(4);
        let at = rng.below(nodes.len() as u64 + 1) as usize;
        nodes.insert(at, f);
    }
    if rng.chance(1, 2) {
        for i in (1..nodes.len()).rev() {
            let j = rng.below(i as u64 + 1) as usize;
            nodes.swap(i, j);
        }
    }
    (nodes, 1 + rng.below(2))
}

#[test]
fn real_validate_chain_agrees_with_model_on_random_adversarial_bundles() {
    let keys: Vec<SigningKey> = (0..5u8).map(|i| SigningKey::from_bytes(&[i + 1; 32])).collect();
    let root = keys[0].verifying_key();
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let cases: u64 = std::env::var("CONFORMANCE_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(60_000);
    let mut counts = std::collections::BTreeMap::<String, u64>::new();
    for case in 0..cases {
        let (bundle, min_epoch) = gen_scenario(&mut rng, &keys);
        // validate every node as a leaf: exercises chains of every shape in the same bundle
        for (li, leaf) in bundle.iter().enumerate() {
            let real = kind_of(validate_chain(leaf, &bundle, &root, min_epoch, NOW));
            let mdl = model(leaf, &bundle, &root, min_epoch, NOW);
            assert_eq!(real, mdl, "DISAGREEMENT case {case} leaf {li} min_epoch {min_epoch}\nbundle: {bundle:#?}");
            *counts.entry(format!("{real:?}")).or_default() += 1;
        }
    }
    eprintln!("outcome distribution over all (bundle, leaf) pairs: {counts:?}");
    // Non-vacuity: acceptance and every rejection reason reachable by random bundles must occur.
    // (Depth is reachable only by chains of 18+ nodes: see the boundary test.)
    for k in ["Ok", "Epoch", "Sig", "Parent", "Resource", "Binding", "Attenuation", "Expired", "NoDelegate"] {
        assert!(counts.get(k).copied().unwrap_or(0) > 20, "outcome class {k} too rare: {counts:?}");
    }
}

fn build_chain(keys: &[SigningKey], k: usize) -> Vec<CapabilityProof> {
    let delegator_subject: [u8; 32] = Sha256::digest(keys[1].verifying_key().to_bytes()).into();
    let mut bundle: Vec<CapabilityProof> = Vec::new();
    for i in 0..k {
        let (issuer, signer) = if i == 0 {
            (IssuerRef::Root, &keys[0])
        } else {
            (IssuerRef::Delegated { parent_hash: bundle[i - 1].proof_hash }, &keys[1])
        };
        let mut p = CapabilityProof {
            proof_hash: [0u8; 32],
            subject_id: delegator_subject,
            resource_hash: [0x50; 32],
            rights: 1 | RIGHT_DELEGATE,
            expiry: u64::MAX,
            epoch: 1,
            issuer,
            signature: [0u8; 64],
            issuer_pubkey: signer.verifying_key().to_bytes(),
        };
        p.signature = signer.sign(&p.signing_message()).to_bytes();
        p.proof_hash = content_hash(&p);
        bundle.push(p);
    }
    bundle
}

/// Exact depth boundary with LEGITIMATE chains (real content hashes). A chain of k nodes (root +
/// k-1 delegations, every check satisfiable) must be accepted iff k <= 17 = MAX_CHAIN_DEPTH + 1,
/// by both the real function and the model.
#[test]
fn depth_boundary_is_exact_on_legitimate_chains() {
    let keys: Vec<SigningKey> = (0..2u8).map(|i| SigningKey::from_bytes(&[i + 1; 32])).collect();
    let root = keys[0].verifying_key();
    for k in 1..=20usize {
        let bundle = build_chain(&keys, k);
        let leaf = &bundle[k - 1];
        let real = kind_of(validate_chain(leaf, &bundle, &root, 1, NOW));
        let mdl = model(leaf, &bundle, &root, 1, NOW);
        let expect = if k <= 17 { Kind::Ok } else { Kind::Depth };
        assert_eq!(real, expect, "real validate_chain at k={k}");
        assert_eq!(mdl, expect, "model at k={k}");
    }
}

/// A relabelled intermediate anywhere in a long chain breaks the chain (Parent), in both.
#[test]
fn relabelled_link_in_a_long_chain_is_rejected() {
    let keys: Vec<SigningKey> = (0..2u8).map(|i| SigningKey::from_bytes(&[i + 1; 32])).collect();
    let root = keys[0].verifying_key();
    let k = 6usize;
    for victim in 0..k - 1 {
        let mut bundle = build_chain(&keys, k);
        bundle[victim].proof_hash[0] ^= 0xFF; // stored id no longer matches content (nor the child's parent_hash)
        let leaf = bundle[k - 1].clone();
        let real = kind_of(validate_chain(&leaf, &bundle, &root, 1, NOW));
        let mdl = model(&leaf, &bundle, &root, 1, NOW);
        assert_eq!(real, Kind::Parent, "real, victim {victim}");
        assert_eq!(mdl, Kind::Parent, "model, victim {victim}");
    }
}

/// The local mirror constant must match the production one (the model must not drift from types.rs).
#[test]
fn mirrored_delegate_right_matches_production() {
    assert_eq!(RIGHT_DELEGATE, authgate_kernel::tcb::types::RIGHT_DELEGATE);
}
