//! Conformance of the REAL `tcb::dag::validate_chain` (real Ed25519 + SHA-256) against an independent
//! re-implementation of the control flow proved sound in formal/iris (spec_bundle.v `walk_h`).
//!
//! WHAT THIS IS: differential testing. It is evidence that the Iris model and the Rust code agree on
//! accept/reject AND on which check fires first, over a large seeded random space of adversarial
//! bundles (duplicate ids, cycles, missing parents, wrong signer, bad signature, malformed key, wrong
//! subject, stale epoch, resource mismatch, rights escalation). It is NOT a proof of correspondence.
//!
//! The model's oracles are computed by code that does NOT go through validate_chain:
//!   sig_ok     := real Ed25519 verification under the key dag.rs must use (root_key for roots,
//!                 issuer_pubkey otherwise);
//!   binds      := SHA-256(issuer_pubkey) == parent.subject_id.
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

/// The model (mirror of spec_bundle.v `walk_h`, fuel = 17 - depth), written independently with an
/// explicit fuel counter and index-based lookup.
fn model(leaf: &CapabilityProof, all: &[CapabilityProof], root: &VerifyingKey, min_epoch: u64) -> Kind {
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
        if !sig_ok(cur, root) {
            return Kind::Sig;
        }
        match &cur.issuer {
            IssuerRef::Root => return Kind::Ok,
            IssuerRef::Delegated { parent_hash } => {
                let p = match all.iter().position(|x| x.proof_hash == *parent_hash) {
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
                cur = p;
            }
        }
    }
}

fn id_bytes(id: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&id.to_be_bytes());
    b
}

fn gen_scenario(rng: &mut Rng, keys: &[SigningKey]) -> (Vec<CapabilityProof>, u64) {
    let n = 1 + rng.below(5) as usize;
    let rights_pool: [u64; 8] = [0, 1, 3, 5, 7, 8, 15, u64::MAX];
    // Stored ids come from a tiny domain on purpose: duplicates and cycles are possible, exactly the
    // attacker-controlled shape validate_chain faces (it never recomputes proof_hash).
    let ids: Vec<u32> = (0..n).map(|_| 1 + rng.below(4) as u32).collect();
    let subj_key: Vec<usize> = (0..n).map(|_| rng.below(keys.len() as u64) as usize).collect();
    let mut nodes: Vec<CapabilityProof> = Vec::new();
    for i in 0..n {
        let subject_id: [u8; 32] = if rng.chance(7, 8) {
            Sha256::digest(keys[subj_key[i]].verifying_key().to_bytes()).into()
        } else {
            id_bytes(1000 + rng.below(50) as u32)
        };
        let is_root = rng.chance(1, 4);
        let (issuer, signer_idx, claimed_pk): (IssuerRef, usize, [u8; 32]);
        if is_root {
            let s = if rng.chance(7, 8) { 0 } else { 1 + rng.below(keys.len() as u64 - 1) as usize };
            issuer = IssuerRef::Root;
            signer_idx = s;
            claimed_pk = keys[s].verifying_key().to_bytes();
        } else {
            let pj = rng.below(n as u64) as usize; // intended parent
            let parent_hash = if rng.chance(7, 8) { id_bytes(ids[pj]) } else { id_bytes(900 + rng.below(9) as u32) };
            let s = if rng.chance(3, 4) { subj_key[pj] } else { rng.below(keys.len() as u64) as usize };
            issuer = IssuerRef::Delegated { parent_hash };
            signer_idx = s;
            claimed_pk = if rng.chance(15, 16) {
                keys[s].verifying_key().to_bytes()
            } else {
                let mut b = [0u8; 32];
                for x in b.iter_mut() {
                    *x = rng.below(256) as u8;
                }
                b
            };
        }
        let mut p = CapabilityProof {
            proof_hash: id_bytes(ids[i]),
            subject_id,
            resource_hash: id_bytes(5000 + if rng.chance(15, 16) { 0 } else { 1 }),
            rights: rights_pool[rng.below(rights_pool.len() as u64) as usize],
            expiry: u64::MAX,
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
        nodes.push(p);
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
            let real = kind_of(validate_chain(leaf, &bundle, &root, min_epoch));
            let mdl = model(leaf, &bundle, &root, min_epoch);
            assert_eq!(real, mdl, "DISAGREEMENT case {case} leaf {li} min_epoch {min_epoch}\nbundle: {bundle:#?}");
            *counts.entry(format!("{real:?}")).or_default() += 1;
        }
    }
    eprintln!("outcome distribution over all (bundle, leaf) pairs: {counts:?}");
    // Non-vacuity: every outcome class, including acceptance and every individual rejection reason,
    // must actually occur in the random space.
    for k in ["Ok", "Depth", "Epoch", "Sig", "Parent", "Resource", "Binding", "Attenuation"] {
        assert!(counts.get(k).copied().unwrap_or(0) > 20, "outcome class {k} too rare: {counts:?}");
    }
}

/// Exact depth boundary with LEGITIMATE chains (random bundles above are too small to reach it except
/// through cycles, which fail identically at 16 or 17). A chain of k nodes (root + k-1 delegations,
/// every check satisfiable) must be accepted iff k <= 17 = MAX_CHAIN_DEPTH + 1, by both real and model.
#[test]
fn depth_boundary_is_exact_on_legitimate_chains() {
    let keys: Vec<SigningKey> = (0..2u8).map(|i| SigningKey::from_bytes(&[i + 1; 32])).collect();
    let root = keys[0].verifying_key();
    let delegator_subject: [u8; 32] = Sha256::digest(keys[1].verifying_key().to_bytes()).into();
    for k in 1..=20usize {
        let mut bundle: Vec<CapabilityProof> = Vec::new();
        for i in 0..k {
            let (issuer, signer) = if i == 0 {
                (IssuerRef::Root, &keys[0])
            } else {
                (IssuerRef::Delegated { parent_hash: id_bytes(1 + (i as u32 - 1)) }, &keys[1])
            };
            let mut p = CapabilityProof {
                proof_hash: id_bytes(1 + i as u32),
                subject_id: delegator_subject,
                resource_hash: id_bytes(5000),
                rights: 1,
                expiry: u64::MAX,
                epoch: 1,
                issuer,
                signature: [0u8; 64],
                issuer_pubkey: signer.verifying_key().to_bytes(),
            };
            p.signature = signer.sign(&p.signing_message()).to_bytes();
            bundle.push(p);
        }
        let leaf = &bundle[k - 1];
        let real = kind_of(validate_chain(leaf, &bundle, &root, 1));
        let mdl = model(leaf, &bundle, &root, 1);
        let expect = if k <= 17 { Kind::Ok } else { Kind::Depth };
        assert_eq!(real, expect, "real validate_chain at k={k}");
        assert_eq!(mdl, expect, "model at k={k}");
    }
}
