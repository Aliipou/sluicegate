//! Differential test: the independent Z3 model (formal/smt/authority_smt.py) against the real
//! `tcb::dag::validate_chain`.
//!
//! The Z3 script samples chains from its own model (accepted ones, and rejected ones where exactly
//! one design rule is what rejects them) and records the model's verdict. Here every sample is
//! turned into REAL proofs (real ed25519 keys and signatures, real SHA-256 identities and content
//! hashes) and run through `validate_chain`; the verdicts must agree on every sample.
//!
//! Abstraction map (the same as the model's docstring):
//!   principal p        -> SigningKey from the fixed seed [p + 1; 32]; subject id = SHA-256(pubkey)
//!   resource r         -> [0x10 + r; 32]
//!   signer / claimed   -> who signs signing_message() / whose pubkey is in issuer_pubkey
//!   parent_ok = false  -> parent_hash points at no proof in the bundle
//!   leaf_hash_ok=false -> the leaf's stored proof_hash is not its content hash
//!
//! The sample file defaults to the committed formal/smt/differential_samples.json; CI also runs
//! this test on a freshly generated file (SMT_DIFF_SAMPLES) with a new seed on every run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeMap;

use authgate_kernel::tcb::dag::validate_chain;
use authgate_kernel::tcb::types::{CapabilityProof, IssuerRef};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const ROOT: usize = 0;
const MIN_SAMPLES: usize = 100;

fn key(p: usize) -> SigningKey {
    SigningKey::from_bytes(&[u8::try_from(p + 1).unwrap(); 32])
}

fn subject(p: usize) -> [u8; 32] {
    Sha256::digest(key(p).verifying_key().to_bytes()).into()
}

fn u(v: &Value, f: &str) -> u64 {
    v[f].as_u64().unwrap_or_else(|| panic!("field {f} is not a u64: {v}"))
}

fn b(v: &Value, f: &str) -> bool {
    v[f].as_bool().unwrap_or_else(|| panic!("field {f} is not a bool: {v}"))
}

fn idx(v: &Value, f: &str) -> usize {
    usize::try_from(u(v, f)).unwrap()
}

/// Build the bundle from the root end, so each child can commit to its parent's real hash.
fn build(sample: &Value) -> Vec<CapabilityProof> {
    let nodes = sample["nodes"].as_array().expect("nodes");
    let n = nodes.len();
    assert_eq!(n, idx(sample, "n"), "n does not match the node list");
    let mut built: Vec<Option<CapabilityProof>> = vec![None; n];
    for i in (0..n).rev() {
        let node = &nodes[i];
        let issuer = if b(node, "is_root") {
            IssuerRef::Root
        } else {
            let parent_hash = match (b(node, "parent_ok"), built.get(i + 1)) {
                (true, Some(Some(parent))) => parent.proof_hash,
                _ => [0xEE; 32],
            };
            IssuerRef::Delegated { parent_hash }
        };
        let mut p = CapabilityProof {
            version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
            sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
            proof_hash: [0u8; 32],
            subject_id: subject(idx(node, "subject")),
            resource_hash: [0x10 + u8::try_from(u(node, "resource")).unwrap(); 32],
            rights: u(node, "rights"),
            expiry: u(node, "expiry"),
            epoch: u(node, "epoch"),
            issuer,
            signature: [0u8; 64],
            issuer_pubkey: key(idx(node, "claimed")).verifying_key().to_bytes(),
        };
        p.signature = key(idx(node, "signer")).sign(&p.signing_message()).to_bytes();
        p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
        built[i] = Some(p);
    }
    let mut bundle: Vec<CapabilityProof> = built.into_iter().map(|p| p.unwrap()).collect();
    if !b(sample, "leaf_hash_ok") {
        bundle[0].proof_hash = [0xDD; 32];
    }
    bundle
}

#[test]
fn z3_model_and_validate_chain_agree() {
    let path = std::env::var("SMT_DIFF_SAMPLES").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../formal/smt/differential_samples.json").to_string()
    });
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("sample file is JSON");
    let samples = doc["samples"].as_array().expect("samples array");
    assert!(samples.len() >= MIN_SAMPLES, "only {} samples in {path}", samples.len());

    let root_vk = key(ROOT).verifying_key();
    let mut per_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut mismatches = Vec::new();
    for (k, s) in samples.iter().enumerate() {
        let bundle = build(s);
        let rust = validate_chain(&bundle[0], &bundle, &root_vk, u(s, "min_epoch"), u(s, "now"));
        let model = b(s, "expected_accept");
        let cat = s["category"].as_str().expect("category").to_string();
        let e = per_cat.entry(cat.clone()).or_default();
        e.0 += 1;
        if rust.is_ok() == model {
            e.1 += 1;
        } else {
            mismatches.push(format!("sample {k} ({cat}): model accept={model}, rust={rust:?}"));
        }
    }
    println!("differential samples from {path}:");
    for (cat, (total, agree)) in &per_cat {
        println!("  {cat:<10} {agree}/{total} agree");
    }
    for cat in ["accept", "subset", "delegate", "resource", "identity", "signature", "expiry",
                "epoch", "parent", "depth", "leaf_hash", "truncated", "narrow"] {
        assert!(per_cat.get(cat).is_some_and(|(t, _)| *t > 0), "no sample for category {cat}");
    }
    assert!(mismatches.is_empty(), "{} verdict mismatches:\n{}", mismatches.len(), mismatches.join("\n"));
}
