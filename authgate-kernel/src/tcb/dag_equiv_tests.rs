//! Behaviour equivalence of the Aeneas-subset `validate_chain` (dag.rs) with the function it replaced:
//! `validate_chain_reference` below is sluicegate main's `validate_chain` at 80b28ed, copied verbatim
//! (only renamed). Random scenarios cover both verdicts and every deny reason; any divergence fails.

use super::*;
use crate::tcb::types::{IssuerRef, RIGHT_DELEGATE};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const NOW: u64 = 1000;

fn subject_id_of(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn sign_and_hash(sk: &SigningKey, mut p: CapabilityProof) -> CapabilityProof {
    let msg = p.signing_message();
    p.signature = sk.sign(&msg).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

/// After a deliberate perturbation, make the stored id the content hash again, so the perturbation is seen by the
/// signature / key checks rather than by the (earlier) content-hash checks.
fn rehash(p: &mut CapabilityProof) {
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
}

fn make_root_proof(sk: &SigningKey, subject_id: [u8; 32], resource_hash: [u8; 32], rights: u64, expiry: u64, epoch: u64) -> CapabilityProof {
    sign_and_hash(sk, CapabilityProof {
        version: crate::tcb::types::PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0u8; 32], subject_id, resource_hash, rights, expiry, epoch,
        issuer: IssuerRef::Root, signature: [0u8; 64], issuer_pubkey: sk.verifying_key().to_bytes(),
    })
}

#[allow(clippy::too_many_arguments)]
fn make_delegated_proof(sk: &SigningKey, parent: &CapabilityProof, subject_id: [u8; 32], resource_hash: [u8; 32], rights: u64, expiry: u64, epoch: u64) -> CapabilityProof {
    sign_and_hash(sk, CapabilityProof {
        version: crate::tcb::types::PROTOCOL_VERSION,
        sig_alg: crate::tcb::types::SIG_ALG_ED25519,
        proof_hash: [0u8; 32], subject_id, resource_hash, rights, expiry, epoch,
        issuer: IssuerRef::Delegated { parent_hash: parent.proof_hash }, signature: [0u8; 64],
        issuer_pubkey: sk.verifying_key().to_bytes(),
    })
}

/// sluicegate main's `validate_chain` at 80b28ed (iter().find, closures, `?`), verbatim apart from the name.
#[allow(clippy::all)]
fn validate_chain_reference(
    leaf: &CapabilityProof,
    all_proofs: &[CapabilityProof],
    root_key: &VerifyingKey,
    min_epoch: u64,
    now: u64,
) -> Result<(), &'static str> {
    // RT31-1: a relabelled leaf would carry an identity its signature never committed to.
    if !content_hash_matches(leaf) {
        return Err("leaf proof_hash does not match its content");
    }

    let mut current = leaf;
    let mut depth = 0usize;

    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err("delegation chain depth limit exceeded");
        }
        depth += 1;

        // AT-3.1 fix: epoch check on every chain node, not just the leaf.
        // A delegator whose key was compromised in epoch N cannot serve as a
        // valid chain link even if the leaf was reissued in a later epoch.
        if current.epoch < min_epoch {
            return Err("delegation chain node epoch predates minimum required epoch");
        }

        // Every node must be unexpired (D-03, same boundary as engine::verify: valid iff now < expiry).
        if current.expiry <= now {
            return Err("delegation chain node has expired");
        }

        let msg = current.signing_message();
        let sig = Signature::from_bytes(&current.signature);

        match &current.issuer {
            IssuerRef::Root => {
                root_key
                    .verify(&msg, &sig)
                    .map_err(|_| "root signature verification failed")?;
                return Ok(());
            }

            IssuerRef::Delegated { parent_hash } => {
                let issuer_key = VerifyingKey::from_bytes(&current.issuer_pubkey)
                    .map_err(|_| "malformed issuer pubkey in proof")?;
                issuer_key
                    .verify(&msg, &sig)
                    .map_err(|_| "intermediate signature verification failed")?;

                // The parent is the first bundle proof whose STORED id matches AND whose content really
                // hashes to that id. `proof_hash` is an attacker-supplied field; without recomputing it a
                // validly signed but different proof could be relabelled to stand in for the parent the
                // child's signature committed to (the signature covers `parent_hash`, not its content).
                let parent = all_proofs
                    .iter()
                    .find(|p| p.proof_hash == *parent_hash && content_hash_matches(p))
                    .ok_or("parent proof not found in bundle")?;

                // Resource propagation: a delegator may only grant caps for the
                // same resource they were themselves granted. Without this check,
                // a compromised delegator with a root-signed cap for R1 could issue
                // a child cap for R2, redirecting root authority to an unauthorized resource.
                if current.resource_hash != parent.resource_hash {
                    return Err("delegation chain resource mismatch");
                }

                // AT-5.1 fix: the principal this node claims as issuer must be
                // the same principal the parent capability was issued to.
                // Identity model: subject_id = SHA-256(pubkey).
                // Without this, an attacker who knows the parent proof can sign a
                // child with their own key and set parent_hash to the real parent —
                // the chain would traverse correctly despite no key from the parent's
                // subject ever being used.
                let claimed_issuer_id: [u8; 32] = Sha256::digest(current.issuer_pubkey).into();
                if claimed_issuer_id != parent.subject_id {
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

                // D-28 (lead/owner decision 2026-12-29): the reference adopts the stricter narrowing too.
                if current.expiry > parent.expiry {
                    return Err("delegation chain child outlives its parent");
                }
                if current.epoch < parent.epoch {
                    return Err("delegation chain child epoch predates its parent");
                }

                current = parent;
            }
        }
    }
}

/// Deterministic xorshift64*; no extra dev-dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

/// A 32-byte string that is NOT a valid Ed25519 point encoding (found at runtime: about half of all
/// y-coordinates have no curve point).
fn malformed_key() -> [u8; 32] {
    (2u8..=255)
        .map(|k| { let mut b = [0u8; 32]; b[0] = k; b })
        .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
        .expect("some y has no curve point")
}

/// One random scenario: a chain of 1..=20 nodes (root first), each link possibly broken in one of the ways the
/// checks look at (rights, delegate bit, expiry, epoch, resource, issuer identity, signature, key bytes, relabel,
/// tamper, missing / duplicated / shuffled bundle entries). Returns (leaf, bundle, root key, min_epoch, now).
fn scenario(rng: &mut Rng) -> (CapabilityProof, Vec<CapabilityProof>, ed25519_dalek::VerifyingKey, u64, u64) {
    let keys: Vec<SigningKey> = (1u8..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
    let root_sk = &keys[0];
    // 15%: a CLEAN chain (no perturbation, valid epochs), so long chains really reach the depth guard
    let clean = rng.chance(15);
    let len = if rng.chance(if clean { 40 } else { 10 }) { 15 + rng.below(6) as usize } else { 1 + rng.below(4) as usize };
    let resource = [0x02; 32];
    let pick_rights = |rng: &mut Rng| -> u64 { if clean || rng.chance(70) { 0b0111 } else { rng.below(16) } };
    let mut chain: Vec<CapabilityProof> = Vec::new();
    // signer of node k is keys[signer[k]]; node k (k >= 1) is delegated by the subject of node k-1.
    let mut holder = 1 + rng.below(3) as usize;
    let rights0 = pick_rights(rng);
    let mut root = make_root_proof(root_sk, subject_id_of(&keys[holder]), resource, rights0,
        if !clean && rng.chance(10) { NOW - 1 } else { NOW + rng.below(3) }, if clean { 2 } else { rng.below(3) });
    if !clean && rng.chance(5) { root.signature[0] ^= 1; rehash(&mut root); }
    chain.push(root);
    for _ in 1..len {
        let parent = chain.last().unwrap().clone();
        let next_holder = 1 + rng.below(3) as usize;
        let signer = if !clean && rng.chance(8) { 1 + rng.below(3) as usize } else { holder };
        let rights = if clean || rng.chance(80) { parent.rights & pick_rights(rng) } else { pick_rights(rng) };
        let res = if !clean && rng.chance(5) { [0x03; 32] } else { resource };
        let mut c = make_delegated_proof(&keys[signer], &parent, subject_id_of(&keys[next_holder]), res, rights,
            // D-28: clean chains narrow (child expiry = parent expiry); perturbed ones may widen
            if clean { parent.expiry } else if rng.chance(8) { NOW - 1 } else { NOW + rng.below(3) },
            if clean { 2 } else { rng.below(3) });
        if !clean && rng.chance(4) { c.signature[1] ^= 1; rehash(&mut c); }
        if !clean && rng.chance(3) { c.issuer_pubkey = malformed_key(); rehash(&mut c); }
        chain.push(c);
        holder = next_holder;
    }
    let mut leaf = chain.last().unwrap().clone();
    // RT31-1: a relabelled leaf (stored id no longer its content hash)
    if !clean && rng.chance(4) { leaf.proof_hash[0] ^= 1; }
    let mut bundle = chain.clone();
    if !clean && rng.chance(10) && bundle.len() > 1 { let i = rng.below(bundle.len() as u64) as usize; bundle.remove(i); }
    if !clean && rng.chance(10) { let i = rng.below(bundle.len() as u64) as usize; let mut t = bundle[i].clone(); t.rights ^= 1; bundle.insert(0, t); }
    if !clean && rng.chance(10) && bundle.len() > 1 {
        let i = rng.below(bundle.len() as u64) as usize; let j = rng.below(bundle.len() as u64) as usize;
        let h = bundle[j].proof_hash; bundle[i].proof_hash = h;
    }
    if !clean && rng.chance(30) { let n = bundle.len(); for i in 0..n { let j = rng.below(n as u64) as usize; bundle.swap(i, j); } }
    let min_epoch = if clean { 2 } else { rng.below(3) };
    let now = if !clean && rng.chance(10) { NOW + 1 } else { NOW };
    (leaf, bundle, root_sk.verifying_key(), min_epoch, now)
}

#[test]
fn aeneas_subset_rewrite_is_behaviour_equivalent_to_the_original() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut ok, mut err) = (0u32, std::collections::BTreeMap::<&str, u32>::new());
    for _ in 0..2000 {
        let (leaf, bundle, vk, min_epoch, now) = scenario(&mut rng);
        // D3: compare the typed error through its text, so the equivalence still checks every reason string exactly.
        let new = validate_chain(&leaf, &bundle, &vk, min_epoch, now).map_err(ChainError::as_str);
        let old = validate_chain_reference(&leaf, &bundle, &vk, min_epoch, now);
        assert_eq!(new, old, "divergence on leaf {:?}", leaf.proof_hash);
        match new { Ok(()) => ok += 1, Err(e) => *err.entry(e).or_default() += 1 }
    }
    // the generator must actually reach both verdicts and the interesting rejections
    assert!(ok > 50, "too few accepted chains: {ok}");
    for reason in ["delegation chain node has expired", "attenuation violation: child rights exceed parent",
                   "delegation chain parent lacks the delegate right", "delegation chain depth limit exceeded",
                   "parent proof not found in bundle", "malformed issuer pubkey in proof",
                   "intermediate signature verification failed", "root signature verification failed",
                   "delegation chain node epoch predates minimum required epoch",
                   "issuer pubkey does not correspond to parent subject identity",
                   "delegation chain resource mismatch", "leaf proof_hash does not match its content",
                   "delegation chain child outlives its parent", "delegation chain child epoch predates its parent"] {
        assert!(err.get(reason).copied().unwrap_or(0) > 0, "reason never produced: {reason}; got {err:?}");
    }
    eprintln!("equivalence: {ok} accepted, rejections {err:?}");
}

#[test]
fn right_delegate_literal_is_bit_two() {
    assert_eq!(RIGHT_DELEGATE, 1u64 << 2);
}
