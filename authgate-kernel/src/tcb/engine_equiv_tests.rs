//! Behaviour equivalence of the Verus-shaped `engine::verify` (index loops) with the function it replaced:
//! `verify_reference` below is sluicegate's `engine::verify` at 41f91de (= main), copied verbatim apart from the
//! names (`verify_revocation_sig` is unchanged and shared). Random scenarios cover Permit and every deny reason, with
//! delegated chains, revocations (valid/forged, by content hash or by stored label) and consents; any divergence of
//! the full `Decision` (reason string included) fails.

use super::*;
use crate::tcb::consent::{verify_consent, ConsentRecord};
use crate::tcb::types::{CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// sluicegate's `engine::verify` at 41f91de, verbatim apart from the name.
#[allow(clippy::all)]
fn verify_reference(
    action: &CanonicalAction,
    root_key: &VerifyingKey,
    now: u64,
) -> Decision {
    // ── Layer 1: Canonical gate ──────────────────────────────────────────────
    // Reject tampered IR before touching any proof. Constant-time comparison
    // inside verify_binding() prevents oracle attacks on the hash check.
    if !action.verify_binding() {
        return Decision::Deny { reason: "canonical binding hash mismatch" };
    }

    if action.capability_proofs.is_empty() {
        return Decision::Deny { reason: "no capability proofs provided" };
    }

    // ── Layer 2: Capability proof validation ─────────────────────────────────
    // Only caps directly issued to the requesting actor are treated as grants.
    // Other caps in the bundle are chain links used by validate_chain for
    // traversal; they may have different subject_ids (the intermediate delegators).
    // This fixes the bug where verifying a 2-level chain would deny because the
    // parent's subject_id != actor_id.
    let mut found_actor_cap = false;

    for cap in action.capability_proofs.iter().filter(|c| c.subject_id == action.actor_id) {
        found_actor_cap = true;

        // Bug 4 fix: the proof must cover the resource being accessed.
        if cap.resource_hash != action.resource_hash {
            return Decision::Deny { reason: "capability resource mismatch" };
        }

        // Time-based expiry.
        if cap.expiry < now {
            return Decision::Deny { reason: "capability has expired" };
        }

        // Epoch-based revocation (primary mechanism).
        // Closing the "stale-but-valid resurrection" gap:
        // Even a cryptographically valid, non-expired proof is rejected if it
        // was issued in an epoch prior to what the caller requires.
        if cap.epoch < action.min_epoch {
            return Decision::Deny { reason: "capability epoch predates minimum required epoch" };
        }

        // Bug 2 + Bug 5 fix: full chain with signatures + attenuation enforcement.
        // validate_chain receives all_proofs so intermediate delegation nodes can be found.
        if let Err(reason) = validate_chain(cap, &action.capability_proofs, root_key, action.min_epoch, now) {
            return Decision::Deny { reason };
        }

        // Rights sufficiency check.
        if (cap.rights & action.required_rights) != action.required_rights {
            return Decision::Deny { reason: "capability does not grant required rights" };
        }
    }

    // If no cap was found for this actor, the request has no authority.
    if !found_actor_cap {
        return Decision::Deny { reason: "capability not issued to this actor" };
    }

    // ── Layer 3: Revocation proof processing (secondary, emergency mechanism) ─
    // Bug 1 fix: only root-signed revocations are accepted.
    // An invalid signature is silently ignored — attackers cannot forge a
    // revocation of a valid capability, nor can they deny service by injecting
    // garbage revocation proofs (those are simply skipped).
    if any_cap_revoked_reference(&action.capability_proofs, &action.revocation_proofs, root_key) {
        return Decision::Deny { reason: "capability has been explicitly revoked" };
    }

    // ── Layer 4: Consent gate ─────────────────────────────────────────────────
    // `requires_consent` is adapter-set (untrusted, like required_rights) but
    // tamper-evident via the binding hash checked in Layer 1. When set, at
    // least one bundled consent must be cryptographically valid for this
    // actor/resource/rights at this time AND not revoked. A root-signed
    // revocation targeting a consent's `consent_id` revokes it — but only if
    // the grantor marked the consent revocable.
    if action.requires_consent {
        let has_valid_consent = action.consent_proofs.iter().any(|c| {
            if verify_consent(c, action.actor_id, action.resource_hash, action.required_rights, now).is_err() {
                return false;
            }
            let revoked = c.revocable
                && action.revocation_proofs.iter().any(|rev| {
                    rev.target_proof_hash == c.consent_id && verify_revocation_sig(rev, root_key)
                });
            !revoked
        });
        if !has_valid_consent {
            return Decision::Deny { reason: "consent required but absent, invalid, or revoked" };
        }
    }

    Decision::Permit
}

/// RT31-1: revocations match the proof's identity DERIVED from its content, never the stored,
/// unsigned `proof_hash` (overwriting that field used to evade a revocation).
fn any_cap_revoked_reference(caps: &[CapabilityProof], revs: &[RevocationProof], root_key: &VerifyingKey) -> bool {
    revs.iter()
        .filter(|r| verify_revocation_sig(r, root_key))
        .any(|r| caps.iter().any(|c| content_hash(c) == r.target_proof_hash))
}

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

const NOW: u64 = 1000;
const RES: [u8; 32] = [0x02; 32];

fn id_of(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn seal(sk: &SigningKey, mut p: CapabilityProof) -> CapabilityProof {
    p.issuer_pubkey = sk.verifying_key().to_bytes();
    p.signature = sk.sign(&p.signing_message()).to_bytes();
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn cap(sk: &SigningKey, issuer: IssuerRef, subject_id: [u8; 32], resource_hash: [u8; 32], rights: u64, expiry: u64, epoch: u64) -> CapabilityProof {
    seal(sk, CapabilityProof {
        proof_hash: [0u8; 32], subject_id, resource_hash, rights, expiry, epoch, issuer,
        signature: [0u8; 64], issuer_pubkey: [0u8; 32],
    })
}

fn revocation(sk: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: 999, signature: [0u8; 64] };
    r.signature = sk.sign(&r.signing_message()).to_bytes();
    r
}

fn consent(grantor: &SigningKey, grantee: [u8; 32], rights: u64, expires_at: u64, revocable: bool, nonce: u8) -> ConsentRecord {
    let mut c = ConsentRecord {
        grantor: id_of(grantor), grantee, resource_hash: RES, rights, expires_at, revocable, nonce: [nonce; 16],
        consent_id: [0u8; 32], signature: [0u8; 64], grantor_pubkey: grantor.verifying_key().to_bytes(),
    };
    c.consent_id = c.compute_consent_id();
    c.signature = grantor.sign(&c.signing_message()).to_bytes();
    c
}

/// One random action: 0..=4 capabilities (root grants and 2-hop delegations, to the actor or to others, each possibly
/// broken), 0..=2 revocations, 0..=2 consents, optional consent requirement, sometimes a tampered binding.
fn scenario(rng: &mut Rng) -> (CanonicalAction, ed25519_dalek::VerifyingKey, u64) {
    let root = SigningKey::from_bytes(&[1; 32]);
    let rogue = SigningKey::from_bytes(&[2; 32]);
    let deleg = SigningKey::from_bytes(&[3; 32]);
    let grantor = SigningKey::from_bytes(&[4; 32]);
    let actor = [0xA1; 32];
    let other = [0xB2; 32];
    let rights_req = 1 + rng.below(3);
    let min_epoch = rng.below(3);
    let now = if rng.chance(10) { NOW + 1 } else { NOW };
    let mut caps: Vec<CapabilityProof> = Vec::new();
    for _ in 0..rng.below(5) {
        let subject = if rng.chance(75) { actor } else { other };
        let res = if rng.chance(8) { [0x03; 32] } else { RES };
        let rights = if rng.chance(80) { 0b0111 } else { rng.below(8) };
        let expiry = if rng.chance(8) { NOW - 1 } else { NOW + rng.below(2) };
        let epoch = 1 + rng.below(3);
        let signer = if rng.chance(5) { &rogue } else { &root };
        if rng.chance(40) {
            // 2 hops: root -> delegator (holds DELEGATE) -> subject
            let parent = cap(signer, IssuerRef::Root, id_of(&deleg), res, if rng.chance(85) { 0b0111 } else { 0b0011 }, expiry, epoch);
            let child = cap(&deleg, IssuerRef::Delegated { parent_hash: parent.proof_hash }, subject, res, rights & 0b0111, expiry, epoch);
            caps.push(parent);
            caps.push(child);
        } else {
            caps.push(cap(signer, IssuerRef::Root, subject, res, rights, expiry, epoch));
        }
    }
    if rng.chance(10) && !caps.is_empty() {
        let i = rng.below(caps.len() as u64) as usize;
        caps[i].proof_hash[0] ^= 1; // relabelled (RT31-1)
    }
    let mut revs: Vec<RevocationProof> = Vec::new();
    let mut cons: Vec<ConsentRecord> = Vec::new();
    for n in 0..rng.below(3) {
        let grantee = if rng.chance(85) { actor } else { other };
        let exp = if rng.chance(10) { NOW - 1 } else if rng.chance(30) { 0 } else { NOW + 5 };
        let mut c = consent(&grantor, grantee, if rng.chance(85) { 0b0111 } else { 0 }, exp, rng.chance(50), n as u8);
        if rng.chance(8) { c.signature[3] ^= 1; }
        if rng.chance(25) { revs.push(revocation(if rng.chance(80) { &root } else { &rogue }, c.consent_id)); }
        cons.push(c);
    }
    for _ in 0..rng.below(3) {
        if caps.is_empty() { break; }
        let i = rng.below(caps.len() as u64) as usize;
        let target = if rng.chance(70) { content_hash(&caps[i]) } else if rng.chance(50) { caps[i].proof_hash } else { [0xEE; 32] };
        revs.push(revocation(if rng.chance(70) { &root } else { &rogue }, target));
    }
    let mut a = CanonicalAction {
        actor_id: actor, resource_hash: RES, required_rights: rights_req, capability_proofs: caps,
        revocation_proofs: revs, nonce: [rng.below(256) as u8; 16], timestamp: NOW, min_epoch,
        requires_consent: rng.chance(35), consent_proofs: cons, binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    if rng.chance(5) { a.binding_hash[0] ^= 1; }
    (a, root.verifying_key(), now)
}

#[test]
fn verus_shaped_verify_is_behaviour_equivalent_to_the_original() {
    let mut rng = Rng(0x0DDB_1A5E_5BAD_5EED);
    let (mut permits, mut denies) = (0u32, std::collections::BTreeMap::<&str, u32>::new());
    for _ in 0..3000 {
        let (a, vk, now) = scenario(&mut rng);
        let new = verify(&a, &vk, now);
        let old = verify_reference(&a, &vk, now);
        assert_eq!(new, old, "divergence on {a:?}");
        match new { Decision::Permit => permits += 1, Decision::Deny { reason } => *denies.entry(reason).or_default() += 1 }
    }
    assert!(permits > 100, "too few permits: {permits}");
    for reason in ["canonical binding hash mismatch", "no capability proofs provided", "capability resource mismatch",
                   "capability has expired", "capability epoch predates minimum required epoch",
                   "capability does not grant required rights", "capability not issued to this actor",
                   "capability has been explicitly revoked", "consent required but absent, invalid, or revoked",
                   "root signature verification failed", "leaf proof_hash does not match its content"] {
        assert!(denies.get(reason).copied().unwrap_or(0) > 0, "reason never produced: {reason}; got {denies:?}");
    }
    eprintln!("engine equivalence: {permits} permits, denies {denies:?}");
}
