//! Conformance of the REAL public decision path (`CallGate::execute` -> engine::verify, real Ed25519 +
//! SHA-256) against a Rust re-implementation of the control flow modelled in
//! formal/lean4/FreedomKernel/Engine.lean (`verify`: binding, non-empty bundle, actor-filtered per-cap
//! checks resource/expiry/epoch/chain/rights, found-actor-cap, root-signed revocation of any bundled cap,
//! consent with revocable-only revocation).
//!
//! WHAT THIS IS: differential testing over a systematically enumerated space of honest bundles and
//! single/multi-fault mutations. Two models are run against the real gate on every case:
//!   * `lean_verify`   - literal transcription of Engine.lean (Bool fields, decision only);
//!   * `ordered_model` - the same predicates in engine.rs layer order, giving the deny REASON.
//! All Bool oracles (binding ok, revocation sig ok, consent valid, chain ok) are computed here from the
//! bundle contents with independent code (own SHA-256 serialisation, own Ed25519 verification, own chain
//! walk) and never call engine/dag/consent internals. It is NOT a proof of correspondence.
//!
//! Run: cargo test --release --no-default-features --test engine_conformance

use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

const NOW: u64 = 1000;
const MIN_EPOCH: u64 = 5;
const REQ: Rights = RIGHT_READ | RIGHT_WRITE;

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ---------------------------------------------------------------- builders (honest, real crypto)

fn finish_cap(mut p: CapabilityProof, signer: &SigningKey) -> CapabilityProof {
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = [0u8; 32];
    p.proof_hash = sha(&p.to_canonical_bytes());
    p
}

fn root_cap(root: &SigningKey, subject: [u8; 32], res: [u8; 32], rights: Rights, expiry: u64, epoch: u64) -> CapabilityProof {
    finish_cap(
        CapabilityProof {
            proof_hash: [0; 32],
            subject_id: subject,
            resource_hash: res,
            rights,
            expiry,
            epoch,
            issuer: IssuerRef::Root,
            signature: [0; 64],
            issuer_pubkey: root.verifying_key().to_bytes(),
        },
        root,
    )
}

fn deleg_cap(
    delegator: &SigningKey,
    parent: &CapabilityProof,
    subject: [u8; 32],
    res: [u8; 32],
    rights: Rights,
    expiry: u64,
    epoch: u64,
) -> CapabilityProof {
    finish_cap(
        CapabilityProof {
            proof_hash: [0; 32],
            subject_id: subject,
            resource_hash: res,
            rights,
            expiry,
            epoch,
            issuer: IssuerRef::Delegated { parent_hash: parent.proof_hash },
            signature: [0; 64],
            issuer_pubkey: delegator.verifying_key().to_bytes(),
        },
        delegator,
    )
}

fn revocation(signer: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: 900, signature: [0; 64] };
    r.signature = signer.sign(&r.signing_message()).to_bytes();
    r
}

fn consent(grantor: &SigningKey, grantee: [u8; 32], res: [u8; 32], rights: Rights, expires_at: u64, revocable: bool, nonce: u8) -> ConsentRecord {
    let pk = grantor.verifying_key().to_bytes();
    let mut c = ConsentRecord {
        grantor: sha(&pk),
        grantee,
        resource_hash: res,
        rights,
        expires_at,
        revocable,
        nonce: [nonce; 16],
        consent_id: [0; 32],
        signature: [0; 64],
        grantor_pubkey: pk,
    };
    c.consent_id = c.compute_consent_id();
    c
}
fn sign_consent(mut c: ConsentRecord, signer: &SigningKey) -> ConsentRecord {
    c.signature = signer.sign(&c.signing_message()).to_bytes();
    c
}

// ---------------------------------------------------------------- independent oracles

/// Independent SHA-256 over the documented canonical layout (does not call compute_hash).
fn oracle_binding(a: &CanonicalAction) -> bool {
    let mut b: Vec<u8> = vec![];
    b.extend(a.actor_id);
    b.extend(a.resource_hash);
    b.extend(a.required_rights.to_be_bytes());
    b.extend(a.nonce);
    b.extend(a.timestamp.to_be_bytes());
    b.extend(a.min_epoch.to_be_bytes());
    b.extend((a.capability_proofs.len() as u32).to_be_bytes());
    for c in &a.capability_proofs {
        b.extend(c.proof_hash);
        b.extend(c.subject_id);
        b.extend(c.resource_hash);
        b.extend(c.rights.to_be_bytes());
        b.extend(c.expiry.to_be_bytes());
        b.extend(c.epoch.to_be_bytes());
        b.extend(c.signature);
        b.extend(c.issuer_pubkey);
    }
    b.extend((a.revocation_proofs.len() as u32).to_be_bytes());
    for r in &a.revocation_proofs {
        b.extend(r.target_proof_hash);
        b.extend(r.revoked_at.to_be_bytes());
        b.extend(r.signature);
    }
    b.push(a.requires_consent as u8);
    b.extend((a.consent_proofs.len() as u32).to_be_bytes());
    for c in &a.consent_proofs {
        b.extend(c.grantor);
        b.extend(c.grantee);
        b.extend(c.resource_hash);
        b.extend(c.rights.to_be_bytes());
        b.extend(c.expires_at.to_be_bytes());
        b.push(c.revocable as u8);
        b.extend(c.nonce);
        b.extend(c.consent_id);
        b.extend(c.signature);
        b.extend(c.grantor_pubkey);
    }
    sha(&b) == a.binding_hash
}

fn oracle_rev_sig(r: &RevocationProof, root: &VerifyingKey) -> bool {
    let mut m = r.target_proof_hash.to_vec();
    m.extend(r.revoked_at.to_be_bytes());
    root.verify(&m, &Signature::from_bytes(&r.signature)).is_ok()
}

fn oracle_consent_valid(c: &ConsentRecord, actor: [u8; 32], res: [u8; 32], req: Rights, now: u64) -> bool {
    if c.grantor != sha(&c.grantor_pubkey) || c.grantee != actor || c.resource_hash != res {
        return false;
    }
    if c.rights & req != req {
        return false;
    }
    if c.expires_at != 0 && c.expires_at < now {
        return false;
    }
    let mut h = vec![];
    h.extend(c.grantor);
    h.extend(c.grantee);
    h.extend(c.resource_hash);
    h.extend(c.rights.to_be_bytes());
    h.extend(c.nonce);
    if sha(&h) != c.consent_id {
        return false;
    }
    let mut m = vec![];
    m.extend(c.grantor);
    m.extend(c.grantee);
    m.extend(c.resource_hash);
    m.extend(c.rights.to_be_bytes());
    m.extend(c.expires_at.to_be_bytes());
    m.push(c.revocable as u8);
    m.extend(c.nonce);
    m.extend(c.consent_id);
    m.extend(c.grantor_pubkey);
    match VerifyingKey::from_bytes(&c.grantor_pubkey) {
        Ok(vk) => vk.verify(&m, &Signature::from_bytes(&c.signature)).is_ok(),
        Err(_) => false,
    }
}

/// Independent oracle for the consent trust anchor: grantor != actor, and a bundled proof for the grantor over the SAME resource
/// carries RIGHT_CONSENT_GRANT, covers the consent's rights, and chains to the root (the chain walk below, not dag.rs).
fn oracle_grantor_authorised(c: &ConsentRecord, a: &CanonicalAction, root: &VerifyingKey, now: u64) -> bool {
    if c.grantor == a.actor_id {
        return false;
    }
    a.capability_proofs.iter().any(|g| {
        g.subject_id == c.grantor
            && g.resource_hash == c.resource_hash
            && g.rights & RIGHT_CONSENT_GRANT != 0
            && g.rights & c.rights == c.rights
            && oracle_chain(g, &a.capability_proofs, root, a.min_epoch, now)
    })
}

fn content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut z = p.clone();
    z.proof_hash = [0; 32];
    sha(&z.to_canonical_bytes())
}

/// Independent chain walk (accept/reject only), 17-step fuel as in model_conformance.rs.
fn oracle_chain(leaf: &CapabilityProof, all: &[CapabilityProof], root: &VerifyingKey, min_epoch: u64, now: u64) -> bool {
    let mut cur = leaf;
    for _ in 0..17 {
        if cur.epoch < min_epoch {
            return false;
        }
        if cur.expiry < now {
            return false; // every chain node must be unexpired
        }
        let key = match cur.issuer {
            IssuerRef::Root => Some(*root),
            IssuerRef::Delegated { .. } => VerifyingKey::from_bytes(&cur.issuer_pubkey).ok(),
        };
        let sig = key.map(|k| k.verify(&cur.signing_message(), &Signature::from_bytes(&cur.signature)).is_ok()).unwrap_or(false);
        if !sig {
            return false;
        }
        match &cur.issuer {
            IssuerRef::Root => return true,
            IssuerRef::Delegated { parent_hash } => {
                let Some(p) = all.iter().find(|x| x.proof_hash == *parent_hash && content_hash(x) == x.proof_hash) else {
                    return false;
                };
                if cur.resource_hash != p.resource_hash || sha(&cur.issuer_pubkey) != p.subject_id || cur.rights & !p.rights != 0 || p.rights & RIGHT_DELEGATE == 0 {
                    return false;
                }
                cur = p;
            }
        }
    }
    false
}

// ---------------------------------------------------------------- the two models

/// Literal transcription of Engine.lean. Cap/Consent/Rev/Action structures with Bool oracle fields.
mod lean {
    pub struct Cap { pub proof_hash: [u8; 32], pub subject: [u8; 32], pub resource: [u8; 32], pub rights: u64, pub expiry: u64, pub epoch: u64, pub chain_ok: bool }
    pub struct Consent { pub id: [u8; 32], pub valid: bool, pub revocable: bool }
    pub struct Rev { pub sig_ok: bool, pub target: [u8; 32] }
    pub struct Action { pub actor: [u8; 32], pub resource: [u8; 32], pub required: u64, pub caps: Vec<Cap>, pub revs: Vec<Rev>, pub min_epoch: u64, pub requires_consent: bool, pub consents: Vec<Consent>, pub binding_ok: bool }

    fn revoked(a: &Action, h: &[u8; 32]) -> bool {
        a.revs.iter().any(|r| r.sig_ok && r.target == *h)
    }
    fn cap_ok(a: &Action, now: u64, c: &Cap) -> bool {
        c.resource == a.resource && now <= c.expiry && a.min_epoch <= c.epoch && c.chain_ok && (c.rights & a.required) == a.required
    }
    fn consent_ok(a: &Action) -> bool {
        !a.requires_consent || a.consents.iter().any(|c| c.valid && !(c.revocable && revoked(a, &c.id)))
    }
    pub fn verify(now: u64, a: &Action) -> bool {
        a.binding_ok
            && !a.caps.is_empty()
            && a.caps.iter().filter(|c| c.subject == a.actor).all(|c| cap_ok(a, now, c))
            && a.caps.iter().any(|c| c.subject == a.actor)
            && !a.caps.iter().any(|c| revoked(a, &c.proof_hash))
            && consent_ok(a)
    }
}

fn to_lean(a: &CanonicalAction, root: &VerifyingKey, now: u64) -> lean::Action {
    lean::Action {
        actor: a.actor_id,
        resource: a.resource_hash,
        required: a.required_rights,
        caps: a
            .capability_proofs
            .iter()
            .map(|c| lean::Cap {
                proof_hash: c.proof_hash,
                subject: c.subject_id,
                resource: c.resource_hash,
                rights: c.rights,
                expiry: c.expiry,
                epoch: c.epoch,
                chain_ok: oracle_chain(c, &a.capability_proofs, root, a.min_epoch, now),
            })
            .collect(),
        revs: a.revocation_proofs.iter().map(|r| lean::Rev { sig_ok: oracle_rev_sig(r, root), target: r.target_proof_hash }).collect(),
        min_epoch: a.min_epoch,
        requires_consent: a.requires_consent,
        consents: a
            .consent_proofs
            .iter()
            .map(|c| lean::Consent { id: c.consent_id, valid: oracle_consent_valid(c, a.actor_id, a.resource_hash, a.required_rights, now) && oracle_grantor_authorised(c, a, root, now), revocable: c.revocable })
            .collect(),
        binding_ok: oracle_binding(a),
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Out {
    Permit,
    Deny(&'static str),
    /// Any validate_chain error (its internal reason ordering is covered by model_conformance.rs).
    DenyChain,
}

const CHAIN_REASONS: [&str; 9] = [
    "delegation chain depth limit exceeded",
    "delegation chain node epoch predates minimum required epoch",
    "root signature verification failed",
    "intermediate signature verification failed",
    "malformed issuer pubkey in proof",
    "parent proof not found in bundle",
    "delegation chain resource mismatch",
    "delegation chain node has expired",
    "delegation chain parent lacks the delegate right",
];

/// engine.rs layer/ordering, evaluated over the Lean model's Bool-field structures.
fn ordered_model(a: &lean::Action, now: u64) -> Out {
    if !a.binding_ok {
        return Out::Deny("canonical binding hash mismatch");
    }
    if a.caps.is_empty() {
        return Out::Deny("no capability proofs provided");
    }
    let mut found = false;
    for c in a.caps.iter().filter(|c| c.subject == a.actor) {
        found = true;
        if c.resource != a.resource {
            return Out::Deny("capability resource mismatch");
        }
        if c.expiry < now {
            return Out::Deny("capability has expired");
        }
        if c.epoch < a.min_epoch {
            return Out::Deny("capability epoch predates minimum required epoch");
        }
        if !c.chain_ok {
            return Out::DenyChain;
        }
        if c.rights & a.required != a.required {
            return Out::Deny("capability does not grant required rights");
        }
    }
    if !found {
        return Out::Deny("capability not issued to this actor");
    }
    for r in &a.revs {
        if !r.sig_ok {
            continue;
        }
        if a.caps.iter().any(|c| c.proof_hash == r.target) {
            return Out::Deny("capability has been explicitly revoked");
        }
    }
    if a.requires_consent {
        let ok = a.consents.iter().any(|c| c.valid && !(c.revocable && a.revs.iter().any(|r| r.target == c.id && r.sig_ok)));
        if !ok {
            return Out::Deny("consent required but absent, invalid, or revoked");
        }
    }
    Out::Permit
}

fn classify(d: &Decision) -> Out {
    match d {
        Decision::Permit => Out::Permit,
        Decision::Deny { reason } if CHAIN_REASONS.contains(reason) || *reason == "attenuation violation: child rights exceed parent" || *reason == "issuer pubkey does not correspond to parent subject identity" => Out::DenyChain,
        Decision::Deny { reason } => Out::Deny(reason),
    }
}

// ---------------------------------------------------------------- scenario space

#[derive(Clone, Copy, Debug, PartialEq)]
enum Chain { DirectOk, DirectBadSig, DelegOk, DelegBadLeafSig, DelegParentMissing, DelegEscalation, DelegParentEpochLow, DelegParentBadSig, DelegParentExpired, DelegParentNoDelegate }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Actor { Match, Wrong, EmptyBundle }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bind { Ok, FlipHash, MutatedNonce }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Extra { None, GoodAfter, BadResAfter, BadResBefore }
#[derive(Clone, Copy, Debug, PartialEq)]
enum CapRev { None, ForgedLeaf, ValidLeaf, ValidOther }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cons { None, ValidRev, ValidNonRev, Expired, BadSig, WrongGrantee, Boundary, BadId, WrongRights, WrongRes, NoAuthority, AuthWrongRes, AuthNoRight, AuthNoCover, AuthUnchained, AuthExpired }
#[derive(Clone, Copy, Debug, PartialEq)]
enum ConsRev { None, Forged, Valid }

#[derive(Clone, Copy, Debug)]
struct Sc {
    chain: Chain,
    res_ok: bool,
    expiry: u64,    // 5000 / 1000 (boundary, ok) / 999 (expired)
    epoch: u64,     // 9 / 5 (boundary, ok) / 4 (low)
    rights_ok: bool,
    actor: Actor,
    bind: Bind,
    extra: Extra,
    caprev: CapRev,
    req_consent: bool,
    cons: Cons,
    consrev: ConsRev,
}

const ACTOR: [u8; 32] = [7; 32];
const OTHER_ACTOR: [u8; 32] = [8; 32];
const RES: [u8; 32] = [2; 32];
const BADRES: [u8; 32] = [3; 32];

fn build(s: &Sc) -> CanonicalAction {
    let root = sk(1);
    let delegator = sk(2);
    let grantor = sk(3);
    let attacker = sk(4);
    let actor = if s.actor == Actor::Wrong { OTHER_ACTOR } else { ACTOR };
    let cap_subject = ACTOR; // caps are always issued to ACTOR; the Wrong scenario changes the requester
    let res = if s.res_ok { RES } else { BADRES };
    let leaf_rights = if s.rights_ok { REQ } else { RIGHT_READ };

    let mut caps: Vec<CapabilityProof> = vec![];
    let leaf: CapabilityProof;
    match s.chain {
        Chain::DirectOk | Chain::DirectBadSig => {
            let mut l = root_cap(&root, cap_subject, res, leaf_rights, s.expiry, s.epoch);
            if s.chain == Chain::DirectBadSig {
                l.signature[0] ^= 1;
                l.proof_hash = [0; 32];
                l.proof_hash = sha(&l.to_canonical_bytes());
            }
            leaf = l.clone();
            caps.push(l);
        }
        _ => {
            let mut prights = leaf_rights | RIGHT_DELEGATE;
            if s.chain == Chain::DelegParentNoDelegate {
                prights = leaf_rights & !RIGHT_DELEGATE; // parent lacks the delegate right
            }
            if s.chain == Chain::DelegEscalation {
                prights = (leaf_rights & !RIGHT_READ) | RIGHT_DELEGATE;
            }
            let pepoch = if s.chain == Chain::DelegParentEpochLow { MIN_EPOCH - 1 } else { 9 };
            let pexpiry = if s.chain == Chain::DelegParentExpired { 999 } else { 5000 }; // 999 < now(1000): parent expired, leaf fine
            let mut parent = root_cap(&root, sha(&delegator.verifying_key().to_bytes()), res, prights, pexpiry, pepoch);
            if s.chain == Chain::DelegParentBadSig {
                parent.signature[0] ^= 1;
                parent.proof_hash = [0; 32];
                parent.proof_hash = sha(&parent.to_canonical_bytes());
            }
            let mut l = deleg_cap(&delegator, &parent, cap_subject, res, leaf_rights, s.expiry, s.epoch);
            if s.chain == Chain::DelegBadLeafSig {
                l.signature[0] ^= 1;
                l.proof_hash = [0; 32];
                l.proof_hash = sha(&l.to_canonical_bytes());
            }
            leaf = l.clone();
            if s.chain != Chain::DelegParentMissing {
                caps.push(parent);
            }
            caps.push(l);
        }
    }
    match s.extra {
        Extra::None => {}
        Extra::GoodAfter => caps.push(root_cap(&root, cap_subject, RES, REQ, 6000, 9)),
        Extra::BadResAfter => caps.push(root_cap(&root, cap_subject, BADRES, REQ, 6001, 9)),
        Extra::BadResBefore => caps.insert(0, root_cap(&root, cap_subject, BADRES, REQ, 6002, 9)),
    }
    if s.actor == Actor::EmptyBundle {
        caps.clear();
    }

    let mut revs = vec![];
    match s.caprev {
        CapRev::None => {}
        CapRev::ForgedLeaf => revs.push(revocation(&attacker, leaf.proof_hash)),
        CapRev::ValidLeaf => revs.push(revocation(&root, leaf.proof_hash)),
        CapRev::ValidOther => {
            let t = caps.iter().find(|c| c.proof_hash != leaf.proof_hash && c.subject_id != cap_subject).map(|c| c.proof_hash).unwrap_or([0xEE; 32]);
            revs.push(revocation(&root, t));
        }
    }

    let mut cons = vec![];
    let all = REQ | RIGHT_NETWORK;
    // Root-signed authority for the grantor to grant consent (the trust anchor); variants withhold or weaken it.
    let gsub = sha(&grantor.verifying_key().to_bytes());
    let auth: Option<CapabilityProof> = match s.cons {
        Cons::None | Cons::NoAuthority => None,
        Cons::AuthWrongRes => Some(root_cap(&root, gsub, BADRES, all | RIGHT_CONSENT_GRANT, 5000, 9)),
        Cons::AuthNoRight => Some(root_cap(&root, gsub, RES, all, 5000, 9)),
        Cons::AuthNoCover => Some(root_cap(&root, gsub, RES, RIGHT_READ | RIGHT_CONSENT_GRANT, 5000, 9)),
        // looks perfect but is signed by a key the root never used: does NOT chain to the root key
        Cons::AuthUnchained => Some(root_cap(&attacker, gsub, RES, all | RIGHT_CONSENT_GRANT, 5000, 9)),
        // chains to the root but expired (999 < now = 1000)
        Cons::AuthExpired => Some(root_cap(&root, gsub, RES, all | RIGHT_CONSENT_GRANT, 999, 9)),
        _ => Some(root_cap(&root, gsub, RES, all | RIGHT_CONSENT_GRANT, 5000, 9)),
    };
    if let (Some(g), false) = (auth, s.actor == Actor::EmptyBundle) {
        a_caps_push(&mut caps, g);
    }
    match s.cons {
        Cons::None => {}
        Cons::ValidRev => cons.push(sign_consent(consent(&grantor, actor, RES, all, 5000, true, 1), &grantor)),
        Cons::ValidNonRev => cons.push(sign_consent(consent(&grantor, actor, RES, all, 5000, false, 2), &grantor)),
        Cons::Expired => cons.push(sign_consent(consent(&grantor, actor, RES, all, 999, true, 3), &grantor)),
        Cons::Boundary => cons.push(sign_consent(consent(&grantor, actor, RES, all, 1000, true, 4), &grantor)),
        Cons::BadSig => cons.push(sign_consent(consent(&grantor, actor, RES, all, 5000, true, 5), &attacker)),
        Cons::WrongGrantee => cons.push(sign_consent(consent(&grantor, [0x55; 32], RES, all, 5000, true, 6), &grantor)),
        Cons::WrongRights => cons.push(sign_consent(consent(&grantor, actor, RES, RIGHT_READ, 5000, true, 8), &grantor)),
        Cons::WrongRes => cons.push(sign_consent(consent(&grantor, actor, BADRES, all, 5000, true, 9), &grantor)),
        Cons::NoAuthority | Cons::AuthWrongRes | Cons::AuthNoRight | Cons::AuthNoCover | Cons::AuthUnchained | Cons::AuthExpired => {
            cons.push(sign_consent(consent(&grantor, actor, RES, all, 5000, true, 10), &grantor))
        }
        Cons::BadId => {
            let mut c = consent(&grantor, actor, RES, all, 5000, true, 7);
            c.consent_id[0] ^= 1;
            cons.push(sign_consent(c, &grantor));
        }
    }
    if let Some(c) = cons.first() {
        match s.consrev {
            ConsRev::None => {}
            ConsRev::Forged => revs.push(revocation(&attacker, c.consent_id)),
            ConsRev::Valid => revs.push(revocation(&root, c.consent_id)),
        }
    }

    let mut a = CanonicalAction {
        actor_id: actor,
        resource_hash: RES,
        required_rights: REQ,
        capability_proofs: caps,
        revocation_proofs: revs,
        nonce: [9; 16],
        timestamp: NOW,
        min_epoch: MIN_EPOCH,
        requires_consent: s.req_consent,
        consent_proofs: cons,
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    match s.bind {
        Bind::Ok => {}
        Bind::FlipHash => a.binding_hash[31] ^= 0x80,
        Bind::MutatedNonce => a.nonce[0] ^= 1,
    }
    a
}

fn a_caps_push(caps: &mut Vec<CapabilityProof>, g: CapabilityProof) {
    caps.push(g);
}

fn scenarios() -> Vec<Sc> {
    use Chain::*;
    let chains = [DirectOk, DirectBadSig, DelegOk, DelegBadLeafSig, DelegParentMissing, DelegEscalation, DelegParentEpochLow, DelegParentBadSig, DelegParentExpired, DelegParentNoDelegate];
    let mut out = vec![];
    for &chain in &chains {
      for res_ok in [true, false] {
        for expiry in [5000u64, 1000, 999] {
          for epoch in [9u64, 5, 4] {
            for rights_ok in [true, false] {
              for actor in [Actor::Match, Actor::Wrong, Actor::EmptyBundle] {
                for bind in [Bind::Ok, Bind::FlipHash, Bind::MutatedNonce] {
                  // keep the space tractable: non-default actor/binding cases only on the all-honest cap.
                  let honest = chain == DirectOk && res_ok && expiry == 5000 && epoch == 9 && rights_ok;
                  if (actor != Actor::Match || bind != Bind::Ok) && !honest {
                      continue;
                  }
                  let clean = matches!(chain, DirectOk | DelegOk) && res_ok && expiry >= 1000 && epoch >= 5 && rights_ok;
                  for extra in [Extra::None, Extra::GoodAfter, Extra::BadResAfter, Extra::BadResBefore] {
                    let caprevs: &[CapRev] = if clean { &[CapRev::None, CapRev::ForgedLeaf, CapRev::ValidLeaf, CapRev::ValidOther] } else { &[CapRev::None, CapRev::ValidLeaf] };
                    for &caprev in caprevs {
                      for req_consent in [false, true] {
                        let conss: &[Cons] = if !clean {
                            &[Cons::None]
                        } else if req_consent {
                            &[Cons::None, Cons::ValidRev, Cons::ValidNonRev, Cons::Expired, Cons::BadSig, Cons::WrongGrantee, Cons::Boundary, Cons::BadId, Cons::WrongRights, Cons::WrongRes, Cons::NoAuthority, Cons::AuthWrongRes, Cons::AuthNoRight, Cons::AuthNoCover, Cons::AuthUnchained, Cons::AuthExpired]
                        } else {
                            &[Cons::None, Cons::ValidRev]
                        };
                        for &cons in conss {
                          let crs: &[ConsRev] = if cons == Cons::None { &[ConsRev::None] } else if req_consent { &[ConsRev::None, ConsRev::Forged, ConsRev::Valid] } else { &[ConsRev::None, ConsRev::Valid] };
                          for &consrev in crs {
                            out.push(Sc { chain, res_ok, expiry, epoch, rights_ok, actor, bind, extra, caprev, req_consent, cons, consrev });
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    out
}

#[test]
fn engine_conformance_enumerated() {
    let root_vk = sk(1).verifying_key();
    let gate = CallGate::new(root_vk);
    let scs = scenarios();
    let (mut permits, mut denies) = (0usize, 0usize);
    let mut reasons: std::collections::BTreeMap<String, usize> = Default::default();
    for (i, s) in scs.iter().enumerate() {
        let a = build(s);
        let real = gate.execute(&a, NOW);
        let la = to_lean(&a, &root_vk, NOW);
        let lean_permit = lean::verify(NOW, &la);
        let ord = ordered_model(&la, NOW);
        assert_eq!(real.is_permit(), lean_permit, "case {i}: LEAN decision mismatch real={real:?} lean={lean_permit} {s:?}");
        assert_eq!(classify(&real), ord, "case {i}: reason/ordering mismatch real={real:?} model={ord:?} {s:?}");
        assert_eq!(ord == Out::Permit, lean_permit, "case {i}: internal model inconsistency {s:?}");
        if real.is_permit() {
            permits += 1;
        } else {
            denies += 1;
        }
        *reasons.entry(format!("{:?}", classify(&real))).or_default() += 1;
    }
    eprintln!("engine_conformance: {} cases compared ({} permit, {} deny)", scs.len(), permits, denies);
    for (k, v) in &reasons {
        eprintln!("  {v:>7}  {k}");
    }
    // Every reason in engine.rs must have been exercised, else the enumeration is not covering it.
    for want in [
        "canonical binding hash mismatch",
        "no capability proofs provided",
        "capability resource mismatch",
        "capability has expired",
        "capability epoch predates minimum required epoch",
        "capability does not grant required rights",
        "capability not issued to this actor",
        "capability has been explicitly revoked",
        "consent required but absent, invalid, or revoked",
        "DenyChain",
        "Permit",
    ] {
        assert!(reasons.keys().any(|k| k.contains(want)), "reason never exercised: {want}");
    }
}

/// Random multi-fault layer on top of the enumeration (seeded, deterministic).
#[test]
fn engine_conformance_random_multifault() {
    let root_vk = sk(1).verifying_key();
    let gate = CallGate::new(root_vk);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let mut next = || {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    };
    let pick = |r: u64, n: usize| (r % n as u64) as usize;
    let chains = [Chain::DirectOk, Chain::DirectBadSig, Chain::DelegOk, Chain::DelegBadLeafSig, Chain::DelegParentMissing, Chain::DelegEscalation, Chain::DelegParentEpochLow, Chain::DelegParentBadSig, Chain::DelegParentExpired, Chain::DelegParentNoDelegate];
    let conss = [Cons::None, Cons::ValidRev, Cons::ValidNonRev, Cons::Expired, Cons::BadSig, Cons::WrongGrantee, Cons::Boundary, Cons::BadId, Cons::WrongRights, Cons::WrongRes, Cons::NoAuthority, Cons::AuthWrongRes, Cons::AuthNoRight, Cons::AuthNoCover, Cons::AuthUnchained, Cons::AuthExpired];
    let n = 20000;
    for i in 0..n {
        let s = Sc {
            chain: chains[pick(next(), chains.len())],
            res_ok: next() % 4 != 0,
            expiry: [5000, 1000, 999][pick(next(), 3)],
            epoch: [9, 5, 4][pick(next(), 3)],
            rights_ok: next() % 4 != 0,
            actor: [Actor::Match, Actor::Match, Actor::Match, Actor::Wrong, Actor::EmptyBundle][pick(next(), 5)],
            bind: [Bind::Ok, Bind::Ok, Bind::Ok, Bind::FlipHash, Bind::MutatedNonce][pick(next(), 5)],
            extra: [Extra::None, Extra::GoodAfter, Extra::BadResAfter, Extra::BadResBefore][pick(next(), 4)],
            caprev: [CapRev::None, CapRev::ForgedLeaf, CapRev::ValidLeaf, CapRev::ValidOther][pick(next(), 4)],
            req_consent: next() % 2 == 0,
            cons: conss[pick(next(), conss.len())],
            consrev: [ConsRev::None, ConsRev::Forged, ConsRev::Valid][pick(next(), 3)],
        };
        let s = if s.cons == Cons::None { Sc { consrev: ConsRev::None, ..s } } else { s };
        let a = build(&s);
        let real = gate.execute(&a, NOW);
        let la = to_lean(&a, &root_vk, NOW);
        assert_eq!(real.is_permit(), lean::verify(NOW, &la), "rand {i}: lean mismatch {real:?} {s:?}");
        assert_eq!(classify(&real), ordered_model(&la, NOW), "rand {i}: ordering mismatch {real:?} {s:?}");
    }
    eprintln!("engine_conformance_random_multifault: {n} cases compared");
}

/// Sanity: the all-honest scenario really permits (guards against a vacuous all-deny space), and
/// each single-fault mutation of it denies for the expected, specific reason.
#[test]
fn engine_conformance_anchor_cases() {
    let gate = CallGate::new(sk(1).verifying_key());
    let base = Sc { chain: Chain::DelegOk, res_ok: true, expiry: 5000, epoch: 9, rights_ok: true, actor: Actor::Match, bind: Bind::Ok, extra: Extra::None, caprev: CapRev::None, req_consent: true, cons: Cons::ValidRev, consrev: ConsRev::None };
    assert_eq!(gate.execute(&build(&base), NOW), Decision::Permit);
    let deny = |s: Sc, r: &'static str| assert_eq!(gate.execute(&build(&s), NOW), Decision::Deny { reason: r }, "{s:?}");
    deny(Sc { bind: Bind::FlipHash, ..base }, "canonical binding hash mismatch");
    deny(Sc { actor: Actor::EmptyBundle, ..base }, "no capability proofs provided");
    deny(Sc { actor: Actor::Wrong, ..base }, "capability not issued to this actor");
    deny(Sc { res_ok: false, ..base }, "capability resource mismatch");
    deny(Sc { expiry: 999, ..base }, "capability has expired");
    // intermediate-node rules (previously unchecked): an expired parent and a parent without RIGHT_DELEGATE
    deny(Sc { chain: Chain::DelegParentExpired, ..base }, "delegation chain node has expired");
    deny(Sc { chain: Chain::DelegParentNoDelegate, ..base }, "delegation chain parent lacks the delegate right");
    deny(Sc { epoch: 4, ..base }, "capability epoch predates minimum required epoch");
    deny(Sc { rights_ok: false, ..base }, "capability does not grant required rights");
    deny(Sc { caprev: CapRev::ValidLeaf, ..base }, "capability has been explicitly revoked");
    deny(Sc { cons: Cons::None, ..base }, "consent required but absent, invalid, or revoked");
    // consent trust anchor: a well-formed, correctly signed consent is still denied unless its grantor holds root-chained authority
    for kind in [Cons::NoAuthority, Cons::AuthWrongRes, Cons::AuthNoRight, Cons::AuthNoCover, Cons::AuthUnchained, Cons::AuthExpired] {
        deny(Sc { cons: kind, ..base }, "consent required but absent, invalid, or revoked");
    }
    deny(Sc { consrev: ConsRev::Valid, ..base }, "consent required but absent, invalid, or revoked");
    assert_eq!(gate.execute(&build(&Sc { consrev: ConsRev::Forged, ..base }), NOW), Decision::Permit);
    assert_eq!(gate.execute(&build(&Sc { cons: Cons::ValidNonRev, consrev: ConsRev::Valid, ..base }), NOW), Decision::Permit);
    assert_eq!(gate.execute(&build(&Sc { caprev: CapRev::ForgedLeaf, ..base }), NOW), Decision::Permit);
    assert_eq!(gate.execute(&build(&Sc { req_consent: false, cons: Cons::None, ..base }), NOW), Decision::Permit);
}

/// A grantor that IS the actor cannot consent, even holding root-chained consent authority (the scenario framework cannot
/// express this: its actor identity is a fixed constant, not the hash of a key). Real gate vs the independent oracle.
#[test]
fn engine_conformance_self_grant_is_denied() {
    let root = sk(1);
    let me = sk(3);
    let me_id = sha(&me.verifying_key().to_bytes());
    let all = REQ | RIGHT_NETWORK;
    let caps = vec![root_cap(&root, me_id, RES, all | RIGHT_CONSENT_GRANT, 5000, 9)];
    let c = sign_consent(consent(&me, me_id, RES, all, 5000, true, 11), &me);
    let mut a = CanonicalAction {
        actor_id: me_id,
        resource_hash: RES,
        required_rights: REQ,
        capability_proofs: caps,
        revocation_proofs: vec![],
        nonce: [9; 16],
        timestamp: NOW,
        min_epoch: MIN_EPOCH,
        requires_consent: true,
        consent_proofs: vec![c.clone()],
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    let rootvk = root.verifying_key();
    // every other consent condition holds, so the ONLY thing standing between the actor and a Permit is grantor != actor
    assert!(oracle_consent_valid(&c, me_id, RES, REQ, NOW));
    assert!(oracle_chain(&a.capability_proofs[0], &a.capability_proofs, &rootvk, MIN_EPOCH, NOW));
    assert!(!oracle_grantor_authorised(&c, &a, &rootvk, NOW));
    let gate = CallGate::new(rootvk);
    assert_eq!(gate.execute(&a, NOW), Decision::Deny { reason: "consent required but absent, invalid, or revoked" });
}
