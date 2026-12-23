//! METHODS-B shared oracle for `tcb::dag::validate_chain` and `CallGate::execute`.
//!
//! One byte-driven scenario generator plus three oracles, shared VERBATIM by the cargo-fuzz targets
//! (`verif/methods-b/fuzz`) and the proptest properties (`authgate-kernel/tests/methods_b_chain_props.rs`),
//! so whatever the fuzzer finds replays as a normal `cargo test` and vice versa.
//!
//! Oracles (each returns `Err(text)` on a violation; the harnesses panic on it):
//!   INVARIANT    kernel accepts  =>  an independently re-derived chain exists whose every node is
//!                signature-valid, unexpired (expiry >= now), current (epoch >= min_epoch), parent-bound by
//!                RECOMPUTED content hash, resource-preserving, issuer-bound (SHA-256(issuer_pubkey) ==
//!                parent.subject_id), attenuating (leaf rights ⊆ ... ⊆ root rights), parent holds DELEGATE,
//!                at most 17 nodes, anchored in a root-key signature, and (verify level) unrevoked.
//!   DIFFERENTIAL the kernel verdict equals an independent reference implementation written here from the
//!                documented semantics (own byte layouts, own hash, own walk), for chain and verify level.
//!   MUTATION     an accepted honest chain with ONE byte flipped in ANY signed field of ANY node (or in its
//!                signature) is denied, with the stored id kept, recomputed, or recomputed with every
//!                descendant re-linked and re-signed by its own (attacker-held) key. Nodes signed by a
//!                small-order ("weak") key are exempt: such a signature verifies for every message under
//!                ed25519-dalek's non-strict `verify` (finding MB-F4), which the model treats as a
//!                compromised key.
//!
//! Nothing here calls kernel-internal helpers: the signing message, the content hash and the chain walk
//! are re-implemented, and a layout tripwire compares them with the kernel's public serialisers.
#![allow(dead_code)]

use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::dag::validate_chain;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, IssuerRef, RevocationProof, Rights, RIGHT_DELEGATE,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub const NOW: u64 = 1_000_000;
pub const EPOCH: u64 = 5;
pub const RES: [u8; 32] = [0x52; 32];
pub const OTHER_RES: [u8; 32] = [0x53; 32];
/// Root grant + 16 delegations (dag.rs MAX_CHAIN_DEPTH = 16).
pub const MAX_NODES: usize = 17;

/// Compressed Edwards identity point: a small-order public key.
pub const WEAK_PK: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
};
/// R = identity, S = 0. Under a small-order key, [S]B - [k]A = identity = R for EVERY message.
pub const WEAK_SIG: [u8; 64] = {
    let mut b = [0u8; 64];
    b[0] = 1;
    b
};

// ── byte source ──────────────────────────────────────────────────────────────────────────────────

pub struct Bytes<'a> {
    d: &'a [u8],
    i: usize,
}
impl<'a> Bytes<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Self { d, i: 0 }
    }
    /// Next byte; 0 once the input is exhausted (so every input decodes to some scenario).
    pub fn u8(&mut self) -> u8 {
        let v = self.d.get(self.i).copied().unwrap_or(0);
        self.i += 1;
        v
    }
}

// ── keys ─────────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub enum Holder {
    Honest(SigningKey),
    Weak,
}
impl Holder {
    pub fn pk(&self) -> [u8; 32] {
        match self {
            Holder::Honest(k) => k.verifying_key().to_bytes(),
            Holder::Weak => WEAK_PK,
        }
    }
    pub fn sign(&self, m: &[u8]) -> [u8; 64] {
        match self {
            Holder::Honest(k) => k.sign(m).to_bytes(),
            Holder::Weak => WEAK_SIG,
        }
    }
    pub fn is_weak(&self) -> bool {
        matches!(self, Holder::Weak)
    }
}

pub fn root_sk() -> SigningKey {
    SigningKey::from_bytes(&[0xA0; 32])
}
pub fn principal_sk(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[(i as u8).wrapping_add(1); 32])
}
pub fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ── independent reference semantics ─────────────────────────────────────────────────────────────

/// signing_message, re-implemented from the documented layout (types.rs comment: field order fixed).
pub fn ref_signing_message(p: &CapabilityProof) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&p.subject_id);
    m.extend_from_slice(&p.resource_hash);
    m.extend_from_slice(&p.rights.to_be_bytes());
    m.extend_from_slice(&p.expiry.to_be_bytes());
    m.extend_from_slice(&p.epoch.to_be_bytes());
    match &p.issuer {
        IssuerRef::Root => m.push(0),
        IssuerRef::Delegated { parent_hash } => {
            m.push(1);
            m.extend_from_slice(parent_hash);
        }
    }
    m.extend_from_slice(&p.issuer_pubkey);
    m
}

/// Content identity: SHA-256 over the canonical bytes with proof_hash zeroed (dag.rs content_hash).
/// NOTE (finding MB-F3): the canonical bytes do not contain the `issuer` field; it is bound only
/// through the signature.
pub fn ref_content_hash(p: &CapabilityProof) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8; 32]);
    h.update(p.subject_id);
    h.update(p.resource_hash);
    h.update(p.rights.to_be_bytes());
    h.update(p.expiry.to_be_bytes());
    h.update(p.epoch.to_be_bytes());
    h.update(p.signature);
    h.update(p.issuer_pubkey);
    h.finalize().into()
}

/// Tripwire: our layouts must equal the kernel's public serialisers, or the oracle itself is stale.
pub fn layout_tripwire(p: &CapabilityProof) -> Result<(), String> {
    if ref_signing_message(p) != p.signing_message() {
        return Err("LAYOUT DRIFT: signing_message differs from the oracle's reference layout".into());
    }
    let mut z = p.clone();
    z.proof_hash = [0u8; 32];
    if sha(&z.to_canonical_bytes()) != ref_content_hash(p) {
        return Err("LAYOUT DRIFT: canonical bytes differ from the oracle's reference layout".into());
    }
    Ok(())
}

fn sig_ok(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(pk) {
        Ok(vk) => vk.verify(msg, &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

pub struct Ctx {
    pub root_pk: [u8; 32],
    pub min_epoch: u64,
    pub now: u64,
}

fn node_ok(n: &CapabilityProof, ctx: &Ctx) -> bool {
    if n.epoch < ctx.min_epoch || n.expiry < ctx.now {
        return false;
    }
    let msg = ref_signing_message(n);
    match &n.issuer {
        IssuerRef::Root => sig_ok(&ctx.root_pk, &msg, &n.signature),
        IssuerRef::Delegated { .. } => sig_ok(&n.issuer_pubkey, &msg, &n.signature),
    }
}

fn link_ok(child: &CapabilityProof, parent: &CapabilityProof) -> bool {
    parent.resource_hash == child.resource_hash
        && sha(&child.issuer_pubkey) == parent.subject_id
        && (child.rights & !parent.rights) == 0
        && (parent.rights & RIGHT_DELEGATE) != 0
}

/// EXISTENTIAL witness search (the safety oracle): any bundle entry whose RECOMPUTED content hash is
/// the committed parent hash may serve; stored labels are ignored entirely.
pub fn witness(node: &CapabilityProof, bundle: &[CapabilityProof], ctx: &Ctx, depth: usize) -> Option<Vec<CapabilityProof>> {
    if depth >= MAX_NODES || !node_ok(node, ctx) {
        return None;
    }
    match &node.issuer {
        IssuerRef::Root => Some(vec![node.clone()]),
        IssuerRef::Delegated { parent_hash } => {
            for p in bundle.iter().filter(|p| ref_content_hash(p) == *parent_hash) {
                if !link_ok(node, p) {
                    continue;
                }
                if let Some(mut rest) = witness(p, bundle, ctx, depth + 1) {
                    let mut v = vec![node.clone()];
                    v.append(&mut rest);
                    return Some(v);
                }
            }
            None
        }
    }
}

/// Re-check a witness chain leaf→root against every invariant, explicitly and transitively.
pub fn check_chain_invariants(chain: &[CapabilityProof], ctx: &Ctx) -> Result<(), String> {
    if chain.is_empty() || chain.len() > MAX_NODES {
        return Err(format!("witness length {} outside 1..=17", chain.len()));
    }
    let leaf = &chain[0];
    let root = chain.last().unwrap();
    if root.issuer != IssuerRef::Root || !sig_ok(&ctx.root_pk, &ref_signing_message(root), &root.signature) {
        return Err("witness not anchored in a root-key signature".into());
    }
    if (leaf.rights & !root.rights) != 0 {
        return Err(format!("AMPLIFICATION: leaf rights {:#x} not within root rights {:#x}", leaf.rights, root.rights));
    }
    for (i, n) in chain.iter().enumerate() {
        if n.expiry < ctx.now {
            return Err(format!("node {i} expired"));
        }
        if n.epoch < ctx.min_epoch {
            return Err(format!("node {i} epoch below min_epoch (revoked by epoch bump)"));
        }
        if n.resource_hash != leaf.resource_hash {
            return Err(format!("node {i} resource differs from leaf resource"));
        }
        if (leaf.rights & !n.rights) != 0 {
            return Err(format!("AMPLIFICATION at node {i}"));
        }
        if i + 1 < chain.len() {
            let p = &chain[i + 1];
            match &n.issuer {
                IssuerRef::Delegated { parent_hash } if *parent_hash == ref_content_hash(p) => {}
                _ => return Err(format!("node {i} not parent-bound to node {}", i + 1)),
            }
            if !link_ok(n, p) {
                return Err(format!("link {i}->{} violates issuer/resource/attenuation/delegate", i + 1));
            }
            if !sig_ok(&n.issuer_pubkey, &ref_signing_message(n), &n.signature) {
                return Err(format!("node {i} signature invalid"));
            }
        }
    }
    Ok(())
}

/// DIFFERENTIAL reference with the documented first-match parent lookup (stored id AND content id).
pub fn ref_validate_chain(leaf: &CapabilityProof, bundle: &[CapabilityProof], ctx: &Ctx) -> bool {
    if ref_content_hash(leaf) != leaf.proof_hash {
        return false;
    }
    let mut cur = leaf.clone();
    for _ in 0..MAX_NODES {
        if !node_ok(&cur, ctx) {
            return false;
        }
        let ph = match &cur.issuer {
            IssuerRef::Root => return true,
            IssuerRef::Delegated { parent_hash } => *parent_hash,
        };
        let parent = match bundle.iter().find(|p| p.proof_hash == ph && ref_content_hash(p) == ph) {
            Some(p) => p.clone(),
            None => return false,
        };
        if !link_ok(&cur, &parent) {
            return false;
        }
        cur = parent;
    }
    false
}

fn rev_valid(r: &RevocationProof, root_pk: &[u8; 32]) -> bool {
    let mut m = r.target_proof_hash.to_vec();
    m.extend_from_slice(&r.revoked_at.to_be_bytes());
    sig_ok(root_pk, &m, &r.signature)
}

pub fn ref_verify(a: &CanonicalAction, ctx: &Ctx) -> bool {
    if a.binding_hash != a.compute_hash() || a.capability_proofs.is_empty() {
        return false;
    }
    let mine: Vec<&CapabilityProof> = a.capability_proofs.iter().filter(|c| c.subject_id == a.actor_id).collect();
    if mine.is_empty() {
        return false;
    }
    for c in mine {
        if c.resource_hash != a.resource_hash
            || c.expiry < ctx.now
            || c.epoch < a.min_epoch
            || !ref_validate_chain(c, &a.capability_proofs, ctx)
            || (c.rights & a.required_rights) != a.required_rights
        {
            return false;
        }
    }
    let revoked = a.revocation_proofs.iter().filter(|r| rev_valid(r, &ctx.root_pk)).any(|r| {
        a.capability_proofs.iter().any(|c| ref_content_hash(c) == r.target_proof_hash)
    });
    !revoked && !a.requires_consent
}

// ── scenario generator ───────────────────────────────────────────────────────────────────────────

pub fn seal(p: &mut CapabilityProof, signer: &Holder) {
    p.signature = signer.sign(&p.signing_message());
    p.proof_hash = [0u8; 32];
    p.proof_hash = ref_content_hash(p);
}

pub fn revocation(signer: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: 999, signature: [0u8; 64] };
    r.signature = signer.sign(&r.signing_message()).to_bytes();
    r
}

pub fn seal_action(
    actor: [u8; 32],
    resource: [u8; 32],
    required: Rights,
    caps: Vec<CapabilityProof>,
    revs: Vec<RevocationProof>,
    min_epoch: u64,
) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: actor,
        resource_hash: resource,
        required_rights: required,
        capability_proofs: caps,
        revocation_proofs: revs,
        nonce: [0x4D; 16],
        timestamp: NOW,
        min_epoch,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash(); // the (untrusted) adapter seals; anyone can re-seal (finding MB-F1)
    a
}

#[derive(Clone, Copy, Debug)]
pub struct MutSpec {
    pub node: u8,
    pub field: u8,
    pub byte: u8,
    pub mask: u8,
    pub mode: u8,
}

pub struct Scenario {
    pub root_pk: [u8; 32],
    /// signers[i] signs node i (signers[0] = root key).
    pub signers: Vec<Holder>,
    /// Honest chain as issued (index 0 = root grant, last = leaf).
    pub pristine: Vec<CapabilityProof>,
    /// Same indices after adversarial operations.
    pub nodes: Vec<CapabilityProof>,
    pub order: Vec<usize>,
    pub extras_front: Vec<CapabilityProof>,
    pub extras_back: Vec<CapabilityProof>,
    pub revs: Vec<RevocationProof>,
    pub min_epoch: u64,
    pub now: u64,
    pub required: Rights,
    pub actor: [u8; 32],
    pub mutation: MutSpec,
}

impl Scenario {
    pub fn n(&self) -> usize {
        self.nodes.len()
    }
    pub fn leaf(&self) -> &CapabilityProof {
        self.nodes.last().unwrap()
    }
    pub fn bundle(&self) -> Vec<CapabilityProof> {
        let mut b = self.extras_front.clone();
        b.extend(self.order.iter().map(|&i| self.nodes[i].clone()));
        b.extend(self.extras_back.iter().cloned());
        b
    }
    pub fn ctx(&self) -> Ctx {
        Ctx { root_pk: self.root_pk, min_epoch: self.min_epoch, now: self.now }
    }
    pub fn pristine_ctx(&self) -> Ctx {
        Ctx { root_pk: self.root_pk, min_epoch: EPOCH, now: NOW }
    }
    pub fn action(&self) -> CanonicalAction {
        seal_action(self.actor, RES, self.required, self.bundle(), self.revs.clone(), self.min_epoch)
    }
}

/// Byte layout: hdr | n holder bytes | n × (rights, flags) | nops-selector | nops × (kind, j, p, q) |
/// required, required-flags | mutation (node, field, byte, mask, mode).
/// Node defects (flags byte >= 0x80): 0/7 child gets a right its parent lacks, 1 no DELEGATE,
/// 2 expiry == now (still valid), 3 expired, 4 epoch ahead (still valid), 5 epoch stale, 6 other resource.
pub const D_AMPLIFY: u8 = 0;
pub const D_DROP_DELEGATE: u8 = 1;
pub const D_EXPIRY_NOW: u8 = 2;
pub const D_EXPIRED: u8 = 3;
pub const D_EPOCH_AHEAD: u8 = 4;
pub const D_EPOCH_STALE: u8 = 5;
pub const D_OTHER_RESOURCE: u8 = 6;
pub const D_AMPLIFY2: u8 = 7;
/// Number of adversarial operations, from one byte (% 8): biased towards none/few.
pub const NOPS: [u8; 8] = [0, 0, 0, 1, 1, 2, 3, 4];

pub fn build(data: &[u8]) -> Scenario {
    let mut b = Bytes::new(data);
    let hdr = b.u8();
    let n = if hdr & 0x80 != 0 { 15 + (hdr as usize & 3) } else { 1 + (hdr as usize % 5) };
    let root = root_sk();
    let root_pk = root.verifying_key().to_bytes();
    let holders: Vec<Holder> = (0..n)
        .map(|i| if b.u8() % 8 == 7 { Holder::Weak } else { Holder::Honest(principal_sk(i)) })
        .collect();
    let mut signers = vec![Holder::Honest(root.clone())];
    signers.extend(holders.iter().take(n - 1).cloned());

    let mut nodes: Vec<CapabilityProof> = Vec::with_capacity(n);
    for i in 0..n {
        let r = b.u8();
        // flags: < 0x80 = clean node; otherwise exactly one defect (f & 0x7F) % 8, see `Defect`.
        let f = b.u8();
        let defect = if f & 0x80 != 0 { Some((f & 0x7F) % 8) } else { None };
        let keep_delegate = defect != Some(D_DROP_DELEGATE);
        let rights: Rights = if i == 0 {
            r as u64 | if keep_delegate { RIGHT_DELEGATE } else { 0 }
        } else {
            let prev = nodes[i - 1].rights;
            let amplify = if matches!(defect, Some(D_AMPLIFY) | Some(D_AMPLIFY2)) {
                1u64 << (!prev & 0x1FF).trailing_zeros() // the lowest right the parent LACKS
            } else {
                0
            };
            (prev & r as u64) | if keep_delegate { prev & RIGHT_DELEGATE } else { 0 } | amplify
        };
        let expiry = match defect {
            Some(D_EXPIRY_NOW) => NOW,
            Some(D_EXPIRED) => NOW - 1,
            _ => u64::MAX,
        };
        let epoch = match defect {
            Some(D_EPOCH_AHEAD) => EPOCH + 1,
            Some(D_EPOCH_STALE) => EPOCH - 1,
            _ => EPOCH,
        };
        let mut p = CapabilityProof {
            proof_hash: [0u8; 32],
            subject_id: sha(&holders[i].pk()),
            resource_hash: if defect == Some(D_OTHER_RESOURCE) { OTHER_RES } else { RES },
            rights,
            expiry,
            epoch,
            issuer: if i == 0 { IssuerRef::Root } else { IssuerRef::Delegated { parent_hash: nodes[i - 1].proof_hash } },
            signature: [0u8; 64],
            issuer_pubkey: signers[i].pk(),
        };
        seal(&mut p, &signers[i]);
        nodes.push(p);
    }
    let pristine = nodes.clone();
    let mut s = Scenario {
        root_pk,
        signers,
        pristine,
        nodes,
        order: (0..n).rev().collect(),
        extras_front: vec![],
        extras_back: vec![],
        revs: vec![],
        min_epoch: EPOCH,
        now: NOW,
        required: 0,
        actor: [0u8; 32],
        mutation: MutSpec { node: 0, field: 0, byte: 0, mask: 1, mode: 0 },
    };

    let nops = NOPS[(b.u8() % 8) as usize];
    for _ in 0..nops {
        let kind = b.u8() % 13;
        let j = b.u8() as usize % n;
        let p = b.u8();
        let q = b.u8();
        apply_op(&mut s, &root, kind, j, p, q);
    }
    let leaf_rights = s.pristine[n - 1].rights;
    let rq = b.u8();
    let rf = b.u8();
    s.required = (leaf_rights & rq as u64) | if rf & 1 != 0 { 1u64 << (rq % 8) } else { 0 };
    s.actor = if rf & 2 != 0 { [0xAC; 32] } else { s.leaf().subject_id };
    s.mutation = MutSpec { node: b.u8(), field: b.u8(), byte: b.u8(), mask: b.u8() | 1, mode: b.u8() % 3 };
    s
}

fn apply_op(s: &mut Scenario, root: &SigningKey, kind: u8, j: usize, p: u8, q: u8) {
    let n = s.n();
    match kind {
        // flip one byte of a signed field in place, optionally recomputing the stored id
        0 => {
            mutate_field(&mut s.nodes[j], p % 9, q, p | 1);
            if p & 0x80 != 0 {
                s.nodes[j].proof_hash = ref_content_hash(&s.nodes[j]);
            }
        }
        // RT31-1: relabel the stored id with another node's id
        1 => s.nodes[j].proof_hash = s.nodes[q as usize % n].proof_hash,
        // AT-5.1 identity substitution: re-sign node j with a foreign key
        // (biased to the leaf: re-signing an inner node also breaks its child's parent pointer)
        2 if n > 1 => {
            let j = if p & 1 == 0 { n - 1 } else { j.max(1) };
            let k = Holder::Honest(principal_sk(20 + (p % 8) as usize));
            s.nodes[j].issuer_pubkey = k.pk();
            seal(&mut s.nodes[j], &k);
        }
        // parent substitution by the (compromised) signer of node j: commit to another node, re-sign
        3 if j > 0 => {
            let t = q as usize % n;
            s.nodes[j].issuer = IssuerRef::Delegated { parent_hash: ref_content_hash(&s.nodes[t]) };
            let signer = s.signers[j].clone();
            seal(&mut s.nodes[j], &signer);
        }
        // root-signed decoy (root also grants other things); q&1: relabel it to node j's id and put it first
        4 => {
            let mut d = CapabilityProof {
                proof_hash: [0u8; 32],
                subject_id: s.nodes[j].subject_id,
                resource_hash: if p & 1 != 0 { OTHER_RES } else { RES },
                rights: p as u64 | 0xFF,
                expiry: u64::MAX,
                epoch: EPOCH,
                issuer: IssuerRef::Root,
                signature: [0u8; 64],
                issuer_pubkey: root.verifying_key().to_bytes(),
            };
            seal(&mut d, &Holder::Honest(root.clone()));
            if q & 1 != 0 {
                d.proof_hash = s.nodes[j].proof_hash;
                s.extras_front.push(d);
            } else {
                s.extras_back.push(d);
            }
        }
        // attacker-key forgery hanging off node j with all rights
        5 => {
            let atk = Holder::Honest(principal_sk(30));
            let mut d = CapabilityProof {
                proof_hash: [0u8; 32],
                subject_id: if q & 1 != 0 { s.leaf().subject_id } else { sha(&atk.pk()) },
                resource_hash: RES,
                rights: 0xFF,
                expiry: u64::MAX,
                epoch: EPOCH,
                issuer: IssuerRef::Delegated { parent_hash: ref_content_hash(&s.nodes[j]) },
                signature: [0u8; 64],
                issuer_pubkey: atk.pk(),
            };
            seal(&mut d, &atk);
            if p & 1 != 0 {
                s.extras_front.push(d);
            } else {
                s.extras_back.push(d);
            }
        }
        6 => s.order.reverse(),
        7 => s.order.retain(|&i| i != j),
        8 => {
            let mut d = s.nodes[j].clone();
            if p & 1 != 0 {
                d.proof_hash[q as usize % 32] ^= 0x5A;
            }
            s.extras_front.push(d);
        }
        9 => s.revs.push(revocation(root, ref_content_hash(&s.nodes[j]))),
        // RT31 / PR #31 class: replace parent j in the bundle by a root-signed proof for the same subject
        // and resource, relabelled with j's stored id (j's own content is gone from the bundle).
        12 if j + 1 < n => {
            let mut d = CapabilityProof {
                proof_hash: [0u8; 32],
                subject_id: s.nodes[j].subject_id,
                resource_hash: s.nodes[j].resource_hash,
                rights: 0xFF | p as u64,
                expiry: u64::MAX,
                epoch: EPOCH,
                issuer: IssuerRef::Root,
                signature: [0u8; 64],
                issuer_pubkey: root.verifying_key().to_bytes(),
            };
            seal(&mut d, &Holder::Honest(root.clone()));
            d.proof_hash = s.nodes[j].proof_hash;
            s.order.retain(|&i| i != j);
            s.extras_front.push(d);
        }
        10 => s.revs.push(revocation(&principal_sk(31), ref_content_hash(&s.nodes[j]))),
        11 => {
            if p & 1 != 0 {
                s.min_epoch = s.min_epoch.wrapping_add(1 + (q % 2) as u64);
            } else {
                s.now = NOW + q as u64;
            }
        }
        _ => {}
    }
}

/// Flip one byte (mask != 0) of one signed field, or of the signature (field 8).
pub fn mutate_field(p: &mut CapabilityProof, field: u8, byte: u8, mask: u8) {
    let m = if mask == 0 { 1 } else { mask };
    let sh = 8 * (byte as u64 % 8);
    match field % 9 {
        0 => p.subject_id[byte as usize % 32] ^= m,
        1 => p.resource_hash[byte as usize % 32] ^= m,
        2 => p.rights ^= (m as u64) << sh,
        3 => p.expiry ^= (m as u64) << sh,
        4 => p.epoch ^= (m as u64) << sh,
        5 => {
            p.issuer = match p.issuer {
                IssuerRef::Root => IssuerRef::Delegated { parent_hash: [byte; 32] },
                IssuerRef::Delegated { .. } => IssuerRef::Root,
            }
        }
        6 => match &mut p.issuer {
            IssuerRef::Delegated { parent_hash } => parent_hash[byte as usize % 32] ^= m,
            IssuerRef::Root => p.issuer = IssuerRef::Delegated { parent_hash: [m; 32] },
        },
        7 => p.issuer_pubkey[byte as usize % 32] ^= m,
        _ => p.signature[byte as usize % 64] ^= m,
    }
}

/// The pristine chain with ONE mutation. mode 0: stored id kept; 1: stored id recomputed;
/// 2: recomputed AND every descendant re-linked and re-signed with its own key (the attacker holds all
/// keys below the mutated node, so only the mutated node's signer is honest).
pub fn mutated_chain(s: &Scenario, ms: MutSpec) -> Vec<CapabilityProof> {
    let n = s.pristine.len();
    let j = ms.node as usize % n;
    let mut v = s.pristine.clone();
    mutate_field(&mut v[j], ms.field, ms.byte, ms.mask);
    if ms.mode >= 1 {
        v[j].proof_hash = ref_content_hash(&v[j]);
    }
    if ms.mode >= 2 {
        for k in j + 1..n {
            v[k].issuer = IssuerRef::Delegated { parent_hash: v[k - 1].proof_hash };
            let signer = s.signers[k].clone();
            seal(&mut v[k], &signer);
        }
    }
    v
}

// ── oracles ──────────────────────────────────────────────────────────────────────────────────────

pub struct Stats {
    pub chain_accepted: bool,
    pub verify_permitted: bool,
    pub mutation_checked: bool,
}

/// Chain-level: INVARIANT + DIFFERENTIAL on the adversarial scenario, MUTATION on the pristine chain.
pub fn check_chain(data: &[u8]) -> Result<Stats, String> {
    let s = build(data);
    for p in s.nodes.iter().chain(s.pristine.iter()) {
        layout_tripwire(p)?;
    }
    let ctx = s.ctx();
    let bundle = s.bundle();
    let root_vk = VerifyingKey::from_bytes(&s.root_pk).unwrap();
    let k = validate_chain(s.leaf(), &bundle, &root_vk, s.min_epoch, s.now);
    if k.is_ok() {
        if ref_content_hash(s.leaf()) != s.leaf().proof_hash {
            return Err("INVARIANT: accepted leaf whose stored id is not its content hash (RT31-1)".into());
        }
        let w = witness(s.leaf(), &bundle, &ctx, 0)
            .ok_or("INVARIANT: kernel accepted a chain for which no independently valid witness exists")?;
        check_chain_invariants(&w, &ctx).map_err(|e| format!("INVARIANT: {e}"))?;
    }
    let r = ref_validate_chain(s.leaf(), &bundle, &ctx);
    if k.is_ok() != r {
        return Err(format!("DIFFERENTIAL: kernel validate_chain = {k:?}, reference = {r}"));
    }
    let mutation_checked = check_mutation_chain(&s)?;
    Ok(Stats { chain_accepted: k.is_ok(), verify_permitted: false, mutation_checked })
}

fn check_mutation_chain(s: &Scenario) -> Result<bool, String> {
    let pctx = s.pristine_ctx();
    let root_vk = VerifyingKey::from_bytes(&s.root_pk).unwrap();
    let leaf = s.pristine.last().unwrap();
    if validate_chain(leaf, &s.pristine, &root_vk, EPOCH, NOW).is_err() {
        return Ok(false);
    }
    let ms = s.mutation;
    let j = ms.node as usize % s.pristine.len();
    if s.signers[j].is_weak() {
        return Ok(false);
    }
    let v = mutated_chain(s, ms);
    let k = validate_chain(v.last().unwrap(), &v, &root_vk, pctx.min_epoch, pctx.now);
    if k.is_ok() {
        return Err(format!("MUTATION: one-byte change {ms:?} in a signed field was ACCEPTED by validate_chain"));
    }
    Ok(true)
}

/// Verify-level (CallGate::execute): INVARIANT + DIFFERENTIAL, and MUTATION through the gate.
pub fn check_verify(data: &[u8]) -> Result<Stats, String> {
    let s = build(data);
    let ctx = s.ctx();
    let a = s.action();
    let gate = CallGate::new(VerifyingKey::from_bytes(&s.root_pk).unwrap());
    let d = gate.execute(&a, s.now);
    if d.is_permit() {
        let mut ok = false;
        for c in a.capability_proofs.iter().filter(|c| c.subject_id == a.actor_id) {
            if c.resource_hash != a.resource_hash || (c.rights & a.required_rights) != a.required_rights {
                continue;
            }
            if let Some(w) = witness(c, &a.capability_proofs, &ctx, 0) {
                check_chain_invariants(&w, &ctx).map_err(|e| format!("INVARIANT(verify): {e}"))?;
                let revoked = a.revocation_proofs.iter().filter(|r| rev_valid(r, &s.root_pk)).any(|r| {
                    w.iter().any(|n| ref_content_hash(n) == r.target_proof_hash)
                });
                if revoked {
                    return Err("INVARIANT(verify): Permit although a root-signed revocation covers a chain node".into());
                }
                ok = true;
            }
        }
        if !ok {
            return Err("INVARIANT(verify): Permit without any valid, sufficient, unrevoked chain for the actor".into());
        }
    }
    let r = ref_verify(&a, &ctx);
    if d.is_permit() != r {
        return Err(format!("DIFFERENTIAL(verify): kernel = {d:?}, reference permit = {r}"));
    }
    let mutation_checked = check_mutation_verify(&s, &gate)?;
    Ok(Stats { chain_accepted: false, verify_permitted: d.is_permit(), mutation_checked })
}

fn check_mutation_verify(s: &Scenario, gate: &CallGate) -> Result<bool, String> {
    let leaf = s.pristine.last().unwrap();
    let base = seal_action(leaf.subject_id, leaf.resource_hash, 0, s.pristine.clone(), vec![], EPOCH);
    if !gate.execute(&base, NOW).is_permit() {
        return Ok(false);
    }
    let ms = s.mutation;
    let j = ms.node as usize % s.pristine.len();
    if s.signers[j].is_weak() {
        return Ok(false);
    }
    let v = mutated_chain(s, ms);
    // The attacker re-seals the action after mutating (the binding hash is unkeyed).
    let a = seal_action(leaf.subject_id, leaf.resource_hash, 0, v, vec![], EPOCH);
    let d = gate.execute(&a, NOW);
    if d.is_permit() {
        return Err(format!("MUTATION(verify): one-byte change {ms:?} in a signed field was PERMITTED"));
    }
    Ok(true)
}

// ── seed corpus: the existing hand-written regression scenarios, re-expressed as generator inputs ──

pub struct SeedSpec {
    pub hdr: u8,
    pub holders: Vec<u8>,
    pub nodes: Vec<(u8, u8)>,
    pub ops: Vec<(u8, u8, u8, u8)>,
    pub req: (u8, u8),
    pub mutation: [u8; 5],
}
impl SeedSpec {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![self.hdr];
        v.extend(&self.holders);
        for (r, f) in &self.nodes {
            v.push(*r);
            v.push(*f);
        }
        // inverse of NOPS
        v.push([0u8, 3, 5, 6, 7][self.ops.len()]);
        for (k, j, p, q) in &self.ops {
            v.extend([*k, *j, *p, *q]);
        }
        v.push(self.req.0);
        v.push(self.req.1);
        v.extend(self.mutation);
        v
    }
}

/// (name, source test it mirrors, bytes, expected validate_chain Ok, expected Permit)
pub fn seeds() -> Vec<(&'static str, &'static str, Vec<u8>, bool, bool)> {
    let sp = |hdr: u8, holders: &[u8], nodes: &[(u8, u8)], ops: &[(u8, u8, u8, u8)], req: (u8, u8)| SeedSpec {
        hdr,
        holders: holders.to_vec(),
        nodes: nodes.to_vec(),
        ops: ops.to_vec(),
        req,
        mutation: [0, 8, 3, 1, 2],
    }
    .encode();
    let long17 = sp(0x82, &[0u8; 17], &[(0, 0); 17], &[], (0, 0));
    let long18 = sp(0x83, &[0u8; 18], &[(0, 0); 18], &[], (0, 0));
    vec![
        ("root_only_permit", "engine::tests::happy_path_permit", sp(0, &[0], &[(1, 0)], &[], (1, 0)), true, true),
        ("two_level_permit", "dag_tests::valid_two_level_chain", sp(1, &[0, 0], &[(3, 0), (1, 0x81)], &[], (1, 0)), true, true),
        ("expired_parent", "dag_tests::expired_parent_rejected_even_when_child_is_unexpired", sp(1, &[0, 0], &[(3, 0x83), (1, 0x81)], &[], (1, 0)), false, false),
        ("expiry_equals_now", "dag_tests::expiry_boundary_equal_to_now_is_still_valid", sp(1, &[0, 0], &[(3, 0x82), (1, 0x82)], &[], (1, 0)), true, true),
        ("parent_lacks_delegate", "dag_tests::parent_without_delegate_right_cannot_delegate", sp(1, &[0, 0], &[(1, 0x81), (1, 0x81)], &[], (1, 0)), false, false),
        ("attenuation_violation", "dag_tests::attenuation_violation_rejected", sp(1, &[0, 0], &[(1, 0), (1, 0x80)], &[], (1, 0)), false, false),
        ("stale_intermediate_epoch", "dag_tests::at3_1_intermediate_stale_epoch_rejected", sp(2, &[0, 0, 0], &[(1, 0), (1, 0x85), (1, 0x81)], &[], (1, 0)), false, false),
        ("resource_redirect", "hardening_tests::deny_delegator_redirects_resource", sp(1, &[0, 0], &[(1, 0), (1, 0x86)], &[], (1, 0)), false, false),
        ("leaf_relabel", "rt31_leaf_hash_relabel / rt31_identity_binding", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(1, 1, 0, 0)], (1, 0)), false, false),
        ("relabelled_decoy_parent_ignored", "dag_parent_binding::b_shadowing_entry_with_the_same_claimed_hash_is_not_used", sp(2, &[0, 0, 0], &[(1, 0), (1, 0), (1, 0x81)], &[(4, 1, 0, 1)], (1, 0)), true, true),
        ("identity_substitution", "dag_tests::at5_delegation_impersonation_rejected", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(2, 1, 0, 0)], (1, 0)), false, false),
        ("parent_stripped", "hardening_tests::deny_parent_stripped_from_bundle", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(7, 0, 0, 0)], (1, 0)), false, false),
        ("root_revoked_intermediate", "hardening_tests::deny_valid_revocation_among_forged_ones", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(9, 0, 0, 0)], (1, 0)), true, false),
        ("forged_revocation_ignored", "engine::tests::forged_revocation_ignored", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(10, 1, 0, 0)], (1, 0)), true, true),
        ("missing_required_right", "hardening_tests::deny_single_missing_bit_in_rights", sp(1, &[0, 0], &[(3, 0), (1, 0x81)], &[], (1, 1)), true, false),
        ("epoch_bump_after_issue", "engine::tests::stale_epoch_denied", sp(1, &[0, 0], &[(1, 0), (1, 0x81)], &[(11, 0, 1, 0)], (1, 0)), false, false),
        ("weak_holder_key", "MB-F4 characterisation (no existing test)", sp(2, &[0, 7, 0], &[(1, 0), (1, 0), (1, 0x81)], &[], (1, 0)), true, true),
        ("shadowed_parent", "dag_parent_binding::a_relabelled_parent_is_not_accepted", sp(2, &[0, 0, 0], &[(1, 0), (1, 0), (1, 0x81)], &[(12, 1, 0, 0)], (1, 0)), false, false),
        ("depth_17_accepted", "hardening_tests::permit_chain_at_max_depth_minus_one", long17, true, true),
        ("depth_18_refused", "hardening_tests::deny_chain_exceeding_max_depth", long18, false, false),
    ]
}
