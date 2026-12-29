//! Runs the language-neutral attack vectors (`tests/vectors/`) against the kernel that ships.
//!
//! They replace the scenarios of `attack_harness/`, which attacked a Python copy of the kernel.
//! The format is documented in the `about` field of `attack_vectors.json`. A deny must carry the
//! exact reason: a request refused by an earlier check proves nothing about the check it names.
//! `ATTACK_SAMPLES=<file>` runs another sampled file instead of the committed corpus.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use authgate_kernel::sequence::SequenceContext;
use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const VECTORS: &str = include_str!("vectors/attack_vectors.json");
const CORPUS: &str = include_str!("vectors/attack_corpus.json");
const ROOT_SIG: &str = "root signature verification failed";
const BINDING: &str = "canonical binding hash mismatch";

type Names = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    schema: String,
    #[allow(dead_code)]
    about: Vec<String>,
    names: Names,
    verify: Vec<Case>,
    distinct: Vec<Distinct>,
    sequence: Vec<Sequence>,
    in_code: Vec<InCode>,
    not_ported: Vec<NotPorted>,
    legacy_tests: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    schema: String,
    #[allow(dead_code)]
    source: String,
    names: Names,
    verify: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    #[serde(default)]
    legacy: Vec<String>,
    #[serde(default)]
    action: Action,
    #[serde(default = "one_cap")]
    caps: Vec<Cap>,
    #[serde(default)]
    revocations: Vec<Revocation>,
    #[serde(default)]
    tamper: Vec<Tamper>,
    #[serde(default = "thousand")]
    now: u64,
    expect: Expect,
    #[allow(dead_code)]
    old_model: Option<Value>,
    #[allow(dead_code)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Expect {
    Permit,
    Deny(String),
    Denied,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Action {
    actor: String,
    resource: String,
    rights: u64,
    min_epoch: u64,
    nonce: String,
    timestamp: u64,
}

impl Default for Action {
    fn default() -> Self {
        Action {
            actor: "ACTOR".into(),
            resource: "RESOURCE".into(),
            rights: 1,
            min_epoch: 5,
            nonce: "07".repeat(16),
            timestamp: 1000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Cap {
    subject: Option<String>,
    resource: Option<String>,
    rights: u64,
    expiry: u64,
    epoch: u64,
    sig: Sig,
    rehash: bool,
    claimed_pubkey: Option<String>,
    parent: Option<Box<Cap>>,
    binds_issuer: bool,
    in_bundle: bool,
}

impl Default for Cap {
    fn default() -> Self {
        Cap {
            subject: None,
            resource: None,
            rights: 1,
            expiry: 9999,
            epoch: 5,
            sig: Sig::Valid,
            rehash: true,
            claimed_pubkey: None,
            parent: None,
            binds_issuer: true,
            in_bundle: true,
        }
    }
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Sig {
    #[default]
    Valid,
    Zero,
    BitFlip,
    WrongKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    target: Target,
    #[serde(default)]
    sig: Sig,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Target {
    Cap(usize),
    Above(usize, usize),
    Hash(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tamper {
    set: String,
    to: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Distinct {
    id: String,
    legacy: Vec<String>,
    a: Action,
    b: Action,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sequence {
    id: String,
    #[serde(default)]
    legacy: Vec<String>,
    limit: u64,
    steps: Vec<(String, u64)>,
    accumulated: Vec<u64>,
    exceeded: Vec<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InCode {
    legacy: Vec<String>,
    test: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotPorted {
    legacy: Vec<String>,
    why: String,
}

fn one_cap() -> Vec<Cap> {
    vec![Cap::default()]
}

fn thousand() -> u64 {
    1000
}

fn vectors() -> Vectors {
    let v: Vectors = serde_json::from_str(VECTORS).expect("attack_vectors.json");
    assert_eq!(v.schema, "sluicegate/attack-vectors/1");
    v
}

fn root() -> SigningKey {
    SigningKey::from_bytes(&[0x51; 32])
}

fn stranger() -> SigningKey {
    SigningKey::from_bytes(&[0x53; 32])
}

/// The key that signs link `level` of the chain above cap `index`.
fn delegator(index: usize, level: usize) -> SigningKey {
    let mut seed = [0x60; 32];
    seed[0] = index as u8;
    seed[1] = level as u8;
    SigningKey::from_bytes(&seed)
}

fn id_of(key: &SigningKey) -> [u8; 32] {
    Sha256::digest(key.verifying_key().to_bytes()).into()
}

fn bytes<const N: usize>(names: &Names, s: &str) -> [u8; N] {
    let text = names.get(s).map_or(s, String::as_str);
    hex::decode(text)
        .unwrap_or_else(|e| panic!("{s}: {e}"))
        .try_into()
        .unwrap_or_else(|_| panic!("{s}: wrong length"))
}

fn sign(sig: Sig, key: &SigningKey, msg: &[u8]) -> [u8; 64] {
    match sig {
        Sig::Valid => key.sign(msg).to_bytes(),
        Sig::Zero => [0; 64],
        Sig::WrongKey => stranger().sign(msg).to_bytes(),
        Sig::BitFlip => {
            let mut s = key.sign(msg).to_bytes();
            s[0] ^= 1;
            s
        }
    }
}

fn hash_of(p: &CapabilityProof) -> [u8; 32] {
    let mut p = p.clone();
    p.proof_hash = [0; 32];
    Sha256::digest(p.to_canonical_bytes()).into()
}

/// The chain of cap `index`, leaf first, each link with whether it is put in the bundle.
fn chain(names: &Names, index: usize, cap: &Cap) -> Vec<(CapabilityProof, bool)> {
    fn link(
        names: &Names,
        at: (usize, usize),
        cap: &Cap,
        subject: [u8; 32],
        resource: [u8; 32],
        out: &mut Vec<(CapabilityProof, bool)>,
    ) -> [u8; 32] {
        let slot = out.len();
        let mut p = CapabilityProof {
            proof_hash: [0; 32],
            subject_id: subject,
            resource_hash: resource,
            rights: cap.rights,
            expiry: cap.expiry,
            epoch: cap.epoch,
            issuer: IssuerRef::Root,
            signature: [0; 64],
            issuer_pubkey: [0; 32],
        };
        out.push((p.clone(), cap.in_bundle));
        let signer = match &cap.parent {
            None => root(),
            Some(parent) => {
                assert!(
                    parent.subject.is_none(),
                    "a parent's subject is set by binds_issuer"
                );
                let signer = delegator(at.0, at.1 + 1);
                let holder = if parent.binds_issuer {
                    id_of(&signer)
                } else {
                    id_of(&stranger())
                };
                let its_resource = parent
                    .resource
                    .as_ref()
                    .map_or(resource, |r| bytes(names, r));
                let parent_hash = link(names, (at.0, at.1 + 1), parent, holder, its_resource, out);
                p.issuer = IssuerRef::Delegated { parent_hash };
                signer
            }
        };
        p.issuer_pubkey = cap
            .claimed_pubkey
            .as_ref()
            .map_or(signer.verifying_key().to_bytes(), |k| bytes(names, k));
        let msg = p.signing_message();
        p.signature = sign(Sig::Valid, &signer, &msg);
        p.proof_hash = hash_of(&p);
        p.signature = sign(cap.sig, &signer, &msg);
        if cap.rehash {
            p.proof_hash = hash_of(&p);
        }
        let hash = p.proof_hash;
        out[slot].0 = p;
        hash
    }
    let subject = bytes(names, cap.subject.as_deref().unwrap_or("ACTOR"));
    let resource = bytes(names, cap.resource.as_deref().unwrap_or("RESOURCE"));
    let mut out = Vec::new();
    link(names, (index, 0), cap, subject, resource, &mut out);
    out
}

fn seal(
    names: &Names,
    a: &Action,
    caps: Vec<CapabilityProof>,
    revs: Vec<RevocationProof>,
) -> CanonicalAction {
    let mut action = CanonicalAction {
        actor_id: bytes(names, &a.actor),
        resource_hash: bytes(names, &a.resource),
        required_rights: a.rights,
        capability_proofs: caps,
        revocation_proofs: revs,
        nonce: bytes(names, &a.nonce),
        timestamp: a.timestamp,
        min_epoch: a.min_epoch,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    action.binding_hash = action.compute_hash();
    action
}

fn cap_from(b: &[u8]) -> CapabilityProof {
    let n = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap());
    CapabilityProof {
        proof_hash: b[..32].try_into().unwrap(),
        subject_id: b[32..64].try_into().unwrap(),
        resource_hash: b[64..96].try_into().unwrap(),
        rights: n(96..104),
        expiry: n(104..112),
        epoch: n(112..120),
        signature: b[120..184].try_into().unwrap(),
        issuer_pubkey: b[184..216].try_into().unwrap(),
        issuer: IssuerRef::Root,
    }
}

fn rev_from(b: &[u8]) -> RevocationProof {
    RevocationProof {
        target_proof_hash: b[..32].try_into().unwrap(),
        revoked_at: u64::from_be_bytes(b[32..40].try_into().unwrap()),
        signature: b[40..104].try_into().unwrap(),
    }
}

/// Edits a list through its canonical bytes, as an attacker between adapter and gate would.
fn edit<T>(
    list: &mut Vec<T>,
    how: &str,
    size: usize,
    to: impl Fn(&T) -> Vec<u8>,
    from: impl Fn(&[u8]) -> T,
) {
    let each = |list: &mut Vec<T>, f: &dyn Fn(&mut [u8])| {
        assert!(!list.is_empty(), "{how} on an empty list changes nothing");
        for x in list.iter_mut() {
            let mut b = to(x);
            f(&mut b);
            *x = from(&b);
        }
    };
    match how {
        "remove_all" => list.clear(),
        "append_forged" => list.push(from(&vec![0xEE; size])),
        "duplicate" => {
            let copy = from(&to(list.last().unwrap()));
            list.push(copy);
        }
        "zeroed" => each(list, &|b| b.fill(0)),
        "flip_bits" => each(list, &|b| b.iter_mut().for_each(|x| *x ^= 0xFF)),
        "zero_tail" => each(list, &|b| b[size / 2..].fill(0)),
        other => panic!("unknown list edit {other}"),
    }
}

fn apply(names: &Names, action: &mut CanonicalAction, t: &Tamper) {
    let text = || t.to.as_str().expect("a string");
    let number = || t.to.as_u64().expect("a number");
    match t.set.as_str() {
        "actor" => action.actor_id = bytes(names, text()),
        "resource" => action.resource_hash = bytes(names, text()),
        "nonce" => action.nonce = bytes(names, text()),
        "rights" => action.required_rights = number(),
        "timestamp" => action.timestamp = number(),
        "min_epoch" => action.min_epoch = number(),
        "caps" => edit(
            &mut action.capability_proofs,
            text(),
            216,
            CapabilityProof::to_canonical_bytes,
            cap_from,
        ),
        "revocations" => edit(
            &mut action.revocation_proofs,
            text(),
            104,
            RevocationProof::to_canonical_bytes,
            rev_from,
        ),
        other => panic!("unknown field {other}"),
    }
}

fn build(names: &Names, c: &Case) -> CanonicalAction {
    let chains: Vec<_> = c
        .caps
        .iter()
        .enumerate()
        .map(|(i, cap)| chain(names, i, cap))
        .collect();
    let revs = c
        .revocations
        .iter()
        .map(|r| {
            let target = match &r.target {
                Target::Cap(i) => chains[*i][0].0.proof_hash,
                Target::Above(i, n) => chains[*i][*n].0.proof_hash,
                Target::Hash(h) => bytes(names, h),
            };
            let mut rev = RevocationProof {
                target_proof_hash: target,
                revoked_at: 900,
                signature: [0; 64],
            };
            rev.signature = sign(r.sig, &root(), &rev.signing_message());
            rev
        })
        .collect();
    let caps = chains
        .iter()
        .flat_map(|links| links.iter().rev())
        .filter(|(_, in_bundle)| *in_bundle)
        .map(|(p, _)| p.clone())
        .collect();
    let mut action = seal(names, &c.action, caps, revs);
    for t in &c.tamper {
        apply(names, &mut action, t);
    }
    action
}

/// Runs every case and returns the mismatches; a permit is re-asked under a wrong root key.
fn run(names: &Names, cases: &[Case]) -> Vec<String> {
    let gate = CallGate::new(root().verifying_key());
    let wrong = CallGate::new(stranger().verifying_key());
    let mut bad = Vec::new();
    for c in cases {
        let action = build(names, c);
        let got = gate.execute(&action, c.now);
        let ok = match (&c.expect, &got) {
            (Expect::Permit, Decision::Permit) => {
                let under_wrong_root = wrong.execute(&action, c.now);
                if under_wrong_root != (Decision::Deny { reason: ROOT_SIG }) {
                    bad.push(format!("{} under a wrong root: {under_wrong_root:?}", c.id));
                }
                true
            }
            (Expect::Deny(want), Decision::Deny { reason }) => want == reason,
            (Expect::Denied, Decision::Deny { .. }) => true,
            _ => false,
        };
        if !ok {
            let want = match &c.expect {
                Expect::Permit => "permit",
                Expect::Deny(r) => r,
                Expect::Denied => "any deny",
            };
            bad.push(format!("{}: want {want}, got {got:?}", c.id));
        }
    }
    bad
}

#[test]
fn every_attack_vector_gets_the_exact_decision() {
    let v = vectors();
    let bad = run(&v.names, &v.verify);
    assert!(
        bad.is_empty(),
        "{} vector mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
    for c in &v.verify {
        assert!(
            !matches!(c.expect, Expect::Denied),
            "{}: a hand-written vector states its reason",
            c.id
        );
    }
}

#[test]
fn sampled_decisions_of_the_old_model_hold() {
    let text = std::env::var("ATTACK_SAMPLES").map_or(CORPUS.to_string(), |p| {
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    });
    let v: Corpus = serde_json::from_str(&text).expect("corpus");
    assert_eq!(v.schema, "sluicegate/attack-vectors/1");
    let permits = v
        .verify
        .iter()
        .filter(|c| matches!(c.expect, Expect::Permit))
        .count();
    assert!(
        permits >= 50 && v.verify.len() - permits >= 100,
        "a corpus needs both verdicts: {permits} permits of {}",
        v.verify.len()
    );
    let bad = run(&v.names, &v.verify);
    println!(
        "{} sampled decisions, {} mismatches",
        v.verify.len(),
        bad.len()
    );
    assert!(
        bad.is_empty(),
        "{} sample mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn distinct_actions_have_distinct_bindings() {
    let v = vectors();
    let gate = CallGate::new(root().verifying_key());
    for d in &v.distinct {
        let caps = || vec![chain(&v.names, 0, &Cap::default())[0].0.clone()];
        let a = seal(&v.names, &d.a, caps(), vec![]);
        let mut b = seal(&v.names, &d.b, caps(), vec![]);
        assert_ne!(a.binding_hash, b.binding_hash, "{}", d.id);
        b.binding_hash = a.binding_hash;
        assert_eq!(
            gate.execute(&b, 1000),
            Decision::Deny { reason: BINDING },
            "{}",
            d.id
        );
    }
}

/// CA-4: without the length prefix on the cap list, "13 caps, no revocation" and "no cap,
/// 27 revocations" could be the same bytes (13 * 216 = 27 * 104). Built so that they would be.
#[test]
fn list_structure_is_committed() {
    let mut a_bytes: Vec<u8> = (0..13 * 216).map(|i| (i % 251) as u8).collect();
    a_bytes[..4].copy_from_slice(&27u32.to_be_bytes());
    let mut b_bytes = a_bytes[4..].to_vec();
    b_bytes.extend_from_slice(&0u32.to_be_bytes());

    let names = vectors().names;
    let caps: Vec<_> = a_bytes.chunks_exact(216).map(cap_from).collect();
    let revs: Vec<_> = b_bytes.chunks_exact(104).map(rev_from).collect();
    assert_eq!((caps.len(), revs.len()), (13, 27));

    // The premise: with the cap prefix left out the two list encodings are identical.
    let mut a_enc: Vec<u8> = caps.iter().flat_map(|c| c.to_canonical_bytes()).collect();
    a_enc.extend_from_slice(&0u32.to_be_bytes());
    let mut b_enc = 27u32.to_be_bytes().to_vec();
    b_enc.extend(revs.iter().flat_map(|r| r.to_canonical_bytes()));
    assert_eq!(a_enc, b_enc);

    let a = seal(&names, &Action::default(), caps, vec![]);
    let b = seal(&names, &Action::default(), vec![], revs);
    assert_ne!(a.binding_hash, b.binding_hash);
}

#[test]
fn sequences_accumulate_as_listed() {
    let v = vectors();
    for s in &v.sequence {
        assert_eq!(s.steps.len(), s.accumulated.len(), "{}", s.id);
        assert_eq!(s.steps.len(), s.exceeded.len(), "{}", s.id);
        let mut ctx = SequenceContext::new();
        assert_eq!(
            (ctx.accumulated_rights(), ctx.step_count()),
            (0, 0),
            "{}",
            s.id
        );
        assert!(!ctx.exceeds_limit(s.limit), "{}", s.id);
        for (i, (actor, rights)) in s.steps.iter().enumerate() {
            let actor = bytes(&v.names, actor);
            let now = 1000 + i as u64;
            ctx.record(actor, bytes(&v.names, "RESOURCE"), *rights, now);
            let at = format!("{} step {i}", s.id);
            assert_eq!(ctx.accumulated_rights(), s.accumulated[i], "{at}");
            assert_eq!(ctx.exceeds_limit(s.limit), s.exceeded[i], "{at}");
            assert_eq!(ctx.step_count(), i + 1, "{at}");
            let last = ctx.steps().last().expect("a step");
            assert_eq!(
                (last.actor_id, last.rights_used, last.timestamp),
                (actor, *rights, now),
                "{at}"
            );
        }
    }
}

/// Every test of the old harness is either replaced by a vector or listed with a reason.
#[test]
fn no_old_harness_test_is_lost() {
    let v = vectors();
    let mut claimed: BTreeSet<&str> = BTreeSet::new();
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for (id, legacy) in (v.verify.iter().map(|c| (&c.id, &c.legacy)))
        .chain(v.distinct.iter().map(|c| (&c.id, &c.legacy)))
        .chain(v.sequence.iter().map(|c| (&c.id, &c.legacy)))
    {
        assert!(ids.insert(id), "duplicate vector id {id}");
        claimed.extend(legacy.iter().map(String::as_str));
    }
    for c in &v.in_code {
        assert_eq!(c.test, "list_structure_is_committed");
        claimed.extend(c.legacy.iter().map(String::as_str));
    }
    for c in &v.not_ported {
        assert!(!c.why.is_empty());
        claimed.extend(c.legacy.iter().map(String::as_str));
    }
    let listed: BTreeSet<String> = v
        .legacy_tests
        .iter()
        .flat_map(|(file, tests)| tests.iter().map(move |t| format!("{file}:{t}")))
        .collect();
    let listed: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
    assert_eq!(listed.len(), 293);
    assert_eq!(claimed, listed);
}
