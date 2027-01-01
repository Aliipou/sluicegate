//! Replays the vectors recorded from the shipped Python (conformance/python-oracle) on this crate.
//!
//! * `engine`: `engine::verify` on the same registry state, read through its real JSON wire form.
//! * `gate`: `tcb::call_gate::CallGate` on real signed chains built from the same grants, delegations and
//!   revocations. A delegation Python refused is still signed here: a hostile delegator would sign it, and
//!   refusing the resulting chain is the gate's job.
//!
//! The answers must equal the ones recorded in agreement_v1.jsonl, where every difference from Python has a
//! cause. `ORACLE_OUT=file` writes the answers instead (used to record). `engine.rs` reads the host clock,
//! so vectors within a few seconds of an expiry are compared only under faketime (`ORACLE_FROZEN=1`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeMap;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use authgate_kernel::engine;
use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof, RIGHT_DELEGATE, RIGHT_READ, RIGHT_WRITE,
};
use authgate_kernel::wire::VerifyInput;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;
const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/python_oracle");

fn lines(file: &str) -> Vec<Value> {
    let path = format!("{DIR}/{file}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn arr(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}

// ---- engine::verify ------------------------------------------------------------------------------

fn class(violation: &str) -> &'static str {
    [("FORBIDDEN", "FLAG"), ("A4", "A4"), ("A6", "A6"), ("READ DENIED", "READ"), ("WRITE DENIED", "WRITE"),
     ("DELEGATION DENIED", "DELEGATE")]
        .iter()
        .find(|(p, _)| violation.starts_with(p))
        .unwrap_or_else(|| panic!("unknown violation text: {violation}"))
        .1
}

fn run_engine(v: &Value, clock_shift: f64) -> Value {
    let acts: Vec<Value> = arr(&v["wire"])
        .iter()
        .map(|w| match serde_json::from_str::<VerifyInput>(w.as_str().unwrap()) {
            Err(_) => json!({"v": "error", "cls": ["MALFORMED"]}),
            Ok(mut input) => {
                for c in &mut input.registry.claims {
                    c.expires_at = c.expires_at.map(|t| t + clock_shift);
                }
                let r = engine::verify(&input.registry, &input.action);
                json!({"v": if r.permitted { "allow" } else { "deny" },
                       "cls": r.violations.iter().map(|x| class(x)).collect::<Vec<_>>(),
                       "conf": (r.confidence * 1e9).round() / 1e9, "arb": r.requires_human_arbitration})
            }
        })
        .collect();
    json!({ "acts": acts })
}

/// Vectors whose answer flips within a few seconds of NOW.
fn needs_frozen_clock(v: &Value) -> bool {
    v["ops"].as_array().is_some_and(|ops| {
        ops.iter().any(|o| o[1]["exp"].as_i64().is_some_and(|e| (-5..=5).contains(&e)))
    })
}

// ---- tcb::CallGate -------------------------------------------------------------------------------

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// One key per (name, kind, token): the signed counterpart of a Python Entity.
fn key(entity: &Value) -> SigningKey {
    SigningKey::from_bytes(&sha(entity.to_string().as_bytes()))
}

fn root() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn id(entity: &Value) -> [u8; 32] {
    sha(&key(entity).verifying_key().to_bytes())
}

/// Name, type and scope. `is_public` is a caller-set label, not part of a resource's identity.
fn resource(r: &Value) -> [u8; 32] {
    sha(json!([r[0], r[1], r[2]]).to_string().as_bytes())
}

fn rights(can: &str) -> u64 {
    can.chars().map(|c| match c { 'r' => RIGHT_READ, 'w' => RIGHT_WRITE, 'd' => RIGHT_DELEGATE, _ => panic!("right {c}") }).sum()
}

fn expiry(e: &Value) -> u64 {
    e.as_i64().map_or(u64::MAX, |d| NOW.saturating_add_signed(d))
}

struct Grant {
    holder: Value,
    by: Value,
    res: Value,
    rights: u64,
    expiry: u64,
    epoch: u64,
    parent: Option<usize>,
    revoked: bool,
}

fn grants(v: &Value) -> Vec<Grant> {
    let mut all: Vec<Grant> = Vec::new();
    for op in arr(&v["ops"]) {
        match op[0].as_str().unwrap() {
            "claim" | "delegate" => {
                let c = &op[1];
                let by = if op[0] == "delegate" { &op[2] } else { &c["by"] };
                let r = rights(c["can"].as_str().unwrap());
                // The delegator names the grant that serves the child best; explain.py picks the same one.
                let parent = all.iter().enumerate().filter(|(_, g)| !by.is_null() && g.holder == *by).max_by_key(|(i, g)| {
                    (resource(&g.res) == resource(&c["res"]), !g.revoked,
                     g.rights & RIGHT_DELEGATE != 0 && r & !g.rights == 0, g.expiry >= NOW, *i)
                });
                let parent = parent.map(|(i, _)| i);
                all.push(Grant { holder: c["h"].clone(), by: by.clone(), res: c["res"].clone(), rights: r,
                                 expiry: expiry(&c["exp"]), epoch: c["epoch"].as_u64().unwrap(), parent, revoked: false });
            }
            // The root signs a revocation of the holder's own proofs; reaching the children is the gate's job.
            "revoke_all" | "cascade" => all.iter_mut().filter(|g| g.holder[0] == op[1]).for_each(|g| g.revoked = true),
            "revoke_on" => {
                all.iter_mut().filter(|g| g.holder[0] == op[1] && g.res[0] == op[2]).for_each(|g| g.revoked = true)
            }
            // Python re-issues the live claims at the new epoch.
            "epoch" => {
                let e = op[1].as_u64().unwrap();
                all.iter_mut()
                    .filter(|g| !g.revoked && (op[2].is_null() || g.holder[0] == op[2]))
                    .for_each(|g| g.epoch = g.epoch.max(e));
            }
            "register" | "expire" | "snapshot" => {}
            other => panic!("unknown op {other}"),
        }
    }
    all
}

fn sign(g: &Grant, built: &[CapabilityProof]) -> CapabilityProof {
    let (signer, issuer) = match (g.by.is_null(), g.parent) {
        (true, _) => (root(), IssuerRef::Root),
        (false, Some(i)) => (key(&g.by), IssuerRef::Delegated { parent_hash: built[i].proof_hash }),
        (false, None) => (key(&g.by), IssuerRef::Delegated { parent_hash: [0xEE; 32] }),
    };
    let mut p = CapabilityProof {
        proof_hash: [0; 32],
        subject_id: id(&g.holder),
        resource_hash: resource(&g.res),
        rights: g.rights,
        expiry: g.expiry,
        epoch: g.epoch,
        issuer,
        signature: [0; 64],
        issuer_pubkey: signer.verifying_key().to_bytes(),
    };
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = sha(&p.to_canonical_bytes());
    p
}

fn revocation(target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: NOW, signature: [0; 64] };
    r.signature = root().sign(&r.signing_message()).to_bytes();
    r
}

#[allow(clippy::too_many_arguments)]
fn execute(actor: &Value, res: &Value, right: u64, min_epoch: u64, caps: Vec<CapabilityProof>,
           revocation_proofs: Vec<RevocationProof>, consent: Option<Vec<ConsentRecord>>) -> Decision {
    let mut a = CanonicalAction {
        actor_id: id(actor),
        resource_hash: resource(res),
        required_rights: right,
        capability_proofs: caps,
        revocation_proofs,
        nonce: [1; 16],
        timestamp: NOW,
        min_epoch,
        requires_consent: consent.is_some(),
        consent_proofs: consent.unwrap_or_default(),
        binding_hash: [0; 32],
    };
    a.binding_hash = a.compute_hash();
    CallGate::new(root().verifying_key()).execute(&a, NOW)
}

fn answer(d: &Decision) -> Value {
    match d {
        Decision::Permit => json!({"v": "allow"}),
        Decision::Deny { reason } => json!({"v": "deny", "why": reason}),
    }
}

fn run_gate(v: &Value) -> Value {
    let all = grants(v);
    let mut proofs: Vec<CapabilityProof> = Vec::new();
    for g in &all {
        proofs.push(sign(g, &proofs));
    }
    let revs = || all.iter().zip(&proofs).filter(|(g, _)| g.revoked).map(|(_, p)| revocation(p.proof_hash)).collect::<Vec<_>>();
    let acts: Vec<Value> = arr(&v["actions"]).iter().map(|a| {
        let mut asked = false;
        for (op, right) in [("read", RIGHT_READ), ("write", RIGHT_WRITE), ("delegate", RIGHT_DELEGATE)] {
            for res in arr(&a[op]) {
                asked = true;
                let me = id(&a["actor"]);
                let mut held: Vec<usize> = (0..all.len()).filter(|&i| proofs[i].subject_id == me).collect();
                held.sort_by_key(|&i| (proofs[i].resource_hash == resource(res), i));
                // The actor presents one grant at a time, each with its ancestors; one permit is enough.
                let mut last = None;
                for &leaf in &held {
                    let (mut bundle, mut at) = (vec![proofs[leaf].clone()], all[leaf].parent);
                    while let Some(i) = at {
                        // A second grant of the actor in its own chain would be judged as a leaf too.
                        bundle.push(proofs[i].clone());
                        at = all[i].parent;
                    }
                    let d = execute(&a["actor"], res, right, a["min_epoch"].as_u64().unwrap(), bundle, revs(), None);
                    let permit = d.is_permit();
                    last = Some(d);
                    if permit {
                        break;
                    }
                }
                let d = last.unwrap_or_else(|| {
                    execute(&a["actor"], res, right, a["min_epoch"].as_u64().unwrap(), proofs.clone(), revs(), None)
                });
                if !d.is_permit() {
                    return answer(&d);
                }
            }
        }
        if asked { json!({"v": "allow"}) } else { json!({"v": "n/a", "why": "NO-RESOURCE"}) }
    }).collect();
    json!({ "acts": acts })
}

fn run_consent(c: &Value) -> Value {
    let right = match c["op"].as_str().unwrap() { "read" => RIGHT_READ, "write" => RIGHT_WRITE, _ => RIGHT_DELEGATE };
    let root_grant = Grant { holder: c["actor"].clone(), by: Value::Null, res: c["ask"].clone(), rights: right,
                             expiry: u64::MAX, epoch: 1, parent: None, revoked: false };
    let records = if c["grantor"].is_null() { vec![] } else {
        let sk = key(&c["grantor"]);
        let mut r = ConsentRecord {
            grantor: id(&c["grantor"]),
            grantee: id(&c["grantee"]),
            resource_hash: resource(&c["res"]),
            rights: rights(c["ops"].as_str().unwrap()),
            expires_at: if c["exp"].is_null() { 0 } else { expiry(&c["exp"]) },
            revocable: true,
            nonce: [2; 16],
            consent_id: [0; 32],
            signature: [0; 64],
            grantor_pubkey: sk.verifying_key().to_bytes(),
        };
        r.consent_id = r.compute_consent_id();
        r.signature = sk.sign(&r.signing_message()).to_bytes();
        vec![r]
    };
    let revs = if c["revoked"] == true { records.iter().map(|r| revocation(r.consent_id)).collect() } else { vec![] };
    let d = execute(&c["actor"], &c["ask"], right, 0, vec![sign(&root_grant, &[])], revs, Some(records));
    json!({ "acts": [answer(&d)] })
}

// ---- the comparison ------------------------------------------------------------------------------

#[test]
fn recorded_answers_hold() {
    let host = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    let shift = host - NOW as f64;
    let frozen = std::env::var("ORACLE_FROZEN").is_ok();
    assert!(!frozen || shift.abs() < 1e-6, "ORACLE_FROZEN is set but the clock is off by {shift}s");

    let vectors = lines("vectors_v1.jsonl");
    let mut results = Vec::new();
    for v in &vectors {
        let mut r = json!({"id": v["id"]});
        if v.get("consent").is_some() {
            r["gate"] = run_consent(&v["consent"]);
        } else if v.get("tool").is_some() {
            r["gate"] = json!({"acts": [{"v": "n/a", "why": "NO-EXECUTION"}]});
        } else {
            r["engine"] = if frozen || !needs_frozen_clock(v) { run_engine(v, shift) } else { Value::Null };
            r["gate"] = run_gate(v);
        }
        results.push(r);
    }
    if let Ok(path) = std::env::var("ORACLE_OUT") {
        let mut f = std::fs::File::create(path).unwrap();
        for r in &results {
            writeln!(f, "{r}").unwrap();
        }
        return;
    }

    let recorded: BTreeMap<String, Value> =
        lines("agreement_v1.jsonl").into_iter().map(|r| (r["id"].as_str().unwrap().to_string(), r)).collect();
    assert_eq!(recorded.len(), vectors.len(), "agreement_v1.jsonl does not cover the vectors");
    let (mut compared, mut skipped, mut bad) = (0, 0, Vec::new());
    for r in &results {
        let was = &recorded[r["id"].as_str().unwrap()];
        for surface in ["engine", "gate"] {
            match r.get(surface) {
                None => {}
                Some(Value::Null) => skipped += 1,
                Some(now) => {
                    compared += 1;
                    if *now != was[surface]["rust"] {
                        bad.push(format!("{} {surface}: recorded {} now {now}", r["id"], was[surface]["rust"]));
                    }
                }
            }
        }
    }
    println!("{compared} answers compared, {skipped} need a frozen clock");
    assert!(vectors.len() > 950 && compared > 1600, "only {compared} answers compared");
    assert!(!frozen || skipped == 0, "{skipped} answers skipped although the clock is frozen");
    assert!(bad.is_empty(), "{} answers changed:\n{}", bad.len(), bad.join("\n"));
}
