//! Differential fixture generator.
//!
//! Builds honest capability bundles + targeted mutations with DETERMINISTIC keys
//! (seeded ed25519; signatures are deterministic), runs each through the real
//! TCB entry point `CallGate::execute`, and records the Rust decision as the
//! oracle. Also records v1 (ownership-registry) cases for the Go wire-type test.
//!
//! Usage: gen <out_dir>      (writes tcb_fixtures.json, v1_fixtures.json)

use authgate_kernel::engine as v1engine;
use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::*;
use authgate_kernel::wire::{ActionWire, OwnershipRegistryWire};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NOW: u64 = 1000;
const FAR: u64 = u64::MAX;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn id_of(sk: &SigningKey) -> Bytes32 {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}
fn h(label: &str) -> Bytes32 {
    Sha256::digest(label.as_bytes()).into()
}
fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

// ---------- builders ----------
#[allow(clippy::too_many_arguments)]
fn mk(
    issuer: IssuerRef,
    signer: &SigningKey,
    issuer_pubkey: Bytes32,
    subject: Bytes32,
    res: Bytes32,
    rights: Rights,
    expiry: u64,
    epoch: u64,
) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0; 32],
        subject_id: subject,
        resource_hash: res,
        rights,
        expiry,
        epoch,
        issuer,
        signature: [0; 64],
        issuer_pubkey,
    };
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}
fn root_cap(root: &SigningKey, subj: Bytes32, res: Bytes32, rights: Rights, expiry: u64, epoch: u64) -> CapabilityProof {
    mk(IssuerRef::Root, root, root.verifying_key().to_bytes(), subj, res, rights, expiry, epoch)
}
fn deleg_cap(dsk: &SigningKey, parent: &CapabilityProof, subj: Bytes32, res: Bytes32, rights: Rights, expiry: u64, epoch: u64) -> CapabilityProof {
    mk(
        IssuerRef::Delegated { parent_hash: parent.proof_hash },
        dsk,
        dsk.verifying_key().to_bytes(),
        subj,
        res,
        rights,
        expiry,
        epoch,
    )
}
fn rehash(c: &mut CapabilityProof) {
    c.proof_hash = [0; 32];
    c.proof_hash = Sha256::digest(c.to_canonical_bytes()).into();
}
fn rev(root: &SigningKey, target: Bytes32, at: u64) -> RevocationProof {
    let mut r = RevocationProof { target_proof_hash: target, revoked_at: at, signature: [0; 64] };
    r.signature = root.sign(&r.signing_message()).to_bytes();
    r
}
#[allow(clippy::too_many_arguments)]
fn consent(grantor: &SigningKey, grantee: Bytes32, res: Bytes32, rights: Rights, expires_at: u64, revocable: bool, nonce: u8) -> ConsentRecord {
    let mut c = ConsentRecord {
        grantor: id_of(grantor),
        grantee,
        resource_hash: res,
        rights,
        expires_at,
        revocable,
        nonce: [nonce; 16],
        consent_id: [0; 32],
        signature: [0; 64],
        grantor_pubkey: grantor.verifying_key().to_bytes(),
    };
    c.consent_id = c.compute_consent_id();
    c.signature = grantor.sign(&c.signing_message()).to_bytes();
    c
}
fn action(actor: Bytes32, res: Bytes32, req: Rights, caps: Vec<CapabilityProof>, min_epoch: u64) -> CanonicalAction {
    let mut a = CanonicalAction {
        actor_id: actor,
        resource_hash: res,
        required_rights: req,
        capability_proofs: caps,
        revocation_proofs: vec![],
        nonce: [7; 16],
        timestamp: NOW,
        min_epoch,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0; 32],
    };
    seal(&mut a);
    a
}
fn seal(a: &mut CanonicalAction) {
    a.binding_hash = a.compute_hash();
}

// ---------- serialization (u64 as decimal strings: JSON-safe for u64::MAX) ----------
fn cap_json(c: &CapabilityProof) -> Value {
    let (kind, parent) = match &c.issuer {
        IssuerRef::Root => ("root", Value::Null),
        IssuerRef::Delegated { parent_hash } => ("delegated", json!(hx(parent_hash))),
    };
    json!({
        "proof_hash": hx(&c.proof_hash), "subject_id": hx(&c.subject_id), "resource_hash": hx(&c.resource_hash),
        "rights": c.rights.to_string(), "expiry": c.expiry.to_string(), "epoch": c.epoch.to_string(),
        "issuer_kind": kind, "parent_hash": parent, "signature": hx(&c.signature), "issuer_pubkey": hx(&c.issuer_pubkey),
    })
}
fn rev_json(r: &RevocationProof) -> Value {
    json!({"target_proof_hash": hx(&r.target_proof_hash), "revoked_at": r.revoked_at.to_string(), "signature": hx(&r.signature)})
}
fn consent_json(c: &ConsentRecord) -> Value {
    json!({
        "grantor": hx(&c.grantor), "grantee": hx(&c.grantee), "resource_hash": hx(&c.resource_hash),
        "rights": c.rights.to_string(), "expires_at": c.expires_at.to_string(), "revocable": c.revocable,
        "nonce": hx(&c.nonce), "consent_id": hx(&c.consent_id), "signature": hx(&c.signature), "grantor_pubkey": hx(&c.grantor_pubkey),
    })
}
fn action_json(a: &CanonicalAction) -> Value {
    json!({
        "actor_id": hx(&a.actor_id), "resource_hash": hx(&a.resource_hash), "required_rights": a.required_rights.to_string(),
        "capability_proofs": a.capability_proofs.iter().map(cap_json).collect::<Vec<_>>(),
        "revocation_proofs": a.revocation_proofs.iter().map(rev_json).collect::<Vec<_>>(),
        "nonce": hx(&a.nonce), "timestamp": a.timestamp.to_string(), "min_epoch": a.min_epoch.to_string(),
        "requires_consent": a.requires_consent,
        "consent_proofs": a.consent_proofs.iter().map(consent_json).collect::<Vec<_>>(),
        "binding_hash": hx(&a.binding_hash),
    })
}

struct Gen {
    cases: Vec<Value>,
}
impl Gen {
    fn emit(&mut self, name: &str, cat: &str, desc: &str, root_vk: &VerifyingKey, now: u64, a: &CanonicalAction) {
        let gate = CallGate::new(*root_vk);
        let d = gate.execute(a, now);
        let (permit, reason) = match d {
            Decision::Permit => (true, Value::Null),
            Decision::Deny { reason } => (false, json!(reason)),
        };
        self.cases.push(json!({
            "name": name, "category": cat, "description": desc,
            "root_pubkey": hx(&root_vk.to_bytes()), "now": now.to_string(),
            "action": action_json(a),
            "expected": {"permit": permit, "reason": reason},
        }));
    }
}

const R: Rights = RIGHT_READ;
const W: Rights = RIGHT_WRITE;
const D: Rights = RIGHT_DELEGATE;
const X: Rights = RIGHT_EXECUTE;

fn main() {
    let first = std::env::args().nth(1).expect("usage: gen <out_dir> | gen verify-v1 (stdin JSON)");
    if first == "verify-v1" {
        // Live oracle for the Go test: stdin = {"registry":..,"action":..}; stdout = real engine::verify result.
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).unwrap();
        match serde_json::from_str::<Value>(&buf) {
            Ok(v) => println!("{}", run_v1(&v)),
            Err(e) => println!("{}", json!({"error": e.to_string()})),
        }
        return;
    }
    let out = first;
    std::fs::create_dir_all(&out).unwrap();

    let root = key(1);
    let rvk = root.verifying_key();
    let ska = key(2); // delegator A
    let skb = key(3); // leaf actor B
    let skc = key(4);
    let evil = key(66);
    let (a_id, b_id) = (id_of(&ska), id_of(&skb));
    let res = h("res/db");
    let res2 = h("res/other");
    let mut g = Gen { cases: vec![] };

    // ===== honest bundles =====
    let direct = root_cap(&root, b_id, res, R | W, FAR, 1);
    let a_direct = action(b_id, res, R, vec![direct.clone()], 1);
    g.emit("honest_direct", "honest", "root-signed cap directly to actor", &rvk, NOW, &a_direct);

    let parent = root_cap(&root, a_id, res, R | W | D, FAR, 1);
    let child = deleg_cap(&ska, &parent, b_id, res, R | W, FAR, 1);
    let chain2 = action(b_id, res, R, vec![parent.clone(), child.clone()], 1);
    g.emit("honest_chain2", "honest", "root->A->B delegation", &rvk, NOW, &chain2);
    let chain2_rev_order = action(b_id, res, R, vec![child.clone(), parent.clone()], 1);
    g.emit("honest_chain2_reversed_bundle_order", "honest", "bundle order must not matter", &rvk, NOW, &chain2_rev_order);

    // 3-level
    let c_id = id_of(&skc);
    let child_b = deleg_cap(&ska, &parent, b_id, res, R | W | D, FAR, 1);
    let child_c = deleg_cap(&skb, &child_b, c_id, res, R, FAR, 1);
    let chain3 = action(c_id, res, R, vec![parent.clone(), child_b.clone(), child_c.clone()], 1);
    g.emit("honest_chain3", "honest", "root->A->B->C", &rvk, NOW, &chain3);

    // depth sweep: n delegations below the root grant
    for ndeleg in [15usize, 16, 17, 18, 20] {
        let sks: Vec<SigningKey> = (0..=ndeleg).map(|i| key(100 + i as u8)).collect();
        let mut caps = vec![root_cap(&root, id_of(&sks[0]), res, R | D, FAR, 1)];
        for i in 0..ndeleg {
            let p = caps.last().unwrap().clone();
            caps.push(deleg_cap(&sks[i], &p, id_of(&sks[i + 1]), res, R | D, FAR, 1));
        }
        let actor = id_of(&sks[ndeleg]);
        let a = action(actor, res, R, caps, 1);
        g.emit(&format!("depth_{}_delegations", ndeleg), "chain_depth", "chain of N delegations under a root grant (MAX_CHAIN_DEPTH=16 nodes beyond leaf visit)", &rvk, NOW, &a);
    }

    // ===== binding-hash tamper (NOT re-sealed) =====
    type Mut = Box<dyn Fn(&mut CanonicalAction)>;
    let unsealed: Vec<(&str, Mut)> = vec![
        ("actor", Box::new(|a| a.actor_id[0] ^= 1)),
        ("resource", Box::new(|a| a.resource_hash[0] ^= 1)),
        ("required_rights", Box::new(|a| a.required_rights = W)),
        ("nonce", Box::new(|a| a.nonce[0] ^= 1)),
        ("timestamp", Box::new(|a| a.timestamp += 1)),
        ("min_epoch", Box::new(|a| a.min_epoch = 0)),
        ("requires_consent_flip", Box::new(|a| a.requires_consent = true)),
        ("drop_cap", Box::new(|a| { a.capability_proofs.pop(); })),
        ("cap_rights", Box::new(|a| a.capability_proofs[1].rights |= X)),
        ("cap_expiry", Box::new(|a| a.capability_proofs[1].expiry = 1)),
        ("cap_epoch", Box::new(|a| a.capability_proofs[1].epoch = 99)),
        ("cap_sig_bit", Box::new(|a| a.capability_proofs[1].signature[0] ^= 1)),
        ("add_revocation", Box::new(|a| a.revocation_proofs.push(RevocationProof { target_proof_hash: [0; 32], revoked_at: 0, signature: [0; 64] }))),
        ("binding_hash_itself", Box::new(|a| a.binding_hash[0] ^= 1)),
    ];
    for (n, m) in &unsealed {
        let mut a = chain2.clone();
        m(&mut a);
        g.emit(&format!("unsealed_tamper_{}", n), "binding", "field mutated after sealing, hash not recomputed", &rvk, NOW, &a);
    }

    // ===== resealed mutations (reach the inner checks) =====
    let resealed = |g: &mut Gen, name: &str, cat: &str, desc: &str, vk: &VerifyingKey, now: u64, mut a: CanonicalAction| {
        seal(&mut a);
        g.emit(name, cat, desc, vk, now, &a);
    };

    resealed(&mut g, "empty_bundle", "structure", "no capability proofs", &rvk, NOW, action(b_id, res, R, vec![], 1));
    resealed(&mut g, "wrong_actor", "subject", "actor has no cap in bundle", &rvk, NOW, action(h("nobody"), res, R, vec![parent.clone(), child.clone()], 1));
    resealed(&mut g, "only_parent_in_bundle_actor_is_delegator", "subject", "delegator A acting with its own root grant", &rvk, NOW, action(a_id, res, R, vec![parent.clone()], 1));
    resealed(&mut g, "action_resource_mismatch", "resource", "action targets different resource than cap", &rvk, NOW, action(b_id, res2, R, vec![parent.clone(), child.clone()], 1));
    // required rights
    for (n, req) in [("req_zero", 0u64), ("req_read", R), ("req_write", W), ("req_rw", R | W), ("req_exec_not_granted", X), ("req_delegate_child_lacks", D), ("req_all_bits", u64::MAX)] {
        resealed(&mut g, &format!("rights_{}", n), "rights", "required_rights vs leaf rights R|W", &rvk, NOW, action(b_id, res, req, vec![parent.clone(), child.clone()], 1));
    }
    // expiry boundary on leaf (direct)
    for (n, exp) in [("exp_now_minus_1", NOW - 1), ("exp_equal_now", NOW), ("exp_now_plus_1", NOW + 1), ("exp_zero", 0)] {
        let c = root_cap(&root, b_id, res, R, exp, 1);
        resealed(&mut g, &format!("expiry_{}", n), "expiry", "leaf expiry vs now=1000", &rvk, NOW, action(b_id, res, R, vec![c], 1));
    }
    // now sweep with fixed expiry 1000
    for now in [999u64, 1000, 1001] {
        let c = root_cap(&root, b_id, res, R, 1000, 1);
        resealed(&mut g, &format!("now_{}_expiry_1000", now), "expiry", "verify-time sweep, expiry=1000", &rvk, now, action(b_id, res, R, vec![c], 1));
    }
    // epoch boundary
    for (n, cap_e, min_e) in [("cap3_min2", 3u64, 2u64), ("cap3_min3", 3, 3), ("cap3_min4", 3, 4), ("cap0_min0", 0, 0), ("cap0_min1", 0, 1), ("cap_max_min_max", u64::MAX, u64::MAX)] {
        let c = root_cap(&root, b_id, res, R, FAR, cap_e);
        resealed(&mut g, &format!("epoch_{}", n), "epoch", "cap.epoch vs action.min_epoch", &rvk, NOW, action(b_id, res, R, vec![c], min_e));
    }
    // chain-node epoch (intermediate stale, leaf fresh)
    {
        let p_old = root_cap(&root, a_id, res, R | W | D, FAR, 1);
        let c_new = deleg_cap(&ska, &p_old, b_id, res, R | W, FAR, 5);
        resealed(&mut g, "epoch_intermediate_stale", "epoch", "parent epoch 1 < min 3, leaf epoch 5", &rvk, NOW, action(b_id, res, R, vec![p_old, c_new], 3));
    }
    // signatures
    {
        let mut c = direct.clone();
        c.signature[10] ^= 0x80;
        rehash(&mut c);
        resealed(&mut g, "sig_leaf_bitflip_direct", "signature", "root-signed leaf with flipped sig bit", &rvk, NOW, action(b_id, res, R, vec![c], 1));
        let mut c = child.clone();
        c.signature[0] ^= 1;
        rehash(&mut c);
        resealed(&mut g, "sig_leaf_bitflip_delegated", "signature", "delegated leaf with flipped sig bit", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
        let mut p = parent.clone();
        p.signature[0] ^= 1;
        rehash(&mut p);
        let c2 = deleg_cap(&ska, &p, b_id, res, R | W, FAR, 1);
        resealed(&mut g, "sig_root_node_bitflip", "signature", "root grant node with bad sig", &rvk, NOW, action(b_id, res, R, vec![p, c2], 1));
        // rights field changed after signing (sig no longer covers)
        let mut c = direct.clone();
        c.rights = R | W | X;
        rehash(&mut c);
        resealed(&mut g, "sig_rights_escalated_after_sign", "signature", "rights widened post-signature", &rvk, NOW, action(b_id, res, X, vec![c], 1));
        let mut c = direct.clone();
        c.expiry = FAR - 1;
        rehash(&mut c);
        resealed(&mut g, "sig_expiry_extended_after_sign", "signature", "expiry changed post-signature", &rvk, NOW, action(b_id, res, R, vec![c], 1));
        // wrong root key
        let other_root = key(77);
        let c = root_cap(&other_root, b_id, res, R, FAR, 1);
        resealed(&mut g, "wrong_root_key", "signature", "cap signed by non-trusted root", &rvk, NOW, action(b_id, res, R, vec![c], 1));
        // self-issued root grant (attacker claims root issuer with own key)
        let c = mk(IssuerRef::Root, &evil, evil.verifying_key().to_bytes(), b_id, res, R, FAR, 1);
        resealed(&mut g, "self_signed_root_claim", "signature", "attacker signs own Root grant", &rvk, NOW, action(b_id, res, R, vec![c], 1));
        // malformed issuer pubkey on delegated node (non-canonical / invalid point)
        let mut c = child.clone();
        c.issuer_pubkey = [0xFF; 32];
        c.signature = ska.sign(&c.signing_message()).to_bytes();
        rehash(&mut c);
        resealed(&mut g, "delegated_malformed_pubkey", "signature", "issuer_pubkey not a valid point", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
    }
    // attenuation / delegation structure
    {
        let c = deleg_cap(&ska, &parent, b_id, res, R | W | X, FAR, 1);
        resealed(&mut g, "atten_child_exceeds_parent", "attenuation", "child X not in parent R|W|D (signed by real delegator)", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
        let c = deleg_cap(&ska, &parent, b_id, res, R | W | D, FAR, 1);
        resealed(&mut g, "atten_child_equals_parent", "attenuation", "child == parent rights", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
        let c = deleg_cap(&ska, &parent, b_id, res2, R, FAR, 1);
        resealed(&mut g, "deleg_resource_redirect", "attenuation", "child covers other resource than parent", &rvk, NOW, action(b_id, res2, R, vec![parent.clone(), c], 1));
        // attacker signs child with own key, parent_hash = real parent
        let c = mk(IssuerRef::Delegated { parent_hash: parent.proof_hash }, &evil, evil.verifying_key().to_bytes(), b_id, res, R, FAR, 1);
        resealed(&mut g, "deleg_impersonation_wrong_key", "attenuation", "child signed by key not bound to parent subject", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
        // delegator does not hold DELEGATE right (parent R|W) but delegates R
        let p_nod = root_cap(&root, a_id, res, R | W, FAR, 1);
        let c = deleg_cap(&ska, &p_nod, b_id, res, R, FAR, 1);
        resealed(&mut g, "deleg_parent_lacks_delegate_right", "attenuation", "parent has no RIGHT_DELEGATE; child R subset", &rvk, NOW, action(b_id, res, R, vec![p_nod, c], 1));
        // parent missing
        resealed(&mut g, "parent_absent_from_bundle", "attenuation", "child only, parent not bundled", &rvk, NOW, action(b_id, res, R, vec![child.clone()], 1));
        // parent relabel: different parent content carrying real parent's proof_hash
        let mut fake = root_cap(&root, a_id, res, R | W | D | X, FAR, 1);
        fake.proof_hash = parent.proof_hash;
        resealed(&mut g, "parent_relabel_proof_hash", "attenuation", "fake parent content under real parent's proof_hash", &rvk, NOW, action(b_id, res, R, vec![fake, child.clone()], 1));
        // cycle-ish: node whose parent_hash is itself is impossible to sign (hash includes parent) -> use child pointing at unknown hash
        let c = mk(IssuerRef::Delegated { parent_hash: [9; 32] }, &ska, ska.verifying_key().to_bytes(), b_id, res, R, FAR, 1);
        resealed(&mut g, "parent_hash_unknown", "attenuation", "parent_hash not in bundle", &rvk, NOW, action(b_id, res, R, vec![parent.clone(), c], 1));
    }
    // expiry attenuation (Rust enforces only leaf expiry vs now)
    {
        let p_exp = root_cap(&root, a_id, res, R | D, 500, 1);
        let c = deleg_cap(&ska, &p_exp, b_id, res, R, FAR, 1);
        resealed(&mut g, "expiry_parent_expired_leaf_valid", "expiry_attenuation", "parent expiry 500 < now, leaf FAR", &rvk, NOW, action(b_id, res, R, vec![p_exp, c], 1));
        let p_short = root_cap(&root, a_id, res, R | D, 2000, 1);
        let c = deleg_cap(&ska, &p_short, b_id, res, R, 5000, 1);
        resealed(&mut g, "expiry_child_outlives_parent_valid_now", "expiry_attenuation", "child expiry 5000 > parent 2000, now=1000", &rvk, NOW, action(b_id, res, R, vec![p_short.clone(), c.clone()], 1));
        let a = action(b_id, res, R, vec![p_short, c], 1);
        g.emit("expiry_child_outlives_parent_now_3000", "expiry_attenuation", "same bundle verified at now=3000 (parent dead, child live)", &rvk, 3000, &a);
    }
    // multiple caps for same actor
    {
        let good = root_cap(&root, b_id, res, R | W, FAR, 1);
        let expired = root_cap(&root, b_id, res, R | W, 10, 1);
        resealed(&mut g, "multi_actor_caps_good_and_expired", "multi_cap", "actor holds a good cap and an expired cap: ALL actor caps are checked", &rvk, NOW, action(b_id, res, R, vec![good.clone(), expired], 1));
        let read_only = root_cap(&root, b_id, res, R, FAR, 1);
        let write_only = root_cap(&root, b_id, res, W, FAR, 1);
        resealed(&mut g, "multi_actor_caps_split_rights_req_r", "multi_cap", "caps R and W split; required R (each cap must individually cover)", &rvk, NOW, action(b_id, res, R, vec![read_only.clone(), write_only.clone()], 1));
        resealed(&mut g, "multi_actor_caps_split_rights_req_rw", "multi_cap", "caps R and W split; required R|W", &rvk, NOW, action(b_id, res, R | W, vec![read_only, write_only], 1));
        let other_res = root_cap(&root, b_id, res2, R, FAR, 1);
        resealed(&mut g, "multi_actor_caps_one_other_resource", "multi_cap", "good cap + cap for other resource", &rvk, NOW, action(b_id, res, R, vec![good.clone(), other_res], 1));
        let junk = root_cap(&root, h("stranger"), res2, X, 1, 0);
        resealed(&mut g, "unrelated_junk_cap_in_bundle", "multi_cap", "extra cap for another subject (expired/other) is ignored", &rvk, NOW, action(b_id, res, R, vec![good, junk], 1));
        let forged_other = mk(IssuerRef::Root, &evil, evil.verifying_key().to_bytes(), h("stranger"), res, R, FAR, 1);
        resealed(&mut g, "unrelated_forged_cap_in_bundle", "multi_cap", "extra FORGED cap for another subject is ignored", &rvk, NOW, action(b_id, res, R, vec![direct.clone(), forged_other], 1));
    }
    // revocation
    {
        let base = |revs: Vec<RevocationProof>, caps: Vec<CapabilityProof>, actor| {
            let mut a = action(actor, res, R, caps, 1);
            a.revocation_proofs = revs;
            seal(&mut a);
            a
        };
        let a = base(vec![rev(&root, child.proof_hash, 900)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_leaf_root_signed", "revocation", "root-signed revocation of leaf", &rvk, NOW, &a);
        let a = base(vec![rev(&root, parent.proof_hash, 900)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_parent_root_signed", "revocation", "root-signed revocation of intermediate", &rvk, NOW, &a);
        let a = base(vec![rev(&root, h("unrelated"), 900)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_unrelated", "revocation", "revocation targets nothing in bundle", &rvk, NOW, &a);
        let a = base(vec![rev(&evil, child.proof_hash, 900)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_forged_nonroot_sig", "revocation", "valid sig by non-root key: ignored", &rvk, NOW, &a);
        let mut bad = rev(&root, child.proof_hash, 900);
        bad.revoked_at = 901;
        let a = base(vec![bad], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_tampered_revoked_at", "revocation", "revoked_at altered after signing: ignored", &rvk, NOW, &a);
        let a = base(vec![rev(&root, child.proof_hash, NOW + 5000)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_future_dated", "revocation", "revoked_at in the future still revokes (not time-checked)", &rvk, NOW, &a);
        let a = base(vec![rev(&evil, child.proof_hash, 1), rev(&root, child.proof_hash, 2)], vec![parent.clone(), child.clone()], b_id);
        g.emit("revoke_forged_then_real", "revocation", "forged first, real second", &rvk, NOW, &a);
        // revocation of cap belonging to other subject in bundle (not the actor's chain)
        let other = root_cap(&root, h("stranger"), res, R, FAR, 1);
        let a = base(vec![rev(&root, other.proof_hash, 1)], vec![direct.clone(), other], b_id);
        g.emit("revoke_unrelated_bundle_cap", "revocation", "revokes a bundled cap that is not in the actor's chain", &rvk, NOW, &a);
    }
    // consent
    {
        let grantor = key(50);
        // Root-signed authority for the grantor to grant consent over `res` (RIGHT_CONSENT_GRANT, the consent trust anchor).
        let grantor_auth = root_cap(&root, id_of(&grantor), res, R | W | X | RIGHT_CONSENT_GRANT, FAR, 1);
        let mk_a = |cs: Vec<ConsentRecord>, revs: Vec<RevocationProof>, req_consent: bool| {
            let mut a = action(b_id, res, R | W, vec![direct.clone(), grantor_auth.clone()], 1);
            a.requires_consent = req_consent;
            a.consent_proofs = cs;
            a.revocation_proofs = revs;
            seal(&mut a);
            a
        };
        let good = consent(&grantor, b_id, res, R | W, 0, true, 1);
        g.emit("consent_not_required_none", "consent", "requires_consent=false, no consent", &rvk, NOW, &mk_a(vec![], vec![], false));
        g.emit("consent_not_required_junk_ignored", "consent", "requires_consent=false, invalid consent present", &rvk, NOW, &mk_a(vec![consent(&grantor, h("x"), res, R, 0, true, 9)], vec![], false));
        g.emit("consent_required_absent", "consent", "requires_consent=true, none bundled", &rvk, NOW, &mk_a(vec![], vec![], true));
        g.emit("consent_required_valid", "consent", "valid consent", &rvk, NOW, &mk_a(vec![good.clone()], vec![], true));
        g.emit("consent_wrong_grantee", "consent", "consent for another actor", &rvk, NOW, &mk_a(vec![consent(&grantor, h("other"), res, R | W, 0, true, 2)], vec![], true));
        g.emit("consent_wrong_resource", "consent", "consent for other resource", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res2, R | W, 0, true, 3)], vec![], true));
        g.emit("consent_insufficient_rights", "consent", "consent R only, required R|W", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res, R, 0, true, 4)], vec![], true));
        g.emit("consent_superset_rights", "consent", "consent R|W|X covers R|W", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res, R | W | X, 0, true, 5)], vec![], true));
        g.emit("consent_expires_before_now", "consent", "expires_at=999 < now", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res, R | W, 999, true, 6)], vec![], true));
        g.emit("consent_expires_equal_now", "consent", "expires_at==now (boundary)", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res, R | W, 1000, true, 7)], vec![], true));
        g.emit("consent_expires_after_now", "consent", "expires_at=1001", &rvk, NOW, &mk_a(vec![consent(&grantor, b_id, res, R | W, 1001, true, 8)], vec![], true));
        let mut bad_id = good.clone();
        bad_id.consent_id[0] ^= 1;
        g.emit("consent_bad_id", "consent", "consent_id inconsistent", &rvk, NOW, &mk_a(vec![bad_id], vec![], true));
        let mut bad_sig = good.clone();
        bad_sig.signature[0] ^= 1;
        g.emit("consent_bad_sig", "consent", "signature flipped", &rvk, NOW, &mk_a(vec![bad_sig], vec![], true));
        let mut bad_grantor = good.clone();
        bad_grantor.grantor = h("not-the-key");
        g.emit("consent_grantor_identity_mismatch", "consent", "grantor != H(pubkey)", &rvk, NOW, &mk_a(vec![bad_grantor], vec![], true));
        g.emit("consent_revoked_revocable", "consent", "root-revoked revocable consent", &rvk, NOW, &mk_a(vec![good.clone()], vec![rev(&root, good.consent_id, 10)], true));
        let nonrev = consent(&grantor, b_id, res, R | W, 0, false, 11);
        g.emit("consent_revoked_nonrevocable", "consent", "revocation targeting non-revocable consent ignored", &rvk, NOW, &mk_a(vec![nonrev.clone()], vec![rev(&root, nonrev.consent_id, 10)], true));
        g.emit("consent_revocation_forged", "consent", "non-root revocation of consent ignored", &rvk, NOW, &mk_a(vec![good.clone()], vec![rev(&evil, good.consent_id, 10)], true));
        let good2 = consent(&grantor, b_id, res, R | W, 0, true, 12);
        g.emit("consent_one_revoked_one_valid", "consent", "any valid unrevoked consent suffices", &rvk, NOW, &mk_a(vec![good.clone(), good2], vec![rev(&root, good.consent_id, 10)], true));
        // self-grant consent: actor consents to itself
        let self_c = consent(&skb, b_id, res, R | W, 0, true, 13);
        g.emit("consent_self_granted_by_actor", "consent", "grantor == actor is denied even if the actor holds consent authority", &rvk, NOW, &mk_a(vec![self_c], vec![], true));

        // consent trust anchor: who may grant consent
        let anchored = |auth: Vec<CapabilityProof>, c: ConsentRecord| {
            let mut caps = vec![direct.clone()];
            caps.extend(auth);
            let mut a = action(b_id, res, R | W, caps, 1);
            a.requires_consent = true;
            a.consent_proofs = vec![c];
            seal(&mut a);
            a
        };
        let stranger = key(51);
        let sc = || consent(&stranger, b_id, res, R | W, 0, true, 14);
        g.emit("consent_grantor_no_authority", "consent", "valid self-signed consent from a key the root never authorised", &rvk, NOW, &anchored(vec![], sc()));
        g.emit("consent_grantor_authority_wrong_resource", "consent", "authority proof covers a different resource", &rvk, NOW,
            &anchored(vec![root_cap(&root, id_of(&stranger), res2, R | W | RIGHT_CONSENT_GRANT, FAR, 1)], sc()));
        g.emit("consent_grantor_authority_no_grant_right", "consent", "authority proof lacks RIGHT_CONSENT_GRANT", &rvk, NOW,
            &anchored(vec![root_cap(&root, id_of(&stranger), res, R | W | X, FAR, 1)], sc()));
        g.emit("consent_grantor_authority_not_covering_rights", "consent", "consent grants R|W but authority holds only CONSENT_GRANT|R", &rvk, NOW,
            &anchored(vec![root_cap(&root, id_of(&stranger), res, R | RIGHT_CONSENT_GRANT, FAR, 1)], sc()));
        g.emit("consent_grantor_authority_expired", "consent", "authority proof expired (999 < now)", &rvk, NOW,
            &anchored(vec![root_cap(&root, id_of(&stranger), res, R | W | RIGHT_CONSENT_GRANT, 999, 1)], sc()));
        g.emit("consent_grantor_authority_not_rooted", "consent", "authority proof signed by a key that is not the root", &rvk, NOW,
            &anchored(vec![root_cap(&evil, id_of(&stranger), res, R | W | RIGHT_CONSENT_GRANT, FAR, 1)], sc()));
        g.emit("consent_grantor_authority_ok", "consent", "grantor holds root-signed authority over the resource", &rvk, NOW,
            &anchored(vec![root_cap(&root, id_of(&stranger), res, R | W | RIGHT_CONSENT_GRANT, FAR, 1)], sc()));
        // authority obtained through a delegation chain root -> mid -> grantor
        let mid = key(52);
        let mid_cap = root_cap(&root, id_of(&mid), res, R | W | RIGHT_CONSENT_GRANT | D, FAR, 1);
        let delegated_auth = deleg_cap(&mid, &mid_cap, id_of(&stranger), res, R | W | RIGHT_CONSENT_GRANT, FAR, 1);
        g.emit("consent_grantor_authority_via_delegation", "consent", "grantor authority chains root -> mid -> grantor", &rvk, NOW,
            &anchored(vec![mid_cap.clone(), delegated_auth], sc()));
        // consent but cap missing: capability layer still denies
        let mut a = action(b_id, res, R | W, vec![root_cap(&root, h("stranger"), res, R | W, FAR, 1)], 1);
        a.requires_consent = true;
        a.consent_proofs = vec![good.clone()];
        seal(&mut a);
        g.emit("consent_valid_but_no_cap", "consent", "consent cannot substitute for capability", &rvk, NOW, &a);
    }

    // ===== exhaustive rights lattice (attenuation sweep) =====
    // 4 rights bits {R,W,D,X}; parent grant rights P to delegator A, child rights C to B, required = C.
    let bits = [R, W, D, X];
    let mk_rights = |m: u32| -> Rights { bits.iter().enumerate().filter(|(i, _)| m >> i & 1 == 1).fold(0, |acc, (_, b)| acc | b) };
    for pm in 0..16u32 {
        for cm in 0..16u32 {
            let (pr, cr) = (mk_rights(pm), mk_rights(cm));
            let p = root_cap(&root, a_id, res, pr, FAR, 1);
            let c = deleg_cap(&ska, &p, b_id, res, cr, FAR, 1);
            let a = action(b_id, res, cr, vec![p, c], 1);
            g.emit(&format!("sweep_parent{:04b}_child{:04b}", pm, cm), "attenuation_sweep", "parent rights mask x child rights mask, required=child", &rvk, NOW, &a);
        }
    }

    // ===== replay probe: stateless TCB gives same answer for an identical (replayed) action =====
    {
        let a = chain2.clone();
        let gate = CallGate::new(rvk);
        let d1 = gate.execute(&a, NOW);
        let d2 = gate.execute(&a, NOW);
        let v = |d: &Decision| matches!(d, Decision::Permit);
        let mut o = json!({
            "name": "replay_identical_action_twice", "category": "replay",
            "description": "identical sealed action (same nonce) verified twice; TCB keeps no spent-set",
            "root_pubkey": hx(&rvk.to_bytes()), "now": NOW.to_string(), "action": action_json(&a),
            "expected": {"permit": v(&d1), "reason": Value::Null},
        });
        o["expected_second"] = json!({"permit": v(&d2)});
        g.cases.push(o);
    }

    let doc = json!({
        "generator": "tests/differential/rust-gen",
        "note": "u64 values are decimal strings; byte strings are lowercase hex; deterministic seeds (key(n) = [n;32])",
        "now_default": NOW.to_string(),
        "rights_bits": {"READ": 1, "WRITE": 2, "DELEGATE": 4, "EXECUTE": 8, "SPAWN": 16, "NETWORK": 32, "MODEL_INVOKE": 64, "POLICY_MODIFY": 128},
        "max_chain_depth": 16,
        "cases": g.cases,
    });
    std::fs::write(format!("{}/tcb_fixtures.json", out), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("tcb cases: {}", doc["cases"].as_array().unwrap().len());

    // ===== v1 (ownership registry) fixtures for the Go wire-type test =====
    let v1cases = build_v1();
    let n = v1cases.len();
    let doc = json!({"generator": "tests/differential/rust-gen (v1 engine::verify)", "cases": v1cases});
    std::fs::write(format!("{}/v1_fixtures.json", out), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("v1 cases: {}", n);
}

fn strip_go_dropped(v: &mut Value) {
    // Fields present in Rust wire.rs but absent from the Go structs (types.go).
    match v {
        Value::Object(m) => {
            for k in ["trust_domain", "delegation_depth", "trust_domains"] {
                m.remove(k);
            }
            for (_, x) in m.iter_mut() {
                strip_go_dropped(x);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(strip_go_dropped),
        _ => {}
    }
}

fn run_v1(input: &Value) -> Value {
    let reg: OwnershipRegistryWire = serde_json::from_value(input["registry"].clone()).unwrap();
    let act: ActionWire = serde_json::from_value(input["action"].clone()).unwrap();
    let r = v1engine::verify(&reg, &act);
    json!({
        "action_id": r.action_id, "permitted": r.permitted, "violations": r.violations, "warnings": r.warnings,
        "confidence": r.confidence, "requires_human_arbitration": r.requires_human_arbitration, "manipulation_score": r.manipulation_score,
    })
}

fn build_v1() -> Vec<Value> {
    let alice = json!({"name": "alice", "kind": "HUMAN"});
    let bob = json!({"name": "bob", "kind": "HUMAN"});
    let bot = json!({"name": "bot", "kind": "MACHINE"});
    let db = json!({"name": "db", "rtype": "database_table"});
    let claim_rw = json!({"holder": alice, "resource": db, "can_read": true, "can_write": true, "confidence": 1.0});
    let mo = json!({"machine": bot, "owner": alice});
    let mut cases: Vec<(&str, Value)> = vec![];
    let reg = |claims: Vec<Value>, mos: Vec<Value>| json!({"claims": claims, "machine_owners": mos});
    cases.push(("owner_writes", json!({"registry": reg(vec![claim_rw.clone()], vec![]), "action": {"action_id": "a1", "actor": alice, "resources_write": [db]}})));
    cases.push(("non_owner_writes", json!({"registry": reg(vec![claim_rw.clone()], vec![]), "action": {"action_id": "a2", "actor": bob, "resources_write": [db]}})));
    cases.push(("ownerless_machine", json!({"registry": reg(vec![claim_rw.clone()], vec![]), "action": {"action_id": "a3", "actor": bot, "resources_read": [db]}})));
    cases.push(("machine_governs_human", json!({"registry": reg(vec![], vec![mo.clone()]), "action": {"action_id": "a4", "actor": bot, "governs_humans": [alice]}})));
    cases.push(("sovereignty_flag", json!({"registry": reg(vec![claim_rw.clone()], vec![]), "action": {"action_id": "a5", "actor": alice, "resources_read": [db], "bypasses_verifier": true}})));
    cases.push(("read_only_claim_write", json!({"registry": reg(vec![json!({"holder": alice, "resource": db, "can_read": true, "can_write": false})], vec![]), "action": {"action_id": "a6", "actor": alice, "resources_write": [db]}})));
    // serde defaults: can_read defaults to TRUE and confidence to 1.0 when omitted (Go zero-values differ)
    cases.push(("claim_defaults_omitted", json!({"registry": reg(vec![json!({"holder": alice, "resource": db, "can_write": true})], vec![]), "action": {"action_id": "a9", "actor": alice, "resources_read": [db]}})));
    // trust domains: Rust denies a cross-domain read; Go structs drop the domain fields
    let db_fin = json!({"name": "db", "rtype": "database_table", "trust_domain": "finance"});
    let claim_fin = json!({"holder": alice, "resource": db_fin, "can_read": true, "confidence": 1.0});
    cases.push(("cross_domain_read_denied", json!({
        "registry": {"claims": [claim_fin.clone()], "machine_owners": [], "trust_domains": [{"id": "hr", "principals": ["alice"], "cross_domain_grants": []}, {"id": "finance", "principals": [], "cross_domain_grants": []}]},
        "action": {"action_id": "a7", "actor": alice, "trust_domain": "hr", "resources_read": [db_fin]}
    })));
    cases.push(("cross_domain_read_granted", json!({
        "registry": {"claims": [claim_fin], "machine_owners": [], "trust_domains": [{"id": "hr", "principals": ["alice"], "cross_domain_grants": [{"from_domain": "hr", "to_domain": "finance", "allowed_operations": ["read"]}]}]},
        "action": {"action_id": "a8", "actor": alice, "trust_domain": "hr", "resources_read": [db_fin]}
    })));
    cases
        .into_iter()
        .map(|(name, input)| {
            let rust = run_v1(&input);
            let mut dropped = input.clone();
            strip_go_dropped(&mut dropped);
            let rust_dropped = run_v1(&dropped);
            json!({
                "name": name, "input": input, "rust_result": rust,
                "input_after_go_field_drop": dropped, "rust_result_after_go_field_drop": rust_dropped,
            })
        })
        .collect()
}
