//! RT31-1 follow-up: every hash used as an identity is derived from content, never trusted as stored.
//!
//! - leaf `proof_hash`: refused when it does not equal the content hash, revoked or not;
//! - consent `consent_id`: a relabelled consent cannot dodge its revocation;
//! - delegation depth: at most 16 delegations (17 nodes) are accepted, 18 nodes are refused.
//!
//! All tests go through the public `CallGate::execute` entry point.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use authgate_kernel::tcb::call_gate::{CallGate, TrustedState};
use authgate_kernel::tcb::consent::ConsentRecord;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof, RIGHT_CONSENT_GRANT, RIGHT_DELEGATE,
    RIGHT_READ,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};


/// Protocol v2 (D2): revocations and the min epoch live in the host's `TrustedState`, not in the action. This test
/// file was written against v1 (`action(.., revs)`); `Req` carries the revocations and `Gate::execute` installs them
/// into a fresh host-side `CallGate` (min epoch 1) before verifying, so every assertion below is unchanged.
struct Req {
    action: CanonicalAction,
    revs: Vec<RevocationProof>,
}
struct Gate(ed25519_dalek::VerifyingKey);
impl Gate {
    fn execute(&self, req: &Req, now: u64) -> authgate_kernel::tcb::types::Decision {
        let mut g = CallGate::new(self.0, TrustedState::new(1));
        for r in &req.revs {
            let _ = g.revoke(r.clone()); // a forged revocation is refused here, as the v1 kernel ignored it
        }
        g.execute(&req.action, now)
    }
}

const RESOURCE: [u8; 32] = [0x02; 32];
const NOW: u64 = 1_000_000;
const ACTOR: [u8; 32] = [0x55; 32];

fn key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

fn sid(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn seal(mut p: CapabilityProof, signer: &SigningKey) -> CapabilityProof {
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn cap(signer: &SigningKey, issuer: IssuerRef, subject: [u8; 32], rights: u64) -> CapabilityProof {
    seal(
        CapabilityProof {
            version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
            sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
            proof_hash: [0u8; 32],
            subject_id: subject,
            resource_hash: RESOURCE,
            rights,
            expiry: u64::MAX,
            epoch: 1,
            issuer,
            signature: [0u8; 64],
            issuer_pubkey: signer.verifying_key().to_bytes(),
        },
        signer,
    )
}

fn revocation(root: &SigningKey, target: [u8; 32]) -> RevocationProof {
    let mut r = RevocationProof {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
        target_proof_hash: target,
        revoked_at: NOW - 1,
        signature: [0u8; 64],
    };
    r.signature = root.sign(&r.signing_message()).to_bytes();
    r
}

fn action(
    caps: Vec<CapabilityProof>,
    revs: Vec<RevocationProof>,
    consents: Vec<ConsentRecord>,
) -> Req {
    let mut a = CanonicalAction {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        actor_id: ACTOR,
        resource_hash: RESOURCE,
        required_rights: RIGHT_READ,
        capability_proofs: caps,
        nonce: [7u8; 16],
        timestamp: NOW,
        requires_consent: !consents.is_empty(),
        consent_proofs: consents,
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    Req { action: a, revs }
}

fn deny_reason(d: &Decision) -> &'static str {
    match d {
        Decision::Deny { reason } => reason,
        Decision::Permit => "PERMIT",
    }
}

#[test]
fn control_honest_leaf_permitted_and_honest_revocation_denies() {
    let root = key();
    let gate = Gate(root.verifying_key());
    let leaf = cap(&root, IssuerRef::Root, ACTOR, RIGHT_READ);
    assert!(gate
        .execute(&action(vec![leaf.clone()], vec![], vec![]), NOW)
        .is_permit());
    let rev = revocation(&root, leaf.proof_hash);
    let d = gate.execute(&action(vec![leaf], vec![rev], vec![]), NOW);
    assert_eq!(deny_reason(&d), "capability has been explicitly revoked");
}

#[test]
fn leaf_with_tampered_proof_hash_is_refused_even_if_not_revoked() {
    let root = key();
    let gate = Gate(root.verifying_key());
    let mut leaf = cap(&root, IssuerRef::Root, ACTOR, RIGHT_READ);
    leaf.proof_hash = [0xEE; 32];
    let d = gate.execute(&action(vec![leaf], vec![], vec![]), NOW);
    assert_eq!(
        deny_reason(&d),
        "leaf proof_hash does not match its content"
    );
}

#[test]
fn delegated_leaf_with_tampered_proof_hash_is_refused() {
    let root = key();
    let delegator = key();
    let gate = Gate(root.verifying_key());
    let parent = cap(
        &root,
        IssuerRef::Root,
        sid(&delegator),
        RIGHT_READ | RIGHT_DELEGATE,
    );
    let mut leaf = cap(
        &delegator,
        IssuerRef::Delegated {
            parent_hash: parent.proof_hash,
        },
        ACTOR,
        RIGHT_READ,
    );
    assert!(gate
        .execute(
            &action(vec![leaf.clone(), parent.clone()], vec![], vec![]),
            NOW
        )
        .is_permit());
    leaf.proof_hash = [0xEE; 32];
    let d = gate.execute(&action(vec![leaf, parent], vec![], vec![]), NOW);
    assert_eq!(
        deny_reason(&d),
        "leaf proof_hash does not match its content"
    );
}

fn consent(grantor: &SigningKey) -> ConsentRecord {
    let mut c = ConsentRecord {
        version: authgate_kernel::tcb::types::PROTOCOL_VERSION,
        sig_alg: authgate_kernel::tcb::types::SIG_ALG_ED25519,
        grantor: sid(grantor),
        grantee: ACTOR,
        resource_hash: RESOURCE,
        rights: RIGHT_READ,
        expires_at: 0,
        revocable: true,
        nonce: [9u8; 16],
        consent_id: [0u8; 32],
        signature: [0u8; 64],
        grantor_pubkey: grantor.verifying_key().to_bytes(),
    };
    c.consent_id = c.compute_consent_id();
    c.signature = grantor.sign(&c.signing_message()).to_bytes();
    c
}

#[test]
fn consent_control_honest_consent_permitted_and_revocation_denies() {
    let root = key();
    let grantor = key();
    let gate = Gate(root.verifying_key());
    let leaf = cap(&root, IssuerRef::Root, ACTOR, RIGHT_READ);
    // D-29: the grantor must hold root-chained RIGHT_CONSENT_GRANT authority over the resource.
    let auth = cap(&root, IssuerRef::Root, sid(&grantor), RIGHT_READ | RIGHT_CONSENT_GRANT);
    let c = consent(&grantor);
    assert!(gate
        .execute(&action(vec![leaf.clone(), auth.clone()], vec![], vec![c.clone()]), NOW)
        .is_permit());
    let rev = revocation(&root, c.consent_id);
    let d = gate.execute(&action(vec![leaf, auth], vec![rev], vec![c]), NOW);
    assert!(!d.is_permit(), "revoked consent permitted: {d:?}");
}

#[test]
fn revoked_consent_with_relabelled_consent_id_stays_denied() {
    let root = key();
    let grantor = key();
    let gate = Gate(root.verifying_key());
    let leaf = cap(&root, IssuerRef::Root, ACTOR, RIGHT_READ);
    // D-29: keep the grantor authorised, so the denials below come from the revocation, not the anchor.
    let auth = cap(&root, IssuerRef::Root, sid(&grantor), RIGHT_READ | RIGHT_CONSENT_GRANT);
    let c = consent(&grantor);
    let rev = revocation(&root, c.consent_id);

    // Relabel only (signature now stale) ...
    let mut relabelled = c.clone();
    relabelled.consent_id = [0xEE; 32];
    let d = gate.execute(
        &action(vec![leaf.clone(), auth.clone()], vec![rev.clone()], vec![relabelled]),
        NOW,
    );
    assert!(
        !d.is_permit(),
        "relabelled revoked consent permitted: {d:?}"
    );

    // ... and relabel with a signature that does cover the new label (grantor-signed): the id is
    // still recomputed from content, so the forged label is refused.
    let mut resigned = c.clone();
    resigned.consent_id = [0xEE; 32];
    resigned.signature = grantor.sign(&resigned.signing_message()).to_bytes();
    let d = gate.execute(&action(vec![leaf, auth], vec![rev], vec![resigned]), NOW);
    assert!(
        !d.is_permit(),
        "re-signed relabelled revoked consent permitted: {d:?}"
    );
}

/// Root grant plus `delegations` delegated nodes, leaf (last) issued to ACTOR.
fn chain(root: &SigningKey, delegations: usize) -> Vec<CapabilityProof> {
    let keys: Vec<SigningKey> = (0..delegations).map(|_| key()).collect();
    let subject_of = |i: usize| keys.get(i).map_or(ACTOR, sid);
    let rights = RIGHT_READ | RIGHT_DELEGATE;
    let mut nodes = vec![cap(root, IssuerRef::Root, subject_of(0), rights)];
    for (i, k) in keys.iter().enumerate() {
        let parent_hash = nodes.last().unwrap().proof_hash;
        nodes.push(cap(
            k,
            IssuerRef::Delegated { parent_hash },
            subject_of(i + 1),
            rights,
        ));
    }
    nodes.reverse(); // leaf first
    nodes
}

#[test]
fn depth_boundary_17_nodes_accepted_18_refused() {
    let root = key();
    let gate = Gate(root.verifying_key());

    let ok = chain(&root, 16);
    assert_eq!(ok.len(), 17);
    let d = gate.execute(&action(ok, vec![], vec![]), NOW);
    assert!(
        d.is_permit(),
        "17-node chain (16 delegations) refused: {d:?}"
    );

    let too_deep = chain(&root, 17);
    assert_eq!(too_deep.len(), 18);
    let d = gate.execute(&action(too_deep, vec![], vec![]), NOW);
    assert_eq!(deny_reason(&d), "delegation chain depth limit exceeded");
}
