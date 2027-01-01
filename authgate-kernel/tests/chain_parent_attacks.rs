//! Forged and reinterpreted parents, through the public entry point `CallGate::execute`.
//!
//! `dag_parent_binding.rs` covers the relabelled parent and the shadowed parent next to the leaf. This file adds the
//! variants around them: a field of the parent changed after signing, a relabelled entry further up the chain, and
//! parent content changed together with its id.
//!
//! The tests check the verdict, not the deny reason: which check refuses first is not part of the claim.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use authgate_kernel::tcb::call_gate::CallGate;
use authgate_kernel::tcb::types::{
    CanonicalAction, CapabilityProof, Decision, IssuerRef, RIGHT_DELEGATE, RIGHT_READ, RIGHT_WRITE,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const RESOURCE: [u8; 32] = [0x02; 32];
const NOW: u64 = 1_000_000;
const ACTOR: [u8; 32] = [0x09; 32];

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn id(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn under(parent: &CapabilityProof) -> IssuerRef {
    IssuerRef::Delegated {
        parent_hash: parent.proof_hash,
    }
}

/// Makes the stored id the content hash again after a change.
fn rehash(mut p: CapabilityProof) -> CapabilityProof {
    p.proof_hash = [0u8; 32];
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

fn cap(
    signer: &SigningKey,
    issuer: IssuerRef,
    subject_id: [u8; 32],
    rights: u64,
) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id,
        resource_hash: RESOURCE,
        rights,
        expiry: u64::MAX,
        epoch: 1,
        issuer,
        signature: [0u8; 64],
        issuer_pubkey: signer.verifying_key().to_bytes(),
    };
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    rehash(p)
}

fn run(root: &SigningKey, actor: [u8; 32], required: u64, caps: Vec<CapabilityProof>) -> Decision {
    let mut a = CanonicalAction {
        actor_id: actor,
        resource_hash: RESOURCE,
        required_rights: required,
        capability_proofs: caps,
        revocation_proofs: vec![],
        nonce: [7u8; 16],
        timestamp: NOW,
        min_epoch: 1,
        requires_consent: false,
        consent_proofs: vec![],
        binding_hash: [0u8; 32],
    };
    a.binding_hash = a.compute_hash();
    CallGate::new(root.verifying_key()).execute(&a, NOW)
}

fn assert_denied(d: &Decision, attack: &str) {
    assert!(!d.is_permit(), "{attack}: permitted");
}

/// The attacker signs its own grant and calls it a root grant.
#[test]
fn self_signed_proof_marked_as_root_grant_is_refused() {
    let (root, attacker) = (key(1), key(2));
    let fake = cap(
        &attacker,
        IssuerRef::Root,
        id(&attacker),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    let leaf = cap(&attacker, under(&fake), ACTOR, RIGHT_WRITE);
    assert_denied(
        &run(&root, ACTOR, RIGHT_WRITE, vec![fake.clone(), leaf]),
        "fake root grant as parent",
    );
    assert_denied(
        &run(&root, id(&attacker), RIGHT_WRITE, vec![fake]),
        "fake root grant as leaf",
    );
}

/// A delegated proof is turned into a "root grant" after signing, to cut off the real chain above it.
/// The middle proof claims WRITE, which its real parent does not hold.
#[test]
fn delegated_parent_reinterpreted_as_root_grant_is_refused() {
    let (root, d, e) = (key(1), key(2), key(3));
    let grant = cap(&root, IssuerRef::Root, id(&d), RIGHT_READ | RIGHT_DELEGATE);
    let middle = cap(
        &d,
        under(&grant),
        id(&e),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    let leaf = cap(&e, under(&middle), ACTOR, RIGHT_WRITE);
    // The honest reading is refused too, because `middle` exceeds `grant`.
    assert_denied(
        &run(
            &root,
            ACTOR,
            RIGHT_WRITE,
            vec![grant, middle.clone(), leaf.clone()],
        ),
        "excess rights",
    );

    let as_root = rehash(CapabilityProof {
        issuer: IssuerRef::Root,
        ..middle
    });
    assert_denied(
        &run(&root, ACTOR, RIGHT_WRITE, vec![as_root, leaf]),
        "delegated proof read as root grant",
    );
}

/// A middle proof signed under a READ grant is pointed at a stronger grant of the same delegator afterwards.
#[test]
fn parent_repointed_to_a_stronger_grant_is_refused() {
    let (root, d, e) = (key(1), key(2), key(3));
    let weak = cap(&root, IssuerRef::Root, id(&d), RIGHT_READ | RIGHT_DELEGATE);
    let strong = cap(
        &root,
        IssuerRef::Root,
        id(&d),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE;
    let middle = cap(&d, under(&weak), id(&e), rights);
    let leaf = cap(&e, under(&middle), ACTOR, RIGHT_WRITE);
    let repointed = rehash(CapabilityProof {
        issuer: under(&strong),
        ..middle
    });
    assert_denied(
        &run(
            &root,
            ACTOR,
            RIGHT_WRITE,
            vec![weak, strong.clone(), repointed, leaf],
        ),
        "middle proof pointed at another grant",
    );

    // Control: the same shape, honestly signed under the strong grant, is permitted.
    let honest = cap(&d, under(&strong), id(&e), rights);
    let leaf = cap(&e, under(&honest), ACTOR, RIGHT_WRITE);
    assert_eq!(
        run(&root, ACTOR, RIGHT_WRITE, vec![strong, honest, leaf]),
        Decision::Permit
    );
}

/// An altered copy of the genuine parent stands in front of it. It must not add authority.
#[test]
fn altered_copy_in_front_of_the_parent_adds_no_authority() {
    let (root, d) = (key(1), key(2));
    let grant = cap(&root, IssuerRef::Root, id(&d), RIGHT_READ | RIGHT_DELEGATE);
    let strong = cap(
        &root,
        IssuerRef::Root,
        id(&d),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    let copy = rehash(CapabilityProof {
        issuer: under(&strong),
        ..grant.clone()
    });
    let greedy = cap(&d, under(&grant), ACTOR, RIGHT_WRITE);
    assert_denied(
        &run(
            &root,
            ACTOR,
            RIGHT_WRITE,
            vec![copy.clone(), grant.clone(), strong, greedy],
        ),
        "altered copy in front of the parent",
    );

    // Control: behind the genuine parent the copy changes nothing for an honest READ child.
    let honest = cap(&d, under(&grant), ACTOR, RIGHT_READ);
    assert_eq!(
        run(&root, ACTOR, RIGHT_READ, vec![grant, copy, honest]),
        Decision::Permit
    );
}

/// The relabelled entry replaces the GRANDPARENT, not the direct parent of the leaf.
#[test]
fn relabelled_grandparent_is_refused() {
    let (root, d, e) = (key(1), key(2), key(3));
    let weak = cap(&root, IssuerRef::Root, id(&d), RIGHT_READ | RIGHT_DELEGATE);
    let mut strong = cap(
        &root,
        IssuerRef::Root,
        id(&d),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    strong.proof_hash = weak.proof_hash;
    let middle = cap(
        &d,
        under(&weak),
        id(&e),
        RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
    );
    let leaf = cap(&e, under(&middle), ACTOR, RIGHT_WRITE);
    assert_denied(
        &run(
            &root,
            ACTOR,
            RIGHT_WRITE,
            vec![strong.clone(), middle.clone(), leaf.clone()],
        ),
        "relabelled grandparent alone",
    );
    assert_denied(
        &run(&root, ACTOR, RIGHT_WRITE, vec![strong, weak, middle, leaf]),
        "relabelled grandparent in front of the genuine one",
    );
}

/// The parent's rights are raised and its id is recomputed, so the entry is consistent with itself but is no longer the
/// one the child signed for.
#[test]
fn parent_with_raised_rights_and_a_fresh_id_is_refused() {
    let (root, d) = (key(1), key(2));
    let grant = cap(&root, IssuerRef::Root, id(&d), RIGHT_READ | RIGHT_DELEGATE);
    let raised = rehash(CapabilityProof {
        rights: RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE,
        ..grant.clone()
    });
    let leaf = cap(&d, under(&grant), ACTOR, RIGHT_WRITE);
    assert_denied(
        &run(&root, ACTOR, RIGHT_WRITE, vec![raised.clone(), leaf]),
        "raised parent, old commitment",
    );
    let leaf = cap(&d, under(&raised), ACTOR, RIGHT_WRITE);
    assert_denied(
        &run(&root, ACTOR, RIGHT_WRITE, vec![raised, leaf]),
        "raised parent, new commitment",
    );
}
