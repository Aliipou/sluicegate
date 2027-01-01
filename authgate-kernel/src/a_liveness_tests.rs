//! `validate_chain` must finish: the parent lookup has to move past an entry that is not the parent.
//!
//! Why this is a separate test. If the lookup stops advancing (`i += 1` changed to `i *= 1` in `tcb::dag::find_parent`),
//! every test with a parent at index 1 or later hangs. The test run then ends in a timeout, which says "slow", not
//! "wrong". Here a hang is a failure with a message, within `LIMIT`.
//!
//! libtest starts tests in name order. This module sorts first in the crate, so the test is already running when the
//! first hanging test would take a worker thread. Verus covers every input (`decreases all_proofs@.len() - i` in
//! `find_parent`; planted bug `find-parent-no-progress` in verus-dag.yml).

use std::io::Write;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::tcb::dag::validate_chain;
use crate::tcb::types::{CapabilityProof, IssuerRef, RIGHT_DELEGATE, RIGHT_READ};

/// The chain below has two signatures to check; the limit only has to exceed scheduling noise, and stay well under the
/// 300 s per-mutant timeout of mutants.yml.
const LIMIT: Duration = Duration::from_secs(30);
const NOW: u64 = 1_000;

fn id(sk: &SigningKey) -> [u8; 32] {
    Sha256::digest(sk.verifying_key().to_bytes()).into()
}

fn proof(
    signer: &SigningKey,
    issuer: IssuerRef,
    subject_id: [u8; 32],
    rights: u64,
) -> CapabilityProof {
    let mut p = CapabilityProof {
        proof_hash: [0u8; 32],
        subject_id,
        resource_hash: [2u8; 32],
        rights,
        expiry: u64::MAX,
        epoch: 1,
        issuer,
        signature: [0u8; 64],
        issuer_pubkey: signer.verifying_key().to_bytes(),
    };
    p.signature = signer.sign(&p.signing_message()).to_bytes();
    p.proof_hash = Sha256::digest(p.to_canonical_bytes()).into();
    p
}

#[test]
fn parent_lookup_moves_past_entries_that_are_not_the_parent() {
    let root = SigningKey::from_bytes(&[1u8; 32]);
    let delegator = SigningKey::from_bytes(&[2u8; 32]);
    let unrelated = proof(&root, IssuerRef::Root, [7u8; 32], RIGHT_READ);
    let parent = proof(
        &root,
        IssuerRef::Root,
        id(&delegator),
        RIGHT_READ | RIGHT_DELEGATE,
    );
    let leaf = proof(
        &delegator,
        IssuerRef::Delegated {
            parent_hash: parent.proof_hash,
        },
        [9u8; 32],
        RIGHT_READ,
    );
    // The parent is not first, so the lookup must advance at least once to find it.
    let bundle = vec![unrelated, parent, leaf.clone()];
    let root_key = root.verifying_key();

    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(validate_chain(&leaf, &bundle, &root_key, 1, NOW).is_ok());
    });
    match rx.recv_timeout(LIMIT) {
        Ok(accepted) => assert!(accepted, "an honest two-node chain was refused"),
        Err(RecvTimeoutError::Disconnected) => panic!("validate_chain panicked"),
        Err(RecvTimeoutError::Timeout) => {
            // A stuck thread cannot be stopped, and later tests would get stuck the same way, so a plain panic would
            // leave the test process hanging. End the process as failed. Written to stderr directly because libtest
            // discards captured output on exit.
            let _ = writeln!(
                std::io::stderr(),
                "FAILED: validate_chain did not return within {LIMIT:?}: the parent lookup does not advance"
            );
            std::process::exit(101);
        }
    }
}
