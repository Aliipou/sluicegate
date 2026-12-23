//! METHODS-B (SG-A06 / ADV-P01): invariant-driven properties for `validate_chain` and `CallGate::execute`.
//!
//! Same generator and oracles as the cargo-fuzz targets (verif/methods-b/fuzz), included verbatim from
//! verif/methods-b/oracle/chain_oracle.rs, so a fuzz finding replays here and these properties run in
//! every normal `cargo test`. Oracles: INVARIANT (accepted => independently re-derived, parent-bound,
//! attenuating, unexpired, unrevoked chain), DIFFERENTIAL (kernel == independent reference), MUTATION
//! (one byte flipped in any signed field => Deny). See verif/methods-b/findings.md.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../verif/methods-b/oracle/chain_oracle.rs"]
mod chain_oracle;

use chain_oracle::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use proptest::prelude::*;

/// Every seed (one per existing hand-written regression scenario) decodes to the verdict the original
/// test asserts, passes all three oracles, and matches the committed corpus file byte for byte.
#[test]
fn seeds_reproduce_the_existing_regression_verdicts() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../verif/methods-b/fuzz/seeds");
    let write = std::env::var_os("METHODS_B_WRITE_SEEDS").is_some();
    for (name, src, bytes, chain_ok, permit) in seeds() {
        let c = check_chain(&bytes).unwrap_or_else(|e| panic!("seed {name} ({src}): {e}"));
        let v = check_verify(&bytes).unwrap_or_else(|e| panic!("seed {name} ({src}): {e}"));
        assert_eq!(c.chain_accepted, chain_ok, "seed {name} ({src}): validate_chain verdict");
        assert_eq!(v.verify_permitted, permit, "seed {name} ({src}): CallGate verdict");
        let f = dir.join(name);
        if write {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&f, &bytes).unwrap();
        } else {
            let on_disk = std::fs::read(&f).unwrap_or_else(|e| panic!("seed file {}: {e}", f.display()));
            assert_eq!(on_disk, bytes, "committed seed {name} is stale; regenerate with METHODS_B_WRITE_SEEDS=1");
        }
    }
}

/// Exhaustive MUTATION oracle on a 3-node honest chain: every byte of every signed field of every node,
/// and every signature byte, with the stored id kept (mode 0) and with the attacker recomputing ids and
/// re-signing all descendants (mode 2). Each one must be refused by validate_chain.
#[test]
fn every_single_byte_mutation_of_a_signed_field_is_denied() {
    let base = SeedSpec {
        hdr: 2,
        holders: vec![0, 0, 0],
        nodes: vec![(0x0B, 0), (0x09, 0), (0x01, 0x81)],
        ops: vec![],
        req: (1, 0),
        mutation: [0; 5],
    };
    let s = build(&base.encode());
    let root_vk = VerifyingKey::from_bytes(&s.root_pk).unwrap();
    assert!(validate_chain_ok(&s.pristine, &root_vk), "control: pristine chain must be accepted");
    let widths: [(u8, u16); 9] = [(0, 32), (1, 32), (2, 8), (3, 8), (4, 8), (5, 1), (6, 32), (7, 32), (8, 64)];
    let mut checked = 0u32;
    for node in 0..3u8 {
        for (field, width) in widths {
            for byte in 0..width {
                for mode in [0u8, 2] {
                    let ms = MutSpec { node, field, byte: byte as u8, mask: 0x01, mode };
                    let v = mutated_chain(&s, ms);
                    assert!(!validate_chain_ok(&v, &root_vk), "mutation {ms:?} was accepted");
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 3 * 217 * 2);
}

fn validate_chain_ok(v: &[authgate_kernel::tcb::types::CapabilityProof], vk: &VerifyingKey) -> bool {
    authgate_kernel::tcb::dag::validate_chain(v.last().unwrap(), v, vk, EPOCH, NOW).is_ok()
}

/// MB-F4 characterisation: ed25519-dalek's non-strict `verify` (used by dag.rs) accepts the all-message
/// signature under a small-order key, while `verify_strict` refuses it. Not an amplification (the
/// INVARIANT oracle still holds for such chains, see seed weak_holder_key): a weak key behaves exactly
/// like a published secret key. Recorded so a switch to verify_strict is a visible, tested change.
#[test]
fn weak_key_signature_verifies_for_every_message_under_non_strict_verify() {
    let vk = VerifyingKey::from_bytes(&WEAK_PK).unwrap();
    let sig = Signature::from_bytes(&WEAK_SIG);
    assert!(vk.is_weak());
    for m in [&b""[..], b"capability", &[0xFF; 153]] {
        assert!(vk.verify(m, &sig).is_ok());
        assert!(vk.verify_strict(m, &sig).is_err());
    }
}

/// MB-F1 characterisation: `min_epoch` comes from the action, which the untrusted adapter writes and
/// seals with an UNKEYED hash. A capability from a retired epoch is permitted again simply by sealing
/// the action with an old `min_epoch`: epoch revocation is only as strong as whoever builds the action.
/// (Tamarin variant BROKEN_ADVERSARY_MIN_EPOCH is the symbolic counterpart.)
#[test]
fn mb_f1_action_author_chooses_min_epoch() {
    use authgate_kernel::tcb::call_gate::CallGate;
    let s = build(&SeedSpec { hdr: 1, holders: vec![0, 0], nodes: vec![(1, 0), (1, 0x81)], ops: vec![], req: (1, 0), mutation: [0; 5] }.encode());
    let leaf = s.pristine.last().unwrap();
    let gate = CallGate::new(VerifyingKey::from_bytes(&s.root_pk).unwrap());
    // The host has bumped the epoch past EPOCH: an honest adapter asks for EPOCH + 1 and is denied ...
    let honest = seal_action(leaf.subject_id, RES, 1, s.pristine.clone(), vec![], EPOCH + 1);
    assert!(!gate.execute(&honest, NOW).is_permit());
    // ... but the same proofs sealed with the old min_epoch are permitted: nothing binds it to the host.
    let stale = seal_action(leaf.subject_id, RES, 1, s.pristine.clone(), vec![], EPOCH);
    assert!(gate.execute(&stale, NOW).is_permit());
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("METHODS_B_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(96),
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// INVARIANT + DIFFERENTIAL + MUTATION at chain level over arbitrary adversarial scenarios.
    #[test]
    fn prop_chain_oracles_hold(data in proptest::collection::vec(any::<u8>(), 0..160)) {
        if let Err(e) = check_chain(&data) { prop_assert!(false, "{} (input {:02x?})", e, data); }
    }

    /// INVARIANT + DIFFERENTIAL + MUTATION through the public gate (revocations, actor, required rights).
    #[test]
    fn prop_verify_oracles_hold(data in proptest::collection::vec(any::<u8>(), 0..160)) {
        if let Err(e) = check_verify(&data) { prop_assert!(false, "{} (input {:02x?})", e, data); }
    }

    /// Dense adversarial cases: a clean chain (1-5 nodes, or 15-18 around the depth limit) with at most
    /// ONE node defect and up to two adversarial operations, through every oracle at both levels.
    #[test]
    fn prop_single_defect_oracles_hold(
        n_sel in 0usize..9,
        rights in proptest::collection::vec(any::<u8>(), 18),
        defect_node in any::<u8>(), defect in 0u8..9,
        ops in proptest::collection::vec((0u8..13, any::<u8>(), any::<u8>(), any::<u8>()), 0..=2),
        req in any::<u8>(), mutation in any::<[u8; 5]>(),
    ) {
        let n = [1usize, 2, 3, 4, 5, 15, 16, 17, 18][n_sel];
        let hdr = if n <= 5 { (n - 1) as u8 } else { 0x80 | (n - 15) as u8 };
        let d = defect_node as usize % n;
        let spec = SeedSpec {
            hdr,
            holders: vec![0; n],
            nodes: (0..n).map(|i| (rights[i], if i == d && defect < 8 { 0x80 | defect } else { 0 })).collect(),
            ops,
            req: (req, 0),
            mutation,
        };
        let bytes = spec.encode();
        if let Err(e) = check_chain(&bytes) { prop_assert!(false, "{} (input {:02x?})", e, bytes); }
        if let Err(e) = check_verify(&bytes) { prop_assert!(false, "{} (input {:02x?})", e, bytes); }
    }

    /// MUTATION on honest accepted chains only (dense: the scenario is forced to be accepted).
    #[test]
    fn prop_signed_field_mutation_denied(
        n in 1u8..=5,
        rights in proptest::collection::vec(any::<u8>(), 5),
        node in any::<u8>(), field in 0u8..9, byte in any::<u8>(), mask in 1u8..=255, mode in 0u8..3,
    ) {
        let spec = SeedSpec {
            hdr: n - 1,
            holders: vec![0; n as usize],
            nodes: (0..n as usize).map(|i| (rights[i], 0)).collect(),
            ops: vec![],
            req: (0, 0),
            mutation: [node, field, byte, mask, mode],
        };
        let bytes = spec.encode();
        let c = check_chain(&bytes);
        prop_assert!(c.is_ok(), "{:?}", c.err());
        prop_assert!(c.unwrap().mutation_checked, "honest chain was not accepted, mutation not exercised");
        let v = check_verify(&bytes);
        prop_assert!(v.is_ok(), "{:?}", v.err());
        prop_assert!(v.unwrap().mutation_checked);
    }
}
