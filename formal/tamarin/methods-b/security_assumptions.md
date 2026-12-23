# METHODS-B: security assumptions of the delegation-chain model

Model: `formal/tamarin/methods-b/delegation_chain.spthy`, against `authgate-kernel/src/tcb/{dag,engine,types,consent}.rs` at sluicegate `origin/main` 80b28ed.
Every assumption is marked IRREDUCIBLE (in the owner's ledger: MASTERPIECE-BAR.md), MODEL (an abstraction that over-approximates the adversary, so it is sound for the safety lemmas), or LIMITING (an extra assumption that does not hold in the API as shipped and should be removed, not documented; see findings.md).

## Cryptographic assumptions

| # | Assumption | Where the code relies on it | Kind |
|---|---|---|---|
| A1 | **Ed25519 is EUF-CMA**: without the secret key nobody produces `sig` with `verify(sig, m, pk)` for an `m` the key holder never signed. Symbolic model: `verify(sign(m,k), m, pk(k)) = true` is the only way to make a signature verify. | Every node's signature (dag.rs:96-108); root-signed revocations (engine.rs:133). | IRREDUCIBLE |
| A2 | **Signatures bind the message (strong binding)**: one signature under one key verifies for at most one message. Needed because the content hash does NOT cover the `issuer` field (types.rs:84-95), so `issuer`/`parent_hash` is bound only through the signature. FALSE for small-order public keys under ed25519-dalek's non-strict `verify` (used at dag.rs:98 and :107): the signature (R = identity, S = 0) verifies for every message under the identity point (MB-F4, test `weak_key_signature_verifies_for_every_message_under_non_strict_verify`). The model treats such a key as compromised, so the lemmas still hold, but only for keys that are honest in the A6 sense. | dag.rs parent binding; engine.rs revocation by content hash. | LIMITING (fix: `verify_strict`, or reject `is_weak()` keys) |
| A3 | **SHA-256 is collision-resistant and second-preimage-resistant**. Symbolic model: `h` is a free function (injective, one-way). Needed for subject_id = SHA-256(pubkey) (identity binding), content-hash parent binding (PR #31), RT31-1 leaf identity, and the consent id. | dag.rs:26-34, :114-117, :134. | IRREDUCIBLE |
| A4 | **Unambiguous encodings without domain tags**: capability (121 or 153 bytes), revocation (40 bytes) and consent (193 bytes) signing messages have fixed-width fields and pairwise distinct lengths, so no byte string parses as two message types. Symbolic model: tuples of different shapes whose fields are atomic where the bytes are fixed-width. The same principal key signs capabilities AND consent records; the root key signs grants AND revocations. Lemmas `no_cross_context_consent`, `no_cross_context_revocation` depend on this. Any future variable-length field or new message type signed by the same keys breaks it (PR #21's pilot shows the untagged shared-key attack). | types.rs:65-81, :122-127; consent.rs:68-80. | MODEL (holds for today's layouts; recommend domain tags) |
| A5 | **The root key is never compromised** and is the one passed to `CallGate::new`. | call_gate.rs:11-14. | IRREDUCIBLE (key custody, outside the kernel) |
| A6 | **Honest principal keys are generated freshly and kept secret** until a `Principal_Reveal` (compromise) event. Any non-root key may be revealed at any time; the adversary may also act under keys it generates itself (`pk($x)`), and can request root grants and honest delegations for any subject and rights. | threat model rows "compromised delegator", "impersonating delegator". | MODEL |

## Protocol / environment assumptions

| # | Assumption | Kind |
|---|---|---|
| B1 | **`min_epoch` is the trusted current epoch.** The kernel reads it from `CanonicalAction.min_epoch`, which the untrusted adapter writes and seals with an UNKEYED hash, so anyone who can submit an action can lower it and re-seal. Lemma `revocation_after_epoch_bump` holds only under B1; variant `BROKEN_ADVERSARY_MIN_EPOCH` shows the attack (finding MB-F1). | LIMITING (fix: take min_epoch from the trusted host, e.g. a `CallGate` field or `execute` argument) |
| B2 | **Explicit revocations reach the kernel.** Revocation proofs are bundled by the same untrusted adapter and can simply be omitted. Not modelled as a security property for that reason (MB-F1). | LIMITING |
| B3 | **`now` is trusted** (passed by the `CallGate` caller, call_gate.rs:14). Model: expiries are names retired by a clock rule; adversary-chosen expiries never retire. | IRREDUCIBLE for the kernel (host clock) |
| B4 | **Single-use of actions is enforced outside the kernel.** The kernel is stateless; the same sealed action permits every time (existing test `hardening_tests::same_valid_action_permits_twice`). "Replay across contexts" in this model means re-use of a signature in another message type or another resource, not exact replay of an action (MB-F2). | LIMITING for AT-3.5 as worded in formal/THREAT_MODEL.md |
| B5 | Atomic evaluation: all node checks of one verification are evaluated at one instant (one `now`, one `min_epoch`); the model checks every node's expiry and epoch at the acceptance time. | MODEL (faithful) |

## Abstractions (over-approximations, sound for the safety lemmas)

| # | Abstraction |
|---|---|
| C1 | Rights: the check `(child & !parent) == 0` is a conjunction of independent per-bit checks; the model tracks one generic right bit and the DELEGATE bit (lattice `{XD, XN, 0D, 0N}` with the product order). Non-amplification for one generic bit is non-amplification for every bit. |
| C2 | The 17-node depth limit is not modelled: the model accepts chains of any length (a superset of what the code accepts). |
| C3 | The bundle and the parent choice are adversary-controlled: the parent arrives from the network, so "first match" is replaced by "any match the adversary picks". |
| C4 | Epochs and expiries are fresh names: "older than the current epoch" is "retired by a Bump"; adversary-chosen values are never retired (= future epoch / u64::MAX expiry). |
| C5 | Honest delegators do not validate their own capability before delegating (the verifier must catch everything). |
| C6 | Symbolic (Dolev-Yao) only: no computational reduction, no timing or side channels, no implementation bugs in ed25519-dalek or sha2 (those are the fuzzing and libcrux questions). |
| C7 | The model is of the PROTOCOL; it is related to the Rust code by hand (the field-by-field mapping in the header of the .spthy), not by a machine-checked refinement. The fuzz/proptest oracles test the code against the same properties. |
