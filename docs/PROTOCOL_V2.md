# Sluicegate protocol version 2 (owner decision D2, 2026-12-25)

Protocol v2 changes three things in the v2 TCB (`authgate-kernel/src/tcb/`). It is a breaking change: v1 tokens,
signatures, consents, revocations and actions are refused, not converted.

## What changed

| # | Change | Why | Where |
|---|---|---|---|
| a | `CallGate` takes the minimum epoch and the revocation list ONLY from a host-owned `TrustedState`. `CanonicalAction` no longer has `min_epoch` or `revocation_proofs`. | MB-F1: the adapter builds and seals the action with an unkeyed SHA-256, so it could pick a low `min_epoch` and leave revocations out, then re-seal. | `call_gate.rs` (`TrustedState`, `CallGate::new(root_key, state)`, `state_mut`, `revoke`), `engine.rs`, `types.rs` |
| b | The capability content hash (`to_canonical_bytes`, `dag::content_hash`, `proof_hash`) covers the issuer (`Root` / `Delegated{parent_hash}`). | SER-1 / MB-F3: the identity used for parent lookup and revocation did not bind the issuer field. | `types.rs` |
| c | Every signed message and hash preimage starts with `version (1 byte) ‖ tag (16 bytes)`; one distinct tag per message type. | MB-F6: message types were told apart only by their field lengths. | `types.rs` (`TAG_*`, `preamble`), `consent.rs` |
| - | `PROTOCOL_VERSION = 2`: a `version` field on `CapabilityProof`, `RevocationProof`, `ConsentRecord`, `CanonicalAction`; it is the first signed / hashed byte. Anything else is denied with `DENY_VERSION` ("unsupported protocol version (v2 required; see docs/PROTOCOL_V2.md)") before any other check. | Old objects fail with a clear reason, not as a generic signature failure. | `engine.rs` Layer 0, `TrustedState::add_revocation` |

Tags (16 bytes each, pairwise distinct): `SG2/cap.signing.`, `SG2/cap.content.`, `SG2/rev.signing.`,
`SG2/rev.content.`, `SG2/cns.signing.`, `SG2/cns.content.`, `SG2/cns.idhash..`, `SG2/act.binding.`.

## Migration

1. **Host.** Build one `CallGate` per trust anchor and keep it on the host side:
   `CallGate::new(root_key, TrustedState::new(current_epoch))`. Raise the epoch with
   `gate.state_mut().raise_min_epoch(e)` (monotone: a lower value is ignored). Add revocations with
   `gate.revoke(rev)`; it accepts only v2 revocations signed by the gate's root key. Give adapters `&CallGate`
   (they can call `execute`, nothing else).
2. **Adapters.** Stop setting `min_epoch` and `revocation_proofs` on `CanonicalAction` (the fields are gone).
   Set `version: PROTOCOL_VERSION` and re-seal with `compute_hash()`.
3. **Issuers.** Re-issue every capability, consent and revocation with `version: PROTOCOL_VERSION`, signing the v2
   `signing_message()` and recomputing `proof_hash` / `consent_id` (both changed). A v1 token is refused with
   `DENY_VERSION`; a v1 signature relabelled as version 2 fails signature verification.
4. **Sandbox.** `SandboxedExecutor::new(root_key, state)` takes the `TrustedState` too.

There is no dual-stack mode: a v1 object is never accepted after the upgrade.

## What the type system does and does not give

`execute(&self, action, now)` has no state argument and the action has no epoch or revocation field, so code that
can only build actions and call `execute` on the host's gate cannot lower the epoch or drop a revocation. The
`TrustedState` fields are private; only `&mut` methods change them, and only monotonically. What Rust cannot stop:
an adapter that builds its OWN `CallGate` (the root key is public) and acts on that gate's decisions. That is the
deployment boundary: the effect executor must act only on decisions from the host's gate. It is an assumption, as
before; v2 removes the in-band channel, not this one.

## Evidence

- Tests: `authgate-kernel/src/tcb/protocol_v2_tests.rs` (MB-F1, issuer hash, tags, version rejection).
- Mutants: `scripts/protocol_v2_mutants.py` (`drop_domain_tag`, `adapter_min_epoch`, `omit_issuer`,
  `no_version_check`), each must fail at least one test.
- TLA+: `formal/AuthGateV3.tla` takes the epoch from host state; `MC_AuthGateV3_broken_adapter_epoch.cfg` (the v1
  rule) must violate `EpochSafety`.
- Lean (`formal/lean4/Authgate`): `CanonicalAction` lost `minEpoch` / `revocations`; `TrustedState` holds them.
- Verus / Aeneas / RefinedRust proofs of `validate_chain` treat the signed bytes and the content hash as
  uninterpreted crypto, so their statements do not depend on the byte format; see status/PROTOCOL_V2.md.
