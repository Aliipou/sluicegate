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

### Folded in on 2026-12-29 (lead decisions D-03, D-27; SG-3)

- **D-03: expiry is exclusive.** A capability or consent is valid iff `now < expiry` (`expires_at == 0` on a consent still
  means "never"). It used to be `now <= expiry`.
  - Changed in `engine.rs`, `dag.rs` and `consent.rs`, and the same in the Verus spec (`node_fresh`), the Lean models
    (`FreedomKernel.Chain/ChainBundle`, `Authgate.Invariants`), the Aeneas refinement, the RefinedRust spec (`Chain.v`)
    and the TLA+ specs.
  - Unit: v2 timestamps (`expiry`, `expires_at`, `revoked_at`, `now`) are **unsigned milliseconds since the Unix
    epoch**. The kernel compares numbers and does not care about the unit, but the stack-wide convention is ms.
  - `now` must come from the host's durable monotonic clock (`session_clock.rs` / decision-os #42), never from the
    adapter or the raw wall clock. Today `CallGate::execute(action, now)` still takes `now` from its caller, so the
    host must not pass an adapter-supplied value. Moving the clock into the gate is an open API change (see the PR).
- **D-27: signature algorithm id.** Every signed object (capability, revocation, consent) carries `sig_alg`. It is
  signed and hashed right after the domain tag: `version ‖ tag ‖ sig_alg ‖ fields`.
  - `SIG_ALG_ED25519 = 1` is the only id v2 accepts.
  - `SIG_ALG_HYBRID_MLDSA65_ED25519 = 2` is **reserved** for v3 (both signatures must verify), so v3 can add it
    without changing the wire format.
  - Any other id is denied with `DENY_VERSION`; such a revocation is neither installed nor honoured.
- **SG-3: the binding hash is domain-separated.** `CanonicalAction::compute_hash` starts with
  `version ‖ TAG_ACTION`, so no other v2 message or preimage can collide with it.
  - It is not keyed. A key would need a secret shared by the adapter, which computes the hash, and the kernel. The
    adapter is untrusted, so a key would add no security. The hash is a tamper-evidence check between adapter and
    kernel, not an authenticator.
- **D-28: stricter chain semantics.**
  - Every delegation hop now narrows expiry (`child.expiry <= parent.expiry`, error `ExpiryWidening`) and epoch
    (`child.epoch >= parent.epoch`, error `EpochRegression`), as well as rights.
  - The bound is stated in links: `MAX_CHAIN_DEPTH = 16` links, i.e. 17 nodes. That was already the behaviour; it is
    now pinned by a test.
  - The same narrowing is in the Verus `hop_ok`, the Lean `walk` and `ChainBundle.check` (new theorem `walk_narrows`
    and two deny witnesses), the Aeneas refinement and the RefinedRust `check_node` spec.
  - **OPEN:** resource-set coverage. Resources are still single 32-byte hashes, compared for equality. That is the
    singleton case of D-28's coverage model; set coverage needs a wire and model change and is not done here.
- **D-29: consent trust anchor** (port of 1a9b9ee). Before, `verify_consent` checked only that some key signed: the
  key is embedded in the record, so anyone could mint a keypair and consent for themselves. A consent now also needs
  `consent_grantor_authorised`:
  - the grantor is not the actor;
  - the bundle holds a proof for the grantor over the same resource, carrying `RIGHT_CONSENT_GRANT` (`1 << 8`);
  - that proof holds every right the consent grants;
  - that proof chains to the root (`validate_chain`, with the host's `min_epoch` and `now`).

  There is no wire change, but adapters must bundle the grantor's authority proof. **This changes behaviour:**
  self-signed and stranger-signed consents are now denied. The consent model in the engine Verus proof (#40) does not
  state this yet.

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
5. **Consent grantors (D-29).** Issue each grantor a root-chained capability with `RIGHT_CONSENT_GRANT` and the
   rights it may consent to, and bundle it in `capability_proofs` next to the actor's.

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
