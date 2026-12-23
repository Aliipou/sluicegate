# METHODS-B escalations (owner decision needed; nothing was changed for these)

## E1 (MB-F1): `min_epoch` and revocations come from the untrusted action
`CallGate::execute(&action, now)` takes `min_epoch` and `revocation_proofs` from `CanonicalAction`, which the untrusted adapter builds and seals with an unkeyed hash. Epoch revocation (and explicit revocation) therefore do not hold against the "malicious adapter" actor in formal/THREAT_MODEL.md. Evidence: `mb_f1_action_author_chooses_min_epoch` and Tamarin variant `BROKEN_ADVERSARY_MIN_EPOCH`.
Proposed fix (a public API change, outside this task's scope): `CallGate` holds the trusted current epoch and revocation set (or `execute` takes them as arguments), and `verify` uses those rather than the action's fields. formal/THREAT_MODEL.md AT-1.5 and AT-3.x would then be re-scoped. Question for the owner: is the adapter really untrusted for `min_epoch`, as the threat model says, or is the action built by the trusted host?

## E2 (MB-F2): AT-3.5 is marked "closed", but replay protection needs a host nonce cache
This is a documentation correction in formal/THREAT_MODEL.md (a spec-like file, so it was not edited here).

## E3 (MB-F4): switch dag.rs to `verify_strict`
This is a behaviour change on the TCB path (branch `t3-verify-strict` exists). The test `weak_key_signature_verifies_for_every_message_under_non_strict_verify` and seed `weak_holder_key` document the current behaviour. Both would need updating, so the seed expectation becomes "deny".

## E4 (MB-F5): the dead fuzz targets in authgate-kernel/fuzz
They should be deleted or ported; both are out of scope here.
