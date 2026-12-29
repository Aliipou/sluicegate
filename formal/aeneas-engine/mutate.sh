#!/usr/bin/env bash
# Apply one named mutant to engine.rs / consent.rs (in place), mirroring the Verus engine mutants
# (verif-inputs/verus-direct/mutants.py). Fails (exit 2) if the pattern is absent or not unique, so a refactor
# cannot silently turn a mutant into the identity.
set -euo pipefail
E=authgate-kernel/src/tcb/engine.rs; C=authgate-kernel/src/tcb/consent.rs
apply() {  # file, from, to
  "${PY:-python3}" - "$1" "$2" "$3" <<'PY'
import sys; p,a,b=sys.argv[1:4]; s=open(p,encoding='utf-8').read()
n=s.count(a)
if n!=1: print(f"mutant pattern occurs {n} times (need 1): {a!r}"); sys.exit(2)
open(p,'w',encoding='utf-8').write(s.replace(a,b,1))
PY
}
case "$1" in
  e_no_binding)        apply $E 'if !action.verify_binding() {' 'if false && !action.verify_binding() {' ;;
  e_no_actor_filter)   apply $E 'if cap.subject_id == action.actor_id {' 'if true {' ;;
  e_no_resource)       apply $E 'if cap.resource_hash != action.resource_hash {' 'if false && cap.resource_hash != action.resource_hash {' ;;
  e_no_expiry)         apply $E 'if cap.expiry <= now {' 'if false && cap.expiry <= now {' ;;
  e_expiry_boundary)   apply $E 'if cap.expiry <= now {' 'if cap.expiry < now {' ;;
  e_no_epoch)          apply $E 'if cap.epoch < min_epoch {' 'if false && cap.epoch < min_epoch {' ;;
  e_chain_epoch_0)     apply $E 'validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now)' 'validate_chain(cap, &action.capability_proofs, root_key, 0, now)' ;;
  e_no_rights)         apply $E 'if (cap.rights & action.required_rights) != action.required_rights {' 'if false && (cap.rights & action.required_rights) != action.required_rights {' ;;
  e_no_actor_cap)      apply $E 'if !found_actor_cap {' 'if false && !found_actor_cap {' ;;
  e_no_revocation)     apply $E 'if any_cap_revoked(' 'if false && any_cap_revoked(' ;;
  e_revocation_unsigned) apply $E 'if verify_revocation_sig(&revs[k], root_key) && targets_a_cap(' 'if targets_a_cap(' ;;
  e_revocation_stored_hash) apply $E 'if content_hash(&caps[j]) == rev.target_proof_hash {' 'if caps[j].proof_hash == rev.target_proof_hash {' ;;
  e_no_consent)        apply $E 'if action.requires_consent && !has_valid_consent(' 'if false && action.requires_consent && !has_valid_consent(' ;;
  e_consent_revocation_ignored) apply $E $'            && !consent_revoked(c, revs, root_key)\n' '' ;;
  e_consent_nonrevocable_revoked) apply $E 'if !c.revocable {' 'if false && !c.revocable {' ;;
  c_no_grantee)        apply $C 'if c.grantee != actor_id {' 'if false && c.grantee != actor_id {' ;;
  c_no_expiry)         apply $C 'if c.expires_at != 0 && c.expires_at <= now {' 'if false && c.expires_at != 0 && c.expires_at <= now {' ;;
  c_no_signature)      apply $C 'if !consent_signature_ok(c) {' 'if false && !consent_signature_ok(c) {' ;;
  e_no_chain)          apply $E 'if let Err(reason) = validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now) {' 'if let Err(reason) = (if false { validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now) } else { Ok(()) }) {' ;;
  e_weaken_rights)     apply $E 'if (cap.rights & action.required_rights) != action.required_rights {' 'if (cap.rights & action.required_rights & !1u64) != (action.required_rights & !1u64) {' ;;
  c_no_grantor)        apply $C 'if c.grantor != expected_grantor {' 'if false && c.grantor != expected_grantor {' ;;
  c_no_resource)       apply $C 'if c.resource_hash != resource_hash {' 'if false && c.resource_hash != resource_hash {' ;;
  c_no_rights)         apply $C 'if (c.rights & required_rights) != required_rights {' 'if false && (c.rights & required_rights) != required_rights {' ;;
  c_zero_expiry_expires) apply $C 'if c.expires_at != 0 && c.expires_at <= now {' 'if c.expires_at <= now {' ;;
  c_no_consent_id)     apply $C 'if c.consent_id != c.compute_consent_id() {' 'if false && c.consent_id != c.compute_consent_id() {' ;;
  e_no_action_version) apply $E 'if action.version != PROTOCOL_VERSION ||' 'if false && action.version != PROTOCOL_VERSION ||' ;;
  e_no_cap_version)    apply $E '        if caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {' '        if false && caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {' ;;
  e_no_cap_alg)        apply $E '        if caps[j].version != PROTOCOL_VERSION || caps[j].sig_alg != SIG_ALG_ED25519 {' '        if caps[j].version != PROTOCOL_VERSION {' ;;
  e_no_consent_version) apply $E '        if cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {' '        if false && cs[j].version != PROTOCOL_VERSION || cs[j].sig_alg != SIG_ALG_ED25519 {' ;;
  e_v1_revocation_honoured) apply $E $'    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {\n        return false;\n    }\n    revocation_signature_ok' '    revocation_signature_ok' ;;
  e_rev_other_alg_honoured) apply $E '    if rev.version != PROTOCOL_VERSION || rev.sig_alg != SIG_ALG_ED25519 {' '    if rev.version != PROTOCOL_VERSION {' ;;
  *) echo "unknown mutant $1"; exit 2 ;;
esac
