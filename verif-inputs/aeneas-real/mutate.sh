#!/usr/bin/env bash
# Apply one named mutant to authgate-kernel/src/tcb/dag.rs (in place). Fails if the pattern is absent,
# so a refactor of dag.rs cannot silently turn a mutant into the identity.
set -euo pipefail
f="${2:-authgate-kernel/src/tcb/dag.rs}"
apply() { grep -qF -- "$1" "$f" || { echo "mutant pattern not found: $1"; exit 2; }; "${PY:-python3}" - "$f" "$1" "$2" <<'PY'
import sys; p,a,b=sys.argv[1:4]; s=open(p).read(); open(p,'w').write(s.replace(a,b,1))
PY
}
case "$1" in
  no_expiry)     apply 'if current.expiry < now {' 'if false && current.expiry < now {' ;;
  no_delegate)   apply 'if (parent.rights & RIGHT_DELEGATE) == 0 {' 'if false && (parent.rights & RIGHT_DELEGATE) == 0 {' ;;
  flip_atten)    apply '(current.rights & !parent.rights) != 0' '(parent.rights & !current.rights) != 0' ;;
  no_epoch)      apply 'if current.epoch < min_epoch {' 'if false && current.epoch < min_epoch {' ;;
  no_leaf_check) apply 'if !content_hash_matches(leaf) {' 'if false && !content_hash_matches(leaf) {' ;;
  no_parent_content) apply 'if p.proof_hash == *parent_hash && content_hash_matches(p) {' 'if p.proof_hash == *parent_hash {' ;;
  no_resource)   apply 'if current.resource_hash != parent.resource_hash {' 'if false && current.resource_hash != parent.resource_hash {' ;;
  no_binding)    apply 'if issuer_key_id(current) != parent.subject_id {' 'if false && issuer_key_id(current) != parent.subject_id {' ;;
  depth_plus_one) apply 'if depth > MAX_CHAIN_DEPTH {' 'if depth > MAX_CHAIN_DEPTH + 1 {' ;;
  *) echo "unknown mutant $1"; exit 2 ;;
esac
git --no-pager diff --stat -- "$f" || true
