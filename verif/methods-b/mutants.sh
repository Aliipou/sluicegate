#!/usr/bin/env bash
# METHODS-B "the oracle bites" check: each mutant deletes ONE security check from dag.rs; the random
# proptest oracles (prop_*, NOT the seed test) must fail on every mutant, and pass on the unmutated code.
# usage: verif/methods-b/mutants.sh            (from the repo root; CARGO defaults to "cargo")
# The file is restored after every mutant, also on error.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DAG="$ROOT/authgate-kernel/src/tcb/dag.rs"
CARGO=${CARGO:-cargo}
FILTER=${MUTANT_FILTER:-prop_}
PY=${PYTHON:-python3}
BAK=$(mktemp)
cp "$DAG" "$BAK"
trap 'cp "$BAK" "$DAG"; rm -f "$BAK"' EXIT

# name @@ exact text in dag.rs @@ replacement
MUTANTS=(
  'M01_no_attenuation@@if (current.rights & !parent.rights) != 0 {@@if false && (current.rights & !parent.rights) != 0 {'
  'M02_parent_by_label_only@@.find(|p| p.proof_hash == *parent_hash && content_hash_matches(p))@@.find(|p| p.proof_hash == *parent_hash)'
  'M03_no_issuer_binding@@if claimed_issuer_id != parent.subject_id {@@if false && claimed_issuer_id != parent.subject_id {'
  'M04_no_resource_prop@@if current.resource_hash != parent.resource_hash {@@if false && current.resource_hash != parent.resource_hash {'
  'M05_no_chain_epoch@@if current.epoch < min_epoch {@@if false && current.epoch < min_epoch {'
  'M06_no_chain_expiry@@if current.expiry < now {@@if false && current.expiry < now {'
  'M07_no_leaf_content_hash@@if !content_hash_matches(leaf) {@@if false {'
  'M08_no_delegate_right@@if (parent.rights & RIGHT_DELEGATE) == 0 {@@if false && (parent.rights & RIGHT_DELEGATE) == 0 {'
  'M09_no_intermediate_sig@@.map_err(|_| "intermediate signature verification failed")?;@@.ok();'
  'M10_no_root_sig@@.map_err(|_| "root signature verification failed")?;@@.ok();'
  'M11_depth_off_by_one@@if depth > MAX_CHAIN_DEPTH {@@if depth > MAX_CHAIN_DEPTH + 1 {'
)

run_tests() {
  (cd "$ROOT/authgate-kernel" && $CARGO test --offline --no-default-features --test methods_b_chain_props "$FILTER" 2>&1)
}

echo "== baseline (unmutated) must PASS"
run_tests | tail -3
survived=0
for m in "${MUTANTS[@]}"; do
  name=${m%%@@*}; rest=${m#*@@}; from=${rest%%@@*}; to=${rest#*@@}
  cp "$BAK" "$DAG"
  "$PY" - "$DAG" "$from" "$to" <<'PYEOF'
import sys
p, a, b = sys.argv[1:4]
s = open(p, encoding="utf-8").read()
if s.count(a) != 1:
    sys.exit(f"mutant anchor found {s.count(a)} times: {a!r}")
open(p, "w", encoding="utf-8", newline="").write(s.replace(a, b))
PYEOF
  if out=$(run_tests); then
    echo "SURVIVED $name"; survived=1
  else
    reason=$(printf '%s\n' "$out" | grep -oE '(INVARIANT|DIFFERENTIAL|MUTATION)[^"(]*' | head -1 || true)
    if printf '%s\n' "$out" | grep -q "error\[E"; then echo "BUILD ERROR $name (mutant invalid)"; survived=1
    else echo "KILLED   $name  ${reason:-test failure}"; fi
  fi
done
cp "$BAK" "$DAG"
[ $survived -eq 0 ] && echo "MUTANTS: all killed" || { echo "MUTANTS: some survived"; exit 1; }
