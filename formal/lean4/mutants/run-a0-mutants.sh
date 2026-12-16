#!/usr/bin/env bash
# Mutation check for FreedomKernel/A0FiniteModel.lean.
# 1. The original file must check (lean exit 0).
# 2. Each mutant (one interpretation changed so one axiom is false in the model) must FAIL.
# A mutant that still checks means the model's proofs do not actually depend on that axiom
# being satisfied, i.e. the consistency witness is weaker than claimed. Exit 1 in that case.
set -u
LEAN="${LEAN:-lean}"
PYTHON="${PYTHON:-python3}"
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../FreedomKernel/A0FiniteModel.lean"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if ! "$LEAN" "$src" >/dev/null 2>&1; then
  echo "FAIL original does not check: $src"; exit 1
fi
echo "ok   original checks"

fail=0
# name | literal text in the original | replacement
mutate() {
  local name="$1" from="$2" to="$3" out="$work/$1.lean"
  "$PYTHON" - "$src" "$out" "$from" "$to" <<'PY' || { echo "FAIL $name: pattern not found"; fail=1; return; }
import sys
src, out, a, b = sys.argv[1:5]
t = open(src, encoding="utf-8").read()
if t.count(a) != 1:
    sys.exit(1)
open(out, "w", encoding="utf-8").write(t.replace(a, b))
PY
  if "$LEAN" "$out" >/dev/null 2>&1; then
    echo "FAIL $name: mutant still checks (survived)"; fail=1
  else
    echo "ok   $name: killed"
  fi
}

mutate m1_machine_owns_human \
  "  | .human, .machine => true" \
  "  | .human, .machine => true
  | .machine, .human => true"
mutate m2_ownerless_machine \
  "  | .human, .machine => true" \
  "  | .human, .machine => false"
mutate m3_ultimate_authority \
  "  UltAuth _ _ := False" \
  "  UltAuth _ _ := True"
mutate m4_no_final_time \
  "def final : Time → Bool | .now => false | .last => true" \
  "def final : Time → Bool | .now => false | .last => false"
mutate m5_human_machine_overlap \
  "def machine : Ent → Bool | .machine => true | _ => false" \
  "def machine : Ent → Bool | .machine => true | _ => true"
mutate m6_human_owns_human \
  "  | .human, .machine => true" \
  "  | .human, .machine => true
  | .human, .human => true"
mutate m7_human_owns_other_human \
  "  | .human, .machine => true" \
  "  | .human, .machine => true
  | .human, .human2 => true"

exit $fail
