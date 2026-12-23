#!/usr/bin/env bash
# METHODS-B Tamarin gate.
#   check.sh run      run every variant in expected.txt with $TAMARIN (default tamarin-prover) and gate
#   check.sh selftest prove the gate rejects bad summaries (unproven, incomplete, missing, extra lemma)
# Gate: CORRECT -> every lemma listed is "verified" AND the summary contains no lemma that is not listed;
#       BROKEN_* -> every listed lemma is "falsified - found trace". Any wellformedness warning fails
#       (--quit-on-warning). Outputs land in $OUT (default ./out).
set -euo pipefail
cd "$(dirname "$0")"
EXP=expected.txt
T=${TAMARIN:-tamarin-prover}
OUT=${OUT:-out}
BOUND=${BROKEN_BOUND:-40}
TIMEOUT=${TAMARIN_TIMEOUT:-1800}

# gate_summary <variant> <summary-file>: compare a Tamarin "summary of summaries" with expected.txt.
gate_summary() {
  local v=$1 f=$2 bad=0
  local want
  want=$(grep -E "^$v " "$EXP" | awk '{print $2" "$3}' || true)
  [ -n "$want" ] || { echo "GATE: no expectations for $v"; return 1; }
  while read -r lemma res; do
    local line
    line=$(grep -E "^[[:space:]]*$lemma \((all-traces|exists-trace)\): " "$f" || true)
    if [ "$(printf '%s\n' "$line" | grep -c .)" -ne 1 ]; then
      echo "GATE FAIL [$v] $lemma: expected exactly one summary line, got: '${line}'"; bad=1; continue
    fi
    case "$res" in
      verified)  printf '%s\n' "$line" | grep -qE ": verified \([0-9]+ steps\)" || { echo "GATE FAIL [$v] $lemma not verified: $line"; bad=1; } ;;
      falsified) printf '%s\n' "$line" | grep -qE ": falsified - found trace \([0-9]+ steps\)" || { echo "GATE FAIL [$v] $lemma not falsified: $line"; bad=1; } ;;
      *) echo "GATE: bad expectation $res"; bad=1 ;;
    esac
  done <<< "$want"
  if [ "$v" = CORRECT ]; then
    # every lemma Tamarin reports must be in the table (no silently added/renamed lemma)
    while read -r lemma; do
      grep -qE "^CORRECT $lemma verified$" "$EXP" || { echo "GATE FAIL [$v] unlisted lemma in summary: $lemma"; bad=1; }
    done < <(grep -oE "^[[:space:]]*[A-Za-z0-9_]+ \((all-traces|exists-trace)\):" "$f" | awk '{print $1}')
  fi
  return $bad
}

run_variant() {
  local v=$1 log="$OUT/$1.log" sum="$OUT/$1.summary"
  local args=(--quit-on-warning delegation_chain.spthy)
  if [ "$v" = CORRECT ]; then
    args+=(--prove)
  else
    args+=("-D$v" "--bound=$BOUND")
    while read -r lemma; do args+=("--prove=$lemma"); done < <(grep -E "^$v " "$EXP" | awk '{print $2}')
  fi
  echo "=== $v: $T ${args[*]}"
  set +e
  timeout "$TIMEOUT" "$T" "${args[@]}" > "$log" 2>&1
  local rc=$?
  set -e
  sed -n '/summary of summaries/,$p' "$log" > "$sum"
  cat "$sum"
  if [ $rc -ne 0 ]; then echo "GATE FAIL [$v] tamarin exit $rc (124 = timeout)"; tail -40 "$log"; return 1; fi
  if grep -qiE "wellformedness check failed|WARNING" "$log"; then echo "GATE FAIL [$v] warnings:"; grep -iE -A5 "wellformedness|WARNING" "$log" | head -60; return 1; fi
  gate_summary "$v" "$sum"
}

selftest() {
  local d; d=$(mktemp -d)
  # a good CORRECT summary
  grep -E '^CORRECT ' "$EXP" | awk '{printf "  %s (all-traces): verified (7 steps)\n", $2}' > "$d/good"
  gate_summary CORRECT "$d/good" > /dev/null || { echo "SELFTEST FAIL: good summary rejected"; return 1; }
  # each must be rejected
  sed '0,/verified (7 steps)/s//analysis incomplete (3 steps)/' "$d/good" > "$d/incomplete"
  sed '0,/verified (7 steps)/s//falsified - found trace (5 steps)/' "$d/good" > "$d/falsified"
  sed '1d' "$d/good" > "$d/missing"
  { cat "$d/good"; echo "  sneaky_extra (all-traces): verified (2 steps)"; } > "$d/extra"
  { cat "$d/good"; sed -n '1p' "$d/good"; } > "$d/dup"
  for c in incomplete falsified missing extra dup; do
    if gate_summary CORRECT "$d/$c" > /dev/null; then echo "SELFTEST FAIL: '$c' summary accepted"; return 1; fi
  done
  # a broken variant whose lemma got verified must be rejected
  echo "  parent_substitution_impossible (all-traces): verified (4 steps)" > "$d/bv"
  if gate_summary BROKEN_NO_PARENT_HASH "$d/bv" > /dev/null; then echo "SELFTEST FAIL: verified broken lemma accepted"; return 1; fi
  echo "  parent_substitution_impossible (all-traces): falsified - found trace (6 steps)" > "$d/bf"
  gate_summary BROKEN_NO_PARENT_HASH "$d/bf" > /dev/null || { echo "SELFTEST FAIL: falsified broken lemma rejected"; return 1; }
  rm -rf "$d"
  echo "SELFTEST OK: gate rejects incomplete/falsified/missing/extra/duplicate and verified-broken summaries"
}

case "${1:-run}" in
  selftest) selftest ;;
  run)
    mkdir -p "$OUT"
    "$T" --version | head -3
    fail=0
    for v in $(grep -vE '^#|^$' "$EXP" | awk '{print $1}' | awk '!seen[$0]++'); do
      run_variant "$v" || fail=1
    done
    [ $fail -eq 0 ] && echo "TAMARIN GATE: ALL GREEN" || { echo "TAMARIN GATE: FAILED"; exit 1; }
    ;;
  *) echo "usage: $0 run|selftest"; exit 2 ;;
esac
