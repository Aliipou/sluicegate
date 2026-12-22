#!/usr/bin/env bash
# Self-test of tlc-gate.sh. Real TLC runs: a spec with a violated invariant and a deadlocking
# spec must be REJECTED, a correct spec ACCEPTED. Crafted logs: a run that never completed,
# a non-zero exit, an error line next to the success line and a non-exact success line must
# all be REJECTED.
# Usage: self-test-tlc.sh JAR
set -uo pipefail
jar="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
here="$(cd "$(dirname "$0")" && pwd)"
gate="$here/tlc-gate.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cp "$here"/fixtures/tlc/*.tla "$here"/fixtures/tlc/*.cfg "$work"/
fail=0
ok='Model checking completed. No error has been found.'

expect() {  # want(pass|reject), label, expected regex (reject only), command...
  local want="$1" label="$2" re="$3"; shift 3
  local out rc
  out="$("$@" 2>&1)"; rc=$?
  if [ "$want" = pass ] && [ $rc -eq 0 ] && echo "$out" | grep -q 'TLC-GATE OK'; then
    echo "SELF-TEST ok: $label accepted"
  elif [ "$want" = reject ] && [ $rc -ne 0 ] && echo "$out" | grep -qE "$re"; then
    echo "SELF-TEST ok: $label rejected (exit $rc; matched '$re')"
  else
    echo "$out"; echo "SELF-TEST FAILED: $label (wanted $want, gate exit $rc)" >&2; fail=1
  fi
}

expect reject "Violated.tla (invariant violated)" 'TLC exit code [1-9].*|violated' \
  bash "$gate" run "$jar" "$work" Violated -workers 1
grep -q 'is violated' "$work/tlc_ci_run.log" || { echo "SELF-TEST FAILED: TLC did not report the violation" >&2; fail=1; }
expect reject "Deadlock.tla (deadlock)" 'Deadlock' \
  bash "$gate" run "$jar" "$work" Deadlock -workers 1
expect pass "Holds.tla (control)" '' \
  bash "$gate" run "$jar" "$work" Holds -workers 1

: > "$work/empty.log"
expect reject "exit 0 with empty output (never completed)" 'no line .Model checking completed' \
  bash "$gate" check "$work/empty.log" 0
printf '%s\n5 distinct states found\n' "$ok" > "$work/nonzero.log"
expect reject "success line but exit 12" 'TLC exit code 12' \
  bash "$gate" check "$work/nonzero.log" 12
printf 'Error: TLC threw an unexpected exception.\n%s\n5 distinct states found\n' "$ok" > "$work/err.log"
expect reject "success line next to an Error: line" 'reports an error' \
  bash "$gate" check "$work/err.log" 0
printf 'echo "%s"\n5 distinct states found\n' "$ok" > "$work/inexact.log"
expect reject "success text not on its own line" 'no line .Model checking completed' \
  bash "$gate" check "$work/inexact.log" 0
printf '%s\n' "$ok" > "$work/nostates.log"
expect reject "success line without a state count" 'distinct states found' \
  bash "$gate" check "$work/nostates.log" 0

[ $fail -eq 0 ] && echo "SELF-TEST tlc-gate: all fixtures behaved as expected"
exit $fail
