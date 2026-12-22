#!/usr/bin/env bash
# Self-test of tlc-gate.sh. Every case must behave as stated, for the stated reason.
#   Real TLC runs: a violated invariant and a deadlock are REJECTED, a correct spec ACCEPTED.
#   Config checks: no INVARIANT/PROPERTY, an unpinned CHECK_DEADLOCK FALSE, the -deadlock flag,
#     a pinned invariant commented out, an unpinned spec, -config, and the real model with its
#     INVARIANTS block removed (the verifier's bypass, draft PR #41) are REJECTED.
#   Crafted logs: a run that never completed, a non-zero exit, an error line next to the
#     success line, a non-exact success line, no state count and too few states are REJECTED.
# Usage: self-test-tlc.sh JAR REAL_DIR REAL_SPEC REAL_PINS
set -uo pipefail
[ $# -eq 4 ] || { echo "usage: self-test-tlc.sh JAR REAL_DIR REAL_SPEC REAL_PINS" >&2; exit 2; }
jar="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
real_dir="$2" real_spec="$3" real_pins="$4"
here="$(cd "$(dirname "$0")" && pwd)"
gate="$here/tlc-gate.sh"
pins="$here/fixtures/tlc/pins.txt"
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

# Real TLC runs.
expect reject "Violated.tla (invariant violated)" 'TLC exit code [1-9]' \
  bash "$gate" run "$jar" "$work" Violated "$pins" -workers 1
grep -q 'is violated' "$work/tlc_ci_run.log" || { echo "SELF-TEST FAILED: TLC did not report the violation" >&2; fail=1; }
expect reject "Deadlock.tla (deadlock)" 'Deadlock' \
  bash "$gate" run "$jar" "$work" Deadlock "$pins" -workers 1
expect pass "Holds.tla (control)" '' \
  bash "$gate" run "$jar" "$work" Holds "$pins" -workers 1

# Model config checks (TLC must not even start).
expect reject "NoInvariant.cfg (no INVARIANT or PROPERTY)" 'names no INVARIANT or PROPERTY' \
  bash "$gate" run "$jar" "$work" NoInvariant "$pins" -workers 1
expect reject "DeadlockOff.cfg (CHECK_DEADLOCK FALSE, not pinned)" 'deadlock checking is FALSE.*pinned is TRUE' \
  bash "$gate" run "$jar" "$work" DeadlockOff "$pins" -workers 1
expect reject "Deadlock.tla run with -deadlock (not pinned)" 'deadlock checking is FALSE.*pinned is TRUE' \
  bash "$gate" run "$jar" "$work" Deadlock "$pins" -workers 1 -deadlock
expect reject "Commented.cfg (pinned invariant commented out)" 'INVARIANT in .* is \[\], pinned is \[Inv\]' \
  bash "$gate" run "$jar" "$work" Commented "$pins" -workers 1
expect reject "Unpinned.tla (no pin entry)" 'is not pinned' \
  bash "$gate" run "$jar" "$work" Unpinned "$pins" -workers 1
expect reject "Holds.tla with -config" '[-]config is refused' \
  bash "$gate" run "$jar" "$work" Holds "$pins" -workers 1 -config Holds.cfg

mkdir -p "$work/real"
cp "$real_dir"/*.tla "$real_dir/$real_spec.cfg" "$work/real/"
expect pass "real $real_spec.cfg config check (control)" '' \
  bash -c "bash '$gate' cfg '$work/real' '$real_spec' '$real_pins' -workers 4 -tool && echo TLC-GATE OK"
# The verifier's bypass: delete the INVARIANTS block (keyword and its names) from the real cfg.
awk 'BEGIN{skip=0} /^[[:space:]]*INVARIANTS?[[:space:]]*$/{skip=1; next} skip && /^[[:space:]]+[A-Za-z_]/{next} {skip=0; print}' \
  "$real_dir/$real_spec.cfg" > "$work/real/$real_spec.cfg"
if grep -qE '^[[:space:]]*INVARIANTS?\b' "$work/real/$real_spec.cfg"; then
  echo "SELF-TEST FAILED: could not strip INVARIANTS from the real cfg" >&2; fail=1
fi
expect reject "real $real_spec.cfg with its INVARIANTS removed (PR #41)" 'names no INVARIANT or PROPERTY' \
  bash "$gate" run "$jar" "$work/real" "$real_spec" "$real_pins" -workers 1

# Crafted logs.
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
expect reject "5 states when 4227 are pinned" "N >= 4227 \\(got '5'\\)" \
  bash "$gate" check "$work/nonzero.log" 0 4227

[ $fail -eq 0 ] && echo "SELF-TEST tlc-gate: all fixtures behaved as expected"
exit $fail
