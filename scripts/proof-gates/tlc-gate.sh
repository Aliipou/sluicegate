#!/usr/bin/env bash
# TLC gate. A TLC run passes only if ALL of these hold:
#   - TLC exited 0;
#   - the output has the exact line "Model checking completed. No error has been found.";
#   - the output has a "<N> distinct states found" line with N > 0;
#   - the output has none of "Error:", "Deadlock", "violated", "Temporal properties were violated".
#
# Usage:
#   tlc-gate.sh run JAR DIR SPEC [TLC ARGS...]   run TLC on DIR/SPEC.tla (log: DIR/tlc_ci_run.log)
#   tlc-gate.sh check LOG EXITCODE               judge an existing log (used by the self-test)
set -uo pipefail

judge() {  # log, exit code
  local log="$1" rc="$2" fail=0 n
  if [ "$rc" != 0 ]; then echo "TLC-GATE FAIL: TLC exit code $rc (need 0)" >&2; fail=1; fi
  if ! tr -d '\r' < "$log" | grep -qxF 'Model checking completed. No error has been found.'; then
    echo "TLC-GATE FAIL: no line 'Model checking completed. No error has been found.'" >&2; fail=1
  fi
  n="$(tr -d '\r' < "$log" | grep -oE '[0-9,]+ distinct states found' | tail -n1 | grep -oE '^[0-9,]+' | tr -d ,)"
  if ! [[ "${n:-}" =~ ^[0-9]+$ ]] || [ "$n" -eq 0 ]; then
    echo "TLC-GATE FAIL: no '<N> distinct states found' line with N > 0" >&2; fail=1
  fi
  if grep -nE 'Error:|Deadlock|violated|Temporal properties were violated' "$log" >&2; then
    echo "TLC-GATE FAIL: the output reports an error, a deadlock or a violation (lines above)" >&2; fail=1
  fi
  if [ $fail -eq 0 ]; then
    echo "TLC-GATE OK: exit 0, completion line present, ${n} distinct states, no error/violation"
  fi
  return $fail
}

case "${1:-}" in
  run)
    [ $# -ge 4 ] || { echo "usage: tlc-gate.sh run JAR DIR SPEC [TLC ARGS...]" >&2; exit 2; }
    jar="$2" dir="$3" spec="$4"; shift 4
    log="$dir/tlc_ci_run.log"
    ( cd "$dir" && java -XX:+UseParallelGC -jar "$jar" "$@" "$spec" ) > "$log" 2>&1
    rc=$?
    cat "$log"
    judge "$log" "$rc"
    ;;
  check)
    [ $# -eq 3 ] || { echo "usage: tlc-gate.sh check LOG EXITCODE" >&2; exit 2; }
    judge "$2" "$3"
    ;;
  *)
    echo "usage: tlc-gate.sh run JAR DIR SPEC [TLC ARGS...] | check LOG EXITCODE" >&2; exit 2 ;;
esac
