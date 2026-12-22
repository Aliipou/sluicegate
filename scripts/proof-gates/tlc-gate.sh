#!/usr/bin/env bash
# TLC gate. A TLC run passes only if ALL of these hold:
#   - TLC exited 0;
#   - the output has the exact line "Model checking completed. No error has been found.";
#   - the output has a "<N> distinct states found" line with N > 0;
#   - the output has none of "Error:", "Deadlock", "violated", "Temporal properties were violated";
# and, before TLC runs, the model config DIR/SPEC.cfg is checked against a committed pin file:
#   - it names at least one INVARIANT or PROPERTY (a config that checks nothing never passes);
#   - its INVARIANT names and PROPERTY names equal the pinned lists exactly;
#   - CHECK_DEADLOCK FALSE (or TLC's -deadlock flag) only if pinned; -config is refused;
#   - optionally the run must reach at least a pinned number of distinct states.
# Pin file lines (# comments):  <SPEC> INVARIANT <name>... | <SPEC> PROPERTY <name>...
#                               <SPEC> CHECK_DEADLOCK FALSE | <SPEC> MIN_STATES <N>
#
# Usage:
#   tlc-gate.sh run JAR DIR SPEC PINS [TLC ARGS...]  run TLC on DIR/SPEC.tla (log: DIR/tlc_ci_run.log)
#   tlc-gate.sh cfg DIR SPEC PINS [TLC ARGS...]      only the config check
#   tlc-gate.sh check LOG EXITCODE [MIN_STATES]      judge an existing log (used by the self-test)
set -uo pipefail

# Prints "INVARIANT x", "PROPERTY x", "CHECK_DEADLOCK v" for a TLC .cfg; comments removed.
parse_cfg() {
  awk '
    BEGIN { split("SPECIFICATION INIT NEXT CONSTANT CONSTANTS CONSTRAINT CONSTRAINTS ACTION_CONSTRAINT ACTION_CONSTRAINTS INVARIANT INVARIANTS PROPERTY PROPERTIES SYMMETRY VIEW CHECK_DEADLOCK POSTCONDITION ALIAS", k, " "); for (i in k) kw[k[i]] = 1; inblk = 0; sec = "" }
    {
      line = $0; gsub(/\r/, "", line); out = ""
      while (length(line) > 0) {
        if (inblk) { j = index(line, "*)"); if (j == 0) { line = "" } else { line = substr(line, j + 2); inblk = 0 } }
        else {
          b = index(line, "(*"); c = index(line, "\\*")
          if (c > 0 && (b == 0 || c < b)) { out = out " " substr(line, 1, c - 1); line = "" }
          else if (b > 0) { out = out " " substr(line, 1, b - 1); line = substr(line, b + 2); inblk = 1 }
          else { out = out " " line; line = "" }
        }
      }
      n = split(out, t, /[ \t]+/)
      for (i = 1; i <= n; i++) {
        w = t[i]; if (w == "") continue
        if (w in kw) { sec = w; continue }
        if (sec == "INVARIANT" || sec == "INVARIANTS") print "INVARIANT " w
        else if (sec == "PROPERTY" || sec == "PROPERTIES") print "PROPERTY " w
        else if (sec == "CHECK_DEADLOCK") { print "CHECK_DEADLOCK " w; sec = "" }
      }
    }' "$1"
}

pinned() {  # pins, spec, key -> values, one per line
  awk -v s="$2" -v k="$3" '!/^[[:space:]]*#/ && $1 == s && $2 == k { for (i = 3; i <= NF; i++) print $i }' "$1"
}

check_cfg() {  # dir, spec, pins, tlc args...
  local dir="$1" spec="$2" pins="$3"; shift 3
  local cfg="$dir/$spec.cfg" fail=0 kind got want parsed dl_cfg dl_pin
  [ -f "$cfg" ] || { echo "TLC-GATE FAIL: no model config $cfg" >&2; return 1; }
  [ -f "$pins" ] || { echo "TLC-GATE FAIL: no pin file $pins" >&2; return 1; }
  if ! awk -v s="$spec" '!/^[[:space:]]*#/ && $1 == s { f = 1 } END { exit !f }' "$pins"; then
    echo "TLC-GATE FAIL: $spec is not pinned in $pins" >&2; return 1
  fi
  for a in "$@"; do
    case "$a" in
      -config) echo "TLC-GATE FAIL: -config is refused; the gate checks $cfg" >&2; fail=1 ;;
      -deadlock) dl_flag=1 ;;
    esac
  done
  parsed="$(parse_cfg "$cfg")"
  if ! echo "$parsed" | grep -qE '^(INVARIANT|PROPERTY) '; then
    echo "TLC-GATE FAIL: $cfg names no INVARIANT or PROPERTY: the run would check nothing" >&2; fail=1
  fi
  for kind in INVARIANT PROPERTY; do
    got="$(echo "$parsed" | awk -v k="$kind" '$1 == k { print $2 }' | sort -u | tr '\n' ' ')"
    want="$(pinned "$pins" "$spec" "$kind" | sort -u | tr '\n' ' ')"
    if [ "$got" != "$want" ]; then
      echo "TLC-GATE FAIL: $kind in $cfg is [${got% }], pinned is [${want% }]" >&2; fail=1
    else
      echo "TLC-GATE cfg: $kind [${got% }] matches the pin"
    fi
  done
  dl_cfg="$(echo "$parsed" | awk '$1 == "CHECK_DEADLOCK" { v = $2 } END { print (v == "" ? "TRUE" : v) }')"
  [ "${dl_flag:-0}" = 1 ] && dl_cfg=FALSE
  dl_pin="$(pinned "$pins" "$spec" CHECK_DEADLOCK | tail -n1)"; dl_pin="${dl_pin:-TRUE}"
  if [ "$dl_cfg" != "$dl_pin" ]; then
    echo "TLC-GATE FAIL: deadlock checking is $dl_cfg (CHECK_DEADLOCK/-deadlock), pinned is $dl_pin" >&2; fail=1
  else
    echo "TLC-GATE cfg: CHECK_DEADLOCK $dl_cfg matches the pin"
  fi
  return $fail
}

judge() {  # log, exit code, [min distinct states]
  local log="$1" rc="$2" min="${3:-1}" fail=0 n
  if [ "$rc" != 0 ]; then echo "TLC-GATE FAIL: TLC exit code $rc (need 0)" >&2; fail=1; fi
  if ! tr -d '\r' < "$log" | grep -qxF 'Model checking completed. No error has been found.'; then
    echo "TLC-GATE FAIL: no line 'Model checking completed. No error has been found.'" >&2; fail=1
  fi
  n="$(tr -d '\r' < "$log" | grep -oE '[0-9,]+ distinct states found' | tail -n1 | grep -oE '^[0-9,]+' | tr -d ,)"
  [[ "$min" =~ ^[0-9]+$ ]] && [ "$min" -ge 1 ] || min=1
  if ! [[ "${n:-}" =~ ^[0-9]+$ ]] || [ "$n" -lt "$min" ]; then
    echo "TLC-GATE FAIL: no '<N> distinct states found' line with N >= $min (got '${n:-none}')" >&2; fail=1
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
    [ $# -ge 5 ] || { echo "usage: tlc-gate.sh run JAR DIR SPEC PINS [TLC ARGS...]" >&2; exit 2; }
    jar="$2" dir="$3" spec="$4" pins="$5"; shift 5
    check_cfg "$dir" "$spec" "$pins" "$@" || { echo "TLC-GATE FAIL: model config rejected; TLC not run" >&2; exit 1; }
    min="$(pinned "$pins" "$spec" MIN_STATES | tail -n1)"
    log="$dir/tlc_ci_run.log"
    ( cd "$dir" && java -XX:+UseParallelGC -jar "$jar" "$@" "$spec" ) > "$log" 2>&1
    rc=$?
    cat "$log"
    judge "$log" "$rc" "${min:-1}"
    ;;
  cfg)
    [ $# -ge 4 ] || { echo "usage: tlc-gate.sh cfg DIR SPEC PINS [TLC ARGS...]" >&2; exit 2; }
    check_cfg "$2" "$3" "$4" "${@:5}"
    ;;
  check)
    [ $# -ge 3 ] || { echo "usage: tlc-gate.sh check LOG EXITCODE [MIN_STATES]" >&2; exit 2; }
    judge "$2" "$3" "${4:-1}"
    ;;
  *)
    echo "usage: tlc-gate.sh run JAR DIR SPEC PINS [TLC ARGS...] | cfg DIR SPEC PINS [TLC ARGS...] | check LOG EXITCODE [MIN]" >&2; exit 2 ;;
esac
