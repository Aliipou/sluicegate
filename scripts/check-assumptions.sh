#!/usr/bin/env bash
# Builds formal/iris (needs the sg-iris opam switch) and verifies, from Rocq's own `Print Assumptions`
# output, that the ONLY axioms/parameters any headline theorem depends on are the sig_ok oracle.
# Usage: scripts/check-assumptions.sh   (run inside an environment where `dune` + Rocq/Iris are on PATH)
set -eu
cd "$(dirname "$0")/../formal/iris"
out=$(mktemp); trap 'rm -f "$out"' EXIT
dune build 2>&1 | tee "$out" >/dev/null || { cat "$out" >&2; echo "FAIL: dune build failed" >&2; exit 1; }
want=$(grep -c '^Print Assumptions' theories/check_assumptions.v)
# One block per Print Assumptions: either "Closed under the global context" or "Axioms:" + names at column 0.
got=$(grep -cE '^(Closed under the global context|Axioms:)' "$out")
if [ "$want" != "$got" ]; then
  echo "FAIL: expected $want Print Assumptions outputs, saw $got" >&2; exit 1
fi
bad=$(awk '/^Closed under the global context/{in_ax=0; next} /^Axioms:/{in_ax=1; next} /^[A-Za-z_]/{ if(in_ax){ n=$1; if(n!="sig_ok_spec" && n!="sig_ok_pred" && n!="sig_ok") print n } }' "$out" | sort -u)
if [ -n "$bad" ]; then
  echo "FAIL: unexpected assumption(s): $bad" >&2; exit 1
fi
echo "OK: $got Print Assumptions blocks; only sig_ok / sig_ok_pred / sig_ok_spec assumed"
