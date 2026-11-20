#!/usr/bin/env bash
# Fails on Admitted/admit/give_up anywhere in formal/iris, and on any
# Axiom/Parameter outside theories/Axioms.v. Axioms.v may only declare the
# sig_ok oracle (sig_ok_pred, sig_ok, sig_ok_spec), as authorised for task I1.
set -eu
cd "$(dirname "$0")/.."
if grep -rnE '\b(Admitted|admit|give_up)\b' --include='*.v' formal/iris; then
  echo "FAIL: Admitted found in formal/iris" >&2; exit 1
fi
if grep -rnE '^\s*(Axiom|Parameter|Hypothesis|Variable)\b' --include='*.v' formal/iris \
   | grep -v 'formal/iris/theories/Axioms.v'; then
  echo "FAIL: Axiom/Parameter outside Axioms.v" >&2; exit 1
fi
if grep -nE '^\s*(Axiom|Parameter)\b' formal/iris/theories/Axioms.v \
   | grep -vE '\b(sig_ok_pred|sig_ok|sig_ok_spec)\b'; then
  echo "FAIL: Axioms.v declares something other than the sig_ok oracle" >&2; exit 1
fi
echo "OK: no Admitted in formal/iris; only sig_ok oracle assumed"
