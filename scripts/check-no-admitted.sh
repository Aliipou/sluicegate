#!/usr/bin/env bash
# Fails if any Admitted/admit/Axiom/Parameter appears in formal/iris (Axioms.v must stay empty).
set -eu
cd "$(dirname "$0")/.."
if grep -rnE '\b(Admitted|admit|give_up)\b' --include='*.v' formal/iris; then
  echo "FAIL: Admitted found in formal/iris" >&2; exit 1
fi
if grep -rnE '^\s*(Axiom|Parameter)\b' --include='*.v' formal/iris; then
  echo "FAIL: Axiom/Parameter found in formal/iris" >&2; exit 1
fi
echo "OK: no Admitted in formal/iris"
