#!/usr/bin/env bash
# Guard for formal/iris. Fails on:
#  - Admitted/admit/give_up/Abort/Axiom-like escape hatches in ANY file under formal/iris
#    (including *.v.draft, so a draft cannot hide an Admitted)
#  - any Axiom/Parameter/Hypothesis/Variable/Context/Conjecture outside theories/Axioms.v,
#    including with Local/Global/#[...] prefixes and "Axioms"/"Parameters" plural forms
#  - in Axioms.v, any declared name other than the sig_ok oracle: sig_ok_pred, sig_ok, sig_ok_spec
# This is a text guard: it is NOT a substitute for `Print Assumptions` on the final theorem.
set -eu
cd "$(dirname "$0")/.."
ROOT=formal/iris
ESC='\b(Admitted|admit|give_up|Abort|Unset[[:space:]]+Guard|Unset[[:space:]]+Universe[[:space:]]+Checking|Unset[[:space:]]+Positivity)\b'
DECL='^[[:space:]]*(#\[[^]]*\][[:space:]]*)*((Local|Global|Polymorphic|Monomorphic|Private)[[:space:]]+)*(Axioms?|Parameters?|Hypothes[ie]s|Variables?|Conjecture)\b'

if grep -rnE --exclude-dir=_build "$ESC" --include='*.v' --include='*.draft' "$ROOT"; then
  echo "FAIL: proof escape hatch found in $ROOT" >&2; exit 1
fi
if grep -rnE --exclude-dir=_build "$DECL" --include='*.v' --include='*.draft' "$ROOT" | grep -v "^$ROOT/theories/Axioms.v:"; then
  echo "FAIL: Axiom/Parameter/Variable outside Axioms.v" >&2; exit 1
fi
# `Context` is allowed ONLY as the standard Iris typeclass binder; anything else could hide an assumption.
if grep -rnE --exclude-dir=_build '^[[:space:]]*(#\[[^]]*\][[:space:]]*)*((Local|Global)[[:space:]]+)*Contexts?\b' --include='*.v' --include='*.draft' "$ROOT"    | grep -vE 'Context[[:space:]]+`\{!heapGS_gen hlc Σ\}\.[[:space:]]*$'; then
  echo "FAIL: Context other than the standard heapGS binder" >&2; exit 1
fi
AX="$ROOT/theories/Axioms.v"
if [ -f "$AX" ]; then
  # Every declared identifier in Axioms.v must be one of the three allowed names.
  bad=$(grep -E "$DECL" "$AX" \
        | sed -E 's/^[[:space:]]*(#\[[^]]*\][[:space:]]*)*((Local|Global|Polymorphic|Monomorphic|Private)[[:space:]]+)*(Axioms?|Parameters?|Hypothes[ie]s|Variables?|Conjecture)[[:space:]]+//' \
        | sed -E 's/^([A-Za-z0-9_'"'"']+).*/\1/' \
        | grep -vxE 'sig_ok_pred|sig_ok|sig_ok_spec' || true)
  if [ -n "$bad" ]; then
    echo "FAIL: Axioms.v declares non-oracle name(s): $bad" >&2; exit 1
  fi
fi
echo "OK: no escape hatches in $ROOT; only the sig_ok oracle is assumed (text check only)"
