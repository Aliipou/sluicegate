#!/usr/bin/env bash
# RefinedRust proof gate (status/REFINEDRUST_DAG.md). Fails on any Admitted/admit/give_up/Axiom/Parameter in the
# spec theory and the persistent proofs, on any `trust_me`, and unless the ONLY assumed functions are the 4 declared
# Oracle functions (`#[rr::only_spec]`: content_hash, root_signature_ok, delegated_signature_check, issuer_key_id).
# Adapted from scripts/check-no-admitted.sh (iris/i4-refinedrust @ 707d5e6).
set -eo pipefail
cd "$(dirname "$0")"
dirs=(theories)
for d in crate/output/*/proofs; do [ -d "$d" ] && dirs+=("$d"); done
if grep -rnE '\b(Admitted|admit|give_up)\b' --include='*.v' "${dirs[@]}"; then
  echo "FAIL: Admitted/admit in ${dirs[*]}" >&2; exit 1
fi
if grep -rnE '^\s*(Axiom|Parameter|Axioms|Parameters|Conjecture|Hypothesis)\b' --include='*.v' "${dirs[@]}"; then
  echo "FAIL: Axiom/Parameter in ${dirs[*]}" >&2; exit 1
fi
if grep -rn 'rr::trust_me' crate/src; then echo "FAIL: trust_me" >&2; exit 1; fi
n=$(grep -c 'rr::only_spec' crate/src/tcb/dag.rs)
others=$(grep -rln 'rr::only_spec' crate/src --include='*.rs' | grep -v 'crate/src/tcb/dag.rs' || true)
if [ "$n" != 4 ] || [ -n "$others" ]; then
  echo "FAIL: expected exactly the 4 declared Oracle only_spec functions in dag.rs (found $n; others: $others)" >&2; exit 1
fi
echo "OK: no Admitted/Axiom; assumptions = 4 Oracle functions (only_spec) + the RefinedRust/Iris/Rocq trusted base"
