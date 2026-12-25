#!/usr/bin/env bash
# RefinedRust proof gate (status/REFINEDRUST_DAG.md). Fails on any Admitted/admit/give_up/Axiom/Parameter in the
# spec theory and the persistent proofs, on any `trust_me`, and unless the ONLY assumed functions are the 4 declared
# Oracle functions + proof_at (D3) (`#[rr::only_spec]`: content_hash, root_signature_ok, delegated_signature_check, issuer_key_id).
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
n=$(grep -cE '^\s*#\[rr::only_spec' crate/src/tcb/dag.rs)
others=$(grep -rlnE '^\s*#\[rr::only_spec' crate/src --include='*.rs' | grep -v 'crate/src/tcb/dag.rs' || true)  # attribute lines only (not doc comments)
# D3: 4 Oracle functions + proof_at (Vec indexing; the pinned stdlib has no Vec Index spec).
names=$(grep -A1 'rr::only_spec' crate/src/tcb/dag.rs | grep -oE 'fn [a-z_]+' | sort | tr '\n' ' ')
want="fn content_hash fn delegated_signature_check fn issuer_key_id fn proof_at fn root_signature_ok "
if [ "$n" != 5 ] || [ -n "$others" ] || [ "$names" != "$want" ]; then
  echo "FAIL: expected exactly the 4 Oracle functions + proof_at as only_spec in dag.rs (found $n: $names; others: $others)" >&2; exit 1
fi
echo "OK: no Admitted/Axiom; assumptions = 4 Oracle functions + proof_at (only_spec) + the RefinedRust/Iris/Rocq trusted base"
