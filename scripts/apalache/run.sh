#!/usr/bin/env bash
# Apalache gate for formal/apalache/APA_AuthGateV3.tla.
#
#   scripts/apalache/run.sh <path-to-apalache-mc> [bounded-length]
#
# Every check states its expected outcome. A check expected to hold passes only on
# exit 0 AND the line "The outcome is: NoError". A check expected to fail (witness
# queries and violated-invariant fixtures) passes only on exit 12 AND
# "The outcome is: Error". Anything else (type error, parse error, crash, timeout,
# a fixture that did not actually change the model) fails the gate.
set -uo pipefail

APA="${1:?usage: run.sh <apalache-mc> [length]}"
LEN="${2:-10}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPEC_DIR="$ROOT/formal/apalache"
SPEC="APA_AuthGateV3.tla"
WORK="$(mktemp -d)"
LOGS="${APALACHE_LOGS:-$ROOT/apalache-logs}"
mkdir -p "$LOGS"
fail=0
results=()

run() { # name expect(hold|fail) dir spec args...
  local name="$1" expect="$2" dir="$3" spec="$4"; shift 4
  local log="$LOGS/$name.log" rc
  echo "::group::$name (expect: $expect)"
  ( cd "$dir" && "$APA" check --out-dir="$WORK/out-$name" "$@" "$spec" ) >"$log" 2>&1
  rc=$?
  grep -E "The outcome is|Checker reports|EXITCODE|violated|rror" "$log" | tail -8
  echo "::endgroup::"
  local ok=0
  if [ "$expect" = hold ]; then
    [ "$rc" -eq 0 ] && grep -q "The outcome is: NoError" "$log" && ok=1
  else
    [ "$rc" -eq 12 ] && grep -q "The outcome is: Error" "$log" && ok=1
  fi
  if [ "$ok" -eq 1 ]; then
    results+=("PASS  $name (expected $expect, exit $rc)")
  else
    results+=("FAIL  $name (expected $expect, exit $rc)  -> $log")
    fail=1
  fi
}

# Make a violated-invariant fixture: a copy of the model with one guard removed.
# The sed expression must change the file, or the fixture would silently be the
# correct model and "expected fail" could never be observed for the right reason.
mutant() { # name sed-expr
  local d="$WORK/fixture-$1"
  mkdir -p "$d"
  sed -e "$2" "$SPEC_DIR/$SPEC" >"$d/$SPEC"
  if cmp -s "$SPEC_DIR/$SPEC" "$d/$SPEC"; then
    echo "fixture $1: sed expression did not change the model" >&2
    results+=("FAIL  fixture-$1 (no-op mutation)")
    fail=1
  fi
  FIX_DIR="$d"
}

M="--init=Init --next=Next"

# All results below hold for the finite instance in APA_AuthGateV3.tla only.
# 1. Bounded symbolic check of Safety (the ten MC invariants + ExpiryBinding), every
#    trace of LEN steps of this instance.
run bounded hold "$SPEC_DIR" "$SPEC" $M --inv=Safety --length="$LEN"

# 2. Inductive invariant IndInv = TypeOK /\ Safety: base and step together cover traces
#    of every length of this instance. The implies-safety run is definitional
#    (IndInv contains Safety): a sanity check, not evidence.
run inductive-base hold "$SPEC_DIR" "$SPEC" $M --inv=IndInv --length=0
run inductive-step hold "$SPEC_DIR" "$SPEC" --init=IndInv --next=Next --inv=IndInv --length=1
run inductive-implies-safety hold "$SPEC_DIR" "$SPEC" --init=IndInv --next=Next --inv=Safety --length=0

# 3. Non-vacuity: each witness invariant must be VIOLATED (the behaviour is reachable).
run witness-permit fail "$SPEC_DIR" "$SPEC" $M --inv=NoPermit --length=3
run witness-delegated-permit fail "$SPEC_DIR" "$SPEC" $M --inv=NoDelegatedPermit --length=3
run witness-revoked-deny fail "$SPEC_DIR" "$SPEC" $M --inv=NoRevokedDeny --length=4
run witness-strict-subset-permit fail "$SPEC_DIR" "$SPEC" $M --inv=NoStrictSubsetPermit --length=3
run witness-short-expiry-permit fail "$SPEC_DIR" "$SPEC" $M --inv=NoShortLivePermit --length=3
run witness-r2-permit fail "$SPEC_DIR" "$SPEC" $M --inv=NoR2Permit --length=3

# 4. Self-test fixtures: a broken kernel model must be caught, bounded AND inductive.
mutant norevoke '/c.proof_hash \\notin revoked_set_var}/s/c.proof_hash \\notin revoked_set_var/TRUE/'
d="$FIX_DIR"
run fixture-norevoke-bounded fail "$d" "$SPEC" $M --inv=Safety --length="$LEN"
run fixture-norevoke-inductive fail "$d" "$SPEC" --init=IndInv --next=Next --inv=IndInv --length=1
mutant noidentity 's/IF \/\\ Hash(st.cur.issuer_pubkey) = parent.subject_id/IF \/\\ TRUE/'
d="$FIX_DIR"
run fixture-noidentity-bounded fail "$d" "$SPEC" $M --inv=Safety --length="$LEN"
# The guards that were constant-true on the TLC MC instance (verifier finding S2): each
# must now matter. Attenuation, ExpiryBinding and ResourceBinding catch them.
mutant nosubset 's/st\.cur\.rights \\subseteq parent\.rights/TRUE/'
d="$FIX_DIR"
run fixture-nosubset-bounded fail "$d" "$SPEC" $M --inv=Safety --length="$LEN"
mutant noexpiry 's/c\.expiry >= now$/TRUE/'
d="$FIX_DIR"
run fixture-noexpiry-bounded fail "$d" "$SPEC" $M --inv=Safety --length="$LEN"
mutant noresource 's/c\.resource_hash = action\.resource_hash$/TRUE/'
d="$FIX_DIR"
run fixture-noresource-bounded fail "$d" "$SPEC" $M --inv=Safety --length="$LEN"

echo
echo "== Apalache gate summary (length=$LEN)"
printf '%s\n' "${results[@]}"
if [ "${#results[@]}" -ne 16 ]; then
  echo "expected 16 results, got ${#results[@]}" >&2
  fail=1
fi
exit "$fail"
