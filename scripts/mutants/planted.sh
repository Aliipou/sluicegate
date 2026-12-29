#!/usr/bin/env bash
# Plants each bug of planted.tsv in the kernel and requires tests/attack_vectors.rs to fail.
# For information it also records what the rest of the Rust suite does with the same bug, and,
# where the old Python model had the rule, whether the old harness noticed the bug there.
# Run it in a throwaway checkout: it edits the kernel sources in place and restores them.
# Usage: scripts/mutants/planted.sh <out-dir> [shard/shards]
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
list="$root/scripts/mutants/planted.tsv"
model="$root/attack_harness/simulation/engine.py"
out=$1; shard=${2:-0/1}
mkdir -p "$out"; out=$(cd "$out" && pwd)
export PYTHONDONTWRITEBYTECODE=1

# $1 file, $2 find, $3 replacement: literal, and exactly one occurrence.
plant() {
  FIND=$2 WITH=$3 perl -0777 -e '
    ($find, $with) = @ENV{"FIND", "WITH"};
    s/\\n/\n/g for $find, $with;
    open F, "<", $ARGV[0] or die; $s = <F>; close F;
    $n = () = $s =~ /\Q$find\E/g;
    $n == 1 or die "expected one occurrence in $ARGV[0], found $n: $find\n";
    $s =~ s/\Q$find\E/$with/;
    open F, ">", $ARGV[0] or die; print F $s; close F;' "$1"
}

others=(--lib)
for t in "$root"/authgate-kernel/tests/*.rs; do
  t=$(basename "$t" .rs)
  [ "$t" = attack_vectors ] || others+=(--test "$t")
done
cd "$root/authgate-kernel"
cargo_test=(cargo test --locked --no-default-features --no-fail-fast)

echo "baseline"
"${cargo_test[@]}" --test attack_vectors "${others[@]}" >"$out/baseline.log" 2>&1 ||
  { tail -60 "$out/baseline.log"; echo "the unmodified kernel fails"; exit 1; }

bad=0; n=0
table="$out/result-${shard%/*}.tsv"
printf 'mutant\tattack vectors\trest of the Rust suite\told harness (its own model)\n' >"$table"
while IFS=$'\t' read -r id file find with pyfind pywith; do
  case "$id" in ''|'#'*) continue ;; esac
  n=$((n + 1))
  [ $(((n - 1) % ${shard#*/})) -eq "${shard%/*}" ] || continue
  cp "$file" "$out/original"
  plant "$file" "$find" "$with"
  if ! cargo test --locked --no-default-features --no-run >"$out/$id.build.log" 2>&1; then
    new="DOES NOT COMPILE"; rest=-; bad=1; tail -30 "$out/$id.build.log"
  else
    if timeout 600 "${cargo_test[@]}" --test attack_vectors >"$out/$id.vectors.log" 2>&1; then
      new=MISSED; bad=1
    elif grep -q '^test result: FAILED' "$out/$id.vectors.log"; then
      new="caught ($(grep -c '^test .* FAILED$' "$out/$id.vectors.log") tests)"
    else
      new="NO TEST RESULT"; bad=1; tail -30 "$out/$id.vectors.log"
    fi
    if timeout 900 "${cargo_test[@]}" "${others[@]}" >"$out/$id.rest.log" 2>&1; then
      rest="MISSED"
    else
      rest="caught by $({ grep -E '^test .* FAILED$' "$out/$id.rest.log" || true; } | sed -E 's/^test (.*) \.\.\. FAILED$/\1/; s/.*:://' | sort | tr '\n' ' ')"
    fi
  fi
  cp "$out/original" "$file"
  old="no such rule"
  if [ "$pyfind" != - ] && [ -f "$model" ]; then
    cp "$model" "$out/original.py"
    plant "$model" "$pyfind" "$pywith"
    if python3 - "$root/attack_harness" >"$out/$id.old.log" 2>&1 <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from simulation.engine import SimulationEngine
failed = [r for r in (s.execute() for s in SimulationEngine()._specs) if r.outcome.name == "FAIL"]
print(len(failed), "failed")
sys.exit(3 if failed else 0)
PY
    then old=missed; else rc=$?; [ "$rc" -eq 3 ] && old="caught ($(head -1 "$out/$id.old.log"))" || { old="BROKE ($rc)"; bad=1; }; fi
    cp "$out/original.py" "$model"
  fi
  printf '%s\t%s\t%s\t%s\n' "$id" "$new" "$rest" "$old" | tee -a "$table"
done <"$list"

{
  echo "| mutant | attack vectors | rest of the Rust suite | old harness (its own model) |"
  echo "|---|---|---|---|"
  tail -n +2 "$table" | sed 's/\t/ | /g; s/^/| /; s/$/ |/'
} >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
exit "$bad"
