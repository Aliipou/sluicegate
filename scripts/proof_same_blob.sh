#!/usr/bin/env bash
# The proofs, the tests and the shipped build must be about the SAME dag.rs and types.rs. Each mode compares what one
# tool read with the git blobs of the checked-out commit, so equality carries over between jobs and workflows.
#
#   proof_same_blob.sh tree    <crate dir>             the files on disk are the committed blobs (cargo, Verus)
#   proof_same_blob.sh depinfo <crate dir> <file.d>    rustc compiled exactly these paths (cargo's dep-info)
#   proof_same_blob.sh llbc    <crate dir> <file.llbc> the source text embedded by Charon is the committed blob (Aeneas)
#
# Exit 0 only if every file matches. Needs git, and jq for llbc.
set -euo pipefail
FILES=(src/lib.rs src/tcb/mod.rs src/tcb/dag.rs src/tcb/types.rs)
mode="${1:?mode: tree | depinfo | llbc}"
crate="$(cd "${2:?crate dir}" && pwd)"
fail=0

report() { # file, wanted blob, found blob
  if [ "$2" = "$3" ]; then echo "same blob  $1  $3  ($mode)"
  else echo "DIFFERENT  $1  committed $2, $mode read $3"; fail=1; fi
}

committed() { git -C "$crate" rev-parse --verify "HEAD:./$1"; }

case "$mode" in
  tree)
    for f in "${FILES[@]}"; do
      want="$(committed "$f")"
      report "$f" "$want" "$(git -C "$crate" hash-object --no-filters -- "$f")"
    done
    ;;
  depinfo)
    dep="${3:?dep-info file}"
    for f in "${FILES[@]}"; do
      grep -qE "(^|[ /])${f//./\\.}([ :]|\$)" "$dep" || { echo "NOT COMPILED $f (absent from $dep)"; fail=1; }
    done
    # any dag.rs / types.rs that rustc read from another place
    others="$(tr ' ' '\n' < "$dep" | tr -d ':\\' | grep -E '(^|/)(dag|types)\.rs$' | grep -vE '(^|/)src/tcb/(dag|types)\.rs$' | sort -u || true)"
    if [ -n "$others" ]; then echo "ANOTHER dag.rs / types.rs was compiled: $others"; fail=1; fi
    if [ "$fail" = 0 ]; then echo "rustc compiled src/tcb/dag.rs and src/tcb/types.rs, and no other file of these names"; fi
    ;;
  llbc)
    llbc="${3:?llbc file}"
    tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
    for f in "${FILES[@]}"; do
      want="$(committed "$f")"
      jq -j --arg f "$f" '.translated.files[] | select((.name | objects | .Local) == $f) | .contents // empty' "$llbc" > "$tmp"
      if [ ! -s "$tmp" ]; then echo "NO SOURCE TEXT for $f in $llbc"; fail=1; continue; fi
      report "$f" "$want" "$(git hash-object --no-filters --stdin < "$tmp")"
    done
    ;;
  *) echo "unknown mode $mode"; exit 2 ;;
esac
exit "$fail"
