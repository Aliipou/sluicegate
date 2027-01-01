#!/usr/bin/env bash
# Justifies the ghost exclusion of the TCB LOC gate (scripts/tcb_exec_loc.py): the crate built with every ghost span
# REMOVED must have the same MIR as the real crate. If a span the counter excluded held executable code, removing it
# changes the MIR (or breaks the build) and this fails.
# Usage: bash scripts/tcb_ghost_mir_check.sh <crate dir, e.g. authgate-kernel> <stripped dir from --strip-to> <out dir>
# Source positions (file.rs:line:col) are masked: removing lines shifts them. `--profile check` builds dependencies as
# metadata only, so rustc may exit non-zero ("missing optimized MIR" of a dependency) AFTER writing this crate's MIR;
# the exit code is therefore not used, the MIR file is (it must exist and contain the TCB entry points).
set -uo pipefail
crate="$(cd "$1" && pwd)"; stripped="$(cd "$2" && pwd)"; out="$3"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
work="$out/stripped-crate"; rm -rf "$work" "$out"/*.mir "$out"/*.norm; mkdir -p "$work"
( cd "$crate" && tar --exclude=./target -cf - . ) | ( cd "$work" && tar -xf - )
n=0
for f in "$stripped"/*.rs; do
  [ -f "$work/src/tcb/$(basename "$f")" ] || { echo "no src/tcb/$(basename "$f") in the crate"; exit 2; }
  cp "$f" "$work/src/tcb/$(basename "$f")"; n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "no stripped files"; exit 2; }
for pair in "real:$crate" "stripped:$work"; do
  name="${pair%%:*}"; dir="${pair#*:}"
  (cd "$dir" && cargo rustc --lib --no-default-features --profile check -- --emit=mir="$out/$name.mir" > "$out/$name.log" 2>&1)
  if [ ! -s "$out/$name.mir" ] || ! grep -q "fn validate_chain(" "$out/$name.mir" || ! grep -q "fn check_node(" "$out/$name.mir"; then
    echo "no MIR for the $name crate (build failed?)"; tail -30 "$out/$name.log"; exit 1
  fi
  sed -E 's/[A-Za-z0-9_]+\.rs:[0-9]+:[0-9]+: [0-9]+:[0-9]+/F.rs:L:C/g' "$out/$name.mir" > "$out/$name.norm"
done
if cmp -s "$out/real.norm" "$out/stripped.norm"; then
  echo "GHOST-STRIPPED MIR IDENTICAL ($n files stripped, $(wc -l < "$out/real.norm") MIR lines)"
  sha256sum "$out/real.norm" "$out/stripped.norm"
else
  echo "MIR DIFFERS: a span counted as ghost changes the executable code"; diff "$out/real.norm" "$out/stripped.norm" | head -40
  exit 1
fi
