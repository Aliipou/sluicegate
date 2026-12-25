#!/usr/bin/env bash
# Erasure check: the whole-crate MIR of a normal (non-Verus) build is identical before/after the Verus
# annotations, once source line:col positions (embedded in closure/impl names) are masked.
# Usage: bash mir_erasure.sh <base-checkout> <annotated-checkout> <outdir>   (each checkout = repo root)
# Note: `--profile check` builds deps as metadata only, so rustc reports "missing optimized MIR" for some
# dependency items AFTER writing this crate's MIR; the dump of the local crate is complete either way.
set -uo pipefail
out="$3"; mkdir -p "$out"
for pair in "base:$1" "after:$2"; do
  n="${pair%%:*}"; d="${pair#*:}"
  (cd "$d/authgate-kernel" && cargo rustc --lib --no-default-features --profile check -- --emit=mir="$out/$n.mir" >/dev/null 2>&1)
  sed -E 's/(dag|types)\.rs:[0-9]+:[0-9]+: [0-9]+:[0-9]+/\1.rs:L:C/g' "$out/$n.mir" > "$out/$n.norm"
done
grep -q "fn validate_chain" "$out/after.norm" || { echo "no MIR for validate_chain"; exit 2; }
if cmp -s "$out/base.norm" "$out/after.norm"; then
  echo "NORMALIZED MIR IDENTICAL ($(wc -l < "$out/base.norm") lines)"; sha256sum "$out/base.norm" "$out/after.norm"
else
  echo "MIR DIFFERS"; diff "$out/base.norm" "$out/after.norm" | head -40; exit 1
fi
