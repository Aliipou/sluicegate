#!/usr/bin/env bash
# Usage: VERUS=/path/to/verus RUSTC=/path/to/verus-pinned/rustc bash run.sh [lib.rs] [extra verus args]
# Builds the stand-in crates with the Verus-pinned rustc, then runs Verus on the harness.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${OUT:-$here/out}"; mkdir -p "$out"
root="${1:-$here/lib.rs}"; shift || true
for c in signature ed25519 ed25519_dalek sha2 subtle; do   # dependency order
  "$RUSTC" --edition 2021 --crate-type rlib --crate-name "$c" "$here/fake/$c.rs" -o "$out/lib$c.rlib" -L "$out" \
    --extern "signature=$out/libsignature.rlib" --extern "ed25519=$out/libed25519.rlib" 2>/dev/null \
  || "$RUSTC" --edition 2021 --crate-type rlib --crate-name "$c" "$here/fake/$c.rs" -o "$out/lib$c.rlib" -L "$out"
done
"$VERUS" "$root" --crate-type=lib --edition=2021 --crate-name authgate_kernel -L "$out" \
  --extern "ed25519_dalek=$out/libed25519_dalek.rlib" --extern "sha2=$out/libsha2.rlib" \
  --extern "subtle=$out/libsubtle.rlib" "$@"
