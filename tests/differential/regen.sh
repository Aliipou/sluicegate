#!/usr/bin/env bash
# Regenerate fixtures from the COMMITTED (git HEAD) authgate-kernel, in a scratch copy,
# so uncommitted edits / mutation experiments in the working tree cannot leak into the oracle.
# Usage: PRISTINE_DIR=D:/dt-pristine ./regen.sh   (dir must be empty or non-existent)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
P="${PRISTINE_DIR:-D:/dt-pristine}"
mkdir -p "$P/tests/differential"
git -C "$REPO" archive HEAD authgate-kernel | tar -x -C "$P"
cp -r "$HERE/rust-gen" "$P/tests/differential/"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-D:/sg-target}"
(cd "$P/tests/differential/rust-gen" && cargo build -j 1 --offline)
cp "$CARGO_TARGET_DIR/debug/gen.exe" "$P/gen-pristine.exe" 2>/dev/null || cp "$CARGO_TARGET_DIR/debug/gen" "$P/gen-pristine"
"$P"/gen-pristine* "$HERE/fixtures"
echo "kernel commit: $(git -C "$REPO" rev-parse HEAD)"
echo "oracle binary for the Go test: DT_GEN_BIN=$P/gen-pristine.exe"
