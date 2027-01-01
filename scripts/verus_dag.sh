#!/usr/bin/env bash
# Run Verus on the REAL authgate-kernel crate (crate root src/lib.rs). The specs/proofs live in
# src/tcb/dag.rs behind cfg(verus_keep_ghost); see status/VERUS_DIRECT.md.
# Prerequisites: `verus` on PATH (official release zip) and its pinned toolchain installed.
# Usage (from authgate-kernel/):
#   VERUS_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu bash ../scripts/verus_dag.sh [extra verus args]
# The dependencies are built here with the Verus toolchain; the rlib of each DIRECT dependency is taken from
# cargo's own JSON artifact messages (no guessing of file names or target directories).
set -euo pipefail
TC="${VERUS_TOOLCHAIN:?set VERUS_TOOLCHAIN to the toolchain named in verus version.json}"
json="$(mktemp)"
cargo "+$TC" build --lib --no-default-features --locked --message-format=json > "$json"
mapfile -t args < <(python3 - "$json" <<'PY'
import json, os, sys
want = {"serde", "serde_json", "ed25519_dalek", "sha2", "rand_core", "hex", "subtle", "zeroize"}
found, dirs = {}, set()
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact":
        continue
    name = m["target"]["name"].replace("-", "_")
    for f in m["filenames"]:
        if f.endswith((".rlib", ".rmeta", ".so", ".dll", ".dylib")):
            dirs.add(os.path.dirname(f))
        if name in want and f.endswith(".rlib"):
            found[name] = f
missing = sorted(want - set(found))
if missing:
    sys.exit("missing rlibs for direct dependencies: %s" % missing)
for d in sorted(dirs):
    print("-L"); print("dependency=" + d)
for n in sorted(found):
    print("--extern"); print("%s=%s" % (n, found[n]))
PY
)
[ "${#args[@]}" -gt 0 ] || { echo "no dependency arguments computed" >&2; exit 2; }
set -x
verus src/lib.rs --crate-type=lib --crate-name authgate_kernel --edition=2021 "${args[@]}" "$@"
