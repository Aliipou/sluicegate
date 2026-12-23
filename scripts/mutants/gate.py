#!/usr/bin/env python3
"""cargo-mutants gate: fail on any MISSED (or TIMEOUT) mutant not in the allowlist.

    gate.py <results-dir> <allowlist> <expected-shards>

<results-dir> holds one cargo-mutants output directory per shard, named
shard-<k>/mutants.out (k = 0..expected-shards-1). The gate fails if
  * a shard's output is missing (a shard that did not run cannot pass),
  * a shard's baseline (unmutated tests) did not succeed,
  * no mutant was tested at all,
  * a mutant was MISSED or TIMED OUT and is not allowlisted,
  * an allowlist entry has no written justification, or matches no mutant
    (a stale entry would silently allow a future survivor of the same name).

Allowlist format, one entry per line ('#' starts a comment line):
    <file>: <mutation description> | <justification>
where the left side is the cargo-mutants mutant name without :line:col, e.g.
    src/tcb/dag.rs: replace > with >= in validate_chain | equivalent because ...
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LOC = re.compile(r"^(?P<file>[^:]+):\d+:\d+: (?P<desc>.*)$")


def norm(name: str) -> str:
    m = LOC.match(name.strip())
    return f"{m['file']}: {m['desc']}" if m else name.strip()


def read_lines(p: Path) -> list[str]:
    if not p.exists():
        return []
    return [l.rstrip("\n") for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    root, allow_path, shards = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
    errors: list[str] = []

    allow: dict[str, str] = {}
    for raw in read_lines(allow_path):
        if raw.lstrip().startswith("#"):
            continue
        # " | " (space, bar, space) separates name and justification: mutant names
        # themselves contain "||" ("replace || with &&").
        name, sep, why = raw.partition(" | ")
        if not sep or not why.strip():
            errors.append(f"allowlist entry without a justification: {raw!r}")
            continue
        allow[norm(name)] = why.strip()

    totals = {"caught": [], "missed": [], "timeout": [], "unviable": []}
    for k in range(shards):
        out = root / f"shard-{k}" / "mutants.out"
        oj = out / "outcomes.json"
        if not oj.exists():
            errors.append(f"shard {k}: no {oj} (the shard did not run to completion)")
            continue
        data = json.loads(oj.read_text(encoding="utf-8"))
        for o in data.get("outcomes", []):
            if o.get("scenario") == "Baseline" and o.get("summary") != "Success":
                errors.append(f"shard {k}: baseline (unmutated) tests did not pass: {o.get('summary')}")
        for kind in totals:
            totals[kind] += read_lines(out / f"{kind}.txt")
        if data.get("missed", 0) != len(read_lines(out / "missed.txt")):
            errors.append(f"shard {k}: outcomes.json missed={data.get('missed')} disagrees with missed.txt")

    tested = sum(len(v) for v in totals.values())
    print(f"mutants: {tested} tested; caught {len(totals['caught'])}, missed {len(totals['missed'])}, "
          f"timeout {len(totals['timeout'])}, unviable {len(totals['unviable'])}")
    if tested == 0:
        errors.append("no mutant was tested (empty --file set or nothing ran)")

    used = set()
    for kind in ("missed", "timeout"):
        for name in totals[kind]:
            key = norm(name)
            if key in allow:
                used.add(key)
                print(f"  ALLOWED {kind.upper():7} {name}\n          because: {allow[key]}")
            else:
                print(f"  SURVIVOR {kind.upper():7} {name}")
                errors.append(f"{kind} mutant not allowlisted: {name}")
    for key in sorted(set(allow) - used):
        errors.append(f"stale allowlist entry (no such surviving mutant): {key}")

    if errors:
        print("\nMUTANTS GATE: FAIL")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("\nMUTANTS GATE: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
