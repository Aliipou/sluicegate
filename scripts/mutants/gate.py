#!/usr/bin/env python3
"""cargo-mutants gate: fail on any MISSED (or TIMEOUT) mutant not in the allowlist.

    gate.py <results-dir> <allowlist> <expected-shards>

<results-dir> holds one cargo-mutants output directory per shard, named
shard-<k>/mutants.out (k = 0..expected-shards-1). The gate fails if
  * a shard's output is missing (a shard that did not run cannot pass),
  * a shard's outcomes.json has no Baseline entry, or the baseline (unmutated
    tests) did not succeed,
  * any shard tested zero mutants (an empty shard proves nothing),
  * a mutant was MISSED or TIMED OUT and is not allowlisted,
  * an allowlist entry has no written justification, or matches no mutant
    (a stale entry would silently allow a future survivor of the same name).

Allowlist format, one entry per line ('#' starts a comment line):
    <file>:<line>:<col>: <mutation description> | <justification>
where the left side is the full cargo-mutants mutant name, location included, e.g.
    src/tcb/dag.rs:41:17: replace > with >= in validate_chain | equivalent because ...
Keying by location means an entry allows exactly one mutant: a new survivor with the
same description elsewhere in the file is not silently allowed, and an entry whose
line moved goes stale and fails the gate until it is re-justified.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LOC = re.compile(r"^[^:\s]+:\d+:\d+: \S.*$")


def norm(name: str) -> str:
    return " ".join(name.split())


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
        if not LOC.match(name.strip()):
            errors.append(f"allowlist entry is not keyed by <file>:<line>:<col>: {raw!r}")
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
        outcomes = data.get("outcomes", [])
        baselines = [o for o in outcomes if o.get("scenario") == "Baseline"]
        if not baselines:
            errors.append(f"shard {k}: outcomes.json has no Baseline entry (unmutated tests never ran)")
        for o in baselines:
            if o.get("summary") != "Success":
                errors.append(f"shard {k}: baseline (unmutated) tests did not pass: {o.get('summary')}")
        mutant_outcomes = [o for o in outcomes if o.get("scenario") != "Baseline"]
        shard_lists = {kind: read_lines(out / f"{kind}.txt") for kind in totals}
        shard_tested = sum(len(v) for v in shard_lists.values())
        if shard_tested == 0 or not mutant_outcomes:
            errors.append(f"shard {k}: tested 0 mutants")
        elif shard_tested != len(mutant_outcomes):
            errors.append(f"shard {k}: {len(mutant_outcomes)} mutant outcomes but {shard_tested} listed in *.txt")
        for kind in totals:
            totals[kind] += shard_lists[kind]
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
