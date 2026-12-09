"""Fail if entry-point docs still claim results this CI does not produce.

Scans README, SECURITY, STATUS, and ARCHITECTURE only. Other documents are
left to the open docs fold (PR #27) rather than rewritten here.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    ROOT / "README.md",
    ROOT / "SECURITY.md",
    ROOT / "STATUS.md",
    ROOT / "ARCHITECTURE.md",
)
# Substrings, compared case-insensitively. Phrases are the overclaims called
# out for these files: Kani-as-proof, a closed engineering bar, a verified TCB.
FORBIDDEN = (
    "zero open engineering gaps",
    "all original engineering gaps closed",
    "verified tcb",
    "kani proved",
    "checked by kani",
    "subject to kani",
    "301 library tests",
    "every claim below is backed by",
    "kani:",
)


def main() -> None:
    failed = False
    for path in FILES:
        text = path.read_text(encoding="utf-8").lower()
        for phrase in FORBIDDEN:
            if phrase in text:
                print(f"{path.relative_to(ROOT)}: still contains {phrase!r}")
                failed = True
    if failed:
        raise SystemExit(1)
    print("doc honesty: entry-point claims match what CI runs")


if __name__ == "__main__":
    main()
