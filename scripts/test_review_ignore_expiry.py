"""Reviewer tests for PR #29: the RUSTSEC-2026-0620 ignore must expire and be enforced."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPIRY = "2027-01-31"


def _code_lines(path: Path):
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            yield s


def test_ignore_ids_in_ci_match_deny_toml():
    deny = (ROOT / "authgate-kernel" / "deny.toml").read_text(encoding="utf-8")
    deny_ids = set(re.findall(r'^\s*"(RUSTSEC-[\d-]+)"', deny, re.M))
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci_ids = set(re.findall(r"--ignore (RUSTSEC-[\d-]+)", ci))
    assert deny_ids == ci_ids


def test_expiry_is_machine_enforced_not_only_a_comment():
    # Any non-comment line in workflows/scripts that mentions the expiry date
    # or compares the current date with it would count as enforcement.
    hits = []
    for p in list((ROOT / ".github" / "workflows").glob("*.yml")) + list((ROOT / "scripts").glob("*")):
        if p.name.startswith("test_review_") or not p.is_file():
            continue
        try:
            lines = list(_code_lines(p))
        except UnicodeDecodeError:
            continue
        hits += [(p.name, l) for l in lines if EXPIRY in l]
    deny_code = [l for l in _code_lines(ROOT / "authgate-kernel" / "deny.toml") if EXPIRY in l]
    assert hits or deny_code, (
        f"{EXPIRY} appears only in comments; after that date CI still ignores RUSTSEC-2026-0620"
    )
