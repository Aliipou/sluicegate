"""D-25: every C symbol the Go binding calls is declared in the C header.

Repo-level half of the C ABI guard; authgate-kernel/src/binding_guard_tests.rs checks
header <-> ffi.rs inside the crate (cargo-mutants copies only the crate directory).
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "authgate-kernel" / "include" / "freedom_kernel.h"
GO_DIR = ROOT / "authgate-kernel-go"


def _declared() -> set[str]:
    return set(re.findall(r"^int32_t\s+(\w+)\s*\(", HEADER.read_text(encoding="utf-8"), re.M))


def test_header_declares_the_gate_entry() -> None:
    assert "freedom_kernel_verify" in _declared()


def test_go_binding_calls_only_declared_symbols() -> None:
    go_files = sorted(GO_DIR.rglob("*.go"))
    assert go_files, "no Go binding sources found"
    calls: set[str] = set()
    for f in go_files:
        calls |= set(re.findall(r"\bC\.(freedom_kernel_\w+)", f.read_text(encoding="utf-8")))
    assert calls, "the Go binding calls no freedom_kernel_ symbol"
    missing = calls - _declared()
    assert not missing, f"Go calls symbols the header does not declare: {sorted(missing)}"
