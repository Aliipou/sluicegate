"""Reviewer tests for PR #28 (scripts/ci_doc_honesty.py). Not part of the PR."""
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ci_doc_honesty", ROOT / "scripts" / "ci_doc_honesty.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


@pytest.mark.parametrize("claim", [
    "Every line of the TCB is Kani-verified.",
    "Kani proves determinism of verify.",
    "The TCB is formally verified.",
    "Every claim below is backed by Kani harnesses.",
    "Zero open engineering gaps remain.",
    "## What is verified",
])
def test_rephrased_overclaim_is_rejected(claim, tmp_path, monkeypatch):
    f = tmp_path / "README.md"
    f.write_text(claim + "\n", encoding="utf-8")
    monkeypatch.setattr(mod, "FILES", (f,))
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    with pytest.raises(SystemExit):
        mod.main()


def test_architecture_does_not_claim_delegate_is_enforced():
    # SG-6 / gap_parent_lacks_right_delegate: dag.rs does not require DELEGATE.
    text = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "DELEGATE` right itself must be explicitly held" not in text


def test_architecture_inv_depth_not_attributed_to_engine():
    # INV-DEPTH row names engine.rs guard [4]; the only chain-depth bound is dag.rs.
    text = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
    row = [l for l in text.splitlines() if l.startswith("| INV-DEPTH")][0]
    eng = (ROOT / "authgate-kernel" / "src" / "engine.rs").read_text(encoding="utf-8")
    assert "depth" not in eng.lower()  # engine.rs has no depth logic at all
    assert "engine.rs" not in row


@pytest.mark.parametrize("rel", ["formal/README.md", "examples/kubernetes/README.md"])
def test_other_docs_do_not_claim_kani_results(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    assert not re.search(r"checked by Kani|Kani harnesses cover", text)

