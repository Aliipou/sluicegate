"""
Coverage tests (batch 10) added on the `nazariye-azadi` branch.

Targets the LangChain/Anthropic adapter edges, the audit loader blank-line
skip, RightsClaim.covers on an invalid claim, and goal-tree violation
aggregation.
"""
from __future__ import annotations

from unittest.mock import Mock

import pytest

from authgate.adapters.anthropic import AnthropicKernelAdapter
from authgate.adapters.langchain import FreedomTool
from authgate.kernel.audit import AuditLog
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.goals import GoalVerificationResult
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import FreedomVerifier, VerificationResult


def _human(name="Alice"):
    return Entity(name, AgentType.HUMAN)


def _machine(name="Bot"):
    return Entity(name, AgentType.MACHINE)


def _res(name="doc"):
    return Resource(name, ResourceType.FILE)


# --------------------------------------------------------------------------- #
# adapters/langchain.py
# --------------------------------------------------------------------------- #

def test_freedom_tool_without_verifier_is_refused():
    # Changed on purpose 2026-12-30 (owner decision): this was
    # test_freedom_tool_without_verifier_is_noop and expected the tool to run unchecked,
    # which fixed a fail-open. That behaviour is not a compatibility contract.
    body = Mock(return_value=10)

    class MyTool(FreedomTool):
        name = "t"

        def _run(self, x):
            return body(x)

    tool = MyTool()
    with pytest.raises(PermissionError, match="set both kernel_verifier and kernel_agent"):
        tool.run(5)
    with pytest.raises(PermissionError, match="set both kernel_verifier and kernel_agent"):
        tool._run(5)
    body.assert_not_called()


def test_freedom_tool_subclass_without_langchain_installed(monkeypatch):
    import sys
    # Force the langchain_core import inside __init_subclass__ to fail, exercising
    # the ImportError fallback (lines 148-149)
    monkeypatch.setitem(sys.modules, "langchain_core", None)
    monkeypatch.setitem(sys.modules, "langchain_core.tools", None)

    # Setup changed on purpose 2026-12-30 (owner decision): the tool had no verifier and ran
    # unchecked. What this test expects is the same as before.
    reg = OwnershipRegistry()
    reg.register_machine(_machine(), _human())

    class NoLangChainTool(FreedomTool):
        name = "nlc"
        kernel_verifier = FreedomVerifier(reg)
        kernel_agent = _machine()
        kernel_resources_read = []

        def _run(self, x):
            return x + 1

    assert NoLangChainTool().run(1) == 2


# --------------------------------------------------------------------------- #
# adapters/anthropic.py
# --------------------------------------------------------------------------- #

class _Block:
    type = "tool_use"

    def __init__(self, name, id):
        self.name = name
        self.id = id
        self.input = {}


def test_anthropic_check_block_blocks_unauthorized():
    reg = OwnershipRegistry()
    bot = _machine()
    reg.register_machine(bot, _human())
    adapter = AnthropicKernelAdapter(
        verifier=FreedomVerifier(reg),
        agent=bot,
        resource_map={"write_file": ([], [_res("secret")])},  # bot holds no claim
    )
    with pytest.raises(PermissionError):  # line 71
        adapter.check_block(_Block("write_file", "blk-1"))


# --------------------------------------------------------------------------- #
# kernel/audit.py — loader skips blank lines
# --------------------------------------------------------------------------- #

def test_audit_load_from_file_skips_blank_lines(tmp_path):
    logfile = tmp_path / "log.jsonl"
    log = AuditLog(path=str(logfile))
    log.record(VerificationResult("a1", True, (), (), 1.0, False))
    # Inject a blank line into the JSONL file
    content = logfile.read_text(encoding="utf-8")
    logfile.write_text(content + "\n\n", encoding="utf-8")

    loaded = AuditLog.load_from_file(str(logfile))  # line 242: blank line skipped
    assert len(loaded) == 1


# --------------------------------------------------------------------------- #
# kernel/entities.py — covers() on an invalid (zero-confidence) claim
# --------------------------------------------------------------------------- #

def test_rights_claim_covers_false_when_invalid():
    claim = RightsClaim(_human(), _res(), can_read=True, confidence=0.0)
    assert claim.is_valid() is False
    assert claim.covers("read") is False  # line 169


# --------------------------------------------------------------------------- #
# kernel/goals.py — all_violations aggregates subgoal violations
# --------------------------------------------------------------------------- #

def test_goal_all_violations_includes_subgoals():
    child = GoalVerificationResult(
        goal_id="child",
        result=VerificationResult("child", False, ("subgoal denied",), (), 0.0, False),
        subgoal_results=(),
    )
    parent = GoalVerificationResult(
        goal_id="parent",
        result=VerificationResult("parent", True, (), (), 1.0, False),
        subgoal_results=(child,),
    )
    violations = parent.all_violations  # line 82 extends with child's violations
    assert ("child", "subgoal denied") in violations
    assert parent.fully_permitted is False
