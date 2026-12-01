"""Binding of a legitimacy verdict to the exact call being executed (THREAT_MODEL OWN-4).

Before this change a PolicyDecision was bound to the action only by ``action_id``
(an id the agent itself chooses), and an action object without ``action_id``
skipped the check entirely. These tests pin the fail-closed behaviour.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from authgate.integrations.legitimacy import (
    PolicyContractError,
    PolicyDecision,
    Verdict,
    compute_action_digest,
    enforce_legitimacy,
    parse_policy_decision,
)
from authgate.kernel.audit import AuditLog
from authgate.kernel.call_gate import CallGate
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier


def _gate():
    alice = Entity("alice", AgentType.HUMAN)
    bot = Entity("bot", AgentType.MACHINE)
    sales = Resource("sales-data", ResourceType.DATASET, scope="/data/alice/sales/")
    reg = OwnershipRegistry()
    reg.register_machine(bot, alice)
    reg.add_claim(RightsClaim(alice, sales, can_read=True, can_delegate=True))
    reg.delegate(RightsClaim(bot, sales, can_read=True), delegated_by=alice)
    gate = CallGate(FreedomVerifier(reg, freeze=False, audit_log=AuditLog()))
    ran: list[str] = []

    def read_sales(path: str) -> str:
        ran.append(path)
        return f"DATA:{path}"

    gate.register("read_sales", read_sales)
    action = Action("read-sales", actor=bot, resources_read=[sales])
    return gate, action, ran


def _allow(**extra) -> PolicyDecision:
    return PolicyDecision(verdict=Verdict.ALLOW, action_id="read-sales", **extra)


def test_digest_is_canonical_over_argument_order():
    a = compute_action_digest("x", "t", {"b": 1, "a": 2})
    b = compute_action_digest("x", "t", {"a": 2, "b": 1})
    assert a == b and len(a) == 64


def test_matching_digest_executes():
    gate, action, ran = _gate()
    digest = compute_action_digest("read-sales", "read_sales", {"path": "/x"})
    result = enforce_legitimacy(_allow(action_digest=digest), gate, action,
                                "read_sales", {"path": "/x"})
    assert result.permitted is True
    assert ran == ["/x"]


def test_digest_for_other_arguments_is_rejected():
    gate, action, ran = _gate()
    digest = compute_action_digest("read-sales", "read_sales", {"path": "/x"})
    result = enforce_legitimacy(_allow(action_digest=digest), gate, action,
                                "read_sales", {"path": "/everything"})
    assert result.permitted is False
    assert "action_digest does not match" in (result.denied_reason or "")
    assert ran == []


def test_digest_for_other_tool_is_rejected():
    gate, action, ran = _gate()
    digest = compute_action_digest("read-sales", "some_other_tool", {"path": "/x"})
    result = enforce_legitimacy(_allow(action_digest=digest), gate, action,
                                "read_sales", {"path": "/x"})
    assert result.permitted is False
    assert ran == []


def test_require_digest_rejects_decision_without_one():
    gate, action, ran = _gate()
    result = enforce_legitimacy(_allow(), gate, action, "read_sales", {"path": "/x"},
                                require_digest=True)
    assert result.permitted is False
    assert "no action_digest" in (result.denied_reason or "")
    assert ran == []


def test_action_without_action_id_fails_closed():
    gate, _action, ran = _gate()
    no_id = SimpleNamespace(actor=None)
    result = enforce_legitimacy(_allow(), gate, no_id, "read_sales", {"path": "/x"})
    assert result.permitted is False
    assert "action_id must be an exact str" in (result.denied_reason or "")
    assert ran == []


def test_non_json_arguments_fail_closed_when_digest_checked():
    gate, action, ran = _gate()
    digest = compute_action_digest("read-sales", "read_sales", {"path": "/x"})
    result = enforce_legitimacy(_allow(action_digest=digest), gate, action,
                                "read_sales", {"path": float("nan")})
    assert result.permitted is False
    assert ran == []


@pytest.mark.parametrize("bad", ["ABC", "g" * 64, "a" * 63, 12345])
def test_parser_rejects_malformed_digest(bad):
    with pytest.raises(PolicyContractError):
        parse_policy_decision({"verdict": "ALLOW", "action_id": "a", "action_digest": bad})


def test_digest_round_trips_through_wire_format():
    digest = compute_action_digest("read-sales", "read_sales", {"path": "/x"})
    wire = _allow(action_digest=digest).to_dict()
    assert parse_policy_decision(wire).action_digest == digest
