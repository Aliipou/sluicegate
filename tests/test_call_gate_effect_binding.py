"""D-22: the Python CallGate owns the effect.

On main (call_gate.py:130-189) the gate verified `action` and then ran
`tool_name(**arguments)` with no link between the two: any registered tool could
run with any arguments under any permitted action, a tool exception after the
effect was reported as a denial, and the audit_log argument was never written.
"""

from __future__ import annotations

import pytest

from authgate.kernel import call_gate as cg
from authgate.kernel.audit import AuditLog
from authgate.kernel.call_gate import CallGate
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier

DATA = Resource("data", ResourceType.FILE, scope="/data/")
VAULT = Resource("vault", ResourceType.FILE, scope="/vault/")
FILES = {"data": DATA, "vault": VAULT}


def _env():
    alice = Entity("Alice", AgentType.HUMAN)
    bot = Entity("Bot", AgentType.MACHINE)
    reg = OwnershipRegistry()
    reg.register_machine(bot, alice)
    for r in (DATA, VAULT):
        reg.add_claim(RightsClaim(alice, r, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(bot, DATA, can_read=True, can_write=True), delegated_by=alice)
    reg.delegate(RightsClaim(bot, VAULT, can_read=True), delegated_by=alice)
    return bot, reg


def _gate(audit=None):
    bot, reg = _env()
    return bot, CallGate(FreedomVerifier(reg), audit_log=audit)


def test_tool_without_declared_effect_scope_cannot_be_registered():
    _, gate = _gate()
    with pytest.raises(TypeError):
        gate.register("anything", lambda: "ok")


def test_call_outside_the_authorized_resources_never_runs():
    bot, gate = _gate()
    ran: list[str] = []
    gate.register(
        "read_file",
        lambda name: ran.append(name) or f"content:{name}",
        resources=lambda a: ([FILES[a["name"]]], []),
    )
    # The verifier permits this action (bot may read data) ...
    action = Action("read-data", actor=bot, resources_read=[DATA])
    ok = gate.execute(action, "read_file", {"name": "data"})
    assert ok.permitted and ok.output == "content:data"
    # ... but the same permitted action must not carry a call that reads vault.
    bad = gate.execute(action, "read_file", {"name": "vault"})
    assert not bad.permitted and not bad.executed
    assert "not covered by the authorized action" in (bad.denied_reason or "")
    assert ran == ["data"]


def test_write_needs_write_authorization():
    bot, gate = _gate()
    ran: list[int] = []
    gate.register("save", lambda: ran.append(1), writes=[DATA])
    r = gate.execute(Action("only-read", actor=bot, resources_read=[DATA]), "save", {})
    assert not r.permitted and ran == []
    r = gate.execute(Action("write", actor=bot, resources_write=[DATA]), "save", {})
    assert r.permitted and r.executed and ran == [1]


def test_tool_runs_on_exactly_the_canonical_arguments():
    bot, gate = _gate()
    seen: list[object] = []
    gate.register("echo", lambda items: seen.append(items) or len(items), reads=[DATA])
    args = {"items": [1, 2]}
    r = gate.execute(Action("e", actor=bot, resources_read=[DATA]), "echo", args)
    assert r.executed and seen == [[1, 2]]
    assert seen[0] is not args["items"], "tool must get a copy of the checked arguments"
    assert r.effect_digest == cg.effect_digest("echo", cg.canonical_arguments(args))


def test_arguments_without_canonical_form_are_denied_before_the_body():
    bot, gate = _gate()
    ran: list[int] = []
    gate.register("t", lambda x: ran.append(1), reads=())
    for bad in (object(), float("nan")):
        r = gate.execute(Action("t", actor=bot, resources_read=[DATA]), "t", {"x": bad})
        assert not r.permitted and "canonical" in (r.denied_reason or "")
    assert ran == []


def test_digest_binds_tool_and_arguments():
    a = cg.canonical_arguments({"b": 1, "a": [1, "x"]})
    assert a == cg.canonical_arguments({"a": [1, "x"], "b": 1})
    assert cg.effect_digest("t", a) != cg.effect_digest("u", a)
    assert cg.effect_digest("t", a) != cg.effect_digest("t", cg.canonical_arguments({"b": 2, "a": [1, "x"]}))


def test_exception_after_the_body_started_is_executed_with_error():
    bot, gate = _gate()
    effects: list[str] = []

    def transfer():
        effects.append("money moved")
        raise RuntimeError("network down after commit")

    gate.register("transfer", transfer, writes=[DATA])
    r = gate.execute(Action("t", actor=bot, resources_write=[DATA]), "transfer", {})
    assert effects == ["money moved"]
    assert r.permitted and r.executed and not r.succeeded()
    assert r.error == "RuntimeError: network down after commit"
    assert r.denied_reason is None


def test_every_outcome_is_written_to_the_audit_log():
    audit = AuditLog()
    bot, gate = _gate(audit)
    gate.register("read_file", lambda name: name, resources=lambda a: ([FILES[a["name"]]], []))
    gate.register("boom", lambda: 1 / 0, reads=[DATA])
    action = Action("a1", actor=bot, resources_read=[DATA])
    gate.execute(action, "read_file", {"name": "data"})
    gate.execute(action, "read_file", {"name": "vault"})
    gate.execute(action, "boom", {})
    effects = [e for e in audit.entries() if e.get("event") == "effect"]
    assert [e["outcome"] for e in effects] == ["executed", "denied", "executed_with_error"]
    assert effects[0]["tool"] == "read_file" and effects[0]["action_id"] == "a1"
    assert effects[0]["effect_digest"] == cg.effect_digest("read_file", cg.canonical_arguments({"name": "data"}))
    assert audit.verify_chain()
