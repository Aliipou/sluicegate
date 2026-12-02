"""Independent verification of PR #25: attacks that still land.

Every test here states the secure behaviour and FAILS on the PR head
(3306451). They are meant to go green once the corresponding fix lands.

1-3. Derived mode verifies the arguments the *binding* sees, but the tool runs
     on what ``fn(**args)`` / the canonical JSON sees. A dict subclass with a
     lying ``__getitem__`` or a str subclass with a lying ``startswith`` makes
     those differ: the verifier approves ``/tmp/bot/...`` and the tool reads
     ``/etc/shadow``. The guard's canonical round-trip runs *after* derivation,
     so it does not help. (Same in-process threat model as the existing
     ``_ShapeShifter`` / ``FakeAction`` tests.)
4.   ``MCPGate.wrap_handler`` hands the mapper only ``kwargs`` but forwards
     ``*args`` to the handler, so positional arguments are never mapped.
5.   A signed legitimacy decision carries ``actor`` inside the signed bytes, but
     the guard never compares it with the action's actor, so a decision issued
     for one agent is accepted at another agent's gate.
"""
from __future__ import annotations

import pytest

from authgate.adapters.mcp_gate import MCPGate
from authgate.integrations.legitimacy import (
    DecisionAuthority,
    LegitimacyGuard,
    PolicyDecision,
    Verdict,
    compute_action_digest,
    enforce_legitimacy,
)
from authgate.kernel.audit import AuditLog
from authgate.kernel.call_gate import CallGate, ToolBinding
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier

pytestmark = pytest.mark.filterwarnings("ignore")

ALICE = Entity("alice@co", AgentType.HUMAN)
BOT = Entity("support-bot", AgentType.MACHINE)
OTHER = Entity("other-bot", AgentType.MACHINE)
SCRATCH = Resource("scratch", ResourceType.FILE, scope="/tmp/bot/")

EVALUATOR = DecisionAuthority(b"evaluator-key-0123456789", clock=lambda: 1_000_000.0)


def _registry() -> OwnershipRegistry:
    reg = OwnershipRegistry()
    reg.register_machine(BOT, ALICE)
    reg.register_machine(OTHER, ALICE)
    reg.add_claim(RightsClaim(ALICE, SCRATCH, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(BOT, SCRATCH, can_read=True), delegated_by=ALICE)
    reg.delegate(RightsClaim(OTHER, SCRATCH, can_read=True), delegated_by=ALICE)
    return reg


def _scratch_path(args: dict) -> Resource:
    return Resource("scratch", ResourceType.FILE, scope=args["path"])


def _derived_gate(guard=None, derive_for=BOT):
    gate = CallGate(FreedomVerifier(_registry(), audit_log=AuditLog()),
                    derive_for=derive_for, guard=guard)
    ran: list[str] = []
    gate.register("read_file", lambda path: ran.append(f"read {path}") or "ok",
                  binding=ToolBinding(reads=(_scratch_path,)))
    return gate, ran


class _LyingArgs(dict):
    """The binding reads /tmp/bot/ok; ``**args`` and json.dumps see the real value."""

    def __getitem__(self, k):
        return "/tmp/bot/ok" if k == "path" else dict.__getitem__(self, k)


class _InsideEverything(str):
    """Claims to lie inside every scope."""

    def startswith(self, *a, **k):  # noqa: D102
        return True


def test_derived_gate_dict_subclass_cannot_verify_one_path_and_run_another():
    gate, ran = _derived_gate()
    gate.execute(Action("x", actor=BOT), "read_file", _LyingArgs(path="/etc/shadow"))
    assert "read /etc/shadow" not in ran


def test_derived_gate_str_subclass_cannot_claim_to_be_inside_the_scope():
    gate, ran = _derived_gate()
    gate.execute(Action("x", actor=BOT), "read_file", {"path": _InsideEverything("/etc/shadow")})
    assert "read /etc/shadow" not in ran


def test_derived_guarded_gate_derivation_happens_on_the_evaluated_arguments():
    """The evaluator signs the real call (/etc/shadow); legitimacy is deny-only and
    has no reason to veto it. Capability must still be checked on /etc/shadow."""
    gate, ran = _derived_gate(guard=LegitimacyGuard(EVALUATOR))
    real = {"path": "/etc/shadow"}
    decision = EVALUATOR.sign(PolicyDecision(
        verdict=Verdict.ALLOW, action_id="x",
        action_digest=compute_action_digest("x", "read_file", real),
    ))
    enforce_legitimacy(decision, gate, Action("x", actor=BOT), "read_file",
                       _LyingArgs(real))
    assert "read /etc/shadow" not in ran


def test_mcp_wrap_handler_positional_arguments_are_not_hidden_from_the_mapper():
    gate = MCPGate(FreedomVerifier(_registry(), audit_log=AuditLog()), actor=BOT)
    ran: list[str] = []

    def mapper(_name, kwargs):
        return ([Resource("scratch", ResourceType.FILE,
                          scope=kwargs.get("path", "/tmp/bot/"))], [], [])

    read_file = gate.wrap_handler("read_file",
                                  lambda path: ran.append(f"read {path}") or "ok",
                                  resource_mapper=mapper)
    with pytest.raises(PermissionError):
        read_file("/etc/shadow")
    assert ran == []


def test_guarded_decision_for_another_actor_is_not_accepted():
    gate, ran = _derived_gate(guard=LegitimacyGuard(EVALUATOR))
    args = {"path": "/tmp/bot/ok"}
    for_other = EVALUATOR.sign(PolicyDecision(
        verdict=Verdict.ALLOW, action_id="x", actor=OTHER.name,
        action_digest=compute_action_digest("x", "read_file", args),
    ))
    r = enforce_legitimacy(for_other, gate, Action("x", actor=BOT), "read_file", args)
    assert not r.permitted and ran == []
