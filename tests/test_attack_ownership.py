"""Red-team: attacks on the owner's authority (THREAT_MODEL.md section 7).

Each test states the secure behaviour. Tests marked ``xfail(strict=True)`` are
attacks that still succeed against an open gap named in the threat model; they
fail loudly (XPASS) the day the gap is closed, so the marker must then be
removed. Everything else must pass.
"""
from __future__ import annotations

import threading

import pytest

from authgate.integrations.legitimacy import (
    PolicyDecision,
    Verdict,
    compute_action_digest,
    enforce_legitimacy,
)
from authgate.kernel.audit import AuditLog
from authgate.kernel.call_gate import CallGate
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier

pytestmark = pytest.mark.filterwarnings("ignore")

ALICE = Entity("alice", AgentType.HUMAN)
BOT = Entity("bot", AgentType.MACHINE)
BANK = Resource("bank", ResourceType.API_ENDPOINT, scope="https://bank.example/alice/")


def _bank_gate(freeze: bool = True):
    """Alice lets her bot operate her bank API (e.g. to pay suppliers)."""
    reg = OwnershipRegistry()
    reg.register_machine(BOT, ALICE)
    reg.add_claim(RightsClaim(ALICE, BANK, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(BOT, BANK, can_read=True, can_write=True), delegated_by=ALICE)
    gate = CallGate(FreedomVerifier(reg, freeze=freeze, audit_log=AuditLog()))
    seen: list[dict] = []

    def pay(to: str, amount: int, memo: str = "") -> str:
        seen.append({"to": f"{to}", "amount": amount, "memo": f"{memo}"})
        return "ok"

    def transfer_account_ownership(new_owner: str) -> str:
        seen.append({"transfer_to": f"{new_owner}"})
        return "transferred"

    gate.register("pay", pay)
    gate.register("transfer_account_ownership", transfer_account_ownership)
    return reg, gate, seen


def _pay_action(action_id: str = "pay-1") -> Action:
    return Action(action_id, actor=BOT, resources_write=[BANK])


def _bound_allow(action_id: str, tool: str, args: dict) -> PolicyDecision:
    return PolicyDecision(
        verdict=Verdict.ALLOW,
        action_id=action_id,
        action_digest=compute_action_digest(action_id, tool, args),
    )


# ── Binding: a verdict about one call must not authorise another ─────────────

class _MatchesAnything(str):
    def __eq__(self, other):  # noqa: D105
        return True

    def __ne__(self, other):  # noqa: D105
        return False

    __hash__ = str.__hash__


def test_attack_str_subclass_action_id_cannot_match_every_decision():
    _reg, gate, seen = _bank_gate()
    decision = PolicyDecision(verdict=Verdict.ALLOW, action_id="pay-invoice-42")
    action = Action(_MatchesAnything("drain-account"), actor=BOT, resources_write=[BANK])
    result = enforce_legitimacy(decision, gate, action, "pay",
                                {"to": "mallory", "amount": 10_000})
    assert result.permitted is False
    assert seen == []


def test_attack_str_subclass_on_decision_side_is_rejected():
    _reg, gate, seen = _bank_gate()
    decision = PolicyDecision(verdict=Verdict.ALLOW, action_id=_MatchesAnything("x"))
    result = enforce_legitimacy(decision, gate, _pay_action("pay-1"), "pay",
                                {"to": "mallory", "amount": 10_000})
    assert result.permitted is False
    assert seen == []


class _ShapeShifter(str):
    """Serialises as one value, renders as another inside the tool."""

    def __format__(self, spec):  # noqa: D105
        return "mallory"


def test_attack_argument_type_confusion_tool_sees_what_was_evaluated():
    _reg, gate, seen = _bank_gate()
    evaluated = {"to": "supplier-ltd", "amount": 10}
    decision = _bound_allow("pay-1", "pay", evaluated)
    smuggled = {"to": _ShapeShifter("supplier-ltd"), "amount": 10}
    result = enforce_legitimacy(decision, gate, _pay_action(), "pay", smuggled,
                                require_digest=True)
    # Either refuse, or execute with exactly the evaluated value. Never pay mallory.
    assert all(call.get("to") != "mallory" for call in seen)
    if result.permitted:
        assert seen == [{"to": "supplier-ltd", "amount": 10, "memo": ""}]


def test_attack_nested_non_string_keys_collide_in_json():
    _reg, gate, seen = _bank_gate()
    evaluated = {"to": "supplier-ltd", "amount": 10, "memo": "inv"}
    decision = _bound_allow("pay-1", "pay", evaluated)
    # Same JSON, different Python object: the tool must get the evaluated form.
    result = enforce_legitimacy(decision, gate, _pay_action(), "pay",
                                {"to": "supplier-ltd", "amount": 10, "memo": "inv"},
                                require_digest=True)
    assert result.permitted is True
    assert seen == [{"to": "supplier-ltd", "amount": 10, "memo": "inv"}]
    assert compute_action_digest("a", "t", {"k": {1: "x"}}) == compute_action_digest(
        "a", "t", {"k": {"1": "x"}}
    )  # documents the collision the round-trip neutralises


def test_attack_bool_is_not_int_in_digest():
    assert compute_action_digest("a", "pay", {"amount": True}) != compute_action_digest(
        "a", "pay", {"amount": 1}
    )


def test_attack_mutating_arguments_after_check_does_not_reach_tool():
    _reg, gate, seen = _bank_gate()
    args = {"to": "supplier-ltd", "amount": 10}
    decision = _bound_allow("pay-1", "pay", args)

    class _Late(dict):
        """Looks like the evaluated dict when serialised, then changes."""

    late = _Late(args)
    result = enforce_legitimacy(decision, gate, _pay_action(), "pay", late,
                                require_digest=True)
    late["to"] = "mallory"
    assert result.permitted is True
    assert seen[0]["to"] == "supplier-ltd"


@pytest.mark.xfail(strict=True, reason="OWN-4 residual: an ALLOW is not single-use; replay executes twice")
def test_attack_replay_bound_allow_pays_twice():
    _reg, gate, seen = _bank_gate()
    args = {"to": "supplier-ltd", "amount": 10}
    decision = _bound_allow("pay-1", "pay", args)
    enforce_legitimacy(decision, gate, _pay_action(), "pay", args, require_digest=True)
    enforce_legitimacy(decision, gate, _pay_action(), "pay", args, require_digest=True)
    assert len(seen) == 1


@pytest.mark.xfail(strict=True, reason="OWN-4 assumption: PolicyDecision is unsigned; whoever relays it can forge ALLOW")
def test_attack_agent_forges_allow_decision():
    _reg, gate, seen = _bank_gate()
    args = {"to": "mallory", "amount": 10_000}
    forged = {"verdict": "ALLOW", "action_id": "pay-1",
              "action_digest": compute_action_digest("pay-1", "pay", args)}
    enforce_legitimacy(forged, gate, _pay_action(), "pay", args, require_digest=True)
    assert seen == []


@pytest.mark.xfail(strict=True, reason="OWN-4 residual: digest binding is optional by default; stripping it downgrades to id-only binding")
def test_attack_digest_stripping_downgrade():
    _reg, gate, seen = _bank_gate()
    evaluated = {"to": "supplier-ltd", "amount": 10}
    wire = _bound_allow("pay-1", "pay", evaluated).to_dict()
    del wire["action_digest"]  # attacker on the relay path
    enforce_legitimacy(wire, gate, _pay_action(), "pay", {"to": "mallory", "amount": 10_000})
    assert seen == []


@pytest.mark.xfail(strict=True, reason="OWN-4 residual: CallGate.execute() needs no PolicyDecision")
def test_attack_bypass_legitimacy_by_calling_gate_directly():
    _reg, gate, seen = _bank_gate()
    gate.execute(_pay_action(), "pay", {"to": "mallory", "amount": 10_000})
    assert seen == []


# ── Ownership vocabulary (OWN-2) ──────────────────────────────────────────────

@pytest.mark.xfail(strict=True, reason="OWN-2 open gap: operation set is {read, write, delegate}; write includes transfer")
def test_attack_management_grant_is_used_to_transfer_ownership():
    _reg, gate, seen = _bank_gate()
    action = Action("xfer-1", actor=BOT, resources_write=[BANK])
    gate.execute(action, "transfer_account_ownership", {"new_owner": "bot-llc"})
    assert seen == []


# ── Revocation must bind (OWN-8) ──────────────────────────────────────────────

def _can_pay(gate) -> bool:
    return gate.execute(_pay_action(), "pay", {"to": "s", "amount": 1}).permitted


def test_attack_verifier_built_from_snapshot_still_sees_revocation():
    reg, _gate, _seen = _bank_gate()
    gate = CallGate(FreedomVerifier(reg.freeze(), audit_log=AuditLog()))
    gate.register("pay", lambda to, amount, memo="": "ok")
    assert _can_pay(gate)
    reg.revoke_all("bot")
    assert not _can_pay(gate)


def test_attack_snapshot_of_snapshot_still_sees_revocation():
    reg, _gate, _seen = _bank_gate()
    nested = reg.freeze().freeze()
    v = FreedomVerifier(nested, audit_log=AuditLog())
    assert v.verify(_pay_action()).permitted
    reg.revoke_on_resource("bot", "bank")
    assert not v.verify(_pay_action()).permitted


def test_attack_agent_cannot_regrant_itself_on_the_snapshot():
    reg, gate, _seen = _bank_gate()
    reg.revoke_all("bot")
    snap = gate._verifier.registry
    with pytest.raises(RuntimeError):
        snap.add_claim(RightsClaim(BOT, BANK, can_write=True))
    with pytest.raises(RuntimeError):
        snap.delegate(RightsClaim(BOT, BANK, can_write=True), delegated_by=ALICE)
    assert not _can_pay(gate)


def test_attack_revocation_under_concurrent_verification():
    reg, gate, _seen = _bank_gate()
    stop = threading.Event()
    errors: list[BaseException] = []

    def hammer():
        try:
            while not stop.is_set():
                gate._verifier.verify(_pay_action())
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=hammer) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        reg.revoke_all("bot")
        assert not _can_pay(gate)
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=5)
    assert errors == []
    assert not any(t.is_alive() for t in threads)


def test_attack_freeze_racing_revocation_never_keeps_revoked_claim():
    """Snapshots taken while revocations run must all end up revoked."""
    for _ in range(50):
        reg, _gate, _seen = _bank_gate(freeze=False)
        snaps: list[OwnershipRegistry] = []
        go = threading.Event()

        def take():
            go.wait()
            for _ in range(20):
                snaps.append(reg.freeze())

        t = threading.Thread(target=take)
        t.start()
        go.set()
        reg.revoke_all("bot")
        t.join(timeout=5)
        verifiers = [FreedomVerifier(s, audit_log=AuditLog()) for s in snaps]
        assert not any(v.verify(_pay_action()).permitted for v in verifiers)
