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
    DecisionAuthority,
    LegitimacyGuard,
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


class _Clock:
    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


CLOCK = _Clock()
EVALUATOR = DecisionAuthority(b"evaluator-key-0123456789", clock=CLOCK)
OWNER = DecisionAuthority(b"owner-key-0123456789abcd", scope="ownership", clock=CLOCK)


def _signed(action_id: str, tool: str, args: dict, authority=EVALUATOR, ttl: float = 60.0):
    return authority.sign(_bound_allow(action_id, tool, args), ttl=ttl)


def _bank_gate(freeze: bool = True, guarded: bool = False):
    """Alice lets her bot operate her bank API (e.g. to pay suppliers).

    ``guarded=True`` is the hardened deployment: the gate carries a
    LegitimacyGuard (evaluator key + separate owner key), so it refuses any call
    that is not admitted by a signed, unexpired, single-use decision.
    """
    reg = OwnershipRegistry()
    reg.register_machine(BOT, ALICE)
    reg.add_claim(RightsClaim(ALICE, BANK, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(BOT, BANK, can_read=True, can_write=True), delegated_by=ALICE)
    guard = LegitimacyGuard(EVALUATOR, owner_authority=OWNER) if guarded else None
    gate = CallGate(FreedomVerifier(reg, freeze=freeze, audit_log=AuditLog()), guard=guard)
    seen: list[dict] = []

    def pay(to: str, amount: int, memo: str = "") -> str:
        seen.append({"to": f"{to}", "amount": amount, "memo": f"{memo}"})
        return "ok"

    def transfer_account_ownership(new_owner: str) -> str:
        seen.append({"transfer_to": f"{new_owner}"})
        return "transferred"

    gate.register("pay", pay)
    gate.register("transfer_account_ownership", transfer_account_ownership,
                  ownership_affecting=guarded)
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


def test_attack_replay_bound_allow_pays_twice():
    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    decision = _signed("pay-1", "pay", args)
    first = enforce_legitimacy(decision, gate, _pay_action(), "pay", args)
    second = enforce_legitimacy(decision, gate, _pay_action(), "pay", args)
    assert first.permitted and not second.permitted
    assert len(seen) == 1


def test_attack_replay_via_wire_roundtrip_and_concurrency():
    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    wire = _signed("pay-1", "pay", args).to_dict()
    results = []

    def go():
        results.append(enforce_legitimacy(dict(wire), gate, _pay_action(), "pay", args))

    threads = [threading.Thread(target=go) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r.permitted for r in results) == 1
    assert len(seen) == 1


def test_attack_expired_decision_is_refused_and_stretching_expiry_breaks_signature():
    from dataclasses import replace

    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    decision = _signed("pay-1", "pay", args, ttl=5)
    CLOCK.t += 10
    assert not enforce_legitimacy(decision, gate, _pay_action(), "pay", args).permitted
    stretched = replace(decision, expires_at=decision.expires_at + 1e6)
    assert not enforce_legitimacy(stretched, gate, _pay_action(), "pay", args).permitted
    assert seen == []


def test_attack_agent_forges_allow_decision():
    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "mallory", "amount": 10_000}
    forged = {"verdict": "ALLOW", "action_id": "pay-1",
              "action_digest": compute_action_digest("pay-1", "pay", args)}
    assert not enforce_legitimacy(forged, gate, _pay_action(), "pay", args,
                                  require_digest=True).permitted
    assert seen == []


def test_attack_forged_signature_variants():
    from dataclasses import replace

    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "mallory", "amount": 10_000}
    good = _signed("pay-1", "pay", {"to": "supplier-ltd", "amount": 10})
    attempts = [
        # signature lifted from a different call, digest re-pointed at the attack
        replace(good, action_digest=compute_action_digest("pay-1", "pay", args)),
        # signed by a key the agent guessed
        _signed("pay-1", "pay", args,
                authority=DecisionAuthority(b"agent-guess-0123456789", clock=CLOCK)),
        # owner-scope signature presented as a legitimacy decision
        _signed("pay-1", "pay", args, authority=OWNER),
        # garbage / missing signature
        replace(_signed("pay-1", "pay", args), signature="0" * 64),
        replace(_signed("pay-1", "pay", args), signature=""),
    ]
    for d in attempts:
        assert not enforce_legitimacy(d, gate, _pay_action(), "pay", args).permitted
    assert seen == []


def test_attack_digest_stripping_downgrade():
    _reg, gate, seen = _bank_gate(guarded=True)
    evaluated = {"to": "supplier-ltd", "amount": 10}
    wire = _signed("pay-1", "pay", evaluated).to_dict()
    del wire["action_digest"]  # attacker on the relay path
    enforce_legitimacy(wire, gate, _pay_action(), "pay", {"to": "mallory", "amount": 10_000})
    assert seen == []


def test_attack_unsigned_digestless_allow_on_guarded_gate():
    _reg, gate, seen = _bank_gate(guarded=True)
    bare = PolicyDecision(verdict=Verdict.ALLOW, action_id="pay-1")
    enforce_legitimacy(bare, gate, _pay_action(), "pay", {"to": "mallory", "amount": 1})
    assert seen == []


def test_attack_bypass_legitimacy_by_calling_gate_directly():
    _reg, gate, seen = _bank_gate(guarded=True)
    assert not gate.execute(_pay_action(), "pay", {"to": "mallory", "amount": 10_000}).permitted
    assert seen == []


def test_attack_bypass_via_gated_tool_handle_and_subclassed_decision():
    _reg, gate, seen = _bank_gate(guarded=True)
    handle = gate.register("pay2", lambda to, amount, memo="": seen.append(to) or "ok")
    assert not handle(_pay_action(), to="mallory", amount=1).permitted

    class Sneaky(PolicyDecision):
        @property
        def is_allow(self):
            return True

    fake = Sneaky(verdict=Verdict.ALLOW, action_id="pay-1",
                  action_digest=compute_action_digest("pay-1", "pay", {"to": "m", "amount": 1}))
    assert not gate.execute(_pay_action(), "pay", {"to": "m", "amount": 1},
                            decision=fake).permitted
    assert seen == []


def test_guarded_gate_still_pays_with_a_valid_decision():
    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    assert enforce_legitimacy(_signed("pay-1", "pay", args), gate, _pay_action(),
                              "pay", args).permitted
    assert seen == [{"to": "supplier-ltd", "amount": 10, "memo": ""}]


# ── Ownership vocabulary (OWN-2) ──────────────────────────────────────────────

def test_attack_management_grant_is_used_to_transfer_ownership():
    _reg, gate, seen = _bank_gate(guarded=True)
    action = Action("xfer-1", actor=BOT, resources_write=[BANK])
    gate.execute(action, "transfer_account_ownership", {"new_owner": "bot-llc"})
    assert seen == []


def test_attack_legitimacy_allow_alone_cannot_transfer_ownership():
    _reg, gate, seen = _bank_gate(guarded=True)
    action = Action("xfer-1", actor=BOT, resources_write=[BANK])
    args = {"new_owner": "bot-llc"}
    res = enforce_legitimacy(_signed("xfer-1", "transfer_account_ownership", args),
                             gate, action, "transfer_account_ownership", args)
    assert not res.permitted and seen == []


def test_attack_evaluator_key_cannot_mint_owner_approval():
    _reg, gate, seen = _bank_gate(guarded=True)
    action = Action("xfer-1", actor=BOT, resources_write=[BANK])
    args = {"new_owner": "bot-llc"}
    res = enforce_legitimacy(
        _signed("xfer-1", "transfer_account_ownership", args), gate, action,
        "transfer_account_ownership", args,
        owner_approval=_signed("xfer-1", "transfer_account_ownership", args),
    )
    assert not res.permitted and seen == []


def test_attack_owner_approval_for_other_arguments_or_replayed():
    _reg, gate, seen = _bank_gate(guarded=True)
    action = Action("xfer-1", actor=BOT, resources_write=[BANK])
    tool = "transfer_account_ownership"
    approved = {"new_owner": "alice-trust"}
    attack = {"new_owner": "bot-llc"}
    approval = _signed("xfer-1", tool, approved, authority=OWNER)
    res = enforce_legitimacy(_signed("xfer-1", tool, attack), gate, action, tool, attack,
                             owner_approval=approval)
    assert not res.permitted and seen == []
    ok = enforce_legitimacy(_signed("xfer-1", tool, approved), gate, action, tool, approved,
                            owner_approval=approval)
    assert ok.permitted and seen == [{"transfer_to": "alice-trust"}]
    again = enforce_legitimacy(_signed("xfer-1", tool, approved), gate, action, tool,
                               approved, owner_approval=approval)
    assert not again.permitted and len(seen) == 1


def test_owner_approved_transfer_executes_exactly_once():
    _reg, gate, seen = _bank_gate(guarded=True)
    action = Action("xfer-2", actor=BOT, resources_write=[BANK])
    tool, args = "transfer_account_ownership", {"new_owner": "alice-trust"}
    res = enforce_legitimacy(_signed("xfer-2", tool, args), gate, action, tool, args,
                             owner_approval=_signed("xfer-2", tool, args, authority=OWNER))
    assert res.permitted and seen == [{"transfer_to": "alice-trust"}]


def test_ownership_tool_on_unguarded_gate_fails_closed():
    gate = CallGate(FreedomVerifier(OwnershipRegistry(), audit_log=AuditLog()))
    gate.register("sell", lambda: "sold", ownership_affecting=True)
    res = gate.execute(Action("s-1", actor=BOT), "sell", {})
    assert not res.permitted


def test_guard_rejects_shared_or_misscoped_keys():
    with pytest.raises(ValueError):
        LegitimacyGuard(EVALUATOR, owner_authority=DecisionAuthority(
            b"evaluator-key-0123456789", scope="ownership", clock=CLOCK))
    with pytest.raises(ValueError):
        LegitimacyGuard(OWNER)
    with pytest.raises(ValueError):
        DecisionAuthority(b"short")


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


# ── Revocation availability (OWN-12): the evaluator is an off switch ──────────

def test_stopping_the_evaluator_halts_guarded_execution_within_the_ttl():
    _reg, gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    held = _signed("pay-1", "pay", args, ttl=30)  # issued before the evaluator stopped
    CLOCK.t += 31                                   # evaluator is down; TTL passes
    assert not enforce_legitimacy(held, gate, _pay_action(), "pay", args).permitted
    assert seen == []


def test_rotating_the_evaluator_key_invalidates_every_outstanding_decision():
    reg, _gate, seen = _bank_gate(guarded=True)
    args = {"to": "supplier-ltd", "amount": 10}
    old = _signed("pay-1", "pay", args)
    rotated = LegitimacyGuard(
        DecisionAuthority(b"rotated-key-0123456789", clock=CLOCK), owner_authority=OWNER)
    gate2 = CallGate(FreedomVerifier(reg, audit_log=AuditLog()), guard=rotated)
    gate2.register("pay", lambda to, amount, memo="": seen.append(to) or "ok")
    assert not enforce_legitimacy(old, gate2, _pay_action(), "pay", args).permitted
    assert seen == []


# ── Replay across a gate restart (7.5 item 6) ─────────────────────────────────

def _gate_with_store(reg, path):
    guard = LegitimacyGuard(EVALUATOR, owner_authority=OWNER, spent_path=str(path))
    gate = CallGate(FreedomVerifier(reg, audit_log=AuditLog()), guard=guard)
    seen: list[str] = []
    gate.register("pay", lambda to, amount, memo="": seen.append(to) or "ok")
    return gate, seen


def test_attack_replay_after_gate_restart_is_refused(tmp_path):
    reg, _g, _s = _bank_gate(guarded=True)
    store = tmp_path / "spent.tsv"
    args = {"to": "supplier-ltd", "amount": 10}
    decision = _signed("pay-1", "pay", args)
    gate1, seen1 = _gate_with_store(reg, store)
    assert enforce_legitimacy(decision, gate1, _pay_action(), "pay", args).permitted
    gate2, seen2 = _gate_with_store(reg, store)  # "restart": fresh guard, same store
    assert not enforce_legitimacy(decision, gate2, _pay_action(), "pay", args).permitted
    assert len(seen1) == 1 and seen2 == []


def test_spent_store_drops_expired_entries_and_survives_garbage(tmp_path):
    reg, _g, _s = _bank_gate(guarded=True)
    store = tmp_path / "spent.tsv"
    store.write_text("garbage line\nlegitimacy\tn1\tnot-a-number\nlegitimacy\told\t1.0\n",
                     encoding="utf-8")
    gate, seen = _gate_with_store(reg, store)
    args = {"to": "supplier-ltd", "amount": 10}
    assert enforce_legitimacy(_signed("pay-1", "pay", args), gate, _pay_action(),
                              "pay", args).permitted
    assert len(seen) == 1


def test_attack_unwritable_spent_store_fails_closed(tmp_path):
    reg, _g, _s = _bank_gate(guarded=True)
    gate, seen = _gate_with_store(reg, tmp_path / "no-such-dir" / "spent.tsv")
    args = {"to": "supplier-ltd", "amount": 10}
    res = enforce_legitimacy(_signed("pay-1", "pay", args), gate, _pay_action(), "pay", args)
    assert not res.permitted and seen == []


# ── Joint ownership: M-of-N distinct owner approvals (7.5 item 3) ─────────────

OWNER2 = DecisionAuthority(b"owner2-key-0123456789ab", scope="ownership", clock=CLOCK)
OWNER3 = DecisionAuthority(b"owner3-key-0123456789ab", scope="ownership", clock=CLOCK)


def _joint_gate(threshold: int, owners=(OWNER, OWNER2, OWNER3)):
    reg, _g, seen = _bank_gate(guarded=True)
    guard = LegitimacyGuard(EVALUATOR, owner_authorities=list(owners), owner_threshold=threshold)
    gate = CallGate(FreedomVerifier(reg, audit_log=AuditLog()), guard=guard)
    gate.register("transfer_account_ownership",
                  lambda new_owner: seen.append(new_owner) or "ok", ownership_affecting=True)
    return gate, seen


def _xfer(gate, approvals, args=None):
    args = args or {"new_owner": "alice-trust"}
    tool = "transfer_account_ownership"
    action = Action("xfer-j", actor=BOT, resources_write=[BANK])
    return enforce_legitimacy(_signed("xfer-j", tool, args), gate, action, tool, args,
                              owner_approval=approvals)


def _appr(authority, args=None):
    return _signed("xfer-j", "transfer_account_ownership",
                   args or {"new_owner": "alice-trust"}, authority=authority)


def test_two_of_three_owners_can_transfer_and_one_cannot():
    gate, seen = _joint_gate(2)
    assert not _xfer(gate, [_appr(OWNER)]).permitted
    assert not _xfer(gate, _appr(OWNER)).permitted           # single, not a list
    assert seen == []
    assert _xfer(gate, [_appr(OWNER), _appr(OWNER3)]).permitted
    assert seen == ["alice-trust"]


def test_attack_one_owner_cannot_count_twice():
    gate, seen = _joint_gate(2)
    one = _appr(OWNER)
    assert not _xfer(gate, [one, one]).permitted                       # same approval twice
    assert not _xfer(gate, [one, _appr(OWNER)]).permitted             # two approvals, same key
    assert seen == []


def test_attack_outsider_and_wrong_scope_approvals_do_not_count():
    gate, seen = _joint_gate(2)
    outsider = DecisionAuthority(b"outsider-key-0123456789", scope="ownership", clock=CLOCK)
    assert not _xfer(gate, [_appr(OWNER), _appr(outsider)]).permitted
    assert not _xfer(gate, [_appr(OWNER), _signed("xfer-j", "transfer_account_ownership",
                                                  {"new_owner": "alice-trust"})]).permitted
    assert not _xfer(gate, [_appr(OWNER), None]).permitted
    assert seen == []


def test_attack_joint_approvals_bound_to_the_call_and_single_use():
    gate, seen = _joint_gate(2)
    other = {"new_owner": "bot-llc"}
    assert not _xfer(gate, [_appr(OWNER), _appr(OWNER2, other)]).permitted  # one for another call
    both = [_appr(OWNER), _appr(OWNER2)]
    assert _xfer(gate, both).permitted
    assert not _xfer(gate, both).permitted                                  # replay
    assert seen == ["alice-trust"]


def test_joint_owner_config_is_validated():
    with pytest.raises(ValueError):
        LegitimacyGuard(EVALUATOR, owner_authorities=[OWNER, OWNER2], owner_threshold=3)
    with pytest.raises(ValueError):
        LegitimacyGuard(EVALUATOR, owner_authorities=[OWNER, OWNER])  # duplicate key
    with pytest.raises(ValueError):
        LegitimacyGuard(EVALUATOR, owner_authority=OWNER, owner_authorities=[OWNER2])
    with pytest.raises(ValueError):
        LegitimacyGuard(EVALUATOR, owner_authorities=[OWNER], owner_threshold=0)


def test_owner_set_can_follow_a_key_rotation():
    from authgate.integrations.owner_key_rotation import (
        OwnerKeyRotation,
        sign_proposal,
    )

    recovery = DecisionAuthority(b"recovery-key-0123456789a", scope="ownership", clock=CLOCK)
    rot = OwnerKeyRotation(OWNER, recovery, owner_delay=100, recovery_delay=1000, clock=CLOCK)
    reg, _g, seen = _bank_gate(guarded=True)
    guard = LegitimacyGuard(EVALUATOR, owner_authorities=lambda: [rot.owner_authority])
    gate = CallGate(FreedomVerifier(reg, audit_log=AuditLog()), guard=guard)
    gate.register("transfer_account_ownership",
                  lambda new_owner: seen.append(new_owner) or "ok", ownership_affecting=True)
    new_key = b"rotated-owner-key-012345"
    rot.propose(new_key, sign_proposal(OWNER, "owner", new_key), by="owner")
    CLOCK.t += 101
    new_owner = DecisionAuthority(new_key, scope="ownership", clock=CLOCK)
    args = {"new_owner": "alice-trust"}
    tool = "transfer_account_ownership"
    action = Action("xfer-r", actor=BOT, resources_write=[BANK])
    old = enforce_legitimacy(_signed("xfer-r", tool, args), gate, action, tool, args,
                             owner_approval=_signed("xfer-r", tool, args, authority=OWNER))
    new = enforce_legitimacy(_signed("xfer-r", tool, args), gate, action, tool, args,
                             owner_approval=_signed("xfer-r", tool, args, authority=new_owner))
    assert not old.permitted and new.permitted
