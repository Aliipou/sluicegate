"""Ledger-vs-audit reconciliation: the outside check for A-CM (THREAT_MODEL.md 7.5 item 4)."""
from __future__ import annotations

from authgate.integrations.reconcile import ExternalEffect, reconcile
from authgate.kernel.audit import AuditLog
from authgate.kernel.verifier import VerificationResult


def _res(action_id: str, permitted: bool = True) -> VerificationResult:
    return VerificationResult(
        action_id=action_id, permitted=permitted, violations=(), warnings=(),
        confidence=1.0, requires_human_arbitration=False)


def _log(*items: tuple[str, bool]) -> AuditLog:
    log = AuditLog()
    for aid, ok in items:
        log.record(_res(aid, ok))
    return log


def test_clean_ledger_reconciles():
    log = _log(("pay-1", True), ("pay-2", True))
    rep = reconcile([{"effect_id": "tx1", "action_id": "pay-1"},
                     {"effect_id": "tx2", "action_id": "pay-2"}], log.entries(), audit_log=log)
    assert not rep.breach and rep.unexecuted_admissions == ()


def test_attack_agent_uses_its_own_credential_and_the_effect_has_no_admission():
    """The A-CM breach: a transfer the gate never admitted shows up in the bank's log."""
    log = _log(("pay-1", True))
    rep = reconcile([ExternalEffect("tx1", "pay-1"), ExternalEffect("tx9", "pay-secret")],
                    log.entries(), audit_log=log)
    assert rep.breach and [e.effect_id for e in rep.unauthorized_effects] == ["tx9"]


def test_effect_for_a_denied_action_is_unauthorized():
    log = _log(("pay-bad", False))
    rep = reconcile([ExternalEffect("tx1", "pay-bad")], log.entries(), audit_log=log)
    assert rep.breach and len(rep.unauthorized_effects) == 1


def test_untagged_effect_is_unauthorized():
    log = _log(("pay-1", True))
    rep = reconcile([{"effect_id": "tx1", "action_id": ""}], log.entries(), audit_log=log)
    assert rep.breach


def test_replay_of_an_admitted_action_is_flagged():
    log = _log(("pay-1", True))
    rep = reconcile([ExternalEffect("tx1", "pay-1"), ExternalEffect("tx2", "pay-1")],
                    log.entries(), audit_log=log)
    assert rep.breach and len(rep.replayed_effects) == 2


def test_copied_action_id_with_different_content_is_caught_by_expected():
    log = _log(("pay-1", True))
    effects = [ExternalEffect("tx1", "pay-1", {"to": "mallory", "amount": 10_000})]
    assert not reconcile(effects, log.entries(), audit_log=log).breach  # id alone is not enough
    rep = reconcile(effects, log.entries(), audit_log=log,
                    expected=lambda e: e.detail.get("to") == "supplier-ltd")
    assert rep.breach and len(rep.mismatched_effects) == 1


def test_unexecuted_admission_is_informational_not_a_breach():
    log = _log(("pay-1", True), ("pay-2", True))
    rep = reconcile([ExternalEffect("tx1", "pay-1")], log.entries(), audit_log=log)
    assert not rep.breach and rep.unexecuted_admissions == ("pay-2",)


def test_tampered_audit_chain_is_a_breach_even_when_effects_match():
    log = _log(("pay-1", True), ("pay-2", True))
    log._records[0]["permitted"] = True
    log._records[1]["action_id"] = "pay-forged"  # attacker edits the log to cover an effect
    rep = reconcile([ExternalEffect("tx1", "pay-forged")], log.entries(), audit_log=log)
    assert rep.breach and not rep.audit_chain_ok
