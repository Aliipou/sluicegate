"""Ledger-vs-audit reconciliation: the outside check for A-CM (THREAT_MODEL.md 7.5 item 4).

The gate cannot prove the agent holds no credentials outside it (complete
mediation, A-CM). What can be checked from outside is the *effect*: every
externally visible effect (a bank transfer, a cloud API call recorded in the
provider's own log) should correspond to an action the gate admitted. An effect
with no admitted action is evidence of a bypass already in use.

    effects      external records you trust more than the agent (bank statement,
                 provider audit log), each tagged with the gate ``action_id`` the
                 call carried (put it in the memo / request id / metadata)
    audit        the gate's AuditLog entries (``permitted`` is the verifier verdict)

Findings:
    unauthorized_effects   effect whose action_id has no permitted audit entry
    replayed_effects       one admitted action_id produced more than one effect
    unexecuted_admissions  admitted action_id with no effect (informational:
                           the agent may simply not have acted yet)
    audit_chain_ok         False if the audit log's hash chain does not verify,
                           in which case nothing else here can be trusted

This detects; it does not prevent. It only sees effects the external system
records and tags, so an effect carrying a *copied* admitted action_id looks
legitimate unless ``replayed_effects`` catches the duplicate or the effect's
amount/target is also checked (pass ``expected`` for that).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ExternalEffect:
    effect_id: str
    action_id: str
    detail: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ReconciliationReport:
    unauthorized_effects: tuple[ExternalEffect, ...]
    replayed_effects: tuple[ExternalEffect, ...]
    mismatched_effects: tuple[ExternalEffect, ...]
    unexecuted_admissions: tuple[str, ...]
    audit_chain_ok: bool

    @property
    def breach(self) -> bool:
        """True if any finding indicates a bypass, replay or tampering."""
        return bool(
            self.unauthorized_effects
            or self.replayed_effects
            or self.mismatched_effects
            or not self.audit_chain_ok
        )


def _as_effect(e: ExternalEffect | Mapping[str, Any]) -> ExternalEffect:
    if isinstance(e, ExternalEffect):
        return e
    return ExternalEffect(str(e["effect_id"]), str(e["action_id"]), dict(e.get("detail", {})))


def reconcile(
    effects: Iterable[ExternalEffect | Mapping[str, Any]],
    audit_entries: Iterable[Mapping[str, Any]],
    *,
    audit_log: Any | None = None,
    expected: Callable[[ExternalEffect], bool] | None = None,
) -> ReconciliationReport:
    """Compare external effects with admitted actions.

    ``expected(effect)`` (optional) returns False when an effect's content does not
    match what the admitted action was for (amount, target); it is how a copied
    action_id is caught.
    """
    admitted = {
        str(e["action_id"]) for e in audit_entries if e.get("permitted") is True
    }
    eff = [_as_effect(e) for e in effects]
    unauthorized = tuple(e for e in eff if e.action_id not in admitted)
    counts = Counter(e.action_id for e in eff if e.action_id in admitted)
    replayed = tuple(e for e in eff if counts[e.action_id] > 1)
    mismatched = tuple(
        e for e in eff
        if e.action_id in admitted and expected is not None and not expected(e)
    )
    seen = {e.action_id for e in eff}
    unexecuted = tuple(sorted(admitted - seen))
    chain_ok = True if audit_log is None else bool(audit_log.verify_chain())
    return ReconciliationReport(unauthorized, replayed, mismatched, unexecuted, chain_ok)
