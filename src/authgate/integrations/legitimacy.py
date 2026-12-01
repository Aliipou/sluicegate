"""
authgate.integrations.legitimacy — DENY-only legitimacy seam → AuthGate authority.

Decision-os composition (lattice meet): legitimacy never grants. AuthGate alone
decides capability. This module replaces the old FDK product name while keeping
the same JSON contract (`spec/policy_decision.schema.json`).

    Request → Planner → Legitimacy evaluator → PolicyDecision
            → enforce_legitimacy() → CallGate → TCB → Execution

Default evaluator on `with-legitimacy` / research branches: Freedom Formal
(`authgate.research.freedom_formal`). On `main` without legitimacy, skip this
seam and call CallGate directly.

Compat: `authgate.integrations.fdk` re-exports this module.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from authgate.kernel.call_gate import CallGate, GateResult

_ALLOWED_VERDICTS = frozenset({"ALLOW", "DENY", "DEFER"})
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _canonical_call(
    action_id: str,
    tool_name: str,
    arguments: dict[str, Any] | None,
) -> str:
    return json.dumps(
        {"action_id": action_id, "tool_name": tool_name, "arguments": arguments or {}},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_action_digest(
    action_id: str,
    tool_name: str,
    arguments: dict[str, Any] | None,
) -> str:
    """SHA-256 over the canonical JSON of (action_id, tool_name, arguments).

    The legitimacy evaluator computes this over the call it judged; AuthGate
    recomputes it over the call it is about to execute. Equal digests mean the
    verdict is about these exact parameters, not merely about an id the agent
    chose. Raises TypeError/ValueError for arguments that are not plain JSON;
    callers treat that as a contract error (fail-closed).
    """
    canonical = _canonical_call(action_id, tool_name, arguments)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Verdict(StrEnum):
    """Three-valued legitimacy verdict on the wire contract."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    DEFER = "DEFER"


class PolicyContractError(ValueError):
    """Malformed PolicyDecision — fail-closed (never execute)."""


@dataclass(frozen=True)
class PolicyDecision:
    """Boundary contract. See `spec/policy_decision.schema.json`."""

    verdict: Verdict
    action_id: str
    actor: str = ""
    reasons: tuple[str, ...] = ()
    axiom_trace: tuple[str, ...] = ()
    fail_closed: bool = False
    action_digest: str = ""

    @property
    def is_allow(self) -> bool:
        return self.verdict is Verdict.ALLOW and not self.fail_closed

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "verdict": self.verdict.value,
            "action_id": self.action_id,
            "actor": self.actor,
            "reasons": list(self.reasons),
            "axiom_trace": list(self.axiom_trace),
            "fail_closed": self.fail_closed,
        }
        if self.action_digest:
            out["action_digest"] = self.action_digest
        return out


def parse_policy_decision(payload: Any) -> PolicyDecision:
    """Strictly parse a PolicyDecision JSON object."""
    if not isinstance(payload, dict):
        raise PolicyContractError(
            f"PolicyDecision must be a JSON object, got {type(payload).__name__}"
        )
    verdict = payload.get("verdict")
    if verdict not in _ALLOWED_VERDICTS:
        raise PolicyContractError(f"unknown or missing verdict: {verdict!r}")
    action_id = payload.get("action_id")
    if not isinstance(action_id, str) or not action_id.strip():
        raise PolicyContractError("PolicyDecision.action_id must be a non-empty string")
    action_digest = payload.get("action_digest", "")
    if action_digest != "" and (
        not isinstance(action_digest, str) or not _DIGEST_RE.match(action_digest)
    ):
        raise PolicyContractError(
            "PolicyDecision.action_digest must be 64 lowercase hex characters"
        )
    return PolicyDecision(
        verdict=Verdict(verdict),
        action_id=action_id,
        actor=str(payload.get("actor", "")),
        reasons=tuple(payload.get("reasons") or ()),
        axiom_trace=tuple(payload.get("axiom_trace") or ()),
        fail_closed=bool(payload.get("fail_closed", False)),
        action_digest=action_digest,
    )


def enforce_legitimacy(
    decision: PolicyDecision | dict[str, Any],
    gate: CallGate,
    action: Any,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    require_digest: bool = False,
) -> GateResult:
    """Lattice meet: run CallGate only on explicit ALLOW bound to this action.

    Binding, in order:
      1. the action must carry a non-empty string ``action_id`` (fail-closed;
         an action object without one used to skip the id check entirely);
      2. ``decision.action_id`` must equal it;
      3. if the decision carries ``action_digest`` -- or ``require_digest`` is
         set -- it must equal ``compute_action_digest(action_id, tool_name,
         arguments)``, so an ALLOW judged for one set of arguments cannot
         authorise the same id with different arguments. When the digest is
         checked, the tool is invoked with the arguments decoded back from the
         canonical JSON that was hashed, never with the caller's objects: a
         ``str``/``dict`` subclass that serialises as one value and behaves as
         another inside the tool, or a dict mutated after the check, cannot
         reach the tool.

    Identifiers are compared as exact ``str`` (``type(x) is str``): a ``str``
    subclass can override ``__eq__``/``__ne__`` to match any decision.

    ``require_digest`` defaults to False only for compatibility with
    evaluators that do not emit a digest yet. THREAT_MODEL.md section 7
    (OWN-4) assumes it is True for any value-bearing tool.
    """
    try:
        parsed = (
            decision
            if isinstance(decision, PolicyDecision)
            else parse_policy_decision(decision)
        )
    except PolicyContractError as exc:
        return GateResult(
            permitted=False,
            denied_reason=f"legitimacy contract error: {exc}",
            tool_name=tool_name,
        )

    if not parsed.is_allow:
        why = "; ".join(parsed.reasons) if parsed.reasons else str(parsed.verdict)
        return GateResult(
            permitted=False,
            denied_reason=f"legitimacy gate {parsed.verdict}: {why}",
            tool_name=tool_name,
        )

    expected_id = getattr(action, "action_id", None)
    if type(expected_id) is not str or type(parsed.action_id) is not str:
        return GateResult(
            permitted=False,
            denied_reason=(
                "legitimacy binding error: action_id must be an exact str on both "
                "the action and the decision"
            ),
            tool_name=tool_name,
        )
    if not expected_id.strip():
        return GateResult(
            permitted=False,
            denied_reason=(
                "legitimacy binding error: action has no action_id, "
                "so the decision cannot be bound to it"
            ),
            tool_name=tool_name,
        )
    if parsed.action_id != expected_id:
        return GateResult(
            permitted=False,
            denied_reason=(
                f"legitimacy decision action_id {parsed.action_id!r} "
                f"does not match action {expected_id!r}"
            ),
            tool_name=tool_name,
        )

    if parsed.action_digest or require_digest:
        if not parsed.action_digest:
            return GateResult(
                permitted=False,
                denied_reason="legitimacy binding error: decision carries no action_digest",
                tool_name=tool_name,
            )
        if type(parsed.action_digest) is not str or type(tool_name) is not str:
            return GateResult(
                permitted=False,
                denied_reason="legitimacy binding error: digest and tool_name must be exact str",
                tool_name=str(tool_name),
            )
        try:
            canonical = _canonical_call(expected_id, tool_name, arguments)
        except (TypeError, ValueError) as exc:
            return GateResult(
                permitted=False,
                denied_reason=f"legitimacy binding error: arguments not canonicalizable: {exc}",
                tool_name=tool_name,
            )
        actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if actual != parsed.action_digest:
            return GateResult(
                permitted=False,
                denied_reason=(
                    "legitimacy binding error: action_digest does not match the "
                    "tool call being executed (arguments or tool differ from what "
                    "was evaluated)"
                ),
                tool_name=tool_name,
            )
        # Execute exactly what was hashed, as plain JSON values.
        arguments = json.loads(canonical)["arguments"]

    return gate.execute(action, tool_name, arguments)


def decide_freedom_formal(claim: Any) -> PolicyDecision:
    """Run the Freedom Formal evaluator and emit a PolicyDecision (DENY-only semantics).

    ALLOW here only means "legitimacy did not veto" — AuthGate still must Permit.
    """
    from authgate.research.freedom_formal import (
        FreedomFormalEvaluator,
    )
    from authgate.research.freedom_formal import (
        Verdict as FFVerdict,
    )

    evaluation = FreedomFormalEvaluator().evaluate(claim)
    actor = getattr(claim, "actor_id", "") or ""
    action_id = getattr(claim, "action_id", "") or ""
    if evaluation.verdict is FFVerdict.DENY:
        return PolicyDecision(
            verdict=Verdict.DENY,
            action_id=action_id,
            actor=actor,
            reasons=evaluation.reasons,
            axiom_trace=evaluation.axiom_trace,
            fail_closed=True,
        )
    return PolicyDecision(
        verdict=Verdict.ALLOW,
        action_id=action_id,
        actor=actor,
        reasons=(),
        axiom_trace=evaluation.axiom_trace,
        fail_closed=False,
    )


def enforce_freedom_formal(
    claim: Any,
    gate: CallGate,
    action: Any,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
) -> GateResult:
    """Convenience: Freedom Formal → PolicyDecision → enforce_legitimacy → CallGate."""
    return enforce_legitimacy(
        decide_freedom_formal(claim),
        gate,
        action,
        tool_name,
        arguments,
    )
