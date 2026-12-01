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
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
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
    nonce: str = ""
    expires_at: float = 0.0
    signature: str = ""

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
        if self.nonce:
            out["nonce"] = self.nonce
        if self.expires_at:
            out["expires_at"] = self.expires_at
        if self.signature:
            out["signature"] = self.signature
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
    nonce = payload.get("nonce", "")
    if not isinstance(nonce, str):
        raise PolicyContractError("PolicyDecision.nonce must be a string")
    expires_at = payload.get("expires_at", 0.0)
    if (
        isinstance(expires_at, bool)
        or not isinstance(expires_at, (int, float))
        or not math.isfinite(expires_at)
    ):
        raise PolicyContractError("PolicyDecision.expires_at must be a finite number")
    signature = payload.get("signature", "")
    if signature != "" and (
        not isinstance(signature, str) or not _DIGEST_RE.match(signature)
    ):
        raise PolicyContractError(
            "PolicyDecision.signature must be 64 lowercase hex characters"
        )
    return PolicyDecision(
        verdict=Verdict(verdict),
        action_id=action_id,
        actor=str(payload.get("actor", "")),
        reasons=tuple(payload.get("reasons") or ()),
        axiom_trace=tuple(payload.get("axiom_trace") or ()),
        fail_closed=bool(payload.get("fail_closed", False)),
        action_digest=action_digest,
        nonce=nonce,
        expires_at=float(expires_at),
        signature=signature,
    )


def _deny(tool_name: Any, reason: str) -> GateResult:
    return GateResult(permitted=False, denied_reason=reason, tool_name=str(tool_name))


def _bind(
    parsed: PolicyDecision,
    action: Any,
    tool_name: str,
    arguments: dict[str, Any] | None,
    require_digest: bool,
) -> tuple[GateResult | None, dict[str, Any] | None]:
    """Bind an ALLOW to the call about to run.

    Returns ``(denial, arguments)``. On success ``denial`` is None and
    ``arguments`` are the plain-JSON arguments to execute with (decoded from
    the hashed canonical form when the digest was checked).
    """
    expected_id = getattr(action, "action_id", None)
    if type(expected_id) is not str or type(parsed.action_id) is not str:
        return _deny(
            tool_name,
            "legitimacy binding error: action_id must be an exact str on both "
            "the action and the decision",
        ), None
    if not expected_id.strip():
        return _deny(
            tool_name,
            "legitimacy binding error: action has no action_id, "
            "so the decision cannot be bound to it",
        ), None
    if parsed.action_id != expected_id:
        return _deny(
            tool_name,
            f"legitimacy decision action_id {parsed.action_id!r} "
            f"does not match action {expected_id!r}",
        ), None

    if parsed.action_digest or require_digest:
        if not parsed.action_digest:
            return _deny(
                tool_name, "legitimacy binding error: decision carries no action_digest"
            ), None
        if type(parsed.action_digest) is not str or type(tool_name) is not str:
            return _deny(
                tool_name,
                "legitimacy binding error: digest and tool_name must be exact str",
            ), None
        try:
            canonical = _canonical_call(expected_id, tool_name, arguments)
        except (TypeError, ValueError) as exc:
            return _deny(
                tool_name,
                f"legitimacy binding error: arguments not canonicalizable: {exc}",
            ), None
        actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if actual != parsed.action_digest:
            return _deny(
                tool_name,
                "legitimacy binding error: action_digest does not match the "
                "tool call being executed (arguments or tool differ from what "
                "was evaluated)",
            ), None
        # Execute exactly what was hashed, as plain JSON values.
        arguments = json.loads(canonical)["arguments"]
    return None, arguments


def _parse(decision: PolicyDecision | dict[str, Any]) -> PolicyDecision:
    return (
        decision
        if isinstance(decision, PolicyDecision)
        else parse_policy_decision(decision)
    )


def enforce_legitimacy(
    decision: PolicyDecision | dict[str, Any],
    gate: CallGate,
    action: Any,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    require_digest: bool = False,
    owner_approval: PolicyDecision | dict[str, Any] | list[Any] | tuple[Any, ...] | None = None,
) -> GateResult:
    """Lattice meet: run CallGate only on explicit ALLOW bound to this action.

    Binding, in order:
      1. the action must carry a non-empty string ``action_id`` (fail-closed);
      2. ``decision.action_id`` must equal it;
      3. if the decision carries ``action_digest`` -- or ``require_digest`` is
         set -- it must equal ``compute_action_digest(action_id, tool_name,
         arguments)``. When the digest is checked, the tool is invoked with the
         arguments decoded back from the canonical JSON that was hashed, never
         with the caller's objects.

    Identifiers are compared as exact ``str`` (``type(x) is str``).

    Two modes:

    * **Unguarded gate** (legacy, ``CallGate(verifier)``): the decision is
      checked here and is *unsigned*. ``require_digest`` defaults to False for
      evaluators that emit no digest yet.
    * **Guarded gate** (``CallGate(verifier, guard=LegitimacyGuard(...))``):
      the gate itself refuses any call without a decision, and the guard
      additionally requires a valid signature, an unexpired decision, a digest,
      and a never-seen nonce (single use). ``owner_approval`` carries the
      separate owner-key approval that ownership-affecting tools require.
    """
    try:
        parsed = _parse(decision)
        approval: Any
        if owner_approval is None:
            approval = None
        elif isinstance(owner_approval, (list, tuple)):
            approval = [_parse(a) for a in owner_approval]  # joint owners: M-of-N
        else:
            approval = _parse(owner_approval)
    except PolicyContractError as exc:
        return _deny(tool_name, f"legitimacy contract error: {exc}")

    if not parsed.is_allow:
        why = "; ".join(parsed.reasons) if parsed.reasons else str(parsed.verdict)
        return _deny(tool_name, f"legitimacy gate {parsed.verdict}: {why}")

    if getattr(gate, "_guard", None) is not None:
        # The guard performs binding, signature, expiry and replay checks and
        # hands the gate the arguments to run.
        return gate.execute(
            action, tool_name, arguments, decision=parsed, owner_approval=approval
        )

    denial, arguments = _bind(parsed, action, tool_name, arguments, require_digest)
    if denial is not None:
        return denial
    return gate.execute(action, tool_name, arguments)


# ── Signed, expiring, single-use decisions ───────────────────────────────────

_SCOPES = frozenset({"legitimacy", "ownership"})


def _signing_payload(scope: str, d: PolicyDecision) -> bytes:
    return json.dumps(
        {
            "scope": scope,
            "verdict": d.verdict.value,
            "action_id": d.action_id,
            "actor": d.actor,
            "action_digest": d.action_digest,
            "fail_closed": d.fail_closed,
            "nonce": d.nonce,
            "expires_at": d.expires_at,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class DecisionAuthority:
    """HMAC-SHA256 signer/verifier for PolicyDecisions.

    The key is shared by the evaluator (signs) and the gate (verifies); the
    agent must never hold it (assumption A-DC). ``scope`` domain-separates
    keys' uses: a legitimacy ALLOW can never be replayed as an owner approval
    because the scope is inside the signed bytes. HMAC means anyone who can
    verify can also sign, which is acceptable only because verification lives
    in the gate's own trust domain.
    """

    def __init__(
        self,
        key: bytes,
        *,
        scope: str = "legitimacy",
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("DecisionAuthority key must be at least 16 bytes")
        if scope not in _SCOPES:
            raise ValueError(f"scope must be one of {sorted(_SCOPES)}")
        self._key = bytes(key)
        self.scope = scope
        self._clock = clock

    def now(self) -> float:
        return float(self._clock())

    def sign(self, decision: PolicyDecision, *, ttl: float = 60.0) -> PolicyDecision:
        """Return a copy carrying a fresh nonce, an expiry and a signature."""
        if not (isinstance(ttl, (int, float)) and math.isfinite(ttl) and ttl > 0):
            raise ValueError("ttl must be a positive finite number")
        unsigned = replace(
            decision,
            nonce=secrets.token_hex(16),
            expires_at=self.now() + float(ttl),
            signature="",
        )
        mac = hmac.new(self._key, _signing_payload(self.scope, unsigned), "sha256")
        return replace(unsigned, signature=mac.hexdigest())

    def signature_valid(self, decision: PolicyDecision) -> bool:
        if type(decision.signature) is not str or not _DIGEST_RE.match(decision.signature):
            return False
        mac = hmac.new(self._key, _signing_payload(self.scope, decision), "sha256")
        return hmac.compare_digest(mac.hexdigest(), decision.signature)


class LegitimacyGuard:
    """Gate-side enforcement: signature, expiry, digest binding, single use.

    Installed on a CallGate (``CallGate(verifier, guard=...)``). Every
    execution then needs a decision signed by ``authority``; tools registered
    ``ownership_affecting=True`` additionally need an approval signed by
    ``owner_authority`` (a different key, held outside the agent's reach),
    bound to the same call. Nonces are consumed atomically, only after every
    check passed, so a rejected presentation never burns a valid decision and
    an accepted one can never run twice.
    """

    def __init__(
        self,
        authority: DecisionAuthority,
        *,
        owner_authority: DecisionAuthority | None = None,
        owner_authorities: Any = None,
        owner_threshold: int = 1,
        spent_path: str | None = None,
    ) -> None:
        """``owner_authority`` is shorthand for a single owner (1-of-1).

        ``owner_authorities`` is a sequence of DecisionAuthority (joint owners), or a
        zero-argument callable returning one (e.g. ``lambda: [rotation.owner_authority]``
        so an ``OwnerKeyRotation`` change takes effect). ``owner_threshold`` is how many
        *distinct* owners must approve an ownership-affecting call (M of N).
        """
        if authority.scope != "legitimacy":
            raise ValueError("authority must have scope 'legitimacy'")
        if owner_authority is not None and owner_authorities is not None:
            raise ValueError("pass owner_authority or owner_authorities, not both")
        if owner_authority is not None:
            owner_authorities = [owner_authority]
        if not (isinstance(owner_threshold, int) and owner_threshold >= 1):
            raise ValueError("owner_threshold must be an integer >= 1")
        if owner_authorities is not None and not callable(owner_authorities):
            owner_authorities = list(owner_authorities)
            self._check_owner_set(authority, owner_authorities, owner_threshold)
        self._authority = authority
        self._owner_src = owner_authorities
        self._threshold = owner_threshold
        self._seen: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        # spent_path: append-only file of spent nonces so a gate restart cannot
        # replay a still-unexpired decision. Unreadable file at start-up raises
        # (fail closed); a write failure at admit time denies the call.
        self._spent_path = spent_path
        if spent_path is not None:
            self._load_spent(spent_path)

    def _load_spent(self, path: str) -> None:
        now = self._authority.now()
        try:
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) != 3:
                        continue
                    try:
                        exp = float(parts[2])
                    except ValueError:
                        continue
                    if exp > now:
                        self._seen[(parts[0], parts[1])] = exp
        except FileNotFoundError:
            return

    @staticmethod
    def _check_owner_set(
        authority: DecisionAuthority, owners: list[DecisionAuthority], threshold: int
    ) -> None:
        if threshold > len(owners):
            raise ValueError("owner_threshold exceeds the number of owner authorities")
        keys = set()
        for o in owners:
            if o.scope != "ownership":
                raise ValueError("every owner authority must have scope 'ownership'")
            if o._key == authority._key:
                raise ValueError("an owner authority must use a different key from the evaluator")
            if o._key in keys:
                raise ValueError("owner authorities must use distinct keys")
            keys.add(o._key)

    def _owners(self) -> list[DecisionAuthority]:
        src = self._owner_src
        if src is None:
            return []
        owners = list(src()) if callable(src) else list(src)
        if callable(src):
            self._check_owner_set(self._authority, owners, min(self._threshold, len(owners)))
        return owners

    def _check_one(
        self,
        authority: DecisionAuthority,
        d: Any,
        action: Any,
        tool_name: str,
        arguments: dict[str, Any] | None,
        label: str,
    ) -> tuple[GateResult | None, dict[str, Any] | None]:
        if type(d) is not PolicyDecision:
            return _deny(tool_name, f"{label} required: no PolicyDecision presented"), None
        if not d.is_allow:
            return _deny(tool_name, f"{label} is not an ALLOW"), None
        if not authority.signature_valid(d):
            return _deny(tool_name, f"{label} signature invalid or missing"), None
        if not d.nonce or not (authority.now() < d.expires_at):
            return _deny(tool_name, f"{label} expired or has no nonce"), None
        if not d.action_digest:
            return _deny(tool_name, f"{label} carries no action_digest"), None
        return _bind(d, action, tool_name, arguments, True)

    def admit(
        self,
        action: Any,
        tool_name: str,
        arguments: dict[str, Any] | None,
        decision: Any,
        owner_approval: Any,
        ownership_affecting: bool,
    ) -> tuple[GateResult | None, dict[str, Any] | None]:
        """Validate, then consume. Returns ``(denial, arguments_to_run)``."""
        denial, args = self._check_one(
            self._authority, decision, action, tool_name, arguments, "legitimacy decision"
        )
        if denial is not None:
            return denial, None
        used = [("legitimacy", decision.nonce)]
        expiries = [decision.expires_at]
        if ownership_affecting:
            try:
                owners = self._owners()
            except ValueError as exc:
                return _deny(tool_name, f"owner set invalid: {exc}"), None
            if not owners:
                return _deny(
                    tool_name,
                    "ownership-affecting tool but the guard has no owner_authority",
                ), None
            if len(owners) < self._threshold:
                return _deny(tool_name, "fewer owner authorities than the threshold"), None
            approvals = (
                list(owner_approval)
                if isinstance(owner_approval, (list, tuple))
                else [owner_approval]
            )
            matched: set[int] = set()
            for appr in approvals:
                for i, owner in enumerate(owners):
                    if i in matched:
                        continue
                    one_denial, _ = self._check_one(
                        owner, appr, action, tool_name, arguments, "owner approval"
                    )
                    if one_denial is None:
                        matched.add(i)
                        used.append(("ownership", appr.nonce))
                        expiries.append(appr.expires_at)
                        break
            if len(matched) < self._threshold:
                return _deny(
                    tool_name,
                    f"owner approval: {len(matched)} of {self._threshold} required "
                    f"distinct owner approvals presented",
                ), None
        now = self._authority.now()
        with self._lock:
            for k in [k for k, exp in self._seen.items() if exp <= now]:
                del self._seen[k]
            if any(u in self._seen for u in used):
                return _deny(tool_name, "decision already used (replay refused)"), None
            if self._spent_path is not None:
                try:
                    with open(self._spent_path, "a", encoding="utf-8") as fh:
                        for u, exp in zip(used, expiries, strict=True):
                            fh.write(f"{u[0]}\t{u[1]}\t{exp}\n")
                        fh.flush()
                        os.fsync(fh.fileno())
                except OSError as exc:
                    return _deny(
                        tool_name, f"cannot record spent nonce, refusing: {exc}"
                    ), None
            for u, exp in zip(used, expiries, strict=True):
                self._seen[u] = exp
        return None, args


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
