"""Owner approval key rotation with a delay and a recovery key (THREAT_MODEL.md 7.5 item 1).

The owner key signs ownership-affecting approvals (OWN-2). A stolen key is full
ownership authority; a lost key leaves nothing. This module governs *changing*
that key, with one property:

    A rotation takes effect only after a delay, and during that delay either of
    the two keys (owner, recovery) can cancel the other's proposal.

So neither key alone can silently replace the owner key: a thief with only the
owner key proposes, the holder of the recovery key cancels; a thief with only the
recovery key proposes (after a longer delay), the owner cancels. Compromise of
BOTH keys is out of scope (A-KEY). Recovery from loss of the owner key is a
recovery-key proposal that nobody cancels.

This is not ``authgate.key_rotation`` (the Ed25519 root key for capability
proofs); that one rotates a different key and has no delay or veto.

Keys here are HMAC keys (``DecisionAuthority``). Proposals and cancellations are
signed, call-bound, expiring decisions, single use.
"""
from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from authgate.integrations.legitimacy import (
    DecisionAuthority,
    PolicyDecision,
    compute_action_digest,
)

_ACTION_ID = "rotate-owner-key"
_PROPOSE_TOOL = "rotate_owner_key"
_CANCEL_TOOL = "cancel_owner_key_rotation"


class RotationError(Exception):
    """A rotation request was refused."""


def fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


@dataclass(frozen=True)
class PendingRotation:
    new_fingerprint: str
    proposed_by: str  # "owner" or "recovery"
    proposed_at: float
    effective_at: float


class OwnerKeyRotation:
    def __init__(
        self,
        owner: DecisionAuthority,
        recovery: DecisionAuthority,
        *,
        owner_delay: float = 24 * 3600.0,
        recovery_delay: float = 7 * 24 * 3600.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        for a in (owner, recovery):
            if a.scope != "ownership":
                raise ValueError("owner and recovery authorities must have scope 'ownership'")
        if owner._key == recovery._key:
            raise ValueError("owner and recovery must use different keys")
        if not (owner_delay > 0 and recovery_delay > owner_delay):
            raise ValueError("need 0 < owner_delay < recovery_delay (recovery is the slower path)")
        self._owner = owner
        self._recovery = recovery
        self._delay = {"owner": float(owner_delay), "recovery": float(recovery_delay)}
        self._clock = clock
        self._pending: PendingRotation | None = None
        self._pending_key: bytes | None = None
        self._spent: set[str] = set()
        self._lock = threading.Lock()

    # ── state ────────────────────────────────────────────────────────────────

    def _tick(self) -> None:
        """Apply a pending rotation whose delay has passed. Caller holds the lock."""
        p = self._pending
        if p is not None and self._pending_key is not None and self._clock() >= p.effective_at:
            self._owner = DecisionAuthority(
                self._pending_key, scope="ownership", clock=self._owner._clock
            )
            self._pending = None
            self._pending_key = None

    @property
    def owner_authority(self) -> DecisionAuthority:
        """The owner authority currently in force (use it to verify approvals)."""
        with self._lock:
            self._tick()
            return self._owner

    @property
    def pending(self) -> PendingRotation | None:
        with self._lock:
            self._tick()
            return self._pending

    # ── requests ─────────────────────────────────────────────────────────────

    def _authority(self, by: str) -> DecisionAuthority:
        if by == "owner":
            return self._owner
        if by == "recovery":
            return self._recovery
        raise RotationError("'by' must be 'owner' or 'recovery'")

    def _check(
        self, by: str, approval: object, tool: str, fp: str, label: str
    ) -> PolicyDecision:
        auth = self._authority(by)
        if type(approval) is not PolicyDecision:
            raise RotationError(f"{label}: no PolicyDecision presented")
        if not approval.is_allow:
            raise RotationError(f"{label}: not an ALLOW")
        if not auth.signature_valid(approval):
            raise RotationError(f"{label}: signature invalid for the {by} key")
        if not approval.nonce or not (auth.now() < approval.expires_at):
            raise RotationError(f"{label}: expired or no nonce")
        want = compute_action_digest(f"{by}:{_ACTION_ID}", tool, {"new_key_sha256": fp})
        if approval.action_id != f"{by}:{_ACTION_ID}" or approval.action_digest != want:
            raise RotationError(f"{label}: not bound to this rotation")
        if approval.nonce in self._spent:
            raise RotationError(f"{label}: already used")
        return approval

    def propose(self, new_key: bytes, approval: PolicyDecision, *, by: str) -> PendingRotation:
        """Start a rotation to ``new_key``. ``approval`` is signed by the ``by`` key."""
        if not isinstance(new_key, (bytes, bytearray)) or len(new_key) < 16:
            raise RotationError("new key must be at least 16 bytes")
        new_key = bytes(new_key)
        fp = fingerprint(new_key)
        with self._lock:
            self._tick()
            if self._pending is not None:
                raise RotationError("a rotation is already pending; cancel it first")
            if new_key in (self._owner._key, self._recovery._key):
                raise RotationError("new key must differ from the current owner and recovery keys")
            ok = self._check(by, approval, _PROPOSE_TOOL, fp, "proposal")
            self._spent.add(ok.nonce)
            now = self._clock()
            self._pending = PendingRotation(fp, by, now, now + self._delay[by])
            self._pending_key = new_key
            return self._pending

    def cancel(self, approval: PolicyDecision, *, by: str) -> None:
        """Cancel the pending rotation. Either key may cancel; only before it takes effect."""
        with self._lock:
            self._tick()
            if self._pending is None:
                raise RotationError("no pending rotation (it may already have taken effect)")
            ok = self._check(by, approval, _CANCEL_TOOL, self._pending.new_fingerprint, "cancel")
            self._spent.add(ok.nonce)
            self._pending = None
            self._pending_key = None


def sign_proposal(authority: DecisionAuthority, by: str, new_key: bytes, ttl: float = 60.0) -> PolicyDecision:
    """Helper for the key holder's tooling: a signed proposal for ``new_key``."""
    from authgate.integrations.legitimacy import Verdict

    action_id = f"{by}:{_ACTION_ID}"
    digest = compute_action_digest(action_id, _PROPOSE_TOOL, {"new_key_sha256": fingerprint(new_key)})
    return authority.sign(
        PolicyDecision(verdict=Verdict.ALLOW, action_id=action_id, action_digest=digest), ttl=ttl
    )


def sign_cancel(authority: DecisionAuthority, by: str, pending_fingerprint: str, ttl: float = 60.0) -> PolicyDecision:
    """Helper: a signed cancellation of the pending rotation with this fingerprint."""
    from authgate.integrations.legitimacy import Verdict

    action_id = f"{by}:{_ACTION_ID}"
    digest = compute_action_digest(action_id, _CANCEL_TOOL, {"new_key_sha256": pending_fingerprint})
    return authority.sign(
        PolicyDecision(verdict=Verdict.ALLOW, action_id=action_id, action_digest=digest), ttl=ttl
    )
