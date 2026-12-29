"""
Freedom Kernel — capability-security gate for agentic AI.

LLM → Action IR → FreedomVerifier → Execute | Block

  entities  — typed data (Entity, Resource, RightsClaim)
  registry  — ownership graph + conflict detection
  verifier  — deterministic gate (verify, verify_plan, verify_signed)
  context   — ExecutionContext (bounded authority scope)
  goals     — GoalNode + verify_goal_tree (Stage 2)
"""
import logging
import os

# Backend selection (D-21: fail closed, no silent fallback).
#
#   unset / "rust" -> the compiled Rust kernel (authgate_kernel, PyO3). If it is not
#                     installed, importing authgate.kernel raises ImportError. There is
#                     NO silent fallback to the unverified pure-Python reference.
#   "python"       -> the pure-Python REFERENCE implementation. Explicit, logged opt-in
#                     for tests and differential checks only (one Entity/Action type
#                     system per process). Never set it in production; the shipped
#                     image does not, and `authgate-server` refuses to serve with it.
#   anything else  -> ImportError.
_REQUESTED = os.environ.get("AUTHGATE_BACKEND", "").strip().lower()

if _REQUESTED not in ("", "rust", "python"):
    raise ImportError(
        f"AUTHGATE_BACKEND={_REQUESTED!r} is not a backend. Leave it unset (Rust kernel); "
        "'python' selects the test-only reference implementation."
    )

if _REQUESTED != "python":  # pragma: no cover - requires the compiled Rust extension
    try:
        from authgate_kernel import (  # type: ignore[import]
            Action,
            AgentType,
            ConflictRecord,
            Entity,
            FreedomVerifier,
            OwnershipRegistry,
            Resource,
            ResourceType,
            RightsClaim,
            VerificationResult,
        )
    except ImportError as exc:
        raise ImportError(
            "authgate: the Rust kernel extension 'authgate_kernel' is not installed. "
            "AuthGate fails closed and does not fall back to the unverified Python "
            "reference. Install it with `pip install ./authgate-kernel` (D-21)."
        ) from exc
    _BACKEND = "rust"
else:
    from authgate.kernel._pure import (  # noqa: F401
        Action,
        AgentType,
        ConflictRecord,
        Entity,
        FreedomVerifier,
        OwnershipRegistry,
        Resource,
        ResourceType,
        RightsClaim,
        VerificationResult,
    )
    _BACKEND = "python"
    logging.getLogger("authgate").warning(
        "AUTHGATE_BACKEND=python: the pure-Python REFERENCE verifier is in use. "
        "Test/reference only; it is not the verified Rust kernel."
    )

__all__ = [
    "AgentType",
    "Entity",
    "Resource",
    "ResourceType",
    "RightsClaim",
    "ConflictRecord",
    "OwnershipRegistry",
    "Action",
    "FreedomVerifier",
    "VerificationResult",
]
