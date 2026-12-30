"""One rule for every adapter: a call whose resources nobody declared does not run."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def require_verifier(name: str, verifier: Any) -> None:
    """Raise PermissionError if there is nothing that could verify the call."""
    if verifier is None:
        raise PermissionError(f"'{name}' is blocked: no verifier is configured")


def require_declared(name: str, *resources: Any, flags: Mapping[str, bool] | None = None) -> None:
    """
    Raise PermissionError if every resource list is None.

    None means "nobody said what this touches"; an empty list is an explicit "nothing", as in
    CallGate.register (D-22). A call with a sovereignty flag goes on to the verifier, which denies it.
    """
    if all(r is None for r in resources) and not any((flags or {}).values()):
        raise PermissionError(
            f"'{name}' is blocked: no resources are declared for it; "
            "pass an empty list if it touches none"
        )
