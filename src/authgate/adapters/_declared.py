"""One rule for every adapter: a call whose security configuration is missing or malformed does not run."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from typing import Any

from authgate.kernel.verifier import Action

# The boolean fields of an action. Each one makes the verifier deny it. Other keywords, such as min_epoch, do not.
_FLAGS = frozenset(f.name for f in fields(Action) if f.default is False)


def _is_resource(x: Any) -> bool:
    # Resource has two classes (Rust and Python), so this looks at the fields and not at the class.
    scope = getattr(x, "scope", None)
    return hasattr(x, "rtype") and isinstance(scope, str) and ".." not in scope.replace("\\", "/").split("/")


def require_configured(
    name: str, verifier: Any, actor: Any, *resources: Any, flags: Mapping[str, bool] | None = None,
) -> None:
    """
    Raise PermissionError unless there is a verifier, an actor and at least one declared resource list.

    None means "nobody said what this touches"; an empty list is an explicit "nothing", as in
    CallGate.register (D-22). A call with a sovereignty flag goes on to the verifier, which denies it.
    """
    if verifier is None:
        raise PermissionError(f"'{name}' is blocked: no verifier is configured")
    if actor is None:
        raise PermissionError(f"'{name}' is blocked: no agent is configured")
    for r in resources:
        # A string, 0 or {} must not pass for an empty list.
        if r is not None and not (isinstance(r, (list, tuple)) and all(map(_is_resource, r))):
            raise PermissionError(f"'{name}' is blocked: its resources are not a list of Resource with a valid scope")
    if all(r is None for r in resources) and not any(v is True and k in _FLAGS for k, v in (flags or {}).items()):
        raise PermissionError(
            f"'{name}' is blocked: no resources are declared for it; "
            "pass an empty list if it touches none"
        )


def mapped(name: str, value: Any, parts: tuple[str, ...]) -> tuple[Any, ...]:
    """
    Check what a resource map or mapper says about a call: one list for each of `parts`.

    None for the whole value or for one part means that part is not known, and is refused.
    """
    if value is None:
        raise PermissionError(f"'{name}' is blocked: no resources are declared for it")
    if not isinstance(value, (list, tuple)) or len(value) != len(parts):
        raise PermissionError(f"'{name}' is blocked: its resource mapping is not ({', '.join(parts)})")
    for part, r in zip(parts, value):
        if r is None:
            raise PermissionError(f"'{name}' is blocked: its {part} resources are not declared; use [] for none")
    return tuple(value)
