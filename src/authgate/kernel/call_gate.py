"""
Python CallGate — sole public entry point for tool execution.

Architecture mirrors call_gate.rs:
  Rust:   engine::verify is pub(crate)   → compile-time enforcement of AT-7.5
  Python: GatedTool.__fn is name-mangled → API-level enforcement

AT-7.5 status at this layer:
  MITIGATED: any code that uses CallGate.register() and calls the returned
  GatedTool cannot execute the underlying function without passing through
  verify(). The original callable is encapsulated in a name-mangled attribute
  (_GatedTool__fn) — accessible only to CallGate.execute() internally, and
  awkward enough to discourage accidental extraction.

  FULL STRUCTURAL CLOSURE requires the Rust TCB (engine::verify pub(crate))
  or OS-level enforcement (WASM / seccomp). This file provides the correct
  Python pattern and the tests that prove it behaves correctly.

Usage:
    gate = CallGate(verifier)
    read_tool = gate.register("read_file", lambda path: open(path).read(),
                              resources=lambda a: ([resource_for(a["path"])], []))

    # Tool can only run if the action is permitted AND authorizes this exact call
    # (tool + canonical arguments, D-22):
    result = gate.execute(action, "read_file", {"path": "/data/report.txt"})
    assert result.permitted
    assert result.output == "..."

    # GatedTool is also directly callable (action is first arg):
    result = read_tool(action, path="/data/report.txt")
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

# A tool's effect scope: given the canonical arguments, the resources the call reads
# and writes. Returned as (reads, writes).
ResourceScope = Callable[[Mapping[str, Any]], "tuple[Iterable[Any], Iterable[Any]]"]


@dataclass(frozen=True)
class GateResult:
    """Immutable result of a gated tool execution.

    permitted   -- the call was authorized (verifier Permit + effect binding + ABI).
    executed    -- the tool body ran (the effect may have happened).
    error       -- set when the tool raised AFTER it started: executed-with-error.
                   Never reported as a denial (D-22): the effect may already exist.
    effect_digest -- SHA-256 of the canonical (tool, arguments) the authorization covers.
    """
    permitted: bool
    output: Any = None
    denied_reason: str | None = None
    tool_name: str = ""
    executed: bool = False
    error: str | None = None
    effect_digest: str = ""

    def is_denied(self) -> bool:
        return not self.permitted

    def is_executed(self) -> bool:
        return self.executed

    def succeeded(self) -> bool:
        return self.executed and self.error is None


def canonical_arguments(arguments: Mapping[str, Any]) -> str:
    """Canonical JSON of the call arguments (sorted keys, no NaN/inf, no whitespace).

    Raises TypeError/ValueError for arguments that have no canonical JSON form.
    """
    return json.dumps(
        dict(arguments), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def effect_digest(tool_name: str, canonical_args: str) -> str:
    """SHA-256 binding of tool name + canonical arguments (length-prefixed, unambiguous)."""
    h = hashlib.sha256()
    for part in (tool_name.encode("utf-8"), canonical_args.encode("utf-8")):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.hexdigest()


def _resource_key(r: Any) -> tuple[str, str, str]:
    rtype = getattr(r, "rtype", "")
    return (
        str(getattr(r, "name", r)),
        str(getattr(rtype, "value", rtype)),
        str(getattr(r, "scope", "") or ""),
    )


class GatedTool:
    """
    A callable that always passes through its CallGate before executing.

    Returned by CallGate.register(). The underlying function (__fn) is
    name-mangled and only accessed by CallGate.execute() via the internal
    _call_fn() method.

    DO NOT extract __fn directly — doing so bypasses the gate (AT-7.5).
    """

    __slots__ = ("_name", "_GatedTool__fn", "_gate", "_scope")

    def __init__(
        self, name: str, fn: Callable[..., Any], gate: CallGate, scope: ResourceScope
    ) -> None:
        self._name: str = name
        self.__fn: Callable[..., Any] = fn  # type: ignore[misc]  # name-mangled: _GatedTool__fn
        self._gate: CallGate = gate
        self._scope: ResourceScope = scope

    @property
    def name(self) -> str:
        return self._name

    def __call__(self, action: Any, **arguments: Any) -> GateResult:
        """Execute via the gate. action is the capability-bearing Action object."""
        return self._gate.execute(action, self._name, arguments)

    def __repr__(self) -> str:
        return f"GatedTool(name={self._name!r})"

    def _call_fn(self, **kwargs: Any) -> Any:
        """Internal: invoked only by CallGate.execute(). Not for external use."""
        return self.__fn(**kwargs)


class CallGate:
    """
    The sole public execution entry point — Python mirror of call_gate.rs.

    D-22: the gate owns the effect.
      * Every tool declares its effect scope at registration (reads / writes, or a
        `resources(args)` function). A tool without a declared scope cannot be
        registered (fail closed).
      * The arguments are canonicalized ONCE. The resources the canonical call
        touches must be covered by what the verified action authorized
        (reads ⊆ read ∪ write, writes ⊆ write), and the tool runs on a fresh copy of
        exactly those canonical arguments, so the authorized and the executed call
        are the same call.
      * A tool exception after the body started is reported as executed-with-error
        (permitted=True, executed=True, error=...), never as a denial.
      * When an audit_log is supplied, every outcome is appended to it.

    Construction:
        gate = CallGate(verifier)
        gate = CallGate(verifier, abi_registry=abi, audit_log=audit)

    Registration:
        gated = gate.register("read_file", fn, reads=[data])
        gated = gate.register("copy", fn, resources=lambda a: ([src_of(a)], [dst_of(a)]))

    Execution (two equivalent forms):
        result = gate.execute(action, "tool_name", {"arg": value})
        result = gated(action, arg=value)
    """

    def __init__(
        self,
        verifier: Any,
        abi_registry: Any | None = None,
        audit_log: Any | None = None,
    ) -> None:
        self._verifier = verifier
        self._abi = abi_registry
        self._audit = audit_log
        self._tools: dict[str, GatedTool] = {}

    def register(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        reads: Iterable[Any] | None = None,
        writes: Iterable[Any] | None = None,
        resources: ResourceScope | None = None,
    ) -> GatedTool:
        """
        Register a callable under name with its effect scope. Returns a GatedTool.

        `reads` / `writes`: the resources every call of this tool touches.
        `resources(canonical_args) -> (reads, writes)`: per-call scope.
        Pass `reads=()` for a tool that touches no resource. At least one of the
        three is required (D-22: an undeclared effect cannot be bound).

        Calling the original fn directly bypasses the gate (AT-7.5 shadow
        execution) and is a security violation — do not do it.
        """
        if reads is None and writes is None and resources is None:
            raise TypeError(
                f"CallGate.register({name!r}): declare the tool's effect scope "
                "(reads=..., writes=... or resources=...); pass reads=() for a tool "
                "that touches no resource (D-22)."
            )
        static_reads = tuple(reads or ())
        static_writes = tuple(writes or ())

        def scope(args: Mapping[str, Any]) -> tuple[Iterable[Any], Iterable[Any]]:
            r: list[Any] = list(static_reads)
            w: list[Any] = list(static_writes)
            if resources is not None:
                dr, dw = resources(args)
                r.extend(dr)
                w.extend(dw)
            return r, w

        gated = GatedTool(name=name, fn=fn, gate=self, scope=scope)
        self._tools[name] = gated
        return gated

    def authorize(
        self,
        action: Any,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
    ) -> tuple[GateResult | None, dict[str, Any], str]:
        """
        Decide whether `action` authorizes this exact call, without running it.

        Returns (denial, canonical_args, digest). `denial` is None when the call is
        authorized; then the caller must run the tool with `canonical_args` (a fresh
        copy of the canonical arguments) and nothing else.
        Raises KeyError for an unregistered tool (programmer error).
        """
        gated = self._tools.get(tool_name)
        if gated is None:
            raise KeyError(
                f"CallGate: tool '{tool_name}' not registered. "
                f"Available: {sorted(self._tools)}"
            )
        action_id = str(getattr(action, "action_id", ""))

        def deny(reason: str, digest: str = "") -> tuple[GateResult, dict[str, Any], str]:
            self._record(action_id, tool_name, digest, "denied", reason)
            return (
                GateResult(permitted=False, denied_reason=reason, tool_name=tool_name,
                           effect_digest=digest),
                {},
                digest,
            )

        # Step 1: capability gate — always first, always unconditional
        verify_result = self._verifier.verify(action)
        if not verify_result.permitted:
            reason = "; ".join(verify_result.violations) if verify_result.violations else "denied"
            return deny(f"capability gate denied: {reason}")

        # Step 2: canonical arguments, bound to the tool name
        try:
            canonical = canonical_arguments(arguments or {})
        except (TypeError, ValueError) as exc:
            return deny(f"effect binding failed: arguments have no canonical form ({exc})")
        digest = effect_digest(tool_name, canonical)
        canonical_args: dict[str, Any] = json.loads(canonical)

        # Step 3: the canonical call's resources must be covered by the authorized action
        try:
            needs_read, needs_write = gated._scope(json.loads(canonical))
        except Exception as exc:  # noqa: BLE001 - a scope function failure is a denial
            return deny(f"effect binding failed: scope of {tool_name!r} not derivable ({exc})", digest)
        auth_write = {_resource_key(r) for r in getattr(action, "resources_write", []) or []}
        auth_read = {_resource_key(r) for r in getattr(action, "resources_read", []) or []} | auth_write
        missing = sorted(
            {f"write {k[0]}" for k in map(_resource_key, needs_write) if k not in auth_write}
            | {f"read {k[0]}" for k in map(_resource_key, needs_read) if k not in auth_read}
        )
        if missing:
            return deny(
                f"effect binding failed: call of {tool_name!r} is not covered by the "
                f"authorized action ({', '.join(missing)})",
                digest,
            )

        # Step 4: ABI schema validation (on the canonical arguments)
        if self._abi is not None:
            rights_held = self._extract_rights(action)
            validation = self._abi.validate_call(
                tool_name, canonical_args, rights_held,
                caller_scope=action_id,
            )
            if not validation.valid:
                return deny(f"ABI validation failed: {validation.reason}", digest)

        return None, canonical_args, digest

    def execute(
        self,
        action: Any,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> GateResult:
        """
        Execute tool_name under capability constraints.

        Steps:
          1. verify(action)            — always, unconditionally, before anything else
          2. bind tool + canonical arguments to the authorized action
          3. ABI schema validation     — if abi_registry supplied
          4. invoke the tool on exactly the canonical arguments

        Returns GateResult. Never raises on policy denial — raises only on
        programmer error (unregistered tool name).
        """
        denial, canonical_args, digest = self.authorize(action, tool_name, arguments)
        if denial is not None:
            return denial
        action_id = str(getattr(action, "action_id", ""))
        try:
            output = self._tools[tool_name]._call_fn(**canonical_args)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed as a denial
            error = f"{type(exc).__name__}: {exc}"
            self._record(action_id, tool_name, digest, "executed_with_error", error)
            return GateResult(permitted=True, executed=True, error=error,
                              tool_name=tool_name, effect_digest=digest)
        self._record(action_id, tool_name, digest, "executed", None)
        return GateResult(permitted=True, output=output, executed=True,
                          tool_name=tool_name, effect_digest=digest)

    def registered_tools(self) -> list[str]:
        """Return names of all registered tools."""
        return sorted(self._tools)

    # ── helpers ───────────────────────────────────────────────────────────────

    def _record(
        self, action_id: str, tool_name: str, digest: str, outcome: str, detail: str | None
    ) -> None:
        if self._audit is not None:
            self._audit.record_effect(
                action_id=action_id, tool=tool_name, effect_digest=digest,
                outcome=outcome, detail=detail,
            )

    def _extract_rights(self, action: Any) -> set[str]:
        rights: set[str] = set()
        if getattr(action, "resources_read", []):
            rights.add("read")
        if getattr(action, "resources_write", []):
            rights.add("write")
        if getattr(action, "resources_delegate", []):
            rights.add("delegate")
        try:
            from authgate.kernel.entities import ResourceType
            for res in (list(getattr(action, "resources_read", [])) +
                        list(getattr(action, "resources_write", []))):
                if res.rtype == ResourceType.NETWORK_ENDPOINT:
                    rights.add("network")
                if res.rtype == ResourceType.MODEL_WEIGHTS:
                    rights.add("model_invoke")
        except ImportError:  # pragma: no cover - defensive: entities is always importable
            pass
        return rights
