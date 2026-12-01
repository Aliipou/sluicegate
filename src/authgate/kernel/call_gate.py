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
    read_tool = gate.register("read_file", lambda path: open(path).read())

    # Tool can only run if action is permitted:
    result = gate.execute(action, "read_file", {"path": "/data/report.txt"})
    assert result.permitted
    assert result.output == "..."

    # GatedTool is also directly callable (action is first arg):
    result = read_tool(action, path="/data/report.txt")
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

# A binding entry is a fixed Resource, or a callable mapping the tool arguments
# to a Resource / iterable of Resources (e.g. a path argument -> a scoped file).
BindingEntry = Any


@dataclass(frozen=True)
class ToolBinding:
    """Owner-declared mapping from a tool call to the (resource, right) pairs
    the call exercises.

    Declared by whoever registers the tool (the owner / integrator), never by
    the agent. In derived mode CallGate builds the verified Action from this
    and ignores whatever resources the caller says it needs.
    """
    reads: tuple[BindingEntry, ...] = ()
    writes: tuple[BindingEntry, ...] = ()
    delegates: tuple[BindingEntry, ...] = ()

    def resolve(self, arguments: dict[str, Any]) -> tuple[list[Any], list[Any], list[Any]]:
        from authgate.kernel.entities import Resource

        def one(entries: tuple[BindingEntry, ...]) -> list[Any]:
            out: list[Any] = []
            for e in entries:
                got = e(arguments) if callable(e) else e
                items = [got] if isinstance(got, Resource) else list(got)
                for r in items:
                    if not isinstance(r, Resource):
                        raise TypeError(f"binding produced {type(r).__name__}, not Resource")
                    out.append(r)
            return out

        return one(self.reads), one(self.writes), one(self.delegates)


@dataclass(frozen=True)
class GateResult:
    """Immutable result of a gated tool execution."""
    permitted: bool
    output: Any = None
    denied_reason: str | None = None
    tool_name: str = ""

    def is_denied(self) -> bool:
        return not self.permitted

    def is_executed(self) -> bool:
        return self.permitted and self.denied_reason is None


class GatedTool:
    """
    A callable that always passes through its CallGate before executing.

    Returned by CallGate.register(). The underlying function (__fn) is
    name-mangled and only accessed by CallGate.execute() via the internal
    _call_fn() method.

    DO NOT extract __fn directly — doing so bypasses the gate (AT-7.5).
    """

    __slots__ = ("_name", "_GatedTool__fn", "_gate")

    def __init__(self, name: str, fn: Callable[..., Any], gate: CallGate) -> None:
        self._name: str = name
        self.__fn: Callable[..., Any] = fn  # type: ignore[misc]  # name-mangled: _GatedTool__fn
        self._gate: CallGate = gate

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

    Every registered tool is wrapped in a GatedTool. Every execution path
    goes through verify() unconditionally before the tool runs.

    Construction:
        gate = CallGate(verifier)
        gate = CallGate(verifier, abi_registry=abi, audit_log=audit)

    Registration:
        gated = gate.register("tool_name", fn)

    Execution (two equivalent forms):
        result = gate.execute(action, "tool_name", {"arg": value})
        result = gated(action, arg=value)
    """

    def __init__(
        self,
        verifier: Any,
        abi_registry: Any | None = None,
        audit_log: Any | None = None,
        guard: Any | None = None,
        derive_for: Any | None = None,
    ) -> None:
        self._verifier = verifier
        self._abi = abi_registry
        self._audit = audit_log
        # guard: an object with admit(action, tool, args, decision,
        # owner_approval, ownership_affecting) -> (denial | None, args).
        # When set, execute() refuses every call that lacks an admitted
        # decision. See authgate.integrations.legitimacy.LegitimacyGuard.
        self._guard = guard
        # derive_for: an Entity. When set the gate runs in DERIVED mode: it never
        # trusts the caller's description of the call. The Action is built here
        # from (derive_for, tool_name, arguments) via the owner-declared
        # ToolBinding; a tool without a binding is refused.
        self._derive_for = derive_for
        self._bindings: dict[str, ToolBinding] = {}
        self._tools: dict[str, GatedTool] = {}
        self._ownership_affecting: set[str] = set()

    def register(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        ownership_affecting: bool = False,
        binding: ToolBinding | None = None,
    ) -> GatedTool:
        """
        Register a callable under name. Returns a GatedTool.

        After registration the GatedTool is the intended call surface.
        Calling the original fn directly bypasses the gate (AT-7.5 shadow
        execution) and is a security violation — do not do it.
        """
        gated = GatedTool(name=name, fn=fn, gate=self)
        self._tools[name] = gated
        if binding is not None:
            self._bindings[name] = binding
        else:
            self._bindings.pop(name, None)
        if ownership_affecting:
            self._ownership_affecting.add(name)
        else:
            self._ownership_affecting.discard(name)
        return gated

    def execute(
        self,
        action: Any,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        decision: Any | None = None,
        owner_approval: Any | None = None,
    ) -> GateResult:
        """
        Execute tool_name under capability constraints.

        A tool registered ``ownership_affecting=True`` is never covered by an
        ordinary ``write`` grant: it needs a guard with an owner authority and
        an owner approval bound to this exact call, otherwise it is refused
        (fail-closed, also on a gate with no guard).

        Steps (mirrors call_gate.rs contract):
          1. verify(action)          — always, unconditionally, before anything else
          2. ABI schema validation   — if abi_registry supplied
          3. Invoke tool function    — only if 1+2 pass

        Returns GateResult. Never raises on policy denial — raises only on
        programmer error (unregistered tool name).
        """
        args = arguments or {}

        # Step 0 (derived mode): the Action is built here, not by the caller.
        if self._derive_for is not None:
            derived, denial_reason = self._derive_action(action, tool_name, args)
            if derived is None:
                return GateResult(
                    permitted=False,
                    denied_reason=f"action derivation: {denial_reason}",
                    tool_name=tool_name,
                )
            action = derived

        # Step 1: capability gate — always first, always unconditional
        verify_result = self._verifier.verify(action)
        if not verify_result.permitted:
            reason = "; ".join(verify_result.violations) if verify_result.violations else "denied"
            return GateResult(
                permitted=False,
                denied_reason=f"capability gate denied: {reason}",
                tool_name=tool_name,
            )

        # Step 1b: legitimacy guard / ownership class (fail-closed)
        owning = tool_name in self._ownership_affecting
        if self._guard is not None:
            denial, admitted = self._guard.admit(
                action, tool_name, args, decision, owner_approval, owning
            )
            if denial is not None:
                return denial
            args = admitted if admitted is not None else {}
        elif owning:
            return GateResult(
                permitted=False,
                denied_reason=(
                    f"ownership-affecting tool '{tool_name}' requires a guard "
                    "with an owner authority; an operating grant never covers it"
                ),
                tool_name=tool_name,
            )

        # Step 2: ABI schema validation
        if self._abi is not None:
            rights_held = self._extract_rights(action)
            # Scope comes from the resources the verifier just approved, never
            # from the caller-chosen action_id. A param is acceptable if it lies
            # inside any verified resource; with no verified resource the
            # sentinel scope contains nothing, so scope-constrained params fail.
            scopes = [
                str(getattr(r, "scope", ""))
                for r in (list(getattr(action, "resources_read", []))
                          + list(getattr(action, "resources_write", []))
                          + list(getattr(action, "resources_delegate", [])))
                if str(getattr(r, "scope", ""))
            ] or ["\x00no-verified-scope"]
            validation = None
            for scope in scopes:
                validation = self._abi.validate_call(
                    tool_name, args, rights_held, caller_scope=scope,
                )
                if validation.valid:
                    break
            if validation is None or not validation.valid:
                return GateResult(
                    permitted=False,
                    denied_reason=(
                        f"ABI validation failed: {validation.reason if validation else 'no scope'}"
                    ),
                    tool_name=tool_name,
                )

        # Step 3: invoke — via _call_fn, not direct __fn access
        gated = self._tools.get(tool_name)
        if gated is None:
            raise KeyError(
                f"CallGate: tool '{tool_name}' not registered. "
                f"Available: {sorted(self._tools)}"
            )

        try:
            output = gated._call_fn(**args)
            return GateResult(permitted=True, output=output, tool_name=tool_name)
        except Exception as exc:
            return GateResult(
                permitted=False,
                denied_reason=f"tool execution error: {exc}",
                tool_name=tool_name,
            )

    def _derive_action(
        self, caller_action: Any, tool_name: str, args: dict[str, Any]
    ) -> tuple[Any | None, str]:
        """Build the Action to verify from the owner-declared binding.

        Only the caller's action_id and its restrictive flags are kept; its
        actor must equal the gate's ``derive_for`` entity and every resource and
        right it declared is discarded.
        """
        from authgate.kernel.verifier import Action

        if type(caller_action) is not Action:
            return None, "caller must pass a plain Action (its resources are ignored)"
        if caller_action.actor != self._derive_for:
            return None, "action actor is not the identity this gate serves"
        binding = self._bindings.get(tool_name)
        if binding is None:
            return None, f"tool '{tool_name}' has no owner-declared binding"
        try:
            reads, writes, delegates = binding.resolve(args)
        except Exception as exc:  # fail closed on any mapping error
            return None, f"binding failed for '{tool_name}': {exc}"
        if not (reads or writes or delegates):
            return None, f"binding for '{tool_name}' yields no resource"
        return replace(
            caller_action,
            actor=self._derive_for,
            resources_read=reads,
            resources_write=writes,
            resources_delegate=delegates,
        ), ""

    def registered_tools(self) -> list[str]:
        """Return names of all registered tools."""
        return sorted(self._tools)

    # ── helpers ───────────────────────────────────────────────────────────────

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
