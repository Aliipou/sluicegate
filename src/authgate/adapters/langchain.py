"""
LangChain tool adapter.

Wraps a Python function as a LangChain BaseTool with Freedom Kernel
verification. The tool is blocked before execution if the kernel
denies the action.

Usage:

    from authgate.adapters.langchain import FreedomTool

    class WriteReportTool(FreedomTool):
        name = "write_report"
        description = "Write the analysis report to disk."
        kernel_verifier = verifier
        kernel_agent = bot_entity
        kernel_resources_write = [report_resource]

        def _run(self, content: str) -> str:
            with open("report.txt", "w") as f:
                f.write(content)
            return "written"

    # Use with LangChain agent
    tools = [WriteReportTool()]
    agent = initialize_agent(tools, llm, ...)

The Freedom Kernel check happens in _run before your logic executes.
No LangChain-internal modification needed.

For LangChain v0.2+ with the new tools API:

    from langchain_core.tools import tool
    from authgate.adapters.langchain import kernel_gate

    @tool
    @kernel_gate(verifier, agent=bot, resources_write=[report])
    def write_report(content: str) -> str:
        "Write the report."
        ...
"""
from __future__ import annotations

import functools
import inspect
import sys
import weakref
from collections.abc import Callable
from typing import Any

from authgate.adapters._declared import require_configured
from authgate.kernel import Action, Entity, FreedomVerifier, Resource


def kernel_gate(
    verifier: FreedomVerifier,
    agent: Entity,
    resources_read: list[Resource] | None = None,
    resources_write: list[Resource] | None = None,
    resources_delegate: list[Resource] | None = None,
    **flags: bool,
) -> Callable:
    """
    Decorator that gates any callable behind the Freedom Kernel.

    Compatible with LangChain @tool decorator (apply kernel_gate first,
    then @tool on top — or the other way; both work).

        @tool
        @kernel_gate(verifier, agent=bot, resources_write=[report])
        def write_report(content: str) -> str: ...
    """
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            require_configured(fn.__name__, verifier, agent, resources_read, resources_write, resources_delegate, flags=flags)
            result = verifier.verify(
                Action(
                    action_id=f"{agent.name}:{fn.__name__}",
                    actor=agent,
                    description=f"tool:{fn.__name__}",
                    resources_read=resources_read or [],
                    resources_write=resources_write or [],
                    resources_delegate=resources_delegate or [],
                    **flags,
                )
            )
            if not result.permitted:
                raise PermissionError(result.summary())
            return fn(*args, **kwargs)
        return wrapper
    return decorator


class FreedomTool:
    """
    Base class for LangChain tools with built-in Freedom Kernel verification.

    Subclass this instead of LangChain's BaseTool when you want automatic
    kernel gating. If LangChain is installed, this class inherits from
    BaseTool. If not, it works as a standalone callable.

    Required class attributes:
        name                     — tool name
        description              — tool description
        kernel_verifier          — FreedomVerifier instance
        kernel_agent             — Entity acting as this tool
        kernel_resources_read / _write / _delegate — list[Resource]; at least one is
                                   required, [] if the tool touches no resource
    """

    name: str = ""
    description: str = ""
    kernel_verifier: FreedomVerifier | None = None
    kernel_agent: Entity | None = None
    kernel_resources_read: list[Resource] | None = None
    kernel_resources_write: list[Resource] | None = None
    kernel_resources_delegate: list[Resource] | None = None

    def _verify(self, action_id: str | None = None) -> None:
        if self.kernel_verifier is None or self.kernel_agent is None:
            raise PermissionError(
                f"tool:{self.name} is blocked: set both kernel_verifier and kernel_agent"
            )
        require_configured(
            self.name, self.kernel_verifier, self.kernel_agent,
            self.kernel_resources_read, self.kernel_resources_write, self.kernel_resources_delegate,
        )
        result = self.kernel_verifier.verify(
            Action(
                action_id=action_id or f"{self.kernel_agent.name}:{self.name}",
                actor=self.kernel_agent,
                description=f"tool:{self.name}",
                resources_read=list(self.kernel_resources_read or []),
                resources_write=list(self.kernel_resources_write or []),
                resources_delegate=list(self.kernel_resources_delegate or []),
            )
        )
        if not result.permitted:
            raise PermissionError(result.summary())

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError("Implement _run in your tool subclass.")

    def run(self, *args: Any, **kwargs: Any) -> Any:
        parent = getattr(super(), "run", None)
        if parent is None:
            return self._run(*args, **kwargs)
        if not _is_langchain_method(parent, "run"):
            self._verify()  # some other class: nothing says that its run goes through _run
        return parent(*args, **kwargs)

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Gate the functions too: Tool._run(tool, x) and super()._run(x) do not use the lookup below."""
        super().__init_subclass__(**kwargs)
        for name in ("_run", "_arun"):
            owner = next((c for c in cls.__mro__ if name in vars(c)), FreedomTool)
            raw = vars(owner).get(name)
            if raw is None or owner is FreedomTool or _is_langchain_own(owner):
                continue  # no body here, or LangChain's own, which ends in _run
            if not (inspect.isfunction(raw) and raw in _GATED):
                setattr(cls, name, _gated_function(raw))

    # The gate also sits on the lookup of _run and _arun. So it does not matter which class
    # defines them, in what order the bases stand, or whether they were set later: LangChain's run, invoke and
    # ainvoke all look them up here. A run, arun, invoke or ainvoke that another class defines is gated too.
    def __getattribute__(self, name: str) -> Any:
        value = super().__getattribute__(name)
        if name in ("run", "arun", "invoke", "ainvoke"):
            own = getattr(value, "__func__", None) is vars(FreedomTool)["run"]
            return value if own or _is_langchain_method(value, name) else _gated(value, super().__getattribute__("_verify"))
        if name not in ("_run", "_arun"):
            return value
        if getattr(value, "__func__", None) is vars(FreedomTool)["_run"]:
            # With FreedomTool as the first base, its placeholder must not hide the _run of the other base.
            value = getattr(super(), name, value)
        return _gated(value, super().__getattribute__("_verify"))


def _is_langchain_method(method: Any, name: str) -> bool:
    """LangChain's own BaseTool.run, arun, invoke or ainvoke, which reaches the tool only through _run. Compared by identity."""
    base = getattr(sys.modules.get("langchain_core.tools.base"), "BaseTool", None)
    return base is not None and getattr(method, "__func__", None) is vars(base)[name]


def _is_langchain_own(cls: type) -> bool:
    base = getattr(sys.modules.get("langchain_core.tools.base"), "BaseTool", None)
    return base is not None and issubclass(cls, base) and not issubclass(cls, FreedomTool)


# The functions made by _gated_function, by identity: a mark on the function could be copied by functools.wraps.
_GATED: weakref.WeakSet[Callable] = weakref.WeakSet()


def _gated_function(raw: Any) -> Callable:
    """Gate whatever a class holds under this name: a function, a static or cached method, a callable object."""
    def bound(self: Any) -> Callable:
        return raw.__get__(self, type(self)) if hasattr(type(raw), "__get__") else raw

    gated: Callable
    if inspect.iscoroutinefunction(raw):
        @functools.wraps(raw)
        async def gated_async(self: Any, *args: Any, **kwargs: Any) -> Any:
            self._verify()
            return await bound(self)(*args, **kwargs)

        gated = gated_async
    else:
        @functools.wraps(raw)
        def gated_sync(self: Any, *args: Any, **kwargs: Any) -> Any:
            self._verify()
            return bound(self)(*args, **kwargs)

        gated = gated_sync
    _GATED.add(gated)
    return gated


def _gated(call: Callable, verify: Callable[[], None]) -> Callable:
    if inspect.iscoroutinefunction(call):
        @functools.wraps(call)
        async def gated_async(*args: Any, **kwargs: Any) -> Any:
            verify()
            return await call(*args, **kwargs)

        return gated_async

    @functools.wraps(call)
    def gated(*args: Any, **kwargs: Any) -> Any:
        verify()
        return call(*args, **kwargs)

    return gated
