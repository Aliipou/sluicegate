"""A FreedomTool body is gated when the function is called below the instance lookup, with a file as witness."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest

from authgate.adapters.langchain import FreedomTool
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import FreedomVerifier

BOT = Entity("bot", AgentType.MACHINE)
PAYROLL = Resource("payroll", ResourceType.DATASET)


def config(state):
    if state == "missing":
        return {}
    reg = OwnershipRegistry()
    reg.register_machine(BOT, Entity("alice", AgentType.HUMAN))
    if state == "granted":
        reg.add_claim(RightsClaim(BOT, PAYROLL, can_write=True))
    return {"kernel_verifier": FreedomVerifier(reg), "kernel_agent": BOT, "kernel_resources_write": [PAYROLL]}


def bases(kind):
    if kind == "plain":
        return (FreedomTool,)
    tools = pytest.importorskip("langchain_core.tools")
    return (FreedomTool, tools.BaseTool) if kind == "freedom-first" else (tools.BaseTool, FreedomTool)


@pytest.mark.parametrize("state", ["missing", "denied", "granted"])
@pytest.mark.parametrize("kind", ["plain", "freedom-first", "langchain-first"])
@pytest.mark.parametrize("how", ["class-call", "super", "async-class-call", "async-super", "mixin"])
def test_the_body_runs_only_with_a_permit(tmp_path, state, kind, how):
    out = tmp_path / "out.txt"

    def _run(self, x):
        out.write_text(x, encoding="utf-8")

    async def _arun(self, x):
        out.write_text(x, encoding="utf-8")

    values = config(state)
    typed = {"name": str, "description": str, **dict.fromkeys(values, Any)}
    space = {"__annotations__": typed, "name": "t", "description": "d", **values}
    if how == "mixin":
        if kind != "plain":
            pytest.skip("the mixin case is about the plain class")
        Base = type("Base", (type("Mixin", (), {"_run": _run}), FreedomTool), space)
    else:
        Base = type("Base", bases(kind), {**space, "_run": _run, "_arun": _arun})

    class Child(Base):
        def helper(self, x):
            return super()._run(x)

        async def ahelper(self, x):
            return await super()._arun(x)

    # LangChain reads the settings of a second subclass from the instance, not from the class.
    settings = {} if kind == "plain" else {"name": "t", "description": "d", **values}
    calls = {
        "class-call": lambda: Base._run(Base(), "x"),
        "mixin": lambda: Base._run(Base(), "x"),
        "super": lambda: Child(**settings).helper("x"),
        "async-class-call": lambda: asyncio.run(Base._arun(Base(), "x")),
        "async-super": lambda: asyncio.run(Child(**settings).ahelper("x")),
    }
    if state == "granted":
        calls[how]()
        assert out.read_text(encoding="utf-8") == "x"
    else:
        with pytest.raises(PermissionError):
            calls[how]()
        assert not out.exists()
