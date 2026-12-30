"""A FreedomTool body is gated when the function is called below the instance lookup, with a file as witness."""
from __future__ import annotations

import asyncio
import functools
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


class CallableBody:
    def __init__(self, write):
        self.write = write

    def __call__(self, x):
        self.write(x)


SHAPES = {
    "function": lambda write: lambda self, x: write(x),
    "cached": lambda write: functools.lru_cache(lambda self, x: write(x)),
    "static": lambda write: staticmethod(write),
    "class": lambda write: classmethod(lambda cls, x: write(x)),
    "partial": lambda write: functools.partialmethod(lambda self, y, x: write(x), 1),
    "object": CallableBody,
}


@pytest.mark.parametrize("state", ["missing", "denied", "granted"])
@pytest.mark.parametrize("how", ["class-call", "super", "set-later", "run"])
@pytest.mark.parametrize("shape", SHAPES)
def test_every_kind_of_body_is_gated(tmp_path, state, how, shape):
    out = tmp_path / "out.txt"
    body = SHAPES[shape](lambda x: out.write_text(x, encoding="utf-8"))
    if how == "set-later":
        Parent = type("Parent", (FreedomTool,), {"name": "t", **config(state)})
        Parent._run = body
        Base = type("Base", (Parent,), {})
    else:
        Base = type("Base", (FreedomTool,), {"name": "t", "_run": body, **config(state)})

    class Child(Base):
        def helper(self, x):
            return super()._run(x)

    calls = {"class-call": lambda: Base._run(Base(), "x"), "set-later": lambda: Base._run(Base(), "x"),
             "super": lambda: Child().helper("x"), "run": lambda: Child().run("x")}
    if state == "granted":
        calls[how]()
        assert out.read_text(encoding="utf-8") == "x"
    else:
        with pytest.raises(PermissionError):
            calls[how]()
        assert not out.exists()


@pytest.mark.parametrize("state", ["missing", "denied", "granted"])
@pytest.mark.parametrize("kind", ["freedom-first", "langchain-first"])
@pytest.mark.parametrize("entry", ["run", "arun", "invoke", "ainvoke"])
def test_an_entry_point_from_another_class_is_gated(tmp_path, state, kind, entry):
    out = tmp_path / "out.txt"

    def direct(self, x, *args, **kwargs):
        out.write_text(x, encoding="utf-8")

    async def adirect(self, x, *args, **kwargs):
        out.write_text(x, encoding="utf-8")

    values = config(state)
    typed = {"name": str, "description": str, **dict.fromkeys(values, Any)}
    is_async = entry.startswith("a")
    tool = type("T", bases(kind), {"__annotations__": typed, "name": "t", "description": "d", **values,
                                   "_run": lambda self, x="": None, entry: adirect if is_async else direct})()

    def call():
        result = getattr(tool, entry)("x")
        return asyncio.run(result) if is_async else result

    if state == "granted":
        call()
        assert out.read_text(encoding="utf-8") == "x"
    else:
        with pytest.raises(PermissionError):
            call()
        assert not out.exists()
