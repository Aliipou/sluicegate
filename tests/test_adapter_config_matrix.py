"""
What each adapter path does with every kind of resource declaration.

None and a missing entry mean "unknown" and are refused. An empty list means "touches nothing" and is
allowed. Anything malformed is refused with the same kind of error. The tool body is a spy.
"""
from __future__ import annotations

import asyncio
import sys
from unittest.mock import Mock

import pytest

from authgate.adapters.anthropic import AnthropicKernelAdapter
from authgate.adapters.autogen import AutoGenKernelAdapter
from authgate.adapters.crewai import CrewAIKernelGate, KernelDeniedError
from authgate.adapters.grok import GrokKernelMiddleware
from authgate.adapters.langchain import FreedomTool, kernel_gate
from authgate.adapters.langgraph import FreedomGraphNode, make_verified_tool
from authgate.adapters.mcp_gate import MCPGate
from authgate.adapters.openai_agents import OpenAIKernelMiddleware
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import FreedomVerifier

BOT = Entity("bot", AgentType.MACHINE)
DATA = Resource("data", ResourceType.FILE, scope="/data/")


def res(name="data", scope="/data/"):
    return Resource(name, ResourceType.FILE, scope=scope)


@pytest.fixture()
def verifier():
    reg = OwnershipRegistry()
    reg.register_machine(BOT, Entity("alice", AgentType.HUMAN))
    reg.add_claim(RightsClaim(holder=BOT, resource=DATA, can_read=True, can_write=True))
    return FreedomVerifier(reg)


def use(name="t"):
    return type("ToolUse", (), {"type": "tool_use", "id": "1", "name": name})()


def then(result, body):
    if not getattr(result, "permitted", True):
        raise PermissionError("denied")
    return body()


def crew(v, a, body, writes):
    task = type("Task", (), {"description": "t", "execute": lambda self: body()})()
    return CrewAIKernelGate(v, a).guard_task(task, resources_write=writes).execute()


# path -> call(verifier, actor, body, declared writes)
PATHS = {
    "anthropic.check_block": lambda v, a, b, w: then(AnthropicKernelAdapter(v, a, {"t": ([], w)}).check_block(use()), b),
    "anthropic.check": lambda v, a, b, w: then(AnthropicKernelAdapter(v, a).check("1", "t", resources_write=w), b),
    "langgraph.node": lambda v, a, b, w: FreedomGraphNode("t", lambda _: b(), v, a, lambda _: ([], w))({}),
    "langgraph.tool": lambda v, a, b, w: make_verified_tool(b, v, a, resources_write=w, tool_name="t")(),
    "langchain.tool": lambda v, a, b, w: type("T", (FreedomTool,), {
        "name": "t", "_run": lambda self: b(),
        "kernel_verifier": v, "kernel_agent": a, "kernel_resources_write": w})().run(),
    "langchain.kernel_gate": lambda v, a, b, w: kernel_gate(v, a, resources_write=w)(lambda: b())(),
    "mcp.wrap_handler": lambda v, a, b, w: MCPGate(v, a).wrap_handler("t", b, lambda *_: ([], w, []))(),
    "mcp.call_tool": lambda v, a, b, w: then(MCPGate(v, a).call_tool("t", {}, resources_write=w), b),
    "openai.tool": lambda v, a, b, w: OpenAIKernelMiddleware(v, a).tool(resources_write=w)(lambda: b())(),
    "openai.check": lambda v, a, b, w: then(OpenAIKernelMiddleware(v, a).check("1", "t", resources_write=w), b),
    "grok.tool": lambda v, a, b, w: GrokKernelMiddleware(v, a).tool(resources_write=w)(lambda: b())(),
    "grok.check": lambda v, a, b, w: then(GrokKernelMiddleware(v, a).check("1", "t", resources_write=w), b),
    "autogen.tool": lambda v, a, b, w: AutoGenKernelAdapter(v, a).tool(resources_write=w)(lambda: b())(),
    "autogen.check": lambda v, a, b, w: then(AutoGenKernelAdapter(v, a).check("1", "t", resources_write=w), b),
    "autogen.message": lambda v, a, b, w: then(AutoGenKernelAdapter(v, a).check_message({"name": "t"}, {"t": ([], w)}), b),
    "crewai.task": lambda v, a, b, w: CrewAIKernelGate(v, a).task(resources_write=w)(lambda: b())(),
    "crewai.verify": lambda v, a, b, w: then(CrewAIKernelGate(v, a).verify("1", "t", resources_write=w), b),
    "crewai.guard_task": crew,
}
REFUSED = {
    "None": lambda: None,
    "unknown resource": lambda: [res("other")],
    "unknown resource next to a known one": lambda: [res(), res("other")],
    "string": lambda: "data",
    "empty string": lambda: "",
    "zero": lambda: 0,
    "False": lambda: False,
    "dict": lambda: {},
    "generator": lambda: (r for r in [res()]),
    "list of names": lambda: ["data"],
    "list with None": lambda: [None],
    "scope None": lambda: [res(scope=None)],
    "scope number": lambda: [res(scope=5)],
    "scope with ..": lambda: [res(scope="/data/../etc")],
    "scope with .. and backslash": lambda: [res(scope="\\data\\..\\etc")],
}
every_path = pytest.mark.parametrize("call", PATHS.values(), ids=PATHS.keys())


@every_path
@pytest.mark.parametrize("declared", REFUSED.values(), ids=REFUSED.keys())
def test_refused(verifier, call, declared):
    body = Mock()
    with pytest.raises((PermissionError, KernelDeniedError)):
        call(verifier, BOT, body, declared())
    body.assert_not_called()


@every_path
@pytest.mark.parametrize("declared", [[], [DATA]], ids=["empty list", "held resource"])
def test_allowed(verifier, call, declared):
    body = Mock(return_value="done")
    call(verifier, BOT, body, declared)
    body.assert_called_once()


@every_path
@pytest.mark.parametrize("missing", ["verifier", "actor"])
def test_missing_verifier_or_actor_is_an_explicit_error(verifier, call, missing):
    body = Mock()
    with pytest.raises(PermissionError, match="verifier|agent"):
        call(None if missing == "verifier" else verifier, None if missing == "actor" else BOT, body, [])
    body.assert_not_called()


# ---------------------------------------------------------------- shape of a map entry or a mapper result

SHAPES = {
    "None": None, "empty": (), "one list": ([],), "too many": ([], [], [], []), "text": "ab", "dict": {"r": [], "w": []},
    "read is None": (None, []), "write is None": ([], None),
}


@pytest.mark.parametrize("shape", SHAPES.values(), ids=SHAPES.keys())
def test_a_malformed_mapping_is_refused(verifier, shape):
    body = Mock()
    for call in (
        lambda: then(AnthropicKernelAdapter(verifier, BOT, {"t": shape}).check_block(use()), body),
        lambda: FreedomGraphNode("t", body, verifier, BOT, lambda _: shape)({}),
        lambda: MCPGate(verifier, BOT).wrap_handler("t", body, lambda *_: shape)(),
        lambda: then(AutoGenKernelAdapter(verifier, BOT).check_message({"name": "t"}, {"t": shape}), body),
    ):
        with pytest.raises(PermissionError):
            call()
    body.assert_not_called()


# ---------------------------------------------------------------- Anthropic: the model chooses the name

@pytest.mark.parametrize("name", ["other", "", "T", "t ", " t", "t\0", "ｔ", None, 1, ["t"], {"t": 1}])
def test_anthropic_a_name_that_is_not_exactly_in_the_map_is_refused(verifier, name):
    body = Mock()
    with pytest.raises(PermissionError):
        then(AnthropicKernelAdapter(verifier, BOT, {"t": ([], [])}).check_block(use(name)), body)
    body.assert_not_called()


def test_anthropic_real_block_type(verifier):
    types = pytest.importorskip("anthropic.types")
    adapter = AnthropicKernelAdapter(verifier, BOT, {"t": ([], [DATA])})
    adapter.check_block(types.ToolUseBlock(id="1", name="t", input={}, type="tool_use"))
    with pytest.raises(PermissionError):
        adapter.check_block(types.ToolUseBlock(id="1", name="other", input={}, type="tool_use"))


# ---------------------------------------------------------------- LangGraph: the real library

@pytest.mark.parametrize("node_is_async", [False, True], ids=["sync node", "async node"])
@pytest.mark.parametrize("entry", ["invoke", "stream", "ainvoke", "astream"])
@pytest.mark.parametrize("mapper", [None, lambda _: ([], [res("other")]), lambda _: ([], [DATA])],
                         ids=["no mapper", "unknown resource", "configured"])
def test_real_langgraph(verifier, entry, mapper, node_is_async):
    graph_module = pytest.importorskip("langgraph.graph")
    body = Mock(return_value={"x": 2})

    async def async_body(state):
        return body(state)

    allowed = mapper is not None and mapper({})[1] == [DATA]
    graph = graph_module.StateGraph(dict)
    graph.add_node("n", FreedomGraphNode("n", async_body if node_is_async else body, verifier, BOT, mapper))
    graph.add_edge(graph_module.START, "n")
    app = graph.compile()

    async def run_async():
        if entry == "ainvoke":
            return await app.ainvoke({"x": 1})
        return [part async for part in app.astream({"x": 1})]

    def run():
        if entry.startswith("a"):
            return asyncio.run(run_async())
        return app.invoke({"x": 1}) if entry == "invoke" else list(app.stream({"x": 1}))

    if not allowed:
        with pytest.raises(PermissionError):
            run()
        body.assert_not_called()
    elif node_is_async:
        pytest.skip("LangGraph does not await a node object around an async function")
    else:
        run()
        body.assert_called_once()


def test_an_async_node_that_is_awaited(verifier):
    body = Mock(return_value="done")

    async def node_body(state):
        return body(state)

    with pytest.raises(PermissionError):
        asyncio.run(FreedomGraphNode("n", node_body, verifier, BOT)({}))
    body.assert_not_called()
    assert asyncio.run(FreedomGraphNode("n", node_body, verifier, BOT, lambda _: ([], [DATA]))({})) == "done"


# ---------------------------------------------------------------- LangChain: the gate is on the lookup

FLAGLESS = {
    "openai": lambda v, b: OpenAIKernelMiddleware(v, BOT).tool(min_epoch=5)(b),
    "grok": lambda v, b: GrokKernelMiddleware(v, BOT).tool(min_epoch=5)(b),
    "autogen": lambda v, b: AutoGenKernelAdapter(v, BOT).tool(min_epoch=5)(b),
    "crewai": lambda v, b: CrewAIKernelGate(v, BOT).task(min_epoch=5)(b),
    "kernel_gate": lambda v, b: kernel_gate(v, BOT, argument="why")(b),
}


@pytest.mark.parametrize("wrap", FLAGLESS.values(), ids=FLAGLESS.keys())
def test_a_keyword_that_is_no_flag_does_not_replace_a_declaration(verifier, wrap):
    body = Mock(__name__="t")
    with pytest.raises(PermissionError, match="no resources are declared"):
        wrap(verifier, body)()
    body.assert_not_called()


def real_tool(kind, order, body, module, config):
    """A real LangChain tool of one kind, with FreedomTool before or after LangChain's class."""
    tools = pytest.importorskip("langchain_core.tools")
    base = getattr(tools, "BaseTool" if kind.startswith("BaseTool") else kind)

    def sync(x: str = "") -> str:
        return body()

    async def coroutine(x: str = "") -> str:
        return body()

    members = {"__module__": module, "__annotations__": {k: object for k in config}, **config}
    if kind == "BaseTool":
        members |= {"name": "t", "description": "t", "_run": lambda self, x="": body()}
        members["__annotations__"] |= {"name": str, "description": str}
    cls = type("T", (FreedomTool, base) if order == "gate first" else (base, FreedomTool), members)
    if kind == "Tool":
        return cls(name="t", description="t", func=sync, coroutine=coroutine)
    if kind == "StructuredTool":
        return cls.from_function(func=sync, coroutine=coroutine, name="t", description="t")
    return cls()


@pytest.mark.parametrize("module", [__name__, "langchain_app.tools", "langchain_core.tools.base"])
@pytest.mark.parametrize("entry", ["run", "arun", "invoke", "ainvoke"])
@pytest.mark.parametrize("order", ["gate first", "gate last"])
@pytest.mark.parametrize("kind", ["BaseTool", "StructuredTool", "Tool"])
@pytest.mark.parametrize("case", ["no config", "denied", "allowed"])
def test_real_langchain(verifier, case, kind, order, entry, module):
    config = {} if case == "no config" else {
        "kernel_verifier": verifier, "kernel_agent": BOT,
        "kernel_resources_write": [DATA if case == "allowed" else res("other")]}
    body = Mock(return_value="done")
    tool = real_tool(kind, order, body, module, config)
    argument = "1" if kind == "Tool" else {"x": "1"}

    def run():
        result = getattr(tool, entry)(argument)
        return asyncio.run(result) if asyncio.iscoroutine(result) else result

    if case == "allowed":
        assert run() == "done"
        body.assert_called_once()
    else:
        with pytest.raises(PermissionError):
            run()
        body.assert_not_called()


def test_a_run_method_set_or_wrapped_later_is_still_gated():
    import functools

    body = Mock()

    class Base(FreedomTool):
        name = "t"

        def _run(self, x=""):
            return x

    class Wrapped(Base):
        @functools.wraps(Base._run)
        def _run(self, x=""):
            return body()

    class Later(Base):
        pass

    Later._run = lambda self, x="": body()
    on_instance = Base()
    on_instance._run = body
    for tool in (Wrapped(), Later(), on_instance):
        for call in (tool.run, tool._run):
            with pytest.raises(PermissionError):
                call("1")
    body.assert_not_called()


@pytest.mark.parametrize("order", ["gate first", "gate last", "own run"])
@pytest.mark.parametrize("case", ["no config", "denied", "allowed"])
def test_a_run_from_another_class_is_gated(verifier, order, case):
    body = Mock(return_value="done")

    class Existing:
        def run(self, *args):
            return body()

    config = {} if case == "no config" else {
        "kernel_verifier": verifier, "kernel_agent": BOT,
        "kernel_resources_write": [DATA if case == "allowed" else res("other")]}
    bases = {"gate first": (FreedomTool, Existing), "gate last": (Existing, FreedomTool), "own run": (FreedomTool,)}
    if order == "own run":
        config["run"] = Existing.run
    tool = type("T", bases[order], {"name": "t", "_run": lambda self, *a: body(), **config})()
    if case == "allowed":
        assert tool.run("1") == "done"
        body.assert_called_once()
    else:
        with pytest.raises(PermissionError):
            tool.run("1")
        body.assert_not_called()


def test_an_empty_delegate_list_is_a_declaration(verifier):
    body = Mock(__name__="t", return_value="done")
    assert kernel_gate(verifier, BOT, resources_delegate=[])(body)() == "done"


# ---------------------------------------------------------------- LangChain stays optional

@pytest.fixture()
def no_langchain(monkeypatch):
    for name in [m for m in sys.modules if m.split(".")[0].startswith("langchain")] + ["langchain", "langchain_core"]:
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.delitem(sys.modules, "authgate.adapters.langchain")
    import importlib

    return importlib.import_module("authgate.adapters.langchain").FreedomTool


def test_without_langchain_a_configured_tool_runs(no_langchain, verifier):
    body = Mock(return_value="done")
    cls = type("T", (no_langchain,), {"name": "t", "_run": lambda self: body(),
                                     "kernel_verifier": verifier, "kernel_agent": BOT, "kernel_resources_read": []})
    assert cls().run() == "done"


def test_without_langchain_a_tool_without_verifier_is_refused(no_langchain):
    body = Mock()
    cls = type("T", (no_langchain,), {"name": "t", "_run": lambda self: body(), "kernel_agent": BOT,
                                     "kernel_resources_read": []})
    with pytest.raises(PermissionError, match="verifier"):
        cls().run()
    body.assert_not_called()
