"""
No security configuration, no effect.

Each case calls a tool that writes a file, through a supported way in, with the mapper, the
resource map, the verifier or the agent missing. The file must not exist afterwards, and no
PERMIT may be recorded. The control cases prove that the same tool does write when configured.

Label: Python-enforced fail closed. The shared Rust engine is not on these paths yet.
"""
from __future__ import annotations

import asyncio

import pytest

from authgate.adapters.anthropic import AnthropicKernelAdapter
from authgate.adapters.langchain import FreedomTool, kernel_gate
from authgate.adapters.langgraph import FreedomGraphNode, make_verified_tool
from authgate.adapters.mcp_gate import MCPGate, MCPToolCall
from authgate.kernel.audit import AuditLog
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import FreedomVerifier

BOT = Entity("bot", AgentType.MACHINE)
DATA = Resource("data", ResourceType.FILE)


@pytest.fixture()
def world(tmp_path):
    reg = OwnershipRegistry()
    reg.register_machine(BOT, Entity("alice", AgentType.HUMAN))
    reg.add_claim(RightsClaim(holder=BOT, resource=DATA, can_read=True, can_write=True))
    log = AuditLog()
    out = tmp_path / "effect.txt"

    def write(*_args, **_kwargs):
        out.write_text("x", encoding="utf-8")
        return "ok"

    return FreedomVerifier(reg, audit_log=log), log, out, write


def tool(write, **config):
    return type("T", (FreedomTool,), {"name": "t", "_run": lambda self, *a: write(), **config})()


def anthropic(verifier, write, resource_map):
    block = type("Block", (), {"id": "b", "name": "chosen_by_the_model"})()
    AnthropicKernelAdapter(verifier, BOT, resource_map).check_block(block)
    return write()


NOT_CONFIGURED = {
    "mcp wrap_handler": lambda v, w: MCPGate(v, BOT).wrap_handler("t", w)(path="data"),
    "mcp wrap_handler, mapper None": lambda v, w: MCPGate(v, BOT).wrap_handler("t", w, None)(),
    "mcp wrap_handler, positional": lambda v, w: MCPGate(v, BOT).wrap_handler("t", w)("data"),
    "mcp call_tool": lambda v, w: (MCPGate(v, BOT).call_tool("t", {}), w()),
    "mcp check": lambda v, w: (MCPGate(v, BOT).check(MCPToolCall("t", {})).raise_if_blocked(), w()),
    "mcp no verifier": lambda v, w: MCPGate(None, BOT).wrap_handler("t", w, lambda *_: ([], [], []))(),
    "langchain run": lambda v, w: tool(w).run(),
    "langchain _run": lambda v, w: tool(w)._run(),
    "langchain no verifier": lambda v, w: tool(w, kernel_agent=BOT, kernel_resources_read=[]).run(),
    "langchain no agent": lambda v, w: tool(w, kernel_verifier=v, kernel_resources_read=[]).run(),
    "langchain no resources": lambda v, w: tool(w, kernel_verifier=v, kernel_agent=BOT).run(),
    "langchain kernel_gate": lambda v, w: kernel_gate(v, BOT)(w)(),
    "langchain kernel_gate, no verifier": lambda v, w: kernel_gate(None, BOT, resources_read=[])(w)(),
    "langgraph node": lambda v, w: FreedomGraphNode("n", w, v, BOT)("state"),
    "langgraph node, no verifier": lambda v, w: FreedomGraphNode("n", w, None, BOT, lambda _: ([], []))("s"),
    "langgraph tool": lambda v, w: make_verified_tool(w, v, BOT)(),
    "anthropic no map": lambda v, w: anthropic(v, w, None),
    "anthropic name not in map": lambda v, w: anthropic(v, w, {"other": ([DATA], [])}),
}


@pytest.mark.parametrize("call", NOT_CONFIGURED.values(), ids=NOT_CONFIGURED.keys())
def test_missing_configuration_has_no_effect(world, call):
    verifier, log, out, write = world
    messages = []
    for _ in range(2):  # the error is the same every time
        with pytest.raises(PermissionError, match="blocked|declared") as error:
            call(verifier, write)
        messages.append(str(error.value))
    assert messages[0] == messages[1] != ""
    assert not out.exists()
    assert not any(entry["permitted"] for entry in log.entries())


CONFIGURED = {
    "mcp": lambda v, w: MCPGate(v, BOT).wrap_handler("t", w, lambda *_: ([], [DATA], []))(),
    "langchain": lambda v, w: tool(w, kernel_verifier=v, kernel_agent=BOT, kernel_resources_write=[DATA]).run(),
    "langgraph": lambda v, w: FreedomGraphNode("n", w, v, BOT, lambda _: ([], [DATA]))("state"),
    "anthropic": lambda v, w: anthropic(v, w, {"chosen_by_the_model": ([], [DATA])}),
}


@pytest.mark.parametrize("call", CONFIGURED.values(), ids=CONFIGURED.keys())
def test_control_the_configured_tool_has_its_effect(world, call):
    verifier, log, out, write = world
    call(verifier, write)
    assert out.exists()
    assert any(entry["permitted"] for entry in log.entries())


@pytest.mark.parametrize("gate_first", [True, False])
@pytest.mark.parametrize("entry", ["run", "invoke", "ainvoke", "arun"])
def test_real_langchain_tool_without_verifier_has_no_effect(world, gate_first, entry):
    tools = pytest.importorskip("langchain_core.tools")
    _, _, out, write = world

    def _run(self, x: str = "") -> str:
        return write()

    bases = (FreedomTool, tools.BaseTool) if gate_first else (tools.BaseTool, FreedomTool)
    cls = type("T", bases, {
        "__module__": __name__, "__annotations__": {"name": str, "description": str},
        "name": "t", "description": "t", "_run": _run,
    })
    with pytest.raises(PermissionError, match="set both kernel_verifier and kernel_agent"):
        result = getattr(cls(), entry)({"x": "1"})
        if asyncio.iscoroutine(result):
            asyncio.run(result)
    assert not out.exists()
