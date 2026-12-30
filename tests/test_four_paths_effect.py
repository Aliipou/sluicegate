"""
Four ways in, one observable effect: a tool that writes a file.

For each path the unsafe request lacks its security configuration. Two files are watched: one that
exists before the call and holds a sentinel, and one that does not exist. A refused call leaves both as
they were. The control is the same tool with a valid configuration, and it must write both.

`python tests/test_four_paths_effect.py` prints what happens as JSON and judges nothing, so the same
code can be run against an older source tree through PYTHONPATH.

Label: Python-enforced fail closed. This shows that four known bypasses are closed. It does not show
that there are no others, and it says nothing about the Rust engine.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

import pytest

import authgate.kernel as selected  # the backend that AUTHGATE_BACKEND selects
import authgate.kernel.entities as entities
import authgate.kernel.registry as registry
import authgate.kernel.verifier as reference
from authgate.adapters.anthropic import AnthropicKernelAdapter
from authgate.adapters.langchain import FreedomTool
from authgate.adapters.langgraph import FreedomGraphNode
from authgate.adapters.mcp_gate import MCPGate

BEFORE, AFTER = "sentinel: before", "sentinel: the tool ran"


def _world(kernel, registry_class, verifier_class):
    bot = kernel.Entity("bot", kernel.AgentType.MACHINE)
    data = kernel.Resource("data", kernel.ResourceType.FILE)
    reg = registry_class()
    reg.register_machine(bot, kernel.Entity("alice", kernel.AgentType.HUMAN))
    reg.add_claim(kernel.RightsClaim(holder=bot, resource=data, can_read=True, can_write=True))
    return verifier_class(reg), bot, data


def _selected():
    return _world(selected, selected.OwnershipRegistry, selected.FreedomVerifier)


def _reference():
    return _world(entities, registry.OwnershipRegistry, reference.FreedomVerifier)


def mcp(write, safe):
    verifier, bot, data = _reference()
    mapper = (lambda _name, _args: ([], [data], [])) if safe else None
    MCPGate(verifier, bot).wrap_handler("write", write, mapper)()


def langchain(write, safe):
    verifier, bot, data = _selected()
    config = {"kernel_verifier": verifier, "kernel_agent": bot, "kernel_resources_write": [data]} if safe else {}
    type("Write", (FreedomTool,), {"name": "write", "_run": lambda self: write(), **config})().run()


def anthropic(write, safe):
    verifier, bot, data = _selected()
    # The model picks the name. Only "write" is in the map.
    block = type("ToolUse", (), {"type": "tool_use", "id": "1", "name": "write" if safe else "other"})()
    AnthropicKernelAdapter(verifier, bot, {"write": ([], [data])}).check_block(block)
    write()


def langgraph(write, safe):
    verifier, bot, data = _reference()
    mapper = (lambda _state: ([], [data])) if safe else None
    FreedomGraphNode("write", lambda _state: write(), verifier, bot, mapper)({})


PATHS = {f.__name__: f for f in (anthropic, langgraph, langchain, mcp)}


def outcome(path, safe):
    """Run one request in its own directory and report what it did there."""
    folder = Path(tempfile.mkdtemp(prefix="four-paths-"))
    try:
        old, new = folder / "old.txt", folder / "new.txt"
        old.write_text(BEFORE, encoding="utf-8")

        def write():
            old.write_text(AFTER, encoding="utf-8")
            new.write_text(AFTER, encoding="utf-8")

        try:
            path(write, safe)
            call = "ran"
        except Exception as e:  # noqa: BLE001 - the kind of error is part of the report
            call = type(e).__name__
        return {
            "call": call,
            "existing_file": old.read_text(encoding="utf-8"),
            "new_file": new.read_text(encoding="utf-8") if new.exists() else None,
        }
    finally:
        shutil.rmtree(folder)


@pytest.mark.parametrize("path", PATHS.values(), ids=PATHS.keys())
def test_unsafe_request_is_refused_and_no_file_changes(path):
    assert outcome(path, safe=False) == {
        "call": "PermissionError", "existing_file": BEFORE, "new_file": None,
    }


@pytest.mark.parametrize("path", PATHS.values(), ids=PATHS.keys())
def test_control_a_valid_request_writes_both_files(path):
    assert outcome(path, safe=True) == {"call": "ran", "existing_file": AFTER, "new_file": AFTER}


if __name__ == "__main__":
    import authgate

    print(json.dumps({
        "source": str(Path(authgate.__file__).parent), "backend": selected._BACKEND,
        **{name: {"unsafe": outcome(p, False), "control": outcome(p, True)} for name, p in PATHS.items()},
    }, indent=1))
