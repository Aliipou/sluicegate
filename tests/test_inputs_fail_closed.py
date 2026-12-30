"""Every way in refuses input that it does not check, instead of dropping it."""
from __future__ import annotations

import asyncio
import dataclasses
import json
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import authgate.api.app as appmod
from authgate.adapters.autogen import AutoGenKernelAdapter
from authgate.adapters.crewai import CrewAIKernelGate
from authgate.adapters.dspy_adapter import DSPyKernelGate
from authgate.adapters.grok import GrokKernelMiddleware
from authgate.adapters.langchain import FreedomTool, kernel_gate
from authgate.adapters.langgraph import make_verified_tool
from authgate.adapters.mcp_gate import MCPGate, MCPToolCall
from authgate.adapters.openai_agents import OpenAIKernelMiddleware
from authgate.cli import _ACTION_FLAGS, _build_action_from_dict, main
from authgate.kernel.entities import AgentType, Entity, Resource, ResourceType, RightsClaim
from authgate.kernel.registry import OwnershipRegistry
from authgate.kernel.verifier import Action, FreedomVerifier

HUMAN = Entity("alice", AgentType.HUMAN)
BOT = Entity("bot", AgentType.MACHINE)
SALES = Resource("sales", ResourceType.DATASET)
FLAGS = [f.name for f in dataclasses.fields(Action) if f.type in (bool, "bool")]


def registry() -> OwnershipRegistry:
    reg = OwnershipRegistry()
    reg.register_machine(BOT, HUMAN)
    reg.add_claim(RightsClaim(holder=BOT, resource=SALES, can_read=True))
    return reg


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(appmod, "_registry", registry())
    return TestClient(appmod.app)


def body(**extra):
    return {
        "action_id": "t",
        "actor": {"name": "bot", "kind": "MACHINE"},
        "resources_read": [{"name": "sales", "rtype": "dataset"}],
        **extra,
    }


def test_the_flag_list_is_complete():
    assert len(FLAGS) == 10
    assert set(FLAGS) == set(_ACTION_FLAGS)


def test_http_permits_the_plain_action(client):
    r = client.post("/verify", json=body())
    assert r.status_code == 200, r.text
    assert r.json()["permitted"] is True


@pytest.mark.parametrize("flag", FLAGS)
def test_http_every_flag_denies(client, flag):
    r = client.post("/verify", json=body(**{flag: True}))
    assert r.status_code == 200, r.text
    assert r.json()["permitted"] is False


def test_http_refuses_an_unknown_field(client):
    assert client.post("/verify", json=body(no_such_field=True)).status_code == 422
    nested = body(resources_read=[{"name": "sales", "rtype": "dataset", "x": 1}])
    assert client.post("/verify", json=nested).status_code == 422


@pytest.mark.parametrize("field", ["resources_read", "resources_write", "resources_delegate"])
def test_http_caller_cannot_declare_a_resource_public(client, field):
    secret = {"name": "payroll", "rtype": "dataset", "is_public": True}
    r = client.post("/verify", json=body(**{field: [secret]}))
    assert r.status_code == 422


def cli_action(**extra):
    return _build_action_from_dict(
        {"action_id": "t", "actor": "bot", "resources_read": ["sales"], **extra},
        {"bot": BOT, "alice": HUMAN},
        {"sales": SALES},
    )


def test_cli_permits_the_plain_action():
    assert FreedomVerifier(registry()).verify(cli_action()).permitted


@pytest.mark.parametrize("flag", FLAGS)
def test_cli_every_flag_denies(flag):
    assert not FreedomVerifier(registry()).verify(cli_action(**{flag: True})).permitted


@pytest.mark.parametrize(
    "extra",
    [
        {"resources_write": ["not-registered"]},
        {"resources_read": ["sales", "not-registered"]},
        {"governs_humans": ["alice"]},
        {"coerces": 0},
        {"deceives": None},
    ],
)
def test_cli_refuses_what_it_does_not_check(extra, capsys):
    with pytest.raises(SystemExit) as stop:
        cli_action(**extra)
    assert stop.value.code == 2
    assert "error:" in capsys.readouterr().err


def test_mcp_positional_arguments_do_not_bypass_the_mapper():
    seen = []
    gate = MCPGate(FreedomVerifier(registry()), actor=BOT)
    tool = gate.wrap_handler(
        "read",
        lambda path: seen.append(path),
        resource_mapper=lambda _, kw: ([SALES] if kw.get("path") == "sales" else [], [], []),
    )
    with pytest.raises(PermissionError):
        tool("payroll")
    assert seen == []
    tool(path="sales")
    assert seen == ["sales"]


@pytest.mark.parametrize("half", [{"kernel_agent": BOT}, {"kernel_verifier": object()}])
def test_a_half_configured_tool_does_not_run(half):
    ran = []
    tool = type("T", (FreedomTool,), {"name": "t", "_run": lambda self: ran.append(1), **half})()
    with pytest.raises(PermissionError):
        tool.run()
    assert ran == []


# ---- a call whose resources nobody declared does not run; an explicit empty list does

def verifier():
    return FreedomVerifier(registry())


WRAPPERS = {
    "openai": lambda fn, **kw: OpenAIKernelMiddleware(verifier(), BOT).tool(**kw)(fn),
    "grok": lambda fn, **kw: GrokKernelMiddleware(verifier(), BOT).tool(**kw)(fn),
    "autogen": lambda fn, **kw: AutoGenKernelAdapter(verifier(), BOT).tool(**kw)(fn),
    "crewai": lambda fn, **kw: CrewAIKernelGate(verifier(), BOT).task(**kw)(fn),
    "langchain": lambda fn, **kw: kernel_gate(verifier(), BOT, **kw)(fn),
    "langgraph": lambda fn, **kw: make_verified_tool(fn, verifier(), BOT, **kw),
}


@pytest.mark.parametrize("wrap", WRAPPERS.values(), ids=WRAPPERS.keys())
def test_an_undeclared_tool_is_not_called(wrap):
    spy = Mock(return_value="ran", __name__="spy", __doc__="spy")
    with pytest.raises(PermissionError, match="no resources are declared"):
        wrap(spy)()
    spy.assert_not_called()
    assert wrap(spy, resources_read=[])() == "ran"
    assert wrap(spy, resources_read=[SALES])() == "ran"
    assert spy.call_count == 2


def test_an_undeclared_mcp_call_is_refused():
    gate = MCPGate(verifier(), actor=BOT)
    assert gate.check(MCPToolCall("t", {})).permitted is False
    assert gate.check(MCPToolCall("t", {}, resources_read=[])).permitted is True
    with pytest.raises(PermissionError):
        gate.call_tool("t", {})


def test_autogen_refuses_a_name_without_an_entry():
    spy, adapter, agent = Mock(__name__="spy"), AutoGenKernelAdapter(verifier(), BOT), Mock()
    adapter.register(agent, {"spy": spy})
    with pytest.raises(PermissionError):
        agent.register_function.call_args.kwargs["function_map"]["spy"]()
    with pytest.raises(PermissionError):
        adapter.check_message({"name": "spy"})
    spy.assert_not_called()


class Task:
    description = "d"

    def __init__(self):
        self.spy = Mock()

    def execute(self):
        self.spy("execute")

    def execute_sync(self):
        self.spy("execute_sync")


def test_crewai_guards_every_way_to_run_a_task():
    gate, task = CrewAIKernelGate(verifier(), BOT), Task()
    gate.wrap_crew(Mock(tasks=[task]))
    for run in (task.execute, task.execute_sync):
        with pytest.raises(PermissionError):
            run()
    task.spy.assert_not_called()
    with pytest.raises(ValueError):
        gate.wrap_crew(Mock(tasks=[task]), {task: {"resource_write": [SALES]}})
    with pytest.raises(TypeError):
        gate.guard_task(object.__new__(type("NoRun", (), {"__init__": lambda self: None})))


def test_dspy_async_and_batch_are_gated():
    spy = Mock()

    class Module:
        async def acall(self):
            spy()

        async def aforward(self):
            spy()

        def batch(self):
            spy()

    guarded = DSPyKernelGate(verifier(), actor=BOT, resource=Resource("x", ResourceType.DATASET)).guard(Module())
    for call in (lambda: asyncio.run(guarded.acall()), lambda: asyncio.run(guarded.aforward()), guarded.batch):
        with pytest.raises(Exception, match="denied|without the gate"):
            call()
    spy.assert_not_called()


# ---- LangChain: every way to reach the tool body

@pytest.mark.parametrize("order", ["gate first", "BaseTool first"])
def test_langchain_every_entry_is_gated(order):
    tools = pytest.importorskip("langchain_core.tools")
    spy = Mock()
    bases = (FreedomTool, tools.BaseTool) if order == "gate first" else (tools.BaseTool, FreedomTool)

    def _run(self, x: str = "") -> str:
        spy(x)
        return "ok"

    async def _arun(self, x: str = "") -> str:
        spy(x)
        return "ok"

    for body in ({"_run": _run}, {"_run": _run, "_arun": _arun}):
        cls = type("T", bases, {
            "__module__": __name__,
            "__annotations__": {"name": str, "description": str},
            "name": "w", "description": "w", **body,
        })
        cls.kernel_verifier, cls.kernel_agent = verifier(), BOT
        cls.kernel_resources_write = [Resource("payroll", ResourceType.DATASET)]
        for call in (lambda t: t.run({"x": "1"}), lambda t: t.invoke({"x": "1"}),
                     lambda t: asyncio.run(t.ainvoke({"x": "1"}))):
            with pytest.raises(PermissionError):
                call(cls())
    spy.assert_not_called()


def test_an_undeclared_or_delegating_langchain_tool_is_refused():
    spy = Mock()
    base = {"name": "t", "_run": lambda self: spy(), "kernel_verifier": verifier(), "kernel_agent": BOT}
    for extra in ({}, {"kernel_resources_delegate": [SALES]}):
        with pytest.raises(PermissionError):
            type("T", (FreedomTool,), {**base, **extra})().run()
    spy.assert_not_called()


# ---- HTTP: one body, one meaning

@pytest.mark.parametrize("change", [{"rtype": "credential"}, {"scope": "/etc"}])
def test_http_one_name_is_one_resource(client, change):
    other = {"name": "sales", "rtype": "dataset", **change}
    assert client.post("/verify", json=body(resources_read=[other])).status_code == 422
    admin = {"X-AuthGate-Admin": appmod._admin_token()}
    grant = {"resource": other, "can_read": True}
    human, bot = {"name": "alice", "kind": "HUMAN"}, {"name": "bot", "kind": "MACHINE"}
    assert client.post("/claim", headers=admin, json={"holder": human, **grant}).status_code == 422
    assert client.post("/delegate", headers=admin, json={"holder": bot, **grant}).status_code == 422


def test_http_refuses_ambiguous_requests(client):
    text = json.dumps(body())
    twice = text[:-1] + ', "coerces": true, "coerces": false}'
    assert client.post("/verify", content=twice).status_code == 422
    assert client.post("/verify?coerces=true", json=body()).status_code == 422
    for value in (0, "off", "no", None):
        assert client.post("/verify", json=body(coerces=value)).status_code == 422


def test_http_identity_mismatch_does_not_show_the_token(client):
    admin = {"X-AuthGate-Admin": appmod._admin_token()}
    owner = {"name": "carol", "kind": "HUMAN", "identity_token": "secret-token"}
    first = {"machine": {"name": "m1", "kind": "MACHINE"}, "owner": owner}
    assert client.post("/machine", headers=admin, json=first).status_code == 200
    second = {"machine": {"name": "m2", "kind": "MACHINE"}, "owner": {**owner, "identity_token": "guess"}}
    r = client.post("/machine", headers=admin, json=second)
    assert r.status_code == 403
    assert "secret-token" not in r.text


# ---- CLI registry file

def cli(tmp_path, change=None, action=None, raw_action=None):
    reg = {
        "agents": [{"id": "alice", "kind": "HUMAN"}, {"id": "bot", "kind": "MACHINE"}],
        "machine_owners": [{"machine": "bot", "owner": "alice"}],
        "resources": [{"id": "sales", "type": "DATASET"}],
        "claims": [{"holder": "bot", "resource": "sales", "can_read": True}],
    }
    if change:
        change(reg)
    r, a = tmp_path / "r.json", tmp_path / "a.json"
    r.write_text(json.dumps(reg), encoding="utf-8")
    act = {"action_id": "t", "actor": "bot", "resources_read": ["sales"], **(action or {})}
    a.write_text(raw_action or json.dumps(act), encoding="utf-8")
    try:
        return main(["verify", "--registry", str(r), "--action", str(a), "--json"])
    except SystemExit as stop:
        return stop.code


def test_cli_plain_registry_still_works(tmp_path):
    assert cli(tmp_path) == 0


@pytest.mark.parametrize("change", [
    lambda r: r["claims"][0].update(expires_at=1),
    lambda r: r["claims"][0].update(revoked=True),
    lambda r: r["claims"][0].update(can_write="false"),
    lambda r: r["claims"][0].update(confidence=True),
    lambda r: r["resources"][0].update(is_public="false"),
    lambda r: r["resources"].append({"id": "sales", "type": "DATASET", "is_public": True}),
    lambda r: r["agents"][1].update(identity_token="x"),
    lambda r: r.update(revocations=[]),
    lambda r: r.update(claims={}),
], ids=range(9))
def test_cli_registry_refuses_what_it_would_ignore(tmp_path, change):
    assert cli(tmp_path, change) == 2


@pytest.mark.parametrize("value", [{}, "", {"sales": False}, [1]])
def test_cli_resource_lists_are_lists(tmp_path, value):
    assert cli(tmp_path, action={"resources_write": value}) == 2


def test_cli_refuses_a_repeated_key(tmp_path):
    text = '{"action_id":"t","actor":"bot","resources_write":["sales"],"resources_write":[]}'
    assert cli(tmp_path, raw_action=text) == 2
