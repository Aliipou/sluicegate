"""Every way in refuses input that it does not check, instead of dropping it."""
from __future__ import annotations

import dataclasses

import pytest
from fastapi.testclient import TestClient

import authgate.api.app as appmod
from authgate.adapters.langchain import FreedomTool
from authgate.adapters.mcp_gate import MCPGate
from authgate.cli import _ACTION_FLAGS, _build_action_from_dict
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
