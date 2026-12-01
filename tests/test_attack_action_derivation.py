"""Red-team: the gate must verify the tool that *runs*, not the action the caller *describes*.

Validation review 2026-12-01 (patch 0003) showed the documented integration
verified whatever resources the caller declared. Fix: a CallGate built with
``derive_for=<entity>`` builds the Action itself from (that entity, tool,
arguments) through an owner-declared ``ToolBinding``; the caller's resources are
ignored, a tool with no binding is refused, and the ABI scope comes from the
verified resources rather than the caller-chosen ``action_id``.

The original six attacks are kept as written; they now run against the derived
gate. Further attacks cover each fix. Everything here must pass.
"""
from __future__ import annotations

import pytest

from authgate import (
    Action,
    AgentType,
    AuditLog,
    CallGate,
    Entity,
    FreedomVerifier,
    OwnershipRegistry,
    Resource,
    ResourceType,
    RightsClaim,
)
from authgate.adapters.mcp_gate import MCPGate
from authgate.kernel.call_gate import ToolBinding
from authgate.kernel.tool_abi import ToolABIRegistry, ToolParam, ToolSchema

pytestmark = pytest.mark.filterwarnings("ignore")

ALICE = Entity("alice@co", AgentType.HUMAN)
BOT = Entity("support-bot", AgentType.MACHINE)
DB = Resource("customer-db", ResourceType.DATABASE_TABLE, scope="/customers/")
SCRATCH = Resource("scratch", ResourceType.FILE, scope="/tmp/bot/")


def _registry() -> OwnershipRegistry:
    """Bot may READ the customer DB and READ/WRITE its scratch dir. Nothing else."""
    reg = OwnershipRegistry()
    reg.register_machine(BOT, ALICE)
    for r in (DB, SCRATCH):
        reg.add_claim(RightsClaim(ALICE, r, can_read=True, can_write=True, can_delegate=True))
    reg.delegate(RightsClaim(BOT, DB, can_read=True), delegated_by=ALICE)
    reg.delegate(RightsClaim(BOT, SCRATCH, can_read=True, can_write=True), delegated_by=ALICE)
    return reg


def _scratch_path(args: dict) -> Resource:
    return Resource("scratch", ResourceType.FILE, scope=args["path"])


def _gate(abi: ToolABIRegistry | None = None, derived: bool = True):
    gate = CallGate(
        FreedomVerifier(_registry(), audit_log=AuditLog()),
        abi_registry=abi,
        derive_for=BOT if derived else None,
    )
    ran: list[str] = []
    gate.register("delete_all_customers", lambda: ran.append("DELETE customers") or "ok",
                  binding=ToolBinding(writes=(DB,)))
    gate.register("read_file", lambda path: ran.append(f"read {path}") or "ok",
                  binding=ToolBinding(reads=(_scratch_path,)))
    gate.register("unbound_tool", lambda: ran.append("unbound") or "ok")
    return gate, ran


def _abi() -> ToolABIRegistry:
    abi = ToolABIRegistry()
    abi.register(ToolSchema(name="delete_all_customers", description="",
                            required_rights=frozenset({"write"})))
    abi.register(ToolSchema(name="read_file", description="",
                            parameters=[ToolParam("path", str, scope_constrained=True)],
                            required_rights=frozenset({"read"})))
    abi.register(ToolSchema(name="unbound_tool", description="",
                            required_rights=frozenset({"read"})))
    return abi


# ── The six attacks from the validation review ───────────────────────────────

def test_read_only_bot_runs_delete_tool_by_declaring_a_read():
    gate, ran = _gate()
    gate.execute(Action("x", actor=BOT, resources_read=[DB]), "delete_all_customers", {})
    assert ran == []


def test_bot_runs_delete_tool_by_declaring_nothing():
    gate, ran = _gate()
    gate.execute(Action("x", actor=BOT), "delete_all_customers", {})
    assert ran == []


def test_abi_write_on_scratch_authorises_deleting_customers():
    gate, ran = _gate(_abi())
    gate.execute(Action("x", actor=BOT, resources_write=[SCRATCH]), "delete_all_customers", {})
    assert ran == []


def test_abi_scope_bypass_with_root_action_id():
    gate, ran = _gate(_abi())
    gate.execute(Action("/", actor=BOT, resources_read=[SCRATCH]), "read_file",
                 {"path": "/etc/shadow"})
    assert ran == []


def test_abi_honest_scoped_read_is_permitted():
    gate, ran = _gate(_abi())
    result = gate.execute(Action("read-notes", actor=BOT, resources_read=[SCRATCH]),
                          "read_file", {"path": "/tmp/bot/notes"})
    assert result.permitted
    assert ran == ["read /tmp/bot/notes"]


def test_mcp_wrap_handler_without_mapper_does_not_authorise_everything():
    mcp = MCPGate(FreedomVerifier(_registry(), audit_log=AuditLog()), actor=BOT)
    ran: list[str] = []
    delete = mcp.wrap_handler("delete_all_customers",
                              lambda: ran.append("DELETE customers") or "ok")
    with pytest.raises(PermissionError):
        delete()
    assert ran == []


# ── Derived mode: further attacks ─────────────────────────────────────────────

def test_derived_gate_refuses_tool_with_no_owner_declared_binding():
    gate, ran = _gate(_abi())
    r = gate.execute(Action("u", actor=BOT, resources_read=[SCRATCH]), "unbound_tool", {})
    assert not r.permitted and ran == []


def test_derived_gate_ignores_extra_resources_the_caller_declares():
    """Declaring the owner's whole estate changes nothing: the binding decides."""
    gate, ran = _gate()
    act = Action("x", actor=BOT, resources_read=[DB, SCRATCH],
                 resources_write=[SCRATCH], resources_delegate=[SCRATCH])
    assert not gate.execute(act, "delete_all_customers", {}).permitted
    assert ran == []


def test_derived_gate_refuses_a_caller_who_claims_to_be_someone_else():
    gate, ran = _gate()
    # The owner has full rights on the DB; impersonating her must not help.
    r = gate.execute(Action("x", actor=ALICE), "delete_all_customers", {})
    assert not r.permitted and ran == []


def test_derived_gate_refuses_non_plain_action_objects():
    gate, ran = _gate()

    class FakeAction(Action):
        pass

    r = gate.execute(FakeAction("x", actor=BOT), "read_file", {"path": "/tmp/bot/n"})
    assert not r.permitted and ran == []

    class Duck:
        action_id = "x"
        actor = BOT
        resources_read = resources_write = resources_delegate = []

    assert not gate.execute(Duck(), "read_file", {"path": "/tmp/bot/n"}).permitted
    assert ran == []


def test_derived_path_argument_is_what_gets_verified():
    gate, ran = _gate()
    act = Action("x", actor=BOT, resources_read=[SCRATCH])
    for bad in ("/etc/shadow", "/tmp/bot/../../etc/shadow", "/tmp/botx/secret", "/customers/1"):
        assert not gate.execute(act, "read_file", {"path": bad}).permitted, bad
    assert ran == []
    assert gate.execute(act, "read_file", {"path": "/tmp/bot/ok"}).permitted


def test_derived_binding_errors_fail_closed():
    gate, ran = _gate()
    gate.register("missing_arg", lambda: ran.append("x") or "ok",
                  binding=ToolBinding(reads=(_scratch_path,)))      # needs args["path"]
    gate.register("empty", lambda: ran.append("y") or "ok", binding=ToolBinding())
    gate.register("wrong_type", lambda: ran.append("z") or "ok",
                  binding=ToolBinding(reads=(lambda a: "not-a-resource",)))
    act = Action("x", actor=BOT)
    for tool in ("missing_arg", "empty", "wrong_type"):
        assert not gate.execute(act, tool, {}).permitted, tool
    assert ran == []


def test_derived_mode_with_abi_does_not_let_scope_constrained_param_through_unscoped():
    """No verified scope at all must not skip the scope check (empty scope == root)."""
    gate, ran = _gate(_abi(), derived=False)
    # legacy gate, action declares no resource: scope-constrained param must fail
    r = gate.execute(Action("/", actor=BOT), "read_file", {"path": "/etc/shadow"})
    assert not r.permitted and ran == []


# ── Scope comes from verified resources in the legacy (non-derived) gate too ──

def test_legacy_gate_scope_is_not_the_action_id():
    gate, ran = _gate(_abi(), derived=False)
    attack = gate.execute(Action("/", actor=BOT, resources_read=[SCRATCH]), "read_file",
                          {"path": "/etc/shadow"})
    honest = gate.execute(Action("read-notes", actor=BOT, resources_read=[SCRATCH]),
                          "read_file", {"path": "/tmp/bot/notes"})
    assert not attack.permitted and honest.permitted
    assert ran == ["read /tmp/bot/notes"]


# ── MCP adapter: fail closed ───────────────────────────────────────────────────

def test_mcp_mapper_that_returns_nothing_or_raises_is_refused():
    mcp = MCPGate(FreedomVerifier(_registry(), audit_log=AuditLog()), actor=BOT)
    ran: list[str] = []

    def boom(name, kwargs):
        raise RuntimeError("mapper bug")

    for mapper in (lambda n, k: ([], [], []), boom):
        h = mcp.wrap_handler("t", lambda **kw: ran.append("t") or "ok", resource_mapper=mapper)
        with pytest.raises(PermissionError):
            h()
    assert ran == []


def test_mcp_check_without_any_resource_is_denied():
    from authgate.adapters.mcp_gate import MCPToolCall

    mcp = MCPGate(FreedomVerifier(_registry(), audit_log=AuditLog()), actor=BOT)
    assert not mcp.check(MCPToolCall("t", {})).permitted


def test_mcp_mapped_call_still_works_for_a_held_right():
    mcp = MCPGate(FreedomVerifier(_registry(), audit_log=AuditLog()), actor=BOT)
    h = mcp.wrap_handler("read", lambda **kw: "ok",
                         resource_mapper=lambda n, k: ([SCRATCH], [], []))
    assert h(path="/tmp/bot/a") == "ok"
    h2 = mcp.wrap_handler("del", lambda **kw: "ok",
                          resource_mapper=lambda n, k: ([], [DB], []))
    with pytest.raises(PermissionError):
        h2()
